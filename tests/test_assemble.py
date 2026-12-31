# coding: utf-8
"""The domain-only malware list published for the DNS-filtering integrations.

Five projects that never run Maltrail consumed a derived domain list from a URL that stopped
existing when the repository hosting it was deleted: NextDNS, NoTracking, pfBlockerNG, MobSF and
MobileAudit (#19620). They cannot use trails.csv - it carries IPs, URL paths and regex trails they
would try to resolve as hostnames - so core.assemble derives a plain list of names instead, and
stamparm/trails publishes it beside the aggregate.

What has to hold is narrow but load-bearing: only names, only from the malware category, and
nothing that would poison a DNS blocklist. A regex trail like `[0-9]{2,3}\\.ru` leaking into a file
that operators feed to a resolver would block whatever it happened to match.
"""

import io
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.assemble import malware_domains, parse_static_lines


def _trails(pairs):
    """{trail: (info, reference)} the way fetch() returns it."""
    return dict((trail, (info, "(static)")) for trail, info in pairs)


class TestMalwareDomains(unittest.TestCase):
    def test_only_the_malware_category_is_published(self):
        out = malware_domains(_trails([
            ("evil.example", "cobaltstrike (malware)"),
            ("phish.example", "gophish (malicious)"),
            ("odd.example", "pua (suspicious)"),
        ]))
        self.assertEqual(out, ["evil.example"],
                         "the list is derived from the malware trails; a (malicious) or "
                         "(suspicious) verdict must not reach a DNS blocklist")

    def test_nothing_but_hostnames_survives(self):
        out = malware_domains(_trails([
            ("good.example", "x (malware)"),
            ("1.2.3.4", "x (malware)"),                      # an IP: a resolver cannot block a name here
            ("2001:db8::1", "x (malware)"),                  # IPv6
            ("evil.example/payload.bin", "x (malware)"),     # a URL path
            (r"[0-9]{2,3}\.ru", "x (malware)"),              # a regex trail - the dangerous one
            ("1.2.3.4:8080", "x (malware)"),                 # IP:port
            ("no-dot-at-all", "x (malware)"),                # not a fully qualified name
        ]))
        self.assertEqual(out, ["good.example"],
                         "only hostnames may be published; got %r" % (out,))

    def test_sorted_deduplicated_and_lowercased(self):
        out = malware_domains(_trails([
            ("zeta.example", "x (malware)"),
            ("Alpha.Example", "x (malware)"),
            ("alpha.example", "y (malware)"),
            ("mid.example", "x (malware)"),
        ]))
        self.assertEqual(out, ["alpha.example", "mid.example", "zeta.example"])

    def test_no_malware_trails_yields_nothing(self):
        # main() turns this into a non-zero exit rather than publishing an empty blocklist, which
        # downstream would apply as "block nothing" and never notice.
        self.assertEqual(malware_domains(_trails([("x.example", "pua (suspicious)")])), [])

    def test_the_whitelist_is_applied(self):
        """A name we whitelist must not be published to the DNS filters.

        update_trails() drops whitelisted trails when it builds trails.csv, but the projects that
        aggregate this list never run it. Without the same filter here, whitelisting a false
        positive fixes our own sensors and leaves every downstream resolver still blocking it -
        which is what happened to 1rpc.io, a public RPC endpoint in the top 30k.
        """
        allowed = {"1rpc.io", "public.1rpc.io"}
        out = malware_domains(_trails([
            ("1rpc.io", "revstealer (malware)"),
            ("public.1rpc.io", "revstealer (malware)"),
            ("really-evil.example", "revstealer (malware)"),
        ]), whitelisted=lambda name: name in allowed)
        self.assertEqual(out, ["really-evil.example"],
                         "a whitelisted name reached the published blocklist: %r" % (out,))

    def test_the_real_whitelist_is_used_by_default(self):
        # No predicate passed: it must reach for the same one update_trails() uses, not publish
        # everything. 1rpc.io is in data/whitelist.txt.
        out = malware_domains(_trails([
            ("1rpc.io", "revstealer (malware)"),
            ("still-evil.example", "x (malware)"),
        ]))
        self.assertEqual(out, ["still-evil.example"],
                         "malware_domains() published a name data/whitelist.txt excludes")

    def test_a_real_looking_set_comes_through_intact(self):
        names = ["a.example", "b.co.uk", "c-d.example", "x_y.example", "deep.sub.example"]
        out = malware_domains(_trails([(n, "family (malware)") for n in names]),
                              whitelisted=lambda name: False)
        self.assertEqual(out, sorted(names))


class TheLicenceTravelsWithTheData(unittest.TestCase):
    """The licence says it binds a "release artifact ... converted format ... subset", so it has
    to be legible in the artifact rather than only in a LICENSE.md nobody downloads.

    Two properties keep it safe to prepend, and both have teeth:

      * comma-free, because a reader that accepts any three-field row - which both of ours did -
        would store a comment carrying two commas as a trail;
      * no timestamp, because publish.yml skips a release whose trails.csv.sha256 matches the
        previous one, and a "Generated:" line would publish four identical releases a day.
    """

    def test_the_header_is_comment_only_and_comma_free(self):
        from core.assemble import LICENSE_HEADER
        lines = LICENSE_HEADER.splitlines()
        self.assertTrue(lines, "the header is empty")
        for line in lines:
            self.assertTrue(line.startswith("#"), "not a comment line: %r" % line)
            self.assertNotIn(",", line,
                             "a comma makes this line parseable as a CSV row by a reader that "
                             "only checks the field count: %r" % line)

    def test_the_header_carries_the_licence_and_where_to_read_it(self):
        from core.assemble import LICENSE_HEADER
        for needle in ("Maltrail Trails Community Data License", "LICENSE.md",
                       "github.com/stamparm/trails", "written permission"):
            self.assertIn(needle, LICENSE_HEADER,
                          "%r is missing, so somebody could reasonably say they were not told" % needle)

    def test_it_carries_no_timestamp(self):
        # Anything that changes between two runs of identical content republishes the release.
        from core.assemble import LICENSE_HEADER
        self.assertNotRegex(LICENSE_HEADER, r"\d{4}-\d{2}-\d{2}",
                            "a date in the header makes every scheduled run publish")
        self.assertNotIn("Generated", LICENSE_HEADER)

    def test_our_own_reader_skips_it(self):
        """core.common.load_trails is what the server reads the aggregate with."""
        import csv, io as _io, tempfile
        from core.assemble import LICENSE_HEADER
        from core import common, settings

        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as handle:
            handle.write(LICENSE_HEADER)
            handle.write("# a,comment,with commas\n")
            handle.write("evil-header-test.com,malware (test),(static)\n")
            path = handle.name
        try:
            previous = settings.config.TRAILS_FILE
            settings.config.TRAILS_FILE = path
            try:
                trails = common.load_trails(quiet=True)
            finally:
                settings.config.TRAILS_FILE = previous
        finally:
            os.unlink(path)

        self.assertIn("evil-header-test.com", trails, "the trail after the header must load")
        for line in LICENSE_HEADER.splitlines() + ["# a"]:
            self.assertNotIn(line, trails, "%r was stored as a trail" % line)




class SplitFilesShareTheirFamilyLabel(unittest.TestCase):
    def test_overflow_file_gets_the_base_label_but_a_numbered_family_keeps_its_number(self):
        import tempfile
        from core.assemble import merge_file

        with tempfile.TemporaryDirectory() as root:
            for name, entry in (("cobaltstrike.txt", "a.com"), ("cobaltstrike-2.txt", "b.com"), ("covid-19.txt", "c.com")):
                with open(os.path.join(root, name), "w") as f:
                    f.write("%s\n" % entry)
            trails = {}
            for name in ("cobaltstrike.txt", "cobaltstrike-2.txt", "covid-19.txt"):
                merge_file(os.path.join(root, name), trails, "malware")

        self.assertEqual(trails["a.com"][0], "cobaltstrike (malware)")
        self.assertEqual(trails["b.com"][0], "cobaltstrike (malware)")
        self.assertEqual(trails["c.com"][0], "covid-19 (malware)")


class ALeadingWwwIsCut(unittest.TestCase):
    def test_a_name_loses_it_and_a_url_keeps_it(self):
        # replayed: www.evil.biz misses evil.biz, and a URL trail matches only the host it is written with
        provenance, trails = ({}, {}, {}), {}
        lines = b"# Reference: https://r.example/1\nwww.evil.biz\nplain.biz\nwww.com\nwww.shop.biz/gate.php\nhttp://www.host.biz\n"
        parse_static_lines(io.BytesIO(lines), "x (malware)", "(static)", trails, provenance, "malware/x.txt")
        self.assertEqual(list(trails), ["evil.biz", "plain.biz", "www.com", "www.shop.biz/gate.php", "www.host.biz/"])
        self.assertEqual(set(provenance[1]), set(trails))
        self.assertEqual(malware_domains(trails), ["evil.biz", "plain.biz", "www.com"])


class MainReportsAnUnwritableDestination(unittest.TestCase):
    """The three artifacts main() writes go to paths the caller chose.

    A typo'd destination is a caller error like the other two main() already reports on one line
    ("not a directory", "yielded no trails"). These used to let the OSError out as a traceback.
    The writable path must still produce the same aggregate.
    """

    def _run(self, root, *args):
        import subprocess
        script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "core", "assemble.py")
        return subprocess.run([sys.executable, script, "--root", root] + list(args),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)

    def _tree(self, root):
        os.makedirs(os.path.join(root, "malware"))
        with open(os.path.join(root, "malware", "evil.txt"), "w") as f:
            f.write("evil.example\n")

    def test_an_unwritable_out_is_a_one_line_error(self):
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            self._tree(root)
            result = self._run(root, "--out", os.path.join(root, "missing", "trails.csv"))
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 1, output)
            self.assertIn("[!] unable to write", output)
            self.assertNotIn("Traceback", output)

    def test_an_unwritable_domains_out_is_a_one_line_error(self):
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            self._tree(root)
            result = self._run(root, "--domains-out", os.path.join(root, "missing", "domains.txt"))
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 1, output)
            self.assertIn("[!] unable to write", output)
            self.assertNotIn("Traceback", output)

    def test_aliases_are_collected_per_info_across_shards(self):
        from core.assemble import fetch
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        os.makedirs(os.path.join(root, "malware"))
        for name, text in (("apt_x.txt", "# Aliases: Hidden Cobra, zinc\n\nevil.example\n"), ("apt_x-1.txt", "# Aliases: zinc, jade sleet\n\nevil2.example\n"), ("plain.txt", "evil3.example\n")):
            with open(os.path.join(root, "malware", name), "w") as f:
                f.write(text)
        provenance = ({}, {}, {})
        self.assertEqual(len(fetch(root, provenance)), 3)
        self.assertEqual(provenance[2], {"apt x (malware)": ["zinc", "jade sleet", "Hidden Cobra"]})

    def test_an_unwritable_provenance_is_a_one_line_error(self):
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            self._tree(root)
            result = self._run(root, "--provenance", os.path.join(root, "missing", "provenance.bin"))
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 1, output)
            self.assertIn("[!] unable to write", output)
            self.assertNotIn("Traceback", output)

    def test_a_writable_out_still_gets_the_aggregate(self):
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            self._tree(root)
            out = os.path.join(root, "trails.csv")
            result = self._run(root, "--out", out)
            self.assertEqual(result.returncode, 0, result.stderr)
            with open(out) as f:
                self.assertIn("evil.example", f.read())


if __name__ == "__main__":
    unittest.main()
