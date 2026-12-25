#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission
"""

import fnmatch
import glob
import os
import re

from core.addr import expand_range
from core.log import log_error
from core.settings import config
from core.settings import ROOT_DIR
from core.settings import UNICODE_ENCODING

__url__ = "(custom)"
__reference__ = "(custom)"

# An operator's own indicators, from CUSTOM_TRAILS_DIR.
#
# This used to be a directory inside the checkout (trails/custom/) that pretended to be a feed: an
# __init__.py with a fetch(), discovered by globbing and imported by basename, so that
# update_trails() could run one loop over "feeds". The interface bought exactly one thing - a
# progress line - and cost two: the operator's private files lived inside a git tree (which is why
# install.sh must never run `git clean`), and because the directory was appended to the feed list,
# `DISABLED_FEEDS custom` silently disabled it. Both are gone; this is a plain function now.
#
# CUSTOM_TRAILS_URL is deliberately NOT merged in here. It looks like the same thing but it is not:
# it writes straight into the merged set, skipping keys already covered by a custom/static source,
# and it expands small CIDR ranges. Those are merge-time rules, not fetch-time ones, so it stays in
# core/update.py until something proves the two can be unified without moving an indicator.


# a hidden file, a note, what an older trails/custom held, and a copy put aside on purpose
_NOT_MISSED = re.compile(r"\A\.|\A(?i:readme)|\.(?i:md|pyc?|bak|old|off|disabled)\Z|~\Z|\A__pycache__\Z")


def directory():
    return os.path.abspath(os.path.join(ROOT_DIR, os.path.expanduser(config.CUSTOM_TRAILS_DIR))) if config.CUSTOM_TRAILS_DIR else None


def unread():
    """What lies in the folder of own trails and looks like a list, but is not read: a folder, 'list.csv', 'list.TXT'."""

    try:
        return [_ for _ in sorted(os.listdir(directory() or "")) if not (fnmatch.fnmatch(_, "*.txt") or _NOT_MISSED.search(_))]
    except OSError:
        return []


def fetch():
    """Every trail under CUSTOM_TRAILS_DIR, as {trail: (info, reference)}.

    Unset CUSTOM_TRAILS_DIR means the operator has no custom trails. It used to mean "read the
    directory this module lives in", which is how user data ended up inside the repository.
    """

    retval = {}

    path = directory()
    if not path:
        return retval

    if not os.path.isdir(path):
        # Say so. A typo here used to be indistinguishable from "no custom trails configured", and
        # the operator's own indicators - the ones they trust most - would just never load.
        print("[!] 'CUSTOM_TRAILS_DIR' is set to '%s', which is not a directory (no custom trails loaded)" % path)
        return retval

    for name in unread():
        print("[!] '%s' is not read, only files named like 'name.txt' are" % os.path.join(path, name))

    for filename in sorted(glob.glob(os.path.join(path, "*.txt"))):
        info = os.path.splitext(os.path.basename(filename))[0].replace('_', " ")
        try:
            with open(filename, "rb") as f:
                content = f.read()
        except (IOError, OSError) as ex:        # one such file used to stop every trail update
            print("[!] own trails in '%s' cannot be read (%s)" % (filename, ex.strerror))
            log_error("own trails in '%s' cannot be read (%s)" % (filename, ex.strerror))
            continue
        # What Windows editors write: UTF-16, a BOM, or a Latin-1 letter in a comment. One such file
        # used to stop every trail update.
        content = content.decode("utf-16" if content[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace")
        for line in content.split('\n'):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            line = re.sub(r"\s*#.*", "", line)
            if '://' in line:
                line = re.search(r"://(.*)", line).group(1)
            line = re.sub(r"\A\*\.", "", line.rstrip('/'))      # a domain covers what is below it
            if re.search(r"\A[\d.]+/\d+\Z|\A[\d.]+-[\d.]+\Z|\A[0-9A-Fa-f:]*:[0-9A-Fa-f:]*/\d+\Z", line):
                # A trail is matched as text, so a network counts only as its addresses. The entry
                # itself stays too: '1.2.3.4/24' is also a URL.
                addresses = expand_range(line) if ':' not in line else []
                if not addresses:
                    print("[!] '%s' in '%s' matches nothing: only an IPv4 network of at most 65536 addresses (/16) can be a trail" % (line, filename))
                for address in addresses:
                    retval[address] = (info, __reference__)
            if '/' in line:
                retval[line] = (info, __reference__)
            elif re.search(r"\A\d+\.\d+\.\d+\.\d+\Z", line):
                retval[line] = (info, __reference__)
            else:
                retval[line.strip('.')] = (info, __reference__)

    return retval
