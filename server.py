#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission
"""


import sys

sys.dont_write_bytecode = True

import argparse
import errno
import os
import re
import platform
import socket
import subprocess
import threading
import time
import traceback

from core import alert
from core import community
from core.common import check_connection
from core.common import get_ex_message
from core.common import patch_parser
from core.common import uses_published_key
from core.httpd import _is_loopback
from core.httpd import start_httpd
from core import httpd
from core import password
from core import meta
from core import options as option_table
from core import release
from core import store
from core import users as user_table
from core import webconfig
from core.doctor import _port_free
from core.doctor import unwritable
from core.log import create_log_directory
from core.log import log_error
from core.log import start_logd
from core.settings import coerce_option
from core.settings import config
from core.settings import read_config
from core.settings import CHECK_CONNECTION_MAX_RETRIES
from core.settings import CONFIG_FILE
from core.settings import DEFAULT_TRAILS_FILE
from core.settings import ROOT_DIR
from core.settings import HOMEPAGE
from core.settings import IS_WIN
from core.settings import META_DB_FILENAME
from core.settings import NAME
from core.settings import REFERENCE_DATA_DELAY
from core.settings import VERSION
from core.update import update_geo
from core.update import update_drop
from core.update import update_ipcat
from core.update import fetch_provenance
from core.update import until_next_update
from core.update import update_trails

RECEIVER_RETRY_PERIOD = 10      # seconds

def watch_settings(path):
    """
    Take over a change of the settings, whoever made it (the dashboard, `maltrail`, an editor). What the
    server can take over as it runs it does, for the rest it starts over in place: same process, same
    arguments, so nothing that started it notices.
    """

    def modified():
        try:
            return os.stat(path).st_mtime_ns
        except OSError:
            return None

    def problem(raw, names):
        """Why the server would not come back with these. Asked before it is too late."""

        code = "import sys; sys.path.insert(0, sys.argv[2]); from core.settings import read_config; read_config(sys.argv[1])"
        result = subprocess.run([sys.executable, "-B", "-c", code, path, ROOT_DIR], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if result.returncode:
            return result.stderr.decode("utf8", "replace").strip()
        if "HTTP_PORT" in names or "HTTP_ADDRESS" in names:
            address, port = raw.get("HTTP_ADDRESS") or "0.0.0.0", int(raw["HTTP_PORT"])
            # the present port is held by this very server, so then only the address can be asked about
            taken = _port_free(socket.SOCK_STREAM, socket.AF_INET6 if ":" in address else socket.AF_INET, address, port if port != int(config.HTTP_PORT) else 0)
            if taken:
                return "%s:%s cannot be used: %s" % (address, port, taken)
        if option_table.truth(raw.get("USE_SSL") or "") and {"USE_SSL", "SSL_PEM"} & set(names):
            wrong = webconfig.certificate_problem(raw["SSL_PEM"])
            if wrong:
                return "SSL_PEM %s" % wrong
        if raw.get("UDP_ADDRESS") and {"UDP_ADDRESS", "UDP_PORT"} & set(names):
            wrong = webconfig.receiver_problem(raw)
            if wrong:
                return wrong
        if "LOG_DIR" in names:
            return unwritable(raw["LOG_DIR"])

    def refuse(problem=None):
        """Said on the Settings page too, where the change was made."""

        note = os.path.join(store.state_dir(), "refused.server")
        try:
            if problem:
                store.write_private(note, problem.encode("utf8", "replace"))
            elif os.path.isfile(note):
                os.unlink(note)
        except OSError:
            pass

    def run(raw, seen):
        refuse()
        refused, again = None, 0
        while True:
            time.sleep(1)
            try:
                if webconfig.go_back_if_unconfirmed():
                    log_error("nobody confirmed the new address of the dashboard, going back to the old one")
            except (IOError, OSError, ValueError) as ex:
                log_error("cannot go back to the old address (%s)" % ex, single=True)      # tried again every second
            now = modified()
            # refused ones are tried again: what was wrong can also be put right outside of the settings
            if now is None or now == seen and not (refused and time.time() > again):
                continue
            seen, before, refused, again = now, refused, None, time.time() + 30
            try:
                store.load(path)        # a broken file: what runs now is newer than any copy of it
                new = store.read(path)
                names = [_ for _ in set(raw) | set(new) if raw.get(_) != new.get(_) and option_table.needs(_) != ("sensor",)]
                # First these, also when the rest is refused: a removed user must not stay because of a taken port
                live = [_ for _ in names if option_table.needs(_) == ("live",)]
                for name in live:
                    config[name] = coerce_option(name, new[name]) if name in new else None
                if live:
                    print("[i] settings changed: %s" % ", ".join(sorted(live)))
                if "ENABLE_COMMUNITY" in live or "COMMUNITY_URL" in live:
                    community.wake()
                names = [_ for _ in names if _ not in live]
                raw = dict((_, (raw if _ in names else new).get(_)) for _ in set(raw) | set(new))
                if not names:
                    refuse()
                    continue
                refused = problem(new, names)
            except (Exception, SystemExit) as ex:
                refused = str(ex)
            if refused:
                refuse(refused)
                if refused != before:
                    log_error("new settings NOT used, going on with the previous ones: %s" % refused)
                continue
            if modified() != seen:      # saved again meanwhile, so these are not the ones that were tried
                continue
            print("[i] settings changed (%s), starting over with them" % ", ".join(sorted(names)))
            httpd.keep_sessions()
            webconfig.keep_update()
            alert.keep()
            sys.stdout.flush()
            sys.stderr.flush()
            os.execv(sys.executable, [sys.executable] + sys.argv)

    thread = threading.Thread(target=run, args=(store.read(path), modified()))
    thread.daemon = True
    thread.start()

def main():
    print("%s (server) #v%s {%s}\n" % (NAME, VERSION, HOMEPAGE))

    if "--version" in sys.argv:
        raise SystemExit

    parser = argparse.ArgumentParser()
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("-c", dest="config_file", help="use this file instead of the settings of the dashboard")
    parser.add_argument("--debug", dest="debug", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--smoke-test", dest="smoke_test", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--detect-test", dest="detect_test", action="store_true", help="play made-up attacks to the sensor, check that it reports every one, and exit")
    parser.add_argument("--keep", dest="keep", default=None, metavar="DIR", help="with --detect-test: keep the events in DIR, with those of the sensor's own test captures")
    parser.add_argument("--serve", dest="serve", action="store_true", help="with --detect-test --keep: show those events in a dashboard")
    parser.add_argument("--hash-password", dest="hash_password", action="store_true", help="ask for a password and print what a maltrail.conf holds for it")
    parser.add_argument("--doctor", dest="doctor", action="store_true", help="check the server, the trails and the sensors, and exit (the same as 'maltrail doctor')")

    patch_parser(parser)

    options = parser.parse_args()

    if options.hash_password:
        from core.password import main as hash_password
        raise SystemExit(hash_password())

    if options.smoke_test:
        from core.testing import smoke_test
        raise SystemExit(0 if smoke_test() else 1)

    if options.detect_test:
        from core.testing import detect_test
        raise SystemExit(0 if detect_test(keep=options.keep, serve=options.serve) else 1)

    if options.serve or options.keep:
        sys.exit("[!] '--keep' and '--serve' only apply together with '--detect-test'")

    print("[*] starting @ %s\n" % time.strftime("%X /%Y-%m-%d/"))

    given = options.config_file
    if not options.doctor and not (given and os.path.abspath(given) != store.RETIRED_CONFIG):
        try:
            webconfig.go_back_if_unconfirmed()      # the new address may be why it starts again
        except (IOError, OSError, ValueError) as ex:
            print("[!] cannot go back to the old address of the dashboard (%s)" % ex)
    config_file = store.choose(given, CONFIG_FILE, password.is_published, DEFAULT_TRAILS_FILE, readonly=options.doctor)
    read_config(config_file)

    if options.debug:
        config.SHOW_DEBUG = True

    if options.doctor:
        from core.doctor import run as doctor_run
        raise SystemExit(doctor_run())

    # The per-day SQLite sidecars of the retired event index (LOG_DIR/index/) were a cache of
    # ours, about twice the size of the logs they indexed; nothing reads them any more.
    # Only the files it wrote (YYYY-MM-DD.sqlite and its WAL/SHM companions) are removed.
    stale_index = os.path.join(config.LOG_DIR or "", "index")
    if config.LOG_DIR and os.path.isdir(stale_index):
        removed = 0
        for name in os.listdir(stale_index):
            if re.match(r"\A\d{4}-\d{2}-\d{2}\.sqlite(-wal|-shm|-journal)?\Z", name):
                try:
                    os.remove(os.path.join(stale_index, name))
                    removed += 1
                except OSError:
                    pass
        try:
            os.rmdir(stale_index)
        except OSError:
            pass
        if removed:
            print("[i] removed %d files that an older version left in '%s' and nothing uses" % (removed, stale_index))

    # NOTE: this validation used to live inside an `if six.PY2 and config.USE_SSL:` block, so on
    # Python 3 it never ran and a missing/invalid SSL_PEM only failed later, inside the server
    # thread. It is a plain USE_SSL check now.
    if config.USE_SSL:
        hint = "openssl req -new -x509 -keyout %s -out %s -days 365 -nodes -subj '/O=%s CA/C=EU'" % (config.SSL_PEM or "server.pem", config.SSL_PEM or "server.pem", NAME)
        if not config.SSL_PEM or not os.path.isfile(config.SSL_PEM):
            sys.exit("[!] HTTPS needs a certificate, and there is none at 'SSL_PEM' ('%s')\n[?] make one with 'sudo maltrail certificate', or: %s" % (config.SSL_PEM, hint))

        # The key Maltrail used to ship in misc/server.pem is public - it sat in a public
        # repository from 2020 and is still in its git history - so TLS with it protects nothing.
        # Anyone who copied it once keeps serving HTTPS that anybody can impersonate or decrypt,
        # and nothing tells them: the padlock looks identical. Refuse instead of pretending.
        if uses_published_key(config.SSL_PEM):
            sys.exit("[!] the certificate 'SSL_PEM' ('%s') is the example that %s once came with. Everybody has its key, so it protects nothing\n[?] make your own with 'sudo maltrail certificate', or: %s" % (config.SSL_PEM, NAME, hint))

        wrong = webconfig.certificate_problem(config.SSL_PEM)
        if wrong:
            sys.exit("[!] the file 'SSL_PEM' ('%s') %s\n[?] make a certificate with 'sudo maltrail certificate', or go back to HTTP with 'sudo maltrail set USE_SSL false'" % (config.SSL_PEM, wrong))

    users = [_.split(':', 3) for _ in (re.sub(r"\s", "", _) for _ in (config.USERS or []))]
    legacy = [_[0] for _ in users if len(_) == 4 and not password.parse(_[1])]
    if legacy:
        print("[!] the password of %s is stored in the old, unsafe way: who reads the settings can log in with it. Set a new one with 'sudo maltrail user password NAME'" % ", ".join("'%s'" % _ for _ in legacy))
    if any(len(_) == 4 and password.is_published(_[1]) for _ in users):
        print("[!] a user still has the password 'changeme!', which everybody knows. It works only on this machine until you change it")
    if httpd.open_viewing() and not _is_loopback(config.HTTP_ADDRESS or "0.0.0.0"):
        print("[!] logins are off: whoever reaches %s:%s sees the dashboard and all events. 'sudo maltrail set USE_LOGIN true' changes that" % (config.HTTP_ADDRESS or "0.0.0.0", config.HTTP_PORT))

    if store.is_settings(config_file):
        httpd.take_back_sessions()
        webconfig.take_back_update()
        try:
            if user_table.from_environment():
                config.USERS = coerce_option("USERS", store.read(config_file).get("USERS"))
            elif not webconfig.has_admin():
                # the only way to the first admin besides `maltrail user add`: whoever reads this output
                print("[i] there is no admin yet. %s:\n\n    %s\n" % ("To change settings in the browser, create one here" if httpd.open_viewing() else "Create one here", user_table.link(user_table.setup_code())), flush=True)     # into a journal or a container's log: now
        except (OSError, ValueError) as ex:     # a full disk, a broken file: viewing must go on
            print("[!] the first admin cannot be created: %s" % ex, flush=True)
            log_error("the first admin cannot be created (%s)" % ex)

    def refresh_reference_data():
        for refresh in (fetch_provenance, update_ipcat, update_geo, update_drop):
            try:
                refresh()
            except (Exception, SystemExit) as ex:   # one unwritable directory must not end the thread
                print("[x] could not update what the dashboard shows about threats (%s: %s)" % (refresh.__name__, ex))

    # What only the dashboard uses - where a trail comes from, countries, Spamhaus DROP - is the server's
    # to keep fresh whoever updates the trails. It used to hang off USE_SERVER_UPDATE_TRAILS, which is off
    # by default: a stock install never cited a source and kept the release's tables for good.
    # The first pass waits a minute, for the update a sensor on this host runs as it starts.
    def reference_timer(delay=REFERENCE_DATA_DELAY):
        def run():
            online = check_connection()
            if online:
                refresh_reference_data()
            reference_timer(config.UPDATE_PERIOD if online else 3600)

        thread = threading.Timer(delay, run)
        thread.daemon = True
        thread.start()

    def update_timer():
        retries = 0
        while retries < CHECK_CONNECTION_MAX_RETRIES and not check_connection():
            sys.stdout.write("[!] no Internet connection, trails cannot be updated (waiting..." if not retries else '.')
            sys.stdout.flush()
            time.sleep(10)
            retries += 1

        if retries:
            print(")")

        try:
            if retries == CHECK_CONNECTION_MAX_RETRIES:
                print("[x] still no Internet connection, going on with the trails from before")
                _ = update_trails(offline=True)
            else:
                _ = update_trails()
                refresh_reference_data()
        except (Exception, SystemExit) as ex:   # it ended this thread, and the trails were never updated again
            print("[x] trail update failed ('%s')" % ex)
            log_error("trail update failed (%s)" % ex)

        thread = threading.Timer(until_next_update(), update_timer)
        thread.daemon = True
        thread.start()

    if config.UDP_ADDRESS and config.UDP_PORT:
        create_log_directory()

        def receive():
            """False when the place cannot be used now. The dashboard, where one puts that right, goes on."""

            try:
                start_logd(address=config.UDP_ADDRESS, port=config.UDP_PORT, join=False)
                return True
            except (OSError, OverflowError) as ex:
                problem = "events of other sensors are NOT received: %s:%s cannot be used (%s). Trying again every %d seconds" % (config.UDP_ADDRESS, config.UDP_PORT, getattr(ex, "strerror", None) or ex, RECEIVER_RETRY_PERIOD)
                log_error(problem, single=True)
                return False

        def keep_trying():      # an address may come up after this server does, a port may get free
            while not receive():
                time.sleep(RECEIVER_RETRY_PERIOD)

        if not receive():
            print("[!] events of other sensors are NOT received: %s:%s cannot be used. Trying again every %d seconds ('maltrail doctor' says more)" % (config.UDP_ADDRESS, config.UDP_PORT, RECEIVER_RETRY_PERIOD), flush=True)
            threading.Thread(target=keep_trying, daemon=True).start()

    # configure the condensed observable store for read-side /meta lookups + prune (the sensor writes it)
    meta.configure(os.path.join(config.LOG_DIR, META_DB_FILENAME), enabled=False)

    if store.is_settings(config_file):
        watch_settings(config_file)

    community.start()
    release.start()
    alert.start()   # sensor liveness always; the event tailer only with ALERT_WEBHOOK_URL

    try:
        if config.USE_SERVER_UPDATE_TRAILS:
            # In the background: run first, it kept the dashboard (and its healthcheck) down for
            # the whole update - every feed on a first boot or after an outage, and up to three
            # 40 s connectivity checks offline. The update re-arms its own timer when it is done.
            thread = threading.Thread(target=update_timer)
            thread.daemon = True
            thread.start()
        else:
            reference_timer()

        start_httpd(address=config.HTTP_ADDRESS, port=config.HTTP_PORT, pem=config.SSL_PEM if config.USE_SSL else None, join=True)
    except KeyboardInterrupt:
        print("\r[x] stopping (Ctrl-C pressed)")

if __name__ == "__main__":
    code = 0

    try:
        main()
    except SystemExit as ex:
        if ex.code:
            if not isinstance(ex.code, int):
                print(get_ex_message(ex))
            code = 1
    # NOTE: this used to be a bare `except IOError`, and IOError is an alias of OSError - so EVERY OSError
    # raised anywhere in main() was reported as "session abruptly terminated", which log_error() writes to
    # the log file and never prints. `server.py --smoke-test` on a tree with a root-owned __pycache__ was
    # the demonstration: PermissionError from py_compile, no output whatsoever, exit 1. A tool that fails
    # silently sends the operator looking in the wrong place. Only a broken pipe is handled quietly, and
    # only because there is nowhere left to print to.
    except OSError as ex:
        if getattr(ex, "errno", None) in (errno.EPIPE, errno.ESHUTDOWN):
            log_error("\n\n[!] session abruptly terminated\n[?] (hint: \"https://stackoverflow.com/a/20997655\")")
            code = 1
        else:
            msg = "\r[!] unhandled exception occurred ('%s')" % ex
            msg += "\n[x] please report the following details at 'https://github.com/stamparm/maltrail/issues':\n---\n'%s'\n---" % traceback.format_exc()
            log_error("\n\n%s" % msg.replace("\r", ""))

            print(msg)
            code = 1
    except Exception:
        msg = "\r[!] unhandled exception occurred ('%s')" % sys.exc_info()[1]
        msg += "\n[x] please report the following details at 'https://github.com/stamparm/maltrail/issues':\n---\n'%s'\n---" % traceback.format_exc()
        log_error("\n\n%s" % msg.replace("\r", ""))

        print(msg)
        code = 1
    finally:
        if not any(_ in sys.argv for _ in ("--version", "-h", "--help")):
            print("\n[*] ending @ %s" % time.strftime("%X /%Y-%m-%d/"))

        alert.keep()

        # os._exit() skips interpreter cleanup, which includes flushing stdout/stderr. When
        # stdout is not a terminal it is block-buffered, so without this every line printed
        # during the run is silently discarded (`server.py --version | cat` printed nothing).
        # _exit() itself is deliberate: a worker parked in a blocking read can hold the stdio
        # lock, and a normal exit() would block forever trying to flush it.
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        except Exception:
            pass

        os._exit(code)
