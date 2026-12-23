#!/usr/bin/env python3
# coding: utf-8
"""Trail update entry point for the Rust sensor.

This is deliberately a thin wrapper around Maltrail's OWN updater
(`core.update.update_trails`) rather than a reimplementation: there is exactly one trail-update
mechanism in this repository, and the server and the sensor both use it. The sensor invokes this
script at startup and on every `UPDATE_PERIOD`.

    python3 sensor/tools/update_trails.py -c maltrail.conf [--offline]

`--offline` rebuilds `TRAILS_FILE` from the CACHED static aggregate and the custom trails,
without touching the
network (note that it still *refreshes* the file).
Without it, the feeds are pulled first, falling back to offline mode when there is no
connectivity, and `ipcat` is refreshed too.

Exit status: 0 on success, 1 on failure (the sensor keeps running with whatever trails it has).
"""

import argparse
import os
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
sys.path.insert(0, ROOT)
sys.dont_write_bytecode = True


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-c", dest="config_file", required=True, help="Maltrail configuration file")
    parser.add_argument("--offline", action="store_true", help="do not use the network (static/custom only)")
    parser.add_argument("--force", action="store_true", help="also when TRAILS_FILE is younger than UPDATE_PERIOD (it is damaged)")
    options = parser.parse_args()

    from core import store
    from core.settings import config, read_config
    # A sensor may run as root (macOS and the BSDs), what it keeps in the state folder is the service
    # user's. From the start again, so that HOME is the one the service has too.
    if os.path.abspath(options.config_file) == store.settings_path() and store.drop_privileges():
        os.execv(sys.executable, [sys.executable] + sys.argv)  # nosec B606
    read_config(options.config_file)
    config.offline = options.offline

    from core.common import check_connection
    from core.settings import CHECK_CONNECTION_MAX_RETRIES
    from core.update import update_ipcat, update_trails

    offline = options.offline
    if not offline:
        retries = 0
        while retries < CHECK_CONNECTION_MAX_RETRIES and not check_connection():
            sys.stdout.write("[!] can't update because of lack of Internet connection (waiting..."
                             if not retries else '.')
            sys.stdout.flush()
            time.sleep(10)
            retries += 1
        if retries:
            print(")")
        if retries == CHECK_CONNECTION_MAX_RETRIES:
            print("[x] going to continue without online update")
            offline = True

    try:
        if options.force and os.path.isfile(config.TRAILS_FILE + ".etag"):
            os.remove(config.TRAILS_FILE + ".etag")     # or UPDATE_SERVER answers "you have it already"
        if offline:
            update_trails(force=options.force, offline=True)
        else:
            update_trails(force=options.force)
            update_ipcat()
    except KeyboardInterrupt:
        print("[x] trail update interrupted")
        return 1
    except Exception as ex:
        print("[!] trail update failed (%s)" % ex)
        return 1

    import core.update
    if core.update.last_refusal:
        # The trail set was not refreshed (the old file was kept, or rebuilt around a static cache
        # that could not be refreshed): report the failure so the sensor says so.
        print("[!] trail update failed: %s" % core.update.last_refusal)
        return 1

    trails_file = config.TRAILS_FILE
    if not os.path.isfile(trails_file):
        print("[!] trail update produced no '%s'" % trails_file)
        return 1
    print("[i] trails stored to '%s'" % trails_file)
    return 0


if __name__ == "__main__":
    sys.exit(main())
