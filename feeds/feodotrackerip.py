#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission
"""

import time

from core.common import retrieve_content

# The 'ipblocklist_recommended.txt' this used to read now returns a header and nothing else, so
# the feed had been contributing zero indicators. The CSV is the one Feodo Tracker still fills.
__url__ = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"
__check__ = "dst_ip"
__reference__ = "abuse.ch"

# Only currently-online C2s. The CSV also carries offline history, and an address that stopped
# serving a botnet years ago has usually been reassigned to something innocent since - listing
# those trades a dead detection for a live false positive. "online" is only as good as the day it was
# checked: the list stopped in March 2026 with an Amazon address still "online" in it.
MAX_AGE = 30 * 86400
def fetch():
    retval = {}
    content = retrieve_content(__url__)

    if __check__ in content:
        for line in content.split('\n'):
            line = line.strip()
            if not line or line.startswith('#'):
                continue

            parts = [_.strip().strip('"') for _ in line.split(',')]
            if len(parts) < 6 or parts[1] == "dst_ip":
                continue

            ip, status, malware = parts[1], parts[3].lower(), parts[5].lower()
            if status != "online" or not ip:
                continue
            try:
                if time.time() - time.mktime(time.strptime(parts[4], "%Y-%m-%d")) > MAX_AGE:
                    continue
            except (ValueError, OverflowError):
                pass

            retval[ip] = ("%s (malware)" % (malware or "feodo"), __reference__)

    return retval
