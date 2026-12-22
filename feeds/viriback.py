#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission
"""

import re
import time

from core.common import retrieve_content

__url__ = "http://tracker.viriback.com/dump.php"
__check__ = "Family,URL,IP,FirstSeen"
__info__ = "malware"
__reference__ = "viriback.com"
# The dump goes back to 2019, and a panel that old is somebody else's address by now.
MAX_AGE = 2 * 365 * 86400

def fetch():
    retval = {}
    content = retrieve_content(__url__)

    if __check__ in content:
        for line in content.split('\n'):
            line = line.strip()
            if not line or line.startswith(__check__):
                continue
            if "://" in line:
                parts = line.lower().split(',')
                try:
                    if time.time() - time.mktime(time.strptime(parts[-1], "%d-%m-%Y")) > MAX_AGE:
                        continue
                except (ValueError, OverflowError):
                    pass
                trail = parts[1].split("://")[-1].split('?')[0].split('#')[0]
                trail = re.sub("/[^/]+$", "", trail)
                trail = re.sub(r"/(web)?panel.*", "", trail)
                if re.search(r"\A\d[\d.]*\d\Z", trail):
                    trail = "%s/" % trail
                trail = trail.replace(".xsph.ru.xsph.ru", ".xsph.ru")
                retval[trail] = ("%s (malware)" % parts[0], __reference__)

    return retval
