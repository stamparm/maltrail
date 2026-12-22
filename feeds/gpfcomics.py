#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission
"""

from core.addr import expand_range
from core.common import retrieve_content

__url__ = "https://iplists.firehol.org/files/gpf_comics.ipset"
__check__ = "comics"
__info__ = "known attacker"
__reference__ = "gpf-comics.com"

def fetch():
    retval = {}
    content = retrieve_content(__url__)

    if __check__ in content:
        for line in content.split('\n'):
            line = line.strip()
            if not line or line.startswith('#') or '.' not in line:
                continue
            for address in expand_range(line):      # the list writes neighbours as one network
                retval[address] = (__info__, __reference__)

    return retval
