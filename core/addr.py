#!/usr/bin/env python

"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission
"""

import ipaddress
import re
import socket

from core.compat import is_decimal
from core.compat import xrange

def addr_to_int(value):
    """
    Converts an IPv4 address into its integer representation

    >>> addr_to_int("1.2.3.4")
    16909060
    """

    _ = value.split('.')
    return (int(_[0]) << 24) + (int(_[1]) << 16) + (int(_[2]) << 8) + int(_[3])

# The IPv4 a trail STARTS with, up to an IP/port/path/space boundary: a bare IP, "IP:port", "IP/path",
# "IP (query)". Requiring that boundary is the whole point - `\b` after the fourth octet also matches the dot
# in a digit-leading DOMAIN, so `10.53.154.104.bc.googleusercontent.com` reads as the address 10.53.154.104.
_LEADING_IPV4_REGEX = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})(?:[:/ ]|\Z)")

def leading_ipv4(value):
    """
    The IPv4 address a trail begins with, or None when it does not begin with one.

    Shared by every caller that has to decide "is this trail an address, or a name that happens to start with
    digits" - the geolocation decision tree and the updater's bogon/CDN filter. They asked the same question
    with different regexes, and the updater's `\\b` boundary silently deleted reverse-DNS style trails whose
    leading quad fell in a bogon or CDN range.

    >>> leading_ipv4("1.2.3.4")
    '1.2.3.4'
    >>> leading_ipv4("1.2.3.4:8080")
    '1.2.3.4'
    >>> leading_ipv4("1.2.3.4/gate.php")
    '1.2.3.4'
    >>> leading_ipv4("1.2.3.4 (evil.com)")
    '1.2.3.4'
    >>> leading_ipv4("10.53.154.104.bc.googleusercontent.com") is None
    True
    >>> leading_ipv4("evil.com") is None
    True
    """

    if not value or not value[:1].isdigit():
        return None

    match = _LEADING_IPV4_REGEX.match(value)
    return match.group(1) if match else None

def int_to_addr(value):
    """
    Converts an integer into its IPv4 address representation

    >>> int_to_addr(16909060)
    '1.2.3.4'
    """

    return '.'.join(str(value >> n & 0xff) for n in (24, 16, 8, 0))

def addr_in(address, network):
    """
    Whether `address` is in `network`, which is a network or one address, of IPv4 or IPv6

    >>> addr_in("10.9.1.7", "10.9.1.0/24"), addr_in("::1", "0:0::1"), addr_in("10.9.1.7", "::/0"), addr_in("10.9.1.7", "nonsense")
    (True, True, False, False)
    """

    try:
        return ipaddress.ip_address(address.split('%')[0]) in ipaddress.ip_network(network, strict=False)
    except ValueError:
        return False

def make_mask(bits):
    """
    Returns the integer netmask for a given number of network bits

    >>> int_to_addr(make_mask(24))
    '255.255.255.0'
    >>> int_to_addr(make_mask(32))
    '255.255.255.255'
    """

    return 0xffffffff ^ (1 << 32 - bits) - 1

def compress_ipv6(address):
    r"""
    Compresses a fully expanded IPv6 address (collapsing the longest zero-run to '::')

    >>> compress_ipv6("0000:0000:0000:0000:0000:0000:0000:0001")
    '::1'
    """

    zeros = re.findall("(?:0000:)+", address)
    if zeros:
        address = address.replace(sorted(zeros, key=lambda _: len(_))[-1], ":", 1)
        address = re.sub(r"(\A|:)0+(\w)", r"\g<1>\g<2>", address)
        if address.startswith(':') and not address.startswith('::'):
            address = ":%s" % address  # NOTE: a zero-run at the start collapses to a single leading ':' (e.g. ':1', ':1234:...'); prefix it to form a valid '::...' (also covers loopback ':1' -> '::1')
    return address

# Note: socket.inet_ntop not available everywhere (Reference: https://docs.python.org/2/library/socket.html#socket.inet_ntop)
def inet_ntoa6(packed_ip):
    r"""
    Converts a packed (16-byte) IPv6 address into its compressed string form

    >>> inet_ntoa6(b'\x00' * 15 + b'\x01')
    '::1'
    """

    _ = packed_ip.hex() if hasattr(packed_ip, "hex") else packed_ip.encode("hex")
    return compress_ipv6(':'.join(_[i:i + 4] for i in xrange(0, len(_), 4)))

def expand_range(value):
    r"""
    Expands a CIDR ('192.168.1.0/30') or dash range ('10.0.0.1-10.0.0.3') into a list of addresses.
    Oversized ranges (> 65536 addresses) are refused (returning []) to bound memory usage.

    >>> expand_range("192.168.1.0/30")
    ['192.168.1.0', '192.168.1.1', '192.168.1.2', '192.168.1.3']
    >>> expand_range("10.0.0.1-10.0.0.3")
    ['10.0.0.1', '10.0.0.2', '10.0.0.3']
    >>> expand_range("1.0.0.0-200.0.0.0")
    []
    >>> expand_range("10.0.0.0/8")
    []
    >>> expand_range("evil.com")
    ['evil.com']
    >>> expand_range("my-host.com")
    ['my-host.com']
    >>> expand_range("10.0.0.1-10.0.0.2-10.0.0.3")
    ['10.0.0.1-10.0.0.2-10.0.0.3']
    """

    retval = []
    value = value.strip()

    match = re.match(r"(\d+\.\d+\.\d+\.\d+)/(\d+)", value)
    if match:
        prefix, mask = match.groups()
        mask = int(mask)
        if mask > 32:
            return retval

        start_int = addr_to_int(prefix) & make_mask(mask)
        end_int = start_int | ((1 << 32 - mask) - 1)
        if 0 <= end_int - start_int <= 65536:
            address = start_int
            while start_int <= address <= end_int:
                retval.append(int_to_addr(address))
                address += 1

    elif '-' in value:
        # Only a clean two-endpoint IPv4 range expands. Anything else with a '-' (a hostname like
        # "my-host.com", a malformed multi-dash value) is kept as a literal instead of crashing
        # addr_to_int()/the tuple-unpack - which previously aborted config (IP_ALIASES) parsing entirely.
        parts = [_.strip() for _ in value.split('-')]
        if len(parts) == 2 and all(re.match(r"\A\d+\.\d+\.\d+\.\d+\Z", _) for _ in parts):
            start_int, end_int = addr_to_int(parts[0]), addr_to_int(parts[1])
            if 0 <= end_int - start_int <= 65536:
                current = start_int
                while start_int <= current <= end_int:
                    retval.append(int_to_addr(current))
                    current += 1
        else:
            retval.append(value)

    else:
        retval.append(value)

    return retval

_IPV6_TRAIL_REGEX = re.compile(r"\A(\[)?([0-9A-Fa-f:.]+)(?(1)\]:(\d{1,5}))\Z")

def canonical_ip_trail(trail):
    r"""
    An IPv6 (or [IPv6]:port) trail in the text the sensor renders for that address, whatever the
    spelling it arrived in; anything else unchanged. Trails are matched against the address as
    rendered from the packet, so '201:b479:...' or '2001:db8:0:0:0:0:0:1' could never match
    before: the renderer writes '0201:b479:...' and '2001:db8::1'. Not RFC 5952, deliberately -
    it is the form events and existing trails already use.

    >>> canonical_ip_trail("[201:b479:2771:8df4:b5eb:d007:63b0:2838]:8080")
    '[0201:b479:2771:8df4:b5eb:d007:63b0:2838]:8080'
    >>> canonical_ip_trail("2001:DB8:0:0:0:0:0:1")
    '2001:db8::1'
    >>> canonical_ip_trail("evil.com")
    'evil.com'
    """

    match = _IPV6_TRAIL_REGEX.search(trail) if ':' in trail else None
    if not match or match.group(2).count(':') < 2:
        return trail

    try:
        rendered = inet_ntoa6(socket.inet_pton(socket.AF_INET6, match.group(2)))
    except (socket.error, ValueError, AttributeError):  # not an address, or no inet_pton on this platform
        return trail

    if match.group(1):
        port = int(match.group(3))
        return addr_port(rendered, port) if port <= 0xffff else trail

    return rendered

def addr_port(addr, port):
    """
    Formats an address:port pair, bracketing IPv6 literals

    >>> addr_port("1.2.3.4", 80)
    '1.2.3.4:80'
    >>> addr_port("dead::beef", 53)
    '[dead::beef]:53'
    """

    if ':' in addr and '.' not in addr:
        retval = "[%s]:%s" % (addr.strip("[]"), port)
    else:
        retval = "%s:%s" % (addr, port)

    return retval

def parse_host_port(value):
    """
    Splits a 'host:port' endpoint into (host, port), where port is an int (or None if absent).
    Handles IPv6 literals - bracketed ('[::1]:514') or bare with a trailing port ('fe80::1:514').

    >>> parse_host_port("1.2.3.4:8080")
    ('1.2.3.4', 8080)
    >>> parse_host_port("[fe80::1]:514")
    ('fe80::1', 514)
    >>> parse_host_port("example.com:53")
    ('example.com', 53)
    >>> parse_host_port("example.com")
    ('example.com', None)
    """

    value = (value or "").strip()

    if value.startswith('[') and ']' in value:    # bracketed IPv6: [host] or [host]:port
        host, _, rest = value[1:].partition(']')
        port = rest[1:] if rest.startswith(':') else ""
    elif value.count(':') == 1:                    # host:port (IPv4 / hostname)
        host, _, port = value.partition(':')
    elif value.count(':') > 1:                     # bare IPv6 with a trailing :port
        host, _, port = value.rpartition(':')
    else:                                          # host only, no port
        host, port = value, ""

    # NOTE: not port.isdigit(), which is true for 128 characters int() rejects - a typo'd
    # 'LOG_SERVER host:514\xb2' raised ValueError here instead of reporting a bad port.
    return host, (int(port) if is_decimal(port) else None)

def resolve_address(host, port):
    """
    Resolves (host, port) into a numeric sockaddr tuple suitable for sendto()/bind(), IPv4/IPv6-safe
    (numeric only - no DNS). Returns a 2-tuple for IPv4, a 4-tuple for IPv6.
    """

    _AI_NUMERICSERV = getattr(socket, "AI_NUMERICSERV", 0)
    flags = socket.AI_NUMERICHOST | _AI_NUMERICSERV
    return socket.getaddrinfo(host, int(port) if is_decimal(port or "") else 0, 0, 0, 0, flags)[0][4]
