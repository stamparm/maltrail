# Sensor behaviour

What the sensor reads and writes, what it detects, the design decisions behind both, and the
limitations worth knowing. How it is built is in [`ARCHITECTURE.md`](ARCHITECTURE.md); how to run
it is in [`INSTALL.md`](INSTALL.md).

Every detection below is pinned by a test: `tests/detection.rs` asserts on real log lines, and
each case of the replay corpus (`tests/corpus/`, one pcap per case plus `manifest.json`) declares
the events it must produce, which `tests/replay.rs` checks on every run.

---

## 1. Inputs and outputs

The sensor shares its files with the Maltrail server, so the formats below are a contract with
`core/` and `server.py`, not an internal detail.

### Configuration

* The settings come from `settings.json` in the state directory (`MALTRAIL_STATE_DIR`, `/var/lib/maltrail`,
  or `~/.maltrail`). It holds only what differs from the defaults, as the same text a `maltrail.conf` would.
  When it changes, the sensor tries the new settings with `-T` in another process and starts over with
  them. If they do not pass, it goes on with the old ones and writes why to `error.log` and to `refused.sensor`
  beside the settings, where the dashboard shows it.
* A `settings.json` that cannot be read does not stop the sensor. It takes the newest good copy from
  `settings.history`, as the server does, and says so at the start, in `error.log` and in `-T`.
* A file given with `-c` is used as it is. A `maltrail.conf` is parsed by the same rules as the server's
  `core/settings.py:read_config()`: comments are stripped before quotes are handled, indented
  lines form array blocks, digit strings become integers, `$VAR` expands from the settings
  globals and then the environment, `_DIR` values resolve against the repository root, and
  `MALTRAIL_<NAME>` environment variables override the file.
* Names starting with `USE_`, `SET_`, `CHECK_`, `ENABLE_`, `SHOW_` or `DISABLE_` are parsed as
  booleans. Any other boolean option (`REPAIR_TRUNCATED_TRAILS`, `TRAIL_STORE_CACHE`,
  `ALLOW_EMPTY_TRAILS`, ...) is read from its text, `true`/`false`/`yes`/`no`/`on`/`off`/`1`/`0`.
* `CAPTURE_BUFFER_SIZE` accepts bytes, `kB`/`MB`/`GB`, or `%` of physical memory. When it is
  absent, the old `CAPTURE_BUFFER` seeds it; the ring defaults to 10% of RAM within 64-256 MB.
* `-T` validates all of this, plus the trails, whitelist, log directory, capture filter and
  privileges, and reports every value out of range or not a number, with what is used instead.
* `-T` also tries the detection. Up to 24 listed names and addresses go through the capture filter, the
  whitelist, the ignore rules and the detector, and it names the setting that swallows them. Only when
  neither a name nor an address can be found does it fail. Everything else that makes the sensor see less is
  marked `[x]` and does not keep it from starting, because less detection is better than none.

### Trails

* `TRAILS_FILE` is the `trail,info,reference` CSV the server's updater writes, read with Python
  `csv` quoting rules. Whitelisted trails are dropped at load, `(info, reference)` pairs are
  interned, and rows without exactly three fields are skipped and counted as malformed.
* The sensor refreshes `TRAILS_FILE` itself, before the first load and every `UPDATE_PERIOD`, by
  running `core/update.py` through `tools/update_trails.py`: there is one trail-update mechanism
  in the repository. `DISABLE_TRAIL_UPDATES true` hands the file to the server or a cron job, and
  the sensor then warns when it is older than `UPDATE_PERIOD`.
* A file refreshed by anyone is picked up within a second (an mtime poll) and swapped in
  atomically. A reload that would lose more than half the trails (`TRAIL_RELOAD_MIN_RATIO`) is
  rejected and the current set is kept, because a truncated file is far likelier than a real
  collapse. The same holds at the start: the last good set is used from the store, `-T` says `[x]`, and
  the updater builds the file anew at once. To accept a smaller set, lower `TRAIL_RELOAD_MIN_RATIO`.
  An empty trail set refuses to start unless `ALLOW_EMPTY_TRAILS` says otherwise.
* The built tables are kept in `<TRAILS_FILE>.store` and mapped on the next start, `-T` or
  reload, but only when the CSV's size, mtime and content, the whitelist and the sensor version
  all match (`TRAIL_STORE_CACHE`; see [`ARCHITECTURE.md`](ARCHITECTURE.md#reload)).
* Wildcard trails: `(static)` trails matching `[\].][*+]|\[[a-z0-9_.\-]+\]` that contain regex
  metacharacters form one alternation, in CSV order, capped at 100 groups. A pattern that needs
  look-around or back-references puts the whole alternation on a backtracking engine with a
  backtrack limit, so a pathological pattern returns "no match" instead of hanging.

### Event log

* One line per event: `"<localtime>" <sensor> <src_ip> <src_port> <dst_ip> <dst_port> <proto>
  <type> <trail> <info> <reference>`. Values are quoted the server's way (CR/LF flattened, then
  space/quote quoting with doubled quotes), and an empty value or a zero port is written as `-`.
* Timestamps use `localtime_r`, so they follow the same `TZ` and tzdata as the server.
* Daily `LOG_DIR/YYYY-MM-DD.log` files, created 0644, one `write(2)` per event; `O_APPEND` writes
  of this size are atomic, so workers sharing a file never interleave inside a line.
* `LOG_SERVER` receives `"<sec> <event line>"` over UDP; `SYSLOG_SERVER` receives CEF, with the
  severity from `REMOTE_SEVERITY_REGEX`; `LOGSTASH_SERVER` receives JSON.
* Events whose info matches `CONDENSE_ON_INFO_KEYWORDS` are condensed per `(src_ip, trail)` and
  flushed every `CONDENSED_EVENTS_FLUSH_PERIOD`, with the varying fields joined into sorted,
  comma-separated lists.
* `IGNORE_EVENTS` rules and `IGNORE_EVENTS_REGEX` (matched against a Python-style `repr()` of the
  event) drop events before they are written. An invalid regex warns once and is disabled, rather
  than dropping every event.
* An event raised by an HTTP request waits up to 2 seconds for the server's answer on that connection,
  and its trail then ends with the status code: `"192.168.0.200(/dd.php) (HTTP 404)"`. It is what
  the server said, not whether the attack worked - many servers answer 200 to anything. Without an
  answer (TLS after a redirect, a lost packet) the event is written unchanged when the wait ends. The
  waiting requests are shared by all capture workers, so a response on another worker still counts.
* An outbound hit says what came of it, the same way. A SYN to a listed address waits up to 3 seconds:
  `66.66.66.66 (connected)`, `(refused)` or `(no answer)`. Once connected, it waits up to 2 seconds more for
  the server name in the client's TLS greeting: `66.66.66.66:443 (connected, asked for pubsub.example.tv)`.
  The client says that name itself, so it helps to judge a hit and never changes its severity. A listed name's DNS query (UDP) waits up to 3
  seconds for the answer - `(NXDOMAIN)`, `(SERVFAIL)`, `(sinkholed 6.6.6.6)` - and, given addresses, up
  to 10 more for the client to reach one: `evil.com (connected 93.184.216.34:443)` or
  `(resolved 93.184.216.34, no connection)`. A mirror port often shows a Wi-Fi device asking the DNS server and none of
  its connections. `no connection` is only said of a client that a server on the internet was seen answering while a
  lookup waited, any other one gets `(resolved 93.184.216.34)`. Facts, never a severity; the threat stays one threat.
  Condensed events are written without them. A sensor that stops in the middle of a wait writes the event
  without a verdict.
* The first answer of each kind a threat gets in a day (UTC) is always written, also when the event itself
  is over the throttle's budget: nine SYNs nobody answered and a tenth that connected end with a
  `(connected)` line, a scan answered 404 all along with the one `(HTTP 200)`. The summary has
  the other events, and ends with ` (HTTP 404)` when all of them were seen to get that status.
* `LOG_DIR/error.log` records problems, each distinct message once. An event log that could not be written
  for a while is told with the number of events it cost, once it works again.
* The heartbeat ends with `unwritten=`, `workers=<alive>/<total>`, `trails=`, `trails_age=` (seconds) and
  `devices=` (devices of this network seen in a day, left out while there are none). A
  sensor that runs but writes nothing, sees nothing or has old trails is so known to the server.

### Condensed observable store

`USE_CONDENSED_STORAGE` (on by default) writes `LOG_DIR/meta.sqlite`, one cumulative row per
domain or address with `first_seen`, `last_seen`, `count`, `days` (distinct UTC days seen) and
`peer` (a local host on the other side), plus `dns_pairs`, the name-to-address answers seen
(local passive DNS), and `contacts`, every local host that used a name or opened a TCP connection to
an address, with its first and last time ("Devices that contacted it" in the dashboard, `maltrail who`). Names come from DNS questions and also from SNI, HTTP `Host` and proxy
requests, so a client using DoH still leaves its names here. The server's `/meta` novelty and
retro-hunt views read it through `core/meta.py`. The file is that module's format exactly: the
same schema (`WITHOUT ROWID`, `meta_info.schema_version = 2`, a v1 store is upgraded in place on
the first write), addresses as 4/16-byte BLOBs and
domains as TEXT, the same min/max/count merge, a rollback journal rather than WAL, and mode 0644
so a non-root server can read a store the sensor wrote as root. Junk addresses are filtered, each
window is capped at `CONDENSED_MAX_WINDOW_KEYS`, and the file is pruned to `META_MAX_ROWS` by
score on the trail-update cycle. Workers hand their window to one writer thread, so a slow disk
never stalls capture, and the prune runs on that thread too, so it never competes with a window
for the lock. A window is flushed every `CONDENSED_FLUSH_PERIOD` (5 min) by appending it
to `observables_delta`, and to the `_delta` table beside each of the others. They are folded into the main ones when they pass 500k rows and on each
prune (not at shutdown, where a slow disk outlasts the stop), and the server's lookup combines the two.
A fold gets a 64 MB page cache, so it holds readers off only while it commits: a day's fold on a
Raspberry Pi's USB stick took 45 s with the default cache, and 18 s with this. A shutdown interrupts
a fold in progress, which is rolled back and redone at the next prune. No `VACUUM`: freed pages are
reused, so the file stays bounded. When the store cannot be read (locked, or a journal left by a
killed writer), `/meta` says so instead of answering "never seen". Upserting each window
straight into `observables` rewrote every page a changed row sat on: ~2.8 MB to store ~9 KB of
rows on a 362k-row store, and ~2x the file per flush at the 2M-row cap.

### Console and command line

* `--console` prints events in the server's colour scheme, only when stdout is a terminal;
  `NO_COLOR` disables colour.
* Options: `-c`, `-r` (comma-separated and repeatable), `-q`, `--console`, `--offline`,
  `--debug`, `-T`, `--verify-trail-store`, `--timestamps pcap|wallclock`, `--version`, `-h`.

---

## 2. Detections

| detection | what triggers it |
| --- | --- |
| IP and IP:port trails on TCP | the SYN of a connection to or from a listed address (ECN-setup SYNs included: ECE/CWR are ignored); `IPORT` when the `address:port` key matched. To a listed host, `attacker` listings are not reported (noise the host provoked); from one, `malware` listings are not (backscatter); `parking site` only on ports 80/443 |
| IP and IP:port trails on UDP, IP trails on other protocols | the same two-sided rule for UDP, on port 53 when the datagram is no DNS question that is looked up (a PTR question, `foo.local`, not DNS at all), where an answer to a peer that spoke first is not our host reaching out, and what a listed peer answers to our own datagram is no second event; echo requests only for ICMP, and from a listed address `malware` listings are not reported there either |
| Domain trails | DNS queries over UDP and TCP (every type but PTR; the A and AAAA questions of one dual-stack lookup are one event), HTTP `Host` (header names in any case; when the server's address is listed too, the graver of the two is the event), TLS and QUIC SNI (QUIC v1, v2 and drafts 29 to 32): exact names, parent domains (`(sub).listed.example`), `.onion` gateways, wildcard trails; infrastructure names under a suspicious parent and the bare domain of a dynamic-DNS provider are skipped |
| DNS answers | a listed name behind a CNAME, SVCB or HTTPS record; sinkhole and parking addresses among all A and AAAA records, reported with the client as the source. A listed malware address in an answer is no event of its own: the connection to it is |
| URL, path and host trails | the full candidate list from the request line, including the POST body |
| HTTP heuristics | SQL/XML/PHP/LDAP/XSS/XXE/SSTI injection, data leakage, config-file access, remote code execution, directory traversal, web scanners, DNS changers, direct-download extensions, suspicious paths, missing `Host`, proxy probes, IoT-malware downloads from a bare IP |
| HTTP responses | sinkhole banners, seized-domain `<title>`s, suspicious content types, all reported with the client as the source |
| User agents | `data/ua.txt` patterns, minus `WHITELIST_UA_REGEX` |
| TLS fingerprints | SHA-1 of the server certificate, JA3 and JA4 of the ClientHello, against trail keys of those shapes (`CHECK_TLS_FINGERPRINTS`) |
| `port_scanning` | SYN and the NULL/FIN/XMAS stealth flags to many ports of one host within `SCAN_WINDOW`. From the own network to the internet only when a port below 1024 is among them, as torrent clients dial many high ports of one address |
| `udp_scanning` | UDP to many ports of one host |
| `infection` | one local source reaching one of `POTENTIAL_INFECTION_PORTS` on many hosts, or one of `SWEEP_PORTS` (telnet, SSH, Android debugging, router administration) on many hosts of the internet, as a hacked camera or router does |
| `web_scanning` | many distinct paths (without their queries) from one source, except internal-to-internal |
| `dns_exhaustion` | many subdomains of one domain in a minute |
| `dns_tunneling` | sustained high-entropy queries to one zone that is not a known reputation or DNSBL service |
| excessive NXDOMAIN | many NXDOMAIN answers for one domain within an hour |
| `idn_homograph` | an `xn--` name whose Cyrillic, Greek or Armenian lookalike letters spell a whitelisted domain it is not |
| `beaconing` | TCP SYNs from one source to one public destination port at timer-like intervals for four hours or longer (in a capture file: nine connections are enough). An implant does that all day, a page that reloads itself does not. The trail names what the source resolved or sent as SNI for that address, e.g. `203.0.113.7:443 (cdn.example.com)`. Not for a whitelisted name, nor for a source with timers to eight or more destinations on ports from 1024 up (a BitTorrent client) Network memory adds whether other devices go to the same address: `(only this device, since 2026-12-26)` or `(also 3 other devices)`. A name that does not exist and is asked for with the same rhythm is reported too, with type `DNS`: malware whose server is gone. It is told again after a day, if it still goes on |
| `random_domains` | a device of the own network that asks for ten or more domains within an hour that do not exist, at least half of them random letters: malware that makes up the name of its server (DGA). A DNS server that asks for others is not reported |
| `infected_device` | two different signs from one device within 24 hours: contact with listed malware, beaconing (not when other devices go to the same address), a sweep, an exploit sent to the internet, a tunnel, failed names. At least one of them has to be a connection, and they have to go to different addresses. Rated high. The event has the signs in its trail |
| `icmp_tunneling` | echo requests to a public address carrying ever-changing payloads unlike any ping tool's |

Heuristics are switched off as a group with `USE_HEURISTICS false`, or by name with
`DISABLED_HEURISTICS` (the names in the table). Every heuristic finding is rated `suspicious` with
a `(heuristic)` reference, never `malware`. The state behind them is bounded
(`HEURISTIC_MAX_KEYS`, 50,000 keys); a full map refuses new keys and counts them in
`maltrail_state_saturations_total`, and exact trail matching is unaffected.

---

## 3. Design decisions

1. **Offline replay uses the pcap timestamps.** Replaying a capture behaves as capturing it did:
   scan windows, burst suppression, throttling and hourly resets run on the recorded clock.
   `--timestamps wallclock` stamps each packet with the time it is processed instead.
2. **Threads, not processes.** One thread per capture handle does capture and detection with no
   shared mutable state, so there is no ring buffer, no packet copy and no IPC.
3. **One capture worker by default.** `CAPTURE_WORKERS` (formerly `CAPTURE_FANOUT`) scales out
   on request; `auto` uses the CPU count. It is not derived from `PROCESS_COUNT`.
4. **Multi-worker capture keeps a source on one worker.** The scan heuristics count per source,
   and a scan is many flows: flow-hashed fanout (`CAPTURE_FANOUT_MODE hash`) kept 91% of the
   single-worker heuristic alerts at 2 workers, 87% at 4 and 66% at 8. `source`, the default above
   one worker, hashes the source address with a classic-BPF fanout program (no `bpf()` syscall, no
   extra privileges) and keeps 100% at 2, 4 and 8 (`tests/multi_worker_parity.rs`). Exact trail
   matching is identical at every worker count. Needs Linux 4.5+.
5. **Fanout is all or nothing.** N independent sockets would deliver every packet N times, so
   the sensor never opens them. If the kernel refuses the fanout group for the device, it runs
   one worker and says so; if a socket fails after others have joined the group, it exits.
6. **A UDP datagram to a listed address is reported.** Suppression depends on which side matched,
   as on TCP: `attacker` listings are dropped on the destination side, `malware` on the source
   side. A datagram to a listed host is the detection worth having; one from it is usually
   backscatter. An answer to a datagram the listed host sent first (a BitTorrent node answering a
   botted router's DHT query) is matched only on the datagram that came in. For a `malware` listing
   that holds for two to four minutes after the peer's last datagram; what our host sends it later is reported.
7. **Malware goes out.** A `malware` listing found in what an outside client sends one of our
   servers - URL or path, `Host`, SNI, JA3/JA4, a question to our DNS server - is not reported: it is a scanner or a bot, not an
   infection here. "Ours" is private address space (IPv6: `fc00::/7`, `fe80::/10`), an address of the
   sensor's own machine, or the learned local prefix (the busiest IPv4 /16 and IPv6 /48 among the
   sources). When only one end is private or the machine's own, that end is ours and the prefix is not
   asked. A quiet public server watched from a mirror port can still be mistaken for its visitor. Attacks on the
   server found by heuristics (traversal, an IoT dropper in the URL) are reported.
8. **Burst suppression compares the payload too.** A byte-for-byte repeat of a datagram within a
   second is skipped, but two different DNS queries on one socket are both examined: a stub
   resolver walking its `search` list, a retry or a forwarder all reuse the socket, and the
   second name would otherwise never be looked at.
9. **An exact trail beats its whitelisted parent.** A trail that names a more specific host than
   the closest whitelisted ancestor fires (3,082 shipped trails sit under platform domains such as
   cloudfront.net and amazonaws.com and could never fire otherwise). On a tie, or an exact
   whitelist entry, the whitelist wins; wildcard trails and all heuristics stay suppressed under
   any whitelisted ancestor. A URL trail that names the site is reported also when the address of its
   server is whitelisted, as those of GitHub and the CDNs are.
10. **Truncated wildcard trails are repaired.** Feeds ship patterns cut off mid-alternation. The
   repair keeps every complete alternative and drops the dangling fragment, since keeping it
   would leave a one-character alternative that matches far more than the feed meant. Reported at
   startup; `REPAIR_TRUNCATED_TRAILS false` drops such patterns instead.
11. **Event-log throttling summarizes instead of discarding** (`EVENT_THROTTLE_MODE`). The first
    `EVENT_THROTTLE_BURST` (3) events per `(ip, trail)` per `EVENT_THROTTLE_WINDOW` (60 s) are
    written at once; the rest are held and written as one line when the window closes, with the
    varying fields comma-joined in place. A reader takes the longest list for the number of events;
    `(+N more)` behind the info adds the ones no list shows (repeats from one port, a very long flood).
    Windows also close at the full hour, and the line has the time of its last event.
    `legacy` reproduces the server's `core/log.py` suppression (two events per
    `sec // PROCESS_COUNT` bucket, the rest discarded); `off` writes everything.
12. **Deterministic output.** Bundled NXDOMAIN names are sorted, scan events report their first
    observed detail, and a condensed record with mixed field types is still written.
13. **No root.** The sensor checks for `CAP_NET_RAW` (granted by `setcap`, an ambient set or
    root), skips the check for `-r`, and prints the exact `setcap` command when it is missing.
    `DISABLE_CHECK_SUDO` skips it entirely.
14. **Stacked VLAN tags are followed** (`0x8100`, `0x88a8`, `0x9100`, up to 4), so QinQ links at a
    carrier or datacentre edge are not invisible. So are **MPLS** label stacks (`0x8847`, `0x8848`,
    up to 8 labels) over IPv4/IPv6, or over an Ethernet pseudowire with or without its control
    word.
15. **IPv6 extension headers are walked to the transport header** (Hop-by-Hop, Routing,
    Fragment, AH, Destination Options, Mobility, HIP, Shim6; up to 8; ESP ends the walk).
    Otherwise eight bytes would hide a packet's ports, DNS name, HTTP host and SNI.
16. **Tunnels are decapsulated** - VXLAN (4789 and 8472), GENEVE, GRE (including MPLS over GRE),
    ERSPAN I/II/III (type III with its optional platform sub-header), IP-in-IP and GTP-U (2152, the
    user plane of a mobile core, extension headers such as 5G's PDU Session Container walked), up to 3 deep.
    The outer header is still matched, and the inner packet is processed in its own right: on an
    overlay SPAN feed every host worth watching is inside the tunnel.
    `maltrail_packets_decapsulated_total` counts what was unwrapped. The shipped `CAPTURE_FILTER`
    passes these, PPPoE, MPLS and VLAN/QinQ-tagged frames and IPv6 with extension headers whole, since a
    BPF filter cannot see inside them (`tests/capture_filter.rs`).
17. **Split handshakes are reassembled.** A post-quantum ClientHello is about 2 KB, so the SNI is
    often in the second TCP segment, and every QUIC ClientHello now spans two Initials. Up to 64
    handshakes of 4 KB per worker are reassembled (stale after 3 s), and JA3/JA4 are computed
    over the whole hello. A hello cut into several TLS records, or with a first segment of 1 to 5 bytes, is put
    together as well. TLS SNI is read over IPv6 too. The shipped `CAPTURE_FILTER` passes a
    handshake record's first segment on any port, and the continuation segment on ports 443, 8443 and 8888 for
    both families (`tests/capture_filter.rs`).
18. **HTTP requests and DNS over TCP split across segments are examined again once whole.** Every
    segment is still read on its own, as before. When a request's headers or its `Content-Length`
    or chunked body, or a DNS message, spans segments, up to 16 flows of 8 KB per worker are
    reassembled in order (freed on FIN or RST, or after 10 s of silence) and the whole message
    goes through the same checks. A trail the segments already fired is not logged twice, and what
    the whole message adds carries the same HTTP status (`tests/detection.rs`, `reassembly_*`). An
    HTTP request sent from source port 53 is examined as HTTP, not taken for a DNS answer. A request sent
    a byte at a time is put together too, and every request of a pipelined segment is examined. A dot after
    the `Host`, bare LF line ends and extra spaces in the request line hide nothing.
19. **CPU affinity is left to the operator** (`taskset`, systemd `CPUAffinity=`); with kernel
    fanout the kernel already spreads the work.

---

## 4. Limitations and edge cases

1. **IPv6 is rendered Maltrail's way, not per RFC 5952**: the last longest zero run is collapsed
   (`1:0:0:2:0:0:0:3` → `1:0:0:2::3`) and `::` renders as `::0`. Events always carry that form;
   IPv6 trails match in any spelling.
2. **`.example`, `.local`, `.test`, `.arpa` and the other `IGNORE_DNS_QUERY_SUFFIXES` are never
   checked**, which is easy to trip over when writing test traffic.
3. **An HTTP header cut off by the snap length is skipped, and reassembly is in order only**: a
   message split across segments is examined whole (§3, item 18) unless a segment of it was lost or
   arrived out of order. Each segment is still examined on its own. A ClientHello above 4 KB, or one whose
   segments come out of order, is not put together.
4. **`SNAP_LEN` (2000 bytes) applies to offline records too**, so a `-s 0` capture is analysed on
   the bytes live capture would have seen.
5. **A wildcard trail that defines a group named `g<digits>` is refused**, because those names
   identify which trail matched inside the alternation.
6. **Burst suppression is one slot per protocol**, not per flow: a repeat of the same 5-tuple in
   the same second is skipped, two interleaved flows are not.
7. **Certificates are matched only from TLS 1.2 and below** (1.3 encrypts them) and only when the
   server's certificate flight fits one segment.
8. **Heuristic state is per worker, except what correlates sources.** With `CAPTURE_FANOUT_MODE hash`,
   a scan spread across many flows needs each worker to cross the threshold on its own (decision 4).
   What pairs a request with its answer (HTTP status, UDP replies, names from DNS answers) or counts
   one domain across many sources (DNS exhaustion, NXDOMAIN) is shared by all workers, so it counts
   at N workers what it counts at one (`tests/multi_worker_shared_tables.rs`).
9. **Event order between workers is not deterministic**; lines never interleave (§1).
10. **`-r -` (a pcap on stdin) is not supported**; use a file or a FIFO.
11. **`PACKET_FANOUT` is Linux-only.** Elsewhere (macOS, the BSDs, Windows with Npcap) capture
    works, but `CAPTURE_WORKERS` above 1 cannot be honoured, and `MONITOR_INTERFACE any` is
    expanded to the interfaces the machine has.
