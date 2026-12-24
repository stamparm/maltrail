# Performance

**TL;DR:** Capturing live from a virtual network interface on a 12-core desktop processor, with the
shipped configuration and 1.6 million trails loaded, one sensor worker inspected 3.6 million packets
per second without loss, two workers 7.35 million and three 10.2 million. The test traffic is DNS,
connection setups, TLS handshakes, HTTP requests and ICMP, so every one of those packets went
through the full packet path. Three workers keep up with a fully loaded 10 Gbps link once its
frames average 100 bytes or more, two once they average 150 bytes and one once they average 330.
These figures include fingerprinting every TLS handshake, which refnet's test trail set asks for
and a real install's does not. Without it one worker took 4.8 million. On a real link the capture
filter also drops bulk transfer data in the kernel, which only lowers the load. The commands to
reproduce it are below.

Performance depends on processor, traffic composition, trail-set size, capture driver, and network
interface. Every figure below was measured on one AMD Ryzen 9 5900X (12 cores) with the release
binary, the default settings (capture filter, heuristics and condensed store as shipped) and
refnet's 1.6 million-row trail set. Refnet is the synthetic reference network the detection figures
come from (`sensor/tools/refnet.py`): DNS, TCP handshakes, TLS ClientHellos, ICMP and planted
malicious traffic, 85 bytes per packet on average.

## Sizing a link

What a sensor has to keep up with is the number of **packets its capture filter lets through**, not
the link's bandwidth. The shipped `CAPTURE_FILTER` keeps DNS, ICMP, TCP SYNs and their answers, TLS and QUIC
handshakes, HTTP requests and other UDP. It drops bulk transfer data, which is most of a busy link's
packets, in the kernel before a worker sees it. To find that rate on your own link, run tcpdump with
the shipped filter for a minute and divide its `packets received by filter` count by 60:

```bash
sudo timeout 60 tcpdump -i eth0 -w /dev/null "$(maltrail get CAPTURE_FILTER)"
```

Then compare it with what the workers took in the [live measurements](#live-capture) below: 3.6
million filtered packets per second for one worker, 7.35 million for two and 10.2 million for three.
For scale, with 24 bytes of Ethernet framing (preamble, inter-frame gap, FCS) per frame:

| Mirrored traffic | Packets per second, 85-byte frames | Packets per second, 1,500-byte frames |
| ---: | ---: | ---: |
| 1 Gbps | 1.15 million | 82,000 |
| 2.5 Gbps | 2.87 million | 205,000 |
| 5 Gbps | 5.73 million | 410,000 |
| 10 Gbps | 11.5 million | 820,000 |

The 85-byte column is refnet's own traffic at line rate, every packet passing the filter. Minimum-size
frames come to more, 14.88 million per second at 10 Gbps, but that is a flood, and a SYN flood is
also the cheapest traffic to inspect, at under half the cost of refnet's average packet. At 10
Gbps, frames averaging 330 bytes or more come to fewer than 3.6 million per second, so one worker
would keep up with refnet's mix of traffic even if the filter let every packet through. At 150
bytes or more, two workers would, and at 100 bytes or more, three.
Traffic the filter drops does not reach the workers at all. In the run with bulk traffic below, one
worker took 3.39 million filtered packets per second while the filter dropped 47.4 Gbps of
full-size frames beside them, without loss.

## Live capture

`sensor/tools/live_bench.py` runs the sensor capturing on one end of a Linux `veth` pair and replays
refnet into the other, on separate cores, for 60 seconds per run. Loss is packets sent minus packets
the workers received, so a drop anywhere in between counts. Every run must report the same trail
indicators as an offline replay of the same capture, or the tool fails. All of refnet's traffic
passes the shipped capture filter, so every packet counted here went through the packet path.

| Workers | Refnet packets per second | Packets lost | Busiest worker |
| ---: | ---: | ---: | ---: |
| 1 | 3.60 million | 0 of 216 million | 100% |
| 2 | 7.35 million | 0 of 441 million | 52% |
| 3 | 10.23 million | 0 of 614 million | 35% |
| 4 | 10.40 million, as fast as the generators went | 0 of 624 million | 27% |
| 6 | 10.49 million, as fast as the generators went | 0 of 629 million | 20% |
| 1, beside 3.96 million packets per second (47.4 Gbps) of bulk TLS the filter dropped | 3.39 million | 0 of 203 million | 100% |

Workers add up. The busiest of three ran at about 3.6 million, what one worker takes alone. With
four and six workers the busiest carried 2.8 and 2.1 million, so they had capacity to spare, and the
limit was the machine sending the traffic. Its six generator cores push 15.6 million packets per
second into the pair when nothing captures. A veth pair also runs the kernel's half of capture
(filter, fanout, ring copy) on the sending core, which brings them to about 10.5 million. The
sensor's cores do the workers' work, as on a host whose network interrupts are handled on other
cores.

When offered more than they can take, workers drop the excess and keep going. Offered over 7.5
million packets per second for a minute, one worker took 3.73 million and two 7.45 million, and
every run still reported every indicator.

Refnet's trail set holds one JA3 and one JA4 trail, so the sensor fingerprints every TLS ClientHello.
The trail set a real install downloads holds none, and the sensor then skips that work. With those
two trails removed, one worker took 4.8 million packets per second without loss (0 of 288 million),
and 4.99 million when offered more.

The last column shows how the load splits. With more than one worker, the sensor distributes
packets by source address (`CAPTURE_FANOUT_MODE source`), so each scanner stays on one worker and the
scan heuristics keep all their alerts. A DNS answer goes by its destination instead, to the worker of
the client that asked, so a resolver's answers spread with its clients. In refnet the resolver sends
a quarter of all packets. Plain flow hashing (`hash`) splits a scanner across workers. In the
documented test it kept 91% of single-worker heuristic alerts at two workers, 87% at four and 66% at
eight. Exact trail matching is unaffected either way.

One worker is the default. Add workers with `maltrail set CAPTURE_WORKERS 2` when the sensor reports
dropped packets.

Results from physical 10 GbE and faster links are welcome.

```bash
cargo build --release --manifest-path sensor/Cargo.toml
sudo python3 sensor/tools/live_bench.py --workers 1,2,3,6 --rate 3.6,7.35,0,0
# without refnet's two fingerprint trails
mkdir -p nofp && ln -sf ../refnet-run/network.pcap nofp/
grep -vE '^([0-9a-f]{32}|[^,]*_[0-9a-f]{12}_[0-9a-f]{12}),' refnet-run/trails.csv > nofp/trails.csv
sudo python3 sensor/tools/live_bench.py --refnet nofp --workers 1 --rate 4.8
```

## One core, offline

Offline replays measure the packet path alone (libpcap read, link layer, packet path and event
writing), with one worker pinned to one core, trail loading excluded and 2,000,000 packets per row.
They apply no capture filter, so the bulk TLS row is work a live sensor with the shipped filter
never does.

| Traffic | Time per packet | Packets per second |
| --- | ---: | ---: |
| ICMP echo, 94 bytes | 66 ns | 15.0 million |
| TCP SYN, 54 bytes | 136 ns | 7.3 million |
| TLS ClientHello, 126 bytes | 487 ns | 2.1 million |
| Bulk TLS, 1,473 bytes | 263 ns | 3.8 million |
| DNS query with a warm cache, 71 bytes | 205 ns | 4.9 million |
| DNS query with a unique name, 72 bytes | 400 ns | 2.5 million |
| HTTP request, 159 bytes | 504 ns | 2.0 million |
| Refnet mix, 85-byte average | 301 ns | 3.3 million |

Every row is cut out of refnet, and the tool says how each row was built. The ClientHello row
includes computing JA3 and JA4 for refnet's two fingerprint trails. Without them, as with a real
install's trail set, a ClientHello takes 205 ns (4.9 million per second) and the mix 222 ns (4.5
million).

```bash
python3 sensor/tools/perf_table.py
python3 sensor/tools/perf_table.py --refnet nofp
```

Detection itself is asserted separately. Every case of the replay corpus in
`sensor/tests/corpus/` declares the events it must produce, and `sensor/tests/replay.rs` checks
them on every test run. The packet-path benchmarks are `cargo bench --bench hotpath` (see
[`sensor/README.md`](../sensor/README.md)), and live `PACKET_FANOUT` distribution is checked with
`sensor/tools/fanout_check.py`.
