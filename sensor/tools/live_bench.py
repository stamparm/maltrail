#!/usr/bin/env python3
# coding: utf-8

"""Live capture on a veth pair: how many packets per second the sensor takes without loss.

    sudo python3 sensor/tools/live_bench.py                                # 1 worker, top speed
    sudo python3 sensor/tools/live_bench.py --workers 1,2,4 --rate 3.4,5.8,8.0
    sudo python3 sensor/tools/live_bench.py --workers 1 --rate 3 --bulk 4  # plus traffic the filter drops

WHAT RUNS. The release sensor, with the shipped maltrail.conf (CAPTURE_FILTER, heuristics and
fanout as shipped) and refnet's trail set, capturing live on one end of a veth pair. On the other
end, one `pcap_blast` per logical CPU of the generator cores replays refnet's capture
(`sensor/tools/refnet.py`) in a loop - `--rate` million packets per second between them, or as
fast as they go when it is 0. A veth pair runs the kernel's half of capture (filter, fanout, ring
copy) on the sending core, so the sensor's cores do the workers' share only, as on a host whose
NIC interrupts are on other cores. Steering it to the sensor's cores with RPS was tried: veth then
drops at the ring after the full receive path, which no NIC does, and the run turns into livelock.
`--bulk K` turns K of the generator cores into senders of 1,500-byte TLS application data at full
speed: the traffic that is most of a real link's packets, and that the shipped filter drops in
the kernel before a worker sees it.

WHAT IS COUNTED. Loss is what the generators sent minus what the sensor's workers received, so a
drop anywhere in between counts - the capture ring, the kernel backlog, a worker that fell behind.
Capture-ring and backlog drops are printed beside it as the explanation, not as the measure.
`busiest` is the largest share of packets any one worker got: with CAPTURE_FANOUT_MODE source a
source address stays on one worker, so the worker holding the busiest source (refnet's DNS
resolver, a quarter of all packets) is the one that saturates first.

WHAT IT IS NOT. A veth pair has no NIC, driver, interrupt or PCIe link, and the kernel's receive
work - including the capture filter - runs on the generator's cores, where on real hardware it
would run on the cores serving the NIC's receive queues. The numbers say what the sensor itself
takes; whether a given NIC and kernel deliver that much is a separate question.

WHY IT REFUSES THINGS. A sensor that received nothing reports no loss with a straight face. So a
run stops the tool when
  * the sensor did not start, or exited before it was stopped,
  * it received nothing,
  * the trail indicators it reported differ from those an offline replay of the same capture
    reports (the positive control: that set must not be empty either).
The indicator set does not measure loss - refnet repeats, so a lossy run still sees every
indicator - it proves that detection kept working at that rate.
"""

import argparse
import glob
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

TOOLS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(TOOLS))
sys.path.insert(0, TOOLS)

from perf_table import bulk_tls, read_pcap, rows_from, write_row  # noqa: E402

VETH = ("mtbench0", "mtbench1")
METRICS = re.compile(r"\[i\] metrics: (.*)")
FIELDS = re.compile(r'"[^"]*"|\S+')


def sh(*cmd):
    subprocess.check_call(cmd, stdout=subprocess.DEVNULL)


def cores():
    """Logical CPUs grouped by physical core, in order: [[0, 12], [1, 13], ...]."""
    groups = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        topo = "/sys/devices/system/cpu/cpu%d/topology/" % cpu
        try:
            key = tuple(open(topo + name).read().strip() for name in ("physical_package_id", "core_id"))
        except OSError:
            key = (str(cpu),)
        groups.setdefault(key, []).append(cpu)
    return sorted(groups.values())


def indicators(logs):
    """{(type, trail)} of every non-heuristic event in a log directory."""
    found = set()
    for path in glob.glob(os.path.join(logs, "2*.log")):
        with open(path, errors="replace") as f:
            for line in f:
                parts = FIELDS.findall(line)
                if len(parts) > 9 and "(heuristic)" not in line:
                    found.add((parts[7], parts[8].strip('"').split(" ")[0]))
    return found


def write_conf(path, logs, trails, extra):
    os.makedirs(logs, exist_ok=True)
    with open(os.path.join(ROOT, "maltrail.conf")) as f:
        shipped = f.read()
    with open(path, "w") as f:
        f.write(shipped)
        f.write("\nLOG_DIR %s\nTRAILS_FILE %s\nDISABLE_TRAIL_UPDATES true\nUPDATE_PERIOD 999999999\n%s\n" % (logs, trails, extra))


def run(args, workdir, workers, rate, mix, bulk, gen_cpus, sensor_cpus):
    logs = os.path.join(workdir, "logs-%dw-%s" % (workers, rate))
    conf = os.path.join(workdir, "live.conf")
    write_conf(conf, logs, args.trails, "MONITOR_INTERFACE %s\nCAPTURE_WORKERS %d" % (VETH[1], workers))
    out = open(os.path.join(workdir, "sensor.out"), "w+")
    sensor = subprocess.Popen(["taskset", "-c", ",".join(map(str, sensor_cpus)), args.sensor, "-c", conf],
                              stdout=out, stderr=subprocess.STDOUT)
    try:
        deadline = time.time() + 120
        while "[^] running" not in open(out.name).read():
            if sensor.poll() is not None or time.time() > deadline:
                sys.exit("[!] the sensor did not start:\n%s" % open(out.name).read()[-2000:])
            time.sleep(0.2)
        time.sleep(1)

        mix_gens = len(gen_cpus) - args.bulk_cpus
        gens = []
        for i, cpu in enumerate(gen_cpus):
            pcap, pps = (bulk, 0) if i >= mix_gens else (mix, rate * 1e6 / mix_gens)
            gens.append((pcap, subprocess.Popen(["taskset", "-c", str(cpu), args.blast, VETH[0], pcap, str(args.duration), "%d" % pps],
                                                stdout=subprocess.PIPE, universal_newlines=True)))
        sent = {mix: 0, bulk: 0}
        for pcap, g in gens:
            m = re.search(r"sent (\d+) packets", g.communicate()[0])
            if not m:
                sys.exit("[!] a generator failed")
            sent[pcap] += int(m.group(1))
        time.sleep(3)                       # let the workers drain their rings
        if sensor.poll() is not None:
            sys.exit("[!] the sensor exited during the run:\n%s" % open(out.name).read()[-2000:])
        sensor.send_signal(signal.SIGTERM)
        sensor.wait(timeout=120)
    finally:
        if sensor.poll() is None:
            sensor.kill()
    text = open(out.name).read()
    found = METRICS.findall(text)
    if not found:
        sys.exit("[!] the sensor printed no metrics:\n%s" % text[-2000:])
    kv = dict(re.findall(r"(\S+?)=(\S+)", found[-1]))
    per_worker = [int(p) for p in re.findall(r"\bw\d+=(\d+)/", found[-1])]
    return {
        "workers": workers, "sent": sent[mix], "bulk": sent[bulk], "received": int(kv["received"]),
        "drops": int(kv["capture_drops"]), "busiest": max(per_worker) / max(sum(per_worker), 1),
        "indicators": indicators(logs),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--sensor", default=os.path.join(ROOT, "sensor", "target", "release", "maltrail-sensor"))
    parser.add_argument("--refnet", default=os.path.join(ROOT, "refnet-run"), help="refnet output directory")
    parser.add_argument("--workers", default="1", help="comma-separated CAPTURE_WORKERS, one run each")
    parser.add_argument("--rate", default="0", help="comma-separated million packets/s of refnet per run (0: top speed)")
    parser.add_argument("--bulk", type=int, default=0, help="generator cores sending bulk TLS the filter drops")
    parser.add_argument("--generators", type=int, default=0, help="generator cores (default: half the physical cores)")
    parser.add_argument("--duration", type=int, default=60, help="seconds per run")
    parser.add_argument("--keep", action="store_true", help="keep the work directory")
    args = parser.parse_args()

    if os.geteuid() != 0:
        sys.exit("[!] needs root: it creates a veth pair and captures on it")
    if not os.access(args.sensor, os.X_OK):
        sys.exit("[!] no sensor binary at %s (cargo build --release --manifest-path sensor/Cargo.toml)" % args.sensor)
    workers = [int(w) for w in args.workers.split(",")]
    rates = [float(r) for r in args.rate.split(",")]
    if len(rates) == 1:
        rates *= len(workers)
    if len(rates) != len(workers):
        sys.exit("[!] --rate needs one value, or one per --workers value")
    pcap = os.path.join(args.refnet, "network.pcap")
    args.trails = os.path.join(args.refnet, "trails.csv")
    if not os.path.isfile(pcap) or not os.path.isfile(args.trails):
        print("[i] no refnet capture in %s; generating it" % args.refnet)
        subprocess.check_call([sys.executable, os.path.join(TOOLS, "refnet.py"), "--generate", "--out", args.refnet])

    physical = cores()
    n_gen = args.generators or max(1, len(physical) // 2)
    if n_gen >= len(physical) or args.bulk >= n_gen:
        sys.exit("[!] %d physical core(s): too few for %d generator(s), %d of them bulk, and a sensor" % (len(physical), n_gen, args.bulk))
    gen_cpus = [cpu for group in physical[:n_gen] for cpu in group]
    sensor_cpus = [cpu for group in physical[n_gen:] for cpu in group]
    args.bulk_cpus = sum(len(group) for group in physical[n_gen - args.bulk:n_gen]) if args.bulk else 0

    workdir = tempfile.mkdtemp(prefix="maltrail-live-")
    try:
        args.blast = os.path.join(workdir, "pcap_blast")
        subprocess.check_call(["cc", "-O2", "-o", args.blast, os.path.join(TOOLS, "pcap_blast.c")])
        bulk = os.path.join(workdir, "bulk.pcap")
        hellos = rows_from(read_pcap(pcap))["hello"]
        write_row(bulk, [(s, u, bulk_tls(f, 1473)) for s, u, f in hellos], 100000, 100000)

        conf = os.path.join(workdir, "offline.conf")
        write_conf(conf, os.path.join(workdir, "logs-offline"), args.trails, "")
        subprocess.run([args.sensor, "-c", conf, "-q", "-r", pcap], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        control = indicators(os.path.join(workdir, "logs-offline"))
        if not control:
            sys.exit("[!] positive control failed: an offline replay of %s found no trail indicators" % pcap)

        subprocess.call(["ip", "link", "del", VETH[0]], stderr=subprocess.DEVNULL)
        sh("ip", "link", "add", VETH[0], "type", "veth", "peer", "name", VETH[1])
        for dev in VETH:
            sh("sysctl", "-q", "net.ipv6.conf.%s.disable_ipv6=1" % dev)
            sh("ip", "link", "set", dev, "up")

        version = subprocess.run([args.sensor, "--version"], stdout=subprocess.PIPE, universal_newlines=True).stdout.strip()
        cpu = re.search(r"model name\s*:\s*(.*)", open("/proc/cpuinfo").read())
        print("[i] %s; %s; shipped maltrail.conf; %d s per run; generators on CPU %s, sensor on CPU %s" % (
            version, cpu.group(1) if cpu else "?", args.duration, ",".join(map(str, gen_cpus)), ",".join(map(str, sensor_cpus))))
        print()
        print("| Workers | Refnet offered | Received | Packets lost | Capture drops | Busiest worker | Bulk TLS dropped by the filter |")
        print("| ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        failed = False
        for w, rate in zip(workers, rates):
            r = run(args, workdir, w, rate, pcap, bulk, gen_cpus, sensor_cpus)
            if r["received"] == 0:
                sys.exit("[!] %d worker(s): the sensor received nothing" % w)
            # a count, not a rounded percentage: 370 of 496 million printed as "0.00%"
            lost = max(0, r["sent"] - r["received"])
            print("| %d | %.2f Mpps | %.2f Mpps | %s of %s | %s | %.0f%% | %s |" % (
                w, r["sent"] / args.duration / 1e6, r["received"] / args.duration / 1e6, "{:,}".format(lost),
                "{:,}".format(r["sent"]), "{:,}".format(r["drops"]),
                100 * r["busiest"], "%.2f Mpps, %.1f Gbps" % (r["bulk"] / args.duration / 1e6, r["bulk"] * 1497 * 8 / args.duration / 1e9) if r["bulk"] else "-"))
            sys.stdout.flush()
            if r["indicators"] != control:
                failed = True
                print("[!] %d worker(s): indicators differ from the offline replay: missing %s, extra %s" % (
                    w, sorted(control - r["indicators"])[:5], sorted(r["indicators"] - control)[:5]))
        print()
        print("[i] positive control: every run reported the %d trail indicators an offline replay reports" % len(control)
              if not failed else "[!] positive control failed")
        sys.exit(1 if failed else 0)
    finally:
        subprocess.call(["ip", "link", "del", VETH[0]], stderr=subprocess.DEVNULL)
        if args.keep:
            print("[i] kept %s" % workdir)
        else:
            shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    main()
