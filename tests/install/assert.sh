#!/bin/sh
#
# The container half of tests/install/run.sh: install, then check what is actually there.
#
# Runs INSIDE the distribution image, with the repository mounted read-only at /src. Every
# assertion prints one line:
#
#     A <name>        the check passed
#     F <detail>      a finding that is not install.sh's fault (recorded, not counted as a failure)
#     P <key> <value> what this platform IS - recorded into the compatibility row, never judged
#
# Anything else is diagnostic output the host shows when something fails. Arguments are passed
# straight through to install.sh.
#
# A separate file on purpose: this used to be a quoted string inside the host script, and the host
# shell expanded the $(...) in it before the container ever saw it - producing a mangled script and
# a syntax error rather than a test result.
set -u

# git refuses a repository owned by another uid, and inside the container /src is exactly that. It
# has to be a real global config FILE: safe.directory is "protected configuration", so git ignores
# it from GIT_CONFIG_* and from -c by design. printf, because git is not installed yet - installing
# it is the installer's first job.
# Not /root: macOS puts root's home in /var/root, and writing there failed with a message that
# looked like a git problem rather than a path assumption.
# The repository. /src is where run.sh mounts it inside a container; a native run - FreeBSD, macOS,
# anywhere docker cannot go because a container would share this kernel - points it at a checkout.
SRC=${MALTRAIL_SRC:-/src}
# The mounted source only - NOT "*". A wildcard also blessed /opt/maltrail, which install.sh chowns
# to the service user, so the re-run "passed" here while it died on every real host with
# "detected dubious ownership"; it is not this harness's job to make that work.
GITCONFIG=${HOME:-/root}/.gitconfig
printf '[safe]\n\tdirectory = %s\n\tdirectory = %s/.git\n' "$SRC" "$SRC" > "$GITCONFIG"
# `su -s SHELL` is a GNU extension; BSD and macOS su reject -s. Same helper install.sh grew, for
# the same reason - the failures read as a broken user account rather than a bad command line.
as_user() {
    _who=$1; shift
    case $(uname -s) in
        Linux) su -s /bin/sh "$_who" -c "$*" ;;
        *)     su -m "$_who" -c "$*" ;;
    esac
}
PREFIX=/opt/maltrail
CONF=/etc/maltrail.conf
# Overridable because a native run cannot use /run: macOS has no such directory, and the caller
# has to be able to point the install and the checks at the SAME place. They disagreed once, and
# the four service-file marks silently scored zero on every non-Linux platform as a result.
UNITS=${MALTRAIL_UNITS:-/run/maltrail-units}
SENSOR=$PREFIX/sensor/target/release/maltrail-sensor

# Arch supports only a fully upgraded system, and archlinux:latest regularly lags its own package
# lists: since OpenSSL moved to the openssl-3 package (Nov 2026) every dependency install on it fails
# with "conflicting files". install.sh says so and asks for `pacman -Syu` rather than upgrading
# someone's system itself; this is the box after the owner did that.
if command -v pacman >/dev/null 2>&1; then
    pacman -Syu --noconfirm --quiet >/tmp/syu.log 2>&1 || { echo "F arch: pacman -Syu failed before install.sh ran"; tail -5 /tmp/syu.log; }
fi

sh "$SRC"/install.sh "$@" 2>&1 | tee /tmp/install.log
printf -- '--- ASSERT ---\n'

# 1. the tree, the configuration, the user, the directories
# Recorded, not asserted: the row in docs/compat has to say WHICH debian this was, and the only
# place that is knowable is inside the image.
# /etc/os-release is a Linux convention. macOS has sw_vers, the BSDs put it in uname.
os_name() {
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091  # /etc/os-release belongs to the distribution, not to us
        ( . /etc/os-release && printf '%s' "${PRETTY_NAME:-$NAME $VERSION_ID}" ) && return
    fi
    case $(uname -s) in
        Darwin) printf 'macOS %s (%s)' "$(sw_vers -productVersion 2>/dev/null)" "$(uname -m)" ; return ;;
    esac
    printf '%s %s' "$(uname -s)" "$(uname -r)"
}
echo "P os $(os_name)"
# The HOST's kernel. A container shares it, so this says nothing about the distribution and is
# recorded under a name that admits as much - publishing it per row made twelve platforms look
# like they all ran the same Ubuntu kernel, which is true and useless.
echo "P host_kernel $(uname -r 2>/dev/null || printf 'unknown')"
echo "P machine $(uname -m 2>/dev/null || printf 'unknown')"
echo "P python $(python3 -c 'import platform;print(platform.python_version())' 2>/dev/null || printf 'none')"
# glibc and musl answer `ldd --version`; FreeBSD's ldd rejects the option and macOS has no libc
# version to report at all - what matters there is that it is not glibc.
libc_name() {
    case $(uname -s) in
        Darwin)  printf 'libSystem' ; return ;;
        FreeBSD) printf 'FreeBSD libc' ; return ;;
        NetBSD)  printf 'NetBSD libc' ; return ;;
        OpenBSD) printf 'OpenBSD libc' ; return ;;
    esac
    # musl's ldd writes its version banner to STDERR, so discarding stderr reported Alpine's libc
    # as "unknown" - on the one platform where the libc is the whole point of the row.
    ldd --version 2>&1 | head -1 || printf 'unknown'
}
echo "P libc $(libc_name)"

[ -f "$PREFIX/server.py" ] && echo "A tree"
# The sensor comes in here as a file, so its download is never unpacked in this test. What unpacks it has to
# be there all the same: a minimal openSUSE has no gzip and ended up without a sensor.
command -v tar >/dev/null && command -v gzip >/dev/null && echo "A unpacker"
# No maltrail.conf on a new install: the settings are in the state directory, readable by the service only.
SETTINGS=/var/lib/maltrail/settings.json
[ ! -e "$CONF" ] && as_user maltrail "test -r $SETTINGS -a -w $SETTINGS" && case $(ls -l "$SETTINGS") in -rw-------*) echo "A settings" ;; esac
id maltrail >/dev/null 2>&1 && echo "A user"
[ -d /var/log/maltrail ] && echo "A logdir"
as_user maltrail "touch /var/log/maltrail/.probe" 2>/dev/null && echo "A logdir-writable"
# 2. service files: rendered for this installation's paths, and pointing at something executable.
#
# The same two questions on every platform, asked of whatever this system's init actually reads. It
# used to look only for systemd units, so FreeBSD and macOS scored zero here - not because their
# service files were wrong but because nobody looked at them, which is the worse of the two.
for role in server sensor; do
    case $(uname -s) in
        Darwin)
            svc="$UNITS/io.maltrail.$role.plist"
            [ -f "$svc" ] || svc="/Library/LaunchDaemons/io.maltrail.$role.plist"
            [ -f "$svc" ] || continue
            # first ProgramArguments entry
            exec_path=$(sed -n '/ProgramArguments/,/<\/array>/p' "$svc" \
                        | sed -n 's/.*<string>\(.*\)<\/string>.*/\1/p' | head -1)
            ;;
        FreeBSD|NetBSD|OpenBSD)
            svc="$UNITS/maltrail_$role"
            [ -f "$svc" ] || svc="/usr/local/etc/rc.d/maltrail_$role"
            [ -f "$svc" ] || continue
            exec_path=$(sed -n 's/^procname="\(.*\)"/\1/p' "$svc" | head -1)
            ;;
        *)
            svc="$UNITS/maltrail-$role.service"
            [ -f "$svc" ] || continue
            exec_path=$(sed -n 's/^ExecStart=\([^ ]*\).*/\1/p' "$svc" | head -1)
            ;;
    esac
    if [ -x "$exec_path" ]; then
        echo "A unit-$role"
    else
        echo "F unit-$role points at something not executable: $exec_path"
    fi
    # and it runs on the settings, not on a file of its own
    grep -vE '^[[:space:]]*#' "$svc" | grep -q -- ' -c /' || echo "A unit-$role-settings"
done

# 3. the server serves, as the unprivileged user, on this distribution
python=$(command -v python3)
( cd "$PREFIX" && as_user maltrail "$python server.py" >/tmp/server.log 2>&1 & )
i=0
while [ "$i" -lt 40 ]; do
    i=$((i + 1))
    sleep 1
    if "$python" - <<'PING' 2>/dev/null
import sys, urllib.request
sys.exit(0 if urllib.request.urlopen("http://127.0.0.1:8338/ping", timeout=2).read().strip() == b"pong" else 1)
PING
    then
        echo "A server-ping"
        break
    fi
done
[ "$i" -lt 40 ] || { echo "server never answered /ping; its log:"; tail -15 /tmp/server.log; }
# 3b. the link the installer ends with makes the admin, once, and nobody gets in without it
code=$(sed -n 's/.*\/settings#code=\([A-Z0-9-]*\).*/\1/p' /tmp/install.log | head -1)
[ -n "$code" ] && "$python" - "$code" "$PREFIX" <<'FIRST' && echo "A first-admin-by-link"
import json, sys, urllib.error, urllib.request
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[2])
from core import password
def ask(path, body=None, cookie=None):
    request = urllib.request.Request("http://127.0.0.1:8338" + path, json.dumps(body).encode() if body else None, {"Content-Type": "application/json"})
    if cookie:
        request.add_header("Cookie", cookie)
    try:
        answer = urllib.request.urlopen(request, timeout=10)
        return answer.status, (answer.headers.get("Set-Cookie") or "").split(";")[0]
    except urllib.error.HTTPError as ex:
        return ex.code, ""
body = {"code": sys.argv[1], "name": "ana", "field": password.make("a good password")}
before = ask("/config/all")[0]
status, cookie = ask("/config/accept", body)
got = (before, status, ask("/config/all", cookie=cookie)[0], ask("/config/accept", dict(body, name="eve"))[0])
print("first admin:", got)
sys.exit(got != (401, 200, 200, 400))
FIRST
pkill -f 'server\.py' 2>/dev/null || true

# 4. the sensor binary: it has to START (which proves the libpcap link) before -T means anything.
#    A glibc-too-new binary is a property of how the release is BUILT, so it is a finding, not an
#    installer failure - the installer put the file exactly where it belongs.
if [ -x "$SENSOR" ]; then
    # By name, through PATH, rather than a hardcoded /usr/local/bin: that path does not exist on
    # NetBSD, so this reported "no usable sensor" about a sensor that was installed and working.
    if maltrail-sensor --version >/tmp/version.log 2>&1 || "$SENSOR" --version >/tmp/version.log 2>&1; then
        echo "A sensor-runs"
        # Which binary this row is about. A sensor built on a newer host carries that host's glibc
        # floor, so "the sensor works here" means nothing without saying WHICH sensor.
        echo "P sensor_version $(head -1 /tmp/version.log)"
        # -T is a real check, so give it something real: a trail set it can load. Building the
        # actual 1.6M-trail file here would test the updater, not the installer, so updates are
        # off and two trails stand in. Without a trails file -T rightly FAILS ("would detect
        # NOTHING"), which is the sensor being correct, not a bug to assert around.
        # Where the capture probes will aim. 192.0.2.0/24 is reserved and unroutable, which is
        # exactly right when a default route exists - the packet leaves the interface and reaches
        # nothing - and useless when one does not. OpenBSD's VM has no default route, so every
        # probe packet died inside sendto() and the sensor was recorded as capturing nothing when
        # nothing had been sent to it. Fall back to the resolver this machine already uses, which
        # is routable by definition.
        probe_dst=$("$python" - <<'PICK'
import socket
def routable(addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((addr, 53))          # no packet; this only resolves a route
        return True
    except OSError:
        return False
    finally:
        s.close()
if routable("192.0.2.53"):
    print("192.0.2.53")
else:
    ns = ""
    try:
        with open("/etc/resolv.conf") as handle:
            for line in handle:
                if line.startswith("nameserver"):
                    ns = line.split()[1]
                    break
    except Exception:
        pass
    print(ns or "127.0.0.1")
PICK
)
        echo "P probe_dst $probe_dst"
        printf 'evil.example,"malware (test)","(static)"\n1.2.3.4,"malware (test)","(static)"\nmaltrail-capture-probe.com,"malware (test)","(static)"\n%s,"malware (test)","(static)"\n' "$probe_dst" > /var/lib/maltrail/trails.csv
        chown maltrail:maltrail /var/lib/maltrail/trails.csv
        maltrail set DISABLE_TRAIL_UPDATES true >/dev/null
        if maltrail-sensor -T >/tmp/selftest.log 2>&1; then
            echo "A sensor-selftest"
        else
            echo "sensor -T failed:"; tail -6 /tmp/selftest.log
        fi

        # 4b. it CAPTURES. -T proves the configuration parses and the interface resolves; it does
        #     not prove a packet ever reaches the sensor. Nineteen rows said "sensor runs" on the
        #     strength of -T alone, and the Windows VM run showed what that can hide: the shipped
        #     MONITOR_INTERFACE 'any' is a Linux pseudo-device, so on Npcap, macOS and the BSDs the
        #     sensor passed -T and then could not open anything. Only capturing catches that.
        #
        #     The query packet is BUILT here and sent with sendto(), not handed to the resolver.
        #     getaddrinfo() was the first attempt and it failed with EAI_NONAME before a packet
        #     ever left, so the check reported "capture is not working" about a working sensor.
        #
        #     Two details that are load-bearing, both learned by getting them wrong:
        #       * the probe domain must not end in a suffix from IGNORE_DNS_QUERY_SUFFIXES. The
        #         first one was 'evil.example', and 'example' is in that set - the sensor ignored
        #         it BY DESIGN and no amount of capturing would ever have produced an event.
        #       * 192.0.2.0/24 is TEST-NET-1: reserved, unroutable, so the packet leaves the
        #         interface the sensor is watching and reaches nothing. 127.0.0.1 is in the
        #         shipped whitelist and 127.0.0.2 cannot be bound on macOS or the BSDs.
        maltrail-sensor --console >/tmp/live.log 2>&1 &
        live_pid=$!
        i=0
        while [ "$i" -lt 30 ] && ! grep -q 'running\.\.\.' /tmp/live.log 2>/dev/null; do
            i=$((i + 1)); sleep 1
        done
        if grep -q 'running\.\.\.' /tmp/live.log 2>/dev/null; then
            # Two classes, not one. A DNS query exercises UDP and the domain matcher; a TCP SYN
            # to a trail IP exercises the TCP path and the address matcher. One probe passing told
            # us the sensor sees SOME packet; two tell us more than one path through it works.
            i=0
            while [ "$i" -lt 20 ]; do
                i=$((i + 1))
                "$python" - "$probe_dst" <<'PROBE' || true
import socket, struct, random, sys
dst = sys.argv[1]

def query(name):
    header = struct.pack('>HHHHHH', random.randint(0, 0xffff), 0x0100, 1, 0, 0, 0)
    qname = b''.join(bytes([len(l)]) + l.encode() for l in name.split('.')) + b'\x00'
    return header + qname + struct.pack('>HH', 1, 1)

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(3):
    try:
        udp.sendto(query('maltrail-capture-probe.com'), (dst, 53))
    except OSError as ex:
        print("  the DNS probe could not be sent to %s: %s" % (dst, ex))
        break

# A SYN to the same address, which trails.csv carries as an IP trail: a different transport and a
# different matcher, so a green cell means more than one path through the sensor works.
for _ in range(2):
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.settimeout(0.4)
    try:
        tcp.connect_ex((dst, 443))
    except OSError as ex:
        print("  the TCP probe could not be sent to %s: %s" % (dst, ex))
        break
    finally:
        tcp.close()
PROBE
                grep -q 'maltrail-capture-probe' /tmp/live.log 2>/dev/null \
                    && grep -q "$probe_dst" /tmp/live.log 2>/dev/null && break
                sleep 1
            done
            # The interface lines are the first thing worth seeing when nothing was captured, and
            # a 12-line tail cut them off - on OpenBSD that left "captured nothing" with no way to
            # tell whether anything was opened at all.
            _dns=no; _ip=no
            # with a sane time: OpenBSD events said the year 27593460, and passed
            grep -q "^\"$(date +%Y)-.*maltrail-capture-probe" /tmp/live.log && _dns=yes
            grep -q "$probe_dst" /tmp/live.log && _ip=yes
            [ "$_dns" = yes ] && echo "A sensor-captures"
            [ "$_ip" = yes ] && echo "A sensor-captures-ip"
            if [ "$_dns" != yes ] || [ "$_ip" != yes ]; then
                # Say which of the two, without claiming the other one worked when it did not.
                echo "F capture: DNS probe seen=$_dns, TCP-SYN probe seen=$_ip"
                echo "interfaces the sensor opened:"
                grep -E "opening interface|interface\(s\)|not a capture device|skipping|unable to open" \
                    /tmp/live.log || echo "  (the log names no interface at all)"
                echo "live log:"; tail -20 /tmp/live.log; echo
            fi
        else
            # No escape hatch. If the sensor cannot get to the point of capturing, that IS the
            # platform failing this check - reporting it as "not applicable" is how -T came to
            # stand in for capture in the first place.
            echo "F the sensor never reached 'running', so it captured nothing"
            tail -8 /tmp/live.log 2>/dev/null || true
            echo        # it can end inside a line, and the next mark was lost in it
        fi
        kill "$live_pid" 2>/dev/null || true
        wait "$live_pid" 2>/dev/null || true
    elif grep -q 'GLIBC_' /tmp/version.log; then
        echo "F glibc: $(sed -n 's/.*maltrail-sensor: //p' /tmp/version.log | head -1)"
    elif ! (ldd --version 2>&1 | grep -qi glibc); then
        # musl. The file is installed and executable, but there is no glibc interpreter to load
        # it, so the shell reports "not found" for a file that is plainly there. That is the
        # prebuilt sensor being honestly unusable here, not a failure: install.sh said so and
        # installed the server. Reported in those words, because the raw exec error reads like a
        # broken install to anyone looking at the compatibility page.
        echo "F musl: no glibc sensor for this platform - install.sh warned and installed the server only"
    else
        echo "F sensor did not start: $(tail -1 /tmp/version.log)"
    fi
fi

# 5. re-running IS the upgrade, and it must not eat operator configuration
maltrail set HEADER_LOGO marker >/dev/null
if sh "$SRC"/install.sh "$@" >/tmp/rerun.log 2>&1; then
    echo "A rerun-ok"
else
    echo "re-run failed:"; tail -20 /tmp/rerun.log
fi
[ "$(maltrail get HEADER_LOGO)" = marker ] && [ "$(maltrail users | awk '$2 == "admin" {print $1}')" = ana ] && echo "A settings-preserved"
# root becomes the service's user for this, and root's own home is closed to that user
maltrail list trails/harness add own.harness.example >/dev/null
# the country data comes after the trails and is no part of this: a slow registry held the run up for minutes
for _ in arin ripe apnic afrinic lacnic; do echo "127.0.0.1 ftp.$_.net" >> /etc/hosts; done
command -v timeout >/dev/null || timeout() { shift; "$@"; }     # macOS has none
MALTRAIL_USE_FEED_UPDATES=false MALTRAIL_STATIC_TRAILS_URL=http://127.0.0.1:9/none timeout 240 maltrail trails update >/tmp/trails.log 2>&1
if grep -q '^own.harness.example,' /var/lib/maltrail/trails.csv 2>/dev/null; then echo "A trails-update-by-hand"; else echo "trails update failed:"; tail -5 /tmp/trails.log; fi
grep -q 'Create your admin account' /tmp/rerun.log || echo "A rerun-asks-no-new-admin"
[ -f "$PREFIX/server.py" ] && echo "A tree-after-rerun"
# root runs this code ('maltrail', a re-run), so the service must be able to read it and not to write it
as_user maltrail "test -r $PREFIX/core/options.py" && ! as_user maltrail "echo '' >> $PREFIX/core/options.py" 2>/dev/null &&
    ! as_user maltrail "touch $PREFIX/feeds/x.py" 2>/dev/null && echo "A tree-not-writable"
# ...nor may a record in its own folder say what root has to remove
mv /usr/local/share/maltrail /tmp/record.kept 2>/dev/null
as_user maltrail "echo /usr/share/planted > /var/lib/maltrail/installed-prefix"
sh "$SRC"/install.sh --uninstall --dry-run --unit-dir "$UNITS" >/tmp/planted.log 2>&1
grep -q planted /tmp/planted.log || echo "A planted-record-ignored"
rm -f /var/lib/maltrail/installed-prefix; mv /tmp/record.kept /usr/local/share/maltrail

# 5b. ...and the upgrade must reach the running service. `systemctl enable --now` is a no-op for an
#     active unit, so a re-run used to leave the old server and sensor running until a reboot.
#     No systemd in a container, so a stub records what install.sh asks of it. Only where there is
#     no real systemd to confuse.
if [ "$(uname)" = Linux ] && [ ! -d /run/systemd/system ]; then
    mkdir -p /run/systemd/system /tmp/stub-bin
    printf '#!/bin/sh\necho "$*" >> /tmp/systemctl.log\n' > /tmp/stub-bin/systemctl
    chmod +x /tmp/stub-bin/systemctl
    with_service=""
    for a in "$@"; do [ "$a" = --no-service ] || with_service="$with_service '$a'"; done
    eval "PATH=/tmp/stub-bin:\$PATH sh \"\$SRC\"/install.sh $with_service" >/tmp/rerun-service.log 2>&1
    grep -qx 'restart maltrail-server.service' /tmp/systemctl.log 2>/dev/null && echo "A rerun-restarts-unit"
    rm -rf /run/systemd /tmp/stub-bin
fi

# 5b-1. 'maltrail update', the whole way: a release 99.1 on a GitHub of our own, with a systemctl that really runs the
#       server, so that a dashboard left on the old version is noticed.
if [ "$(uname)" = Linux ] && [ ! -d /run/systemd/system ]; then
    gh=/tmp/gh; mkdir -p "$gh/m/raw/99.1" /run/systemd/system /etc/systemd/system "$gh/bin"
    git clone --depth 1 --quiet "file://$SRC" "$gh/repo"
    sed -i 's/^VERSION = .*/VERSION = "99.1"/' "$gh/repo/core/settings.py"
    git -C "$gh/repo" -c user.name=t -c user.email=t@example.com commit -qam 99.1 && git -C "$gh/repo" tag 99.1
    chown -R 0:0 "$gh/repo"
    head -c 300 "$gh/repo/install.sh" > "$gh/m/raw/99.1/install.sh"       # a download that broke off
    printf '#!/bin/sh\necho "Maltrail (sensor) #v99.1 {x}"\n' > "$gh/sensor"; chmod +x "$gh/sensor"
    cat > "$gh/github.py" <<'GITHUB'
import http.server
class Handler(http.server.SimpleHTTPRequestHandler):
    def do_HEAD(self):
        self.do_GET()
    def do_GET(self):
        if self.path == "/m/releases/latest":
            self.send_response(302); self.send_header("Location", "/m/releases/tag/99.1"); self.end_headers()
        elif self.path == "/m/releases/tag/99.1":
            self.send_response(200); self.end_headers()
        else:
            super().do_GET()
http.server.HTTPServer(("127.0.0.1", 9180), Handler).serve_forever()
GITHUB
    ( cd "$gh" && exec "$python" github.py ) >/tmp/github.log 2>&1 & github=$!
    cat > "$gh/start.py" <<'START'
import os, pwd
user = pwd.getpwnam("maltrail")
os.setgroups([]); os.setgid(user.pw_gid); os.setuid(user.pw_uid)
os.chdir("/opt/maltrail")
os.environ["MALTRAIL_STATE_DIR"] = "/var/lib/maltrail"
os.execvp("python3", ["python3", "server.py"])
START
    cat > "$gh/bin/systemctl" <<'STUB'
#!/bin/sh
echo "$*" >> /tmp/systemctl-update.log
running() { [ -s /tmp/server.pid ] && kill -0 "$(cat /tmp/server.pid)" 2>/dev/null; }
case "$*" in
    "is-active --quiet maltrail-server") running ;;
    is-active*) exit 3 ;;
    "restart maltrail-server.service")
        running && kill "$(cat /tmp/server.pid)" && sleep 1
        python3 /tmp/gh/start.py >/tmp/server-update.log 2>&1 & echo $! > /tmp/server.pid ;;
esac
STUB
    chmod +x "$gh/bin/systemctl"
    update() { env PATH="$gh/bin:$PATH" MALTRAIL_UNIT_DIR="$UNITS" MALTRAIL_REPO="file://$gh/repo" MALTRAIL_RELEASES=http://127.0.0.1:9180/m/releases "$@"; }
    # the server of step 3 still runs where there is no pkill (debian), and would keep the port
    for p in /proc/[0-9]*; do grep -qs 'server\.py' "$p/cmdline" && kill "${p#/proc/}" 2>/dev/null; done; sleep 1
    PATH="$gh/bin:$PATH" systemctl restart maltrail-server.service; sleep 5
    was=$(git -c safe.directory="$PREFIX" -C "$PREFIX" rev-parse HEAD)
    here=$(cat "$PREFIX/.release")
    ! update maltrail update >/tmp/update-branch.log 2>&1 && grep -q -- "--ref $here" /tmp/update-branch.log && echo "A update-leaves-a-branch"
    rm "$PREFIX/.release"           # from here on it is a release
    update maltrail update check >/tmp/update-check.log 2>&1 && grep -q '^Maltrail 99.1 is available' /tmp/update-check.log && echo "A update-check"
    ! update maltrail update >/tmp/update-broken.log 2>&1 && grep -q 'Nothing was changed' /tmp/update-broken.log &&
        [ "$(git -c safe.directory="$PREFIX" -C "$PREFIX" rev-parse HEAD)" = "$was" ] && echo "A update-broken-download-changes-nothing"
    cp "$gh/repo/install.sh" "$gh/m/raw/99.1/install.sh"
    # a release whose sensor cannot be had: the one that is there stays, and so does the program that goes with it
    if [ -x "$SENSOR" ]; then
        if ! update maltrail update >/tmp/update-half.log 2>&1 && grep -q 'was not changed and goes on as before' /tmp/update-half.log && grep -q 'did NOT finish' /tmp/update-half.log &&
            [ "$(git -c safe.directory="$PREFIX" -C "$PREFIX" rev-parse HEAD)" = "$was" ] && [ -x "$SENSOR" ]; then echo "A update-without-a-sensor-changes-nothing"; else cat /tmp/update-half.log; fi
    fi
    if update MALTRAIL_SENSOR_BIN="$gh/sensor" maltrail update >/tmp/update.log 2>&1 && grep -q '^Updated from .* to 99.1: the server runs, the dashboard answers' /tmp/update.log &&
        maltrail ping | grep -q 'version 99.1' && [ "$(maltrail get HEADER_LOGO)" = marker ]; then echo "A update"; else echo "maltrail update:"; cat /tmp/update.log /tmp/server-update.log; fi
    update maltrail update 2>&1 | grep -q '99.1 is the newest there is' && echo "A update-already-newest"
    update maltrail update auto on >/tmp/auto.log 2>&1 && [ -f /etc/systemd/system/maltrail-update.timer ] && grep -q 'enable --now --quiet maltrail-update.timer' /tmp/systemctl-update.log && echo "A update-auto"
    kill "$(cat /tmp/server.pid)" "$github" 2>/dev/null
    tail -n 12 /tmp/update-check.log /tmp/update-broken.log /tmp/update-half.log /tmp/update.log /tmp/auto.log 2>/dev/null
    rm -rf /run/systemd "$gh"
    sh "$SRC"/install.sh "$@" >/dev/null 2>&1       # back to what is tested here
fi

# 5b-2. The same on FreeBSD and macOS, with their real services: the commands the installer prints start both,
#       another run restarts them, and --uninstall leaves none. Without --unit-dir: every run here had it, and
#       for months nobody saw that the files went to /etc/systemd/system without it.
case $(uname -s) in FreeBSD|Darwin)
    pkill -f 'server\.py' 2>/dev/null || true
    plain=""; skip=0
    for a in "$@"; do
        if [ "$skip" = 1 ]; then skip=0; continue; fi
        case $a in --no-service) continue ;; --unit-dir) skip=1; continue ;; esac
        plain="$plain '$a'"
    done
    pids() { pgrep -f "$PREFIX/server.py" | sort | tr '\n' ' '; pgrep -f 'release/maltrail-sensor' | sort | tr '\n' ' '; }
    eval "sh \"\$SRC\"/install.sh $plain" >/tmp/native.log 2>&1
    grep -E '^ *sudo (sysrc|launchctl)' /tmp/native.log | sed 's/sudo //g' > /tmp/native.sh
    sh /tmp/native.sh; sleep 15
    if "$python" -c 'import urllib.request as u; assert u.urlopen("http://127.0.0.1:8338/ping", timeout=5).read().strip() == b"pong"' &&
        pgrep -f 'release/maltrail-sensor' >/dev/null; then echo "A native-services-run"; else
        echo "F the printed commands did not start both services"; cat /tmp/native.sh; tail -30 /tmp/native.log; tail -20 /var/log/maltrail/*.log; fi
    before=$(pids)
    eval "sh \"\$SRC\"/install.sh $plain" >/tmp/native.log 2>&1; sleep 5
    if [ -n "$(pids)" ] && [ "$(pids)" != "$before" ] && ! grep -q 'at every boot' /tmp/native.log; then echo "A native-services-restarted"; else
        echo "F the upgrade did not restart the services: '$before' '$(pids)'"; tail -20 /tmp/native.log; fi
    sh "$SRC"/install.sh --uninstall >/tmp/native.log 2>&1; sleep 3
    if [ -n "$before" ] && [ -z "$(pids)" ] && ! ls /usr/local/etc/rc.d/maltrail_* /Library/LaunchDaemons/io.maltrail.* 2>/dev/null; then echo "A native-services-removed"; else
        echo "F uninstall left a service, or none ever ran: '$before' '$(pids)'"; tail -20 /tmp/native.log; fi
    sh "$SRC"/install.sh "$@" >/dev/null 2>&1 ;;
esac

# 5c. an install of 3.7: its maltrail.conf is taken over, users and all, and the file is left as it was
mv "$SETTINGS" /tmp/settings.new
cat > "$CONF" <<'OLD'
HTTP_ADDRESS 127.0.0.1
HTTP_PORT 8444
MONITOR_INTERFACE any
UPDATE_PERIOD 86400
LOG_DIR /var/log/maltrail
TRAILS_FILE /var/lib/maltrail/trails.csv
USERS
    old:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:0:
OLD
chown root:maltrail "$CONF" 2>/dev/null; chmod 0640 "$CONF"
# ...and its tree belongs to the service user, who left things there for root to run
mkdir -p "$PREFIX/trails/custom" "$PREFIX/.git/hooks"; echo 'own.test' > "$PREFIX/trails/custom/own.txt"
printf '#!/bin/sh\nid -u > /tmp/hook-ran\n' > "$PREFIX/.git/hooks/post-checkout"; chmod +x "$PREFIX/.git/hooks/post-checkout"
echo 'raise SystemExit("planted")' > "$PREFIX/json.py"
# ...and its settings and certificate are in there, as somebody who followed an old guide has it
mkdir -p "$PREFIX/misc"; echo pem > "$PREFIX/misc/own.pem"; echo 'SSL_PEM misc/own.pem' >> "$CONF"
mv "$CONF" "$PREFIX/maltrail.conf"; cksum < "$PREFIX/maltrail.conf" > /tmp/conf.before
ln -s /etc/shadow "$PREFIX/trails/custom/shadow.txt"
chown -R maltrail "$PREFIX"
sh "$SRC"/install.sh "$@" --conf "$PREFIX/maltrail.conf" >/tmp/upgrade.log 2>&1
if [ "$(maltrail get HTTP_PORT)" = 8444 ] && maltrail users | grep -q '^ *old  *admin' && ! grep -q 'Create your admin account' /tmp/upgrade.log; then
    echo "A upgrade-took-over-conf"
else
    echo "upgrade:"; tail -30 /tmp/upgrade.log; maltrail settings --changed; maltrail users
fi
[ "$(cat "$PREFIX".old-*/maltrail.conf | cksum)" = "$(cat /tmp/conf.before)" ] && echo "A upgrade-left-the-file"
# shellcheck disable=SC2012 # find is not everywhere, and the name is known
if [ ! -e /tmp/hook-ran ] && [ ! -e "$PREFIX/json.py" ] && [ "$(ls -ld "$PREFIX/core/options.py" | awk '{print $3}')" = root ]; then
    echo "A old-tree-replaced"
fi
[ "$(cat "$PREFIX/trails/custom/own.txt")" = own.test ] && echo "A old-tree-kept-custom-trail"
[ "$(maltrail get CUSTOM_TRAILS_DIR)" = ./trails/custom ] && echo "A old-tree-reads-custom-trail"
[ "$(cat "$PREFIX/misc/own.pem")" = pem ] && [ ! -e "$PREFIX/trails/custom/shadow.txt" ] && echo "A old-tree-files-taken-over"
[ -f "$(ls -d "$PREFIX".old-*)/json.py" ] && echo "A old-tree-kept-beside"
rm -rf "$PREFIX".old-* "$PREFIX/trails/custom" "$PREFIX/misc" "$PREFIX/maltrail.conf.old"
mv /tmp/settings.new "$SETTINGS"; rm -f "$CONF"

# 6. run from inside a checkout (what someone who already cloned will type): it must adopt THAT
#    tree, clone nothing, and leave the working tree - including untracked custom trails and edited
#    tracked files - exactly as it found it.
# A shallow clone, NOT `cp -a /src`: the mounted repository carries sensor/target, which is 14 GB
# of build artifacts, and copying that once per environment was the entire runtime of this suite.
# NOT /home/checkout: on macOS /home is a synthetic firmlink and cannot be written to, so the
# clone failed with "Operation not supported" and every in-place check after it was skipped.
CHECKOUT=${TMPDIR:-/tmp}/maltrail-checkout
rm -rf "$CHECKOUT"
git clone --depth 1 --quiet file://"$SRC" "$CHECKOUT"
cd "$CHECKOUT" || exit 1
echo '# operator edit' >> maltrail.conf
mkdir -p trails/custom && echo 'evil.test,"mine","(custom)"' > trails/custom/mine.txt
sh ./install.sh --no-service --unit-dir "$UNITS" --role server >/tmp/inplace.log 2>&1
grep -q 'installing from this checkout' /tmp/inplace.log && echo "A inplace-adopted"
grep -q '# operator edit' maltrail.conf && echo "A inplace-kept-edit"
[ -f trails/custom/mine.txt ] && echo "A inplace-kept-custom-trail"
# /opt/maltrail already exists from step 1, so the meaningful check is that this run did not
# clone: it must have used the checkout it was started from.
grep -qE 'cloning [a-z]+://' /tmp/inplace.log || echo "A inplace-cloned-nothing"
# ...and its --uninstall must not delete the developer's tree
sh ./install.sh --uninstall --unit-dir "$UNITS" >/tmp/inplace-un.log 2>&1
[ -f "$CHECKOUT"/server.py ] && echo "A inplace-uninstall-kept-tree"
cd / || exit 1

# 7. clone mode: an existing managed tree with local changes must NOT be reset silently
sh "$SRC"/install.sh "$@" >/dev/null 2>&1
# ...except maltrail.conf, which is where 3.x had its settings: kept beside, and the update goes on
echo '# operator edit' >> "$PREFIX/maltrail.conf"
sh "$SRC"/install.sh "$@" >/tmp/edited.log 2>&1
grep -q '# operator edit' "$PREFIX/maltrail.conf.old" && ! grep -q 'NOT updated' /tmp/edited.log && echo "A edited-conf-kept"
echo '# operator edit' >> "$PREFIX/server.py"
mkdir -p "$PREFIX/trails/custom" && echo 'evil.test,"mine","(custom)"' > "$PREFIX/trails/custom/mine.txt"
sh "$SRC"/install.sh "$@" >/tmp/dirty.log 2>&1
grep -q 'NOT updated' /tmp/dirty.log && echo "A dirty-tree-refused"
grep -q '# operator edit' "$PREFIX/server.py" && echo "A dirty-tree-edit-kept"
# with --force it upgrades, but an UNTRACKED custom trail is still not deleted (no `git clean`)
sh "$SRC"/install.sh "$@" --force >/tmp/force.log 2>&1
grep -q 'updating' /tmp/force.log && echo "A force-upgraded"
[ -f "$PREFIX/trails/custom/mine.txt" ] && echo "A force-kept-custom-trail"

# 7b. a tree unpacked from an archive has no .git, and nothing could be cloned into it
rm -rf "$PREFIX/.git"
sh "$SRC"/install.sh "$@" >/tmp/archive.log 2>&1
[ -d "$PREFIX/.git" ] && [ -f "$PREFIX/trails/custom/mine.txt" ] && echo "A archive-tree-upgraded"
rm -rf "$PREFIX".old-*

# 7c. the command to upgrade is the same everywhere: a machine with one role must not get the other.
#     And a sudo that does not look in /usr/local/bin (RHEL, SUSE) must find 'maltrail' all the same.
rm -f "$UNITS"/*maltrail*sensor*
if [ "$(uname)" = Linux ]; then
    mkdir -p /etc/sudoers.d; echo 'Defaults secure_path = /sbin:/bin:/usr/sbin:/usr/bin' > /etc/sudoers.d/zz-harness
fi
rm -rf "$PREFIX"      # whatever 7b left, this one is about the role
sh "$SRC"/install.sh "$@" >/tmp/role.log 2>&1 &&
    ls "$UNITS"/*maltrail*server* >/dev/null 2>&1 && ! ls "$UNITS"/*maltrail*sensor* >/dev/null 2>&1 && echo "A role-kept"
PATH=/sbin:/bin:/usr/sbin:/usr/bin command -v maltrail >/dev/null && echo "A sudo-finds-command"

# 7d. a slash at the end of --prefix (Tab puts it there) and a link to an empty folder: "is not empty"
mkdir -p /tmp/elsewhere; mv "$PREFIX" /tmp/tree.7c; ln -s /tmp/elsewhere "$PREFIX"
sh "$SRC"/install.sh "$@" --prefix "$PREFIX/" >/tmp/slash.log 2>&1
[ -f /tmp/elsewhere/server.py ] && echo "A prefix-slash-and-link"
rm -f "$PREFIX"; mv /tmp/tree.7c "$PREFIX"
# 7e. git runs what a tree's configuration names: root must not ask it about a tree of the service's user
git config --file "$PREFIX/.git/config" core.fsmonitor 'touch /tmp/monitor-ran; false'
chown -R maltrail "$PREFIX"
as_user maltrail "cd $PREFIX && git status" >/dev/null 2>&1
[ -e /tmp/monitor-ran ] && rm -f /tmp/monitor-ran && sh "$SRC"/install.sh "$@" >/tmp/monitor.log 2>&1 &&
    [ ! -e /tmp/monitor-ran ] && echo "A foreign-git-config-not-run"

# 8. uninstall: gone, but the evidence and the configuration are not
if sh "$SRC"/install.sh --uninstall --unit-dir "$UNITS" >/tmp/uninstall.log 2>&1; then
    echo "A uninstall-ran"
else
    echo "uninstall failed:"; tail -20 /tmp/uninstall.log
fi
[ ! -e "$PREFIX" ] && echo "A uninstall-removed-tree"
[ -s /tmp/auto.log ] && [ ! -e /etc/systemd/system/maltrail-update.timer ] && [ ! -e /etc/systemd/system/maltrail-update.service ] && echo "A uninstall-removed-auto-update"
[ ! -e "$UNITS/maltrail-server.service" ] && echo "A uninstall-removed-units"
[ -f "$SETTINGS" ] && echo "A uninstall-kept-settings"
[ ! -e /usr/local/bin/maltrail ] && [ ! -L /usr/bin/maltrail ] && echo "A uninstall-removed-command"
[ -d /var/log/maltrail ] && echo "A uninstall-kept-logs"
exit 0
