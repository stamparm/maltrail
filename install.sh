#!/bin/sh
#
# Maltrail installer.
#
#     curl -fsSL https://raw.githubusercontent.com/stamparm/maltrail/master/install.sh | sh
#
# Installs the server, the sensor, or both: dependencies, a shallow git clone, the prebuilt sensor
# binary for this architecture, an unprivileged user, log and state directories, systemd units, and
# the capabilities the sensor needs to capture without root. Re-running it is the upgrade path.
#
#     sh install.sh --role sensor          # sensor only (server lives elsewhere)
#     sh install.sh --ref master           # track master instead of the latest release
#     sh install.sh --no-service           # install, do not touch systemd
#     sh install.sh --conf FILE            # take over this maltrail.conf, not /etc/maltrail.conf
#     sh install.sh --dry-run              # print every command, change nothing
#     sh install.sh --uninstall            # remove it again (logs and state are kept)
#     sh install.sh --force                # upgrade even if the tree has local changes
#
# Run from inside a checkout you already have, it installs THAT tree in place and never touches its
# git state; --prefix asks for a separate managed copy instead.
#
# git rather than a release tarball on purpose: an upgrade is a fetch, and `--depth 1` leaves the
# ~1.8 GB of history behind. The tree and the prebuilt sensor are the SAME release by default.
#
# Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
# See the file 'LICENSE' for copying permission
set -eu

HOME_REPO=https://github.com/stamparm/maltrail.git
REPO=${MALTRAIL_REPO:-$HOME_REPO}
RELEASES=${MALTRAIL_RELEASES:-https://github.com/stamparm/maltrail/releases}
PREFIX=${MALTRAIL_PREFIX:-/opt/maltrail}
CONF=${MALTRAIL_CONF:-}  # an older version's maltrail.conf; empty: the one its units name, or /etc/maltrail.conf
REF=${MALTRAIL_REF:-}    # empty: the latest release, resolved by resolve_ref
ROLE=${MALTRAIL_ROLE:-}    # empty: what is installed here already, or both
SENSOR_BIN=${MALTRAIL_SENSOR_BIN:-}
# Where the sensor is linked so it can be run by name. /usr/local/bin everywhere except NetBSD,
# whose convention is /usr/pkg/bin and which has no /usr/local/bin to link into.
case $(uname -s) in
    NetBSD) SENSOR_LINK=/usr/pkg/bin/maltrail-sensor ;;
    *)      SENSOR_LINK=/usr/local/bin/maltrail-sensor ;;
esac
COMMAND_LINK=$(dirname "$SENSOR_LINK")/maltrail
# What was installed here, for an uninstall. Not in $STATE_DIR: that belongs to the service's user, who could
# name anything there and have root remove it, or make root write through a link.
RECORD=${SENSOR_LINK%/bin/*}/share/maltrail/installed-prefix
LOG_DIR=${MALTRAIL_LOG_DIR:-/var/log/maltrail}
STATE_DIR=${MALTRAIL_STATE_DIR:-/var/lib/maltrail}
RUN_USER=${MALTRAIL_USER:-maltrail}
UNIT_DIR=${MALTRAIL_UNIT_DIR:-/etc/systemd/system}
UNIT_DIR_SET=0
PREFIX_SET=0
REPO_SET=0
FORCE=0
IN_PLACE=0
SERVICE=1
DRY=0
UNINSTALL=0
PYTHON=""
GENERATED_PASSWORD=""
DASHBOARD_LINK=""
OLD_SENSOR=0
DOWNLOADED=""       # the folder it was downloaded to
FRESH=""            # a new tree that is not in its place yet
CHANGED=0
PKG=""
warned=0

say()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { warned=$((warned + 1)); printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
# However it ends. An installer that stops halfway has to say what that means for what is there already.
finished() {
    [ -z "$DOWNLOADED" ] || rm -rf "$DOWNLOADED"
    [ -z "$FRESH" ] || rm -rf "$FRESH"          # half of it may be what filled the disk
    if [ "$1" = 0 ] || [ "$DRY" = 1 ] || [ "$UNINSTALL" = 1 ] || [ ! -f "$PREFIX/server.py" ]; then return 0; fi
    if [ "$CHANGED" = 0 ]; then warn "Your Maltrail in $PREFIX was not changed and goes on as before. Run this again later."
    else warn "This did not finish. Run the same command again to complete it, your settings and events are safe."; fi
}
have() { command -v "$1" >/dev/null 2>&1; }

# Every mutating command goes through this, which is what makes --dry-run honest rather than a
# best-effort approximation of what would happen.
run() {
    if [ "$DRY" = 1 ]; then
        printf '    + %s\n' "$*"
        return 0
    fi
    "$@"
}

# Same, but the command's own chatter is only shown if it FAILS. A package manager unpacking 46
# dependencies is not information; its error message is.
run_quiet() {
    if [ "$DRY" = 1 ]; then
        printf '    + %s\n' "$*"
        return 0
    fi
    _log=$(mktemp)
    if "$@" >"$_log" 2>&1; then
        rm -f "$_log"
        return 0
    fi
    printf '\n--- output of: %s ---\n' "$*" >&2
    cat "$_log" >&2
    rm -f "$_log"
    return 1
}

usage() {
    [ -f "$0" ] || die "piped into a shell there is no text to show. The options: https://github.com/stamparm/maltrail/blob/master/docs/installation.md"
    sed -n '3,23p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
}

parse_args() {
    while [ $# -gt 0 ]; do
        case $1 in
            --role)        ROLE=$2; shift 2 ;;
            --role=*)      ROLE=${1#*=}; shift ;;
            --ref|--version) REF=$2; shift 2 ;;
            --ref=*)       REF=${1#*=}; shift ;;
            --version=*)   REF=${1#*=}; shift ;;
            --prefix)      PREFIX=$2; PREFIX_SET=1; shift 2 ;;
            --prefix=*)    PREFIX=${1#*=}; PREFIX_SET=1; shift ;;
            --conf)        CONF=$2; shift 2 ;;
            --conf=*)      CONF=${1#*=}; shift ;;
            --sensor-bin)  SENSOR_BIN=$2; shift 2 ;;
            --sensor-bin=*) SENSOR_BIN=${1#*=}; shift ;;
            --repo)        REPO=$2; REPO_SET=1; shift 2 ;;
            --repo=*)      REPO=${1#*=}; REPO_SET=1; shift ;;
            --force)       FORCE=1; shift ;;
            --unit-dir)    UNIT_DIR=$2; UNIT_DIR_SET=1; shift 2 ;;
            --unit-dir=*)  UNIT_DIR=${1#*=}; UNIT_DIR_SET=1; shift ;;
            --no-service)  SERVICE=0; shift ;;
            --dry-run)     DRY=1; shift ;;
            --uninstall)   UNINSTALL=1; shift ;;
            -h|--help)     usage ;;
            *)             die "unknown option '$1' (try --help)" ;;
        esac
    done
    case $ROLE in
        server|sensor|both|"") ;;
        *) die "--role must be server, sensor or both (got '$ROLE')" ;;
    esac
}

# Someone who has already cloned the repository will type `sudo sh install.sh` in it, because that
# is what a file called install.sh invites. Cloning a SECOND copy into /opt/maltrail behind their
# back would be confusing; touching their git state would be worse. So when this script is a file
# inside a Maltrail checkout, that checkout IS the installation - nothing is cloned, fetched or
# reset. Passing --repo or --prefix asks for the clone explicitly and turns this off.
#
# `curl | sh` never matches: $0 is "sh" or "-" there, not a readable file.
detect_in_place() {
    [ "$PREFIX_SET" = 0 ] || return 0
    [ "$REPO_SET" = 0 ] || return 0
    [ -n "${0:-}" ] && [ -f "$0" ] || return 0
    _dir=$(CDPATH='' cd -- "$(dirname -- "$0")" 2>/dev/null && pwd) || return 0
    [ -d "$_dir/.git" ] && [ -f "$_dir/server.py" ] && [ -d "$_dir/core" ] || return 0
    IN_PLACE=1
    PREFIX=$_dir
}

need_root() {
    [ "$(id -u)" = 0 ] && return 0
    if have sudo; then
        die "this needs root. Re-run with: curl -fsSL <url> | sudo sh"
    fi
    die "this needs root, and sudo is not installed. Run it as root."
}

# ---------------------------------------------------------------------------------------------
# dependencies
# ---------------------------------------------------------------------------------------------
# Which OS family this is. Nothing here assumed anything but Linux, and everything it assumed -
# systemd, /proc, setcap, six Linux package managers - is genuinely Linux. The sensor itself is
# not: it captures through libpcap, which is native on macOS and the BSDs.
OS=$(uname -s 2>/dev/null || printf 'Linux')

detect_pkg() {
    # BSD and macOS first: a Homebrew user can have GNU tools on PATH, and matching apt-get on a
    # Mac because someone installed it would be a worse guess than matching brew.
    case $OS in
        FreeBSD)  have pkg && { PKG=pkg; return 0; } ;;
        NetBSD)   have pkgin && { PKG=pkgin; return 0; } ;;
        OpenBSD)  have pkg_add && { PKG=pkg_add; return 0; } ;;
        Darwin)   have brew && { PKG=brew; return 0; }
                  warn "Homebrew not found; install git, python3 and libpcap yourself, or install brew"
                  PKG=""; return 0 ;;
    esac
    for m in apt-get dnf yum zypper apk pacman; do
        have "$m" && { PKG=$m; return 0; }
    done
    PKG=""
    warn "no known package manager found; assuming git, python3, libpcap and setcap are present"
}

pkg_install() {
    [ -n "$PKG" ] || return 0
    case $PKG in
        apt-get)
            run_quiet env DEBIAN_FRONTEND=noninteractive apt-get update -qq
            run_quiet env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$@"
            ;;
        dnf)    run_quiet dnf install -y -q "$@" ;;
        yum)    run_quiet yum install -y -q "$@" ;;
        zypper) run_quiet zypper --quiet --non-interactive install --no-recommends "$@" ;;
        apk)    run_quiet apk add --no-cache -q "$@" ;;
        # -Sy without -u is a partial upgrade, which Arch does not support: on a box behind its
        # package lists a dependency can need a newer library than the installed one (OpenSSL's
        # move to the openssl-3 package, Nov 2026, failed with "conflicting files"). Upgrading the
        # whole system is the owner's call, not an installer's, so say what to run instead.
        pacman)
            run_quiet pacman -Sy --needed --noconfirm --quiet "$@" ||
                die "pacman could not install the dependencies. On Arch this usually means the system is behind its package lists: run 'pacman -Syu', then this installer again"
            ;;
        pkg)    run_quiet env ASSUME_ALWAYS_YES=yes pkg install -y "$@" ;;
        pkgin)  run_quiet pkgin -y install "$@" ;;
        pkg_add) run_quiet pkg_add "$@" ;;
        # brew refuses to run as root, and install.sh is normally run with sudo. Drop back to the
        # invoking user rather than failing the whole install on a Mac.
        brew)
            if [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ]; then
                run_quiet sudo -u "$SUDO_USER" env HOMEBREW_NO_INSTALL_UPGRADE=1 brew install "$@"
            else
                run_quiet env HOMEBREW_NO_INSTALL_UPGRADE=1 brew install "$@"
            fi
            ;;
    esac
}

# libpcap and setcap are packaged under a different name almost everywhere, which is exactly the
# kind of detail that turns "curl | sh" into a support thread.
ensure_deps() {
    say "installing dependencies ($PKG)"

    # curl is asked for only when it is MISSING. RHEL 9 minimal images ship curl-minimal, which
    # provides /usr/bin/curl and CONFLICTS with the curl package - so `dnf install ... curl ...`
    # fails the ENTIRE transaction and git, python3 and libpcap are not installed either. The
    # installer then dies having changed nothing, on a distribution family the README claims to
    # support. Rocky 9 and AlmaLinux 9 both did exactly that.
    _curl=""
    have curl || _curl="curl"

    case $PKG in
        apt-get) pkg_install git ca-certificates $_curl tar gzip python3 libpcap0.8 libcap2-bin ;;
        # util-linux: su, which as_user() needs. Fedora 45's image ships without it, and the
        # in-place readability check then warned that the service account could not read the tree.
        dnf|yum) pkg_install git ca-certificates $_curl tar gzip python3 libpcap libcap util-linux ;;
        zypper)  pkg_install git-core ca-certificates $_curl tar gzip python3 libpcap1 libcap-progs ;;
        apk)     pkg_install git ca-certificates $_curl tar gzip python3 libpcap libcap ;;
        pacman)  pkg_install git ca-certificates $_curl tar gzip python libpcap libcap ;;
        # The BSDs ship libpcap in base, and there is no setcap - privilege for capture is a BPF
        # device permission, not a file capability.
        # FreeBSD's python3 does NOT include the sqlite3 module - it is a separate port, and
        # without it server.py dies on `import sqlite3` before it can serve anything. The port is
        # named for the interpreter version, so it is derived rather than guessed.
        pkg)
            pkg_install git python3
            _pyv=$(python3 -c 'import sys; print("%d%d" % sys.version_info[:2])' 2>/dev/null || printf '')
            [ -n "$_pyv" ] && pkg_install "py${_pyv}-sqlite3"
            ;;
        pkgin)   pkg_install git python311 ;;
        pkg_add) pkg_install git python3 ;;
        # Only what is missing, and never an upgrade. libpcap is part of macOS, and git and python3
        # come with the Command Line Tools. Homebrew stopped building bottles for Intel Macs
        # (Sep 2026), so `brew install git python3 libpcap` there compiled git, Python and OpenSSL
        # from source - 45-54 min in CI - and upgraded an operator's own packages on the way.
        brew)
            _need=""
            git --version >/dev/null 2>&1 || _need="git"
            python3 -c 'import sqlite3' >/dev/null 2>&1 || _need="$_need python3"
            # shellcheck disable=SC2086 # word splitting is the point: zero, one or two names
            [ -z "$_need" ] || pkg_install $_need
            ;;
    esac

    # A dry run installed nothing, so a tool it would install is still missing - which is the point
    # of a dry run on a fresh box, not a reason to stop before showing the rest.
    for tool in git tar; do
        have "$tool" || [ "$DRY" = 1 ] || die "'$tool' is still missing after installing dependencies"
    done
    have curl || have wget || die "neither curl nor wget is available"
}

# The interpreter the units will name explicitly. 3.6 is the floor (RHEL 8 / CentOS 7 / Leap 15 /
# Amazon Linux 2 ship it as python3), so on any current distribution the default is fine - but a
# box whose `python3` is 2.7, or a `python3` that is not Python at all, must not be discovered as
# usable and then fail later with an empty trail set.
detect_python() {
    for candidate in python3 python3.13 python3.12 python3.11 python3.10 python3.9 python3.8 python3.7 python3.6; do
        have "$candidate" || continue
        if "$candidate" -c 'import sys; sys.exit(0 if sys.version_info[:2] >= (3, 6) else 1)' 2>/dev/null; then
            PYTHON=$(command -v "$candidate")
            info "python: $PYTHON ($("$PYTHON" -V 2>&1))"
            return 0
        fi
    done
    die "no Python 3.6+ found; the server runs on it and the sensor needs it to build trails"
}

# ---------------------------------------------------------------------------------------------
# source
# ---------------------------------------------------------------------------------------------
# clone_tree <folder>
clone_tree() {
    say "cloning $REPO (ref: $REF, shallow)"
    run mkdir -p "$(dirname "$1")"
    case $REF in
        # A commit SHA is not a branch, so --branch rejects it. Fetching it explicitly also
        # covers a detached HEAD, which is what CI checkouts hand us.
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*)
            if git -C / ls-remote --exit-code --heads "$REPO" "$REF" >/dev/null 2>&1; then
                run git -c advice.detachedHead=false clone --depth 1 --branch "$REF" --quiet "$REPO" "$1"
            else
                run git -c advice.detachedHead=false clone --depth 1 --quiet "$REPO" "$1"
                run git -C "$1" fetch --depth 1 --quiet origin "$REF"
                run git -C "$1" checkout --quiet --detach FETCH_HEAD
            fi
            ;;
        *)  run git -c advice.detachedHead=false clone --depth 1 --branch "$REF" --quiet "$REPO" "$1" ;;
    esac
}

# Up to 3.7 the tree belonged to the service user. This script and 'maltrail' run its code as root, so a
# git hook or a json.py left there by whoever took that user over would run as root too. Such a tree is
# not updated but replaced. The old one stays beside it: what an operator keeps in there is not ours to judge.

# Prints the uid of the first thing in there that is not root's. Not with find: Tumbleweed's image has none.
foreign_owner() {
    "$PYTHON" -I - "$PREFIX" <<'PY'
import os, sys
for folder, folders, files in os.walk(sys.argv[1] + "/"):
    for name in [folder] + [os.path.join(folder, _) for _ in folders + files]:
        uid = os.lstat(name).st_uid
        if uid:
            print(uid)
            sys.exit()
PY
}

# carry_over <old tree> <new tree> <uid>: own trails, an old maltrail.conf (as maltrail.conf.old) and the
# files it names. Data only, and read with the rights of the old tree's owner: a link there shows no more
# than its owner could see anyway.
carry_over() {
    "$PYTHON" -I - "$1" "$2" "$3" "$CONF" <<'PY'
import os, stat, sys
tree, fresh, uid, conf = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
found, failed = {}, []

def read(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise OSError("not a plain file")
        return f.read()

def take(name):
    if name not in found and not os.path.lexists(os.path.join(fresh, name)):
        try:
            found[name] = read(os.path.join(tree, name))
        except (IOError, OSError) as ex:
            failed.append("%s (%s)" % (ascii(name), ex.strerror or ex))

def take_folder(name):
    for folder, _, files in os.walk(os.path.join(tree, name)):
        for each in files:
            if not each.endswith((".py", ".pyc")):
                take(os.path.relpath(os.path.join(folder, each), tree))

inside = os.path.realpath(conf).startswith(tree + "/")
text = b"" if inside or not os.path.isfile(conf) else read(os.path.realpath(conf))
os.setgroups([])
os.setegid(os.lstat(tree).st_gid)
os.seteuid(uid)
if inside and os.path.isfile(conf):
    text = found["maltrail.conf.old"] = read(os.path.realpath(conf))
take_folder("trails/custom")
for line in text.decode("utf8", "replace").splitlines():
    value = (line.split("#")[0].split(None, 1) + ["", ""])[1].strip()
    path = os.path.realpath(os.path.join(tree, value))
    if value and path.startswith(tree + "/") and os.path.exists(path):
        name = os.path.relpath(path, tree)
        if os.path.isdir(path):
            take_folder(name)
        elif not name.endswith((".py", ".pyc")):
            take(name)
os.seteuid(0)
os.setegid(0)
os.umask(0o077)
for name, content in found.items():
    path = os.path.join(fresh, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(content)
    print("    taken over: %s" % ascii(name))
for each in failed:
    print("    NOT taken over: %s" % each)
PY
}

# replace_tree <uid>
replace_tree() {
    tree=$(cd "$PREFIX" && pwd -P)      # it may be a link to another disk
    fresh="$tree.new"
    kept="$tree.old-$(date +%Y%m%d-%H%M%S)"
    if [ "$1" = 0 ]; then say "replacing $PREFIX, which is no git checkout"
    else say "replacing $PREFIX, which did not belong to root"; fi
    run rm -rf "$fresh"
    FRESH=$fresh
    clone_tree "$fresh"
    [ "$DRY" = 1 ] && return 0
    [ -f "$fresh/server.py" ] || die "$fresh/server.py missing after checkout"
    carry_over "$tree" "$fresh" "$1"
    if [ -f "$fresh/maltrail.conf.old" ]; then CONF="$PREFIX/maltrail.conf.old"; fi
    if [ -n "$SENSOR_BIN" ]; then       # now, so that there is no moment without one
        mkdir -p "$fresh/sensor/target/release"
        install -m 0755 "$SENSOR_BIN" "$fresh/sensor/target/release/maltrail-sensor"
    fi
    CHANGED=1
    mv "$tree" "$kept"
    if ! mv "$fresh" "$tree"; then
        mv "$kept" "$tree"
        die "could not put the new version at $tree, so the old one is back"
    fi
    FRESH=""
    warn "the old folder is kept as $kept. Remove it when there is nothing of yours in it."
}

# Git runs what the configuration of a tree names, so root never asks it about somebody else's. replace_tree brings
# the file of such a tree along.
conf_edited() {
    # shellcheck disable=SC2012 # not find: Tumbleweed's image has none
    [ "$IN_PLACE" = 1 ] || [ "$(ls -nd "$PREFIX/.git" 2>/dev/null | awk '{print $3}')" = 0 ] || return 1
    [ -n "$(tree_git status --porcelain --untracked-files=no -- maltrail.conf 2>/dev/null)" ]
}

clone_or_update() {
    if [ "$IN_PLACE" = 1 ]; then
        say "installing from this checkout: $PREFIX"
        info "not cloning, fetching or resetting anything - it is your working tree"
        info "(pass --prefix to install a separate copy instead)"
        return 0
    fi
    owner=""
    # an assignment of its own, so that a check that cannot run ends the script
    if [ -d "$PREFIX" ]; then owner=$(foreign_owner); fi
    if [ -n "$owner" ] && { [ "$DRY" = 1 ] || ! rmdir "$PREFIX" 2>/dev/null; }; then       # an empty one is just made anew
        [ -f "$PREFIX/server.py" ] || die "$PREFIX is not empty and holds no Maltrail, choose another --prefix"
        replace_tree "$owner"
    elif [ -d "$PREFIX/.git" ]; then
        say "updating $PREFIX (ref: $REF)"
        # Set up by hand, as the README of 3.x said: the settings are an edited maltrail.conf in here.
        # It was "local changes, not updated", and --force threw them away.
        if [ "$CONF" = "$PREFIX/maltrail.conf" ] && [ "$DRY" = 0 ] && conf_edited; then
            CHANGED=1
            cp -p "$CONF" "$CONF.old"
            info "your maltrail.conf is kept as $CONF.old"
            tree_git checkout --quiet -- maltrail.conf
            CONF=$CONF.old
        fi
        # A dirty tree is not ours to throw away. CUSTOM_TRAILS_DIR now defaults outside the
        # checkout, but an existing install may still have trails/custom/*.txt - an operator's OWN
        # indicators - are untracked, so `git clean -fd` would delete them, and local edits to
        # tracked files would go under `reset --hard`. Upgrade only what is clean, and say what was
        # skipped; --force is the way to say "yes, discard it".
        if [ "$FORCE" = 0 ] && [ -n "$(tree_git status --porcelain --untracked-files=no 2>/dev/null)" ]; then
            warn "$PREFIX has local changes, so it was NOT updated:"
            tree_git status --short --untracked-files=no 2>/dev/null | sed 's/^/        /' >&2
            warn "commit or move them, or re-run with --force to discard them."
            return 0
        fi
        run rm -f "$PREFIX/.git/index.lock"       # left by a run that was killed, it stopped every later one
        run tree_git remote set-url origin "$REPO"
        run tree_git fetch --depth 1 --quiet origin "$REF"
        CHANGED=1
        # reset, not merge: a half-applied merge is worse than a replaced tree, and operator
        # configuration lives in $CONF precisely so this cannot reach it.
        run tree_git checkout --quiet --force --detach FETCH_HEAD
        run tree_git reset --hard --quiet FETCH_HEAD
    elif [ -f "$PREFIX/server.py" ]; then       # unpacked from an archive
        replace_tree 0
    else
        # beside it and then renamed: killed in the middle, a clone looked like a tree with local changes
        if [ "$DRY" = 0 ] && [ -d "$PREFIX" ] && ! rmdir "$PREFIX" 2>/dev/null; then
            [ -z "$(ls -A "$PREFIX")" ] || die "$PREFIX is not empty and holds no Maltrail, choose another --prefix"
            clone_tree "$PREFIX"            # a mount point, or a link to an empty folder
        else
            run rm -rf "$PREFIX.new"
            clone_tree "$PREFIX.new"
            run mv "$PREFIX.new" "$PREFIX"
        fi
    fi
    if [ "$DRY" = 1 ]; then return 0; fi
    [ -f "$PREFIX/server.py" ] || die "$PREFIX/server.py missing after checkout"
    # A release candidate carries the VERSION of the release after it, so 'maltrail update' reads here what this is
    printf '%s\n' "$REF" > "$PREFIX/.release"
}

# ---------------------------------------------------------------------------------------------
# sensor binary
# ---------------------------------------------------------------------------------------------
# Does this 32-bit ARM CPU run the ARMv7 build? It is compiled for a Cortex-A7 (the Pi 2), which
# means NEON, VFPv4 and hardware integer divide - and "armv7l" alone does not promise those: a
# Cortex-A9 has no divide or VFPv4, and some ARMv7 boards (Tegra 2, Armada XP) have no NEON. Such a
# CPU would die on the first of those instructions, so anything not reporting all three gets the
# ARMv6 build, which every 32-bit ARM runs.
arm_runs_armv7_build() {
    features=$(grep -m1 '^Features' /proc/cpuinfo 2>/dev/null) || return 1
    for feature in neon vfpv4 idiva; do
        case " $features " in *" $feature "*) ;; *) return 1 ;; esac
    done
}

target_triple() {
    machine=$(uname -m)
    # A 64-bit kernel under a 32-bit userland (Raspberry Pi OS 32-bit on a Pi 3/4/5) says aarch64,
    # but an aarch64 binary has no loader there. The userland decides - and the CPU is an ARMv8
    # core, which runs everything the ARMv7 build uses.
    if [ "$OS" = Linux ] && [ "$(getconf LONG_BIT 2>/dev/null)" = 32 ]; then
        case $machine in aarch64|arm64) machine=armv8l ;; esac
    fi
    case $machine in
        x86_64|amd64)  arch=x86_64 ;;
        aarch64|arm64) arch=aarch64 ;;
        # Two static builds for 32-bit ARM: ARMv7 with NEON for the Pi 2 and later, ARMv6 for the
        # Pi 1, the Zero and any ARMv7 CPU without what the ARMv7 build assumes. Static musl, so
        # both run on glibc systems (Raspberry Pi OS, DietPi) and musl ones alike.
        armv8l) [ "$OS" = Linux ] && printf 'armv7-unknown-linux-musleabihf'; return ;;
        armv7l)
            [ "$OS" = Linux ] || return
            if arm_runs_armv7_build; then
                printf 'armv7-unknown-linux-musleabihf'
            else
                printf 'arm-unknown-linux-musleabihf'
            fi
            return ;;
        armv6l) [ "$OS" = Linux ] && printf 'arm-unknown-linux-musleabihf'; return ;;
        *)             printf ''; return ;;
    esac

    # The OS and the libc are both part of the target, not reasons to give up. Alpine used to be
    # told to install a Rust toolchain and build its own, and macOS and FreeBSD were not
    # considered at all. The release ships all four families now, and docs/compat records each of
    # them installing and running.
    case $OS in
        Darwin)  printf '%s-apple-darwin' "$arch" ; return ;;
        FreeBSD) printf '%s-unknown-freebsd' "$arch" ; return ;;
    esac

    libc=gnu
    is_musl && libc=musl
    printf '%s-unknown-linux-%s' "$arch" "$libc"
}

is_musl() {
    # A gnu-target binary cannot run on musl, and the failure ("not found" from the loader) tells
    # the operator nothing. Detect it and say so instead.
    [ -n "$(find /lib /usr/lib -maxdepth 1 -name 'ld-musl-*' -print -quit 2>/dev/null)" ] && return 0
    if have ldd; then ldd --version 2>&1 | head -1 | grep -qi musl && return 0; fi
    return 1
}

fetch() { # url dest
    if have curl; then run curl -fsSL --retry 3 -o "$2" "$1"
    else run wget -qO "$2" "$1"; fi
}

sha256_of() { # nothing where no tool can tell. macOS and the BSDs have no sha256sum
    if have sha256sum; then sha256sum "$1"; elif have shasum; then shasum -a 256 "$1"; elif have sha256; then sha256 -q "$1"; fi | cut -d' ' -f1
}

latest_tag() {
    # Follow the /releases/latest redirect rather than calling the API: no rate limit, no token.
    if have curl; then
        curl -fsSLI -o /dev/null -w '%{url_effective}' "$RELEASES/latest" 2>/dev/null | sed -n 's#.*/tag/##p'
    else
        wget -qS --max-redirect 5 -O /dev/null "$RELEASES/latest" 2>&1 | sed -n 's/.*[Ll]ocation:.*\/tag\///p' | tail -1 | tr -d '\r'
    fi
}

# The default ref is the latest release, not master. The prebuilt sensor only exists for releases,
# so a master tree got the latest release's binary: a server and a maltrail.conf newer than the
# sensor reading it, whose new options that sensor ignores with a warning nobody sees - an option
# that exists only in the source, the way this project's detections have gone quiet before. A
# fork (--repo) that has not got the tag keeps master, and says so.
resolve_ref() {
    [ -z "$REF" ] || return 0
    tag=$(latest_tag)
    # a fork may have no release, but if ours cannot be looked up then nothing else will be there either
    [ -n "$tag" ] || [ "$REPO" != "$HOME_REPO" ] || [ "$DRY" = 1 ] || die "the latest release could not be looked up at $RELEASES. Is the internet reachable from here?"
    if [ -n "$tag" ] && { ! have git || git -C / ls-remote --exit-code --tags "$REPO" "refs/tags/$tag" >/dev/null 2>&1; }; then
        REF=$tag
    else
        warn "could not find the latest release${tag:+ ($tag) in $REPO}; installing master"
        REF=master
    fi
}

# The release whose prebuilt sensor goes with the tree. A tree that is not a release (master, a
# branch, a commit) has none, so it gets the latest one - and is told that the two now differ.
sensor_release() {
    case $REF in
        "") version=$(latest_tag) ;;     # in place: a working tree, whatever it is
        [0-9]*.[0-9]*-rc[0-9]*) version=$REF ;;     # a release candidate has its own binaries
        master|main|*[!0-9.]*)
            version=$(latest_tag)
            [ -n "$version" ] && [ "$SENSOR_RELEASE_WARNED" = 0 ] && {
                SENSOR_RELEASE_WARNED=1
                warn "the tree is '$REF' but the prebuilt sensor is release $version; options newer than it are ignored"
                warn "for a matching sensor: cd $PREFIX/sensor && cargo build --release, or install with --ref $version"
            } ;;
        *) version=$REF ;;
    esac
}
SENSOR_RELEASE_WARNED=0

# Before anything is changed: what cannot be downloaded must not cost a machine the sensor that it has. An upgrade
# from 3.x replaces the tree, and with GitHub out of reach right then it ended up with none.
download_sensor() {
    triple=$(target_triple)
    if [ -z "$triple" ]; then
        warn "no prebuilt sensor for $(uname -m); build it with 'cd $PREFIX/sensor && cargo build --release'"
        return 1
    fi
    sensor_release
    [ -n "$version" ] || { warn "could not work out the latest release; skipping the sensor binary"; return 1; }

    name="maltrail-sensor-$version-$triple"
    url="$RELEASES/download/$version/$name.tar.gz"
    tmp=$(mktemp -d) || return 1
    DOWNLOADED=$tmp
    say "downloading sensor $version ($triple)"
    fetched=0
    fetch "$url" "$tmp/s.tar.gz" && fetched=1
    # Releases before 3.6 carry only the ARMv6 build, which every 32-bit Pi runs.
    if [ "$fetched" = 0 ] && [ "$triple" = armv7-unknown-linux-musleabihf ]; then
        triple=arm-unknown-linux-musleabihf
        name="maltrail-sensor-$version-$triple"
        url="$RELEASES/download/$version/$name.tar.gz"
        say "no ARMv7 build in $version; downloading the ARMv6 one"
        fetch "$url" "$tmp/s.tar.gz" && fetched=1
    fi
    if [ "$fetched" = 0 ]; then
        warn "the sensor could not be downloaded from $url"
        return 1
    fi
    # A detection engine downloaded over the network gets its checksum verified. A missing
    # checksum file is a warning, not a silent pass.
    if fetch "$url.sha256" "$tmp/s.sha256" 2>/dev/null && [ -s "$tmp/s.sha256" ]; then
        actual=$(sha256_of "$tmp/s.tar.gz")
        if [ -n "$actual" ]; then
            expected=$(cut -d' ' -f1 < "$tmp/s.sha256")
            [ "$expected" = "$actual" ] || die "sha256 mismatch for $name.tar.gz (expected $expected, got $actual)"
            info "sha256 verified"
        else
            warn "no tool for sha256 here; checksum not verified"
        fi
    else
        warn "no published checksum for $name.tar.gz; not verified"
    fi
    # Checked here: 'set -e' does not reach into this function, and without gzip (a minimal
    # openSUSE) this went on to "Maltrail installed" with no sensor on the disk.
    if ! { run tar -C "$tmp" -xzf "$tmp/s.tar.gz" && { [ "$DRY" = 1 ] || [ -s "$tmp/$name/maltrail-sensor" ]; }; }; then
        warn "the sensor could not be unpacked; run this again, or build it with 'cd $PREFIX/sensor && cargo build --release'"
        return 1
    fi
    SENSOR_BIN="$tmp/$name/maltrail-sensor"
}

install_sensor_binary() {
    [ -n "$SENSOR_BIN" ] || return 1        # download_sensor said why
    dest="$PREFIX/sensor/target/release/maltrail-sensor"      # the path the shipped systemd unit uses
    [ -n "$DOWNLOADED" ] || say "installing sensor binary from $SENSOR_BIN"
    # beside it and then renamed: with a full disk the one that is there stays
    if ! { run mkdir -p "$(dirname "$dest")" && run install -m 0755 "$SENSOR_BIN" "$dest.new" && run mv -f "$dest.new" "$dest"; }; then
        rm -f "$dest.new"
        die "the sensor could not be written to $dest"
    fi

    # /usr/local/bin is not guaranteed to exist. NetBSD keeps third-party binaries in
    # /usr/pkg/bin and ships no /usr/local/bin, so this failed with "No such file or directory",
    # the sensor never reached PATH, and every later check that invoked it by name concluded the
    # platform had no usable sensor at all.
    run mkdir -p "$(dirname "$SENSOR_LINK")"
    # A wrapper, not a symlink: run by hand it has to use what the service uses. -c still wins.
    if has_settings; then write_wrapper "$SENSOR_LINK" MALTRAIL_STATE_DIR "$STATE_DIR" "'$dest'"
    else write_wrapper "$SENSOR_LINK" MALTRAIL_CONFIG "$CONF" "'$dest'"; fi
    link_libpcap_soname "$dest"
    verify_sensor "$dest" || true
    # The sensor of a release before 4.0 reads a maltrail.conf only, and says nothing about the rest.
    if [ "$DRY" = 0 ] && has_settings && ! grep -q 'settings\.json' "$dest"; then
        OLD_SENSOR=1
        write_wrapper "$SENSOR_LINK" MALTRAIL_CONFIG "$(old_sensor_conf)" "'$dest'"
        warn "this sensor is older than the tree and does not know the dashboard's settings. It uses $(old_sensor_conf)"
    fi
    # Capture without root. Systemd grants these through AmbientCapabilities, but a manual run
    # needs them on the file, and this is also what `-T` checks.
    if have setcap; then
        run setcap cap_net_raw,cap_net_admin=eip "$dest" || warn "setcap failed; the sensor will need root to capture"
    else
        warn "setcap not found; the sensor will need root to capture"
    fi
    return 0
}

# A prebuilt binary carries the libpcap SONAME of the distribution it was BUILT on, and those
# differ: Debian and Ubuntu ship libpcap 1.x under the historical name libpcap.so.0.8, while
# Fedora, RHEL and SUSE use upstream's libpcap.so.1. Same library, same ABI - the loader just
# cannot find that name, and says so in a way that reads like the library is missing entirely:
#
#     error while loading shared libraries: libpcap.so.0.8: cannot open shared object file
#
# So link the name to the file that is actually installed. This is the kind of thing an installer
# exists to absorb; leaving it to the operator is how "curl | sh" earns its reputation.
#
# Binaries released after this was written link libpcap statically and never reach here; this is
# still what makes an older release, or a binary passed with --sensor-bin, work.
link_libpcap_soname() {
    have ldd || return 0
    [ "$DRY" = 1 ] && return 0
    missing=$(ldd "$1" 2>/dev/null | awk '/=> not found/ {print $1}')
    for lib in $missing; do
        case $lib in
            libpcap.so.*) ;;
            *) warn "$1 needs '$lib', which is not installed"; continue ;;
        esac
        linked=0
        # Architecture-matched directory FIRST. `/usr/lib/*` sorts alphabetically, so on a
        # multiarch Debian or Ubuntu that also has the i386 libpcap installed it reaches
        # i386-linux-gnu before x86_64-linux-gnu -- and a 32-bit library linked under the name a
        # 64-bit sensor wants leaves the sensor just as dead, with a symlink now suggesting
        # otherwise.
        for dir in "/usr/lib/$(uname -m)-linux-gnu" /usr/lib64 /usr/lib /lib64 /lib /usr/lib/*; do
            [ -d "$dir" ] || continue
            for candidate in "$dir"/libpcap.so.1* "$dir"/libpcap.so.0.8*; do
                [ -e "$candidate" ] || continue
                [ "$(basename "$candidate")" = "$lib" ] && continue    # that is the name we lack
                # Try it, then ASK THE LOADER. Picking by name cannot tell 32-bit from 64-bit,
                # and this is the one question that actually matters.
                run ln -sf "$candidate" "$dir/$lib"
                if have ldconfig; then run ldconfig >/dev/null 2>&1 || true; fi
                if ldd "$1" 2>/dev/null | awk -v l="$lib" '$1 == l && /not found/ { bad = 1 } END { exit !bad }'; then
                    run rm -f "$dir/$lib"
                    if have ldconfig; then run ldconfig >/dev/null 2>&1 || true; fi
                    continue
                fi
                say "linked $lib -> $candidate (this distribution names libpcap differently)"
                linked=1
                break
            done
            [ "$linked" = 1 ] && break
        done
        [ "$linked" = 1 ] ||
            warn "the sensor needs '$lib' and no usable libpcap was found; install your libpcap package"
    done
}

# Whatever produced the binary - a download, --sensor-bin, a local build - the only thing that
# settles whether it works here is running it. A sensor that cannot exec is the worst outcome of an
# install: everything looks done, and nothing is ever detected. So say so, in the operator's terms.
verify_sensor() {
    [ "$DRY" = 1 ] && return 0
    if out=$("$1" --version 2>&1); then
        info "sensor:  $out"
        return 0
    fi
    case $out in
        *GLIBC_*)
            warn "the prebuilt sensor needs a newer glibc than this system provides:"
            warn "  $(printf '%s' "$out" | head -1)"
            ;;
        *"not found"*|*"No such file"*|*"cannot execute"*)
            if is_musl; then
                warn "the musl sensor did not start on this musl system - that is a packaging bug, not your setup."
                warn "build it meanwhile: apk add cargo libpcap-dev && cd $PREFIX/sensor && cargo build --release"
                return 1
            fi
            warn "the sensor did not start: $(printf '%s' "$out" | head -1)"
            ;;
        *)  warn "the sensor did not start: $(printf '%s' "$out" | head -1)" ;;
    esac
    warn "build it from source here: cd $PREFIX/sensor && cargo build --release"
    warn "the SERVER is unaffected and is installed."
    return 1
}

# ---------------------------------------------------------------------------------------------
# user, directories, configuration
# ---------------------------------------------------------------------------------------------
ensure_user() {
    if id "$RUN_USER" >/dev/null 2>&1; then
        info "user $RUN_USER exists"
        return 0
    fi
    say "creating system user $RUN_USER"
    # The group is not optional: the units say Group=maltrail, and useradd only creates a matching
    # group on distributions that default to per-user groups.
    if have pw; then           # FreeBSD
        run pw groupadd "$RUN_USER" 2>/dev/null || true
        run pw useradd "$RUN_USER" -g "$RUN_USER" -d "$STATE_DIR" -s /usr/sbin/nologin -c "Maltrail"
    elif [ "$OS" = "NetBSD" ] || [ "$OS" = "OpenBSD" ]; then
        # Both ship groupadd/useradd, but they are the BSD ones: no --system, no --gid, no
        # --home-dir. The GNU branch below would fail on the very first option.
        run groupadd "$RUN_USER" 2>/dev/null || true
        run useradd -g "$RUN_USER" -d "$STATE_DIR" -s /sbin/nologin -c "Maltrail" "$RUN_USER"
    elif have groupadd; then
        run groupadd --system "$RUN_USER" 2>/dev/null || true
        run useradd --system --gid "$RUN_USER" --no-create-home --home-dir "$STATE_DIR" --shell /sbin/nologin "$RUN_USER"
    elif have addgroup; then   # busybox / Alpine
        run addgroup -S "$RUN_USER" 2>/dev/null || true
        run adduser -S -D -H -G "$RUN_USER" -h "$STATE_DIR" -s /sbin/nologin "$RUN_USER"
    elif have dscl; then       # macOS: no useradd at all, a daemon account is built by hand
        # Group and user get ids from their OWN free-id search: sharing one number worked until it
        # collided, and the first attempt swallowed the failure with `|| true`, so the group was
        # never created and the install died later on `install: unknown group maltrail` - a message
        # that says nothing about what actually went wrong.
        _gid=$(dscl . -list /Groups PrimaryGroupID 2>/dev/null | awk '{print $2}' | sort -n \
               | awk 'BEGIN{n=200} $1==n {n++} END{print n}')
        _uid=$(dscl . -list /Users UniqueID 2>/dev/null | awk '{print $2}' | sort -n \
               | awk 'BEGIN{n=200} $1==n {n++} END{print n}')
        run dscl . -create "/Groups/$RUN_USER" PrimaryGroupID "$_gid"
        run dscl . -create "/Groups/$RUN_USER" Password '*' || true
        run dscl . -create "/Users/$RUN_USER"
        run dscl . -create "/Users/$RUN_USER" RealName "Maltrail"
        run dscl . -create "/Users/$RUN_USER" UniqueID "$_uid"
        run dscl . -create "/Users/$RUN_USER" PrimaryGroupID "$_gid"
        run dscl . -create "/Users/$RUN_USER" UserShell /usr/bin/false
        run dscl . -create "/Users/$RUN_USER" NFSHomeDirectory "$STATE_DIR"
        # Directory Services caches, and everything after this asks getgrnam() for the group.
        dscacheutil -flushcache 2>/dev/null || true
        if [ "$DRY" = 0 ] && ! dscl . -read "/Groups/$RUN_USER" >/dev/null 2>&1; then
            die "could not create the '$RUN_USER' group with dscl; create it manually"
        fi
    elif have pkg_add || have pkgin; then   # NetBSD / OpenBSD
        run groupadd "$RUN_USER" 2>/dev/null || true
        run useradd -g "$RUN_USER" -d "$STATE_DIR" -s /sbin/nologin "$RUN_USER"
    else
        die "no way to create a user on this system ($OS); create the '$RUN_USER' user manually"
    fi
}

# `su -s SHELL` is a GNU coreutils extension. BSD and macOS su read the shell from the account and
# reject -s outright - 'su: illegal option -- s' on macOS, 'su: unknown login: /bin/sh' on FreeBSD,
# both of which look like a broken user rather than a broken command line. The service account has
# nologin as its shell precisely so it cannot be used, so -m (keep environment, use the CALLER's
# shell) is the portable way to run one command as it.
# git on the managed tree. Up to 3.7 it belonged to $RUN_USER and this runs as root, so
# git 2.35.2+ refused it as "dubious ownership" and every re-run died - while the dirty check, whose
# error goes to /dev/null, read the refusal as a clean tree. -c is protected configuration.
tree_git() {
    git -c safe.directory="$PREFIX" -C "$PREFIX" "$@"
}

as_user() {
    _who=$1; shift
    case $OS in
        Linux)  su -s /bin/sh "$_who" -c "$*" ;;
        *)      su -m "$_who" -c "$*" ;;
    esac
}

ensure_dirs() {
    say "creating $LOG_DIR and $STATE_DIR"
    for d in "$LOG_DIR" "$STATE_DIR"; do
        # Run by hand as root before: the service could not write to its files, and did not start.
        # Only folders of our own: with LOG_DIR=/var/log this would give away everybody's.
        case $d in */*maltrail*)
            # shellcheck disable=SC2012 # not find: Tumbleweed's image has none
            if [ -d "$d" ] && [ ! -L "$d" ] && [ "$(ls -nd "$d" | awk '{print $3}')" = 0 ]; then run chown -Rh "$RUN_USER:$RUN_USER" "$d"; fi ;;
        esac
        run install -d -o "$RUN_USER" -g "$RUN_USER" -m 0750 "$d"
    done
}

# The folder is that user's, who can have a link there: root followed it and wrote wherever it led.
put_as_user() { as_user "$RUN_USER" "umask 027; cat > '$2.new' && mv -f '$2.new' '$2'" < "$1"; }

seed_trail_cache() {
    # Static trails are fetched from their own repository at runtime, so a first start with no
    # network has nothing to match on - and the release that introduces that split is exactly the
    # one people will install offline. Seed the cache from the snapshot shipped with the release,
    # so a deployment detects from the moment it starts rather than from its first successful
    # update.
    #
    # Never fatal: a deployment with connectivity gets the current set on first update anyway, and
    # failing an install over an optional accelerator would be the wrong trade.
    cache="$STATE_DIR/trails.csv.static"

    if [ -s "$cache" ]; then
        info "static trail cache already present ($cache)"
        return 0
    fi
    [ "$DRY" = 1 ] && { say "would seed the static trail cache"; return 0; }

    sensor_release
    [ -n "$version" ] || { warn "could not work out the latest release; skipping the trail bootstrap"; return 0; }

    url="$RELEASES/download/$version/trails-bootstrap.csv.gz"
    tmp=$(mktemp -d)
    say "seeding the static trail cache from $version"
    if ! fetch "$url" "$tmp/t.csv.gz"; then
        rm -rf "$tmp"
        warn "no trail bootstrap at $url; the first update will fetch the set instead"
        return 0
    fi

    if ! gzip -dc "$tmp/t.csv.gz" > "$tmp/t.csv" 2>/dev/null; then
        rm -rf "$tmp"
        warn "the trail bootstrap could not be decompressed; the first update will fetch the set instead"
        return 0
    fi

    # Detection content downloaded over the network gets its checksum verified, exactly like the
    # sensor binary. The digest is published for the UNCOMPRESSED set.
    # The digest is published for the trail SET, so it is named after the uncompressed file -
    # trails-bootstrap.csv.gz -> trails-bootstrap.csv.sha256, the same convention the runtime
    # fetch uses.
    sha_url="${url%.gz}.sha256"
    if fetch "$sha_url" "$tmp/t.sha256" 2>/dev/null && [ -s "$tmp/t.sha256" ] && actual=$(sha256_of "$tmp/t.csv") && [ -n "$actual" ]; then
        expected=$(cut -d' ' -f1 < "$tmp/t.sha256")
        if [ "$expected" != "$actual" ]; then
            rm -rf "$tmp"
            warn "trail bootstrap checksum mismatch; discarding it (the first update will fetch the set)"
            return 0
        fi
        info "sha256 verified"
        put_as_user "$tmp/t.sha256" "$cache.sha256" || warn "could not write $cache.sha256"
    else
        warn "no published checksum for the trail bootstrap; not verified"
    fi

    if put_as_user "$tmp/t.csv" "$cache"; then info "seeded $(wc -l < "$cache") trails into $cache"
    else warn "could not write $cache; the first update will fetch the set instead"; fi
    rm -rf "$tmp"
}

# A tree from before 4.0 has maltrail.conf only. This script comes from master and installs the latest
# release, so it needs both ways until that release is 4.0.
has_settings() { [ -f "$PREFIX/maltrail" ]; }

old_sensor_conf() { if [ -f "$CONF" ]; then printf '%s' "$CONF"; else printf '%s' "$PREFIX/maltrail.conf"; fi; }

write_wrapper() { # path variable value command
    if [ "$DRY" = 1 ]; then printf '    + write %s (exec %s, %s=%s)\n' "$1" "$4" "$2" "$3"; return 0; fi
    mkdir -p "$(dirname "$1")"
    rm -f "$1"
    # shellcheck disable=SC2016 # the variable and $@ are the wrapper's, expanded when it runs
    printf '#!/bin/sh\n# written by install.sh\n%s=${%s:-'"'"'%s'"'"'} exec %s "$@"\n' "$2" "$2" "$3" "$4" > "$1"
    chmod 0755 "$1"
}

# The sudo of RHEL and SUSE does not look in /usr/local/bin, and 'sudo maltrail' was "command not found".
sudo_misses_links() {
    _path=$(grep -hs '^[^#]*secure_path' /usr/etc/sudoers /etc/sudoers /etc/sudoers.d/* | tail -1)
    case $_path in ""|*"$(dirname "$COMMAND_LINK")"*) return 1 ;; esac
}

link_for_sudo() {
    if [ "$OS" != Linux ] || ! sudo_misses_links; then return 0; fi
    for _link in "$COMMAND_LINK" "$SENSOR_LINK"; do
        _there=/usr/bin/${_link##*/}
        if [ ! -x "$_link" ] || { [ -e "$_there" ] && [ ! -L "$_there" ]; }; then continue; fi
        run ln -sf "$_link" "$_there"
    done
}

unlink_for_sudo() {
    for _link in "$COMMAND_LINK" "$SENSOR_LINK"; do
        if [ "$(readlink "/usr/bin/${_link##*/}" 2>/dev/null)" = "$_link" ]; then run rm -f "/usr/bin/${_link##*/}"; fi
    done
}

command_line() { MALTRAIL_STATE_DIR=$STATE_DIR "$PYTHON" "$PREFIX/maltrail" "$@"; }

# The configuration this machine runs with now: the services of an older version name it.
find_conf() {
    [ -n "$CONF" ] && return 0
    for unit in "$UNIT_DIR/maltrail-server.service" "$UNIT_DIR/maltrail-sensor.service"; do
        [ -f "$unit" ] && CONF=$(sed -n 's/^ExecStart=.* -c \([^ ]*\).*/\1/p' "$unit" | head -1)
        [ -n "$CONF" ] && [ -f "$CONF" ] && return 0
    done
    CONF=/etc/maltrail.conf
    # set up by hand: units without -c, or none. A tree of 4.0 has one too, which counts only if somebody edited it
    if [ ! -f "$CONF" ] && [ -f "$PREFIX/maltrail.conf" ] && { ! has_settings || conf_edited; }; then CONF=$PREFIX/maltrail.conf; fi
}

install_settings() {
    write_wrapper "$COMMAND_LINK" MALTRAIL_STATE_DIR "$STATE_DIR" "'$PYTHON' '$PREFIX/maltrail'"
    if [ -f "$STATE_DIR/settings.json" ]; then
        say "keeping the settings in $STATE_DIR"
        return 0
    fi
    if [ -f "$CONF" ]; then
        say "taking over the settings from $CONF"
        [ "$DRY" = 1 ] && return 0
        # The command below runs as the service's user, and until the end of the installation only root can read these.
        if [ "$IN_PLACE" != 1 ] && [ -d "$PREFIX/trails/custom" ]; then
            { chown -R 0:"$RUN_USER" "$PREFIX/trails" && chmod -R g+rX "$PREFIX/trails"; } || warn "own trails in $PREFIX/trails/custom may have been missed"
        fi
        # Not fatal: the services take the file over themselves, or say what is wrong with it.
        command_line import "$CONF" || warn "$CONF was not taken over. Fix it and run: maltrail import $CONF"
        return 0
    fi
    say "starting with the default settings"
    [ "$DRY" = 1 ] && return 0
    command_line reset --all --yes >/dev/null
    [ "$LOG_DIR" = /var/log/maltrail ] || command_line set LOG_DIR "$LOG_DIR" >/dev/null
}

install_conf() {
    if has_settings; then install_settings; return; fi
    run rm -f "$COMMAND_LINK"       # back to a version before 4.0, which has no such command
    if [ -f "$CONF" ]; then
        say "keeping the existing $CONF"
        return 0
    fi
    say "writing $CONF"
    run install -m 0640 -o root -g "$RUN_USER" "$PREFIX/maltrail.conf" "$CONF"
    [ "$DRY" = 1 ] && return 0
    # Appended, not edited: a later assignment wins, so the operator's own edits above stay
    # readable and this block is obviously the installer's.
    cat >> "$CONF" <<EOF

# --- written by install.sh; edit freely, it is never rewritten -------------------------------
# Paths, so both roles agree regardless of \$HOME (the units set it, a manual run may not).
LOG_DIR $LOG_DIR
TRAILS_FILE $STATE_DIR/trails.csv
EOF
    # A password of this install's own instead of the published 'changeme!', which the server
    # only accepts from the machine itself. Shown once, in the summary; only its hash is stored.
    # Only with the server: a sensor-only install generated one, never showed it (no ui line), and
    # adding the server later kept that config - a login nobody could know.
    case $roles in *server*) ;; *) run chown root:"$RUN_USER" "$CONF"; run chmod 0640 "$CONF"; return 0 ;; esac
    if [ -n "$PYTHON" ] && GENERATED_PASSWORD=$("$PYTHON" -c 'import secrets; print(secrets.token_urlsafe(12))' 2>/dev/null); then
        # This script comes from master, the tree may be an older release: a tree without
        # core/password.py has a server that only knows the sha256 form, so it gets that.
        if [ -f "$PREFIX/core/password.py" ]; then
            hash=$(printf '%s\n' "$GENERATED_PASSWORD" | "$PYTHON" "$PREFIX/core/password.py")
        else
            hash=$("$PYTHON" -c 'import hashlib, sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest())' "$GENERATED_PASSWORD")
        fi
        if [ -n "$hash" ]; then
            printf '# Replaces the USERS block above. Format: user:password_field:uid:netfilter\nUSERS\n    admin:%s:0:\n' "$hash" >> "$CONF"
        else
            warn "could not hash a generated password; USERS keeps the shipped one"
            GENERATED_PASSWORD=""
        fi
    fi
    run chown root:"$RUN_USER" "$CONF"
    run chmod 0640 "$CONF"
}

# ---------------------------------------------------------------------------------------------
# systemd
# ---------------------------------------------------------------------------------------------
have_systemd() { [ -d /run/systemd/system ] && have systemctl; }

# Which init this machine actually uses. systemd is not a synonym for "has services": FreeBSD and
# NetBSD use rc.d, macOS uses launchd, and until this existed install.sh silently skipped service
# installation on all three while reporting success.
init_system() {
    if have_systemd; then printf 'systemd'; return; fi
    case $OS in
        FreeBSD|NetBSD|OpenBSD) [ -d /etc/rc.d ] && { printf 'rcd'; return; } ;;
        Darwin)                 [ -d /Library/LaunchDaemons ] && { printf 'launchd'; return; } ;;
    esac
    printf 'none'
}

# Where the system reads its services from. --unit-dir names another folder.
service_dir() {
    if [ "$UNIT_DIR_SET" = 1 ]; then printf '%s' "$UNIT_DIR"
    elif [ "$OS" = Darwin ]; then printf '/Library/LaunchDaemons'
    else printf '/usr/local/etc/rc.d'; fi
}

role_installed() { [ -f "$UNIT_DIR/maltrail-$1.service" ] || [ -f "$(service_dir)/maltrail_$1" ] || [ -f "$(service_dir)/io.maltrail.$1.plist" ]; }

# FreeBSD's and macOS's 'systemctl', silent: status, restart or stop, and the role
service_ctl() {
    case $OS:$1 in
        FreeBSD:*)      [ -f "/usr/local/etc/rc.d/maltrail_$2" ] && service "maltrail_$2" "one$1" ;;
        Darwin:status)  launchctl print "system/io.maltrail.$2" ;;
        Darwin:restart) launchctl kickstart -k "system/io.maltrail.$2" ;;
        Darwin:stop)    launchctl bootout "system/io.maltrail.$2" ;;
        *) false ;;
    esac >/dev/null 2>&1
}

# An upgrade reaches what is running. What never ran is started by whoever installs, see service_commands.
restart_services() {
    [ "$DRY" = 0 ] && [ "$SERVICE" = 1 ] || return 0
    for role in $1; do
        service_ctl status "$role" || continue
        say "restarting maltrail $role"
        service_ctl restart "$role" || warn "maltrail $role did not restart"
    done
}

service_commands() {
    for role in $1; do
        service_ctl status "$role" && continue
        case $OS in
            FreeBSD) info "  sudo sysrc maltrail_${role}_enable=YES && sudo service maltrail_$role start" ;;
            Darwin)  info "  sudo launchctl load -w $(service_dir)/io.maltrail.$role.plist" ;;
        esac
    done
}

# rc.d and launchd take the same three substitutions the systemd units do, from the same templates
# in packaging/. Nothing is maintained twice, on any platform.
install_rcd() {
    say "installing rc.d scripts"
    dir=$(service_dir)
    [ -d "$dir" ] || run mkdir -p "$dir"
    for role in $1; do
        src="$PREFIX/packaging/rc.d/maltrail_$role"
        [ -f "$src" ] || { warn "$src not found; skipping"; continue; }
        if [ "$DRY" = 1 ]; then printf '    + sed <%s >%s/maltrail_%s\n' "$src" "$dir" "$role"; continue; fi
        sed -e "s#@PREFIX@#$PREFIX#g" -e "s#@PYTHON@#$PYTHON#g" -e "s#@USER@#$RUN_USER#g" \
            "$src" > "$dir/maltrail_$role"
        chmod 0755 "$dir/maltrail_$role"
        info "$dir/maltrail_$role"
    done
    restart_services "$1"
}

install_launchd() {
    say "installing launchd jobs"
    dir=$(service_dir)
    [ -d "$dir" ] || run mkdir -p "$dir"
    for role in $1; do
        src="$PREFIX/packaging/launchd/io.maltrail.$role.plist"
        [ -f "$src" ] || { warn "$src not found; skipping"; continue; }
        if [ "$DRY" = 1 ]; then printf '    + sed <%s >%s/io.maltrail.%s.plist\n' "$src" "$dir" "$role"; continue; fi
        sed -e "s#@PREFIX@#$PREFIX#g" -e "s#@PYTHON@#$PYTHON#g" -e "s#@USER@#$RUN_USER#g" \
            "$src" > "$dir/io.maltrail.$role.plist"
        chmod 0644 "$dir/io.maltrail.$role.plist"
        info "$dir/io.maltrail.$role.plist"
    done
    restart_services "$1"
}

install_units() {
    say "installing systemd units"
    for role in $1; do
        src="$PREFIX/packaging/systemd/maltrail-$role.service"
        [ -f "$src" ] || { warn "$src not found; skipping"; continue; }
        # One source of truth: the repository's unit, with the paths this installation actually
        # uses substituted in. Nothing is maintained twice.
        if [ "$DRY" = 1 ]; then
            printf '    + sed <%s >%s/maltrail-%s.service\n' "$src" "$UNIT_DIR" "$role"
            continue
        fi
        # a checkout in somebody's home, which the unit would not see at all
        home=""; case $PREFIX in /home/*|/root/*) home="s#^ProtectHome=.*#ProtectHome=read-only#" ;; esac
        with=" -c $CONF"; if has_settings; then with=""; fi
        [ "$role$OLD_SENSOR" = sensor1 ] && with=" -c $(old_sensor_conf)"
        sed -e "s#^WorkingDirectory=.*#WorkingDirectory=$PREFIX#" \
            -e "s#^Environment=MALTRAIL_STATE_DIR=.*#Environment=MALTRAIL_STATE_DIR=$STATE_DIR#" \
            -e "$home" \
            -e "s#^ExecStart=/usr/bin/python3 server.py.*#ExecStart=$PYTHON server.py$with#" \
            -e "s#^ExecStart=/opt/maltrail/sensor/target/release/maltrail-sensor.*#ExecStart=$PREFIX/sensor/target/release/maltrail-sensor$with#" \
            -e "s#^ExecStartPre=/opt/maltrail/sensor/target/release/maltrail-sensor.*#ExecStartPre=$PREFIX/sensor/target/release/maltrail-sensor$with -T#" \
            "$src" > "$UNIT_DIR/maltrail-$role.service"
        chmod 0644 "$UNIT_DIR/maltrail-$role.service"
        # A unit whose ExecStart does not exist fails at start with a message nobody reads.
        exec_path=$(sed -n 's/^ExecStart=\([^ ]*\).*/\1/p' "$UNIT_DIR/maltrail-$role.service" | head -1)
        [ -x "$exec_path" ] || warn "maltrail-$role.service points at '$exec_path', which is not executable"
        info "$UNIT_DIR/maltrail-$role.service"
    done
}

start_units() {
    run systemctl daemon-reload
    for role in $1; do
        [ -f "$UNIT_DIR/maltrail-$role.service" ] || continue
        say "enabling and (re)starting maltrail-$role"
        # restart, not `enable --now`: on a re-run (an upgrade) the unit is already active, and
        # --now left the old binary and server running until the next reboot.
        if ! run systemctl enable "maltrail-$role.service" || ! run systemctl restart "maltrail-$role.service"; then
            warn "maltrail-$role did not start; see 'journalctl -u maltrail-$role'"
        fi
    done
}

# ---------------------------------------------------------------------------------------------
# uninstall
# ---------------------------------------------------------------------------------------------
# The old place counts only if root wrote it (every version up to 3.7 did).
installed_prefix() {
    if [ -s "$RECORD" ]; then
        cat "$RECORD"
    else
        # owner and content of the same open file: the service user can put another in its place
        python3 -I - "$STATE_DIR/installed-prefix" 2>/dev/null <<'PY' || true
import os, sys
handle = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
if os.fstat(handle).st_uid == 0:
    print(os.read(handle, 4096).decode().strip())
PY
    fi
}

do_uninstall() {
    say "removing Maltrail"
    if have_systemd; then
        for role in sensor server; do
            [ -f "$UNIT_DIR/maltrail-$role.service" ] || continue
            run systemctl disable --now "maltrail-$role.service" 2>/dev/null || true
            run rm -f "$UNIT_DIR/maltrail-$role.service"
        done
        run systemctl daemon-reload 2>/dev/null || true
    else
        for role in sensor server; do
            [ "$DRY" = 1 ] || [ "$UNIT_DIR_SET" = 1 ] || service_ctl stop "$role" || true
            run rm -f "$UNIT_DIR/maltrail-$role.service" "$(service_dir)/maltrail_$role" "$(service_dir)/io.maltrail.$role.plist"
        done
    fi
    # what 'maltrail update auto on' made. --unit-dir is for services that are somewhere else, this never is
    if have_systemd && [ -f /etc/systemd/system/maltrail-update.timer ]; then run systemctl disable --now maltrail-update.timer 2>/dev/null || true; fi
    if [ "$OS" = Darwin ] && [ -f /Library/LaunchDaemons/io.maltrail.update.plist ]; then run launchctl bootout system/io.maltrail.update 2>/dev/null || true; fi
    run rm -f /Library/LaunchDaemons/io.maltrail.update.plist /etc/systemd/system/maltrail-update.timer /etc/systemd/system/maltrail-update.service /etc/cron.d/maltrail-update /usr/local/etc/cron.d/maltrail-update
    unlink_for_sudo
    run rm -f "$SENSOR_LINK" "$COMMAND_LINK"
    # Never delete a tree this script did not create. A checkout it merely adopted, or any
    # directory an operator pointed it at, is not ours to remove - that would take their work with
    # it. The record of what WAS created lives outside the tree, so it cannot dirty their git.
    if [ -n "$(installed_prefix)" ] && [ "$(installed_prefix)" = "$PREFIX" ]; then
        run rm -rf "$PREFIX"
        run rm -rf "$(dirname "$RECORD")"
        run rm -f "$STATE_DIR/installed-prefix"
    elif [ -d "$PREFIX" ]; then
        warn "$PREFIX was not created by this installer, so it was left alone"
    fi
    # Evidence and configuration are deliberately kept: this is an IDS, and an uninstall that
    # deletes the event log destroys the only record of what it saw.
    say "done"
    old=""; [ -f "$CONF" ] && old=" $CONF"
    info "kept: $LOG_DIR (events), $STATE_DIR (settings and trails)$old, user $RUN_USER"
    info "remove them yourself if you mean to: rm -rf $LOG_DIR $STATE_DIR$old"
    for tree in "$PREFIX".old-*; do [ -d "$tree" ] && info "an earlier version is still in $tree"; done
    return 0
}

# ---------------------------------------------------------------------------------------------
# The last thing on the screen is the one thing left to do: open the link and choose a password.
dashboard_info() {
    [ "$DRY" = 1 ] && return 0
    if link=$(command_line setup 2>/dev/null); then
        DASHBOARD_LINK=$(printf '%s\n' "$link" | head -1)
        info "ui       ${DASHBOARD_LINK%%/settings*}"
    else
        info "ui       $(command_line url), log in as before"
    fi
}

summary() {
    roles=$1
    printf '\n'
    case $roles in *sensor*)
        if [ "$DRY" = 0 ] && [ ! -x "$PREFIX/sensor/target/release/maltrail-sensor" ]; then
            warn "Maltrail is installed WITHOUT a sensor: nothing is detected on this machine until there is one"
        elif [ "$DRY" = 0 ] && ! why=$("$PREFIX/sensor/target/release/maltrail-sensor" --version 2>&1); then
            warn "Maltrail is installed, but its sensor does not start here, so nothing is detected: $(printf '%s\n' "$why" | tail -1)"
        else
            say "Maltrail installed"
        fi ;;
    *) say "Maltrail installed" ;;
    esac
    info "tree     $PREFIX  ($(cd "$PREFIX" 2>/dev/null && git rev-parse --short HEAD 2>/dev/null || echo "$REF")$([ "$IN_PLACE" = 1 ] && printf ', your checkout, left as it is'))"

    if has_settings; then info "settings $STATE_DIR/settings.json, change them in the dashboard or with 'maltrail'"; else info "config   $CONF"; fi
    info "events   $LOG_DIR"
    info "trails   $STATE_DIR/trails.csv"
    if has_settings; then
        case $roles in *server*) dashboard_info ;; *) info "events to a server elsewhere: maltrail set LOG_SERVER host:port"
           info "         and on that server:   maltrail set UDP_ADDRESS 0.0.0.0" ;; esac
    else case $roles in *server*)
        port=$(sed -n 's/^HTTP_PORT[[:space:]]\{1,\}\([0-9]\{1,\}\).*/\1/p' "$CONF" 2>/dev/null | tail -1)
        if [ -n "$GENERATED_PASSWORD" ]; then
            info "ui       http://127.0.0.1:${port:-8338}  (login: admin / $GENERATED_PASSWORD - shown only now)"
        else
            info "ui       http://127.0.0.1:${port:-8338}  (login: as set by USERS in $CONF)"
        fi ;;
    esac; fi
    units=""
    for r in $roles; do units="$units maltrail-$r"; done
    if have_systemd && [ "$SERVICE" = 1 ]; then
        info "status   systemctl status$units"
    elif have_systemd; then
        info "start    systemctl enable --now$units"
    elif [ "$OS" = FreeBSD ] || [ "$OS" = Darwin ]; then
        commands=$(service_commands "$roles")
        [ -z "$commands" ] || { info "start    now and at every boot, with"; printf '%s\n' "$commands"; }
    else
        info "no systemd here, so nothing was started. To run it by hand:"
        with=" -c $CONF"; if has_settings; then with=""; fi
        case $roles in *server*) info "  (cd $PREFIX && sudo -u $RUN_USER $PYTHON server.py$with)" ;; esac
        case $roles in *sensor*) info "  sudo -u $RUN_USER $PREFIX/sensor/target/release/maltrail-sensor$with" ;; esac
    fi
    if has_settings; then case $roles in "server sensor") info "test     maltrail test, does it detect? (once the first trails are there)" ;; esac; fi
    [ -s "$STATE_DIR/trails.csv" ] || info "The first download of the trails takes a few minutes. Until it is done nothing is detected."
    [ "$warned" -gt 0 ] && info "$warned warning(s) above, please read them."
    if [ -n "$DASHBOARD_LINK" ]; then
        printf '\n'
        say "Create your admin account here. The link works once, for 7 days:"
        printf '\n    %s\n\n' "$DASHBOARD_LINK"
        info "Another link: maltrail setup"
    fi
    printf '\n'
}

main() {
    parse_args "$@"
    need_root
    trap 'finished $?' EXIT
    while [ "${PREFIX%/}" != "$PREFIX" ]; do PREFIX=${PREFIX%/}; done      # Tab puts one there
    [ -n "$PREFIX" ] || die "--prefix cannot be /"
    case $PREFIX in /*) ;; *) PREFIX=$PWD/$PREFIX ;; esac       # the services start elsewhere
    if [ "$UNINSTALL" = 0 ]; then
        detect_in_place
        # an upgrade without the --prefix of the installation made a second copy
        if [ "$PREFIX_SET$IN_PLACE${MALTRAIL_PREFIX:-}" = 00 ] && [ -d "$(installed_prefix)" ]; then PREFIX=$(installed_prefix); fi
    fi
    find_conf
    if [ "$UNINSTALL" = 1 ]; then
        # What to remove is what was INSTALLED, which is recorded outside the tree - not whatever
        # checkout this script happens to be sitting in. Running `sh install.sh --uninstall` from a
        # clone otherwise aimed the uninstall at the clone.
        if [ "$PREFIX_SET" = 0 ] && [ -n "$(installed_prefix)" ]; then
            PREFIX=$(installed_prefix)
            info "installed at $PREFIX"
        fi
        do_uninstall
        return 0
    fi

    # The command to upgrade is the same on every machine, and it made a server of one with only a sensor.
    if [ -z "$ROLE" ]; then
        ROLE=both
        if role_installed sensor && ! role_installed server; then ROLE=sensor; fi
        if role_installed server && ! role_installed sensor; then ROLE=server; fi
    fi
    case $ROLE in
        both)   roles="server sensor" ;;
        server) roles="server" ;;
        sensor) roles="sensor" ;;
    esac

    detect_pkg
    ensure_deps
    detect_python
    [ "$IN_PLACE" = 1 ] || resolve_ref
    case $roles in *sensor*)
        if [ -z "$SENSOR_BIN" ] && ! download_sensor && [ -n "$triple" ] && [ "$IN_PLACE" = 0 ] && [ -x "$PREFIX/sensor/target/release/maltrail-sensor" ]; then
            die "without its sensor there is no upgrade"
        fi ;;
    esac
    clone_or_update
    CHANGED=1
    ensure_user
    ensure_dirs
    install_conf
    if [ "$IN_PLACE" = 0 ] && [ "$DRY" = 0 ]; then
        mkdir -p "$(dirname "$RECORD")" && printf '%s\n' "$PREFIX" > "$RECORD"
        rm -f "$STATE_DIR/installed-prefix"
    fi
    case $roles in *sensor*) install_sensor_binary || true ;; esac
    link_for_sudo
    seed_trail_cache || true
    if [ "$IN_PLACE" = 1 ]; then
        # Taking ownership of a developer's checkout would stop them editing their own files. The
        # processes only need to READ it, so check that instead of changing it.
        if [ "$DRY" = 0 ] && ! as_user "$RUN_USER" "test -r '$PREFIX/server.py'" 2>/dev/null; then
            warn "$RUN_USER cannot read $PREFIX (a home directory is often 0700)."
            warn "either loosen the path, or install a separate copy: sh install.sh --prefix /opt/maltrail"
        fi
    else
        # Root's, and only readable for the service: 'maltrail' and this script run its code as root, so
        # whoever could write here would be root.
        run chown -R 0:"$RUN_USER" "$PREFIX/" 2>/dev/null || true
        run chmod -R u+rwX,g+rX,g-w,o-w "$PREFIX/" 2>/dev/null || true
        # chown clears file capabilities, and install_sensor's setcap ran before it: the service
        # still captured (systemd grants them), but -T and every manual run said no CAP_NET_RAW
        sensor_bin="$PREFIX/sensor/target/release/maltrail-sensor"
        case $roles in *sensor*)
            if [ -x "$sensor_bin" ] && have setcap; then
                run setcap cap_net_raw,cap_net_admin=eip "$sensor_bin" || warn "setcap failed; the sensor will need root to capture"
            fi ;;
        esac
    fi

    # Whichever init this machine has. It used to be "systemd or nothing", which meant FreeBSD and
    # macOS finished with a cheerful summary and no service files anywhere.
    case $(init_system) in
        systemd)
            run mkdir -p "$UNIT_DIR"
            install_units "$roles"
            if [ "$SERVICE" = 1 ]; then start_units "$roles"; fi
            ;;
        rcd)     install_rcd "$roles" ;;
        launchd) install_launchd "$roles" ;;
        none)
            # An explicit --unit-dir still renders systemd units: that is how the container tests
            # check them, and how someone stages units for a host that is not this one.
            if [ "$UNIT_DIR_SET" = 1 ]; then
                run mkdir -p "$UNIT_DIR"
                install_units "$roles"
                [ "$SERVICE" = 1 ] && warn "no init system detected here, so nothing was enabled; the units are in $UNIT_DIR"
            else
                warn "no init system detected ($OS); service files not installed (run it under your own supervisor)"
            fi
            ;;
    esac
    summary "$roles"
}

# Called on the last line so a truncated `curl | sh` cannot execute half an installer.
# MALTRAIL_INSTALL_SOURCE_ONLY lets tests/install/soname.sh load one function and exercise it
# against a real distribution, rather than re-implementing it and testing the copy.
[ "${MALTRAIL_INSTALL_SOURCE_ONLY:-}" = 1 ] || main "$@"
