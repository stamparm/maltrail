#!/usr/bin/env python3
# coding: utf-8
"""
Copyright (c) 2014-present Maltrail developers (https://github.com/stamparm/maltrail/)
See the file 'LICENSE' for copying permission

Is there a newer Maltrail, and how does this copy of it get there: 'maltrail update', and the notice in the dashboard.

What is installed is VERSION, and for a release candidate, which carries the same VERSION as the release after it, the
name install.sh (or the build of the container image) left in REF_FILE. The newest release is where GitHub's
/releases/latest leads to. That request says nothing about this installation.
"""

import calendar
import os
import plistlib
import random
import re
import shutil
import stat
import subprocess       # nosec B404
import sys
import tempfile
import threading
import time
import urllib.request

from core import common
from core import settings
from core.settings import config
from core.settings import VERSION

TREE = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
REF_FILE = ".release"
RELEASES = os.environ.get("MALTRAIL_RELEASES") or "https://github.com/stamparm/maltrail/releases"
LOCAL = "/usr/pkg" if sys.platform.startswith("netbsd") else "/usr/local"
RECORD = LOCAL + "/share/maltrail/installed-prefix"     # as in install.sh, which removes what is named here too
COMMAND = LOCAL + "/bin/maltrail"
SYSTEMD_DIR = "/etc/systemd/system"
LAUNCHD_DIR = "/Library/LaunchDaemons"
CRON_DIRS = ("/usr/local/etc/cron.d", "/etc/cron.d") if sys.platform.startswith("freebsd") else ("/etc/cron.d",)
IMAGE = "ghcr.io/stamparm/maltrail:latest"
INSTALL = "curl -fsSL https://raw.githubusercontent.com/stamparm/maltrail/master/install.sh | sudo sh"
MIN_AGE_DAYS = 2            # for updates nobody watches: what is wrong with a release shows in its first days
CHECK_PERIOD = 24 * 3600
START_TIMEOUT = 90          # seconds for the services to be back

_newest = {"version": None}     # what the daily look of the server found


# ---- versions ----

def key(name):
    """
    What versions are compared by, None for what is no version

    >>> key("4.0-rc6") < key("4.0-rc10") < key("4.0-dev") < key("4.0") == key("4.0.0") < key("4.0.1") < key("4.1-rc1") < key("4.10")
    True
    >>> key("master"), key("4.1/../x"), key("")
    (None, None, None)
    """

    match = re.match(r"(\d{1,4}(?:\.\d{1,4}){1,3})(?:-(?:rc(\d{1,4})|dev))?\Z", name or "")
    if match:
        numbers = [int(_) for _ in match.group(1).split(".")]
        while numbers and not numbers[-1]:
            numbers.pop()
        return numbers, int(match.group(2)) if match.group(2) else 10000 if name.endswith("-dev") else float("inf")


def ref(tree=TREE):
    """What install.sh was told to install: a release, a branch or a commit. None if it is not known."""

    try:
        with open(os.path.join(tree, REF_FILE), encoding="utf8") as f:
            return f.read(100).strip() or None
    except (IOError, OSError, ValueError):
        return None


def _unreleased(version):
    """On the way to a release the program carries its VERSION already. The changelog says that it is not out yet."""

    try:
        with open(os.path.join(TREE, "CHANGELOG"), encoding="utf8", errors="replace") as f:
            return re.search(r"(?m)^- Version \S+ -> %s \(unreleased\)" % re.escape(version), f.read(8192)) is not None
    except (IOError, OSError):
        return False


def current(name=None, version=VERSION):
    """
    What this is. "4.0-dev" for what was taken from the repository before 4.0 came out: it is told of 4.0 too.

    >>> current("4.0-rc6", "4.0"), current("4.0", "4.0"), current("master", "0.9"), current("3.9-rc1", "0.9")
    ('4.0-rc6', '4.0', '0.9', '0.9')
    """

    name = name or ref() or ""
    if name.startswith(version + "-rc") and key(name):
        return name
    return version if name == version or not _unreleased(version) else version + "-dev"


def follows():
    """The branch or commit this was installed from, None if it was a release."""

    name = ref()
    return name if name and key(name) is None else None


def _ask(url, method="HEAD"):
    # nothing about this installation, not even its version
    return common._opener(url, False).open(urllib.request.Request(url, headers={"User-Agent": "Maltrail"}, method=method), timeout=settings.TIMEOUT)


def latest():
    """The newest release. No API: no limit on requests, no token, the same way install.sh finds it."""

    answer = _ask(RELEASES + "/latest")
    answer.close()
    name = answer.geturl().rstrip("/").rpartition("/tag/")[2]
    if key(name) is None:
        raise ValueError("%s/latest does not lead to a release" % RELEASES)
    return name


def age(name):
    """How many days ago a release was published, None if that cannot be told"""

    try:
        answer = _ask("%s/download/%s/maltrail-sensor-%s-x86_64-unknown-linux-musl.tar.gz.sha256" % (RELEASES, name, name))
        answer.close()
        return (time.time() - calendar.timegm(time.strptime(answer.headers["Last-Modified"], "%a, %d %b %Y %H:%M:%S GMT"))) / 86400.0
    except (IOError, OSError, TypeError, ValueError):
        return None


def notes(name):
    return "%s/tag/%s" % (RELEASES, name)


# ---- how this copy is updated ----

def kind():
    """Who put it here, and so who updates it"""

    if os.path.exists("/usr/local/bin/maltrail-entrypoint"):
        return "container"
    try:
        with open(RECORD, encoding="utf8") as f:
            if os.path.realpath(f.read().strip()) == TREE:
                return "installer"
    except (IOError, OSError, ValueError):
        pass
    return "checkout" if os.path.exists(os.path.join(TREE, ".git")) else "package"


def how():
    """(what to do, the command for it or None)"""

    what = kind()
    if what == "installer":
        if follows():
            return "This was installed from '%s'. To change to the release, run on the server:" % follows(), INSTALL
        return "It takes about a minute. On the server, run:", "sudo maltrail update"
    if what == "container":
        if ref():       # only the image that is published knows its release
            return "If your compose file names a version, put the new one there (or %s). Then run next to it:" % IMAGE, "docker compose pull && docker compose up -d"
        return "In the copy of the repository the image was built from, run:", "git pull && docker compose -f docker/docker-compose.yml up -d --build"
    if what == "checkout":
        return "This runs from a git checkout. Get the new version there with git. If install.sh was run in it, run that again:", "cd '%s' && git pull && sudo sh install.sh" % TREE
    if os.path.isdir("/usr/local/opnsense"):
        return "It came with the plugin os-maltrail. Update it in the web interface under System > Firmware.", None
    if sys.platform.startswith("freebsd"):
        return "It came as a package. As soon as the new version is among the packages:", "sudo pkg upgrade maltrail"
    return "It was not installed with install.sh, so update it the way it came here.", None


# ---- the server: look once a day, tell the dashboard ----

def _wanted():
    return config.CHECK_NEW_VERSION is not False        # None: an older maltrail.conf, which does not know it

def look():
    """Quiet without internet. The next look is a day later."""

    try:
        _newest["version"] = latest()
    except Exception as ex:
        if config.SHOW_DEBUG:
            print("[i] looking for a new release: %s" % ex)


def start():
    def run():
        time.sleep(random.randint(60, 900))     # nosec B311
        seen = 0
        while True:
            if _wanted() and time.time() - seen >= CHECK_PERIOD:
                look()
                seen = time.time()
            time.sleep(600)         # it can be turned on any time

    thread = threading.Thread(target=run)
    thread.daemon = True
    thread.start()


def notice():
    """What the dashboard shows about a newer release, None if there is none"""

    name = _newest["version"]
    if not _wanted() or not name or key(name) <= key(current()):
        return None
    text, command = how()
    return {"version": name, "now": current(), "text": text, "command": command, "url": notes(name)}


def older(version):
    """The command for the machine of a sensor that is behind the server, None if it is not"""

    if key(version) is None or key(version) >= key(VERSION):
        return None
    return "sudo maltrail update" if key(version) >= key("4.0") else INSTALL      # 'maltrail update' came with 4.0


# ---- maltrail update ----

def _root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _maltrail(*arguments):
    """The command itself, for what needs the settings: it becomes the service's user first, this stays root."""

    done = subprocess.run([sys.executable, "-B", os.path.join(TREE, "maltrail")] + list(arguments), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True)       # nosec B603
    return done.stdout.strip() if done.returncode == 0 else None


def _proxy():
    address = _maltrail("get", "PROXY_ADDRESS")
    if address and address != "none":
        for name in ("https_proxy", "HTTPS_PROXY"):       # for curl, wget and git of install.sh as well
            os.environ.setdefault(name, address)


def _running(role):
    command = ["systemctl", "is-active", "--quiet", "maltrail-%s" % role] if os.path.isdir("/run/systemd/system") else \
              ["service", "maltrail_%s" % role, "onestatus"] if sys.platform.startswith("freebsd") else \
              ["launchctl", "print", "system/io.maltrail.%s" % role] if sys.platform == "darwin" else None
    try:
        return bool(command) and subprocess.call(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0       # nosec B603
    except OSError:
        return False


def _dashboard():
    """Which version answers, None if nothing does"""

    match = re.search(r", version (\S+)", _maltrail("ping") or "")
    return match.group(1) if match else None


def _sensor():
    """The version of the sensor's file. "" if it does not start, None if there is none."""

    path = os.path.join(TREE, "sensor", "target", "release", "maltrail-sensor")
    if not os.path.isfile(path):
        return None
    try:
        match = re.search(r"#v(\S+)", subprocess.run([path, "--version"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True).stdout)       # nosec B603
        return match.group(1) if match else ""
    except OSError:
        return ""


def _version():
    """Of the files, which are not the ones this process was started from any more"""

    with open(os.path.join(TREE, "core", "settings.py"), encoding="utf8") as f:
        return re.search(r'(?m)^VERSION = "([^"]+)"', f.read()).group(1)


def _install(name):
    """install.sh of that release, as root. False if it said that it failed."""

    # A folder of its own, which nobody else can write to: install.sh takes a folder with a checkout around it for
    # what it has to install, and in /tmp anybody could put one.
    folder = tempfile.mkdtemp(prefix="maltrail-update-")
    try:
        answer = _ask("%s/raw/%s/install.sh" % (RELEASES.rpartition("/")[0], name), "GET")
        content = answer.read(8 << 20)
        answer.close()
        if not content.startswith(b"#!/bin/sh") or b'main "$@"' not in content[-200:]:
            raise ValueError("what was downloaded is not the whole install.sh of %s. Nothing was changed" % name)
        path = os.path.join(folder, "install.sh")
        with open(path, "wb") as f:
            f.write(content)
        environment = dict(os.environ)
        state = os.environ.get("MALTRAIL_STATE_DIR")
        if state and os.path.isdir(state) and os.stat(state).st_uid:
            import pwd
            try:
                environment.setdefault("MALTRAIL_USER", pwd.getpwuid(os.stat(state).st_uid).pw_name)
            except KeyError:
                pass
        sys.stdout.flush()
        return subprocess.call(["sh", path, "--ref", name], env=environment, cwd="/", stdin=subprocess.DEVNULL) == 0       # nosec B603 B607
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def _check(name, before):
    """Waits until everything that ran before runs again with the new version. Returns what does not."""

    if ref() != name:
        return ["the program in '%s' was not updated, the lines above say why" % TREE]
    version, until = _version(), time.time() + START_TIMEOUT
    while True:
        wrong = []
        if "sensor" in before["roles"] or before["sensor"] is not None:
            if _sensor() != version:
                wrong.append("the sensor's file is %s" % ("still version %s" % _sensor() if _sensor() else "not usable"))
        wrong += ["the %s does not run" % _ for _ in before["roles"] if not _running(_)]
        if before["dashboard"]:
            answers = _dashboard()
            if answers != version:
                wrong.append("the dashboard %s" % ("still answers with version %s" % answers if answers else "does not answer"))
        if not wrong or time.time() > until:
            return wrong
        time.sleep(2)


def update(check=False, unattended=False):
    """Prints what it does. ValueError with what is wrong."""

    _proxy()
    now, branch = current(), follows()
    try:
        name = latest()
    except (IOError, OSError, ValueError) as ex:
        raise ValueError("the newest release could not be looked up, nothing was changed: %s" % common._why(ex))
    news = key(name) > key(now)
    if branch:
        print("This is '%s', version %s. The newest release is %s: %s" % (branch, now, name, notes(name)))
        if not check:
            raise ValueError("It was not installed from a release, so nothing was changed. The newest of '%s':\n    curl -fsSL https://raw.githubusercontent.com/stamparm/maltrail/master/install.sh | sudo sh -s -- --ref %s\nFor releases from now on, the same with --ref %s" % (branch, branch, name))
        return
    if not news:
        print("Maltrail %s is the newest there is" % now if key(name) == key(now) else "Maltrail %s is newer than the newest release, %s" % (now, name))
        return
    print("Maltrail %s is available, this is %s\nWhat is new: %s" % (name, now, notes(name)))
    text, command = how()
    if check or kind() != "installer":
        print("%s%s" % (text, "\n    %s" % command if command else ""))
        if not check:
            raise ValueError("Nothing was changed")
        return
    if unattended:
        days = age(name)
        if days is None or days < MIN_AGE_DAYS:
            print("Left for later: %s" % ("it is not known how old this release is" if days is None else "a release has to be %d days old for an automatic update" % MIN_AGE_DAYS))
            return
    if not _root():
        raise ValueError("This needs root: sudo maltrail update")

    with open(RECORD) as lock:
        import fcntl
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (IOError, OSError):
            raise ValueError("another update is running")
        before = {"roles": [_ for _ in ("server", "sensor") if _running(_)], "dashboard": _dashboard(), "sensor": _sensor()}
        try:
            done = _install(name)
        except (IOError, OSError) as ex:
            raise ValueError("the installer of %s could not be downloaded, nothing was changed: %s" % (name, common._why(ex)))
        if not done:
            raise ValueError("The update to %s did NOT finish, the lines above say why. When that is put right, run it again" % name)
        wrong = _check(name, before)
    if wrong:
        raise ValueError("The update to %s is NOT complete: %s.\n'maltrail doctor' says more" % (name, ", ".join(wrong)))
    seen = ["the %s runs" % _ for _ in before["roles"]] + (["the dashboard answers"] if before["dashboard"] else [])
    print("Updated from %s to %s%s" % (now, name, ": %s" % ", ".join(seen) if seen else ". Nothing was running, so start it again yourself"))


# ---- maltrail update auto ----

UNIT = "maltrail-update"
JOB = "io.maltrail.update"      # of macOS, which reads no /etc/cron.d
SERVICE = """\
# written by 'maltrail update auto on'
[Unit]
Description=Update Maltrail when there is a new release
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=%s update --unattended
"""
TIMER = """\
# written by 'maltrail update auto on'
[Unit]
Description=Look for a new release of Maltrail once a day

[Timer]
OnCalendar=*-*-* %02d:%02d:00
Persistent=true

[Install]
WantedBy=timers.target
"""
CRON = """\
# written by 'maltrail update auto on'
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
%d %d * * * root %s update --unattended 2>&1 | logger -t maltrail-update
"""


def _auto_files():
    return [_ for _ in [os.path.join(SYSTEMD_DIR, UNIT + ".timer"), os.path.join(LAUNCHD_DIR, JOB + ".plist")] + [os.path.join(_, UNIT) for _ in CRON_DIRS] if os.path.isfile(_)]


def _write(path, text):
    with open(path, "w", encoding="utf8") as f:
        f.write(text)
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)


def auto(want=None):
    """Turns the daily update on or off. Without `want` it says which it is."""

    present = _auto_files()
    if want is None:
        print("automatic updates are %s" % ("on (%s)" % present[0] if present else "off. Turn them on with: sudo maltrail update auto on"))
        return
    if want and kind() != "installer":
        text, command = how()
        raise ValueError("This copy cannot update itself. %s%s" % (text, "\n    %s" % command if command else ""))
    if want and follows():
        raise ValueError("This was installed from '%s' and not from a release, so there is nothing to follow" % follows())
    if not _root():
        raise ValueError("This needs root: sudo maltrail update auto %s" % ("on" if want else "off"))

    systemd = os.path.isdir("/run/systemd/system") and shutil.which("systemctl")
    if not want:
        if systemd and present:
            subprocess.call(["systemctl", "disable", "--now", "--quiet", UNIT + ".timer"])       # nosec B603 B607
        if sys.platform == "darwin" and present:
            subprocess.call(["launchctl", "bootout", "system/" + JOB])       # nosec B603 B607
        for path in present + [os.path.join(SYSTEMD_DIR, UNIT + ".service")]:
            if os.path.isfile(path):
                os.remove(path)
        if systemd:
            subprocess.call(["systemctl", "daemon-reload"])       # nosec B603 B607
        print("automatic updates are off")
        return

    hour, minute = random.randint(0, 23), random.randint(0, 59)     # nosec B311
    if systemd:
        _write(os.path.join(SYSTEMD_DIR, UNIT + ".service"), SERVICE % COMMAND)
        _write(os.path.join(SYSTEMD_DIR, UNIT + ".timer"), TIMER % (hour, minute))
        for arguments in (["daemon-reload"], ["enable", "--now", "--quiet", UNIT + ".timer"]):
            if subprocess.call(["systemctl"] + arguments):       # nosec B603 B607
                raise ValueError("systemctl %s failed, automatic updates are NOT on" % arguments[0])
        where = "with: journalctl -u %s" % UNIT
    elif sys.platform == "darwin":
        path, output = os.path.join(LAUNCHD_DIR, JOB + ".plist"), "/var/log/%s.log" % UNIT
        _write(path, plistlib.dumps({"Label": JOB, "ProgramArguments": [COMMAND, "update", "--unattended"], "StartCalendarInterval": {"Hour": hour, "Minute": minute}, "StandardOutPath": output, "StandardErrorPath": output,
                                     "EnvironmentVariables": {"PATH": "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"}}).decode("utf8"))
        subprocess.call(["launchctl", "bootout", "system/" + JOB], stderr=subprocess.DEVNULL)       # nosec B603 B607 - it was on already
        if subprocess.call(["launchctl", "bootstrap", "system", path]):       # nosec B603 B607
            os.remove(path)
            raise ValueError("launchctl failed, automatic updates are NOT on")
        where = "in %s" % output
    else:
        folder = next((_ for _ in CRON_DIRS if os.path.isdir(_)), None)
        if not folder or not (shutil.which("cron") or shutil.which("crond")):
            raise ValueError("There is neither systemd nor a cron that reads %s here. Add this line to the crontab of root:\n    %d %d * * * %s update --unattended" % ("/etc/cron.d", minute, hour, COMMAND))
        _write(os.path.join(folder, UNIT), CRON % (minute, hour, COMMAND))
        where = "in the system log, as maltrail-update"
    print("automatic updates are on: every day at %02d:%02d, for releases that are at least %d days old\nSee what it did %s" % (hour, minute, MIN_AGE_DAYS, where))
