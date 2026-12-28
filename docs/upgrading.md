# Upgrading to 4.0

Run the installer again. It is the same command as for a new installation:

```
curl -fsSL https://raw.githubusercontent.com/stamparm/maltrail/master/install.sh | sudo sh
```

It is the same for 3.7 and older, and for every release candidate of 4.0. Those cannot tell you that 4.0 is out. From 4.0 on
the dashboard does, and `sudo maltrail update` is all it takes.

Your settings, users, passwords, own trails, events and whitelist stay. You log in as before. A machine with only the
sensor stays one, and an installation in another folder is found.

## What is different

* **Settings are in the dashboard**, behind the gear. `/etc/maltrail.conf` was taken over at the upgrade and is
  not read any more. It stays where it is. If somebody edits it later, Maltrail says so in its log.
* **Changing a setting needs an admin who is logged in.** Looking works as before, also without a login if that is
  how you had it. If you had no users, the installer prints a link for creating the first admin.
* **The command `maltrail`** does all of it without a browser. See [The command line](command-line.md).
* **No restarts.** The server and the sensor take a new setting over by themselves. One that does not work is not
  used, and the Settings page says why.
* **The alert webhook is a channel now**, next to email, Slack, Teams, Telegram and Discord. Yours is taken over.
  Its certificate is checked from now on, so a self-signed one has to be trusted by the machine.
* **The program's folder belongs to root** (`/opt/maltrail`), so own trails in `trails/custom` are edited as root,
  or more easily in the dashboard. The upgrade puts a fresh copy there and brings along your
  `trails/custom`, which is read again if nothing else was set, a `maltrail.conf` that was in there and the files it names. The old folder stays beside the new one
  as `/opt/maltrail.old-<date>`. Remove it when there is nothing of yours in it.
* **Two questions have an answer now.** "Does it detect anything?": `sudo maltrail test`, or **Test detection** in the
  Sensors window. "Who else contacted this?": every threat lists the devices, and so does `sudo maltrail who NAME`.
  The sensor remembers all of them from the upgrade on. For earlier contacts it may know only the last device.
* **Values you never changed get the new defaults.** An old `maltrail.conf` also held the defaults of its time, first
  of all a capture filter that hid answers from the sensor. The upgrade lists each of them.

## The login that was in every maltrail.conf

`admin` with the password `changeme!` is not taken over, everybody knows it. If that was your only user, use the
link the installer prints, or `sudo maltrail setup`.

## Sensors on other machines

Upgrade them the same way, in any order. Events between 3.7 and 4.0 are understood in both directions. Each sensor
keeps its own settings, and `sudo maltrail set` changes them there.

On Windows, run the `install.ps1` of 4.0. The sensor still reads `maltrail.conf` there, and yours is kept.

## Docker

Keep your `maltrail.conf` mounted for the first start, then remove the mount.
[Docker](../docker/README.md#data) has the details.

## A configuration file you want to keep

Start the server or the sensor with `-c FILE` and it uses that file as before. The Settings page then shows that the
settings are in the file and changes nothing.

## Going back

Install the older version with `--ref 3.7`. It reads `/etc/maltrail.conf` again, as you left it.
