# The command line

`maltrail` does what the dashboard's Settings do. It uses the same file and the same checks, and it works when
the server does not. A running server and sensor take a change over by themselves within a few seconds.

On an installed machine run it with `sudo`. It then works as the `maltrail` user, so the files stay readable for the
service. Without `sudo` it handles your own settings in `~/.maltrail`, for a copy of Maltrail you start by hand.

## Looking and changing

```
maltrail settings                  every setting with its value
maltrail settings --changed        only what differs from the defaults
maltrail settings tls              only what has to do with TLS
maltrail get HTTP_PORT             one setting, what it does and its default
maltrail set HTTP_PORT 8339        change it
maltrail reset HTTP_PORT           back to the default
```

Some settings hold a list. Give one value for each line:

```
maltrail set IP_ALIASES 192.168.0.10:nas 192.168.0.11:printer
```

A wrong value is refused with the reason, and nothing is saved. [All settings](settings.md) has the full list.

## Something went wrong

```
maltrail undo                      the settings before the last change
maltrail history                   the last ten versions, and what was different in each
maltrail go-back 3                 version 3 of that list
maltrail reset --all               everything as on a fresh installation. Events and trails stay
maltrail doctor                    checks the installation and says what is wrong
```

The server and the sensor try new settings before they use them. When something is wrong with them, for example a
port that is taken or a capture filter that does not compile, they go on with the old ones and write the reason to
`error.log` in the log folder.

## Moving a setup

```
maltrail backup setup.json         save everything
maltrail restore setup.json        load it, here or on another machine
maltrail import /etc/maltrail.conf take over the settings of an older version
```

A backup holds password fields and keys, so keep it private.

## Where things are

| File in `/var/lib/maltrail` | What it is |
| --- | --- |
| `settings.json` | the settings that differ from the defaults |
| `settings.history/` | earlier versions |
| `settings.log` | who changed what, and when |

`MALTRAIL_STATE_DIR` names another folder. An environment variable `MALTRAIL_<NAME>` decides a setting for good,
and then neither the dashboard nor this command can change it.
