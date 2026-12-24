# Operations

**TL;DR:** Run `sudo maltrail doctor` when something looks wrong and `sudo maltrail test` to see that something is
detected. Watch the disk, because Maltrail never deletes events.

## Is it working?

| Command | What it answers |
| --- | --- |
| `sudo maltrail test` | Is anything detected? Asks for a harmless name that is on the list and waits for the event |
| `sudo maltrail doctor` | Is anything wrong with the server, the trails or a sensor? |
| `sudo maltrail trails` | How old are the trails? |
| `sudo maltrail-sensor -T` | Would the sensor start and detect with these settings? It says how to fix what is wrong |

**Test detection** in the Sensors window of the dashboard does the same as `maltrail test`. It also prints a command for
another device, for a sensor that watches a different part of the network.

The server and the sensor write what goes wrong to `/var/log/maltrail/error.log`.

A quiet network and a dead sensor look the same in the event log. So each sensor reports to the server every five
minutes, and the Sensors window says when one is silent, has old trails, or loses events.

## Disk space

**Maltrail never deletes events.** They are what an investigation goes back to. How long to keep them is your decision,
and in some countries a legal one, as they name addresses and domains.

- The files are `/var/log/maltrail/<date>.log`, one per day. Delete or move the old ones with your usual tool.
- `meta.sqlite` in the same folder remembers every name and address the sensor saw, harmless ones too, and which device
  contacted them. That is what Retro-hunt searches beside the events. It is limited in size and not in time. To forget
  everything, stop the sensor and delete the file. `sudo maltrail set USE_CONDENSED_STORAGE false` turns it off.
- Days that are compressed or moved away disappear from the dashboard and from Retro-hunt.
- When the disk is full no event can be written. `maltrail doctor` and the sensor's `-T` warn before that.
- To be safe, also send the events to another server or a SIEM, see [Events and API](events-and-api.md).

## Metrics

The sensor has numbers for Prometheus:

```bash
sudo maltrail set STATS_ADDRESS 127.0.0.1:9109
curl http://127.0.0.1:9109/metrics
```

Let these wake somebody up:

| Metric | What has happened |
| --- | --- |
| `maltrail_up` is 0 | the sensor does not read all of its traffic any more |
| `maltrail_capture_dropped_total` grows | there is more traffic than the sensor can take. Raise `CAPTURE_BUFFER_SIZE`, then `CAPTURE_WORKERS` |
| `maltrail_events_unwritten_total` grows | events were found and did not reach the log or a server |
| `maltrail_local_log_errors_total` grows | the log could not be written |
| `maltrail_remote_log_errors_total` grows | another server could not be reached |
| `maltrail_trail_generation` stands still for days | the trails are not updated |
| `maltrail_log_dir_free_bytes` is low | the disk is filling up |

Two more are good to know. `maltrail_state_saturations_total` grows when there is so much going on that some behaviour
is no longer followed, while trails are still detected. `maltrail_throttle_evictions_total` grows when there are more
different events at once than are watched for repeats.

## Trying every kind of detection

```bash
cd /opt/maltrail && python3 server.py --detect-test
```

It plays made-up attacks to the sensor, without touching the network, and checks that each one is reported. This needs
no root. Add `--keep DIR --serve` to look at these events in a dashboard afterwards.

## Signals

`sudo systemctl reload maltrail-sensor`, or `SIGHUP`, reads the trails again. This is rarely needed, because the sensor
notices a new file by itself.
