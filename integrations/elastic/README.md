# Maltrail for Elasticsearch

A Logstash pipeline that takes Maltrail's events and stores them in Elasticsearch, with the field names Elastic uses (ECS).

## Install

On the machine with Logstash:

```sh
sudo cp maltrail.conf /etc/logstash/conf.d/
sudo systemctl restart logstash
```

Set the address of Elasticsearch, the user and the password in the last part of the file. Then tell Maltrail where Logstash is:

```sh
sudo maltrail set LOGSTASH_SERVER 192.0.2.10:5140
```

In Kibana create a data view for `logs-maltrail-*`.

## What you get

| Field | Example |
| --- | --- |
| `source.ip`, `source.port` | `10.13.13.2`, `57809` |
| `destination.ip`, `destination.port` | `1.1.1.1`, `53` |
| `maltrail.trail` | `malware.bakewithdavid.com` |
| `maltrail.type` | `DNS` |
| `maltrail.severity` | `low`, `medium` or `high` |
| `rule.name` | `asyncrat (malware)` |
| `rule.reference` | `(static)` |
| `network.transport` | `udp` |
| `observer.name` | the name of the sensor |

An event that stands for several ports has no port field. The events go over UDP without encryption, so keep Logstash in
your own network.
