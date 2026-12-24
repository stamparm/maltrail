# Integrations

**TL;DR:** Maltrail detects, other tools block, collect and search. Each folder has the files for one of them and says how
to install them. After an installation they are also in `/opt/maltrail/integrations`.

| You use | What you get | Where |
| --- | --- | --- |
| a Linux firewall (nftables) | the addresses that attacked you are blocked for a day | [firewall](firewall/) |
| OPNsense or pfSense | the same, no file needed | [firewall](firewall/#opnsense-and-pfsense) |
| fail2ban | the same, as a jail of its own | [fail2ban](fail2ban/) |
| Elasticsearch and Kibana | every event, searchable, with the field names Elastic uses | [elastic](elastic/) |
| Wazuh | a decoder, and alerts by severity | [wazuh](wazuh/) |
| Splunk | an add-on, made by others | [Splunkbase](https://splunkbase.splunk.com/app/7211) |

For email, Slack, Teams, Telegram, Discord and webhooks nothing has to be installed, see [Alerts](../docs/alerts.md).
For anything else see [Events and API](../docs/events-and-api.md).
