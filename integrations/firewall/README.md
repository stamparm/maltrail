# Maltrail for firewalls

Blocks the addresses that attacked or scanned you today. Maltrail publishes them at `/fail2ban`, one per line.

Look at the list before you block with it:

```sh
curl http://127.0.0.1:8338/fail2ban
```

Is one of them yours or a service you need? Take it off the list, and keep it off:

```sh
echo 192.0.2.7 | sudo tee -a /var/log/maltrail/cleared.txt     # forget what it did today
sudo maltrail list whitelist add 192.0.2.7                     # and never report it again
```

## Linux (nftables)

Needs `nft` and `curl`. Run this on the machine that should block, usually the router. If Maltrail is on another machine,
copy the script there and change the address:

```sh
echo '*/5 * * * * root /opt/maltrail/integrations/firewall/maltrail-nftables.sh http://127.0.0.1:8338/fail2ban' | sudo tee /etc/cron.d/maltrail-block
```

Every five minutes the script adds the new addresses. Each one is blocked for a day, and for longer while it keeps attacking.
Everything is in a table of its own, so your other rules stay as they are.

```sh
sudo nft list table inet maltrail      # who is blocked, and how many packets were dropped

sudo rm /etc/cron.d/maltrail-block     # stop blocking
sudo nft delete table inet maltrail
```

## OPNsense and pfSense

1. Under **Firewall, Aliases** add an alias of the type **URL Table (IPs)** with the address
   `http://<your Maltrail>:8338/fail2ban`.
2. Add a rule on the WAN interface that blocks this alias as the source.

## Who may read the list

By default every private address may. Change it with `FAIL2BAN_ALLOWLIST`. Which events count is in `FAIL2BAN_REGEX`. For a
list with rules of your own use [`/blacklist`](../../docs/events-and-api.md#blocklists-for-a-firewall).
