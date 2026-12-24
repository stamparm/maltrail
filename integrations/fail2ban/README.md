# Maltrail for fail2ban

A jail of its own for the addresses that attacked you today, as Maltrail publishes them at `/fail2ban`. On a machine
without fail2ban the [firewall script](../firewall/) is simpler.

## Install

```sh
sudo cp /opt/maltrail/integrations/fail2ban/maltrail.conf /etc/fail2ban/jail.d/
sudo fail2ban-client reload
echo '*/5 * * * * root curl -fsS http://127.0.0.1:8338/fail2ban | xargs -r fail2ban-client set maltrail banip >/dev/null' | sudo tee /etc/cron.d/maltrail-fail2ban
```

fail2ban warns that the jail has no filter. That is right, it needs none.

## Use

```sh
sudo fail2ban-client status maltrail                    # who is banned
sudo fail2ban-client set maltrail unbanip 192.0.2.7     # let one in again
```

One that is still on Maltrail's list is banned again five minutes later. How to take it off that list is
[here](../firewall/README.md#maltrail-for-firewalls).

An address stays banned for a day (`bantime`). Your own addresses belong into `ignoreip`, as for every jail.
