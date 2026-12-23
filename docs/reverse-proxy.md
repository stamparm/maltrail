# Behind a reverse proxy

A reverse proxy gives the dashboard a name and a certificate, for example `https://maltrail.example.com`.
Maltrail has to know its address. Without that every visitor looks like the proxy: five wrong passwords of
one lock out all, and `/fail2ban` answers everybody when the proxy is on the list of allowed addresses.

For a proxy on the same machine:

```bash
sudo maltrail set TRUSTED_PROXIES 127.0.0.1
sudo maltrail set HTTP_ADDRESS 127.0.0.1      # nobody gets around the proxy
sudo maltrail confirm                         # the new address is kept
```

For one on another machine use the address that Maltrail sees it coming from. Do not write a network with
other computers in it. Everybody in there could claim to be somebody else.

## nginx

```nginx
server {
    listen 443 ssl;
    server_name maltrail.example.com;
    ssl_certificate     /etc/letsencrypt/live/maltrail.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/maltrail.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8338;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
        client_max_body_size 10m;
    }
}
```

## Caddy

```
maltrail.example.com {
    reverse_proxy 127.0.0.1:8338
}
```

Caddy sets the headers by itself, and so does Traefik.

## Does it work?

Log in once with a wrong password. The log of the system (`journalctl -t maltrail`, or `auth.log`) shows
`Failed password for ... from` and an address. It has to be yours and not the proxy's.
