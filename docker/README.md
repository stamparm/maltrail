# Docker

**TL;DR:** From a copy of the repository, this builds the image and starts the server and the sensor:

```bash
docker compose -f docker/docker-compose.yml up -d
docker logs maltrail-server
```

The second command shows a link for creating the admin. Open it and choose a password. The dashboard is on port 8338.
The first list of trails takes a few minutes. Then check that something is detected:

```bash
docker exec maltrail-server maltrail test
```

## The finished image

Every release is also published as `ghcr.io/stamparm/maltrail`, for x86-64 and 64-bit ARM. To use it, put it in the
place of `maltrail:latest` below. To check that it was built from this repository:

```bash
gh attestation verify oci://ghcr.io/stamparm/maltrail:VERSION --repo stamparm/maltrail
```

To build the image yourself, do it from the root of the repository:

```bash
docker build -f docker/Dockerfile -t maltrail .
```

## What runs

| Container | What it does | What it needs |
| --- | --- | --- |
| `maltrail-server` | the dashboard on 8338/tcp, events from other sensors on 8337/udp | nothing special |
| `maltrail-sensor` | watches the traffic | the network of the host, `NET_RAW` and `NET_ADMIN` |

The sensor uses the host's network, because in a network of its own it would see only containers. It is **not**
`privileged`. Neither runs as root.

## Settings

Set everything in the dashboard, or with the command line in the container:

```bash
docker exec -it maltrail-server maltrail settings
docker exec -it maltrail-server maltrail setup          # another link for creating the admin
```

For scripts there are environment variables:

| Variable | What it does |
| --- | --- |
| `MALTRAIL_ADMIN_PASSWORD` | the user `admin` has this password, no link is needed. `MALTRAIL_ADMIN_PASSWORD_FILE` is for a Docker secret |
| `MALTRAIL_<NAME>` | decides [this setting](../docs/settings.md) for good. The dashboard shows it and cannot change it |
| `MALTRAIL_DASHBOARD_URL` | the address people use, so that links in alerts work |
| `PUID`, `PGID` | the user and group the files belong to, see below |

Leave `HTTP_PORT` as it is. To have the dashboard on another port, publish it there, for example `-p 443:8338`.

## Data

Two volumes hold everything that has to survive a new container:

| Volume | Folder | What is in it |
| --- | --- | --- |
| `maltrail-logs` | `/var/log/maltrail` | events |
| `maltrail-state` | `/var/lib/maltrail` | settings, users and trails |

**A folder of the host works too**, for example `-v $PWD/logs:/var/log/maltrail`. There is no need for `chown`. At the
start the container looks who owns the folder:

| The folder | The container |
| --- | --- |
| is a volume | runs as its own user, 10001 |
| belongs to you, for example 1000 | runs as you, and the files are yours |
| belongs to `root` and a group that may write | runs as 10001 in that group |
| belongs to `root` | takes over this one folder and runs as 10001 |

`PUID` and `PGID` decide it for good. With `--user` nothing is adapted. If the folder is then not writable, the container
stops and says why.

`docker exec` works as root. Commands of `maltrail` are fine that way. For a shell with the user of the services add
`-u maltrail`.

**From 3.7 or older:** keep your `maltrail.conf` mounted for the first start. Settings, users and passwords are taken over
into the volume. Then remove the mount.

## Only the server

```bash
docker run -d --name maltrail-server \
  -p 8338:8338/tcp -p 8337:8337/udp \
  -v maltrail-logs:/var/log/maltrail \
  -v maltrail-state:/var/lib/maltrail \
  maltrail:latest
```

So that sensors can send events to it:

```bash
docker exec maltrail-server maltrail set UDP_ADDRESS 0.0.0.0
```

## Only a sensor

`192.0.2.10` stands for the address of your server:

```bash
docker run -d --name maltrail-sensor \
  --network host --cap-add NET_RAW --cap-add NET_ADMIN \
  --health-cmd '/usr/local/bin/maltrail-entrypoint maltrail-sensor -T' \
  -e MALTRAIL_LOG_SERVER=192.0.2.10:8337 \
  -v maltrail-state:/var/lib/maltrail \
  maltrail:latest maltrail-sensor
```

The health check has to be named, because the one of the image asks the dashboard, which a sensor does not have.

## A new version

Admins see it in the dashboard when there is one. The volumes keep settings, users and events, so a container can be
replaced any time.

With the image you built with compose, in the copy of the repository:

```bash
git pull
docker compose -f docker/docker-compose.yml up -d --build
```

With the finished image, and a compose file of your own that names it:

```bash
docker compose pull
docker compose up -d
```

A compose file that names a version, such as `maltrail:4.0-rc6`, stays on it. Put the new version or `latest` there first.

With `docker run`, get the image, remove the old container and start it again with the same command as before:

```bash
docker pull ghcr.io/stamparm/maltrail:latest
docker rm -f maltrail-server
```

## When something does not work

```bash
docker exec maltrail-server maltrail doctor
docker compose -f docker/docker-compose.yml run --rm sensor maltrail-sensor -T
```

The first checks the server, the trails and the sensors. The second says whether the sensor could work, and how to fix
what is wrong.

A container that Docker calls unhealthy does not do its job. For the server this means that the dashboard does not
answer, for the sensor that it could not detect anything.

The trails are not in the image, because they would be old after a day. The containers download them at the start and
then twice a day.
