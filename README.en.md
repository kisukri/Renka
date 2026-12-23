# Renka

> Renka is a lightweight [Matrix](https://matrix.org) homeserver written in Go.
> It runs as a single statically linked executable and uses SQLite for storage.

[日本語](README.md) · **English**

---

Renka takes its name from renga (連歌), a form of Japanese poetry in which each poet adds a verse in response to the one before it.

Use a Matrix client such as Element X, Element Classic, FluffyChat, or Cinny. You can receive push notifications even when the app is closed.

Enable federation to share rooms with users on other Matrix servers, including those running Synapse. Federation is off by default.

## Install

Before you start, set your domain’s DNS A record to this server’s IP address.

**Choose the domain before creating accounts.** It becomes part of each user ID (for example, `@alice:example.com`). Do not change it later. If clients will connect to a different domain, see “Split domains” before installation.

Choose Docker or systemd. The installer prompts are in Japanese. Enter your domain (ドメイン), then the admin username (ユーザー名) and password.

### A. Docker (recommended)

You need Docker and Docker Compose v2 (`docker compose`).

```bash
git clone https://github.com/kisukri/Renka.git
cd Renka
sudo sh deploy/docker-setup.sh
```

Run these commands from the `Renka` directory.

- **Update** — `git pull && sudo sh deploy/docker-setup.sh`. Press Enter at the username prompt to skip creating another admin.
- **Logs** — `sudo docker compose logs -f renka`
- **Backup** — Run `sudo docker compose stop`, copy `data/`, then run `sudo docker compose start`.

### B. Directly on Linux (systemd)

You need systemd. If the installer finds Go, it builds from source using [Go 1.27.3 or later](https://go.dev/dl/). If the build fails, the installer stops.

First, clone the repository and change to the `Renka` directory.

```bash
git clone https://github.com/kisukri/Renka.git
cd Renka
```

If Go isn’t installed, download the prebuilt binary for your system from [Releases](https://github.com/kisukri/Renka/releases). Choose `renka-linux-amd64` (x86-64) or `renka-linux-arm64` (ARM64). Save it as `renka` in the current directory, then run `chmod +x renka` to make it executable.

Finally, run the installation script.

```bash
sudo sh deploy/install.sh
```

- **Update** — Run `git pull` in the `Renka` directory. If you use a prebuilt binary, replace `./renka` with the new version and run `chmod +x renka`. Then rerun `sudo sh deploy/install.sh`.
- **Logs**: `journalctl -u renka -f`
- **Backup** — Run `sudo systemctl stop renka`, copy `/etc/renka/` and `/var/lib/renka/`, then run `sudo systemctl start renka`.

<details>
<summary>Reset a forgotten password</summary>

As a server administrator, replace `USERNAME` with the account’s username and run the appropriate command below.

```bash
# Docker (in the Renka directory)
sudo docker compose exec renka /renka passwd -config /data/renka.conf -u USERNAME
# systemd
sudo runuser -u renka -- renka passwd -config /etc/renka/renka.conf -u USERNAME
```

Enter the new password twice. Nothing appears on screen as you type. Resetting the password signs the user out on all devices.

</details>

<details>
<summary>Troubleshooting</summary>

| Symptom / log | Cause and fix |
|---|---|
| Invalid `public_base_url` | Start `public_base_url` with `https://` or `http://`. Omit the scheme from `server_name`. |
| `mkdir /var: read-only file system` | In Docker, `database` / `media_dir` must be under `/data/...` |
| `permission denied` | Check ownership of the data directory. Docker uses UID/GID `10001:10001`, systemd uses `renka:renka`. |
| `8008 番ポートは使用中です` (port 8008 is in use) | Check you're not running both the Docker and the systemd version |

If Renka stops working after you edit the configuration, move the current file (`data/renka.conf` for Docker or `/etc/renka/renka.conf` for systemd) to a safe location. Run the installation script again to create a new file. Keep the original `server_name`.

</details>

## Configuration

Edit `data/renka.conf` for Docker or `/etc/renka/renka.conf` for systemd. Write one `key = value` pair per line. Comments must start with `#` on a separate line. Inline comments are not supported.

Restart Renka after making changes with `sudo docker compose restart renka` or `sudo systemctl restart renka`.

<details>
<summary>Settings</summary>

Defaults apply when a setting is omitted. The notes show where the installers set a different value. Sizes are in MiB.

| Key | Default | Meaning |
|---|---|---|
| `server_name` | (required) | Just the domain, no `https://`. User IDs become `@name:domain`, so **never change it later** |
| `public_base_url` | `https://` + `server_name` | URL clients connect to. Use HTTPS for public access. |
| `listen` | `127.0.0.1:8008` | Listen address. `0.0.0.0:8008` in Docker (`docker-compose.yml` still publishes it on 127.0.0.1 only) |
| `database` | `data/renka.db` | Database file. `/data/renka.db` in Docker, `/var/lib/renka/renka.db` with systemd |
| `media_dir` | `data/media` | Where uploads are stored. `/data/media` in Docker, `/var/lib/renka/media` with systemd |
| `registration` | `false` | Allow sign-up from apps. Better left off; create accounts with `renka adduser` |
| `registration_token` | None | Optional token of at least 8 bytes. If set, clients must supply it when registering with `registration = true`. |
| `max_upload_mb` | `50` | Per-file upload limit. Check the proxy limit too (Caddy `max_size`, Nginx `client_max_body_size`). |
| `media_quota_mb` | `1024` | Total upload size per user; admins are exempt. `0` = unlimited |
| `remote_media_cache_mb` | `1024` | Cache size for files from other servers. Renka evicts the least recently used files first. `0` means unlimited. |
| `default_room_version` | `12` | Room version of new rooms (`10`, `11` or `12`). Use `10` to share rooms with older servers that don't support 12. Existing rooms don't change |
| `push` | `true` | Push notifications (see below). `false` means Renka makes no outbound requests for push |
| `federation` | `false` | Share rooms with other servers (see below) |
| `trusted_key_servers` | `matrix.org` | Where to verify other servers' signing keys when they don't answer themselves. Comma-separated; leave empty to trust only keys from the remote server itself |
| `federation_address` | Host and port from `public_base_url` | Address advertised to other servers. The port defaults to `443` if omitted from the URL. |
| `search_all_users` | `false` | When off, searches cover yourself, people who share a room with you (including pending invitations), and members of public rooms. |
| `memory_limit_mb` | `0` | Soft memory limit for the Go runtime. `0` disables this setting. The installation scripts set this to `64`. |
| `trust_proxy` | `false` | For loopback or private peers, use the last IP in `X-Forwarded-For` for login rate limits. Enable only behind a trusted proxy. The installation scripts set this to `true`. |

</details>

## Reverse proxy & HTTPS

By default, Renka accepts plain HTTP requests on `127.0.0.1:8008`. Use Caddy or Nginx to handle TLS.
Proxy `/_matrix/*` and `/.well-known/matrix/*` (and `/` for the status page) to Renka.

**Caddy** — [Install Caddy](https://caddyserver.com/docs/install) and run the commands printed by the installer if this is a dedicated server. **They overwrite `/etc/caddy/Caddyfile`.** If you already host other sites, replace the domain in the example from `deploy/Caddyfile`, append that site block to your existing configuration instead, and reload Caddy.

<details>
<summary>Nginx</summary>

Use the sample configuration in `deploy/renka.nginx.conf.example`.

1. Replace `matrix.example.com` with your domain.
2. Run `sudo certbot certonly --nginx -d your-domain` to obtain a certificate.
3. Put the file in `/etc/nginx/sites-available/` and create a symbolic link to it in `sites-enabled/`.
4. Run `sudo nginx -t && sudo systemctl reload nginx` to check and reload the configuration.

The example sets `client_max_body_size` for uploads, forwards `X-Forwarded-For` for `trust_proxy`, allows a long `proxy_read_timeout` for `/sync` long polling, and serves the status page at `/`. For Nginx versions earlier than 1.25.1, remove `http2 on;` and use `listen 443 ssl http2;`.

</details>

<details>
<summary>Split domains</summary>

For IDs like `@alice:example.com` with Renka at `matrix.example.com`, enter `example.com` during installation. Keep `server_name = example.com`, set `public_base_url = https://matrix.example.com`, and restart Renka.

Skip the installer’s Caddy commands. Proxy requests to Renka on `matrix.example.com`. On `example.com`, serve `{"m.homeserver":{"base_url":"https://matrix.example.com"}}` at `/.well-known/matrix/client` and, for federation, `{"m.server":"matrix.example.com:443"}` at `/.well-known/matrix/server`.
With Caddy:

```
example.com {
	header /.well-known/matrix/* Access-Control-Allow-Origin *
	respond /.well-known/matrix/client `{"m.homeserver":{"base_url":"https://matrix.example.com"}}`
	respond /.well-known/matrix/server `{"m.server":"matrix.example.com:443"}`
}
```

</details>

Renka has **no web chat UI** — opening the domain in a browser just shows a tiny plain-text page
confirming the server is up. To chat, point a Matrix client (Element, etc.) at `https://your-domain`.

## Push notifications

For message alerts, Renka sends the event ID, room ID, unread count, priority, device delivery details, and notification settings to the app’s push gateway. The notification omits the message body and sender ID. The app fetches the message directly from Renka. Updates to the unread count alone omit the event and room IDs.

The app specifies the gateway address, so Renka refuses connections to private or internal addresses. Set `push = false` to disable all outbound requests for push notifications.

## Admin commands

Create an admin with `renka adduser -admin` or promote an existing account with `users make-admin`. Admins can use either of these interfaces while Renka is running.

- **Command line** — To list users, run `sudo runuser -u renka -- renka admin -config /etc/renka/renka.conf users list` with systemd or `sudo docker compose exec renka /renka admin -config /data/renka.conf users list` with Docker.
- **In the admin room** — The `@renka` bot invites server admins to **Renka admin**. Join and type `users list` or `!admin rooms list`. The bot checks your admin privileges each time.

`renka adduser -admin` uses the local admin socket to ask the running server to send an invitation. If the server is offline or the socket is unavailable, account creation still succeeds. Renka sends the invitation at the next startup.

**Everyone in the admin room can see passwords issued there.** Renka redacts those replies 10 minutes after sending them. Restarting does not reset the timer. Replies that expired while Renka was offline are redacted at startup.

Run `help` to list the available commands.

- Accounts — list accounts, view details, create accounts, reset passwords, sign users out, deactivate accounts, and grant or revoke admin privileges
- Rooms — list rooms, view details, and shut down rooms
- Media — check usage and delete files
- Server — view statistics

## Federation (experimental, off by default)

Set `federation = true` to let your users share rooms with users on other Matrix servers.

Rooms created with `"m.federate": false` and rooms created before you enabled federation remain local.

Renka advertises its address at `/.well-known/matrix/server`. The standard HTTPS setup uses port 443 without an additional federation port. Use `federation_address` to override the advertised address.

A remote join fails if the `send_join` response exceeds 32 MiB or if `state` and `auth_chain` together contain more than 20,000 events.

Leave it off if you don't need it: federation means accepting requests from servers you don't
control.

## Supported

- Accounts and profiles — registration with an optional token, login, multiple devices, password changes, avatars, display names, and user search
- Rooms — direct messages, group chats, public rooms, invitations, joining, leaving, kicking, banning, aliases, the public room directory, membership requirements based on another room, and room upgrades
- Messaging — sending, editing, reactions, redaction, threads, paginated history, jumping to an event, read receipts, unread counts, and typing indicators
- Sync and compatibility — **Sliding Sync** for Element X (room lists, subscriptions, and extensions for to-device messages, E2EE, receipts, typing, and account data), plus the legacy `r0` API paths
- End-to-end encryption — key uploads and queries, one-time key claims, cross-signing, to-device messages, and key backup
- Media and notifications — file and image uploads, thumbnails, push rules, and **push notifications**
- Server administration — **admin commands** in the CLI and admin room, plus per-user media quotas
- **Federation** — shared rooms across servers (joins, invitations, messages, room state, history, typing indicators, receipts, state resolution, end-to-end encryption, images, voice, and video), plus profile and alias queries

## Limitations

- Presence (online status), and browsing other servers' room directories
- Message search (`/search`), Spaces hierarchy APIs, knocking
- An HTTP admin API (Synapse-compatible) for web admin panels
- TURN server config for voice/video calls
- Separate handling of `joined` and `invited` for history visibility. Members can currently see all past messages, but they can’t see new messages after they leave.

---

## License

[MIT](LICENSE) — Copyright (c) 2026 Renka contributors.

Free to use, modify and distribute; provided "as is", without warranty. See the [LICENSE](LICENSE)
file for the full text.
