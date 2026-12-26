# Configuration and deployment

## First-time setup

1. Copy the example configuration. Change the database `password = change_me` placeholder as well as every `CHANGE_ME_*` security value:

   ```bash
   cp daygle_mail_archiver.conf.example daygle_mail_archiver.conf
   ```

2. Generate the security secrets with:

   ```bash
   python3 -c "import secrets; print(secrets.token_hex(32))"
   python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```

3. Keep the same `DB_DSN`/PostgreSQL credentials and `IMAP_PASSWORD_KEY` available to both the API and worker. The quarantine key is separate and is only required when quarantine encryption is enabled.
4. Start the stack:

   ```bash
   docker compose up -d --build
   ```

5. Open `http://localhost:8000` and complete the setup wizard. The first administrator receives the initial account and can then configure accounts, roles, settings, and alerts.

The example file is intentionally a template. Never deploy it unchanged and never commit real secrets.

## Configuration sources

The API and worker read environment variables and the optional `daygle_mail_archiver.conf` INI file. Environment variables take precedence. With Docker Compose, only the variables listed in `docker-compose.yml` reach the containers; set those in the shell or in a `.env` file.

Write values in the conf file as they are, without quotes. A `%` can be written as it is; `%%` also means a single `%`, so write `%%%%` for two in a row.

Important values include:

| Setting | Required/when used | Description |
| --- | --- | --- |
| `DB_DSN` or `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` | Always | PostgreSQL connection |
| `SESSION_SECRET` | API | Signs session cookies; use a unique high-entropy value |
| `IMAP_PASSWORD_KEY` | API and worker | Fernet key for stored IMAP passwords |
| `CLAMAV_QUARANTINE_KEY` | Worker/API when encryption is enabled | Dedicated Fernet key for quarantined raw messages |
| `ALLOWED_ORIGINS` | API | Comma-separated CORS origins; use an explicit list in production |
| `SESSION_HTTPS_ONLY` | API behind HTTPS | Marks session cookies Secure |
| `PUBLIC_BASE_URL` | Password-reset emails; OAuth behind a reverse proxy | External URL used in password-reset links and to build exact Gmail and Microsoft callback URLs. Without it, reset emails are not sent |
| `TRUSTED_PROXIES` | API behind a reverse proxy | Comma-separated proxy addresses or ranges whose `X-Forwarded-For` header is believed |
| `CLAMAV_HOST`, `CLAMAV_PORT` | API/worker defaults | ClamAV service address |

Database-backed settings such as scan action, scan size, quarantine retention, failure grace period, SMTP, retention, page size, and auto-logout are managed from **Global Settings** after setup.

## Database login

The `[database]` section sets the login of the bundled database and of the applications. The database takes the password from there each time it starts, so to change it, edit the conf file and run:

```bash
docker compose up -d --force-recreate db api worker
```

`name` and `user` are used when the database is first created; changing them later does not rename anything, and the applications can then no longer log in. If you connect with a `DB_DSN` instead, the password in the database is left alone.

Versions before December 2026 ignored this section under Docker Compose, so their databases use `daygle_mail_archiver` as name and user, unless `POSTGRES_*` variables were set. Before updating from one, check that `name` and `user` in your conf file match. If they do not, the applications cannot log in after the update until you correct them; no data is lost.

## Reverse proxy and OAuth

When the API is behind a reverse proxy, configure the public HTTPS origin, for example:

```ini
[security]
public_base_url = https://archive.example.com
session_https_only = true
allowed_origins = https://archive.example.com
trusted_proxies = 172.18.0.1
```

`trusted_proxies` makes the app record each visitor's own IP address for logins and password-reset requests. It lists the proxy's address as the app sees it, or a range such as `172.18.0.0/16`. Until it is set, the app records the proxy's address for everyone, because any visitor can send an `X-Forwarded-For` header. That recorded address (the **Last Login IP** on your profile page) is the one to enter. A proxy on the Docker host appears as the gateway of the Docker network, and so do other programs on that host, so let only the proxy reach port 8000. The proxy must add the visitor's address to `X-Forwarded-For`, as Caddy and Traefik do by default and nginx does with `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`.

Register the redirect URI displayed in the Fetch Account edit form with Google or Microsoft. The account ID is part of the callback path. The registered URI must match the generated scheme, host, port, and path exactly.

## Mail server certificates

If a mail server renumbers a folder, or you change an IMAP account's host or username, the worker reads the affected folders again from the start so that no mail is missed. Messages that are already archived are recognised and not stored twice, but the first sync afterwards can take a while. Deleting from the mail server is refused for such a folder until it has been synced again.

IMAP connections verify the server certificate, for both SSL and STARTTLS. If your mail server uses a private or self-signed certificate, mount its CA certificate into the `api` and `worker` containers and point `SSL_CERT_FILE` at a bundle that contains it. The bundle replaces the system's list for these connections, so include the public CAs too if you also fetch from public providers:

```yaml
    environment:
      SSL_CERT_FILE: /certs/ca-bundle.pem
    volumes:
      - ./certs:/certs:ro
```

## Low disk space alert

The worker checks the disk that holds the database every five minutes and raises an alert when less than 10% (at most 20 GB) is free. `docker-compose.yml` mounts the `db_data` volume into the worker read-only for this. If you replace that volume, for example with a folder on another disk, change both the `db` and the `worker` entry. If PostgreSQL runs on a different server, remove the worker's mount; the alert then covers the worker's own disk only, so monitor the database server separately.

## Backups and updates

Backups include a PostgreSQL dump and `daygle_mail_archiver.conf`, which means they contain email data, database credentials, and encryption keys. Restrict access and test restores on a non-production system.

```bash
./backup_restore.sh backup
./backup_restore.sh list
./backup_restore.sh restore <backup_file.tar.gz>
```

A restore loads the dump into a new database first and replaces the current one only when that succeeds, so it temporarily needs disk space for both. The API and worker are stopped during the swap and started again afterwards.

The update script does not create a database backup automatically. It runs `git add -A` and may create local Git commits while preserving the working state, so ensure private configuration and secrets are ignored before running it. Back up first:

```bash
./backup_restore.sh backup
./update.sh --check
./update.sh
```

Use `./update.sh --apply-db` to apply the idempotent schema to already-running containers without performing a code/image update. Review the output and application health after every update.

## Container image updates

Dependabot's `docker` ecosystem only reads Dockerfiles and Kubernetes manifests, so the images pinned in `docker-compose.yml` (`postgres:17` and `clamav/clamav:latest`) are outside its reach. `check_base_images.py` covers them, and `.github/workflows/base-images.yml` runs it every Monday at 06:00 UTC:

```bash
python3 check_base_images.py            # summary table; exit 1 when a bump is due
python3 check_base_images.py --verbose  # also print the newest release found
```

Exit codes: `0` everything tracks the newest release, `1` a tag can be bumped, `2` the check could not run (usually Docker Hub unreachable, or the compose file could not be parsed). A red **Base image updates** run means the same thing as exit `1`; the table is repeated in the run summary.

The check reports two kinds of drift:

- **A tag falling behind its line** - a pinned patch such as `clamav/clamav:1.5.4` while `1.5.5` is published, or a `latest`/floating tag whose digest no longer matches the newest release.
- **A newer major release** - for example `postgres:17` while `18.x` or `19.x` exist.

Bumping a tag:

```bash
# 1. Edit the tag in docker-compose.yml
# 2. Pull the new image and recreate the containers
docker compose pull
docker compose up -d

# 3. Confirm the check passes again
python3 check_base_images.py
```

Per-image guidance:

- **PostgreSQL** - the floating `postgres:17` tag already tracks every 17.x release, so remaining on the same major only needs a pull. Moving to a new major (`18`, `19`, ...) requires a logical dump/restore (`pg_dump`/`pg_restore`) or `pg_upgrade`. Back up first with `./backup_restore.sh backup`, and rehearse the restore on a non-production copy before touching the archive.
- **ClamAV** - prefer a versioned tag such as `clamav/clamav:1.5.5` over `latest`, so a redeploy is reproducible and the running scanner version is known. Confirm scanning still works from **Global Settings** after the change.

If a new major has been reviewed and you are deliberately staying on the current line, record it in `DEFERRED_MAJORS` at the top of `check_base_images.py`, for example `"postgres": 19`. That entry means "majors up to 19 have been considered"; the check reports the finding as `DEFERRED` instead of failing, and only starts failing again when a later major appears.
