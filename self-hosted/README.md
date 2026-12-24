# HoundDog.ai Self-Hosted

Run HoundDog.ai in your own environment with the `hounddogai/hounddog-self-hosted` Docker image. The scripts in
`self-hosted/scripts` run from any folder. Each installation keeps its `compose.yaml`, its settings, and its backups in
`~/.hounddog/self-hosted/<name>` (`~/.hounddog/self-hosted/hounddog` by default), so the scripts in any clone can find
it. Run them as the user who installed it.

## Requirements

- Docker with Compose 2.20 or newer
- PostgreSQL 18 or newer for an external database; Trial mode includes PostgreSQL 18
- At least 4 GB of RAM and 40 GB of disk space

Use a dedicated PostgreSQL cluster. The migration login must own the database and have `CREATEROLE`.
The installer generates independent passwords for `hounddog_api` and `hounddog_worker`. Only the one-time
initializer receives the migration login. Both services use restricted roles with row-level security.
Keep the credentials in the authority of the PostgreSQL URL and put connection options after the database name.

## Installation

```shell
git clone https://github.com/hounddogai/hounddog.git
cd hounddog
./self-hosted/scripts/install.sh
```

The installer asks for the installation type and the server's port, 3300 by default:

1. **Trial:** The quickest way to try HoundDog.ai. PostgreSQL is set up locally for you.
2. **Production:** Connects HoundDog.ai to your own PostgreSQL 18 database. This option requires more setup and
   maintenance.

To install without questions, such as from a script, give your choices as options:

```shell
./self-hosted/scripts/install.sh --trial --port=3300
HOUNDDOG_POSTGRES_URL='postgres://USER:PASSWORD@HOST:PORT/DATABASE' ./self-hosted/scripts/install.sh --production
```

`./self-hosted/scripts/install.sh --help` lists every option. Each installation on a computer needs its own Docker
Compose project name, `hounddog` by default, so give a second installation a different one with `--name`, such as
`--name=hounddog-2`. The upgrade and uninstall scripts then take the same `--name`.

When the installation finishes:

1. Open the HoundDog.ai URL printed by the installer, such as `http://localhost:3300`.
2. Enter the one-time setup key, which starts with `hd_setup_`, printed by the installer when it runs in a terminal and
   kept as `HOUNDDOG_SETUP_KEY` in `~/.hounddog/self-hosted/hounddog/.env`.
3. Name your organization and create your owner account.
4. Connect an AI provider, such as Anthropic or OpenAI, with your own API key, so AI reviews the dataflows each scan
   finds, updating their severity and ignoring false positives. Self-hosted HoundDog.ai has no built-in AI model. You
   can skip this and connect a provider later in Settings > AI Integration.

The installer also installs the latest HoundDog CLI, which updates itself. In Trial mode, it configures the CLI with an
organization API key so you can scan a repository right away:

```shell
hounddog scan /path/to/repository
```

When `~/.config/hounddog/.env` already points at another server, the installer asks before replacing it and backs it up
so uninstalling can restore it. When the installer cannot ask, such as in a script, it leaves that config alone unless
you pass `--replace-cli-config`.

The installer's key is an organization API key named "HoundDog CLI": it can scan and upload results, but cannot read or
change anything else, so it is also the right kind of key for CI. It expires one year after setup. Before then, create a
new organization API key in Settings > API Keys and put it in `HOUNDDOG_API_KEY` in `~/.config/hounddog/.env`.

## Configuration

The installer saves your configuration in `~/.hounddog/self-hosted/hounddog/.env`, and
[`self-hosted/.env.example`](.env.example) explains every setting. After you change it, apply the changes with
`docker compose --file ~/.hounddog/self-hosted/hounddog/compose.yaml up -d`. Each upgrade replaces that `compose.yaml`
with the clone's, so make changes in `.env`.

Keep a private copy of `HOUNDDOG_SECRET_KEY` from `.env`: it encrypts the credentials that HoundDog.ai stores in its
database, which cannot be decrypted without it.

By default, HoundDog.ai is reachable from other machines on your network. To allow access only from this machine, set
`HOUNDDOG_BIND_ADDRESS=127.0.0.1` in `.env` and apply it.

HoundDog.ai reads the list of AI models it offers from `https://hounddog.ai/model-catalog.json` at most once an hour, so
new models appear without an upgrade. To offer only the models of the installed version instead, for example on a server
without internet access, set `HOUNDDOG_MODEL_CATALOG_URL=off` in `.env` and apply it.

## Accounts and Login

Owners and admins add users in Settings > Users, which gives each new user a temporary password to change at their first
login. Owners and admins also reset passwords there, except that only owners reset the passwords of admins and other
owners.

After 5 failed logins to the same email address from one client address (IPv4 or IPv6 `/48`), further attempts from
that address wait with exponential backoff from 1 minute up to 1 hour. After 50 failed logins to an email address
across all addresses (or 5 when client addresses are hidden), that address locks across all networks with the same
backoff, and 20 failed logins per hour from one client address across all emails trigger a short backoff capped at 5
minutes. Resetting the password lifts the account's locks. Settings > Users shows which users are locked, and the Audit
Log records logins, failed logins, locks, logouts, and password changes.

If nobody can reset a password in the web app, for example because the only owner forgot it, issue a temporary password:

```shell
docker compose --file ~/.hounddog/self-hosted/hounddog/compose.yaml run --rm --no-deps initialize reset-password owner@example.com
```

It logs the account out everywhere, lifts its locks, and prints a temporary password, which must be changed at the next
login.

## Reverse Proxy

HoundDog.ai allows each client IP address 10 login, first-run setup, and password change attempts per minute
(`HOUNDDOG_AUTH_RATE_LIMIT_EVENTS` and `HOUNDDOG_AUTH_RATE_LIMIT_WINDOW` in `.env`). Clients whose address it cannot see
share one limit and one login lock per account, so one of them can block login for all of them:

- **Proxy or load balancer on another host:** set `HOUNDDOG_TRUSTED_PROXIES` in `.env` to its IP address or CIDR range.
- **Proxy on this host:** it connects through the Docker network's gateway, not from `127.0.0.1`. Set
  `HOUNDDOG_BIND_ADDRESS=127.0.0.1`, so that only this host can connect, and `HOUNDDOG_TRUSTED_PROXIES=private_ranges`.
- **No proxy:** Docker hides the address of IPv6 clients, and of all clients on Docker Desktop or rootless Docker. Put a
  reverse proxy in front of HoundDog.ai to give these clients separate limits.

The proxy must send the client address in the `X-Forwarded-For` header. Run
`docker compose --file ~/.hounddog/self-hosted/hounddog/compose.yaml up -d` after changing `.env`.

## Upgrade

Back up your database first, because HoundDog.ai is briefly unavailable while the upgrade runs. Upgrading keeps your
configuration and data, and also installs the latest CLI. To back up the bundled database of an installation named
`hounddog`:

```shell
cd ~/.hounddog/self-hosted/hounddog
docker compose exec -T postgres sh -c 'pg_dump --clean --if-exists --username="$POSTGRES_USER" "$POSTGRES_DB"' \
  > "hounddog-backup.$(date +%Y%m%d-%H%M%S).sql"
```

Then upgrade from your clone:

```shell
git pull && ./self-hosted/scripts/upgrade.sh
```

HoundDog.ai runs the latest `hounddogai/hounddog-self-hosted` release unless `HOUNDDOG_IMAGE_TAG` in its `.env` names
another, such as `1.4.0`. If a prerequisite or migration check fails, existing containers keep running. If migration,
rule update, or startup fails after the services stop, HoundDog.ai stays stopped. Fix the reported error and run
`./self-hosted/scripts/upgrade.sh` again, or go back to the previous version.

The upgrade refuses a release older than the one running. To go back to one, first set `HOUNDDOG_IMAGE_TAG` in `.env` to
that release, then restore the database backup made before upgrading from it into an empty database, as below: its last
command starts that release. Started before `HOUNDDOG_IMAGE_TAG` names it, the newer release would migrate the backup
again.

## Uninstall

Uninstall removes HoundDog.ai Self-Hosted and its local data. It offers to back up `.env`, the CLI config, and the
bundled database first, into the installation's folder. It keeps the CLI, those backups, the clone, and your own
PostgreSQL database. If a Trial installation replaced an earlier CLI config, uninstalling restores it.

```shell
./self-hosted/scripts/uninstall.sh
```

To start over, uninstall, then run `./self-hosted/scripts/install.sh` again. With your own PostgreSQL, use a new or
empty database.

To restore a database backup, such as `~/.hounddog/self-hosted/hounddog/hounddog-backup.20260101-120000.sql` that
uninstalling made, into a fresh Trial installation of the same name: stop the services that use the database, empty it,
since a newer release may have added tables the backup does not drop, load the backup, set `HOUNDDOG_SECRET_KEY` in
`.env` to the one in the matching `.env.backup.20260101-120000`, start the services, and restore the matching CLI config
backup (`~/.config/hounddog/.env.backup.20260101-120000`) to `~/.config/hounddog/.env` (or create a new CLI API key
in Settings > API Keys):

```shell
cd ~/.hounddog/self-hosted/hounddog
docker compose stop caddy worker api
docker compose exec -T postgres sh -c \
  'dropdb --username="$POSTGRES_USER" "$POSTGRES_DB" && createdb --username="$POSTGRES_USER" "$POSTGRES_DB"'
docker compose exec -T postgres \
  psql --set ON_ERROR_STOP=1 --quiet --username=hounddog hounddog < hounddog-backup.20260101-120000.sql
docker compose up --detach --wait
```
