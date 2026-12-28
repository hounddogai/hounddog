# HoundDog.ai Self-Hosted

Run HoundDog.ai in your own environment with the `hounddogai/hounddog-self-hosted` Docker image.

## Requirements

- Docker with Docker Compose 2.20 or newer, Git, and curl
- At least 4 GB of RAM and 40 GB of disk space
- For a production installation, your own PostgreSQL 18 or newer. A trial installation includes PostgreSQL 18.

If you bring your own PostgreSQL:

- Give each HoundDog.ai installation a PostgreSQL server of its own, because the two logins that HoundDog.ai creates,
  `hounddog_api` and `hounddog_worker`, belong to the whole server.
- The user in the PostgreSQL URL must own the database and have the `CREATEROLE` privilege. HoundDog.ai uses it only to
  set up and upgrade the database. Its services connect with the two logins, which have fewer privileges.
- Put the user and password before the host in the URL, percent-encoding their special characters, and any connection
  options after the database name, such as `postgres://USER:PASSWORD@HOST:PORT/DATABASE?sslmode=require`.

## Installation

```shell
git clone https://github.com/hounddogai/hounddog.git
cd hounddog
./self-hosted/scripts/install.sh
```

The installer asks for the installation type and the server's port, 3300 by default:

1. **Trial:** The quickest way to try HoundDog.ai. PostgreSQL and the HoundDog CLI are set up for you.
2. **Production:** Connects HoundDog.ai to your own PostgreSQL. This option requires more setup and maintenance.

To install without questions, such as from a script, give your choices as options:

```shell
./self-hosted/scripts/install.sh --trial --port=3300
HOUNDDOG_POSTGRES_URL='postgres://USER:PASSWORD@HOST:PORT/DATABASE' \
  ./self-hosted/scripts/install.sh --production --port=3300
```

`./self-hosted/scripts/install.sh --help` lists every option.

Each installation keeps its `compose.yaml`, its settings, and its backups in `~/.hounddog/self-hosted/<name>`, where the
upgrade and uninstall scripts of any clone find them. Run these scripts as the user who installed HoundDog.ai. The name
is also the Docker Compose project name, `hounddog` by default, as in the commands below. To run a second installation
on the same computer, give it another name, such as `--name=hounddog-2`, and pass the same `--name` to the upgrade and
uninstall scripts.

When the installation finishes:

1. Open the HoundDog.ai URL printed by the installer, such as `http://localhost:3300`.
2. Enter the one-time setup key, which starts with `hd_setup_`. The installer prints it when it runs in a terminal, and
   keeps it as `HOUNDDOG_SETUP_KEY` in `~/.hounddog/self-hosted/hounddog/.env`.
3. Name your organization and create your owner account.
4. Connect an AI provider, such as Anthropic or OpenAI, with your own API key, so AI reviews the dataflows each scan
   finds, updating their severity and ignoring false positives. Self-hosted HoundDog.ai has no built-in AI model. You
   can skip this and connect a provider later in Settings > AI Integration.

### HoundDog CLI

The installer also installs the latest HoundDog CLI, which updates itself. A trial installation configures the CLI in
`~/.config/hounddog/.env`, so you can scan a repository right away:

```shell
hounddog scan /path/to/repository
```

If that file already points at another server, the installer asks before replacing it, and keeps a backup that
uninstalling restores. When it cannot ask, such as in a script, it leaves the file alone unless you pass
`--replace-cli-config`.

The installer gives the CLI an organization API key named "HoundDog CLI", which expires one year after setup. Before
then, create a new one in Settings > API Keys, under Organization, and put it in `HOUNDDOG_API_KEY` in the same file. An
organization API key can scan and upload results, but cannot read or change anything else, so it is also the right kind
of key for CI.

For a production installation, create an organization API key in the same place, and configure the CLI yourself in
`~/.config/hounddog/.env`:

```shell
export HOUNDDOG_ENV='self-hosted'
export HOUNDDOG_URL='http://localhost:3300'
export HOUNDDOG_API_KEY='<your-api-key>'
```

## Configuration

The installer saves your settings in `~/.hounddog/self-hosted/hounddog/.env`, and
[`self-hosted/.env.example`](.env.example) explains each of them. After you change `.env`, apply it:

```shell
docker compose --file ~/.hounddog/self-hosted/hounddog/compose.yaml up --detach --wait
```

Leave the `compose.yaml` next to it as it is, because each upgrade replaces it with the one in your clone.

Keep a private copy of `HOUNDDOG_SECRET_KEY` from `.env`: it encrypts the credentials that HoundDog.ai stores in its
database, which cannot be decrypted without it.

If users open HoundDog.ai at another address than `http://localhost:3300`, such as a domain name, set `HOUNDDOG_URL` in
`.env` to that address. HoundDog.ai uses it for links to itself, such as in Jira tickets, and in the CI configurations
it generates.

By default, HoundDog.ai is reachable from other computers on your network. To allow access only from this computer, set
`HOUNDDOG_BIND_ADDRESS=127.0.0.1` in `.env` and apply it.

HoundDog.ai reads the list of AI models it offers from `https://hounddog.ai/model-catalog.json` at most once an hour, so
new models appear without an upgrade. To offer only the models of the installed version instead, for example on a server
without internet access, set `HOUNDDOG_MODEL_CATALOG_URL=off` in `.env` and apply it.

## Accounts and Login

Owners and admins add users in Settings > Users, which gives each new user a temporary password to change at their first
login. They also reset passwords there, except that only owners can reset the passwords of admins and other owners.

Too many failed logins lock an account, for 1 minute at first, and for twice as long after each further failure:

| Failed Logins                                              | Locked                                 | Longest Lock |
|------------------------------------------------------------|----------------------------------------|--------------|
| 5 to one account from one client address                   | That account, for that client address  | 1 hour       |
| 50 to one account from all client addresses together       | That account, for everyone             | 1 hour       |
| 20 within an hour from one client address, to any accounts | Every account, for that client address | 5 minutes    |

An IPv6 `/48` network counts as one client address here. When HoundDog.ai
[cannot see client addresses](#reverse-proxy), 5 failed logins to one account lock it for everyone.

Resetting a user's password lifts the locks on that account. Settings > Users shows which users are locked, and the
Audit Log records logins, failed logins, locks, logouts, and password changes.

If nobody can reset a password in the web app, for example because the only owner forgot it, issue a temporary password:

```shell
docker compose --file ~/.hounddog/self-hosted/hounddog/compose.yaml run --rm --no-deps initialize reset-password owner@example.com
```

It logs the account out everywhere, lifts its locks, and prints a temporary password, which must be changed at the next
login.

## Reverse Proxy

HoundDog.ai serves plain HTTP. For HTTPS, put a reverse proxy or load balancer in front of it, and set `HOUNDDOG_URL` in
`.env` to the address of the proxy, such as `https://hounddog.example.com`.

HoundDog.ai allows each client address 10 login, first-run setup, and password change attempts per minute
(`HOUNDDOG_AUTH_RATE_LIMIT_EVENTS` and `HOUNDDOG_AUTH_RATE_LIMIT_WINDOW` in `.env`). Clients whose address it cannot see
share one limit and one login lock per account, so one of them can block login for all of them. How to let HoundDog.ai
see client addresses depends on your setup:

- **Proxy or load balancer on another host:** set `HOUNDDOG_TRUSTED_PROXIES` in `.env` to its IP address or CIDR range.
- **Proxy on this host:** it connects through the Docker network's gateway, not from `127.0.0.1`. Set
  `HOUNDDOG_BIND_ADDRESS=127.0.0.1`, so that only this host can connect, and `HOUNDDOG_TRUSTED_PROXIES=private_ranges`.
- **No proxy:** Docker hides the address of IPv6 clients, and of all clients on Docker Desktop or rootless Docker. Put a
  reverse proxy in front of HoundDog.ai to give these clients separate limits.

The proxy must send the client address in the `X-Forwarded-For` header. After you change `.env`,
[apply it](#configuration).

## Upgrade

An upgrade keeps your settings and data, and also installs the latest HoundDog CLI. HoundDog.ai is briefly unavailable
while it migrates the database. Back up the database first, because only a backup lets you go back to the previous
release. To back up the bundled database:

```shell
cd ~/.hounddog/self-hosted/hounddog
docker compose exec -T postgres sh -c 'pg_dump --clean --if-exists --username="$POSTGRES_USER" "$POSTGRES_DB"' \
  > "hounddog-backup.$(date +%Y%m%d-%H%M%S).sql"
```

Then upgrade from your clone:

```shell
git pull && ./self-hosted/scripts/upgrade.sh
```

The script upgrades to the latest release, unless `HOUNDDOG_IMAGE_TAG` in `.env` names another, such as `1.4.0`. If a
check fails before the services stop, HoundDog.ai keeps running as before. If anything fails after they stop, it stays
stopped. Fix the reported error and run `./self-hosted/scripts/upgrade.sh` again, or go back to the previous release.

The script refuses to install a release older than the one running. To go back to one:

1. Set `HOUNDDOG_IMAGE_TAG` in `.env` to that release. Otherwise, the newer release would migrate the restored database
   again.
2. [Restore the database backup](#restore-a-database-backup) that you made while that release was running, which also
   starts that release.

## Uninstall

```shell
./self-hosted/scripts/uninstall.sh
```

The script removes HoundDog.ai and its local data. It first offers to back up `.env` and the bundled database in the
installation's directory, and the CLI config in `~/.config/hounddog`. It keeps these backups, the CLI, the Docker
images, the clone, and your own PostgreSQL database. If a trial installation replaced an earlier CLI config, the script
restores it.

To start over, uninstall, then run `./self-hosted/scripts/install.sh` again. With your own PostgreSQL, use a new or
empty database.

## Restore a Database Backup

These steps restore a backup of the bundled database that you made before an upgrade or while uninstalling, such as
`~/.hounddog/self-hosted/hounddog/hounddog-backup.20260101-120000.sql`. If you uninstalled HoundDog.ai, first install it
again, as a trial with the same name.

1. Stop the services that use the database, and empty it, since a newer release may have added tables that the backup
   does not drop:

   ```shell
   cd ~/.hounddog/self-hosted/hounddog
   docker compose stop caddy worker api
   docker compose exec -T postgres sh -c \
     'dropdb --username="$POSTGRES_USER" "$POSTGRES_DB" && createdb --username="$POSTGRES_USER" "$POSTGRES_DB"'
   ```

2. Load the backup:

   ```shell
   docker compose exec -T postgres sh -c \
     'psql --set ON_ERROR_STOP=1 --quiet --username="$POSTGRES_USER" "$POSTGRES_DB"' < hounddog-backup.20260101-120000.sql
   ```

3. If you installed HoundDog.ai again, set `HOUNDDOG_SECRET_KEY` in `.env` to the one in `.env.backup.20260101-120000`,
   which decrypts the credentials in the backup.
4. Start the services:

   ```shell
   docker compose up --detach --wait
   ```

5. If you installed HoundDog.ai again, the backup does not have the CLI's new API key. Move
   `~/.config/hounddog/.env.backup.20260101-120000` back to `~/.config/hounddog/.env`, or create a new organization API
   key in Settings > API Keys.
