#!/usr/bin/env bash
#
# Interactive upgrade for HoundDog.ai Self-Hosted: keeps the configuration and data, migrates the database and scan
# rules to the release HOUNDDOG_IMAGE_TAG names (the latest by default), and installs the latest HoundDog CLI. It moves
# an installation in ~/.hounddog/self-hosted to the compose.yaml of the clone it is in, and runs the same from any
# directory.

set -euo pipefail

# _common.sh is next to this script in a clone of the repository. A symbolic link to the script may be elsewhere, so
# this follows it.
script="${BASH_SOURCE[0]:-}"
if [ ! -f "$script" ]; then
    printf '%s\n' "Error: Run this script from a clone of the repository:" \
        "  git clone https://github.com/hounddogai/hounddog.git" "  hounddog/self-hosted/scripts/upgrade.sh" >&2
    exit 1
fi
while [ -L "$script" ]; do
    link="$(readlink "$script")"
    case "$link" in
        /*) script="$link" ;;
        *) script="$(dirname "$script")/${link}" ;;
    esac
done
# shellcheck source=public/self-hosted/scripts/_common.sh
source "$(dirname "$script")/_common.sh"

usage() {
    say "Usage: $0 [--name=NAME]" "" \
        "Upgrades HoundDog.ai Self-Hosted to the latest release, or the one HOUNDDOG_IMAGE_TAG in its .env" \
        "names, keeping its configuration and data, and installs the latest HoundDog CLI." "" \
        "  --name=NAME  The installation to upgrade, by its Docker Compose project name. Needed only when" \
        "               ~/.hounddog/self-hosted holds several"
}

# Prints the release the running API container runs, or nothing when there is none.
running_release() {
    local containers
    containers="$(docker compose ps --all --quiet api)"
    [ -n "$containers" ] || return 0
    docker inspect --format '{{ index .Config.Labels "org.opencontainers.image.version" }}' "${containers%%$'\n'*}"
}

# Succeeds when $1 is a release: three numbers separated by dots, and maybe a pre-release after a hyphen.
is_release() {
    case "${1%%-*}" in
        *[!0-9.]* | .* | *. | *..* | *.*.*.*) return 1 ;;
        *.*.*) return 0 ;;
        *) return 1 ;;
    esac
}

# Succeeds when release $1 is older than release $2. Compares their numbers one by one, since sort -V is not on every
# system.
is_older_release() {
    local older newer part
    is_release "$1" && is_release "$2" || return 1
    IFS=. read -r -a older <<< "${1%%-*}"
    IFS=. read -r -a newer <<< "${2%%-*}"
    for part in 0 1 2; do
        if [ "${older[part]}" -ne "${newer[part]}" ]; then
            [ "${older[part]}" -lt "${newer[part]}" ]
            return
        fi
    done
    # Of two releases with the same numbers, a pre-release is the older one.
    [[ "$1" == *-* && "$2" != *-* ]]
}

# Checks, before any service stops, that the pulled release can migrate the database. Starts the bundled PostgreSQL
# first, if the installation has it.
check_migrations() {
    local services check_status=0
    services="$(docker compose config --services)" || return
    if grep -qx postgres <<< "$services"; then
        docker compose up --detach --wait --no-recreate postgres || return
    fi
    docker compose run --rm --no-deps --no-TTY initialize migrate --check || check_status=$?
    # It exits with 2 when migrations are pending, which is no failure.
    if [ "$check_status" -ne 0 ] && [ "$check_status" -ne 2 ]; then
        return "$check_status"
    fi
}

# Stops Caddy, API, and worker, then applies migrations and scan rules with the pulled release.
migrate_and_update_rules() {
    docker compose stop --timeout 900 caddy api worker || return
    docker compose run --rm --no-deps --no-TTY initialize
}

name="${COMPOSE_PROJECT_NAME:-}"
for option in "$@"; do
    case "$option" in
        --name=*) name="${option#--name=}" ;;
        -h | --help)
            usage
            exit 0
            ;;
        *) fail "Unknown option: ${option}" "$(usage)" ;;
    esac
done

title "Upgrading HoundDog.ai Self-Hosted..."
check_docker
check_compose_version
command -v curl > /dev/null 2>&1 || fail "curl is required to install the HoundDog CLI."
[ -f "$release_compose" ] || fail "${release_compose} is missing. Clone the repository again."
find_installation "$name"
[ -n "$installation" ] || fail "$missing" \
    "To install HoundDog.ai Self-Hosted, run ${scripts}/install.sh${name:+ --name=${name}}."
enter_installation
check_project_dir upgrade.sh

# HoundDog.ai refuses to start with a setup key without the hd_setup_ prefix, so stop before pulling or stopping
# anything if one is present.
setup_key="$(env_setting HOUNDDOG_SETUP_KEY)"
if [ -n "$setup_key" ] && [[ "$setup_key" != hd_setup_* ]]; then
    fail "HOUNDDOG_SETUP_KEY in ${shown_dir}/.env must start with hd_setup_." \
        "If setup is complete, remove that line; otherwise replace its value with hd_setup_ followed by a random" \
        "value, then run ${scripts}/upgrade.sh${name_option} again."
fi

say "" "HoundDog.ai Self-Hosted is unavailable during database migration." "Back up your database first if needed."
pinned="$(env_setting HOUNDDOG_IMAGE_TAG)"
if [ -n "${HOUNDDOG_IMAGE_TAG:-}" ] && [ "$HOUNDDOG_IMAGE_TAG" != "${pinned:-latest}" ]; then
    say "" "HOUNDDOG_IMAGE_TAG=${HOUNDDOG_IMAGE_TAG} is set in the shell, but not in ${shown_dir}/.env." \
        "A later 'docker compose up' would run ${pinned:-the latest release} instead." \
        "To stay on ${HOUNDDOG_IMAGE_TAG}, cancel, set HOUNDDOG_IMAGE_TAG=${HOUNDDOG_IMAGE_TAG} in ${shown_dir}/.env," \
        "and run ${scripts}/upgrade.sh${name_option} again."
fi
say ""
confirm "Upgrade HoundDog.ai Self-Hosted?" y || {
    say "" "Upgrade canceled. Nothing was changed."
    exit 0
}

say ""
# Installations from before the API and the worker had PostgreSQL logins of their own lack the settings for them. The
# initializer creates these logins, and alone uses the database owner's.
if ! grep -q '^HOUNDDOG_DB_ENDPOINT=' .env; then
    endpoint="$(sed -n 's/^HOUNDDOG_POSTGRES_URL=.*@//p' .env | tail -n 1 | tr -d "\"'")"
    case "$endpoint" in
        "" | *"?password="* | *"&password="* | *"?user="* | *"&user="*)
            fail "Set HOUNDDOG_DB_ENDPOINT in ${shown_dir}/.env to HOST:PORT/DATABASE without credentials."
            ;;
    esac
    # Docker Compose expands no reference in single quotes.
    if [[ "$endpoint" == "postgres:5432/\${POSTGRES_DB}" ]]; then
        printf '\nHOUNDDOG_DB_ENDPOINT=%s\n' "$endpoint" >> .env
    else
        printf "\nHOUNDDOG_DB_ENDPOINT='%s'\n" "$endpoint" >> .env
    fi
fi
for setting in HOUNDDOG_DB_API_PASSWORD HOUNDDOG_DB_WORKER_PASSWORD; do
    if ! grep -q "^${setting}=" .env; then
        password="$(generate_secret 32)"
        printf '\n%s=%s\n' "$setting" "$password" >> .env
    fi
done

step "Pulling images" docker compose --file "$release_compose" --project-directory "$installation" pull --quiet ||
    fail "Cannot pull images." "Fix the error above, then run ${scripts}/upgrade.sh${name_option} again."
from="$(running_release)"
release="$(image_release)"
if [ -n "$from" ] && is_older_release "$release" "$from"; then
    fail "HoundDog.ai Self-Hosted ${release} is older than the running version (${from})." "Nothing was changed." \
        "Set HOUNDDOG_IMAGE_TAG in ${shown_dir}/.env to ${from} or later." \
        "To go back to an earlier version, set HOUNDDOG_IMAGE_TAG to it first, then restore a database" \
        "backup made while it was running into an empty database, as the README's Upgrade section says."
fi
# The installation's compose.yaml comes back if the migration check fails.
if [ -f compose.yaml ] && ! cmp -s compose.yaml "$release_compose"; then
    cp -p compose.yaml compose.yaml.previous
fi
cp "$release_compose" compose.yaml
# Keeps the number of API and worker containers, with at least one of each.
services="$(docker compose ps --all --format '{{.Service}}')"
api_scale="$(grep -cx api <<< "$services" || true)"
worker_scale="$(grep -cx worker <<< "$services" || true)"
api_scale=$((api_scale > 0 ? api_scale : 1))
worker_scale=$((worker_scale > 0 ? worker_scale : 1))
url="$(server_url)"

if [ "$from" = "$release" ]; then
    rm -f compose.yaml.previous
    if ! step "Starting any stopped services of HoundDog.ai Self-Hosted ${release}" \
        start_services "$api_scale" "$worker_scale" --remove-orphans; then
        show_start_failure
        fail "HoundDog.ai Self-Hosted did not start." \
            "Fix the error above, then run ${scripts}/upgrade.sh${name_option} again."
    fi
    say "HoundDog.ai Self-Hosted ${release} is already running at ${url}."
    install_cli
    if [ -n "$pinned" ] && [ "$pinned" != latest ]; then
        say "" "HoundDog.ai Self-Hosted is at ${release}, which HOUNDDOG_IMAGE_TAG in ${shown_dir}/.env names." \
            "To upgrade to the latest release, remove that line, then run ${scripts}/upgrade.sh${name_option} again."
        exit 0
    fi
    say "" "HoundDog.ai Self-Hosted is up to date."
    exit 0
fi
if [ -n "$from" ]; then
    say "Upgrading HoundDog.ai Self-Hosted ${from} to ${release}."
else
    say "Upgrading to HoundDog.ai Self-Hosted ${release}."
fi

if ! step "Checking database migrations" check_migrations; then
    [ ! -f compose.yaml.previous ] || mv -f compose.yaml.previous compose.yaml
    fail "Database migration check failed. Existing containers remain running." \
        "Fix the error above, then run ${scripts}/upgrade.sh${name_option} again."
fi

if ! step "Stopping HoundDog.ai Self-Hosted and migrating its database" migrate_and_update_rules; then
    rollback_hint=()
    if [ -n "$from" ] && is_release "$from"; then
        rollback_hint=("To go back to ${from}, restore your database backup, set HOUNDDOG_IMAGE_TAG=${from}" \
            "in ${shown_dir}/.env, and run: docker compose --file ${shown_dir}/compose.yaml up --detach --wait")
    fi
    fail "Database migration or scan rule update failed. Containers remain stopped." \
        ${rollback_hint[@]+"${rollback_hint[@]}"} \
        "Or fix the error above and run ${scripts}/upgrade.sh${name_option} again."
fi

rm -f compose.yaml.previous
# The migration ran the initializer, so --no-deps keeps the API from running it again.
if ! step "Starting HoundDog.ai Self-Hosted ${release}" \
    start_services "$api_scale" "$worker_scale" --no-deps --force-recreate --remove-orphans; then
    show_start_failure
    docker compose stop caddy api worker > /dev/null 2>&1 || true
    fail "HoundDog.ai Self-Hosted ${release} did not start, and its database is already migrated for it." \
        "Fix the error above, then run ${scripts}/upgrade.sh${name_option} again."
fi
say "HoundDog.ai Self-Hosted ${release} is now running at ${url}."
install_cli
say "" "HoundDog.ai Self-Hosted is upgraded."
