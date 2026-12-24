#!/usr/bin/env bash
#
# Interactive upgrade for HoundDog.ai Self-Hosted: keeps the configuration and data, migrates the database and scan
# rules to the release HOUNDDOG_IMAGE_TAG names (the latest by default), and installs the latest HoundDog CLI. It moves
# an installation in ~/.hounddog/self-hosted to the compose.yaml of the clone it is in, and runs the same from any
# folder.

set -euo pipefail

color_bold=""
color_done=""
color_error=""
color_prompt=""
color_reset=""
if { [ -t 1 ] || [ -t 2 ]; } && [ "${TERM:-dumb}" != "dumb" ] && [ -z "${NO_COLOR:-}" ]; then
    color_bold=$'\033[1m'
    color_done=$'\033[0;32m'
    color_error=$'\033[0;31m'
    color_prompt=$'\033[1;35m'
    color_reset=$'\033[0m'
fi

# Prints each argument as a line.
say() { printf '%s\n' "$@"; }
title() { printf '%s%s%s\n' "$color_bold" "$1" "$color_reset"; }
# Prints each argument as a line of an error, and stops.
fail() {
    printf '%sError:%s %s\n' "$color_error" "$color_reset" "$1" >&2
    shift
    [ "$#" -eq 0 ] || printf '%s\n' "$@" >&2
    exit 1
}

# $1 with the home folder written as ~, which reads shorter.
# The ~ is printed as is, for the reader.
# shellcheck disable=SC2088
shorten() {
    case "$1" in
        "${HOME}"/*) printf '~/%s' "${1#"${HOME}/"}" ;;
        *) printf '%s' "$1" ;;
    esac
}

# This script's folder in a clone of the repository, found through any symbolic links to the script, so that the script
# runs the same from any folder and by any path. The clone's self-hosted folder has the compose.yaml it upgrades to.
script="${BASH_SOURCE[0]:-}"
[ -f "$script" ] || fail "Run this script from a clone of the repository:" \
    "  git clone https://github.com/hounddogai/hounddog.git" "  hounddog/self-hosted/scripts/upgrade.sh"
while [ -L "$script" ]; do
    link="$(readlink "$script")"
    case "$link" in
        /*) script="$link" ;;
        *) script="$(dirname "$script")/${link}" ;;
    esac
done
script_folder="$(cd "$(dirname "$script")" && pwd -P)"
release_compose="$(dirname "$script_folder")/compose.yaml"
scripts="$(shorten "$script_folder")"
# This user's installations, each in a folder named after its Docker Compose project, with its compose.yaml, its .env,
# and the backups uninstall.sh makes. No clone holds them, so the scripts of any clone find them.
installations="${HOME}/.hounddog/self-hosted"

usage() {
    say "Usage: $0 [--name=NAME]" "" \
        "Upgrades HoundDog.ai Self-Hosted to the latest release, or the one HOUNDDOG_IMAGE_TAG in its .env" \
        "names, keeping its configuration and data, and installs the latest HoundDog CLI." "" \
        "  --name=NAME  The installation to upgrade, by its Docker Compose project name. Needed only when" \
        "               ~/.hounddog/self-hosted holds several"
}

# Checks that Docker Compose is installed and at least 2.20, which compose.yaml's depends_on options need.
check_compose_version() {
    local version major=0 minor=0
    docker compose version > /dev/null 2>&1 ||
        fail "Docker Compose v2 is required but was not found." "Update Docker, or install Docker Compose."
    version="$(docker compose version --short 2> /dev/null || true)"
    version="${version#v}"
    if [[ "$version" =~ ^([0-9]+)\.([0-9]+) ]]; then
        major="${BASH_REMATCH[1]}"
        minor="${BASH_REMATCH[2]}"
    fi
    if (( 10#${major} < 2 || (10#${major} == 2 && 10#${minor} < 20) )); then
        fail "Docker Compose 2.20 or newer is required (found ${version:-unknown})." \
            "Update Docker, or install a newer compose plugin."
    fi
}

# Leaves in installation the folder of the installation named $1, or else of this user's only one, or nothing when
# there is none. Stops when several are installed and none is named. Keep it in step with uninstall.sh.
find_installation() {
    # Bash 3.2 matches ranges such as a-z by the locale's collation, which puts capitals among them.
    local env names="" LC_ALL=C
    installation=""
    if [ -n "$1" ]; then
        case "$1" in
            [!a-z0-9]* | *[!a-z0-9_-]*) fail "No installation can be named \"$1\"." ;;
        esac
        if [ -e "${installations}/$1/.env" ] || [ -L "${installations}/$1/.env" ]; then
            installation="${installations}/$1"
        fi
        return 0
    fi
    for env in "${installations}"/*/.env; do
        [ -e "$env" ] || [ -L "$env" ] || continue
        [ -z "$installation" ] || names="${names}, "
        installation="$(dirname "$env")"
        names="${names}$(basename "$installation")"
    done
    case "$names" in
        *,*) fail "$(shorten "$installations") holds several installations: ${names}." \
            "Choose one with --name=NAME." ;;
    esac
}

# Prints each HoundDog.ai Self-Hosted installation that Docker has from outside this user's installations, such as
# another user's, as its Docker Compose project and the folder it was installed from. Keep it in step with uninstall.sh.
other_installations() {
    local containers image project folder
    local format='{{ .Config.Image }} {{ index .Config.Labels "com.docker.compose.project" }} '
    format+='{{ index .Config.Labels "com.docker.compose.project.working_dir" }}'
    containers="$(docker ps --all --quiet --filter label=com.docker.compose.service=api)" || return 0
    [ -n "$containers" ] || return 0
    # Each container ID is a word of its own.
    # shellcheck disable=SC2086
    docker inspect --format "$format" $containers |
        while read -r image project folder; do
            case "$image" in hounddogai/hounddog-self-hosted | hounddogai/hounddog-self-hosted[:@]*) ;; *) continue ;; esac
            case "$folder" in "${installations}"/*) continue ;; esac
            printf '  "%s", from %s\n' "$project" "$folder"
        done | sort -u
}

# Asks the yes or no question $1, with $2, y or n, as the answer for no input, which the prompt capitalizes, and
# succeeds for yes.
confirm() {
    local choices="[y/N]"
    [ "$2" = n ] || choices="[Y/n]"
    REPLY=""
    read -r -p "${color_prompt}$1 ${choices}:${color_reset} " REPLY || true
    case "${REPLY:-$2}" in
        y | Y | yes | YES) return 0 ;;
        *) return 1 ;;
    esac
}

# Says $1, runs the command after it with its output kept aside, and says done, or failed with the output.
step() {
    local log status=0
    printf '%s... ' "$1"
    shift
    log="$(mktemp)"
    "$@" > "$log" 2>&1 < /dev/null || status=$?
    if [ "$status" -eq 0 ]; then
        say "${color_done}done${color_reset}"
    else
        say "${color_error}failed${color_reset}" ""
        cat "$log"
        say ""
    fi
    rm -f "$log"
    return "$status"
}

show_api_log() {
    docker compose ps --all || true
    say "" "Last API log lines:"
    docker compose logs --no-log-prefix --tail 15 api || true
    say ""
}

# Prints the release of HoundDog.ai Self-Hosted that the clone's compose.yaml runs, from its image's label. Run after
# the image is pulled.
image_release() {
    local images image
    images="$(docker compose --file "$release_compose" --project-directory "$installation" config --images)"
    image="$(grep -m 1 'hounddogai/hounddog-self-hosted' <<< "$images")" ||
        fail "${release_compose} does not run hounddogai/hounddog-self-hosted."
    docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.version" }}' "$image"
}

# Prints the release the running API container runs, or nothing when there is none.
running_release() {
    local containers
    containers="$(docker compose ps --all --quiet api)"
    [ -n "$containers" ] || return 0
    docker inspect --format '{{ index .Config.Labels "org.opencontainers.image.version" }}' "${containers%%$'\n'*}"
}

# Succeeds when release $1 is older than release $2. Only shell arithmetic compares them, since sort -V is not on every
# system.
is_older_release() {
    local older="$1" newer="$2" a b
    is_release "$older" && is_release "$newer" || return 1
    a="${older%%-*}." b="${newer%%-*}."
    while [ -n "$a" ]; do
        if [ "${a%%.*}" -ne "${b%%.*}" ]; then
            [ "${a%%.*}" -lt "${b%%.*}" ]
            return
        fi
        a="${a#*.}" b="${b#*.}"
    done
    [ "$older" != "${older%%-*}" ] && [ "$newer" = "${newer%%-*}" ]
}

# Succeeds when $1 is a release: three numbers separated by dots, and maybe a pre-release after a hyphen.
is_release() {
    case "${1%%-*}" in
        *[!0-9.]* | .* | *. | *..* | *.*.*.*) return 1 ;;
        *.*.*) return 0 ;;
        *) return 1 ;;
    esac
}

# Installs the latest HoundDog CLI. Keep it in step with install.sh.
install_cli() {
    local existing directory
    existing="$(command -v hounddog || true)"
    directory="${existing:+$(dirname "$existing")}"
    if [ -n "$directory" ] && [ ! -w "$directory" ]; then
        say "This user cannot replace the HoundDog CLI in $(shorten "$directory")."
        directory=""
    fi
    directory="${directory:-${HOME}/.local/bin}"
    if ! (
        umask 022
        curl -fsSL https://hounddog.ai/install.sh | HOUNDDOG_INSTALL_DIR="$directory" HOUNDDOG_INSTALL_BRIEF=1 sh
    ) || ! "${directory}/hounddog" --version > /dev/null 2>&1; then
        printf '%sWarning:%s Cannot install the HoundDog CLI. Install it with:\n' "$color_error" "$color_reset" >&2
        printf '  curl -fsSL https://hounddog.ai/install.sh | sh\n' >&2
    fi
}

# The folder of the compose.yaml that created a container, as the shell that ran Docker Compose named it.
WORKING_DIR_LABEL='{{ index .Config.Labels "com.docker.compose.project.working_dir" }}'

# Stops when the containers of this installation's Docker Compose project were created from another folder. Keep it in
# step with uninstall.sh.
check_project_folder() {
    local containers folders working_dir recorded
    containers="$(docker compose ps --all --quiet)" ||
        fail "Cannot list the containers of HoundDog.ai Self-Hosted." \
            "Fix the error above, then run ${scripts}/upgrade.sh${name_option} again."
    [ -n "$containers" ] || return 0
    # Each container ID is a word of its own.
    # shellcheck disable=SC2086
    folders="$(docker inspect --format "$WORKING_DIR_LABEL" $containers | sort -u)"
    while IFS= read -r working_dir <&3; do
        recorded="$(cd "$working_dir" 2> /dev/null && pwd -P)" || recorded=""
        if [ -n "$recorded" ] && [ "$recorded" != "$(pwd -P)" ]; then
            fail "The Docker Compose project \"${COMPOSE_PROJECT_NAME}\" belongs to the installation in" \
                "${working_dir}, not the one in ${shown}. Nothing was changed."
        fi
        [ -z "$recorded" ] || continue
        say "" "The Docker Compose project \"${COMPOSE_PROJECT_NAME}\" was installed from ${working_dir}," \
            "and that folder no longer exists."
        REPLY=""
        read -r -p "${color_prompt}Was that installation moved to ${shown}? [y/N]:${color_reset} " || true
        case "${REPLY:-n}" in
            y | Y | yes | YES) ;;
            *)
                fail "Nothing was changed." \
                    "Run ${scripts}/upgrade.sh${name_option} again, and answer y if that installation was moved."
                ;;
        esac
    done 3<<< "$folders"
}

apis_become_healthy() {
    local containers states counts first=""
    for _ in $(seq 80); do
        containers="$(docker ps --all --quiet --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME}" \
            --filter label=com.docker.compose.service=api --filter label=com.docker.compose.oneoff=False)"
        [ -n "$containers" ] || return 1
        # shellcheck disable=SC2086 # One container ID a line, each a word.
        states="$(docker inspect --format \
            '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}} {{.RestartCount}}' $containers)" ||
            return 1
        grep -qv '^running healthy ' <<< "$states" || return 0
        counts="$(awk '{ print $NF }' <<< "$states")"
        [ -n "$first" ] || first="$counts"
        if grep -qE '^(exited|dead|restarting)|unhealthy' <<< "$states" || [ "$counts" != "$first" ]; then
            return 1
        fi
        sleep 3
    done
    return 1
}

start_services() {
    local apis="$1" workers="$2"
    shift 2
    # The upgrade ran the initializer explicitly while services were stopped.
    if [ "$from" = "$release" ]; then
        docker compose up --detach "$@" --scale "api=${apis}" api || return
    else
        docker compose up --detach --no-deps "$@" --scale "api=${apis}" api || return
    fi
    apis_become_healthy || { echo "The API containers did not become healthy."; return 1; }
    docker compose up --detach --wait --wait-timeout 300 --no-deps "$@" --scale "worker=${workers}" worker caddy
}

# Ensures the bundled PostgreSQL (if configured) is running, then checks migrations before stopping any service.
check_migrations() {
    local services check_status=0
    services="$(docker compose config --services)" || return
    if grep -qx postgres <<< "$services"; then
        docker compose up --detach --wait --no-recreate postgres || return
    fi
    docker compose run --rm --no-deps --no-TTY initialize migrate --check || check_status=$?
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
command -v docker > /dev/null 2>&1 ||
    fail "Docker is required but was not found." "Install Docker first: https://docs.docker.com/get-docker/"
check_compose_version
command -v curl > /dev/null 2>&1 || fail "curl is required to install the HoundDog CLI."
[ -f "$release_compose" ] || fail "${release_compose} is missing. Clone the repository again."
find_installation "$name"
if [ -z "$installation" ]; then
    missing="No HoundDog.ai Self-Hosted installation found in $(shorten "$installations")."
    [ -z "$name" ] ||
        missing="No HoundDog.ai Self-Hosted installation named \"${name}\" found in $(shorten "$installations")."
    others="$(other_installations)" || others=""
    [ -z "$others" ] || fail "$missing" \
        "Docker has HoundDog.ai Self-Hosted containers from outside $(shorten "$installations"):" \
        "$others" "If another user installed one, run this script as that user."
    fail "$missing" "To install HoundDog.ai Self-Hosted, run ${scripts}/install.sh${name:+ --name=${name}}."
fi
name="$(basename "$installation")"
name_option=""
[ "$name" = hounddog ] || name_option=" --name=${name}"
shown="$(shorten "$installation")"
cd "$installation"
# Docker Compose prefers shell variables over .env, so clear them before reading this installation's configuration.
# HOUNDDOG_IMAGE_TAG is kept so the warning below still fires if the caller set it in the shell.
unset COMPOSE_PROFILES HOUNDDOG_SECRET_KEY HOUNDDOG_SETUP_KEY HOUNDDOG_POSTGRES_URL \
    HOUNDDOG_URL HOUNDDOG_PORT HOUNDDOG_BIND_ADDRESS HOUNDDOG_INITIAL_API_KEY_ID HOUNDDOG_INITIAL_API_KEY_HASH \
    HOUNDDOG_INITIAL_API_KEY_PREFIX HOUNDDOG_INITIAL_PERSONAL_API_KEY_ID HOUNDDOG_INITIAL_PERSONAL_API_KEY_HASH \
    HOUNDDOG_INITIAL_PERSONAL_API_KEY_PREFIX HOUNDDOG_API_DOCS HOUNDDOG_MODEL_CATALOG_URL \
    HOUNDDOG_AUTH_RATE_LIMIT_EVENTS HOUNDDOG_AUTH_RATE_LIMIT_WINDOW HOUNDDOG_TRUSTED_PROXIES \
    HOUNDDOG_DB_ENDPOINT HOUNDDOG_DB_API_PASSWORD HOUNDDOG_DB_WORKER_PASSWORD POSTGRES_DB POSTGRES_USER POSTGRES_PASSWORD
project="$(sed -n 's/^COMPOSE_PROJECT_NAME=//p' .env | tail -n 1 | tr -d "\"'")"
export COMPOSE_PROJECT_NAME="${project:-${name}}"
export COMPOSE_FILE="${installation}/compose.yaml"
check_project_folder

# HoundDog.ai refuses to start with a setup key without the hd_setup_ prefix, so stop before pulling or stopping
# anything if one is present.
setup_key="$(awk -F= '$1 == "HOUNDDOG_SETUP_KEY" { sub(/^[^=]*=/, ""); value = $0 } END { print value }' .env)"
setup_key="${setup_key#[\"\']}"
setup_key="${setup_key%[\"\']}"
if [ -n "$setup_key" ] && [[ "$setup_key" != hd_setup_* ]]; then
    fail "HOUNDDOG_SETUP_KEY in ${shown}/.env must start with hd_setup_." \
        "If setup is complete, remove that line; otherwise replace its value with hd_setup_ followed by a random" \
        "value, then run ${scripts}/upgrade.sh${name_option} again."
fi

say "" "HoundDog.ai Self-Hosted is unavailable during database migration." "Back up your database first if needed."
pinned="$(sed -n 's/^HOUNDDOG_IMAGE_TAG=//p' .env | tail -n 1 | tr -d "\"'")"
if [ -n "${HOUNDDOG_IMAGE_TAG:-}" ] && [ "$HOUNDDOG_IMAGE_TAG" != "${pinned:-latest}" ]; then
    say "" "HOUNDDOG_IMAGE_TAG=${HOUNDDOG_IMAGE_TAG} is set in the shell, but not in ${shown}/.env." \
        "A later 'docker compose up' would run ${pinned:-the latest release} instead." \
        "To stay on ${HOUNDDOG_IMAGE_TAG}, cancel, set HOUNDDOG_IMAGE_TAG=${HOUNDDOG_IMAGE_TAG} in ${shown}/.env," \
        "and run ${scripts}/upgrade.sh${name_option} again."
fi
say ""
confirm "Upgrade HoundDog.ai Self-Hosted?" y || {
    say "" "Upgrade cancelled. Nothing was changed."
    exit 0
}

say ""
# The initializer owns the schema. The two long-running services get independent restricted logins.
if ! grep -q '^HOUNDDOG_DB_ENDPOINT=' .env; then
    endpoint="$(sed -n 's/^HOUNDDOG_POSTGRES_URL=.*@//p' .env | tail -n 1 | tr -d "\"'")"
    case "$endpoint" in
        "" | *"?password="* | *"&password="* | *"?user="* | *"&user="*)
            fail "Set HOUNDDOG_DB_ENDPOINT in ${shown}/.env to HOST:PORT/DATABASE without credentials."
            ;;
    esac
    if [[ "$endpoint" == "postgres:5432/\${POSTGRES_DB}" ]]; then
        printf '\nHOUNDDOG_DB_ENDPOINT=%s\n' "$endpoint" >> .env
    else
        printf "\nHOUNDDOG_DB_ENDPOINT='%s'\n" "$endpoint" >> .env
    fi
fi
for setting in HOUNDDOG_DB_API_PASSWORD HOUNDDOG_DB_WORKER_PASSWORD; do
    if ! grep -q "^${setting}=" .env; then
        password="$(head -c 32 /dev/urandom | base64 | tr -d '\n=' | tr '+/' '-_')"
        printf '\n%s=%s\n' "$setting" "$password" >> .env
    fi
done

step "Pulling images" docker compose --file "$release_compose" --project-directory "$installation" pull --quiet ||
    fail "Cannot pull images." "Fix the error above, then run ${scripts}/upgrade.sh${name_option} again."
from="$(running_release)"
release="$(image_release)"
if [ -n "$from" ] && is_older_release "$release" "$from"; then
    fail "HoundDog.ai Self-Hosted ${release} is older than the running version (${from})." "Nothing was changed." \
        "Set HOUNDDOG_IMAGE_TAG in ${shown}/.env to ${from} or later." \
        "To go back to an earlier version, set HOUNDDOG_IMAGE_TAG to it first, then restore a database" \
        "backup made while it was running into an empty database, as the README's Upgrade section says."
fi
if [ -f compose.yaml ] && ! cmp -s compose.yaml "$release_compose"; then
    cp -p compose.yaml compose.yaml.previous
fi
cp "$release_compose" compose.yaml
services="$(docker compose ps --all --format '{{.Service}}')"
api_scale="$(grep -cx api <<< "$services" || true)"
worker_scale="$(grep -cx worker <<< "$services" || true)"
api_scale=$((api_scale > 0 ? api_scale : 1))
worker_scale=$((worker_scale > 0 ? worker_scale : 1))
url="$(sed -n 's/^HOUNDDOG_URL=//p' .env | tail -n 1 | tr -d "\"'")"
port="$(sed -n 's/^HOUNDDOG_PORT=//p' .env | tail -n 1 | tr -d "\"'")"
url="${url:-http://localhost:${port:-3300}}"

if [ "$from" = "$release" ]; then
    rm -f compose.yaml.previous
    if ! step "Starting any stopped services of HoundDog.ai Self-Hosted ${release}" \
        start_services "$api_scale" "$worker_scale" --remove-orphans; then
        show_api_log
        fail "HoundDog.ai Self-Hosted did not start." \
            "Fix the error above, then run ${scripts}/upgrade.sh${name_option} again."
    fi
    say "HoundDog.ai Self-Hosted ${release} is already running at ${url}."
    install_cli
    if [ -n "$pinned" ] && [ "$pinned" != latest ]; then
        say "" "HoundDog.ai Self-Hosted is at ${release}, which HOUNDDOG_IMAGE_TAG in ${shown}/.env names." \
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
            "in ${shown}/.env, and run: docker compose --file ${shown}/compose.yaml up --detach --wait")
    fi
    fail "Database migration or scan rule update failed. Containers remain stopped." \
        ${rollback_hint[@]+"${rollback_hint[@]}"} \
        "Or fix the error above and run ${scripts}/upgrade.sh${name_option} again."
fi

rm -f compose.yaml.previous
if ! step "Starting HoundDog.ai Self-Hosted ${release}" \
    start_services "$api_scale" "$worker_scale" --force-recreate --remove-orphans; then
    show_api_log
    docker compose stop caddy api worker > /dev/null 2>&1 || true
    fail "HoundDog.ai Self-Hosted ${release} did not start, and its database is already migrated for it." \
        "Fix the error above, then run ${scripts}/upgrade.sh${name_option} again."
fi
say "HoundDog.ai Self-Hosted ${release} is now running at ${url}."
install_cli
say "" "HoundDog.ai Self-Hosted is upgraded."
