#!/usr/bin/env bash
#
# Interactive uninstall for HoundDog.ai Self-Hosted: removes the installation and its data, and keeps the CLI. It puts
# back the CLI config that a trial installation replaced. It uninstalls an installation in ~/.hounddog/self-hosted, and
# runs the same from any folder.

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

# The CLI configuration file that install.sh writes for trial installations.
cli_config_env="${HOME}/.config/hounddog/.env"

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
# runs the same from any folder and by any path.
script="${BASH_SOURCE[0]:-}"
[ -f "$script" ] || fail "Run this script from a clone of the repository:" \
    "  git clone https://github.com/hounddogai/hounddog.git" "  hounddog/self-hosted/scripts/uninstall.sh"
while [ -L "$script" ]; do
    link="$(readlink "$script")"
    case "$link" in
        /*) script="$link" ;;
        *) script="$(dirname "$script")/${link}" ;;
    esac
done
scripts="$(shorten "$(cd "$(dirname "$script")" && pwd -P)")"
# This user's installations, each in a folder named after its Docker Compose project, with its compose.yaml, its .env,
# and the backups this script makes. No clone holds them, so the scripts of any clone find them.
installations="${HOME}/.hounddog/self-hosted"

usage() {
    say "Usage: $0 [--name=NAME]" "" \
        "Uninstalls HoundDog.ai Self-Hosted and deletes its data, after offering to back it up." "" \
        "  --name=NAME  The installation to uninstall, by its Docker Compose project name. Needed only when" \
        "               ~/.hounddog/self-hosted holds several"
}

# Leaves in installation the folder of the installation named $1, or else of this user's only one, or nothing when
# there is none. Stops when several are installed and none is named. Keep it in step with upgrade.sh.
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
# another user's, as its Docker Compose project and the folder it was installed from. Keep it in step with upgrade.sh.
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

WORKING_DIR_LABEL='{{ index .Config.Labels "com.docker.compose.project.working_dir" }}'

# Stops when the containers of this installation's Docker Compose project were created from another folder. Keep it in
# step with upgrade.sh.
check_project_folder() {
    local containers folders working_dir recorded
    containers="$(docker compose ps --all --quiet)" ||
        fail "Cannot list the containers of HoundDog.ai Self-Hosted." \
            "Fix the error above, then run ${scripts}/uninstall.sh${name_option} again."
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
                    "Run ${scripts}/uninstall.sh${name_option} again, and answer y if that installation was moved."
                ;;
        esac
    done 3<<< "$folders"
}

# Writes the bundled database's dump to the file $1, which only this user may read.
dump_database() {
    (
        umask 077
        # The container's shell expands its own variables.
        # shellcheck disable=SC2016
        docker compose exec -T postgres \
            sh -c 'pg_dump --clean --if-exists --username="$POSTGRES_USER" "$POSTGRES_DB"' > "$1"
    )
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

title "Uninstalling HoundDog.ai Self-Hosted..."
command -v docker > /dev/null 2>&1 ||
    fail "Docker is required but was not found." "Install Docker first: https://docs.docker.com/get-docker/"
docker compose version > /dev/null 2>&1 ||
    fail "Docker Compose v2 is required but was not found." "Update Docker, or install Docker Compose."
find_installation "$name"
if [ -z "$installation" ]; then
    missing="No HoundDog.ai Self-Hosted installation found in $(shorten "$installations")."
    [ -z "$name" ] ||
        missing="No HoundDog.ai Self-Hosted installation named \"${name}\" found in $(shorten "$installations")."
    others="$(other_installations)" || others=""
    [ -z "$others" ] || fail "$missing" \
        "Docker has HoundDog.ai Self-Hosted containers from outside $(shorten "$installations"):" \
        "$others" "If another user installed one, run this script as that user."
    say "" "$missing" "Nothing to uninstall."
    exit 0
fi
name="$(basename "$installation")"
name_option=""
[ "$name" = hounddog ] || name_option=" --name=${name}"
shown="$(shorten "$installation")"
cd "$installation"
# Docker Compose prefers shell variables over .env, so clear them so Compose acts on this installation's profiles and
# settings alone.
unset COMPOSE_PROFILES HOUNDDOG_IMAGE_TAG HOUNDDOG_SECRET_KEY HOUNDDOG_SETUP_KEY HOUNDDOG_POSTGRES_URL \
    HOUNDDOG_URL HOUNDDOG_PORT HOUNDDOG_BIND_ADDRESS HOUNDDOG_INITIAL_API_KEY_ID HOUNDDOG_INITIAL_API_KEY_HASH \
    HOUNDDOG_INITIAL_API_KEY_PREFIX HOUNDDOG_INITIAL_PERSONAL_API_KEY_ID HOUNDDOG_INITIAL_PERSONAL_API_KEY_HASH \
    HOUNDDOG_INITIAL_PERSONAL_API_KEY_PREFIX HOUNDDOG_API_DOCS HOUNDDOG_MODEL_CATALOG_URL \
    HOUNDDOG_AUTH_RATE_LIMIT_EVENTS HOUNDDOG_AUTH_RATE_LIMIT_WINDOW HOUNDDOG_TRUSTED_PROXIES \
    POSTGRES_DB POSTGRES_USER POSTGRES_PASSWORD
project="$(sed -n 's/^COMPOSE_PROJECT_NAME=//p' .env | tail -n 1 | tr -d "\"'")"
export COMPOSE_PROJECT_NAME="${project:-${name}}"
export COMPOSE_FILE="${installation}/compose.yaml"
check_project_folder

bundled=""
if grep -Eq '^COMPOSE_PROFILES=.*postgres' .env; then
    bundled=1
fi
has_database=""
volumes="$(docker volume ls --quiet --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME}" \
    --filter "label=com.docker.compose.volume=postgres_data")"
[ -z "$bundled" ] || [ -z "$volumes" ] || has_database=1
url="$(sed -n 's/^HOUNDDOG_URL=//p' .env | tail -n 1 | tr -d "\"'")"
port="$(sed -n 's/^HOUNDDOG_PORT=//p' .env | tail -n 1 | tr -d "\"'")"
url="${url:-http://localhost:${port:-3300}}"
files="${shown}/.env"
has_cli_config=""
if [ -e "$cli_config_env" ]; then
    cli_url="$(sed -n 's/^[[:space:]]*\(export[[:space:]][[:space:]]*\)\{0,1\}HOUNDDOG_URL=//p' \
        "$cli_config_env" | tail -n 1 | tr -d "\"'")"
    if [ "$cli_url" = "$url" ]; then
        has_cli_config=1
        files="${shown}/.env and CLI config"
    fi
fi
previous_config="$(sed -n 's/^HOUNDDOG_CLI_CONFIG_BACKUP=//p' .env | tail -n 1 | tr -d "'")"
[ -e "$previous_config" ] || previous_config=""
restored_config="${previous_config%.backup.*}"
previous_url=""
if [ -n "$previous_config" ]; then
    previous_url="$(sed -n 's/^[[:space:]]*\(export[[:space:]][[:space:]]*\)\{0,1\}HOUNDDOG_URL=//p' \
        "$previous_config" | tail -n 1 | tr -d "\"'")"
fi
is_config_restored=""
if [ -n "$previous_config" ] && [ ! -e "$restored_config" ]; then
    is_config_restored=1
elif [ -n "$previous_config" ] && [ -n "$has_cli_config" ] && [ "$restored_config" = "$cli_config_env" ]; then
    is_config_restored=1
fi
backed_up="$files"
if [ -n "$has_database" ] && [ -n "$has_cli_config" ]; then
    backed_up="${shown}/.env, CLI config, and database"
elif [ -n "$has_database" ]; then
    backed_up="${shown}/.env and database"
fi
say "" "Uninstalling will:" "  - Stop and remove containers and local data volumes."
[ -z "$bundled" ] || say "  - Delete bundled database: every organization, account, and scan."
say "  - Remove ${files}."
if [ -n "$is_config_restored" ]; then
    say "  - Restore the HoundDog CLI config for ${previous_url:-the previous server}."
fi
say "  - Keep the HoundDog CLI and the Docker images."
[ -n "$bundled" ] ||
    say "" "The external PostgreSQL database keeps its data. Keep a backup of ${shown}/.env so its" \
        "HOUNDDOG_SECRET_KEY can still decrypt credentials stored in that database." \
        "To install again, use a new or empty database."
say ""
read -r -p "${color_prompt}Uninstall HoundDog.ai Self-Hosted? [y/N]:${color_reset} " || true
case "${REPLY:-n}" in
    y | Y | yes | YES) ;;
    *)
        say "" "Uninstall cancelled. Nothing was changed."
        exit 0
        ;;
esac
while :; do
    read -r -p "${color_prompt}Back up ${backed_up} first? [Y/n]:${color_reset} " || true
    case "${REPLY:-y}" in
        y | Y | yes | YES) back_up=1 && break ;;
        n | N | no | NO) back_up="" && break ;;
        *) say "Enter y or n." ;;
    esac
done

say ""
stamp="$(date +%Y%m%d-%H%M%S)"
backups=()
if [ -n "$back_up" ] && [ -n "$has_database" ]; then
    dump="hounddog-backup.${stamp}.sql"
    if ! step "Backing up the database" dump_database "$dump"; then
        rm -f "$dump"
        fail "Cannot back up the database. Nothing was removed." \
            "Start HoundDog.ai Self-Hosted with: docker compose --file ${shown}/compose.yaml up --detach --wait" \
            "Then run ${scripts}/uninstall.sh${name_option} again." \
            "To uninstall without a backup instead, run it again and answer n to the backup question."
    fi
    backups+=("  ${shown}/${dump}")
fi
step "Removing containers and data" docker compose down --volumes --remove-orphans ||
    fail "Cannot remove containers." "Fix the error above, then run ${scripts}/uninstall.sh${name_option} again."
if [ -n "$back_up" ]; then
    mv .env ".env.backup.${stamp}"
    backups+=("  ${shown}/.env.backup.${stamp}")
    if [ -n "$has_cli_config" ]; then
        mv "$cli_config_env" "${cli_config_env}.backup.${stamp}"
        backups+=("  $(shorten "${cli_config_env}.backup.${stamp}")")
    fi
    say "Backed up ${backed_up}:" "${backups[@]}"
else
    rm -f .env
    [ -z "$has_cli_config" ] || rm -f "$cli_config_env"
    say "Removed ${files}."
fi
rm -f compose.yaml compose.yaml.previous
cd "$HOME"
rmdir "$installation" "$installations" 2> /dev/null || true
if [ -n "$is_config_restored" ]; then
    mv "$previous_config" "$restored_config"
    say "Restored the HoundDog CLI config for ${previous_url:-the previous server}."
elif [ -n "$previous_config" ]; then
    say "The HoundDog CLI is now configured for another server. Its earlier config was not restored." \
        "It is saved in:" "  $(shorten "$previous_config")"
fi

say "" "HoundDog.ai Self-Hosted is uninstalled." "To reinstall, run ${scripts}/install.sh${name_option}."
