#!/usr/bin/env bash
#
# Interactive uninstall for HoundDog.ai Self-Hosted: removes the installation and its data, and keeps the CLI. It puts
# back the CLI config that a trial installation replaced. It uninstalls an installation in ~/.hounddog/self-hosted, and
# runs the same from any directory.

set -euo pipefail

# _common.sh is next to this script in a clone of the repository. A symbolic link to the script may be elsewhere, so
# this follows it.
script="${BASH_SOURCE[0]:-}"
if [ ! -f "$script" ]; then
    printf '%s\n' "Error: Run this script from a clone of the repository:" \
        "  git clone https://github.com/hounddogai/hounddog.git" "  hounddog/self-hosted/scripts/uninstall.sh" >&2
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
        "Uninstalls HoundDog.ai Self-Hosted and deletes its data, after offering to back it up." "" \
        "  --name=NAME  The installation to uninstall, by its Docker Compose project name. Needed only when" \
        "               ~/.hounddog/self-hosted holds several"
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
check_docker
find_installation "$name"
if [ -z "$installation" ]; then
    say "" "$missing" "Nothing to uninstall."
    exit 0
fi
# Only upgrade.sh lets the shell choose the release.
unset HOUNDDOG_IMAGE_TAG
enter_installation
check_project_dir uninstall.sh

is_postgres_bundled=""
if grep -Eq '^COMPOSE_PROFILES=.*postgres' .env; then
    is_postgres_bundled=1
fi
postgres_volume="$(docker volume ls --quiet --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME}" \
    --filter "label=com.docker.compose.volume=postgres_data")"
can_back_up_database=""
if [ -n "$is_postgres_bundled" ] && [ -n "$postgres_volume" ]; then
    can_back_up_database=1
fi
url="$(server_url)"
has_cli_config=""
if [ -e "$cli_config_env" ]; then
    cli_url="$(cli_config_url "$cli_config_env")"
    [ "$cli_url" != "$url" ] || has_cli_config=1
fi

# The CLI config that this installation replaced goes back in its place, unless the CLI has config for another server.
previous_config="$(env_setting HOUNDDOG_CLI_CONFIG_BACKUP)"
[ -e "$previous_config" ] || previous_config=""
restored_config="${previous_config%.backup.*}"
previous_url=""
[ -z "$previous_config" ] || previous_url="$(cli_config_url "$previous_config")"
should_restore_config=""
if [ -n "$previous_config" ] && [ ! -e "$restored_config" ]; then
    should_restore_config=1
elif [ -n "$previous_config" ] && [ -n "$has_cli_config" ] && [ "$restored_config" = "$cli_config_env" ]; then
    should_restore_config=1
fi

removed_files="${shown_dir}/.env"
[ -z "$has_cli_config" ] || removed_files="${shown_dir}/.env and CLI config"
backup_contents="$removed_files"
if [ -n "$can_back_up_database" ] && [ -n "$has_cli_config" ]; then
    backup_contents="${shown_dir}/.env, CLI config, and database"
elif [ -n "$can_back_up_database" ]; then
    backup_contents="${shown_dir}/.env and database"
fi
say "" "Uninstalling will:" "  - Stop and remove containers and local data volumes."
[ -z "$is_postgres_bundled" ] || say "  - Delete bundled database: every organization, account, and scan."
say "  - Remove ${removed_files}."
[ -z "$should_restore_config" ] ||
    say "  - Restore the HoundDog CLI config for ${previous_url:-the previous server}."
say "  - Keep the HoundDog CLI and the Docker images."
[ -n "$is_postgres_bundled" ] ||
    say "" "The external PostgreSQL database keeps its data. Keep a backup of ${shown_dir}/.env so its" \
        "HOUNDDOG_SECRET_KEY can still decrypt credentials stored in that database." \
        "To install again, use a new or empty database."
say ""
confirm "Uninstall HoundDog.ai Self-Hosted?" n || {
    say "" "Uninstall canceled. Nothing was changed."
    exit 0
}
# An unclear answer must not mean no here, which would delete the data without a backup.
should_back_up=""
while :; do
    prompt "Back up ${backup_contents} first? [Y/n]:"
    case "${REPLY:-y}" in
        y | Y | yes | YES) should_back_up=1 && break ;;
        n | N | no | NO) break ;;
        *) say "Enter y or n." ;;
    esac
done

say ""
stamp="$(date +%Y%m%d-%H%M%S)"
backups=()
if [ -n "$should_back_up" ] && [ -n "$can_back_up_database" ]; then
    dump="hounddog-backup.${stamp}.sql"
    if ! step "Backing up the database" dump_database "$dump"; then
        rm -f "$dump"
        fail "Cannot back up the database. Nothing was removed." \
            "Start HoundDog.ai Self-Hosted with: docker compose --file ${shown_dir}/compose.yaml up --detach --wait" \
            "Then run ${scripts}/uninstall.sh${name_option} again." \
            "To uninstall without a backup instead, run it again and answer n to the backup question."
    fi
    backups+=("  ${shown_dir}/${dump}")
fi
step "Removing containers and data" docker compose down --volumes --remove-orphans ||
    fail "Cannot remove containers." "Fix the error above, then run ${scripts}/uninstall.sh${name_option} again."
if [ -n "$should_back_up" ]; then
    mv .env ".env.backup.${stamp}"
    backups+=("  ${shown_dir}/.env.backup.${stamp}")
    if [ -n "$has_cli_config" ]; then
        mv "$cli_config_env" "${cli_config_env}.backup.${stamp}"
        backups+=("  $(shorten "${cli_config_env}.backup.${stamp}")")
    fi
    say "Backed up ${backup_contents}:" "${backups[@]}"
else
    rm -f .env
    [ -z "$has_cli_config" ] || rm -f "$cli_config_env"
    say "Removed ${removed_files}."
fi
rm -f compose.yaml compose.yaml.previous
cd "$HOME"
rmdir "$installation" "$installations" 2> /dev/null || true
if [ -n "$should_restore_config" ]; then
    mv "$previous_config" "$restored_config"
    say "Restored the HoundDog CLI config for ${previous_url:-the previous server}."
elif [ -n "$previous_config" ]; then
    say "The HoundDog CLI is now configured for another server. Its earlier config was not restored." \
        "It is saved in:" "  $(shorten "$previous_config")"
fi

say "" "HoundDog.ai Self-Hosted is uninstalled." "To reinstall, run ${scripts}/install.sh${name_option}."
