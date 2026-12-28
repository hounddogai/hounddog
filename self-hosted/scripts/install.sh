#!/usr/bin/env bash
#
# Installer for HoundDog.ai Self-Hosted: asks for each choice its options do not give, writes the installation's
# compose.yaml and its .env, with secrets and a setup key, to ~/.hounddog/self-hosted/<name>, starts the services, and
# installs the latest HoundDog CLI. It runs the same from any directory.

set -euo pipefail

# _common.sh is next to this script in a clone of the repository. A symbolic link to the script may be elsewhere, so
# this follows it.
script="${BASH_SOURCE[0]:-}"
if [ ! -f "$script" ]; then
    printf '%s\n' "Error: Run this script from a clone of the repository:" \
        "  git clone https://github.com/hounddogai/hounddog.git" "  hounddog/self-hosted/scripts/install.sh" >&2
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
    say "Usage: $0 [--trial | --production] [--port=PORT] [--name=NAME] [--replace-cli-config]" "" \
        "Installs HoundDog.ai Self-Hosted. Asks for any setting not passed as an option." "" \
        "  --trial               Bundled PostgreSQL, with the HoundDog CLI set up" \
        "  --production          External PostgreSQL 18+. Its URL comes from HOUNDDOG_POSTGRES_URL," \
        "                        or the installer asks for it" \
        "  --port=PORT           The published port [default: 3300]" \
        "  --name=NAME           The Docker Compose project name, which must be unused, and the name of" \
        "                        the installation's directory in ~/.hounddog/self-hosted [default: hounddog]" \
        "  --replace-cli-config  With --trial, point the CLI at this installation without asking, even if" \
        "                        ~/.config/hounddog/.env already points elsewhere. The old config is backed up" "" \
        "COMPOSE_PROJECT_NAME also sets the project name. When there is no input to read, such as in a" \
        "script, every question takes its default answer. An existing CLI config for another server stays" \
        "untouched unless --replace-cli-config is passed."
}

# Succeeds when the PostgreSQL URL $1 names a loopback host, such as localhost, which in containers is the container
# itself. A user name or password holds no "@", "/", or "?" unless percent-encoded.
is_loopback_url() {
    local host="${1#*://}"
    host="${host%%[/?]*}"
    host="${host##*@}"
    case "$host" in
        "["*) host="${host%%]*}]" ;;
        *) host="${host%%[:,]*}" ;;
    esac
    case "$host" in
        localhost | localhost.* | 127.* | "[::1]") return 0 ;;
        *) return 1 ;;
    esac
}

# Prints why HoundDog.ai Self-Hosted cannot use the PostgreSQL URL $1, or nothing when it can.
database_url_problem() {
    case "$1" in
        *"'"*) say "Percent-encode single quotes in the URL." ;;
        *"?password="* | *"&password="* | *"?user="* | *"&user="*) say "Put the database credentials before the host." ;;
        postgres://*@*/* | postgresql://*@*/*)
            if is_loopback_url "$1"; then
                say "HoundDog.ai Self-Hosted runs in containers, where localhost does not reach this computer." \
                    "Use the database server's network address instead." \
                    "If PostgreSQL runs on this computer, it must also listen on that address" \
                    "and accept connections from Docker's networks."
            fi
            ;;
        *) say "Use postgres://USER:PASSWORD@HOST:PORT/DATABASE." ;;
    esac
}

# Prints why HoundDog.ai Self-Hosted cannot use port $1, or nothing when it can. A port that a program on this computer
# already accepts connections on, such as a development server, is in use. Browsers refuse to open the ports Chrome and
# Firefox block, such as 6000.
port_problem() {
    case "$1" in
        "" | *[!0-9]* | ??????*)
            say "Use a port from 1 to 65535."
            return
            ;;
    esac
    case "$1" in
        1 | 7 | 9 | 11 | 13 | 15 | 17 | 19 | 20 | 21 | 22 | 23 | 25 | 37 | 42 | 43 | 53 | 69 | 77 | 79 | 87 | \
            95 | 101 | 102 | 103 | 104 | 109 | 110 | 111 | 113 | 115 | 117 | 119 | 123 | 135 | 137 | 139 | 143 | \
            161 | 179 | 389 | 427 | 465 | 512 | 513 | 514 | 515 | 526 | 530 | 531 | 532 | 540 | 548 | 554 | 556 | \
            563 | 587 | 601 | 636 | 989 | 990 | 993 | 995 | 1719 | 1720 | 1723 | 2049 | 3659 | 4045 | 4190 | 5060 | \
            5061 | 6000 | 6566 | 6665 | 6666 | 6667 | 6668 | 6669 | 6679 | 6697 | 10080)
            say "Browsers refuse to open port $1. Choose another port."
            return
            ;;
    esac
    if [ "$1" -lt 1 ] || [ "$1" -gt 65535 ]; then
        say "Use a port from 1 to 65535."
    elif (exec 3<> "/dev/tcp/localhost/$1") 2> /dev/null; then
        say "Port $1 is in use. Stop the program that uses it, or choose another port."
    fi
}

# Prints why HoundDog.ai Self-Hosted cannot use the Docker Compose project name $1, or nothing when it can. Containers
# and volumes are named after the project, so a name another installation uses, even a stopped one, would put this one's
# settings on its containers and its database, and its scripts would act on both.
project_problem() {
    local dirs option
    if ! is_project_name "$1"; then
        say "Use a name of lowercase letters, digits, hyphens, and underscores that starts with a letter or digit."
        return
    fi
    if has_installation "$1"; then
        option="$(name_option_for "$1")"
        say "HoundDog.ai Self-Hosted \"$1\" is already installed in $(shorten "${installations}/$1")." \
            "To upgrade it, run ${scripts}/upgrade.sh${option}." \
            "To start over, run ${scripts}/uninstall.sh${option}," "then ${scripts}/install.sh${option}."
        return
    fi
    dirs="$(docker ps --all --filter "label=com.docker.compose.project=$1" \
        --format '{{ .Label "com.docker.compose.project.working_dir" }}' | sort -u | tr '\n' ' ')"
    if [ -n "$dirs" ]; then
        say "Docker already has containers for the project \"$1\", from the installation in ${dirs% }."
    elif [ -n "$(docker volume ls --quiet --filter "label=com.docker.compose.project=$1")" ]; then
        say "An earlier installation left Docker volumes for the project \"$1\", such as its database."
    else
        return 0
    fi
    say "Choose another name for this installation with --name=NAME, such as --name=$1-2." \
        "If that installation and its data are no longer needed, remove both with:" \
        "  docker compose --project-name $1 down --volumes"
}

# Prints the SHA-256 of $1 in lowercase hexadecimal.
hash_secret() {
    if command -v openssl > /dev/null 2>&1; then
        printf '%s' "$1" | openssl dgst -sha256 -r | awk '{ print $1 }'
    elif command -v sha256sum > /dev/null 2>&1; then
        printf '%s' "$1" | sha256sum | awk '{ print $1 }'
    elif command -v shasum > /dev/null 2>&1; then
        printf '%s' "$1" | shasum -a 256 | awk '{ print $1 }'
    else
        fail "openssl, sha256sum, or shasum is required."
    fi
}

install_type=""
port=""
name="${COMPOSE_PROJECT_NAME:-}"
should_replace_config=""
for option in "$@"; do
    case "$option" in
        --trial) install_type=trial ;;
        --production) install_type=production ;;
        --port=*) port="${option#--port=}" ;;
        --name=*) name="${option#--name=}" ;;
        --replace-cli-config) should_replace_config=1 ;;
        -h | --help)
            usage
            exit 0
            ;;
        *) fail "Unknown option: ${option}" "$(usage)" ;;
    esac
done

env_temp=""
cli_config_temp=""
trap 'rm -f "${env_temp:-}" "${cli_config_temp:-}"' EXIT

title "Installing HoundDog.ai Self-Hosted..."
check_docker
check_compose_version
command -v curl > /dev/null 2>&1 || fail "curl is required to install the HoundDog CLI."
docker ps > /dev/null 2>&1 ||
    fail "Docker is not running, or this user cannot use it." "Start Docker, then run ${scripts}/install.sh again."
[ -f "$release_compose" ] || fail "${release_compose} is missing. Clone the repository again."
name="${name:-hounddog}"
problem="$(project_problem "$name")"
[ -z "$problem" ] || fail "$problem"

if [ -z "$install_type" ]; then
    say "" "Choose an installation:" \
        "  1) Trial       Bundled PostgreSQL, with the HoundDog CLI set up" \
        "  2) Production  External PostgreSQL (version 18+)" ""
fi
while [ -z "$install_type" ]; do
    prompt "Choose 1 or 2 [default: 1]:"
    case "${REPLY:-1}" in
        1) install_type=trial ;;
        2) install_type=production ;;
        *) reject_answer "Enter 1 or 2." ;;
    esac
done
if [ -n "$port" ]; then
    problem="$(port_problem "$port")"
    [ -z "$problem" ] || fail "$problem"
else
    while :; do
        prompt "Server port [default: 3300]:"
        port="${REPLY:-3300}"
        problem="$(port_problem "$port")"
        [ -n "$problem" ] || break
        reject_answer "$problem"
    done
fi
postgres_url=""
if [ "$install_type" = production ] && [ -n "${HOUNDDOG_POSTGRES_URL:-}" ]; then
    postgres_url="$HOUNDDOG_POSTGRES_URL"
    problem="$(database_url_problem "$postgres_url")"
    [ -z "$problem" ] || fail "HoundDog.ai Self-Hosted cannot use HOUNDDOG_POSTGRES_URL." "$problem"
elif [ "$install_type" = production ]; then
    say "" "Enter the PostgreSQL URL, in this form:" "  postgres://USER:PASSWORD@HOST:PORT/DATABASE" ""
    while :; do
        prompt "PostgreSQL URL:" secret
        postgres_url="$REPLY"
        problem="$(database_url_problem "$postgres_url")"
        [ -n "$problem" ] || break
        reject_answer "$problem"
    done
fi
url="http://localhost:${port}"

# A trial points the CLI at this installation. Existing config for another server is replaced only when the user agrees,
# and is kept in a backup that uninstall.sh restores.
previous_url=""
has_other_config=""
if [ -e "$cli_config_env" ]; then
    previous_url="$(cli_config_url "$cli_config_env")"
    [ "$previous_url" = "$url" ] || has_other_config=1
fi
should_configure_cli=""
[ "$install_type" != trial ] || should_configure_cli=1
if [ -n "$should_configure_cli" ] && [ -n "$has_other_config" ] && [ -z "$should_replace_config" ]; then
    say "" "The HoundDog CLI is configured for ${previous_url:-another server}."
    while :; do
        prompt "Point the CLI at this installation instead, and back up its current config? [y/N]:"
        case "${REPLY:-n}" in
            y | Y | yes | YES) break ;;
            n | N | no | NO) should_configure_cli="" && break ;;
            *) reject_answer "Enter y or n." ;;
        esac
    done
fi
config_backup=""
if [ -n "$should_configure_cli" ] && [ -e "$cli_config_env" ]; then
    config_backup="${cli_config_env}.backup.$(date +%Y%m%d-%H%M%S)"
fi

secret_key="$(generate_secret 48)"
# The prefix tells the setup key apart from the CLI API key, and the API requires it. The random part is hex, so the
# whole key is one word that a double-click in the terminal selects.
setup_key="hd_setup_$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
if [ -n "$should_configure_cli" ]; then
    # First-run setup stores the key as an organization API key, which can only scan and expires after a year.
    cli_api_key="hd_ok_$(generate_secret 32)"
    cli_api_key_id="$(generate_secret 24)"
    cli_api_key_hash="$(hash_secret "$cli_api_key")"
    cli_api_key_prefix="${cli_api_key:0:16}"
fi

# Keep ~/.hounddog readable for the CLI links install_cli creates, while the self-hosted directory and .env stay
# private.
(umask 022 && mkdir -p "${HOME}/.hounddog")
umask 077
installation="${installations}/${name}"
mkdir -p "$installation"
cp "$release_compose" "${installation}/compose.yaml"
env_temp="$(mktemp "${installation}/.env.tmp.XXXXXX")"
{
    printf '# Generated by install.sh. Keep this file private: it contains secrets.\n\n'
    printf 'HOUNDDOG_SECRET_KEY=%s\n' "$secret_key"
    printf 'HOUNDDOG_SETUP_KEY=%s\n\n' "$setup_key"
    printf 'HOUNDDOG_DB_API_PASSWORD=%s\n' "$(generate_secret 32)"
    printf 'HOUNDDOG_DB_WORKER_PASSWORD=%s\n' "$(generate_secret 32)"
    printf 'HOUNDDOG_PORT=%s\n' "$port"
    printf 'HOUNDDOG_URL=%s\n' "$url"
    printf '# The Docker Compose project, which names the containers and volumes.\n'
    printf 'COMPOSE_PROJECT_NAME=%s\n\n' "$name"
    if [ "$install_type" = trial ]; then
        printf 'HOUNDDOG_DB_ENDPOINT=postgres:5432/hounddog\n'
        printf 'COMPOSE_PROFILES=postgres\n'
        printf 'POSTGRES_USER=hounddog\n'
        printf 'POSTGRES_PASSWORD=%s\n' "$(generate_secret 32)"
        printf 'POSTGRES_DB=hounddog\n'
        # Compose expands these references when it reads the file.
        # shellcheck disable=SC2016
        printf 'HOUNDDOG_POSTGRES_URL=%s\n' \
            'postgres://${POSTGRES_USER}:${POSTGRES_PASSWORD}@postgres:5432/${POSTGRES_DB}'
    else
        printf "HOUNDDOG_DB_ENDPOINT='%s'\n" "${postgres_url##*@}"
        printf "HOUNDDOG_POSTGRES_URL='%s'\n" "$postgres_url"
    fi
    if [ -n "$should_configure_cli" ]; then
        printf '\nHOUNDDOG_INITIAL_API_KEY_ID=%s\n' "$cli_api_key_id"
        printf 'HOUNDDOG_INITIAL_API_KEY_HASH=%s\n' "$cli_api_key_hash"
        printf 'HOUNDDOG_INITIAL_API_KEY_PREFIX=%s\n' "$cli_api_key_prefix"
    fi
    if [ -n "$config_backup" ] && [ -n "$has_other_config" ]; then
        printf '\n# The CLI config that this installation replaced, which uninstall.sh puts back.\n'
        printf "HOUNDDOG_CLI_CONFIG_BACKUP='%s'\n" "$config_backup"
    fi
} > "$env_temp"
mv "$env_temp" "${installation}/.env"
env_temp=""
# Only upgrade.sh lets the shell choose the release.
unset HOUNDDOG_IMAGE_TAG
enter_installation

say "" "Created ${shown_dir}/.env with secrets and a one-time setup key (keep it safe)." ""
step "Pulling images" docker compose pull --quiet ||
    fail "Cannot pull images." "Fix the error above." \
        "Then run ${scripts}/uninstall.sh${name_option} and ${scripts}/install.sh${name_option}."
if ! step "Starting HoundDog.ai Self-Hosted" start_services 1 1; then
    show_start_failure
    hint="Fix the error above."
    [ "$install_type" = trial ] || hint="Fix the error above, for example in the PostgreSQL URL."
    fail "HoundDog.ai Self-Hosted did not start." "$hint" \
        "Then run ${scripts}/uninstall.sh${name_option} and ${scripts}/install.sh${name_option}."
fi
release="$(image_release)"
say "HoundDog.ai Self-Hosted ${release} is now running at ${url}."

if [ -n "$should_configure_cli" ]; then
    cli_config_dir="$(dirname "$cli_config_env")"
    mkdir -p "$cli_config_dir"
    chmod 700 "$cli_config_dir"
    if [ -n "$config_backup" ]; then
        mv "$cli_config_env" "$config_backup"
        say "Backed up the CLI's config for ${previous_url:-another server} to $(shorten "$config_backup")."
    fi
    cli_config_temp="$(mktemp "${cli_config_dir}/.env.tmp.XXXXXX")"
    {
        printf "export HOUNDDOG_ENV='self-hosted'\n"
        printf "export HOUNDDOG_URL='%s'\n" "$url"
        printf "export HOUNDDOG_API_KEY='%s'\n" "$cli_api_key"
    } > "$cli_config_temp"
    chmod 600 "$cli_config_temp"
    mv "$cli_config_temp" "$cli_config_env"
    cli_config_temp=""
    say "Configured the HoundDog CLI for ${url} in $(shorten "$cli_config_env")."
fi
install_cli

say "" "HoundDog.ai Self-Hosted is installed. Next:" ""
if [ -t 1 ]; then
    say "  1. Open ${url} and enter this one-time setup key:" "" "     ${color_bold}${setup_key}${color_reset}" ""
else
    say "  1. Open ${url} and enter the one-time setup key" \
        "     (HOUNDDOG_SETUP_KEY in ${shown_dir}/.env)." ""
fi
say "     Then name your organization, create your owner account, and connect an AI provider." ""
scan_step=2
if [ -z "$should_configure_cli" ]; then
    scan_step=3
    say "  2. Create an organization API key in Settings > API Keys and add it to $(shorten "$cli_config_env"):" "" \
        "     export HOUNDDOG_ENV='self-hosted'" \
        "     export HOUNDDOG_URL='${url}'" \
        "     export HOUNDDOG_API_KEY='<your-api-key>'" ""
fi
if [ -z "$is_cli_installed" ]; then
    say "  ${scan_step}. Install the HoundDog CLI, open a new terminal, and scan a repository:" "" \
        "     ${color_bold}curl -fsSL https://hounddog.ai/install.sh | sh${color_reset}"
elif [ -n "$is_cli_on_path" ]; then
    say "  ${scan_step}. Scan a repository:" ""
else
    say "  ${scan_step}. Open a new terminal and scan a repository:" ""
fi
say "     ${color_bold}hounddog scan /path/to/repository${color_reset}"
[ -z "$should_configure_cli" ] || say "" \
    "     The CLI's organization API key expires a year after setup. Create a new one in Settings > API Keys before then."
