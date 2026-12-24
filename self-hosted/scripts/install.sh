#!/usr/bin/env bash
#
# Installer for HoundDog.ai Self-Hosted: asks for each choice its options do not give, writes the installation's
# compose.yaml and its .env, with secrets and a setup key, to ~/.hounddog/self-hosted/<name>, starts the services, and
# installs the latest HoundDog CLI. It runs the same from any folder.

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

# The CLI's configuration file, which trial installations write.
cli_config_dir="${HOME}/.config/hounddog"
cli_config_env="${cli_config_dir}/.env"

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
# runs the same from any folder and by any path. The clone's self-hosted folder has the compose.yaml it installs.
script="${BASH_SOURCE[0]:-}"
[ -f "$script" ] || fail "Run this script from a clone of the repository:" \
    "  git clone https://github.com/hounddogai/hounddog.git" "  hounddog/self-hosted/scripts/install.sh"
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
    say "Usage: $0 [--trial | --production] [--port=PORT] [--name=NAME] [--replace-cli-config]" "" \
        "Installs HoundDog.ai Self-Hosted. Asks for any setting not passed as an option." "" \
        "  --trial               Bundled PostgreSQL, with the HoundDog CLI set up" \
        "  --production          External PostgreSQL 18+. Its URL comes from HOUNDDOG_POSTGRES_URL," \
        "                        or the installer asks for it" \
        "  --port=PORT           The published port [default: 3300]" \
        "  --name=NAME           The Docker Compose project name, which must be unused, and the name of" \
        "                        the installation's folder in ~/.hounddog/self-hosted [default: hounddog]" \
        "  --replace-cli-config  With --trial, point the CLI at this installation without asking, even if" \
        "                        ~/.config/hounddog/.env already points elsewhere. The old config is backed up" "" \
        "COMPOSE_PROJECT_NAME also sets the project name. When there is no input to read, such as in a" \
        "script, every question takes its default answer. An existing CLI config for another server stays" \
        "untouched unless --replace-cli-config is passed."
}

# Whether the input ended, such as the answers that a script pipes in, so no question can be asked again.
is_input_closed=""

# Asks $1 and leaves the answer in REPLY, which is empty when there is no input. With $2 set to "secret", the answer is
# not shown as it is typed.
prompt() {
    REPLY=""
    if [ "${2:-}" = "secret" ]; then
        read -r -s -p "${color_prompt}$1${color_reset} " REPLY || is_input_closed=1
        say ""
    else
        read -r -p "${color_prompt}$1${color_reset} " REPLY || is_input_closed=1
    fi
}

# Says why an answer was rejected, so the question is asked again, or stops when the input ended.
reject_answer() {
    [ -z "$is_input_closed" ] || fail "$@"
    say "$@"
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
    # Bash 3.2 matches ranges such as a-z by the locale's collation, which puts capitals among them.
    local folders option="" LC_ALL=C
    case "$1" in
        "" | [!a-z0-9]* | *[!a-z0-9_-]*)
            say "Use a name of lowercase letters, digits, hyphens, and underscores that starts with a letter or digit."
            return
            ;;
    esac
    [ "$1" = hounddog ] || option=" --name=$1"
    if [ -e "${installations}/$1/.env" ] || [ -L "${installations}/$1/.env" ]; then
        say "HoundDog.ai Self-Hosted \"$1\" is already installed in $(shorten "${installations}/$1")." \
            "To upgrade it, run ${scripts}/upgrade.sh${option}." \
            "To start over, run ${scripts}/uninstall.sh${option}," "then ${scripts}/install.sh${option}."
        return
    fi
    folders="$(docker ps --all --filter "label=com.docker.compose.project=$1" \
        --format '{{ .Label "com.docker.compose.project.working_dir" }}' | sort -u | tr '\n' ' ')"
    if [ -n "$folders" ]; then
        say "Docker already has containers for the project \"$1\", from the installation in ${folders% }."
    elif [ -n "$(docker volume ls --quiet --filter "label=com.docker.compose.project=$1")" ]; then
        say "An earlier installation left Docker volumes for the project \"$1\", such as its database."
    else
        return 0
    fi
    say "Choose another name for this installation with --name=NAME, such as --name=$1-2." \
        "If that installation and its data are no longer needed, remove both with:" \
        "  docker compose --project-name $1 down --volumes"
}

# Whether every API container of the installation turns healthy within its health check's time, rather than exiting or
# being restarted, as one that cannot reach its database is.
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

# Starts $1 API containers, with the database they need, and once they are healthy, $2 workers and Caddy, passing the
# rest of the arguments to `docker compose up`.
start_services() {
    local apis="$1" workers="$2"
    shift 2
    docker compose up --detach "$@" --scale "api=${apis}" api || return
    apis_become_healthy || { echo "The API containers did not become healthy."; return 1; }
    docker compose up --detach --wait --wait-timeout 300 --no-deps "$@" --scale "worker=${workers}" worker caddy
}

# Prints $1 random bytes, base64url-encoded without padding or newlines.
generate_secret() {
    if command -v openssl > /dev/null 2>&1; then
        openssl rand -base64 "$1" | tr -d '\n=' | tr '+/' '-_'
    else
        head -c "$1" /dev/urandom | base64 | tr -d '\n=' | tr '+/' '-_'
    fi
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

# Prints the release of HoundDog.ai Self-Hosted that compose.yaml runs, from its image's label. Run after the image is
# pulled.
image_release() {
    local images image
    images="$(docker compose config --images)"
    image="$(grep -m 1 'hounddogai/hounddog-self-hosted' <<< "$images")" ||
        fail "compose.yaml does not run hounddogai/hounddog-self-hosted."
    docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.version" }}' "$image"
}

# Installs the latest HoundDog CLI, which then updates itself. Replaces the CLI found on PATH, or else installs to
# ~/.local/bin. The server runs without the CLI, so a failure only says how to install it later. Keep it in step with
# upgrade.sh.
install_cli() {
    local existing directory
    cli_installed=""
    cli_ready=""
    existing="$(command -v hounddog || true)"
    directory="${existing:+$(dirname "$existing")}"
    if [ -n "$directory" ] && [ ! -w "$directory" ]; then
        say "This user cannot replace the HoundDog CLI in $(shorten "$directory")."
        directory=""
    fi
    directory="${directory:-${HOME}/.local/bin}"
    # The folders the CLI's installer creates are for everyone to read, whatever the caller's umask.
    if ! (
        umask 022
        curl -fsSL https://hounddog.ai/install.sh | HOUNDDOG_INSTALL_DIR="$directory" HOUNDDOG_INSTALL_BRIEF=1 sh
    ) || ! "${directory}/hounddog" --version > /dev/null 2>&1; then
        printf '%sWarning:%s Cannot install the HoundDog CLI. Install it with:\n' "$color_error" "$color_reset" >&2
        printf '  curl -fsSL https://hounddog.ai/install.sh | sh\n' >&2
        return 0
    fi
    cli_installed=1
    hash -r
    case ":${PATH}:" in
        *":${directory}:"*) [ ! "$(command -v hounddog)" -ef "${directory}/hounddog" ] || cli_ready=1 ;;
    esac
}

install_type=""
port=""
name="${COMPOSE_PROJECT_NAME:-}"
is_config_replaced=""
for option in "$@"; do
    case "$option" in
        --trial) install_type=1 ;;
        --production) install_type=2 ;;
        --port=*) port="${option#--port=}" ;;
        --name=*) name="${option#--name=}" ;;
        --replace-cli-config) is_config_replaced=1 ;;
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
command -v docker > /dev/null 2>&1 ||
    fail "Docker is required but was not found." "Install Docker first: https://docs.docker.com/get-docker/"
check_compose_version
command -v curl > /dev/null 2>&1 || fail "curl is required to install the HoundDog CLI."
docker ps > /dev/null 2>&1 ||
    fail "Docker is not running, or this user cannot use it." "Start Docker, then run ${scripts}/install.sh again."
[ -f "$release_compose" ] || fail "${release_compose} is missing. Clone the repository again."
name="${name:-hounddog}"
problem="$(project_problem "$name")"
[ -z "$problem" ] || fail "$problem"
installation="${installations}/${name}"
name_option=""
[ "$name" = hounddog ] || name_option=" --name=${name}"

if [ -z "$install_type" ]; then
    say "" "Choose an installation:" \
        "  1) Trial       Bundled PostgreSQL, with the HoundDog CLI set up" \
        "  2) Production  External PostgreSQL (version 18+)" ""
    while :; do
        prompt "Choose 1 or 2 [default: 1]:"
        install_type="${REPLY:-1}"
        case "$install_type" in
            1 | 2) break ;;
            *) reject_answer "Enter 1 or 2." ;;
        esac
    done
fi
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
if [ "$install_type" = "2" ] && [ -n "${HOUNDDOG_POSTGRES_URL:-}" ]; then
    postgres_url="$HOUNDDOG_POSTGRES_URL"
    problem="$(database_url_problem "$postgres_url")"
    [ -z "$problem" ] || fail "HoundDog.ai Self-Hosted cannot use HOUNDDOG_POSTGRES_URL." "$problem"
elif [ "$install_type" = "2" ]; then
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
if [ -e "$cli_config_env" ]; then
    previous_url="$(sed -n 's/^[[:space:]]*\(export[[:space:]][[:space:]]*\)\{0,1\}HOUNDDOG_URL=//p' \
        "$cli_config_env" | tail -n 1 | tr -d "\"'")"
fi
has_other_config=""
if [ -e "$cli_config_env" ] && [ "$previous_url" != "$url" ]; then
    has_other_config=1
fi
if [ "$install_type" = "1" ] && [ -n "$has_other_config" ] && [ -z "$is_config_replaced" ]; then
    say "" "The HoundDog CLI is configured for ${previous_url:-another server}."
    while :; do
        prompt "Point the CLI at this installation instead, and back up its current config? [y/N]:"
        case "${REPLY:-n}" in
            y | Y | yes | YES) is_config_replaced=1 && break ;;
            n | N | no | NO) break ;;
            *) reject_answer "Enter y or n." ;;
        esac
    done
fi
if [ "$install_type" != "1" ]; then
    is_config_replaced=""
elif [ -z "$has_other_config" ]; then
    is_config_replaced=1
fi
config_backup=""
if [ -n "$is_config_replaced" ] && [ -e "$cli_config_env" ]; then
    config_backup="${cli_config_env}.backup.$(date +%Y%m%d-%H%M%S)"
fi

secret_key="$(generate_secret 48)"
# The prefix tells the setup key apart from the CLI API key, and the API requires it. The random part is hex, so the
# whole key is one word that a double-click in the terminal selects.
setup_key="hd_setup_$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
cli_api_key=""
cli_api_key_id=""
cli_api_key_hash=""
cli_api_key_prefix=""
if [ -n "$is_config_replaced" ]; then
    # First-run setup stores the key as an organization API key, which can only scan and expires after a year.
    cli_api_key="hd_ok_$(generate_secret 32)"
    cli_api_key_id="$(generate_secret 24)"
    cli_api_key_hash="$(hash_secret "$cli_api_key")"
    cli_api_key_prefix="${cli_api_key:0:16}"
fi

# Keep ~/.hounddog readable for the CLI links install_cli creates, while the self-hosted folder and .env stay private.
(umask 022 && mkdir -p "${HOME}/.hounddog")
umask 077
mkdir -p "$installation"
cd "$installation"
cp "$release_compose" compose.yaml
# The installation's definition of the services, rather than any that the shell names.
export COMPOSE_FILE="${installation}/compose.yaml"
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
    if [ "$install_type" = "1" ]; then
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
    if [ -n "$cli_api_key" ]; then
        printf '\nHOUNDDOG_INITIAL_API_KEY_ID=%s\n' "$cli_api_key_id"
        printf 'HOUNDDOG_INITIAL_API_KEY_HASH=%s\n' "$cli_api_key_hash"
        printf 'HOUNDDOG_INITIAL_API_KEY_PREFIX=%s\n' "$cli_api_key_prefix"
    fi
    if [ -n "$config_backup" ] && [ -n "$has_other_config" ]; then
        printf '\n# The CLI config that this installation replaced, which uninstall.sh puts back.\n'
        printf "HOUNDDOG_CLI_CONFIG_BACKUP='%s'\n" "$config_backup"
    fi
} > "$env_temp"
mv "$env_temp" .env
env_temp=""

say "" "Created $(shorten "$installation")/.env with secrets and a one-time setup key (keep it safe)."
# Docker Compose prefers shell variables over .env, so clear every setting compose.yaml reads before running it.
unset COMPOSE_PROFILES HOUNDDOG_IMAGE_TAG HOUNDDOG_SECRET_KEY HOUNDDOG_SETUP_KEY HOUNDDOG_POSTGRES_URL \
    HOUNDDOG_URL HOUNDDOG_PORT HOUNDDOG_BIND_ADDRESS HOUNDDOG_INITIAL_API_KEY_ID HOUNDDOG_INITIAL_API_KEY_HASH \
    HOUNDDOG_INITIAL_API_KEY_PREFIX HOUNDDOG_INITIAL_PERSONAL_API_KEY_ID HOUNDDOG_INITIAL_PERSONAL_API_KEY_HASH \
    HOUNDDOG_INITIAL_PERSONAL_API_KEY_PREFIX HOUNDDOG_API_DOCS HOUNDDOG_MODEL_CATALOG_URL \
    HOUNDDOG_AUTH_RATE_LIMIT_EVENTS HOUNDDOG_AUTH_RATE_LIMIT_WINDOW HOUNDDOG_TRUSTED_PROXIES \
    HOUNDDOG_DB_ENDPOINT HOUNDDOG_DB_API_PASSWORD HOUNDDOG_DB_WORKER_PASSWORD POSTGRES_DB POSTGRES_USER POSTGRES_PASSWORD
export COMPOSE_PROJECT_NAME="$name"

say ""
step "Pulling images" docker compose pull --quiet ||
    fail "Cannot pull images." "Fix the error above." \
        "Then run ${scripts}/uninstall.sh${name_option} and ${scripts}/install.sh${name_option}."
if ! step "Starting HoundDog.ai Self-Hosted" start_services 1 1; then
    docker compose ps --all || true
    say "" "Last API log lines:"
    docker compose logs --no-log-prefix --tail 15 api || true
    say ""
    hint="Fix the error above."
    [ "$install_type" = "1" ] || hint="Fix the error above, for example in the PostgreSQL URL."
    fail "HoundDog.ai Self-Hosted did not start." "$hint" \
        "Then run ${scripts}/uninstall.sh${name_option} and ${scripts}/install.sh${name_option}."
fi
release="$(image_release)"
say "HoundDog.ai Self-Hosted ${release} is now running at ${url}."

if [ -n "$is_config_replaced" ]; then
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
        "     (HOUNDDOG_SETUP_KEY in $(shorten "$installation")/.env)." ""
fi
say "     Then name your organization, create your owner account, and connect an AI provider." ""
if [ -n "$is_config_replaced" ]; then
    if [ -z "$cli_installed" ]; then
        say "  2. Install the HoundDog CLI, open a new terminal, and scan a repository:"
    elif [ -n "$cli_ready" ]; then
        say "  2. Scan a repository:"
    else
        say "  2. Open a new terminal and scan a repository:"
    fi
    say ""
    [ -n "$cli_installed" ] || say "     ${color_bold}curl -fsSL https://hounddog.ai/install.sh | sh${color_reset}"
    say "     ${color_bold}hounddog scan /path/to/repository${color_reset}" "" \
        "     The CLI's organization API key expires a year after setup. Create a new one in Settings > API Keys before then."
else
    say "  2. Create an organization API key in Settings > API Keys and add it to $(shorten "$cli_config_env"):" "" \
        "     export HOUNDDOG_ENV='self-hosted'" \
        "     export HOUNDDOG_URL='${url}'" \
        "     export HOUNDDOG_API_KEY='<your-api-key>'" ""
    if [ -z "$cli_installed" ]; then
        say "  3. Install the HoundDog CLI, open a new terminal, and scan a repository:"
    elif [ -n "$cli_ready" ]; then
        say "  3. Scan a repository:"
    else
        say "  3. Open a new terminal and scan a repository:"
    fi
    say ""
    [ -n "$cli_installed" ] || say "     ${color_bold}curl -fsSL https://hounddog.ai/install.sh | sh${color_reset}"
    say "     ${color_bold}hounddog scan /path/to/repository${color_reset}"
fi
