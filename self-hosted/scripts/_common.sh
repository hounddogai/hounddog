# shellcheck shell=bash
# What install.sh, upgrade.sh, and uninstall.sh share: their messages and questions, and what they do with Docker
# Compose, an installation, and the HoundDog CLI.

# The scripts that source this file use the variables it sets.
# shellcheck disable=SC2034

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

# Prints the path $1 with the home directory written as ~, which reads shorter.
# The ~ is printed as is, for the reader.
# shellcheck disable=SC2088
shorten() {
    case "$1" in
        "${HOME}"/*) printf '~/%s' "${1#"${HOME}/"}" ;;
        *) printf '%s' "$1" ;;
    esac
}

scripts_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# The directory of these scripts, as messages show it.
scripts="$(shorten "$scripts_dir")"
# The compose.yaml of the clone that these scripts are in, which install.sh installs and upgrade.sh upgrades to.
release_compose="$(dirname "$scripts_dir")/compose.yaml"
# This user's installations, each in a directory named after its Docker Compose project, with its compose.yaml, its
# .env, and the backups uninstall.sh makes. No clone holds them, so the scripts of any clone find them.
installations="${HOME}/.hounddog/self-hosted"
# The HoundDog CLI's config, which install.sh writes for trial installations.
cli_config_env="${HOME}/.config/hounddog/.env"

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

# Asks the yes or no question $1, and succeeds for a yes. No input means $2, y or n, which the prompt capitalizes. An
# unclear answer means no, so that only a clear yes goes ahead.
confirm() {
    local choices="[y/N]"
    [ "$2" = n ] || choices="[Y/n]"
    prompt "$1 ${choices}:"
    case "${REPLY:-$2}" in
        y | Y | yes | YES) return 0 ;;
        *) return 1 ;;
    esac
}

# Says $1, runs the command after it with its output kept aside, and says done, or failed with the output. A function
# run this way must return its own failures, since `set -e` does not apply to it.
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

# Checks that Docker and Docker Compose are installed.
check_docker() {
    command -v docker > /dev/null 2>&1 ||
        fail "Docker is required but was not found." "Install Docker first: https://docs.docker.com/get-docker/"
    docker compose version > /dev/null 2>&1 ||
        fail "Docker Compose v2 is required but was not found." "Update Docker, or install Docker Compose."
}

# Checks that Docker Compose is at least 2.20, which compose.yaml's depends_on options need.
check_compose_version() {
    local version major=0 minor=0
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

# Succeeds when $1 can name a Docker Compose project, and so an installation.
is_project_name() {
    # Bash 3.2 matches ranges such as a-z by the locale's collation, which puts capitals among them.
    local LC_ALL=C
    case "$1" in
        "" | [!a-z0-9]* | *[!a-z0-9_-]*) return 1 ;;
    esac
}

# Succeeds when this user has an installation named $1. A .env that is a broken link counts too, so that no script takes
# the installation for missing, and its directory for unused.
has_installation() { [ -e "${installations}/$1/.env" ] || [ -L "${installations}/$1/.env" ]; }

# Prints the option that names the installation $1 to these scripts, after a space, or nothing for the default name.
name_option_for() { [ "$1" = hounddog ] || printf ' --name=%s' "$1"; }

# Prints each HoundDog.ai Self-Hosted installation that Docker has from outside this user's installations, such as
# another user's, as its Docker Compose project and the directory it was installed from.
other_installations() {
    local containers image project dir
    local format='{{ .Config.Image }} {{ index .Config.Labels "com.docker.compose.project" }} '
    format+='{{ index .Config.Labels "com.docker.compose.project.working_dir" }}'
    containers="$(docker ps --all --quiet --filter label=com.docker.compose.service=api)" || return 0
    [ -n "$containers" ] || return 0
    # Each container ID is a word of its own.
    # shellcheck disable=SC2086
    docker inspect --format "$format" $containers |
        while read -r image project dir; do
            case "$image" in
                hounddogai/hounddog-self-hosted | hounddogai/hounddog-self-hosted[:@]*) ;;
                *) continue ;;
            esac
            case "$dir" in "${installations}"/*) continue ;; esac
            printf '  "%s", from %s\n' "$project" "$dir"
        done | sort -u
}

# Finds the installation named $1, or this user's only one when $1 is empty, and leaves its directory in $installation.
# When there is none, leaves $installation empty and a message that says so in $missing, or stops when Docker has one
# from elsewhere. Stops as well when there are several and $1 is empty.
find_installation() {
    # Messages list installations in the same order whatever the user's locale.
    local dir names="" others LC_ALL=C
    installation=""
    if [ -n "$1" ]; then
        is_project_name "$1" || fail "No installation can be named \"$1\"."
        if has_installation "$1"; then
            installation="${installations}/$1"
        fi
    else
        for dir in "${installations}"/*; do
            has_installation "$(basename "$dir")" || continue
            [ -z "$installation" ] || names="${names}, "
            installation="$dir"
            names="${names}$(basename "$dir")"
        done
        case "$names" in
            *,*) fail "$(shorten "$installations") holds several installations: ${names}." \
                "Choose one with --name=NAME." ;;
        esac
    fi
    [ -z "$installation" ] || return 0

    missing="No HoundDog.ai Self-Hosted installation${1:+ named \"$1\"} found in $(shorten "$installations")."
    others="$(other_installations)" || others=""
    [ -z "$others" ] || fail "$missing" \
        "Docker has HoundDog.ai Self-Hosted containers from outside $(shorten "$installations"):" \
        "$others" "If another user installed one, run this script as that user."
}

# Prints the value of the setting $1 in the current installation's .env, without quotes, or nothing when it is not set.
env_setting() { sed -n "s/^$1=//p" .env | tail -n 1 | tr -d "\"'"; }

# Moves to the directory $installation, and has Docker Compose run the services of the installation in it with the
# settings in its .env. Leaves its name in $name, the option that names it to these scripts in $name_option, and its
# directory, as messages show it, in $shown_dir.
enter_installation() {
    local project
    name="$(basename "$installation")"
    name_option="$(name_option_for "$name")"
    shown_dir="$(shorten "$installation")"
    cd "$installation" || exit
    # Docker Compose prefers the shell's variables over .env, so this clears every setting that compose.yaml reads. It
    # leaves HOUNDDOG_IMAGE_TAG, with which the caller of upgrade.sh can choose the release.
    unset COMPOSE_PROFILES HOUNDDOG_SECRET_KEY HOUNDDOG_SETUP_KEY HOUNDDOG_POSTGRES_URL \
        HOUNDDOG_URL HOUNDDOG_PORT HOUNDDOG_BIND_ADDRESS HOUNDDOG_INITIAL_API_KEY_ID HOUNDDOG_INITIAL_API_KEY_HASH \
        HOUNDDOG_INITIAL_API_KEY_PREFIX HOUNDDOG_INITIAL_PERSONAL_API_KEY_ID HOUNDDOG_INITIAL_PERSONAL_API_KEY_HASH \
        HOUNDDOG_INITIAL_PERSONAL_API_KEY_PREFIX HOUNDDOG_API_DOCS HOUNDDOG_MODEL_CATALOG_URL \
        HOUNDDOG_AUTH_RATE_LIMIT_EVENTS HOUNDDOG_AUTH_RATE_LIMIT_WINDOW HOUNDDOG_TRUSTED_PROXIES HOUNDDOG_DB_ENDPOINT \
        HOUNDDOG_DB_API_PASSWORD HOUNDDOG_DB_WORKER_PASSWORD POSTGRES_DB POSTGRES_USER POSTGRES_PASSWORD
    project="$(env_setting COMPOSE_PROJECT_NAME)"
    export COMPOSE_PROJECT_NAME="${project:-${name}}"
    export COMPOSE_FILE="${installation}/compose.yaml"
}

# Stops when the containers of this installation's Docker Compose project were created from another directory, so they
# belong to another installation, unless the user says that this one was moved from there. $1 is the script to run again
# after a failure.
check_project_dir() {
    local containers dirs dir real_dir
    containers="$(docker compose ps --all --quiet)" ||
        fail "Cannot list the containers of HoundDog.ai Self-Hosted." \
            "Fix the error above, then run ${scripts}/$1${name_option} again."
    [ -n "$containers" ] || return 0
    # Each container ID is a word of its own.
    # shellcheck disable=SC2086
    dirs="$(docker inspect --format '{{ index .Config.Labels "com.docker.compose.project.working_dir" }}' \
        $containers | sort -u)"
    while IFS= read -r dir <&3; do
        # The label names the directory as the shell that ran Docker Compose did, maybe through symbolic links.
        real_dir="$(cd "$dir" 2> /dev/null && pwd -P)" || real_dir=""
        [ "$real_dir" != "$(pwd -P)" ] || continue
        [ -z "$real_dir" ] ||
            fail "The Docker Compose project \"${COMPOSE_PROJECT_NAME}\" belongs to the installation in" \
                "${dir}, not the one in ${shown_dir}. Nothing was changed."
        say "" "The Docker Compose project \"${COMPOSE_PROJECT_NAME}\" was installed from ${dir}," \
            "and that directory no longer exists."
        confirm "Was that installation moved to ${shown_dir}?" n ||
            fail "Nothing was changed." \
                "Run ${scripts}/$1${name_option} again, and answer y if that installation was moved."
    done 3<<< "$dirs"
}

# Prints the URL of the installation's server.
server_url() {
    local url port
    url="$(env_setting HOUNDDOG_URL)"
    port="$(env_setting HOUNDDOG_PORT)"
    say "${url:-http://localhost:${port:-3300}}"
}

# Prints the URL of the server that the CLI config $1 names, or nothing when it names none.
cli_config_url() {
    sed -n 's/^[[:space:]]*\(export[[:space:]][[:space:]]*\)\{0,1\}HOUNDDOG_URL=//p' "$1" | tail -n 1 | tr -d "\"'"
}

# Prints $1 random bytes, base64url-encoded without padding or newlines.
generate_secret() { head -c "$1" /dev/urandom | base64 | tr -d '\n=' | tr '+/' '-_'; }

# Prints the release of HoundDog.ai Self-Hosted that the clone's compose.yaml runs with the installation's settings,
# from its image's label. Run after the image is pulled.
image_release() {
    local images image
    images="$(docker compose --file "$release_compose" --project-directory "$installation" config --images)"
    image="$(grep -m 1 'hounddogai/hounddog-self-hosted' <<< "$images")" ||
        fail "${release_compose} does not run hounddogai/hounddog-self-hosted."
    docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.version" }}' "$image"
}

# Whether every API container of the installation turns healthy within its health check's time, rather than exiting or
# being restarted, as one that cannot reach its database is.
apis_become_healthy() {
    local containers states restarts first_restarts=""
    for _ in $(seq 80); do
        containers="$(docker ps --all --quiet --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME}" \
            --filter label=com.docker.compose.service=api --filter label=com.docker.compose.oneoff=False)"
        [ -n "$containers" ] || return 1
        # Each container ID is a word of its own.
        # shellcheck disable=SC2086
        states="$(docker inspect --format \
            '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}} {{.RestartCount}}' $containers)" ||
            return 1
        grep -qv '^running healthy ' <<< "$states" || return 0
        restarts="$(awk '{ print $NF }' <<< "$states")"
        [ -n "$first_restarts" ] || first_restarts="$restarts"
        if grep -qE '^(exited|dead|restarting)|unhealthy' <<< "$states" || [ "$restarts" != "$first_restarts" ]; then
            return 1
        fi
        sleep 3
    done
    return 1
}

# Starts $1 API containers and the services they depend on, and once they are healthy, $2 workers and Caddy. Passes the
# rest of the arguments to `docker compose up`, where --no-deps leaves out the services the API depends on.
start_services() {
    local apis="$1" workers="$2"
    shift 2
    docker compose up --detach "$@" --scale "api=${apis}" api || return
    apis_become_healthy || { echo "The API containers did not become healthy."; return 1; }
    docker compose up --detach --wait --wait-timeout 300 --no-deps "$@" --scale "worker=${workers}" worker caddy
}

# Shows the installation's containers and the last lines the API logged, for the user to find out why services did not
# start.
show_start_failure() {
    docker compose ps --all || true
    say "" "Last API log lines:"
    docker compose logs --no-log-prefix --tail 15 api || true
    say ""
}

# Installs the latest HoundDog CLI, which then updates itself. Replaces the CLI found on PATH, or else installs to
# ~/.local/bin. The server runs without the CLI, so a failure only says how to install it later. Leaves whether it is
# installed in $is_cli_installed, and whether `hounddog` already runs it in this terminal in $is_cli_on_path.
install_cli() {
    local existing directory
    is_cli_installed=""
    is_cli_on_path=""
    existing="$(command -v hounddog || true)"
    directory="${existing:+$(dirname "$existing")}"
    if [ -n "$directory" ] && [ ! -w "$directory" ]; then
        say "This user cannot replace the HoundDog CLI in $(shorten "$directory")."
        directory=""
    fi
    directory="${directory:-${HOME}/.local/bin}"
    # The directories the CLI's installer creates are for everyone to read, whatever the caller's umask.
    if ! (
        umask 022
        curl -fsSL https://hounddog.ai/install.sh | HOUNDDOG_INSTALL_DIR="$directory" HOUNDDOG_INSTALL_BRIEF=1 sh
    ) || ! "${directory}/hounddog" --version > /dev/null 2>&1; then
        printf '%sWarning:%s Cannot install the HoundDog CLI. Install it with:\n' "$color_error" "$color_reset" >&2
        printf '  curl -fsSL https://hounddog.ai/install.sh | sh\n' >&2
        return 0
    fi
    is_cli_installed=1
    # The shell remembers where it found the command before.
    hash -r
    if [ "$(command -v hounddog)" -ef "${directory}/hounddog" ]; then
        is_cli_on_path=1
    fi
}
