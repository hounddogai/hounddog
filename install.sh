#!/bin/sh
#
# Installs the HoundDog.ai CLI on Linux and macOS from its GitHub releases, or from their mirror on Google Cloud when
# GitHub does not answer. install.ps1 is its counterpart for Windows. To install the latest release:
#
#   curl -fsSL https://hounddog.ai/install.sh | sh
#
# To install one version and stay on it, which turns the CLI's automatic updates off (installing the latest release
# turns them on again):
#
#   curl -fsSL https://hounddog.ai/install.sh | sh -s -- --version 4.0.0
#
# Each version has a directory of its own, ~/.hounddog/versions/<version>. The link ~/.hounddog/bin/hounddog names the
# current one, and `hounddog update` repoints it. The command, ~/.local/bin/hounddog, is a link to that link. The script
# puts the command's directory on the PATH in the profile of the user's shell (zsh, bash, or fish) unless it is there
# already, and says so when another CLI comes before it on the PATH, such as one installed for every user.
#
# Run as root, the script installs the CLI for every user, as a plain binary in /usr/local/bin. That CLI never updates
# itself: running the script again as root upgrades it.
#
# Releases have builds for Linux on amd64 and arm64 and for macOS on arm64, named hounddog-<os>-<arch>, and a SHA256SUMS
# file that each download must match before it replaces the installed CLI.
#
# Environment variables:
#
#   HOUNDDOG_INSTALL_DIR          The command's directory, instead of ~/.local/bin, or /usr/local/bin as root.
#   HOUNDDOG_INSTALL_BRIEF        Set to 1, the script says only where the CLI went and how it reaches the PATH, for an
#                                 installer that runs this one as a step of its own.
#   HOUNDDOG_RELEASES_URL         The releases, instead of https://github.com/hounddogai/hounddog/releases.
#   HOUNDDOG_RELEASES_MIRROR_URL  Their mirror, instead of https://storage.googleapis.com/hounddog-releases. An empty
#                                 value turns the mirror off.
#
# Both URLs serve the same paths: <url>/latest/download/<file> and <url>/download/<version>/<file>.

set -eu

# Prints each argument as a line of an error, and stops.
fail() {
    printf 'Error: %s\n' "$1" >&2
    shift
    [ "$#" -eq 0 ] || printf '%s\n' "$@" >&2
    exit 1
}

# Prints each argument as a line, or nothing when HOUNDDOG_INSTALL_BRIEF is 1.
say() {
    [ -n "${is_brief}" ] || printf '%s\n' "$@"
}

# $1 with the home directory written as ~, which reads shorter.
# The ~ is printed as is, for the reader.
# shellcheck disable=SC2088
shorten() {
    # Without a HOME, such as under `env -i` or cloud-init, no path is under it.
    if [ -n "${HOME:-}" ]; then
        case "$1" in
            "${HOME}"/*)
                printf '~/%s' "${1#"${HOME}/"}"
                return
                ;;
        esac
    fi
    printf '%s' "$1"
}

# Whether $1 is a version, which is a release's tag, such as 1.2.3 or 1.2.3-beta.1. The character check also refuses
# line breaks, which grep would read as separate lines.
is_version() {
    case "$1" in
        *[!0-9A-Za-z.-]*) return 1 ;;
    esac
    printf '%s\n' "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
}

is_brief=''
[ "${HOUNDDOG_INSTALL_BRIEF:-}" != 1 ] || is_brief=1
# Bold marks the title and the commands to copy, in a terminal that shows it.
bold='' reset=''
if [ -t 1 ] && [ "${TERM:-dumb}" != dumb ] && [ -z "${NO_COLOR:-}" ]; then
    bold="$(printf '\033[1m')" reset="$(printf '\033[0m')"
fi
scripts='https://hounddog.ai'
usage() {
    printf '%s\n' "Usage: curl -fsSL ${scripts}/install.sh | sh -s -- [--version <version>]" '' \
        '  -v, --version <version>  Install a specific version, such as 1.2.3 or 1.2.3-beta.1, and turn' \
        '                           automatic updates off. Without it, the script installs the latest release.' \
        '  -h, --help               Show this help.'
}
version='' is_version_given=''
while [ "$#" -gt 0 ]; do
    case "$1" in
        -v | --version)
            [ "$#" -ge 2 ] || fail "$1 needs a version, such as $1 1.2.3."
            version="$2" is_version_given=1
            shift 2
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *) fail "Unknown option: $1" 'Run with --help to see the options.' ;;
    esac
done
[ -z "${is_version_given}" ] || is_version "${version}" ||
    fail "${version} is not a version of HoundDog.ai CLI." 'A version looks like 1.2.3 or 1.2.3-beta.1.'

case "$(uname -s)" in
    Linux) os=linux os_name=Linux ;;
    Darwin) os=macos os_name=macOS ;;
    # Git Bash, MSYS2, and Cygwin on Windows.
    MINGW* | MSYS* | CYGWIN*)
        if [ -n "${version}" ]; then
            fail 'On Windows, install HoundDog.ai CLI in PowerShell:' \
                "  & ([scriptblock]::Create((irm ${scripts}/install.ps1))) -Version ${version}"
        fi
        fail 'On Windows, install HoundDog.ai CLI in PowerShell:' "  irm ${scripts}/install.ps1 | iex"
        ;;
    *) fail 'HoundDog.ai CLI runs on Linux, macOS, and Windows.' "This computer runs $(uname -s)." ;;
esac
case "$(uname -m)" in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) fail 'HoundDog.ai CLI runs on AMD64 and ARM64.' "This computer is $(uname -m)." ;;
esac
# A shell that runs under Rosetta on Apple silicon reports x86_64, and the arm64 build runs natively there.
if [ "${os}" = macos ] && [ "${arch}" = amd64 ] && [ "$(sysctl -n hw.optional.arm64 2> /dev/null)" = 1 ]; then
    arch=arm64
fi
command -v curl > /dev/null 2>&1 || fail 'Install curl, then run this again.'
# Both print the checksum of standard input first: sha256sum on Linux, and shasum on macOS.
if command -v sha256sum > /dev/null 2>&1; then
    hash_file() { sha256sum < "$1"; }
elif command -v shasum > /dev/null 2>&1; then
    hash_file() { shasum -a 256 < "$1"; }
else
    fail 'Install sha256sum or shasum to verify downloads,' 'then run this again.'
fi

releases="${HOUNDDOG_RELEASES_URL:-https://github.com/hounddogai/hounddog/releases}"
releases="${releases%/}"
mirror="${HOUNDDOG_RELEASES_MIRROR_URL-https://storage.googleapis.com/hounddog-releases}"
mirror="${mirror%/}"
if [ -n "${version}" ]; then
    release_path="download/${version}"
    release="HoundDog.ai CLI ${version}"
else
    release_path='latest/download'
    release='the latest HoundDog.ai CLI release'
fi
asset="hounddog-${os}-${arch}"

# Downloads SHA256SUMS to $sums, and this computer's build to $download, from the releases at $1. Prints nothing when
# both arrive, or else the HTTP status of the first that did not, 000 when no server answered, and its name. curl tries
# a server error or a timeout again, three times, waiting a second, then two, then four, since GitHub sometimes answers
# with one for a moment. A download times out once nothing arrives for 30 seconds, however long one that still arrives
# takes.
download_release() {
    for name in SHA256SUMS "${asset}"; do
        target="${download}"
        [ "${name}" != SHA256SUMS ] || target="${sums}"
        status="$(curl -sSL --retry 3 --connect-timeout 10 --speed-limit 1 --speed-time 30 -o "${target}" \
            -w '%{http_code}' "$1/${release_path}/${name}")" || status=000
        case "${status}" in
            2??) ;;
            *)
                printf '%s %s' "${status}" "${name}"
                return
                ;;
        esac
    done
}

say "${bold}Installing HoundDog.ai CLI...${reset}" ''
is_root=''
[ "$(id -u)" != 0 ] || is_root=1
if [ -n "${is_root}" ]; then
    directory="${HOUNDDOG_INSTALL_DIR:-/usr/local/bin}"
else
    [ -n "${HOME:-}" ] || fail 'Set HOME to your home directory, then run this again.'
    directory="${HOUNDDOG_INSTALL_DIR:-${HOME}/.local/bin}"
fi
# A directory this user cannot write, such as /usr/local/bin for a user who is not root, would fail at the download.
{ mkdir -p "${directory}" 2> /dev/null && [ -w "${directory}" ]; } ||
    fail "Cannot write to $(shorten "${directory}")." 'Set HOUNDDOG_INSTALL_DIR to a directory you can write.'
# Download beside the destination and rename, so a failed download never replaces a working CLI.
download="$(mktemp "${directory}/.hounddog.XXXXXX")"
sums="$(mktemp "${directory}/.hounddog.XXXXXX")"
trap 'rm -f "${download}" "${sums}"' EXIT
source="${releases}"
failure="$(download_release "${releases}")"
# Both files come from one place, so they belong to the same release. GitHub answering that a file is missing settles
# it, and any other failure turns to the mirror.
if [ -n "${failure}" ] && [ "${failure%% *}" != 404 ] && [ -n "${mirror}" ]; then
    say 'Could not download from GitHub. Trying the mirror on Google Cloud instead.' ''
    source="${mirror}"
    failure="$(download_release "${mirror}")"
fi
status="${failure%% *}" name="${failure#* }"
case "${status}" in
    '') ;;
    404)
        [ "${name}" != SHA256SUMS ] || fail "Cannot find ${release}." 'See releases at:' "  ${releases}"
        fail "There is no build for ${os_name} on ${arch} in ${release}." 'See releases at:' "  ${releases}"
        ;;
    000)
        fail 'Cannot download:' "  ${source}/${release_path}/${name}" \
            'Check your network connection, then run this again.'
        ;;
    *) fail 'Cannot download:' "  ${source}/${release_path}/${name}" "The server returned HTTP ${status}." ;;
esac

# SHA256SUMS lists each file as <checksum>  <name>, or <checksum> *<name> in binary mode.
expected="$(awk -v name="${asset}" '$2 == name || $2 == "*" name { print tolower($1); exit }' "${sums}")"
case "${expected}" in
    '' | *[!0-9a-f]*) fail "SHA256SUMS of ${release} has no checksum for ${asset}." ;;
esac
actual="$(hash_file "${download}" | awk '{ print tolower($1) }')"
[ "${actual}" = "${expected}" ] ||
    fail "The download of ${asset} does not match its checksum in SHA256SUMS." \
        'The installed CLI is unchanged.' \
        'Run this again. If it keeps failing, something on the network may be changing downloads.'
chmod 755 "${download}"
# The release the download is, as the CLI tells it, such as `4.0.0`, which names its directory.
reported="$("${download}" --version 2> /dev/null | awk 'NR == 1 { print $NF }')" || reported=''
case "${reported}" in
    '' | *[!0-9A-Za-z.-]*) fail 'The downloaded HoundDog.ai CLI does not run on this computer or reports no version.' ;;
esac
cli="HoundDog.ai CLI ${reported}"
# The note on automatic updates for the summary.
updates=''
if [ -n "${is_root}" ]; then
    # For every user, a plain binary that only root changes, which never updates itself. It replaces what is there,
    # such as a link into root's own ~/.hounddog that an earlier installer made, which other users could not run.
    mv -f "${download}" "${directory}/hounddog"
    updates='It is installed for all users and does not update itself. To upgrade it, run this script again as root.'
else
    home="${HOME}/.hounddog"
    mkdir -p "${home}/versions" "${home}/bin"
    staged="$(mktemp -d "${home}/versions/.hounddog.XXXXXX")"
    trap 'rm -f "${download}" "${sums}"; rm -rf "${staged}"' EXIT
    chmod 755 "${staged}"
    mv -f "${download}" "${staged}/hounddog"
    rm -rf "${home}/versions/${reported}"
    mv "${staged}" "${home}/versions/${reported}"
    # Each link is made beside its place and renamed over it, so a command never finds the CLI missing.
    link="${home}/bin/.hounddog.link.$$"
    ln -s "../versions/${reported}/hounddog" "${link}"
    mv -f "${link}" "${home}/bin/hounddog"
    # The command replaces what is there, such as a plain binary that an earlier installer made.
    if [ "$(cd "${directory}" && pwd -P)" != "$(cd "${home}/bin" && pwd -P)" ]; then
        link="${directory}/.hounddog.link.$$"
        ln -s "${home}/bin/hounddog" "${link}"
        mv -f "${link}" "${directory}/hounddog"
    fi
    # A given version stays until the user asks for another, so it turns automatic updates off, and installing the
    # latest release turns them on again. A release too old to have automatic updates refuses the command.
    if [ -n "${version}" ]; then
        if "${home}/bin/hounddog" update --auto off > /dev/null 2>&1; then
            updates="Automatic updates are off. The CLI stays at ${reported}."
            # An installer that runs this one keeps the CLI at the version it names.
            [ -n "${is_brief}" ] || updates="${updates} To turn them on, run: hounddog update --auto on"
        fi
    elif [ -f "${home}/settings.json" ] && grep -q '"automatic": false' "${home}/settings.json" &&
        "${home}/bin/hounddog" update --auto on > /dev/null 2>&1; then
        updates='Automatic updates are on again.'
    fi
fi
rm -f "${sums}"
trap - EXIT
shown="$(shorten "${directory}")"
binary="$(shorten "${directory}/hounddog")"
say "Downloaded and verified ${cli} for ${os_name} (${arch})." "Installed binary at ${binary}."
[ -z "${is_brief}" ] || printf '%s\n' "Installed ${cli} at ${binary}."
[ -z "${updates}" ] || printf '%s\n' "${updates}"

# Puts the directory on the PATH in the profile of the user's shell, and says how: zsh and fish do not read ~/.profile,
# and bash reads ~/.bashrc in Linux terminals, which start shells that are not login shells, and ~/.bash_profile in
# macOS's, which start them. Another shell's user adds the directory by hand.
case ":${PATH}:" in
    *":${directory}:"*)
        next='HoundDog.ai CLI is installed. Next:'
        # Another CLI before the directory on the PATH, such as one installed for every user in /usr/local/bin, runs
        # instead.
        found="$(command -v hounddog 2> /dev/null)" || found=''
        if [ -n "${found}" ] && ! [ "${found}" -ef "${directory}/hounddog" ]; then
            printf '%s\n' "Another HoundDog.ai CLI, $(shorten "${found}"), comes first on your PATH." \
                "Remove it, or put ${shown} before $(shorten "${found%/*}") on your PATH."
            next='HoundDog.ai CLI is installed. Once it comes first on your PATH:'
        fi
        ;;
    *)
        entry="${directory}" profile=''
        # The directory goes on the PATH by hand without a HOME, which names the profile.
        if [ -n "${HOME:-}" ]; then
            # The directory as the profile names it, under $HOME when it is there, so the line reads the same for every
            # user.
            case "${directory}" in
                "${HOME}"/*) entry="\$HOME/${directory#"${HOME}/"}" ;;
            esac
            # A directory whose name the profile's quotes cannot hold goes on the PATH by hand too.
            case "${directory}" in
                *[\"\`\\$]*) ;;
                *)
                    case "${SHELL:-}" in
                        */zsh) profile="${ZDOTDIR:-${HOME}}/.zshrc" line="export PATH=\"${entry}:\$PATH\"" ;;
                        */bash)
                            profile="${HOME}/.bashrc"
                            [ "${os}" != macos ] || profile="${HOME}/.bash_profile"
                            line="export PATH=\"${entry}:\$PATH\""
                            ;;
                        */fish)
                            profile="${XDG_CONFIG_HOME:-${HOME}/.config}/fish/config.fish"
                            line="fish_add_path \"${entry}\""
                            ;;
                    esac
                    ;;
            esac
        fi
        if [ -n "${profile}" ] && [ -f "${profile}" ] && grep -Fqx "${line}" "${profile}"; then
            next='HoundDog.ai CLI is installed. Open a new terminal, then:'
        elif [ -n "${profile}" ] && mkdir -p "$(dirname "${profile}")" 2> /dev/null &&
            printf '\n# HoundDog.ai CLI\n%s\n' "${line}" >> "${profile}" 2> /dev/null; then
            printf '%s\n' "Added ${shown} to your PATH in $(shorten "${profile}")."
            next='HoundDog.ai CLI is installed. Open a new terminal, then:'
        else
            printf '%s\n' "Add ${shown} to your PATH, for example with this line in your shell's profile:" \
                "  export PATH=\"${entry}:\$PATH\""
            next='HoundDog.ai CLI is installed. Once it is on your PATH:'
        fi
        ;;
esac

say '' "${next}" '' \
    '  Scan a repository, from its root directory:' '' \
    "     ${bold}hounddog scan${reset}" '' \
    '  To upload the results, set HOUNDDOG_API_KEY to a HoundDog.ai API key.'
