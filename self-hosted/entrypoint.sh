#!/bin/bash

set -e

# The first argument selects the API, PGQueue worker, Caddy, or an administrative binary.
role="${1:-api}"

case "$role" in
initialize)
    wait-for-db
    echo "Applying database migrations ..."
    migrate
    echo "Updating scan rules ..."
    exec update-rules
    ;;
api)
    wait-for-db
    echo "Starting API (port 8800) ..."
    exec api
    ;;
worker)
    shift
    wait-for-db
    echo "Starting PGQueue worker ..."
    exec worker "$@"
    ;;
caddy)
    echo "Starting Caddy (app and /api proxy on port 3300) ..."
    exec caddy run --config /app/Caddyfile --adapter caddyfile
    ;;
*)
    exec "$@"
    ;;
esac
