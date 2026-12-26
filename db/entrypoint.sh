#!/bin/bash
# Start script of the database container.
#
# Reads the login from daygle_mail_archiver.conf, so the database and the
# applications use the same one. As in shared/config.py, POSTGRES_* environment
# variables come first, then the conf file, then the defaults below.
#
# usage: entrypoint.sh postgres [options]   start the database
#        entrypoint.sh psql [options]       open the archive database
#        entrypoint.sh healthcheck          check that it accepts connections
set -euo pipefail

CONF_FILE="${CONF_FILE:-/etc/daygle_mail_archiver.conf}"

# Print an option of the [database] section, read the way Python's configparser does
conf_option() {
    [ -f "$CONF_FILE" ] || return 0
    awk -v wanted="$1" '
        { sub(/^[ \t]+/, ""); sub(/[ \t\r]+$/, "") }
        /^[#;]/ { next }
        /^\[.*\]/ { in_section = /^\[database\]/; next }
        in_section && match($0, /[=:]/) {
            key = substr($0, 1, RSTART - 1)
            value = substr($0, RSTART + 1)   # the value itself may contain "="
            sub(/[ \t]+$/, "", key)
            sub(/^[ \t]+/, "", value)
            gsub(/%%/, "%", value)
            if (tolower(key) == wanted) { print value; exit }
        }
    ' "$CONF_FILE"
}

# Set and export an empty variable from the conf file, else from the default
load_setting() {
    local variable="$1" option="$2" default="$3" value="${!1:-}"
    [ -n "$value" ] || value="$(conf_option "$option")"
    export "$variable=${value:-$default}"
}

# PostgreSQL only uses the password setting when it creates the database. Set it
# on an existing one too, so that a changed password takes effect on a restart.
apply_password() {
    [ -s "$PGDATA/PG_VERSION" ] || return 0   # first start: the image sets it
    [ -z "${DB_DSN:-}" ] || return 0          # the applications use another login

    local as_postgres=() quote="'" output
    [ "$(id -u)" != 0 ] || as_postgres=(gosu postgres)
    # Single-user mode needs no login. The statement holds the password, so keep
    # it out of the log.
    if ! output=$("${as_postgres[@]}" postgres --single -D "$PGDATA" \
            -c log_statement=none -c log_min_duration_statement=-1 \
            -c log_min_error_statement=panic -c standard_conforming_strings=on \
            "$POSTGRES_DB" 2>&1 \
            <<< "ALTER ROLE \"${POSTGRES_USER//\"/\"\"}\" PASSWORD '${POSTGRES_PASSWORD//$quote/$quote$quote}'") \
            || [[ "$output" == *ERROR:* ]]; then
        echo "WARNING: could not apply the database login from the configuration:" >&2
        grep -oE '(ERROR|FATAL):.*' <<< "$output" >&2 || true
        echo "The name and user settings must match the existing database" \
            "(daygle_mail_archiver for both, unless it was created with others)." >&2
    fi
}

load_setting POSTGRES_DB name daygle_mail_archiver
load_setting POSTGRES_USER user daygle_mail_archiver
load_setting POSTGRES_PASSWORD password change_me

case "${1:-}" in
    healthcheck)
        exec pg_isready -q -U "$POSTGRES_USER" -d "$POSTGRES_DB"
        ;;
    psql)
        shift
        exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"
        ;;
    postgres)
        apply_password
        ;;
esac
exec docker-entrypoint.sh "$@"
