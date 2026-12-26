#!/bin/bash
# Checks with the real database container that the login in
# daygle_mail_archiver.conf works for a new database, after a password change,
# and for a database made by a version that ignored the conf file.
# Refuses to run where the application is installed.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -e daygle_mail_archiver.conf ] || docker container inspect daygle-mail-archiver-database > /dev/null 2>&1; then
    echo "This looks like an installed copy; not touching it." >&2
    exit 1
fi

unset DB_DSN POSTGRES_DB POSTGRES_USER POSTGRES_PASSWORD   # these win over the conf file
export COMPOSE_PROJECT_NAME=daygle-login-test
trap 'docker compose down -v > /dev/null 2>&1; rm -f daygle_mail_archiver.conf' EXIT

write_conf() {
    printf '[database]\nname = %s\nuser = %s\npassword = %s\nhost = db\n' "$1" "$2" "$3" > daygle_mail_archiver.conf
}

start_database() {
    docker compose up -d --wait --force-recreate db
}

# Log in over the network, where the password is checked
can_log_in() {
    PGPASSWORD="$3" docker run --rm -e PGPASSWORD --network "${COMPOSE_PROJECT_NAME}_default" postgres:17 \
        psql -h db -U "$2" -d "$1" -tAc 'SELECT COUNT(*) FROM emails' 2>&1
}

check() {
    local expected="$1" description="$2" result=no output
    shift 2
    if output=$(can_log_in "$@"); then result=yes; fi
    if [ "$result" != "$expected" ]; then
        echo "FAILED: $description ($output)" >&2
        docker compose logs db >&2
        exit 1
    fi
    echo "ok: $description"
}

first="it's 100% \"odd\" \$HOME \\ = a"
write_conf archive archiver "$first"
start_database
check yes "a new database uses the name, user and password" archive archiver "$first"

write_conf archive archiver "second;password"
start_database
check yes "a changed password works" archive archiver "second;password"
check no "the previous password no longer works" archive archiver "$first"

docker compose kill db > /dev/null 2>&1
write_conf archive archiver "third"
start_database
check yes "a changed password works after a crash" archive archiver "third"

write_conf other archiver "fourth"
start_database
check yes "a wrong name leaves the database as it was" archive archiver "third"

docker compose down -v
docker volume create --label com.docker.compose.project="$COMPOSE_PROJECT_NAME" \
    --label com.docker.compose.volume=db_data "${COMPOSE_PROJECT_NAME}_db_data" > /dev/null
docker run -d --name "$COMPOSE_PROJECT_NAME-old" -v "${COMPOSE_PROJECT_NAME}_db_data:/var/lib/postgresql/data" \
    -v "$PWD/db/schema.sql:/docker-entrypoint-initdb.d/schema.sql:ro" \
    -e POSTGRES_DB=daygle_mail_archiver -e POSTGRES_USER=daygle_mail_archiver -e POSTGRES_PASSWORD=change_me \
    postgres:17 > /dev/null
until docker exec "$COMPOSE_PROJECT_NAME-old" pg_isready -q -h 127.0.0.1; do sleep 1; done
docker rm -f "$COMPOSE_PROJECT_NAME-old" > /dev/null
write_conf daygle_mail_archiver daygle_mail_archiver "from the conf file"
start_database
check yes "an older database gets the password from the conf file" \
    daygle_mail_archiver daygle_mail_archiver "from the conf file"
check no "the default password no longer works" daygle_mail_archiver daygle_mail_archiver change_me
