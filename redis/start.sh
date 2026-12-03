
#!/bin/sh

set -eu

PASSWORD="$(cat /run/secrets/redis_password)"

case "$PASSWORD" in
    ""|*[!a-fA-F0-9]*)
        echo "[REDIS] Invalid password format" >&2
        exit 1
        ;;
esac

umask 077

CONFIG="/tmp/authshield-redis.conf"

printf 'appendonly yes\nrequirepass %s\n' \
    "$PASSWORD" > "$CONFIG"

unset PASSWORD

chown redis:redis "$CONFIG"
chmod 600 "$CONFIG"

echo "[REDIS] Configuration initialized"

exec /usr/local/bin/docker-entrypoint.sh redis-server "$CONFIG"
