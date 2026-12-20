#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $1 =~ ^[a-z0-9-]+$ && $EUID = 0 ]]
umask 077
source .env
python3 network.py agent "$1" "${2:?Indica la IPv4 del agente}"
docker compose exec -T front nginx -t
docker compose exec -T front nginx -s reload
file=runtime/collector/keys/$1.key
[[ -s $file ]] || openssl rand -hex 32 >"$file"
chgrp 10001 "$file"
chmod 640 "$file"
tmp=$(mktemp -d)
trap 'rm -f "$tmp/$1.key" "$tmp/agent.py" "$tmp/alloy.conf"; rmdir "$tmp"' EXIT
for f in agent.py alloy.conf; do sed "s/__MONITOR__/$BIND_IP/g" "$f" >"$tmp/$f"; done
cp "$file" "$tmp/"
tar -czf "/root/$1.tgz" agent.sh retirar.sh npm.py repo.sh -C "$tmp" agent.py alloy.conf -C "$PWD/runtime/tls" monitor.crt -C "$tmp" "$1.key"
