#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
umask 022
mkdir -p runtime/{collector/keys,inventory,tls,alerts,ai,history}
chmod 700 runtime
if [[ ! -s runtime/admin ]]; then
 (umask 077; openssl rand -hex 24 >runtime/admin)
fi
# La clave se crea una vez y se conserva: los móviles vinculados reconocen el servidor por ella.
[[ -s runtime/tls/monitor.key ]] || (umask 077; openssl genrsa -out runtime/tls/monitor.key 3072)
if [[ ! -s runtime/tls/monitor.crt ]] || ! openssl x509 -in runtime/tls/monitor.crt -noout -checkend 2592000 >/dev/null || ! openssl x509 -in runtime/tls/monitor.crt -noout -checkip "$BIND_IP" | grep -q "does match"; then
 openssl req -x509 -new -key runtime/tls/monitor.key -days 730 -out runtime/tls/monitor.crt -subj /CN=$BIND_IP -addext subjectAltName=IP:$BIND_IP
fi
touch runtime/tls/wg.inc
[[ -e runtime/inventory/targets.json ]] || echo '[]' >runtime/inventory/targets.json
[[ -e runtime/alerts/alert.yml ]] || printf 'route:\n  receiver: local\nreceivers:\n  - name: local\n' >runtime/alerts/alert.yml
if [[ $EUID = 0 ]]; then
 chown 472 runtime/admin
 chmod 400 runtime/admin
 chown 10001:10001 runtime/history runtime/inventory
 chown -R root:10001 runtime/collector
 chmod 750 runtime/collector runtime/collector/keys
 chown 65534 runtime/alerts/alert.yml
 chmod 600 runtime/alerts/alert.yml
else
 [[ ${BIND_IP:-} = 127.0.0.1 ]]
 chmod 444 runtime/admin
fi
chmod 755 dashboards conf conf/loki-rules conf/loki-rules/fake provisioning provisioning/* runtime/inventory
chmod 644 front.conf dashboards/* provisioning/*/*.yaml conf/*.yml conf/*.json conf/loki-rules/fake/*
