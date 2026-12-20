#!/bin/bash
set -eu
test -s /etc/infra/identidad
test "$(cat /etc/infra/identidad)" = "$1"
retire(){
 systemctl disable --now "infra-$1.timer" || true
 systemctl stop "infra-$1.service" || true
 rm -f "/etc/systemd/system/infra-$1.timer" "/etc/systemd/system/infra-$1.service"
}
if [[ $1 = npm ]]; then
 systemctl stop infra-npm.timer
 systemctl stop infra-npm.service
 python3 /opt/npm-monitoring/npm.py --remove || { systemctl start infra-npm.timer; exit 1; }
 nginx -t
 retire npm
 systemctl disable --now alloy
 rm -f /etc/systemd/system/alloy.service.d/infra.conf /etc/infra/npm.alloy /etc/logrotate.d/infra /etc/infra/npm-v7
 for d in /data /data/logs /var/log/infra; do
   setfacl -x u:alloy "$d" || true
   setfacl -x d:u:alloy "$d" || true
 done
 find /data/logs /var/log/infra -maxdepth 1 -type f \( -name 'stream-*_access.log' -o -name web.log \) -exec setfacl -x u:alloy {} + || true
 mv /opt/npm-monitoring "$(mktemp -d /root/retirado.XXXXXXXX)/npm"
fi
retire report
retire updates
rm -f /etc/infra/{identidad,key,monitor.crt,version} /opt/infra/{agent.py,updates,retirar.sh}
systemctl daemon-reload
