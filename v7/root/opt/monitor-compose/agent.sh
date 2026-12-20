#!/bin/bash
set -euo pipefail
umask 022
cd "$(dirname "$0")"
[[ $EUID = 0 && $1 =~ ^[a-z0-9-]+$ && -s $1.key && -s monitor.crt ]]
if [[ -f /etc/infra/version ]] && dpkg --compare-versions "$(cat /etc/infra/version)" gt 7.0; then echo 'Versión instalada posterior, se conserva'; exit 1; fi
if [[ -f /etc/infra/key ]]; then
 cmp -s monitor.crt /etc/infra/monitor.crt || { echo 'Otro Monitoring ya gestiona este equipo.'; exit 1; }
 if [[ -f /etc/infra/identidad ]]; then test "$(cat /etc/infra/identidad)" = "$1"; else cmp -s "$1.key" /etc/infra/key; fi
fi
if [[ $1 = npm ]]; then
 test -d /data/nginx/proxy_host
 nginx -t
 if [[ -f /etc/alloy/config.alloy && ! -f /etc/systemd/system/alloy.service.d/infra.conf && ! -f /etc/infra/npm-v7 ]]; then echo 'Alloy ajeno, instalación cancelada'; exit 1; fi
 if [[ ! -d /opt/npm-monitoring && ! -f /etc/infra/npm-v7 ]]; then
   test ! -f /etc/logrotate.d/infra
   d=$(mktemp -d /root/npm-previo.XXXXXXXX)
   if [[ -d /data/nginx/custom ]]; then cp -a /data/nginx/custom "$d/"; fi
   echo "Copia de includes en $d"
 fi
fi
mkdir -p /etc/infra /var/lib/infra /opt/infra
printf '%s' "$1" >/etc/infra/identidad
install -m600 "$1.key" /etc/infra/key.new
mv /etc/infra/key.new /etc/infra/key
install -m755 retirar.sh /opt/infra/retirar.sh
install -m644 monitor.crt /etc/infra/
command -v python3 >/dev/null || { apt-get update; apt-get install -y python3; }
if [[ $1 = npm && -f /etc/alloy/config.alloy && ! -f /etc/systemd/system/alloy.service.d/infra.conf && ! -f /etc/infra/npm-v7 ]]; then echo "Alloy existente. Integra alloy.conf manualmente antes de continuar."; exit 1; fi
install -m755 agent.py /opt/infra/
cat >/opt/infra/updates <<'END'
#!/bin/bash
set -eo pipefail
LC_ALL=C apt-get -s -o Debug::NoLocking=1 upgrade | awk '/^Inst / {n++; if(tolower($0)~/security/)s++} END{printf "{\"apt\":%d,\"seguridad\":%d,\"revision\":%d,\"reinicio\":%d}",n,s,systime(),system("test -f /var/run/reboot-required")==0}' >/var/lib/infra/new
mv /var/lib/infra/{new,updates.json}
END
chmod 755 /opt/infra/updates
timer(){
cat >/etc/systemd/system/infra-$1.service <<END
[Service]
Type=oneshot
ExecStart=$2
END
cat >/etc/systemd/system/infra-$1.timer <<END
[Timer]
OnBootSec=20
OnUnitActiveSec=$3
AccuracySec=5s
[Install]
WantedBy=timers.target
END
systemctl daemon-reload
systemctl enable --now infra-"$1".timer
systemctl start infra-"$1".service
}
timer updates /opt/infra/updates 12h
if [[ $1 = npm ]]; then
  test -d /data/nginx/proxy_host
  touch /etc/infra/npm-v7
  bash repo.sh
  apt-get install -y alloy acl
  install -d /opt/npm-monitoring /var/log/infra
  install -m755 npm.py /opt/npm-monitoring/
  timer npm '/usr/bin/python3 /opt/npm-monitoring/npm.py' 5min
  setfacl -m u:alloy:--x /data
  setfacl -m u:alloy:r-x /data/logs /var/log/infra
  setfacl -m d:u:alloy:r-X /data/logs /var/log/infra
  find /data/logs /var/log/infra -maxdepth 1 -type f \( -name 'stream-*_access.log' -o -name web.log \) -exec setfacl -m u:alloy:r {} +
  cat >/etc/logrotate.d/infra <<'END'
/var/log/infra/web.log {
 daily
 maxsize 100M
 rotate 3
 missingok
 compress
 delaycompress
 create 0640 root alloy
 postrotate
   /usr/sbin/nginx -s reopen
 endscript
}
END
  install -m644 alloy.conf /etc/infra/npm.alloy
  mkdir -p /etc/systemd/system/alloy.service.d
  cat >/etc/systemd/system/alloy.service.d/infra.conf <<'END'
[Service]
ExecStart=
ExecStart=/usr/bin/alloy run --storage.path=/var/lib/alloy/data /etc/infra/npm.alloy
END
  systemctl daemon-reload
  systemctl enable --now alloy
  systemctl restart alloy
fi
timer report '/usr/bin/python3 /opt/infra/agent.py' 60s
printf '7.0' >/etc/infra/version
