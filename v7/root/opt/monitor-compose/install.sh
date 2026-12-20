#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID = 0 ]]
source /etc/os-release
[[ $ID = debian && $VERSION_ID = 13 && $(dpkg --print-architecture) = amd64 ]]
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y ca-certificates curl openssl python3 iproute2 openssh-client procps
python3 network.py detect
set -a
source .env
set +a
if ! docker compose version >/dev/null 2>&1; then
 install -d -m755 /etc/apt/keyrings
 curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
 chmod a+r /etc/apt/keyrings/docker.asc
 echo 'deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian trixie stable' >/etc/apt/sources.list.d/docker.list
 apt-get update
 apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
systemctl enable --now docker
docker compose version
docker info >/dev/null
bash init.sh
docker compose config -q
docker compose up -d --build
bash verify.sh
openssl x509 -in runtime/tls/monitor.crt -noout -fingerprint -sha256
echo "Grafana en https://$BIND_IP · admin · clave inicial en runtime/admin"
systemctl daemon-reload
systemctl enable --now infra-guard.timer
touch runtime/installed
