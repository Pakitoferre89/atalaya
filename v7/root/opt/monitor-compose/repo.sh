set -eu
apt-get update
apt-get install -y curl ca-certificates gnupg
curl -fsSL https://apt.grafana.com/gpg.key | gpg --dearmor --yes -o /usr/share/keyrings/infra-grafana.gpg
echo 'deb [signed-by=/usr/share/keyrings/infra-grafana.gpg] https://apt.grafana.com stable main' >/etc/apt/sources.list.d/infra-grafana.list
apt-get update
