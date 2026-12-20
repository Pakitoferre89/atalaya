#!/bin/bash
set -eu
cd "$(dirname "$0")"
docker compose ps
docker compose exec -T collector python - <<'PY'
import urllib.request,time
for endpoint in ['grafana:3000/api/health','prometheus:9090/-/ready','alertmanager:9093/-/ready','blackbox:9115/metrics','collector:9280/metrics','loki:3100/ready']:
    for i in range(45):
        try:
            urllib.request.urlopen('http://'+endpoint,timeout=4).close()
            print(endpoint,'OK',flush=True)
            break
        except OSError:
            if i==44:raise
            time.sleep(2)
PY
docker compose exec -T front nginx -t
