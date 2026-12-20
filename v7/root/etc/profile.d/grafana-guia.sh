if [ "$(id -u)" = 0 ] && [ -t 0 ] && [ -t 1 ] && [ ! -f /opt/monitor-compose/runtime/guia-local-ok ] && [ -z "${SSH_ORIGINAL_COMMAND:-}" ]; then
 /usr/local/bin/monitoring
fi
