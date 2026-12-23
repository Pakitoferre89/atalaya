#!/usr/bin/env bash
# Atalaya. Se pega en la Shell del nodo Proxmox:
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/Pakitoferre89/atalaya/main/instalar.sh)"
set -euo pipefail

REPO=${ATALAYA_REPO:-Pakitoferre89/atalaya}
DEST=/opt/atalaya

[ "$EUID" = 0 ] || { echo "Hay que ejecutarlo como root." >&2; exit 1; }
command -v pct >/dev/null || { echo "Esto se ejecuta en un nodo Proxmox (no encuentro pct)." >&2; exit 1; }
command -v python3 >/dev/null || { echo "Falta python3." >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "Descargando $REPO…"
curl -fsSL "https://github.com/$REPO/archive/refs/heads/main.tar.gz" | tar xz -C "$tmp" --strip-components=1
[ -f "$tmp/atalaya.py" ] || { echo "La descarga no está completa. No se cambia nada." >&2; exit 1; }
GUARDIAN=/usr/local/lib/atalaya-guardian/guardian.py
[ ! -f "$GUARDIAN" ] || python3 "$GUARDIAN" guardar >/dev/null || echo "El guardián no ha podido guardar la versión actual." >&2
mkdir -p "$DEST"
cp -a "$tmp/." "$DEST/"
chmod 755 "$DEST/atalaya.py"
ln -sf "$DEST/atalaya.py" /usr/local/bin/atalaya

[ "${1:-}" = --solo-descargar ] && exit 0
rm -rf "$tmp"
exec python3 "$DEST/atalaya.py"
