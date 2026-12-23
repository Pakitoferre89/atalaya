"""Qué ficheros van al repositorio y si alguno lleva datos que no deben salir de casa.

    python3 publicar.py            lista los ficheros y lo que encuentre en ellos
"""
import base64
import gzip
import re
import sys
from pathlib import Path

INCLUDE = ('LICENSE', 'VERSION', 'README.md', 'GUIA.md', 'CHANGELOG.md', 'ROADMAP.md', '.gitignore', '.gitattributes', 'instalar.sh', 'atalaya.py', 'ajustes.py', 'publicar.py',
           'agente.py', 'imagenes.py', 'propuesta.py', 'aprobaciones.py', 'bot/*.py', 'politicas.py', 'historial.py', 'recuperacion.py',
           'sandbox.py', 'verificacion.py', 'inteligencia.py', 'guardian.py', 'cerebro/*', 'lector/leer.py', 'telegram-elite.py', 'cloudflare-ip.py',
           'grafana-*.py', 'monitoring-71.py', 'inventory/analisis-central.py', 'upgrade/collector.py',
           'upgrade/instalador.py', 'upgrade/dashboards/agentes.json',
           'inventory/config-pruebas.json', 'inventory/fuentes-grabadas.json', 'inventory/lecciones.json', 'inventory/test_*.py', 'inventory/simulador.py', 'inventory/examen.py', 'inventory/informe.py', 'inventory/generalizacion.py', 'v7/root/**/*', 'ADRs/*.md', 'docs/*.svg', 'docs/*.png',
           'tarjetas.py', 'atalaya-ui/*', 'inventory/certificados.txt', 'android/**/*')
NEVER = {'v7/root/etc/machine-id'}
OWNER = 'Pa' 'kitoferre89'          # la única mención: desde dónde se descarga
ADDRESS = re.compile(r'(?<![\d.])(?:192\.168|10\.\d+|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+(?!/\d)(?![\d.])')
EXAMPLE = re.compile(r'^(?:192\.168\.1\.|10\.0\.0\.)')       # direcciones de ejemplo
KEYS = re.compile(r'ghp_\w{30,}|github_pat_\w{30,}|\b\d{8,10}:[\w-]{35}\b|\bsk-[\w-]{24,}'
                  r'|-----BEGIN [A-Z ]*PRIVATE KEY-----')
PACKED = re.compile(r'H4sI[A-Za-z0-9+/=]{40,}')


def files(root):
    found = set()
    for pattern in INCLUDE:
        for path in Path(root).glob(pattern):
            name = path.relative_to(root).as_posix()
            if path.is_file() and '__pycache__' not in path.parts and name not in NEVER:
                found.add(name)
    return sorted(found)


def problems(text, words=()):
    for allowed in (f'{OWNER}/atalaya', f'{OWNER}/{{atalaya}}', f'Copyright (c) 2026 {OWNER}'):
        text = text.replace(allowed, 'atalaya')
    found = [f'dirección {m}' for m in ADDRESS.findall(text) if not EXAMPLE.match(m)]
    found += [f'clave {m[:6]}…' for m in KEYS.findall(text)]
    lowered = text.lower()
    found += [f'palabra «{w}»' for w in words
              if w and re.search(rf'(?<![a-záéíóúñ]){re.escape(w.lower())}', lowered)]
    for packed in PACKED.findall(text):
        try:
            inside = gzip.decompress(base64.b64decode(packed)).decode('utf-8', 'replace')
        except (ValueError, OSError, EOFError):
            continue
        found += [f'{item} (empaquetado)' for item in problems(inside, words)]
    return sorted(set(found))


def review(root, words=()):
    result = []
    for name in files(root):
        if name.endswith(('.whl', '.png', '.ttf')):     # las imágenes se revisan a la vista
            continue
        text = (Path(root) / name).read_text(encoding='utf-8', errors='replace')
        result += [f'{name}: {item}' for item in problems(text, words)]
    return result


def main():
    root = Path(__file__).resolve().parent
    private = root / 'inventory/privado.txt'
    words = private.read_text(encoding='utf-8').splitlines() if private.is_file() else []
    print('\n'.join(files(root)))
    found = review(root, words)
    print('\n' + ('\n'.join(found) if found else 'Sin datos personales.'))
    return 1 if found else 0


if __name__ == '__main__':
    sys.exit(main())
