#!/usr/bin/env python3
"""Ejecutar en el nodo Proxmox."""
import subprocess
import sys
from pathlib import Path as _Path
sys.path.insert(0, str(_Path(__file__).resolve().parent))
import ajustes

WORKER = r'''
import json
import os
from pathlib import Path
import tempfile

base = Path('/opt/monitor-compose')
matches = []
for path in (base/'dashboards').glob('*.json'):
    if not path.is_symlink():
        doc = json.loads(path.read_text())
        if doc.get('uid') == 'infra-npm':
            matches.append((path, doc))
if len(matches) != 1:
    raise SystemExit('Se esperaba un único archivo con UID infra-npm.')
path, doc = matches[0]
original = path.read_bytes()

def panels(items):
    for p in items:
        yield p
        yield from panels(p.get('panels', []))

link = {'title':'Consultar IP en BrowserLeaks',
        'url':'https://browserleaks.com/ip/${__value.raw}',
        'targetBlank':True}
count = 0
for panel in panels(doc['panels']):
    if panel.get('type') != 'table' or not panel['title'].startswith('Peticiones recientes'):
        continue
    overrides = panel.setdefault('fieldConfig', {}).setdefault('overrides', [])
    matcher = {'id':'byName','options':'IP cliente'}
    field = next((o for o in overrides if o['matcher'] == matcher), None)
    if field is None:
        field = {'matcher':matcher, 'properties':[]}
        overrides.append(field)
    links = next((p for p in field['properties'] if p['id']=='links'), None)
    if links is None:
        links = {'id':'links', 'value':[]}
        field['properties'].append(links)
    if any(item.get('url') == link['url'] for item in links['value']):
        continue
    links['value'].append(link)
    count += 1
if not count:
    raise SystemExit('Sin cambios. La tabla no se encontró o el enlace ya existe.')
backup = Path(tempfile.mkdtemp(prefix='grafana-ip-previo-', dir=base))
(backup/path.name).write_bytes(original)
with tempfile.NamedTemporaryFile(mode='w', dir=base, delete=False) as out:
    json.dump(doc, out, ensure_ascii=False, indent=2)
    os.fchmod(out.fileno(), path.stat().st_mode & 0o777)
os.replace(out.name, path)
print('Enlace añadido. Respaldo en', backup)
'''
if __name__ == '__main__':
    subprocess.run(['pct','exec',str(ajustes.load()['monitoring_ct']),'--','python3','-'],
                   input=WORKER,text=True,check=True)
