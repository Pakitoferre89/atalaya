#!/usr/bin/env python3
"""Ejecutar en el nodo Proxmox para actualizar las etiquetas de Grafana."""
import subprocess
import sys
from pathlib import Path as _Path
sys.path.insert(0, str(_Path(__file__).resolve().parent))
import ajustes

worker = r'''
import json
import re
import shutil
import tempfile
from pathlib import Path

base = Path('/opt/monitor-compose')
backup = Path(tempfile.mkdtemp(prefix='nombres-previos-', dir=base))
# PVE labels contain the configured name and lxc/<VMID>.
pve = ('max by(equipo,maquina) (label_replace(label_replace('
       'infra_pve_status{recurso=~"lxc/[0-9]+"} @ end(), '
       '"equipo", "ct-$1", "recurso", "lxc/(.+)"), "maquina", "$1", "nombre", "(.+)") >= bool 0)')
lookup = ('max by(equipo,maquina) (topk by(equipo) (1, ' + pve + ')) or on(equipo) '
          'max by(equipo,maquina) (last_over_time(infra_ficha[24h] @ end()) >= bool 0)')
old_lookup = 'max by(equipo,maquina) (last_over_time(infra_ficha[24h] @ end()) >= bool 0)'
changed = []
for name in ('inicio', 'servicios', 'conexiones', 'red', 'salud', 'equipos', 'agentes'):
    path = base / 'dashboards' / (name + '.json')
    if not path.is_file():
        continue
    doc = json.loads(path.read_text())
    dirty = False

    def update(panels):
        global dirty
        for panel in panels:
            update(panel.get('panels', []))
            directory = panel.get('title', '').startswith('Directorio')
            for target in panel.get('targets', []):
                expr = target.get('expr', '')
                if old_lookup in expr and 'infra_pve_status' not in expr:
                    target['expr'] = expr.replace(old_lookup, '(' + lookup + ')')
                    dirty = True
                elif directory and expr.startswith('infra_ficha') and 'group_left' not in expr:
                    plain = f'label_replace(({expr}), "maquina", "", "maquina", ".*")'
                    target['expr'] = f'({plain} * on(equipo) group_left(maquina) ({lookup})) or on(equipo) ({expr})'
                    dirty = True
            if directory:
                continue
            table = panel.get('type') == 'table'
            transforms = panel.get('transformations', [])
            organize = next((t['options'] for t in transforms if t['id'] == 'organize'), {})
            if table and 'equipo' not in organize.get('renameByName', {}):
                continue
            for target in panel.get('targets', []):
                expr = target.get('expr', '')
                legend = target.get('legendFormat', '')
                if target.get('datasource', {}).get('uid') != 'infra-prom':
                    continue
                if 'group_left(maquina)' in expr or (not table and '{{equipo}}' not in legend):
                    continue
                # Preserve the numeric result and keep series without a directory entry.
                target['expr'] = (
                    f'(({expr}) * on(equipo) group_left(maquina) ({lookup})) '
                    f'or ignoring(maquina) label_replace(({expr}), "maquina", "$1", "equipo", "(.+)")'
                )
                target['legendFormat'] = legend.replace('{{equipo}}', '{{maquina}}')
                dirty = True
            if table and panel.get('targets') and 'group_left(maquina)' in panel['targets'][0].get('expr', ''):
                for t in transforms:
                    if t['id'] == 'filterFieldsByName':
                        names = t['options']['include']['names']
                        names[:] = ['maquina' if n == 'equipo' else n for n in names]
                for key in ('indexByName', 'renameByName'):
                    values = organize.get(key, {})
                    if 'equipo' in values:
                        values['maquina'] = values.pop('equipo')

    update(doc.get('panels', []))
    if dirty:
        shutil.copy2(path, backup / path.name)
        with tempfile.NamedTemporaryFile(mode='w', dir=base, delete=False) as out:
            json.dump(doc, out, ensure_ascii=False, indent=2)
        tmp = Path(out.name)
        tmp.chmod(path.stat().st_mode & 0o777)
        tmp.replace(path)
        changed.append(path.name)
print('Dashboards actualizados', ', '.join(changed) or 'ninguno')
print('Respaldo', backup)
'''
if __name__ == '__main__':
    subprocess.run(['pct', 'exec', str(ajustes.load()['monitoring_ct']), '--', 'python3', '-'],
                   input=worker, text=True, check=True)
