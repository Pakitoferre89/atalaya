#!/usr/bin/env python3
"""Pone al día un Monitoring ya instalado y da de alta agentes, desde el nodo Proxmox.

    python3 monitoring-71.py revisar | instalar | estado | revertir [CT]
    python3 monitoring-71.py agentes

Necesita a su lado las carpetas v7/ y upgrade/: de ahí salen los ficheros que instala.
"""
import os
import runpy
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ajustes

KIT = 'v7/root/opt/monitor-compose'
ACTIONS = ('revisar', 'instalar', 'estado', 'revertir')
COPIED = ('agent.py', 'agent.sh', 'consola.py', 'registro.py', 'retirar.sh', 'avisos.py', 'nodo.py',
          'network.py', 'guard-v4/guard.py', 'conf/rules.yml')
BOARDS = ('servicios', 'web', 'equipos', 'red', 'incidencias', 'npm', 'inicio', 'conexiones', 'salud', 'pve')
# fichero en Monitoring: de dónde sale
FILES = {name: f'{KIT}/{name}' for name in (*COPIED, *(f'dashboards/{board}.json' for board in BOARDS))}
FILES.update({'app/collector.py': 'upgrade/collector.py',
              'dashboards/agentes.json': 'upgrade/dashboards/agentes.json',
              '/usr/local/bin/monitoring': 'v7/root/usr/local/bin/monitoring'})


def contents():
    missing = [path for path in FILES.values() if not (HERE / path).is_file()]
    if missing:
        raise SystemExit('Faltan ficheros junto a este script: ' + ', '.join(missing))
    return {name: (HERE / path).read_text(encoding='utf-8') for name, path in FILES.items()}


def program():
    """El instalador con los ficheros dentro: viaja por la entrada estándar, sin dejar nada en el CT."""
    source = (HERE / 'upgrade/instalador.py').read_text(encoding='utf-8')
    return ajustes.localize(source, DATA=contents())


def main():
    if not shutil.which('pct') or os.geteuid():
        sys.exit('Ejecutar en la Shell del nodo Proxmox como root')
    action = sys.argv[1] if len(sys.argv) > 1 else 'revisar'
    target = sys.argv[2] if len(sys.argv) > 2 else '110'
    if action == 'agentes':
        runpy.run_path(str(HERE / KIT / 'nodo.py'), run_name='__main__')
    elif action in ACTIONS and target.isdigit():
        print('Monitoring CT', target, flush=True)
        done = subprocess.run(['pct', 'exec', target, '--', 'python3', '-', action], input=program().encode())
        sys.exit(done.returncode)
    else:
        sys.exit('revisar | instalar | estado | revertir [CT] | agentes')


if __name__ == '__main__':
    main()
