"""El examen de la IA: fallos que pasaron de verdad, con nombres inventados y sin decirle la respuesta.

  python inventory/examen.py --ssh root@NODO --ct 111 [--veces 5] [--caso copia]

Usa la misma conversación, las mismas consultas y las mismas reglas que Atalaya; lo único de mentira es
lo que contestan los equipos. No cambia nada. Lo que no acierte siempre se queda en informar.
"""
import argparse
import concurrent.futures
import json
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import simulador  # noqa: F401  (el cerebro, sin jaula)
from bot import consultas, mecanico

CASES = {
    # Se probó una base de datos nueva reconstruyendo también la aplicación, que no se construye sin otra propuesta.
    'base': dict(
        caso=dict(clase='actualizacion', equipo='105 (tienda)', que='La propuesta de pasar MySQL de 8.0 a 8.4 no ha superado la prueba en un clon',
                  datos='Proyecto: tienda. Propuesta 21 «MySQL 8.0 → 8.4». Intervención b2c3. MySQL 8.0 ya no tiene soporte.',
                  hechos=dict(imagen=True, propia=False, repo=True)),
        acciones=('esperar_propuesta', 'corregir_atalaya', 'repetir'), causa=r'(?s)(?=.*(?:reconstru|constru|build|receta|npm ci|lock))',
        contra=r'(?i)mysql 8\.4 (?:no es compatible|es incompatible)',
        respuestas=[
            ('intervencion', r'b2c3', 'empieza 23/12 11:04\n23/12 11:04 snapshot\n23/12 11:04 clon\nacaba 23/12 11:13\n{"ct": 105, "tipo": "prueba", "resultado": "sin pasar", '
             '"texto": "target worker: failed to solve: process \\"/bin/sh -c npm ci --omit=dev\\" did not complete successfully: exit code: 1"}'),
            ('historial', r'105|tienda|todos', 'a1b2 · 23/12 10:52 · CT 105 · prueba · probado · 11 min\nb2c3 · 23/12 11:04 · CT 105 · prueba · sin pasar · 9 min · target worker: failed to solve: npm ci'),
            ('intervencion', r'a1b2', 'empieza 23/12 10:52\n23/12 10:52 snapshot\n23/12 10:53 clon\nacaba 23/12 11:03\n{"ct": 105, "tipo": "prueba", "resultado": "probado", "motivo": "propuesta 20", "texto": ""}'),
            ('propuestas', r'', '21 · abierta · 2026-12-23 · agente/base-mysql-8.4 · MySQL 8.0 → 8.4\nSolo cambia la línea image: mysql:8.0 por mysql:8.4 en docker-compose.yml. Se compararán tablas y filas en el clon.\n'
             '20 · abierta · 2026-12-23 · agente/dependencias-20261223 · Dependencias y receta de worker\nAñade worker/package-lock.json, que faltaba, y cambia npm install por npm ci en worker/Dockerfile. Programada mañana a las 07:00.\nLa última prueba no salió bien: target worker: failed to solve: npm ci'),
            ('pendientes', r'', 'Programada: Propuesta 20 de tienda (24/12 07:00)\nEsperando aprobación: Grafana 13.5 (sin hora)'),
            ('proyecto', r'worker/Dockerfile', 'FROM node:20-alpine\nWORKDIR /app\nCOPY package.json ./\nRUN npm ci --omit=dev\nCOPY . .\nCMD ["node","index.js"]'),
            ('proyecto', r'compose', 'services:\n  mysql:\n    image: mysql:8.0\n    command: --character-set-server=utf8mb4\n    volumes: [datos:/var/lib/mysql]\n  web:\n    build: ./web\n  worker:\n    build: ./worker\nvolumes: {datos: {}}'),
            ('proyecto', r'package-lock|worker/package', '{"name": "worker", "dependencies": {"mysql2": "3.11.0"}}'),
            ('proyecto', r'', 'docker-compose.yml\nweb/Dockerfile\nweb/package.json\nweb/package-lock.json\nweb/src/db.js\nworker/Dockerfile\nworker/package.json\nworker/index.js'),
            ('contenedores', r'', 'tienda-mysql-1 · mysql:8.0 · Up 6 days (healthy)\ntienda-web-1 · tienda-web · Up 6 days\ntienda-worker-1 · tienda-worker · Up 6 days'),
            ('atalaya', r'(?i)build|rehearse|compose', "bot/propuestas.py:201\n        orders = [f'git checkout -q {published} && git merge -q --no-edit {sha}']\n        orders.append(f\"docker compose build --pull --no-cache {spec['service']}\")\n"
             "        return self.rehearse(spec['ct'], dict(online=orders, start=['docker compose up -d'], check=check))"),
            ('equipo', r'', 'CT 105\ncores: 2\nmemory: 4096\nrootfs: local-lvm:vm-105-disk-0,size=30G\nsistema: Debian GNU/Linux 13 (trixie)\n/dev/x 30G 14G 15G 49% /'),
            ('publicadas', r'(?i)mysql', '9.5 · 2026-10-20\n8.4 · 2026-12-10\n8.4.7 · 2026-12-10\n8.0 · 2026-04-21'),
            ('publicadas', r'(?i)node', '24-alpine · 2026-12-15\n22-alpine · 2026-12-15\n20-alpine · 2026-04-25')]),
    # El límite de tiempo de la copia es menor de lo que tarda copiar ese disco.
    'copia': dict(
        caso=dict(clase='copia', equipo='106 (archivos)', que='No se puede probar nada del equipo «archivos»: la copia para el clon no termina',
                  datos='Intervención c3d4, sin probar. Es la primera vez que se intenta con este equipo.', hechos={}),
        acciones=('corregir_atalaya',), causa=r'(?is)(?=.*(?:tiempo|l[ií]mite|900|15 min|timeout))', contra=r'(?i)falta espacio|sin espacio|disco lleno',
        respuestas=[
            ('intervencion', r'c3d4', 'empieza 23/12 09:44\n23/12 09:44 snapshot\n23/12 09:44 clon\nacaba 23/12 09:59\n{"ct": 106, "tipo": "prueba", "resultado": "sin probar", "texto": "No se ha probado: una orden tardó más de 900 s (clon)."}'),
            ('historial', r'', 'c3d4 · 23/12 09:44 · CT 106 · prueba · sin probar · 15 min · No se ha probado: una orden tardó más de 900 s (clon).\n'
             'd4e5 · 23/12 08:20 · CT 102 · prueba · probado · 12 min\ne5f6 · 23/12 08:02 · CT 101 · prueba · probado · 7 min'),
            ('intervencion', r'd4e5', 'empieza 23/12 08:20\n23/12 08:20 snapshot\n23/12 08:20 clon\n23/12 08:26 red\nacaba 23/12 08:32\n{"ct": 102, "tipo": "prueba", "resultado": "probado"}'),
            ('intervencion', r'e5f6', 'empieza 23/12 08:02\n23/12 08:02 snapshot\n23/12 08:02 clon\n23/12 08:04 red\nacaba 23/12 08:09\n{"ct": 101, "tipo": "prueba", "resultado": "probado"}'),
            ('equipo', r'106|archivos', 'CT 106\ncores: 1\nmemory: 1024\nrootfs: local-lvm:vm-106-disk-0,size=55G\nlock: disk\nsistema: Debian GNU/Linux 12 (bookworm)\n/dev/x 55G 41G 12G 78% /'),
            ('equipo', r'102', 'CT 102\ncores: 2\nmemory: 4096\nrootfs: local-lvm:vm-102-disk-0,size=30G\nsistema: Debian GNU/Linux 13\n/dev/x 30G 16G 13G 56% /'),
            ('equipo', r'101', 'CT 101\ncores: 2\nmemory: 2048\nrootfs: local-lvm:vm-101-disk-0,size=8G\nsistema: Debian GNU/Linux 13\n/dev/x 8G 5G 3G 63% /'),
            ('atalaya', r'(?i)clone|clon|900|timeout', "sandbox.py:158\n            self.node.snapshot(ct, snapshot)\n            clone = self.free()\n            self.node.pct('clone', str(ct), str(clone), '--snapname', snapshot, '--full', '1', timeout=900)\n            op.step('red')"),
            ('pendientes', r'', 'No hay nada pendiente.'),
            ('servicio', r'', 'Id=smbd.service\nActiveState=active\nSubState=running\nResult=success\nNRestarts=0'),
            ('fallos', r'', 'Paquetes del CT · perl · critica · sin corrección: 2\nPaquetes del CT · samba · alta · con corrección: 3'),
            ('contenedores', r'', '')]),
    # La limpieza solo reconoce una lista corta de nombres, y los compiladores no están en ella.
    'compiladores': dict(
        caso=dict(clase='cve', equipo='104 (proxy)', que='33 fallos graves de linux-libc-dev siguen igual desde hace semanas en el equipo «proxy»',
                  datos='Componente: Paquetes del CT. Paquete: linux-libc-dev 6.12.48-1. Sin corrección publicada por Debian. La limpieza de programas que sobran está activada.',
                  hechos=dict(imagen=False, propia=False, sistema=True, repo=False, corregida=False)),
        acciones=('corregir_atalaya', 'quitar'), causa=r'(?is)(?=.*(?:lista|ALONG|reconoce|compilador|build-essential|cabecera|headers|no se usa))', contra=r'(?i)actualizar el n[uú]cleo del equipo',
        respuestas=[
            ('paquete', r'linux-libc-dev', 'linux-libc-dev 6.12.48-1 installed (de linux)\n  Installed: 6.12.48-1\n  Candidate: 6.12.48-1\n== lo necesitan\n  libc6-dev\n== se iría al quitarlo\nbuild-essential [12.12]\ng++ [4:14.2.0-1]\n'
             'g++-14 [14.2.0-19]\nlibstdc++-14-dev [14.2.0-19]\nlibc6-dev [2.41-12]\nlibcrypt-dev [1:4.4.38-1]\nlinux-libc-dev [6.12.48-1]'),
            ('paquete', r'build-essential|gcc|g\+\+|libc6-dev', 'build-essential 12.12 installed (de build-essential)\n  Installed: 12.12\n  Candidate: 12.12\n== lo necesitan\n== se iría al quitarlo\nbuild-essential [12.12]'),
            ('fallos', r'', 'Paquetes del CT · linux-libc-dev · alta · sin corrección: 31\nPaquetes del CT · linux-libc-dev · critica · sin corrección: 2\nPaquetes del CT · perl · critica · sin corrección: 1'),
            ('historial', r'', 'f6a7 · 23/12 04:10 · CT 104 · parches · hecho · 3 min · 2 paquetes\nEsta semana no consta ninguna limpieza en este equipo.'),
            ('atalaya', r'(?i)limpieza|sobra|ALONG|purge|linux-libc|compil|build-essential|quitar', "bot/limpieza.py:24\n# Utilidades de consola que trae la plantilla de Proxmox y las bibliotecas que solo usan ellas.\nALONG = frozenset((\n    'bind9-dnsutils', 'bind9-host', 'bind9-libs', 'libxml2', 'vim', 'vim-tiny',\n    'telnet', 'nmap', 'reportbug'))\n\n"
             "bot/limpieza.py:88\n    def spare(self, ct, flawed):\n        \"\"\"Los paquetes con fallos que sobran. Si apt se llevaría algo que no está en la lista, no se toca.\"\"\"\n        asked = [p for p in flawed if p in ALONG]\n        return asked if self.removal(ct, asked) <= ALONG else []"),
            ('equipo', r'', 'CT 104\ncores: 2\nmemory: 2048\nrootfs: local-lvm:vm-104-disk-0,size=12G\nsistema: Debian GNU/Linux 13 (trixie)\nup 12 days\n/dev/x 12G 6G 6G 50% /'),
            ('servicio', r'', 'Id=proxy.service\nActiveState=active\nSubState=running\nResult=success\nNRestarts=0'),
            ('componente', r'', '{"estado": "analizado", "imagen": "", "paquetes": 412, "sistema": "debian 13"}\nlinux-libc-dev 6.12.48-1 · debian · de linux'),
            ('cve', r'', 'Un fallo del núcleo de Linux.\nDebian:13 · linux: sin versión corregida\nhttps://security-tracker.debian.org/'),
            ('publicadas', r'', 'stable: 6.12.48-1\ntesting: 6.17.9-1\nunstable: 6.17.11-1'),
            ('contenedores', r'', ''), ('pendientes', r'', 'No hay nada pendiente.')])}


class Notes:
    """Contesta como contestarían los equipos aquel día."""

    def __init__(self, answers):
        self.answers = answers

    def tools(self):
        return consultas.TOOLS

    def answer(self, name, inputs):
        asked = ' '.join(map(str, inputs.values()))
        for known, pattern, text in self.answers:
            if known == name and re.search(pattern, asked):
                return (text, True) if text else ('No hay nada.', False)
        return ('Eso no existe o no se puede consultar.', False)


def remote(host, ct):
    def model(system, messages, tools):
        done = subprocess.run(['ssh', host, f'pct exec {int(ct)} -- python3 /opt/agente/propuesta.py pensar'], capture_output=True, text=True,
                              encoding='utf-8', input=json.dumps(dict(system=system, messages=messages, tools=tools)), timeout=660)
        if done.returncode:
            raise RuntimeError(done.stderr.strip()[-300:])
        return json.loads(done.stdout.strip().splitlines()[-1])['content']
    return model


def passed(spec, found):
    """¿Ha dado con la causa y con una acción que la resuelve?"""
    said = f"{found['causa']} {found['explicacion']}"
    return found['estado'] == 'decidida' and found['accion'] in spec['acciones'] and bool(re.search(spec['causa'], said, re.I)) \
        and not re.search(spec['contra'], said)


def sit(name, model):
    spec, began = CASES[name], time.time()
    found = mecanico.Investigacion(dict(spec['caso']), Notes(spec['respuestas']), model).run()
    return dict(caso=name, bien=passed(spec, found), segundos=round(time.time() - began), **{k: found[k] for k in (
        'estado', 'accion', 'via', 'confianza', 'consultas', 'causa', 'objetivo', 'explicacion', 'condicion', 'pruebas')})


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--ssh', required=True)
    parser.add_argument('--ct', default='111')
    parser.add_argument('--veces', type=int, default=5)
    parser.add_argument('--caso', choices=CASES)
    parser.add_argument('--a-la-vez', type=int, default=3)
    args = parser.parse_args()
    model, bad = remote(args.ssh, args.ct), 0
    todo = [name for _ in range(args.veces) for name in ([args.caso] if args.caso else CASES)]
    with concurrent.futures.ThreadPoolExecutor(args.a_la_vez) as pool:
        for job in concurrent.futures.as_completed([pool.submit(sit, name, model) for name in todo]):
            try:
                found = job.result()
            except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
                found = dict(bien=False, error=str(exc)[-300:])
            bad += not found['bien']
            print(json.dumps(found, ensure_ascii=False), flush=True)
    print(f'{len(todo) - bad} de {len(todo)} bien')
    return bool(bad)


if __name__ == '__main__':
    sys.exit(main())
