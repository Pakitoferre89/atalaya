#!/usr/bin/env python3
"""Atalaya: instalar, adoptar y configurar la vigilancia desde el nodo Proxmox.

    atalaya              menú
    atalaya adoptar      escribe la configuración de una instalación ya hecha
    atalaya actualizar   vuelve a aplicar las piezas instaladas con el código nuevo
    atalaya app          QR para vincular la app del móvil y el código con el que se comprueba

No guarda ni pregunta claves: eso lo hacen los instaladores de cada pieza.
"""
import ast
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ajustes
from bot import vinculo

OLD = Path('/root/aprobaciones.py')      # instalación hecha a mano
UNITS = Path('/etc/systemd/system')
MONITORING_HOME = '/opt/monitor-compose'
GUARD = f'{MONITORING_HOME}/guard-v4/guard.py'
# Ficheros de Monitoring cuya versión buena es la del repositorio. El resto de v7/root lo cambian
# después monitoring-71.py y los paneles: volver a copiarlo desharía esos cambios.
OWN_FILES = (GUARD, f'{MONITORING_HOME}/consola.py', f'{MONITORING_HOME}/init.sh')
APPS = {'adguard': ('AdGuard', 'adguard'), 'npm': ('Nginx Proxy Manager', 'npm'),
        'vaultwarden': ('Vaultwarden', 'vaultwarden'), 'omniroute': ('OmniRoute', 'omniroute')}
# El escáner de CVE, desde el repositorio oficial (trivy.dev, «Installation»).
TRIVY = (
    'set -e; export DEBIAN_FRONTEND=noninteractive; apt-get update; '
    'apt-get install -y wget gnupg; '
    'wget -qO /tmp/trivy.key https://aquasecurity.github.io/trivy-repo/deb/public.key; '
    'gpg --dearmor --yes -o /usr/share/keyrings/trivy.gpg /tmp/trivy.key; rm /tmp/trivy.key; '
    'echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] '
    'https://aquasecurity.github.io/trivy-repo/deb generic main" '
    '> /etc/apt/sources.list.d/trivy.list; apt-get update; apt-get install -y trivy')
# Retoques que no todas las plantillas necesitan: si no encajan, se sigue.
EXTRAS = (('grafana-inventario.py', 'instalar'), ('grafana-nombres.py',),
          ('grafana-nombres-proxmox.py',), ('grafana-ip-browserleaks.py',))
CVE_TIMERS = ('analisis-cve.timer', 'analisis-cve-nuevos.timer', 'analisis-cve-parches.timer')
AGENT_TIMERS = ('agente.timer', 'agente-propuestas.timer')
SCHEDULES = {'analisis-cve': 'Análisis de CVE', 'analisis-cve-parches': 'Parches automáticos',
             'agente': 'Repaso de dependencias (CT de agentes)',
             'agente-propuestas': 'Propuestas (CT de agentes)'}
SIZES = {'monitoring': (32, 4096, 4), 'agentes': (16, 4096, 2)}     # disco GB, RAM MB, núcleos
BANNER = r'''
    _  _____  _    _      _ __   ___
   /_\ |_   _|/_\  | |    /_\\ \ / /_\
  / _ \  | | / _ \ | |__ / _ \\ V / _ \
 /_/ \_\ |_|/_/ \_\|____/_/ \_\|_/_/ \_\
'''
TITLES = {'telegram': 'Avisos por Telegram', 'cloudflare': 'Detalle de Cloudflare',
          'cve': 'Análisis de CVE y parches automáticos',
          'botones': 'Botones de actualizar y desplegar desde Telegram',
          'agentes': 'Agentes de dependencias (con IA)'}
FAILURES = (subprocess.CalledProcessError, OSError)


def run(*command, capture=False, check=True, **options):
    if capture:
        options['stdout'] = subprocess.PIPE
    done = subprocess.run(list(command), check=check, text=True, **options)
    return done.stdout or ''


class Screen:
    """Las ventanas de whiptail. Cancelar no cambia nada."""

    def _box(self, title, *args):
        done = subprocess.run(['whiptail', '--title', title, *args], stderr=subprocess.PIPE,
                              text=True)
        return done.returncode, done.stderr

    def menu(self, title, text, items):
        flat = [part for item in items for part in item]
        code, answer = self._box(title, '--menu', text, '20', '78', '12', *flat)
        return None if code else answer

    def checklist(self, title, text, items):
        flat = [part for key, label in items for part in (key, label, 'OFF')]
        code, answer = self._box(title, '--separate-output', '--checklist', text, '20', '78', '10',
                                 *flat)
        if code:
            raise SystemExit('Cancelado. No se ha cambiado nada.')
        return answer.split()

    def ask(self, text, default=''):
        code, answer = self._box('Atalaya', '--inputbox', text, '10', '78', default)
        if code:
            raise SystemExit('Cancelado. No se ha cambiado nada.')
        return answer.strip()

    def yes(self, text):
        return self._box('Atalaya', '--scrolltext', '--yesno', text, '18', '78')[0] == 0

    def show(self, text):
        self._box('Atalaya', '--scrolltext', '--msgbox', text, '20', '78')


def valid(value, pattern, what):
    if not re.fullmatch(pattern, value):
        raise SystemExit(f'{what} no vale: «{value}». No se ha cambiado nada.')
    return value


def literal(node):
    """Lee dict(a=1, ...) del código instalado sin ejecutarlo."""
    if isinstance(node, ast.Call) and getattr(node.func, 'id', '') == 'dict':
        pairs = [(keyword.arg, keyword.value) for keyword in node.keywords]
    elif isinstance(node, ast.Dict):
        pairs = [(ast.literal_eval(key), value) for key, value in zip(node.keys, node.values)]
    else:
        return ast.literal_eval(node)
    result = {}
    for key, value in pairs:
        try:
            result[key] = literal(value)
        except ValueError:            # una constante con nombre: no hace falta
            pass
    return result


def read_installed(path):
    """CT de las aplicaciones, proyectos y nombres acortados de la instalación actual."""
    apps, projects, shorten = {}, {}, []
    if not Path(path).is_file():
        return apps, projects, shorten
    for node in ast.parse(Path(path).read_text(encoding='utf-8')).body:
        if isinstance(node, ast.FunctionDef) and node.name == 'short':
            shorten = [call.args[0].value for call in ast.walk(node)
                       if isinstance(call, ast.Call) and getattr(call.func, 'attr', '') == 'replace']
        if not isinstance(node, ast.Assign):
            continue
        name = getattr(node.targets[0], 'id', '')
        if name == 'APPS':
            apps = {app: spec['ct'] for app, spec in literal(node.value).items() if 'ct' in spec}
        elif name == 'DEPLOY':
            projects = literal(node.value)
    return apps, projects, shorten


def read_protected(path):
    """Los CT que el análisis instalado nunca parchea solo."""
    if Path(path).is_file():
        for node in ast.parse(Path(path).read_text(encoding='utf-8')).body:
            if isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', '') == 'NEVER_PATCH':
                try:
                    return set(ast.literal_eval(node.value))
                except ValueError:       # ya sale de la configuración
                    break
    return set(ajustes.load()['no_parchear'])


def summary_of(values):
    """Lo que se va a guardar, en pocas líneas: la ventana es pequeña."""
    def listed(label, parts):
        return textwrap.fill(', '.join(parts) or 'ninguno', 72, initial_indent=f'{label}: ',
                             subsequent_indent='   ')

    return '\n'.join((
        f"Monitoring: CT {values['monitoring_ct']} ({values['monitoring_ip']})",
        f"Agentes: {'CT %s' % values['agentes_ct'] if values['agentes_ct'] else 'no hay'}",
        listed('Aplicaciones', [f'{name} {ct}' for name, ct in values['apps'].items()]),
        listed('Proyectos', [f"{name} (CT {spec['ct']})"
                             for name, spec in values['despliegues'].items()]),
        listed('No se cambian solos', map(str, values['no_parchear'])),
        listed('Piezas', values['piezas'])))


class Atalaya:
    def __init__(self, host=run, screen=None):
        self.host, self.screen = host, screen or Screen()
        self.planned = {}

    # --- el nodo -----------------------------------------------------------

    def containers(self):
        rows = (line.split() for line in self.host('pct', 'list', capture=True).splitlines()[1:])
        return {int(r[0]): (r[1], r[-1]) for r in rows if r and r[0].isdigit()}

    def inside(self, ct, *command, **options):
        return self.host('pct', 'exec', str(ct), '--', *command, **options)

    def works(self, ct, *command):
        try:
            self.inside(ct, *command)
            return True
        except FAILURES:
            return False

    def address(self, ct):
        """Con la que sale a la red: dentro hay Docker, y sus puentes también tienen dirección."""
        out = re.search(r'\bsrc (\S+)', self.inside(ct, 'ip', '-4', 'route', 'get', '1.1.1.1', capture=True, check=False))
        for word in [*(out.groups() if out else ()), *self.inside(ct, 'hostname', '-I', capture=True, check=False).split()]:
            if re.match(r'(10|192\.168|172\.(1[6-9]|2\d|3[01]))\.', word) \
                    and not word.startswith('172.17.'):
                return word
        return ''

    def script(self, name, *args, **options):
        return self.host('python3', str(HERE / name), *args, **options)

    def write(self, path, text):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')

    def keep(self, **values):
        ajustes.save(dict(ajustes.load(), **values))

    def pick_container(self, title, default_name, optional=False):
        running = [(ct, name) for ct, (state, name) in self.containers().items()
                   if state == 'running']
        running.sort(key=lambda item: (item[1].casefold() != default_name.casefold(), item[0]))
        items = [(str(ct), name) for ct, name in running]
        if optional:
            items.append(('0', 'Ninguno'))
        answer = self.screen.menu(title, 'Elige el contenedor', items)
        if answer is None:
            raise SystemExit('Cancelado. No se ha cambiado nada.')
        return int(answer)

    # --- avance y registro --------------------------------------------------

    def log(self):
        return Path(os.environ.get('ATALAYA_LOG') or '/var/log/atalaya.log')

    def step(self, title, *command, check=True):
        """Un paso largo: en pantalla una línea; la salida entera, al registro."""
        path = self.log()
        path.parent.mkdir(parents=True, exist_ok=True)
        print(f'  ⏳ {title}…', flush=True)
        with open(path, 'a', encoding='utf-8') as out:
            out.write(f'\n### {title}: {" ".join(command)}\n')
            out.flush()
            try:
                self.host(*command, check=check, stdout=out, stderr=subprocess.STDOUT)
            except FAILURES:
                out.flush()
                tail = path.read_text(encoding='utf-8', errors='replace').splitlines()[-20:]
                print(f'  ✖ {title}\n\n' + '\n'.join(tail) + f'\n\nRegistro completo: {path}')
                raise
        print(f'  ✔ {title}', flush=True)

    def step_inside(self, title, ct, *command):
        self.step(title, 'pct', 'exec', str(ct), '--', *command)

    def step_script(self, title, name, *args, check=True):
        self.step(title, 'python3', str(HERE / name), *args, check=check)

    # --- crear contenedores -------------------------------------------------

    def used_numbers(self):
        used = set(self.containers())
        for line in self.host('qm', 'list', capture=True, check=False).splitlines():
            if line.split()[:1] and line.split()[0].isdigit():
                used.add(int(line.split()[0]))
        return used

    def next_free(self, taken):
        answer = self.host('pvesh', 'get', '/cluster/nextid', capture=True, check=False).strip()
        number = int(answer.strip('"') or 100)
        while number in taken:
            number += 1
        return number

    def ask_container(self, kind, quick=False, taken=()):
        """Los datos de un CT nuevo. Las variables var_… mandan; en rápida no se pregunta."""
        prefix = 'var_' if kind == 'monitoring' else f'var_{kind}_'

        def value(key, question, default, pattern, what):
            default = os.environ.get(prefix + key) or default
            chosen = default if quick or question is None else self.screen.ask(question, default)
            return valid(chosen, pattern, what)

        used = self.used_numbers() | set(taken)
        number = value('ctid', f'Número para el CT de {kind} (libre)', str(self.next_free(used)),
                       r'[1-9]\d{2,8}', 'El número')
        if int(number) in used:
            raise SystemExit(f'El {number} ya está en uso. No se ha cambiado nada.')
        status = self.host('pvesm', 'status', '--content', 'rootdir', capture=True).splitlines()
        storage = status[1].split()[0] if len(status) > 1 else 'local-lvm'
        disk, memory, cores = SIZES[kind]
        spec = dict(
            ct=int(number),
            name=value('hostname', f'Nombre del CT de {kind}', kind, r'[a-zA-Z0-9-]{1,60}',
                       'El nombre'),
            storage=value('storage', 'Almacenamiento', storage, r'[\w-]+', 'El almacenamiento'),
            bridge=value('bridge', 'Puente de red', 'vmbr0', r'[\w.]+', 'El puente'),
            ip=value('ip', 'IP: dhcp o dirección/máscara', 'dhcp', r'dhcp|[\d.]+/\d{1,2}',
                     'La IP'),
            disk=value('disk', None, str(disk), r'[1-9]\d*', 'El disco'),
            memory=value('ram', None, str(memory), r'[1-9]\d*', 'La memoria'),
            cores=value('cpu', None, str(cores), r'[1-9]\d*', 'El número de núcleos'),
            gateway='')
        if spec['ip'] != 'dhcp':
            spec['gateway'] = value('gateway', 'Puerta de enlace', '', r'[\d.]+',
                                    'La puerta de enlace')
        return spec

    def create(self, spec, kind):
        listed = self.host('pveam', 'available', '--section', 'system', capture=True)
        found = re.findall(r'debian-13-standard_\S+_amd64\S*', listed)
        if not found:
            raise SystemExit('No hay plantilla de Debian 13 disponible (pveam update).')
        template, ct = sorted(found)[-1], str(spec['ct'])
        self.step('Plantilla de Debian 13', 'pveam', 'download', 'local', template, check=False)
        network = f"name=eth0,bridge={spec['bridge']},ip={spec['ip']}"
        if spec['gateway']:
            network += f",gw={spec['gateway']}"
        self.step(f'Crear el CT {ct} ({kind})', 'pct', 'create', ct, f'local:vztmpl/{template}',
                  '--hostname', spec['name'], '--rootfs', f"{spec['storage']}:{spec['disk']}",
                  '--memory', spec['memory'], '--cores', spec['cores'], '--net0', network,
                  '--unprivileged', '1', '--features', 'nesting=1,keyctl=1', '--onboot', '1')
        self.step(f'Arrancar el CT {ct}', 'pct', 'start', ct)
        self.step_inside('Esperar a la red', ct, 'sh', '-c',
                         'for i in $(seq 60); do getent hosts deb.debian.org >/dev/null && exit 0; '
                         'sleep 2; done; exit 1')

    # --- la base: Monitoring y paneles --------------------------------------

    def base(self, spec):
        ct = str(spec['ct'])
        self.create(spec, 'monitoring')
        bundle = '/tmp/atalaya-root.tgz'
        self.step('Empaquetar Monitoring', 'tar', 'czf', bundle, '-C', str(HERE / 'v7/root'),
                  '--exclude=./etc/machine-id', '.')
        self.step('Copiarlo al contenedor', 'pct', 'push', ct, bundle, '/root/atalaya-root.tgz')
        self.step_inside('Desplegarlo', ct, 'sh', '-c',
                         'tar xzf /root/atalaya-root.tgz -C / --no-overwrite-dir --no-same-owner '
                         '&& chmod 755 /usr/local/bin/* /usr/local/sbin/* '
                         '&& rm /root/atalaya-root.tgz')
        self.step_inside('Docker, Grafana, Prometheus y Loki (tarda varios minutos)', ct, 'bash',
                         f'{MONITORING_HOME}/install.sh')
        address = self.address(ct)
        if not address:
            raise SystemExit(f'El CT {ct} no tiene una IP privada. Revísalo y repite.')
        self.keep(monitoring_ct=int(ct), monitoring_ip=address)
        self.step_script('Actualizar Monitoring', 'monitoring-71.py', 'instalar', ct)
        self.sync_monitoring()     # monitoring-71 trae versiones anteriores de algunos
        self.panels()

    def sync_monitoring(self):
        ct = str(ajustes.load()['monitoring_ct'])
        cloudflare = self.works(ct, 'test', '-f', GUARD + '.sin-ip')
        for target in OWN_FILES:
            if not self.works(ct, 'test', '-f', target):
                continue
            text = (HERE / 'v7/root' / target.lstrip('/')).read_text(encoding='utf-8')
            if target == GUARD and cloudflare:
                self.push(ct, GUARD + '.sin-ip', text)     # «revertir» vuelve a la versión nueva
                text = self.cloudflare_patch(text)
            self.push(ct, target, text)

    def cloudflare_patch(self, text):
        spec = importlib.util.spec_from_file_location('cloudflare_ip', HERE / 'cloudflare-ip.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.patch(text)

    def push(self, ct, target, text):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / 'fichero'
            source.write_text(text, encoding='utf-8', newline='\n')
            self.host('pct', 'push', ct, str(source), target)

    def panels(self):
        # Los retoques trabajan sobre el formato clásico: se quita antes el rediseño si lo hay.
        self.script('grafana-elite.py', 'revertir', check=False)
        for name, *args in EXTRAS:
            self.step_script(f'Retoque de paneles: {name}', name, *args, check=False)
        self.step_script('Paneles de equipos y seguridad', 'grafana-seguridad.py', 'instalar')
        self.step_script('Rediseño de los paneles', 'grafana-elite.py', 'instalar')

    # --- piezas ------------------------------------------------------------

    def install_telegram(self):
        self.script('telegram-elite.py', 'instalar')

    def install_cloudflare(self):
        if not self.screen.yes('Cloudflare se configura en la consola de Monitoring (opción 08).\n'
                               '¿Ya está hecho? Si dices que no, se abre ahora.'):
            self.inside(ajustes.load()['monitoring_ct'], 'monitoring')
        self.script('cloudflare-ip.py', 'instalar')
        self.script('grafana-elite.py', 'repasar')     # los paneles se hicieron antes de tener Cloudflare

    def install_cve(self):
        ct = ajustes.load()['monitoring_ct']
        if not self.works(ct, 'trivy', '--version'):
            self.step_inside('Trivy, el escáner de CVE', ct, 'sh', '-c', TRIVY)
        self.script('inventory/analisis-central.py', 'programar')

    def install_botones(self):
        self.script('aprobaciones.py', 'instalar')
        self.script('aprobaciones.py', 'github')

    def agent_container(self):
        cfg, found = ajustes.load(), self.containers()
        if cfg['agentes_ct'] in found:
            return cfg['agentes_ct']
        return next((ct for ct, (_, name) in found.items() if name == cfg['agentes_nombre']), None)

    def install_agentes(self):
        spec = self.planned.pop('agentes', None)
        ct = None if spec else self.agent_container()
        if ct is None:
            spec = spec or self.ask_container('agentes')
            self.create(spec, 'agentes')
            ct = spec['ct']
            self.keep(agentes_ct=ct, agentes_nombre=spec['name'])
        self.step_inside('Git, Node 22 y Python en los agentes', ct, 'sh', '-c',
                         'export DEBIAN_FRONTEND=noninteractive; apt-get update && '
                         'apt-get install -y git npm curl python3 python3-venv procps && '
                         'npm install -g n && n 22')
        self.send_agents(ct)
        self.inside(ct, 'python3', '/root/agente.py', 'instalar')
        self.inside(ct, 'python3', '/root/propuesta.py', 'instalar')
        if self.screen.yes('¿Instalar también los compiladores de Go, Java, PHP, Ruby y Rust?\n\n'
                           'Los agentes los usan para comprobar los arreglos de proyectos de esas '
                           'tecnologías (con Node y Python ya pueden). Ocupan unos 3 GB; sin ellos, '
                           'esos arreglos salen en borrador y sin comprobar.'):
            self.step_inside('Compiladores de Go, Java, PHP, Ruby y Rust', ct, 'python3',
                             '/root/propuesta.py', 'lenguajes')

    def send_agents(self, ct, folder='/root'):
        for name in ('agente.py', 'imagenes.py', 'propuesta.py'):
            self.host('pct', 'push', str(ct), str(HERE / name), f'{folder}/{name}')

    def run_pieces(self, keys):
        """Instala una a una: si una falla, las demás siguen y se dice cuál."""
        failed = []
        for key in [k for k in TITLES if k in keys]:
            print(f'\n=== {TITLES[key]} ===', flush=True)
            try:
                getattr(self, f'install_{key}')()
            except FAILURES + (SystemExit,) as exc:
                print(f'No se ha podido instalar: {exc}')
                failed.append(key)
                continue
            pieces = ajustes.load()['piezas']
            self.keep(piezas=pieces + [key] * (key not in pieces))
        return failed

    def install(self):
        chosen = self.screen.checklist('Piezas', 'Monitoring y los paneles van siempre. Añade:',
                                       list(TITLES.items()))
        mode = self.screen.menu('Instalación', '¿Cómo quieres instalar?', [
            ('rapida', 'Siguiente número libre y red automática: solo confirmar'),
            ('avanzada', 'Elegir número, nombre, almacenamiento y red')])
        if not mode:
            return
        quick = mode == 'rapida'
        spec = self.ask_container('monitoring', quick)
        planned = [spec]
        if 'agentes' in chosen:
            self.planned['agentes'] = self.ask_container('agentes', quick, taken={spec['ct']})
            planned.append(self.planned['agentes'])
        summary = [f"CT {s['ct']} «{s['name']}»: {s['cores']} núcleos, {s['memory']} MB, "
                   f"{s['disk']} GB en {s['storage']}, {s['ip']}" for s in planned]
        summary += [f'+ {TITLES[key]}' for key in chosen]
        if not self.screen.yes('Se va a crear:\n\n' + '\n'.join(summary) + '\n\n¿Empiezo?'):
            return
        self.base(spec)
        self.keep(piezas=['base'])
        failed = self.run_pieces(chosen)
        missing = ', '.join(TITLES[k] for k in failed)
        self.screen.show('Terminado.'
                         + (f' Sin instalar: {missing}. Reinténtalo desde el menú.' if failed else '')
                         + f"\n\nPaneles: {ajustes.grafana(ajustes.load())}  (usuario admin)\n"
                         f"La clave inicial: pct exec {spec['ct']} -- cat "
                         f"{MONITORING_HOME}/runtime/admin\n\nAhora sale el QR para vincular la app del móvil. "
                         'Para verlo otra vez: atalaya app')
        try:
            self.phone()
        except (*FAILURES, RuntimeError) as exc:        # la instalación ya está hecha
            self.screen.show(f'El QR no ha salido ({exc}). Pídelo después con: atalaya app')

    def phone(self):
        """El QR y, aparte, el código que sale del certificado instalado: es con el que hay que comparar."""
        cfg = ajustes.load()
        run = lambda ct, *command: self.inside(ct, *command, capture=True)
        found = vinculo.look(cfg, run, f'Atalaya · {socket.gethostname()}')
        print(vinculo.terminal(cfg, run, found['qr']))
        print(f"App: {vinculo.DOWNLOAD}\nServidor: {found['url']}   Versión {vinculo.version()}\n")
        print(f"Código de este servidor:  {found['codigo']}\nLa app tiene que enseñar el mismo al vincular. Si no, no sigas." if found['codigo']
              else 'Tu certificado es público: la app lo comprueba como un navegador y no hay código que comparar.')
        if found['aviso']:
            print('\nATENCIÓN: ' + found['aviso'])
        if sys.stdin.isatty():
            input('\nPulsa Intro para seguir.')

    def remove(self, key):
        if not self.screen.yes(f'¿Quitar «{TITLES[key]}»? Los contenedores no se borran.'):
            return
        if key == 'telegram':
            self.script('telegram-elite.py', 'revertir')
        elif key == 'cloudflare':
            self.script('cloudflare-ip.py', 'revertir')
        elif key == 'cve':
            self.host('systemctl', 'disable', '--now', *CVE_TIMERS)
        elif key == 'botones':
            self.script('aprobaciones.py', 'revertir')
        elif key == 'agentes':
            self.inside(self.agent_container(), 'systemctl', 'disable', '--now', *AGENT_TIMERS)
        self.keep(piezas=[p for p in ajustes.load()['piezas'] if p != key])

    # --- adoptar lo ya instalado --------------------------------------------

    def adopt(self, installed=OLD):
        monitoring = self.pick_container('¿Qué contenedor es Monitoring?', 'monitoring')
        address = valid(self.screen.ask('IP de Monitoring', self.address(monitoring)),
                        r'[\d.]+', 'La IP')
        agents = self.pick_container('¿Qué contenedor lleva los agentes?', 'agentes', optional=True)
        apps, projects, shorten = read_installed(installed)
        pieces = ['base']
        for key, probe in (('telegram', f'{MONITORING_HOME}/avisos-elite/telegram_elite.py'),
                           ('cloudflare', f'{MONITORING_HOME}/guard-v4/guard.py.sin-ip')):
            if self.works(monitoring, 'test', '-f', probe):
                pieces.append(key)
        pieces += ['cve'] * (UNITS / 'analisis-cve.timer').is_file()
        pieces += ['botones'] * (UNITS / 'aprobaciones.service').is_file()
        pieces += ['agentes'] * bool(agents)
        values = dict(
            monitoring_ct=monitoring, monitoring_ip=address, agentes_ct=agents,
            apps=apps, despliegues=projects, acortar=shorten, piezas=pieces,
            no_parchear=sorted(read_protected(Path(installed).with_name('analisis-central.py'))
                               | {spec['ct'] for spec in projects.values() if spec.get('market')}))
        if agents:
            values['agentes_nombre'] = self.containers()[agents][1]
        if not self.screen.yes(summary_of(values) + '\n\n¿Guardar?'):
            return
        self.keep(**values)

    def update(self):
        """Vuelve a aplicar lo instalado. Lo que ya está en marcha conserva sus claves."""
        pieces = ajustes.load()['piezas']
        self.not_busy()
        self.sync_monitoring()
        self.script('grafana-elite.py', 'revertir', check=False)
        self.script('grafana-elite.py', 'instalar')
        if 'telegram' in pieces:
            self.script('telegram-elite.py', 'actualizar')
        if 'cve' in pieces:
            self.install_cve()
        if 'botones' in pieces:
            spec = importlib.util.spec_from_file_location('aprobaciones', HERE / 'aprobaciones.py')
            app = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(app)
            self.write(UNITS / 'aprobaciones.service',
                       app.unit((HERE / 'aprobaciones.py').as_posix()))
            self.host('systemctl', 'daemon-reload')
            self.not_busy()             # lo de antes tarda, y ha podido empezar algo
            self.host('systemctl', 'restart', 'aprobaciones.service')
            self.script('guardian.py', 'instalar')
            self.script('guardian.py', 'vigilar', 'actualizacion', 'Atalaya actualizada')
        if 'agentes' in pieces and self.agent_container():
            self.send_agents(self.agent_container(), '/opt/agente')

    # --- configuración ------------------------------------------------------

    def not_busy(self):
        """Reiniciar el bot a mitad de un cambio dejaría ese equipo a medias."""
        if (UNITS / 'aprobaciones.service').is_file():
            try:
                self.script('aprobaciones.py', 'ocupado')
            except subprocess.CalledProcessError:
                raise SystemExit('Ahora mismo se está cambiando un equipo y no se reinicia nada. Repítelo '
                                 'cuando acabe; los ajustes que hayas cambiado ya están guardados.') from None

    def reload_services(self):
        self.not_busy()
        self.host('systemctl', 'try-restart', 'aprobaciones.service')

    def add_project(self):
        ask = self.screen.ask
        repo = valid(ask('Repositorio (dueño/nombre)'), r'[\w.-]+/[\w.-]+', 'El repositorio')
        ct = int(valid(ask('CT donde está desplegado'), r'\d+', 'El CT'))
        folder = valid(ask('Carpeta del proyecto dentro del CT'), r'/[\w./-]+', 'La carpeta')
        name = repo.split('/')[1]
        service = valid(ask('Servicios de docker compose (separados por espacios)', name),
                        r'[\w.-]+( [\w.-]+)*', 'El servicio')
        space = int(valid(ask('Espacio libre necesario en MB', '3000'), r'\d+', 'El espacio'))
        spec = dict(ct=ct, repo=repo, folder=folder, service=service, space=space)
        url = ask('Dirección para comprobar que la web responde, vista desde el CT '
                  '(vacía: no comprobar)', '')
        if url:
            spec['url'] = valid(url, r'https?://[\w.:/-]+', 'La dirección')
        if self.screen.yes('¿Solo se puede tocar con el mercado cerrado?'):
            spec['market'] = True
        owner = self.inside(ct, 'stat', '-c', '%U', folder, capture=True, check=False).strip()
        if owner not in ('', 'root'):
            spec['foreign'] = True
        self.keep(despliegues=dict(ajustes.load()['despliegues'], **{name: spec}))
        self.reload_services()

    def remove_project(self):
        projects = dict(ajustes.load()['despliegues'])
        name = self.screen.menu('Quitar proyecto', 'No toca el contenedor',
                                [(n, s['repo']) for n, s in projects.items()])
        if name:
            del projects[name]
            self.keep(despliegues=projects)
            self.reload_services()

    def choose_apps(self):
        chosen = {}
        for key, (title, name) in APPS.items():
            ct = self.pick_container(f'¿Dónde está {title}?', name, optional=True)
            if ct:
                chosen[key] = ct
        self.keep(apps=chosen)
        self.reload_services()

    def never_patch(self):
        current = ' '.join(map(str, ajustes.load()['no_parchear']))
        answer = valid(self.screen.ask('CT que no se cambian solos: ni parches ni versiones (números)', current),
                       r'(\d+( +\d+)*)?', 'La lista')
        self.keep(no_parchear=[int(word) for word in answer.split()])

    def add_repositories(self):
        repos = valid(self.screen.ask('Repositorios nuevos (dueño/nombre, con espacios)'),
                      r'[\w.-]+/[\w.-]+( +[\w.-]+/[\w.-]+)*', 'La lista').split()
        self.inside(self.agent_container(), 'python3', '/opt/agente/propuesta.py', 'anadir', *repos)

    def schedule(self):
        unit = self.screen.menu('Horarios', '¿Qué tarea?', list(SCHEDULES.items()))
        if not unit:
            return
        when = valid(self.screen.ask('Cuándo (formato de systemd, p. ej. *-*-* 04:00)'),
                     r'[\w*:/,. -]+', 'El horario')
        path = UNITS / f'{unit}.timer.d/atalaya.conf'
        text = f'[Timer]\nOnCalendar=\nOnCalendar={when}\n'
        if unit.startswith('agente'):
            self.inside(self.agent_container(), 'sh', '-c',
                        'mkdir -p "$(dirname "$1")" && printf %s "$2" > "$1" && systemctl '
                        'daemon-reload && systemctl restart "$3"', 'sh', path.as_posix(), text,
                        f'{unit}.timer')
            return
        self.write(path, text)
        self.host('systemctl', 'daemon-reload')
        self.host('systemctl', 'restart', f'{unit}.timer')

    def status(self):
        cfg = ajustes.load()
        names = ', '.join(TITLES.get(p, 'Monitoring') for p in cfg['piezas']) or 'ninguna'
        lines = [f"Monitoring: CT {cfg['monitoring_ct']} · "
                 f"{ajustes.grafana(cfg) or 'sin configurar'}", f'Piezas: {names}']
        for unit in ('aprobaciones.service', *CVE_TIMERS):
            state = self.host('systemctl', 'is-active', unit, capture=True, check=False).strip()
            lines.append(f'{unit}: {state or "desconocido"}')
        self.screen.show('\n'.join(lines))

    def menu(self):
        while True:
            installed = ajustes.load()['piezas']
            if not installed:
                action = self.screen.menu('Atalaya', 'Sin configurar todavía', [
                    ('instalar', 'Instalar de cero en contenedores nuevos'),
                    ('adoptar', 'Ya lo tengo montado: leer su configuración')])
            else:
                action = self.screen.menu('Atalaya', '¿Qué quieres hacer?', [
                    ('estado', 'Ver el estado'), ('app', 'Vincular la app del móvil'), ('añadir', 'Añadir piezas'),
                    ('quitar', 'Quitar una pieza'), ('claves', 'Cambiar claves de una pieza'),
                    ('apps', 'Aplicaciones que se actualizan'),
                    ('proyecto', 'Añadir un proyecto que se despliega'),
                    ('sinproyecto', 'Quitar un proyecto'), ('repos', 'Repositorios de los agentes'),
                    ('horarios', 'Horarios'), ('parches', 'Contenedores que no se cambian solos'),
                    ('consola', 'Consola de Monitoring (equipos, Cloudflare, redes)'),
                    ('actualizar', 'Actualizar Atalaya'), ('adoptar', 'Releer lo instalado')])
            if not action:
                return
            try:
                self.act(action, installed)
            except FAILURES as exc:
                self.screen.show(f'No ha terminado bien: {exc}')
            except SystemExit as exc:
                self.screen.show(str(exc))

    def act(self, action, installed):
        optional = list(TITLES.items())
        if action == 'añadir':
            self.run_pieces(self.screen.checklist('Añadir', 'Marca lo nuevo',
                                                  [i for i in optional if i[0] not in installed]))
        elif action in ('quitar', 'claves'):
            key = self.screen.menu('Piezas', '¿Cuál?', [i for i in optional if i[0] in installed])
            if key and action == 'quitar':
                self.remove(key)
            elif key:
                self.run_pieces([key])
        elif action == 'consola':
            self.inside(ajustes.load()['monitoring_ct'], 'monitoring')
        elif action == 'actualizar':
            self.host('bash', str(HERE / 'instalar.sh'), '--solo-descargar')
            os.execv(sys.executable, [sys.executable, str(HERE / 'atalaya.py'), 'actualizar'])
        else:
            {'instalar': self.install, 'adoptar': self.adopt, 'estado': self.status,
             'apps': self.choose_apps, 'proyecto': self.add_project,
             'sinproyecto': self.remove_project, 'repos': self.add_repositories,
             'horarios': self.schedule, 'parches': self.never_patch, 'app': self.phone}[action]()


def main():
    action = sys.argv[1] if len(sys.argv) > 1 else 'menu'
    if action not in ('menu', 'adoptar', 'actualizar', 'app'):
        raise SystemExit(__doc__)
    print(BANNER)
    app = Atalaya()
    {'menu': app.menu, 'adoptar': app.adopt, 'actualizar': app.update, 'app': app.phone}[action]()


if __name__ == '__main__':
    main()
