"""Un Proxmox de mentira para las pruebas: CT, snapshots, Docker, reloj y Telegram.

Sustituye a «subprocess» y a «time», así que se ejecuta el código de verdad: lo único fingido es
lo que contesta cada orden. Cada orden se puede hacer fallar, tardar demasiado o cortar a la mitad.
"""
import contextlib
import copy
import datetime
import io
import json
import os
import re
import subprocess
import sys
import types
from pathlib import Path
from unittest import mock

# Con la configuración de pruebas, nunca con la de quien las lanza. Antes de importar el bot, que la lee al cargarse.
os.environ.setdefault('ATALAYA_CONFIG', str(Path(__file__).with_name('config-pruebas.json')))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ajustes  # noqa: E402
from bot import cerebro, impacto  # noqa: E402

ME = 111
subprocess_run = subprocess.run          # antes de que ninguna prueba lo sustituya


def sin_jaula(command, stdin='', folder=None, **_):
    """El cerebro de verdad, contestando aquí mismo: en las pruebas no hay systemd."""
    if os.environ.get('ATALAYA_CEREBRO_APARTE'):        # al juzgar una corrección, su código no entra en quien juzga
        return subprocess_run([sys.executable, '-I', '-B', str(Path(folder or cerebro.HOME) / 'pensar.py'), command[-1]], input=stdin,
                              capture_output=True, text=True, encoding='utf-8', check=True).stdout
    code = types.ModuleType('pensar')
    exec(compile((Path(folder or cerebro.HOME) / 'pensar.py').read_text(encoding='utf-8'), 'pensar.py', 'exec'), code.__dict__)
    return json.dumps(code.FUNCTIONS[command[-1]](json.loads(stdin)))


jaula_de_verdad, cerebro.cage = cerebro.cage, sin_jaula
*rest, _, step = ajustes.calm.__defaults__
ajustes.load5 = lambda *_: 0.0          # la carga de quien prueba no cuenta
ajustes.calm.__defaults__ = (*rest, ajustes.load5, step)
impacto.pressure_de_verdad, impacto.pressure = impacto.pressure, lambda *_: None      # ni la presión de su disco


def sitio(args, used=20):
    """Lo que contesta un nodo con sitio de sobra; None si no le preguntan por eso."""
    if args[:2] == ('pvesm', 'status'):
        name = args[args.index('--storage') + 1] if '--storage' in args else 'local-lvm'
        return f'Name Type Status Total Used Available %\n{name} dir active 100 {used} {100 - used} {used}%\n'
    if args[:3] == ('pvesh', 'get', '/storage'):
        return '[]'
    if args[0] == 'df':
        return 'Filesystem 1024-blocks Used Available Capacity Mounted\n/dev/x 100 12 88 12% /\n'
    return None


def comprobado(bot, stay=lambda: (), new=lambda: ()):
    """Un «examine» que da por quitados los fallos apuntados de esas piezas, menos los «stay»; «new» los trae."""
    def examine(ct, clone, parts):
        if stay() is None:
            return None                         # el análisis del clon ha fallado
        rows = [dict(row, componente=str(row.get('fuente', '')).removeprefix('Trivy / ')) for row in bot.listed(ct, old=True) or []]
        rows = [row for row in rows if row['componente'] in parts]
        gone = [row for row in rows if row['cve'] not in stay()]
        return dict(fuera=gone, claves=[f"{r['componente']}|{r['paquete']}|{r['cve']}" for r in gone],
                    siguen=[row for row in rows if row['cve'] in stay()], nuevos=list(new()), ciegas=[])
    return examine


class Corte(BaseException):
    """Se ha ido la luz o han matado el proceso: a partir de aquí no se ejecuta nada."""


class Falla(Exception):
    """La orden termina con error."""


def contenedor(image, **more):
    """crash: cada cuántos segundos se cae; slow: cuánto tarda en volver tras un arranque."""
    return dict(dict(image=image, made=0, crash=0, health='', state='running', slow=0), **more)


class Equipo:
    """Un CT. Lo de «dentro» y su configuración entran en los snapshots, como en Proxmox."""

    def __init__(self, name, key=True, running=True, store='local-lvm', **inside):
        self.name, self.running, self.lock = name, running, ''
        self.conf = dict(cores='2', memory='2048', swap='512', hostname=name,
                         rootfs=f'{store}:vm-disk-0,size=8G',
                         net0='name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:01,'
                              'ip=192.168.1.30/24,gw=192.168.1.1,type=veth')
        self.inside = dict(dict(files={}, pending=[], failed=set(), ports={'22'}, containers={},
                                version='', servers=[], rows=3, code='aaa111', web=True,
                                packages={}, stopped=set()), **inside)
        if key:
            self.inside['files']['/etc/infra/key'] = 'x'
        self.snaps = {}

    def __getitem__(self, name):
        return self.inside[name]


class Casa:
    """El nodo entero y lo que hay fuera de él: registro de imágenes, GitHub y Telegram."""

    def __init__(self, now):
        self.now = now
        self.cts = {}
        self.storage = {'local-lvm': [100 * 1024 ** 2, 17.0, 1.0], 'data2': [100 * 1024 ** 2, 43.0, 27.0]}
        self.registry = {}          # etiqueta -> imagen publicada
        self.bad = {}               # imagen o (paquete, versión) -> qué se rompe
        self.published = {}         # aplicación -> versión publicada
        self.flaws = {}             # etiqueta de imagen -> (críticos, altos) con corrección
        self.orders, self.trap = [], None
        self.copying = ''           # copias de un CT que siguen por debajo
        self.mirror, self.pruned = {}, False    # versiones que da Debian ahora; ¿se borraron las imágenes viejas?
        self.github = None          # la propuesta abierta: su commit, el código al que se une y cómo está
        self.dead = False
        self.next_id = 0
        self.broken_rollback = set()
        self.clone_net = True
        self.copies = {}            # CT -> hora de la última copia de su base
        self.touched = []           # (hora, CT, orden) de lo que cambia un CT
        self.faults = []            # reglas que se han saltado
        self.gone = []              # CT destruidos
        # Telegram
        self.messages, self.updates, self.offset = {}, [], 0
        self.silent = lambda now: False
        self.waits = 600            # lo que «tarda» cada consulta larga a Telegram

    # --- reloj ------------------------------------------------------------
    def time(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds

    # --- órdenes ----------------------------------------------------------
    def order(self, argv, input=None):
        argv = [str(a) for a in argv]
        if self.dead:
            raise Corte
        self.orders.append(argv)
        what = self.trap(argv) if self.trap else None
        if what == 'corte':
            if argv[:2] == ['pct', 'clone']:        # la copia a medias deja el candado en los dos
                self.do(argv, input)
                self.cts[int(argv[2])].lock, self.cts[int(argv[3])].lock = 'disk', 'create'
            self.dead = True
            raise Corte
        if what == 'falla':
            raise Falla('fallo provocado')
        if what == 'tarda':
            raise subprocess.TimeoutExpired(argv, 60)
        out = self.do(argv, input)
        if what == 'corte después':
            self.dead = True
            raise Corte
        if what == 'tarda después':
            raise subprocess.TimeoutExpired(argv, 60)
        return out

    def reboot(self):
        """Vuelve la luz: los CT que estaban en marcha arrancan otra vez."""
        self.dead = False
        self.now += 120

    def do(self, argv, input):
        if argv[0] == 'pct':
            return self.exec(int(argv[2]), argv[4:], input) if argv[1] == 'exec' else self.pct(argv[1:])
        if argv[0] == 'github':
            return json.dumps(self.answer(argv[1], argv[2]))
        return self.host(argv)

    def host(self, argv):
        if argv[:2] == ['systemctl', 'list-timers']:
            return json.dumps([])
        line = ' '.join(argv)
        if 'pgrep' in line:
            return self.copying
        if argv[0] == 'nproc':
            return '8\n'
        if argv[0] == 'awk':
            return '16000\n'
        if line.startswith('pvesh get /cluster/nextid'):
            free = next(n for n in range(100, 999) if n not in self.cts)
            return f'{self.next_id or free}\n'
        if line.startswith('pvesh get /storage'):
            return json.dumps([dict(storage=name, type='lvmthin', thinpool='data', vgname=name)
                               for name in self.storage])
        if line.startswith('pvesm status'):
            only = argv[argv.index('--storage') + 1] if '--storage' in argv else None
            rows = [f'{name} lvmthin active {total} {int(total * used / 100)} '
                    f'{int(total * (100 - used) / 100)} {used:.2f}%'
                    for name, (total, used, _) in self.storage.items() if only in (None, name)]
            return '\n'.join(['Name Type Status Total Used Available %'] + rows) + '\n'
        if argv[0] == 'lvs':
            return ''.join(f'  {name}|data|twi-aotz--|{used:.2f}|{meta:.2f}\n'
                           for name, (_, used, meta) in self.storage.items())
        if argv[0] == 'df':
            return 'Filesystem 1024-blocks Used Available Capacity Mounted\n/dev/x 100 12 88 12% /\n'
        raise AssertionError(f'orden del nodo sin simular: {line}')

    def pct(self, argv):
        verb = argv[0]
        if verb == 'list':
            return 'VMID Status Lock Name\n' + ''.join(
                f"{ct} {'running' if e.running else 'stopped'} {e.lock} {e.name}\n"
                for ct, e in sorted(self.cts.items()))
        ct = int(argv[1])
        if ct not in self.cts:
            raise Falla(f"Configuration file 'nodes/pve/lxc/{ct}.conf' does not exist")
        machine = self.cts[ct]
        if verb == 'config':
            return ''.join(f'{k}: {v}\n' for k, v in sorted(machine.conf.items())) \
                + (f'lock: {machine.lock}\n' if machine.lock else '')
        if verb == 'status':
            return f"status: {'running' if machine.running else 'stopped'}\n"
        if verb == 'listsnapshot':
            return ''.join(f'`-> {name} 2026-12-22 x\n' for name in machine.snaps) + '`-> current\n'
        if verb == 'unlock':
            machine.lock = ''
            return ''
        if machine.lock:
            raise Falla(f'CT is locked ({machine.lock})')
        self.change(ct, ' '.join(argv))
        if verb == 'snapshot':
            if argv[2] in machine.snaps:
                raise Falla('snapshot name already used')
            machine.snaps[argv[2]] = copy.deepcopy((machine.inside, machine.conf)) + (self.now,)
        elif verb == 'delsnapshot':
            if argv[2] not in machine.snaps:
                raise Falla('snapshot does not exist')
            del machine.snaps[argv[2]]
        elif verb == 'rollback':
            if ct in self.broken_rollback:
                raise Falla('rollback failed')
            if argv[2] not in machine.snaps:
                raise Falla('snapshot does not exist')
            if machine.running:
                raise Falla('CT is running')
            machine.inside, machine.conf = copy.deepcopy(machine.snaps[argv[2]][:2])
            self.restart(machine)
        elif verb in ('stop', 'start', 'reboot'):
            if verb == 'start' and machine.running or verb == 'stop' and not machine.running:
                raise Falla(f'CT already {verb}')
            machine.running = verb != 'stop'
            self.restart(machine)
        elif verb == 'set':
            for key, value in zip(argv[2::2], argv[3::2]):
                machine.conf[key.lstrip('-')] = value
        elif verb == 'clone':
            self.clone(machine, argv)
        elif verb == 'destroy':
            if machine.running:
                raise Falla('CT is running')
            if not machine.name.startswith('sandbox-'):
                self.faults.append(f'se ha borrado el CT ajeno {ct}')
            self.gone.append(ct)
            del self.cts[ct]
        else:
            raise AssertionError(f'pct sin simular: {argv}')
        return ''

    def clone(self, source, argv):
        new = int(argv[2])
        if new in self.cts:
            raise Falla(f'unable to create CT {new}: CT {new} already exists')
        name = argv[argv.index('--hostname') + 1]
        inside, conf = copy.deepcopy(source.snaps[argv[argv.index('--snapname') + 1]][:2])
        machine = Equipo(name, running=False)
        machine.inside, machine.conf = inside, dict(conf, hostname=name)
        # Así lo devuelve Proxmox de verdad: codificado y con un salto de línea al final.
        machine.conf['description'] = argv[argv.index('--description') + 1] + '%0A'
        machine.snaps = {}
        self.cts[new] = machine

    def restart(self, machine):
        for item in machine['containers'].values():
            item['made'] = self.now
        machine['stopped'].clear()

    def change(self, ct, what):
        self.touched.append((self.now, ct, what))

    # --- dentro de un CT ----------------------------------------------------
    def exec(self, ct, argv, input):
        if ct not in self.cts:
            raise Falla(f'CT {ct} does not exist')
        machine, line = self.cts[ct], ' '.join(argv)
        if not machine.running:
            raise Falla(f'CT {ct} not running')
        inside, files = machine.inside, machine['files']
        if 'test -s /etc/infra/key' in line:
            return 'si\n' if '/etc/infra/key' in files else ''
        if line.startswith('rm -f'):
            files.pop(argv[-1], None)
            return ''
        if 'if [ -f "$1" ]' in line:
            return 'si\n' + files[argv[-1]] if argv[-1] in files else 'no\n'
        if 'cat > "$1.tmp"' in line:
            files[argv[-1]] = input
            return ''
        if argv[0] == 'cat':
            if argv[1] not in files:
                raise Falla('No such file')
            return files[argv[1]]
        if argv[0] == 'python3' and argv[-1] == '/':            # qué bases de datos hay
            return json.dumps(dict(servidores=inside['servers'], nativos=[], ficheros=[]))
        if 'full-upgrade' in line:
            self.guarded(ct, 'antes_app_', 'sistema')
            inside['debian'] = re.search(r"/(\w+)/g'", line)[1]
            self.breaks(machine, self.bad.get(('debian', inside['debian'])))
            return ''
        if 'apt-get update' in line:
            return ''
        if line == 'apt-get -s upgrade':
            return ''.join(f'Inst {name} [{old}] ({new} Debian-Security:13/stable-security [amd64])\n'
                           for name, old, new in inside['pending'])
        if line.endswith('cat /usr/bin/update 2>/dev/null || true'):
            return ''
        if 'FROM //p' in line:
            return 'python:3.13-slim-trixie\n'
        if 'VERSION_CODENAME' in line:
            return f"debian {inside.get('debian', 'trixie')}\n"
        if 'cat /etc/apt/sources.list' in line:
            return f"deb http://deb.debian.org/debian {inside.get('debian', 'trixie')} main\n{inside.get('foreign', '')}\n"
        if argv[0] == 'dpkg-query' and 'Version' in line:
            return ''.join(f"{name}={p.get('version', '1')} installed\n" for name, p in sorted(inside['packages'].items()))
        if 'Conffiles' in line:                             # la configuración de lo que se va a quitar
            files[re.search(r'tar czf (\S+)', line)[1]] = 'configuración'
            inside['removed'] = {n: dict(p) for n, p in inside['packages'].items()}
            return ''
        if 'apt-get install' in line and '=' in line and 'force-conf' not in line:
            asked = dict(w.split('=') for w in line.split() if re.fullmatch(r'[a-z0-9.+-]+=[\w.+:~-]+', w) and w[0] != '-')
            there = all(self.mirror.get(name, '1') == v for name, v in asked.items())
            if 'install -s ' in line:
                return 'si\n' if there else 'no\n'
            self.change(ct, 'reinstalar')
            inside['packages'].update({n: inside['removed'][n] for n in asked})
            return ''
        if argv[0] == 'dpkg-query':
            return ''.join(f'{name} installed\n' for name in sorted(inside['packages']))
        if "apt list '~o'" in line:                          # los que su Debian ya no tiene
            return 'Listing...\n' + ''.join(f'{name}/now 1 amd64 [installed,local]\n' for name, p in inside['packages'].items() if p.get('old'))
        if line == 'apt-mark showmanual':
            return '\n'.join(name for name, p in inside['packages'].items() if not p.get('auto'))
        if line == 'dpkg --audit':
            return ''
        if 'test -x /usr/local/bin/npm' in line:
            return 'si\n' if '/usr/local/bin/npm' in files else ''
        if 'test -x /usr/local/bin/node' in line:
            return 'si\n' if '/usr/local/bin/node' in files else ''
        if 'node --version && npm --version' in line:
            return 'v24\n'
        if line.startswith('sh -c [ ! -s /etc/infra/compiladores ]') and 'update </dev/null' not in line:
            inside['packages'].update(inside.pop('away'))
            return ''
        if 'apt-get -s autoremove' in line:
            return ''.join(f'Purg {name} [1]\n' for name in sorted(self.purged(inside['packages'], [], True)))
        if 'apt-get' in line and ' purge ' in line:
            if 'showmanual | sort' in line:             # antes apunta los compiladores que se van
                away = self.purged(inside['packages'], ['linux-libc-dev'], False)
                inside['away'] = {p: inside['packages'][p] for p in away}
                inside['noted'] = sorted(p for p in away if not inside['packages'][p].get('auto'))
            gone = self.purged(inside['packages'], [w for w in line.split(' purge ')[-1].split() if w[0] != '-'],
                               '--autoremove' in line)
            if ' -s ' not in line.split(';')[-1]:
                self.guarded(ct, 'antes_app_', 'sobra')
                for name in gone:
                    del inside['packages'][name]
                    self.breaks(machine, self.bad.get(('sin', name)))
            return ''.join(f'Purg {name} [1]\n' for name in sorted(gone))
        if 'apt-get install' in line:
            self.guarded(ct, 'antes_parches_', 'parches')
            wanted = argv[argv.index('Dpkg::Options::=--force-confold') + 1:]
            for name, old, new in list(inside['pending']):
                if name in wanted:
                    inside['pending'].remove((name, old, new))
                    self.breaks(machine, self.bad.get((name, new)))
            return ''
        if argv[0] == 'df':
            return 'Filesystem 1M-blocks Used Available Capacity Mounted on\n/dev/x 8000M 1M 7000M 1% /\n'
        if line.startswith('systemctl --failed'):
            return ''.join(f'{unit} loaded failed failed\n' for unit in sorted(inside['failed']))
        if 'RestartCount' in line:
            return self.docker(ct, machine, line)
        if 'is-active' in line:
            name = re.search(r'is-active (\S+)', line)[1]
            return 'inactive\n' if name in machine['stopped'] else 'active\n'
        if argv[0] == 'ss':
            return ''.join(f'LISTEN 0 1 0.0.0.0:{p} 0.0.0.0:*\n' for p in sorted(inside['ports']))
        if "grep -l '\\.so" in line:
            return ''
        if 'ip -4 route' in line:
            return 'default via 192.168.1.1\n' if self.clone_net else ''
        if 'infra-report.service.d' in line:        # en el clon, el agente sin clave se salta su turno
            return ''
        if 'dhclient' in line or line.startswith('systemctl start'):
            return ''
        if 'systemctl stop' in line:
            machine['stopped'].add(line.rsplit(' ', 1)[-1])
            return ''
        if 'AdGuardHome --version' in line:
            return f"AdGuard Home, version v{inside['version']}\n"
        if 'AdGuardHome --update' in line:
            self.guarded(ct, 'antes_app_', 'app')
            inside['version'] = self.published['adguard']
            machine['stopped'].discard('AdGuardHome')
            self.breaks(machine, self.bad.get(('adguard', inside['version'])))
            return ''
        if 'streams' in (input or ''):
            return ''
        if argv[0] == 'trivy':
            ref = argv[argv.index('memory') + 1]
            if ref not in self.flaws:
                raise Falla('manifest unknown')
            many = zip(self.flaws[ref], ('CRITICAL', 'HIGH'))
            return json.dumps(dict(Results=[dict(Vulnerabilities=[
                dict(VulnerabilityID=f'CVE-{level}-{n}', PkgName='x', FixedVersion='2', Severity=level)
                for count, level in many for n in range(count)])]))
        if 'ip addr add' in line:
            return ''
        if argv[0] == 'curl':
            if not inside['web']:
                raise Falla('curl: (22) 502')
            return '<html></html>'
        if 'docker' in line or 'git ' in line:
            return self.docker(ct, machine, line)
        raise AssertionError(f'orden del CT sin simular: {line[:200]}')

    @staticmethod
    def purged(packages, asked, orphans):
        """Lo que apt se llevaría: lo pedido, lo que lo necesita y, si se pide, lo que queda huérfano."""
        gone = set(asked) & set(packages)
        while True:
            more = {n for n, p in packages.items() if n not in gone and gone & set(p.get('needs', ()))}
            if orphans:
                left = {need for n, p in packages.items() if n not in gone | more for need in p.get('needs', ())}
                more |= {n for n, p in packages.items() if p.get('auto') and n not in gone | left}
            if not more:
                return gone
            gone |= more

    def guarded(self, ct, prefix, what):
        """Antes de cambiar un CT de verdad tiene que haber snapshot y copia de su base."""
        self.change(ct, what)
        machine = self.cts[ct]
        if machine.name.startswith('sandbox-'):
            return
        if not any(name.startswith(prefix) for name in machine.snaps):
            self.faults.append(f'CT {ct}: {what} sin snapshot')
        if machine['servers'] and self.now - self.copies.get(ct, 0) > 3600:
            self.faults.append(f'CT {ct}: {what} sin copia de la base')

    def breaks(self, machine, how):
        if how == 'servicio':
            machine['failed'].add('roto.service')
        elif how == 'puerto':
            machine['ports'].discard('22')
        elif how == 'web':
            machine.inside['web'] = False
        elif how:
            for item in machine['containers'].values():
                item.update(self.behaviour(how))

    @staticmethod
    def behaviour(how):
        return dict(crash=25 if how == 'bucle' else 0, made=0,
                    health='unhealthy' if how == 'enfermo' else '',
                    state='exited' if how == 'muere' else 'running')

    # --- Docker -------------------------------------------------------------
    def seen(self, name, item):
        """Lo que diría «docker inspect» ahora: un bucle parece «en marcha» casi siempre."""
        runs = int((self.now - item['made']) // item['crash']) if item['crash'] else 0
        started = item['made'] + runs * item['crash']
        waking = self.now - item['made'] < item['slow']
        return dict(name=name, state='created' if waking else item['state'], restarts=runs, started=int(started),
                    health=item['health'], image=item['image'])

    def docker(self, ct, machine, line):
        items = {n: self.seen(n, c) for n, c in machine['containers'].items()}
        alive = {n: c for n, c in items.items() if c['state'] == 'running'}
        if not items and 'compose' not in line:
            return ''
        if 'docker image inspect' in line and '.Id' in line:
            if self.pruned:
                raise Falla('No such image')
            return 'sha256:x\n'
        if 'git rev-parse HEAD' in line and 'fetch' not in line:
            return machine['code'] + '\n'
        if 'RestartCount' in line:
            return ''.join(f"/{c['name']} {c['state']} {c['restarts']} {c['started']} {c['health']}\n"
                           for c in alive.values())
        if 'pip download' in line:              # las imágenes propias de Monitoring
            machine.inside['ready'] = re.search(r'cryptography==([\d.]+)', line)[1]
            return ''
        if 'mv app.new/wheels' in line:
            self.guarded(ct, 'antes_app_', 'propias')
            machine.inside['built'] = machine.inside.pop('ready')
        if 'cryptography.fernet' in line:
            if self.bad.get(machine.inside.get('built')) == 'mudo':
                raise Falla('no cifra')
            return ''
        if 'docker ps --format' in line:
            return ''.join(name + '\n' for name in alive)
        if 'docker start' in line:
            for item in machine['containers'].values():
                item.update(state='running', made=self.now)
            return ''
        if 'docker stop' in line:
            for item in machine['containers'].values():
                item['state'] = 'exited'
            return ''
        if '.Config.Cmd' in line:
            return ''.join(f'/{n} ["{dict(machine["servers"]).get(n, "node")}"]\n' for n in items)
        if 'docker exec' in line:                          # cuántas tablas hay
            return f"{machine['rows']}\n"
        if 'compose.project.working_dir' in line:
            return ''
        if '.State.Status' in line:
            return ''.join(f"{c['state']} {c['health']}".strip() + '\n' for c in items.values())
        composed = {n: c for n, c in machine['containers'].items() if c.get('ref')}
        if 'compose config' in line:
            return json.dumps(dict(services={self.service(n): dict(build='.') if '/' not in self.tag(n) and ':' not in
                                             self.tag(n) else dict(image=self.tag(n)) for n in items}))
        if 'com.docker.compose.service' in line:
            return ''.join(f"/{n} {c.get('ref') or self.tag(n)} {c.get('service') or self.service(n)}\n"
                           for n, c in machine['containers'].items())
        if 'compose exec -T collector' in line:             # qué piezas de Monitoring contestan
            return ''.join(c['service'] + '\n' for n, c in composed.items()
                           if n in alive and self.bad.get(c['image']) != 'mudo')
        if 'docker pull' in line:
            for ref, digest in re.findall(r"docker pull -q (\S+) .*?grep -qF (sha256:\S+)", line):
                if self.registry[ref] != digest:
                    raise Falla('la imagen bajada no es la probada')
                machine.inside.setdefault('local', {})[ref] = digest
            return ''
        if 'sed -i' in line:
            for ref in re.findall(r'\\1([\w./:-]+)[|]', line):
                machine.inside.setdefault('compose', {})[ref.rpartition(':')[0]] = ref
            if 'compose up' not in line:
                return ''
        if 'docker image rm' in line:
            return ''
        if composed and '.RepoDigests' in line:
            tag = re.search(r"'([\w./:-]+)'$", line)[1]
            return json.dumps([f"{tag.rpartition(':')[0]}@{c['image']}" for c in composed.values() if c['ref'] == tag])
        if composed and 'compose up' in line:
            self.guarded(ct, 'antes_app_', 'plataforma')
            for item in composed.values():
                ref = machine.inside.get('compose', {}).get(item['ref'].rpartition(':')[0], item['ref'])
                if ref != item['ref'] or item['state'] != 'running':
                    image = machine.inside.get('local', {}).get(ref, item['image'])
                    item.update(self.behaviour(self.bad.get(image)), ref=ref, image=image, made=self.now)
            return ''
        if 'imagetools' in line:
            tag = re.search(r"'([\w./:-]+)'$", line)[1]
            if tag not in self.registry:
                raise Falla('no existe en el registro')
            return json.dumps(dict(digest=self.registry[tag]))
        if '.RepoDigests' in line:
            tag = re.search(r"'([\w./:-]+)'$", line)[1]
            used = [c['image'] for n, c in machine['containers'].items() if self.tag(n) == tag]
            return json.dumps([f'{tag}@{used[0]}'] if used else [])         # Docker 29: también las propias
        if "'{{.Image}} {{.Config.Image}}'" in line:
            return ''.join(f'{c["image"]} {self.tag(n)}\n' for n, c in items.items())
        if "'{{.Name}} {{.Config.Image}}'" in line:
            return ''.join(f'/{n} {self.tag(n)}\n' for n in items)
        if '.Created' in line:
            return '2026-12-20T10:00:00Z\n'
        if "'{{.Config.Image}}'" in line:
            return ''.join(self.tag(n) + '\n' for n in items)
        if 'git rev-list' in line and '..' in line:        # lo que GitHub lleva por delante de este equipo
            have, published = line.rsplit(' ', 1)[-1].split('..')
            return '' if have == published else f"{published}\n{(self.github or {}).get('sha', '')}\n"
        if 'rev-list --parents' in line:
            return f"{self.registry['codigo']} {self.github['main']} {self.github['sha']}\n"
        if 'git merge-tree' in line:                       # solo pregunta cómo quedaría
            return '0 nuevo viejo\n'
        if 'git diff -U0' in line:
            return ''
        if 'git checkout -q' in line:                      # solo en el clon: la unión que se prueba
            if not machine.name.startswith('sandbox-'):
                raise AssertionError('código de prueba en un CT de verdad')
            machine.inside['code'] = 'c10'
            return ''
        if 'git status' in line or 'git reset' in line:
            if 'git reset' in line:
                machine.inside['code'] = line.rsplit(' ', 1)[-1]
            return ''
        if 'git fetch' in line:
            return f"{machine['code']} {self.registry.get('codigo', machine['code'])}\n"
        if 'git log' in line:
            return 'cambio\n'
        if 'git merge' in line:
            self.guarded(ct, 'antes_app_', 'codigo')
            machine.inside['code'] = self.registry['codigo']
            return ''
        if 'compose build' in line:             # solo cambia la imagen propia
            return ''
        if 'compose pull' in line:
            machine.inside['pulled'] = True
            return ''
        if 'docker tag' in line:
            machine.inside.setdefault('back', {})[line.rsplit(' ', 1)[-1]] = line.split()[-2]
            machine.inside['pulled'] = False
            return ''
        if 'compose up' in line:
            self.guarded(ct, 'antes_app_', 'imagen')
            for name, item in machine['containers'].items():
                tag = self.tag(name)
                wanted = self.registry.get(tag, item['image']) if machine.inside.get('pulled') \
                    else machine.inside.get('back', {}).get(tag, item['image'])
                if wanted != item['image'] or item['state'] != 'running':
                    how = self.bad.get(wanted)
                    item.update(self.behaviour(how), image=wanted, made=self.now)
                    machine.inside['web'] = how != 'web'
            return ''
        raise AssertionError(f'docker sin simular: {line[:200]}')

    @staticmethod
    def service(name):
        return name.split('-')[-2] if name.count('-') > 1 else name

    @staticmethod
    def tag(name):
        return {'tienda-db-1': 'mysql:8', 'tienda-app-1': 'tienda-app'}.get(name, name)

    # --- GitHub --------------------------------------------------------------
    def hub(self, method, path, body=None):
        """Una propuesta del agente en el repositorio de la tienda, si la casa la tiene."""
        return json.loads(self.order(['github', method, path, json.dumps(body)]))

    def answer(self, method, path):
        mine = self.github
        if not mine or '/tienda/' not in path:
            return []
        if method == 'PUT':
            mine['state'], self.registry['codigo'] = 'merged', 'fff0001'
            return dict(merged=True)
        if method == 'PATCH':
            mine['state'] = 'closed'
        if method != 'GET' and '/pulls/' not in path:
            return {}
        done = mine['state'] == 'merged'
        pull = dict(number=7, state='closed' if done else mine['state'], merged=done, title='Imagen al día', body='',
                    merged_at='2026-12-20T10:00:00Z' if done else None, html_url='https://github.com/usuario/tienda/pull/7',
                    head=dict(ref='agente/imagen-1', sha=mine['sha'], repo=dict(full_name='usuario/tienda')))
        if '/files' in path:
            return [dict(filename='Dockerfile', status='modified', patch='@@\n-FROM a:1\n+FROM a:2')]
        return [pull] if 'state=all' in path else pull

    # --- Telegram -----------------------------------------------------------
    def post(self, method, body, files=None):
        if self.dead:
            raise Corte
        if self.silent(self.now):
            raise OSError('sin conexión con Telegram')
        if method == 'getUpdates':
            self.now += self.waits if body.get('timeout') else 0
            self.offset = max(self.offset, body.get('offset', 0))
            return [u for u in self.updates if u['update_id'] >= self.offset]
        if method == 'sendMessage':
            ident = len(self.messages) + 1
            self.messages[ident] = dict(text=body['text'], first=body['text'], at=self.now,
                                        keys=body.get('reply_markup'))
            return dict(message_id=ident)
        if method == 'editMessageText':
            self.messages[body['message_id']].update(text=body['text'], keys=body.get('reply_markup'))
        return {}

    def texts(self):
        return [m['text'] for m in self.messages.values()]

    def press(self, label, containing=''):
        """El usuario pulsa un botón de la última tarjeta que lo tenga."""
        for ident, message in reversed(self.messages.items()):
            for row in (message['keys'] or {}).get('inline_keyboard', []):
                for button in row:
                    if button['text'] == label and containing in message['text']:
                        number = 1 + max([u['update_id'] for u in self.updates], default=0)
                        self.updates.append(dict(update_id=number, callback_query=dict(
                            id=str(number), data=button['callback_data'], **{'from': dict(id=ME)},
                            message=dict(message_id=ident, chat=dict(id=ME)))))
                        return ident
        raise AssertionError(f'no hay ningún botón «{label}» en una tarjeta con «{containing}»')

    def write(self, text, user=ME, chat=ME, at=None):
        """El usuario (u otro) escribe en el chat."""
        number = 1 + max([u['update_id'] for u in self.updates], default=0)
        self.updates.append(dict(update_id=number, message=dict(
            message_id=9000 + number, date=int(at or self.now), text=text,
            **{'from': dict(id=user)}, chat=dict(id=chat))))
        return number

    # --- hacerse pasar por los módulos ----------------------------------------
    def replace(self, *modules):
        """Los módulos dados creen que «subprocess» y el reloj son los de verdad."""
        house = self

        class Moment(datetime.datetime):
            @classmethod
            def now(cls, tz=None):
                return cls.fromtimestamp(house.now, tz)

        fake = mock.MagicMock(wraps=datetime)
        fake.datetime, fake.timedelta = Moment, datetime.timedelta
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch('time.sleep', self.sleep))
        stack.enter_context(mock.patch('time.time', self.time))
        stack.enter_context(mock.patch('os.fsync', lambda handle: None))
        for module in modules:
            for name, value in (('subprocess', Procesos(self)), ('datetime', fake), ('dt', fake)):
                if hasattr(module, name):
                    stack.enter_context(mock.patch.object(module, name, value))
        return stack


class Procesos:
    """Hace de módulo «subprocess»."""
    PIPE, TimeoutExpired = subprocess.PIPE, subprocess.TimeoutExpired
    CalledProcessError = subprocess.CalledProcessError

    def __init__(self, house):
        self.house = house

    def run(self, argv, input=None, **options):
        try:
            out, code, error = self.house.order(argv, input), 0, ''
        except Falla as exc:
            out, code, error = '', 1, str(exc)
        return subprocess.CompletedProcess(argv, code, out, error)

    def check_output(self, argv, **options):
        try:
            return self.house.order(argv)
        except Falla as exc:
            raise subprocess.CalledProcessError(1, argv, '', str(exc)) from exc

    def Popen(self, argv, **options):
        house = self.house

        class Volcado:
            returncode = 0

            def __enter__(self):
                try:
                    house.order(argv)
                    house.copies[int(argv[2])] = house.now
                    self.stdout = io.BytesIO(b'volcado')
                except Falla:
                    self.stdout, self.returncode = io.BytesIO(b''), 1
                return self

            def __exit__(self, *_):
                return False

            def kill(self):
                pass
        return Volcado()
