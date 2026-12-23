"""Lo único que la IA puede mirar durante una investigación: un menú cerrado de consultas de lectura.

Cada consulta es una orden fija; lo que escribe la IA solo entra como argumento, después de comprobarlo,
y nunca como parte de una orden. Todo sale sin direcciones, correos ni claves. No hay ninguna que lea
ficheros de ajustes, claves, bases de datos ni registros de visitas. Lo de fuera lo descarga el lector
aislado (bot/lector.py) de los sitios del catálogo (bot/fuentes.py).
"""
import base64
import datetime as dt
import json
import re
import subprocess
import urllib.parse
from pathlib import Path

import politicas
from historial import redact

from . import aplicabilidad, autonomia, fallos, fuentes, lector
from .comun import APPS, CFG, DEPLOY
from .mecanico import tool

NAME = re.compile(r'[A-Za-z0-9][\w.+@:/-]{0,120}')
HOME = Path(__file__).resolve().parent.parent
SECRET = re.compile(r'(?i)(?:^|/)(?:\.|.*(?:secret|credencial|credential|password|clave|token|\.env|\.pem$|\.key$|id_rsa))')
TEXTUAL = re.compile(r'(?i)(?:\.(?:py|js|jsx|ts|tsx|mjs|cjs|json|ya?ml|toml|txt|md|sh|html|css|go|java|kt|php|rb|rs|cs|cfg|ini|gradle|xml|mod|sum|lock)'
                     r'|(?:^|/)(?:Dockerfile[\w.-]*|Makefile|Gemfile))$')
KEV = Path('/var/lib/analisis-cve/kev.json')
ERRORS_ONLY = r'error|fail|fatal|exception|denied|refused|timeout|unhealthy|killed|no space'
TOOLS = [
    tool('equipo', 'Recursos, sistema, disco y tiempo en marcha de un equipo', equipo='número o nombre'),
    tool('historial', 'Las últimas intervenciones de Atalaya en un equipo y cómo acabaron', equipo='número o nombre, o «todos»'),
    tool('intervencion', 'Una intervención entera, paso a paso, con sus tiempos y su error', id='el identificador que da «historial»'),
    tool('fallos', 'Los fallos de seguridad que siguen en un equipo', equipo='número o nombre',
         filtro='texto que debe aparecer (CVE, paquete o contenedor), o vacío para el resumen'),
    tool('componente', 'Qué lleva un contenedor o el sistema de un equipo: imagen, sistema y versión de un paquete', equipo='número o nombre',
         componente='nombre del contenedor, o «Paquetes del CT»', paquete='nombre del paquete, o vacío'),
    tool('contenedores', 'Los contenedores de un equipo, con su imagen y su estado', equipo='número o nombre'),
    tool('registro', 'Las líneas de error recientes de un contenedor', equipo='número o nombre', contenedor='nombre'),
    tool('servicio', 'El estado de un servicio de systemd y sus últimos avisos', equipo='número o nombre', servicio='nombre'),
    tool('paquete', 'Un paquete de Debian en un equipo: versión instalada y disponible, quién lo necesita y qué se iría al quitarlo',
         equipo='número o nombre', paquete='nombre'),
    tool('comprobar', 'Mira en un equipo si se cumplen unas condiciones concretas', equipo='número o nombre, o 105/contenedor',
         condiciones='que:sobre=valor, separadas con «;». ' + '; '.join(f'{k}: {v}' for k, v in aplicabilidad.HELP.items())),
    tool('fuentes', 'Qué dicen de un CVE las fuentes oficiales: la distribución que mantiene el paquete, con sus notas, las demás distribuciones, NVD, CVE.org, CISA KEV, EPSS, OSV y GitHub. '
         'Señala si se contradicen', id='por ejemplo CVE-2026-1234'),
    tool('leer', 'Abre una página que ya haya salido en una respuesta y busca en ella', enlace='F1, E3 o la dirección tal como salió', buscar='palabras separadas con «;», o vacío para el principio'),
    tool('novedades', 'Qué cambió entre dos versiones: el changelog de Debian o las notas de versión del proyecto', ecosistema='debian | npm | pypi | crates | go | github',
         paquete='nombre, o propietario/repositorio en github', desde='versión que hay, o vacío', hasta='versión que interesa, o vacío'),
    tool('incidencias', 'Problemas que otros han contado en el repositorio público de un proyecto. Son pistas, no pruebas', repositorio='propietario/nombre', palabras='pocas y públicas'),
    tool('soporte', 'Hasta cuándo tiene soporte cada versión de un producto', producto='en minúsculas: debian, nodejs, mysql, grafana'),
    tool('publicadas', 'Las versiones publicadas de un paquete', ecosistema='debian | ubuntu | alpine | npm | pypi | docker | go | crates | rubygems | packagist | maven', paquete='nombre'),
    tool('proyecto', 'Un fichero del código de una aplicación, o la lista de ficheros si no se dice cuál', proyecto='nombre', ruta='fichero, o vacío'),
    tool('buscar', 'Busca un texto en el código de una aplicación', proyecto='nombre', texto='texto literal'),
    tool('propuestas', 'Las propuestas de cambio de una aplicación, abiertas y cerradas', proyecto='nombre'),
    tool('pendientes', 'Lo que Atalaya tiene programado o esperando, y lo que está bloqueado'),
    tool('atalaya', 'Busca un texto en el código de la propia Atalaya y enseña lo que hay alrededor', texto='texto literal')]
OUTSIDE = ('fuentes', 'leer', 'novedades', 'incidencias', 'soporte')


class Unknown(RuntimeError):
    """La pregunta no se puede contestar, y se dice por qué."""


def when(at):
    return dt.datetime.fromtimestamp(at).strftime('%d/%m %H:%M')


def known_attacked(ident):
    """Lo que dice CISA de ese CVE, según la última lista descargada."""
    found = fallos.load(KEV) or {}
    return next((row for row in found.get('vulnerabilities') or [] if row.get('cveID') == ident), None)


def own_names(machines):
    """Lo que no puede salir nunca: tus proyectos, repositorios, dominios y equipos, menos los que se llaman como un programa público."""
    mine = [*DEPLOY, *(s.get('repo') for s in DEPLOY.values()), *(str(s.get('repo') or '').split('/')[0] for s in DEPLOY.values()), *(CFG.get('webs') or {})]
    public = re.sub(r'[^a-z0-9]', '', ' '.join([*(CFG.get('apps') or {}), *(str(a.get('repo')) for a in APPS.values())]).lower())
    return [name for name in mine if name] + [name for _, name in machines if re.sub(r'[^a-z0-9]', '', name.lower()) not in public]


class Consultas:
    def __init__(self, bot, read=None, home=HOME, case=None):
        self.bot, self.home, self.sites = bot, home, (case or {}).get('sitios') or []
        self.case, self.by_hand = case or {}, set()
        self.sources = fuentes.Fuentes(read or lector.Lector(fuentes.SITES, sound=lambda: lector.escapes(self.inner_places())).read, own_names(bot.machines()), known_attacked)
        self.checks, self.fetch = aplicabilidad.Comprobador(bot), self.sources.data

    def inner_places(self):
        """A dónde no debería llegar quien descarga: al propio nodo por su red."""
        where = self.bot.node.host('hostname', '-I').split()
        return [f'{ip},22' for ip in where if ':' not in ip][:2]

    def tools(self):
        return TOOLS

    def answer(self, name, inputs):
        """(texto ya limpio, si ha contestado). Nunca lanza un error: se lo cuenta a quien pregunta."""
        known = next((t for t in TOOLS if t['name'] == name), None)
        if not known:
            return 'Esa consulta no existe.', False
        fields = known['input_schema']['required']
        try:
            text = getattr(self, 'q_' + name)(*(str(inputs.get(field) or '').strip()[:200] for field in fields))
        except (Unknown, lector.Fallo, aplicabilidad.Mal) as exc:
            return str(exc), False
        except (*politicas.ERRORS, TypeError, AttributeError, LookupError) as exc:
            return 'No se ha podido consultar: ' + redact(str(exc), names=True)[-300:], False
        if name in OUTSIDE and text.strip():    # es público, y limpiarlo rompería enlaces y versiones
            return text, True
        return (redact(text, names=True), True) if text.strip() else ('No hay nada.', False)

    # --- comprobar lo que pide ----------------------------------------------------------
    def machine(self, name):
        for ct, title in self.bot.machines():
            if name.lower() in (str(ct), title.lower(), f'ct {ct}'):
                return ct
        raise Unknown('Ese equipo no existe. Hay: ' + ', '.join(f'{ct} ({title})' for ct, title in self.bot.machines()))

    @staticmethod
    def named(text, what):
        if not NAME.fullmatch(text) or '..' in text:
            raise Unknown(f'Ese nombre de {what} no es válido.')
        return text

    def project(self, name):
        spec = DEPLOY.get(name)
        if not spec or not spec.get('repo') or not self.bot.hub:
            raise Unknown('Ese proyecto no existe. Hay: ' + ', '.join(n for n, s in DEPLOY.items() if s.get('repo')))
        return spec

    # --- equipos ------------------------------------------------------------------------
    def q_equipo(self, equipo):
        ct = self.machine(equipo)
        conf = self.bot.node.host('pct', 'config', str(ct))
        kept = [line for line in conf.splitlines() if re.match(r'(?:cores|memory|swap|rootfs|unprivileged|lock|features):', line)]
        inside = self.bot.node.run(ct, 'sh', '-c', '. /etc/os-release; echo "sistema: $PRETTY_NAME"; uptime; df -h / /var/lib/docker 2>/dev/null')
        return '\n'.join([f'CT {ct}', *kept, inside])

    def notice(self, op):
        """Ver lo que ya hizo una persona con esto mismo es una pista, y así se contará."""
        if autonomia.by_hand(op, self.case.get('firma', '')):
            self.by_hand.add(op['id'])

    def q_historial(self, equipo):
        ct = None if equipo.lower() == 'todos' else self.machine(equipo)
        rows = []
        for op in self.bot.policy.journal.operations(ct)[-25:]:
            self.notice(op)
            took = f" · {round((op['fin'] - op['inicio']) / 60)} min" if 'fin' in op else ''
            rows.append(f"{op['id']} · {when(op['inicio'])} · CT {op.get('ct')} · {op.get('tipo')} · {op.get('resultado', 'en marcha')}{took}"
                        + (f" · {op['motivo']}" if op.get('motivo') else '') + (f" · {op['texto'][:240]}" if op.get('texto') else ''))
        return '\n'.join(rows)

    def q_intervencion(self, ident):
        op = next((op for op in self.bot.policy.journal.operations() if op['id'] == ident), None)
        if not op:
            raise Unknown('Ese identificador no existe.')
        self.notice(op)
        steps = [f"{when(at)} {step}" for step, at in op['pasos']]
        rest = {k: v for k, v in op.items() if k not in ('pasos', 'inicio', 'fin', 'id')}
        return '\n'.join([f"empieza {when(op['inicio'])}", *steps, f"acaba {when(op['fin'])}" if 'fin' in op else 'sin acabar',
                          json.dumps(rest, ensure_ascii=False)])

    def q_fallos(self, equipo, filtro):
        ct = self.machine(equipo)
        rows = [r for r in fallos.active(ct) if filtro.lower() in f"{r['cve']} {r['paquete']} {r['componente']}".lower()]
        if not filtro:
            count = {}
            for r in fallos.once(rows):
                key = (r['componente'], r['paquete'], r['prioridad'], 'con corrección' if r['corregida'] != '—' else 'sin corrección')
                count[key] = count.get(key, 0) + 1
            top = sorted(count.items(), key=lambda kv: (fallos.ORDER.get(kv[0][2], 4), -kv[1]))
            return '\n'.join(f"{' · '.join(key)}: {n}" for key, n in top[:70])
        return '\n'.join(f"{r['cve']} · {r['prioridad']} · {r['componente']} · {r['paquete']} {', '.join(r['versiones'])} · "
                         f"corregido en {r['corregida']} · {fallos.STATES.get(r['estado'], r['estado'])} · desde {when(r['desde'])} · "
                         f"{r['situacion']} · {r['titulo']}" for r in rows[:40])

    def q_componente(self, equipo, componente, paquete):
        ct = self.machine(equipo)
        seen = (fallos.read(ct) or {}).get('cobertura', {})
        if componente not in seen:
            raise Unknown('Ese componente no existe. Hay: ' + ', '.join(seen))
        out = [json.dumps(seen[componente], ensure_ascii=False)]
        for result in (fallos.load_inventory(ct).get(componente) or {}).get('Results') or []:
            for package in result.get('Packages') or []:
                if paquete and paquete.lower() in package['Name'].lower():
                    out.append(f"{package['Name']} {fallos.full_version(package)} · {result.get('Type')} · {package.get('FilePath') or result.get('Target', '')}"
                               + (f" · de {package['SrcName']}" if package.get('SrcName') else ''))
        return '\n'.join(out[:60]) + ('\nEse paquete no está.' if paquete and len(out) == 1 else '')

    def q_contenedores(self, equipo):
        return self.bot.node.run(self.machine(equipo), 'sh', '-c', "docker ps -a --format '{{.Names}} · {{.Image}} · {{.Status}}'")

    def q_registro(self, equipo, contenedor):
        ct, name = self.machine(equipo), self.named(contenedor, 'contenedor')
        return self.bot.node.run(ct, 'sh', '-c', f'docker logs --since 24h --tail 3000 "$1" 2>&1 | grep -iE "{ERRORS_ONLY}" | tail -40', 'sh', name)

    def q_servicio(self, equipo, servicio):
        ct, name = self.machine(equipo), self.named(servicio, 'servicio')
        return self.bot.node.run(ct, 'sh', '-c', 'systemctl show "$1" -p Id,ActiveState,SubState,Result,NRestarts,ExecMainStatus,ActiveEnterTimestamp; '
                                 'journalctl -u "$1" -p warning -n 30 --no-pager -o cat 2>/dev/null', 'sh', name)

    def q_paquete(self, equipo, paquete):
        ct, name = self.machine(equipo), self.named(paquete, 'paquete')
        return self.bot.node.run(ct, 'sh', '-c', (
            'export LC_ALL=C; dpkg-query -W -f \'${Package} ${Version} ${db:Status-Status} (de ${source:Package})\\n\' "$1" 2>&1; '
            'apt-cache policy "$1" | head -12; echo "== lo necesitan"; apt-cache rdepends --installed "$1" | tail -n +3 | head -40; '
            'echo "== se iría al quitarlo"; apt-get -s purge "$1" 2>/dev/null | sed -n "s/^Purg //p" | head -60'), 'sh', name)

    # --- fuera ----------------------------------------------------------------------------
    def q_comprobar(self, equipo, condiciones):
        where, _, part = equipo.partition('/')
        ct, part = self.machine(where), part.strip() or 'Paquetes del CT'
        seen = (fallos.read(ct) or {}).get('cobertura', {})
        if part not in seen:
            raise Unknown('Ese componente no existe. Hay: ' + ', '.join(seen))
        site = dict(ct=ct, componente=part, tipo=str(seen[part].get('sistema', '')).split(' ')[0].lower())
        return self.checked(site, condiciones)

    def checked(self, site, condiciones):
        out = []
        for name, about, value in aplicabilidad.conditions(condiciones):
            found = self.checks.observe(site, name, about)
            good = aplicabilidad.meets(name, value, found, self.checks.compare(site))
            out.append(f"{name}{':' + about if about else ''}={value}: {'se cumple' if good else 'no se puede saber' if good is None else 'no se cumple'} (hay {found if found is not None else '¿?'})")
        return '\n'.join(out)

    def q_fuentes(self, ident):
        owners = dict.fromkeys(who for site in self.sites if ident in site['cves'] or not fuentes.CVE.fullmatch(ident) for who in aplicabilidad.owners(site))
        text, good = self.sources.about(ident, tuple(owners))
        if not good:
            raise Unknown(text)
        return text

    def q_leer(self, enlace, buscar):
        return self.sources.open(enlace, buscar)[0]

    def q_novedades(self, ecosistema, paquete, desde, hasta):
        return self.sources.news(ecosistema.lower(), paquete, desde, hasta)[0]

    def q_incidencias(self, repositorio, palabras):
        return self.sources.issues(repositorio, palabras)[0]

    def q_soporte(self, producto):
        return self.sources.support(producto)[0]

    def q_publicadas(self, ecosistema, paquete):
        name, ecosistema = self.named(paquete, 'paquete'), ecosistema.lower()
        self.sources.guard(name)
        quoted = urllib.parse.quote(name, safe='@')
        if ecosistema == 'npm':
            found = self.fetch('https://registry.npmjs.org/' + quoted, 40_000_000)
            times = sorted(((at, v) for v, at in found.get('time', {}).items() if v not in ('created', 'modified')), reverse=True)
            return json.dumps(found.get('dist-tags')) + '\n' + '\n'.join(f'{v} · {at[:10]}' for at, v in times[:25])
        if ecosistema == 'pypi':
            found = self.fetch(f'https://pypi.org/pypi/{quoted}/json', 40_000_000)
            rows = sorted(((files[0]['upload_time'][:10], v) for v, files in found['releases'].items() if files), reverse=True)
            return f"última: {found['info']['version']}\n" + '\n'.join(f'{v} · {at}' for at, v in rows[:25])
        if ecosistema == 'debian':
            found = self.fetch('https://api.ftp-master.debian.org/madison?f=json&package=' + quoted)
            rows = [f'{suite}: {", ".join(versions)}' for pkg in found for suites in pkg.values() for suite, versions in suites.items()]
            return '\n'.join(rows)
        if ecosistema == 'docker':
            repo = name.split(':')[0]
            repo = repo if '/' in repo else 'library/' + repo
            found = self.fetch(f'https://hub.docker.com/v2/repositories/{repo}/tags?page_size=60&ordering=last_updated')
            return '\n'.join(f"{t['name']} · {str(t.get('last_updated'))[:10]}" for t in found['results'])
        return self.sources.versions(ecosistema, name)

    # --- código -----------------------------------------------------------------------------
    def q_proyecto(self, proyecto, ruta):
        spec = self.project(proyecto)
        if not ruta:
            tree = self.bot.hub('GET', f"/repos/{spec['repo']}/git/trees/HEAD?recursive=1")['tree']
            return '\n'.join(x['path'] for x in tree if x['type'] == 'blob' and self.public(x['path']))
        if not self.public(ruta) or ruta.startswith('/') or '..' in ruta:
            raise Unknown('Ese fichero no se puede leer.')
        found = self.bot.hub('GET', f"/repos/{spec['repo']}/contents/{urllib.parse.quote(ruta)}")
        return base64.b64decode(found['content']).decode('utf-8', 'replace')

    @staticmethod
    def public(path):
        return bool(TEXTUAL.search(path)) and not SECRET.search(path)

    def q_buscar(self, proyecto, texto):
        spec = self.project(proyecto)
        if len(texto) < 3:
            raise Unknown('Busca un texto más largo.')
        query = urllib.parse.quote(f'"{texto}" repo:{spec["repo"]}'.replace('""', '"'))
        found = self.bot.hub('GET', f'/search/code?per_page=20&q={query}')
        return '\n'.join(x['path'] for x in found['items'] if self.public(x['path']))

    def q_propuestas(self, proyecto):
        spec = self.project(proyecto)
        out = []
        for pull in self.bot.hub('GET', f"/repos/{spec['repo']}/pulls?state=all&sort=created&direction=desc&per_page=15"):
            state = 'integrada' if pull.get('merged_at') else 'abierta' if pull['state'] == 'open' else 'cerrada sin entrar'
            out.append(f"{pull['number']} · {state} · {pull['created_at'][:10]} · {pull['head']['ref']} · {pull['title']}\n"
                       + ' '.join((pull.get('body') or '').split())[:300])
        refused = self.bot.state.get('refused', {}).get(str(spec['ct']))
        return '\n'.join(out + ([f'La última prueba no salió bien: {refused}'] if refused else []))

    def q_pendientes(self):
        rows = [f"{row['estado']}: {row['que']}" + (f" ({when(row['cuando'])})" if row['cuando'] else '') for row in self.bot.waiting()]
        return '\n'.join(rows + [f"Bloqueado: CT {ct}: {why.get('motivo')}" for ct, why in self.bot.policy.blocks().items()]) or 'No hay nada pendiente.'

    def q_atalaya(self, texto):
        if len(texto) < 3:
            raise Unknown('Busca un texto más largo.')
        out = []
        for path in sorted([*self.home.glob('*.py'), *self.home.glob('bot/*.py'), *self.home.glob('inventory/analisis-central.py')]):
            lines = path.read_text(encoding='utf-8', errors='replace').splitlines()
            last = -1
            for n, line in enumerate(lines):
                if texto.lower() in line.lower() and n > last:
                    last = n + 6
                    out.append(f'{path.relative_to(self.home).as_posix()}:{n + 1}\n' + '\n'.join(lines[max(0, n - 3):last]))
                    if len(out) >= 6:
                        return '\n\n'.join(out)
        return '\n\n'.join(out)
