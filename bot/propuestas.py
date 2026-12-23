"""Las propuestas del agente: se prueban en un clon y, si solo cambian versiones, entran solas.

Cada carril lleva su tarjeta y no hace esperar a los otros: el código y la imagen propia, la imagen
fijada de terceros (en un equipo con mercado, solo los sábados) y la base de datos (siempre con botón).
"""
import datetime as dt
import html
import json
import re
import sys
import urllib.parse

import politicas
from historial import redact
from .comun import AGENTS, DATABASES, DEPLOY, WAIT, automatic
from .textos import pinned, proposal, short, undeployed

LANES = {'etiqueta': 'etiqueta-', 'desplegar': 'pr-', 'base': 'base-'}       # carril -> cómo se recuerda
VERSIONS = ('dependencias', 'mayores', 'paquete', 'imagen', 'etiqueta')      # lo demás espera al botón
LISTS = re.compile(r'(?:[\w.@-]+/)*(?:package(?:-lock)?\.json|requirements[\w-]*\.txt|Dockerfile(?:\.(?!sh$)\w+)?|'
                   r'(?:docker-)?compose[\w.-]*\.ya?ml)')
COMPOSE = re.compile(r'(?:docker-)?compose[\w.-]*\.ya?ml$')
FRIDAY, SATURDAY = 4, 5
TRIES = 2               # recetas que puede corregir el agente antes de dejarlo


def lane(pull):
    kind = pull['head']['ref'].partition('/')[2].partition('-')[0]
    return kind if kind in ('base', 'etiqueta') else 'desplegar'


def borrowed(files):
    """¿Solo cambia la versión de imágenes que hace otro? Entonces no hay nada que construir."""
    return bool(files) and all(COMPOSE.search(f['filename']) and images_only(f.get('patch') or '') for f in files)


def images_only(patch):
    lines = [x[1:].strip() for x in patch.split('\n') if x[:1] in ('+', '-') and x[:3] not in ('+++', '---')]
    return bool(lines) and all(re.match(r'image:\s', x) for x in lines)


def beyond_versions(files):
    """Por qué lo tiene que ver alguien, o '' si solo cambian versiones."""
    if not files or len(files) >= 100:
        return 'No se puede leer entera la lista de cambios.'
    for file in files:
        name = file['filename']
        if file.get('status') != 'modified' or not LISTS.fullmatch(name):
            return f'Cambia algo más que versiones ({name}).'
        if not COMPOSE.search(name):
            continue
        if not images_only(file.get('patch') or ''):
            return f'Cambia la configuración de los contenedores ({name}).'
        if DATABASES.search('\n'.join(x for x in file['patch'].split('\n') if x[:1] in ('+', '-'))):
            return 'Cambia la versión de una base de datos.'
    return ''


class Propuestas:
    def projects(self, now):
        """Ofrece integrar lo que propone el agente o desplegar lo ya integrado."""
        cts = dict(self.node.eligible())
        for name, spec in DEPLOY.items():
            if spec['ct'] not in cts or not spec.get('repo'):
                continue
            try:
                self.project(name, spec, now)
            except politicas.ERRORS as exc:
                print(f'{name}: {exc}', file=sys.stderr, flush=True)

    def project(self, name, spec, now):
        pulls = self.hub('GET', f"/repos/{spec['repo']}/pulls?state=all&sort=created"
                                '&direction=desc&per_page=30') if self.hub else []
        # Una rama con ese nombre en la copia de otra persona no es del agente.
        ours = [p for p in pulls if p['head']['ref'].startswith('agente/')
                and str((p['head'].get('repo') or {}).get('full_name')).lower() == spec['repo'].lower()]
        have, published = self.heads(spec)
        changes = []
        if have != published:
            changes = [c for c in self.git(spec, f'git log --format=%s {have}..{published}')
                       .split('\n') if c]     # vacío: el CT va por delante
        waiting = [p for p in ours if p['state'] == 'open']
        for pull in waiting + [p for p in ours[:1] if p not in waiting]:
            self.track(name, pull, have == published, now)
        self.note('codigo:' + name, len(changes), now,
                  dict(tipo='codigo', repo=name, sin_desplegar=len(changes),
                       url=f"https://github.com/{spec['repo']}/commits"))   # fija: una serie
        if self.locked(spec['ct']):
            return
        for kind, prefix in LANES.items():
            mine = [p for p in waiting if lane(p) == kind]
            if mine:
                self.consider(kind, name, spec, mine, have, published, now)
            elif kind != 'desplegar':
                self.due(prefix + name, None, now)
            else:
                self.state.get('recipes', {}).pop(name, None)
        if any(lane(p) == 'desplegar' for p in waiting):
            return
        if self.due('codigo-' + name, published if changes else None, now):
            self.offer('desplegar', name, undeployed(name, spec['ct'], changes, ours),
                       now, 'Desplegar')
            self.mark('codigo-' + name, published, now)

    def consider(self, kind, name, spec, pulls, have, published, now):
        """La última propuesta abierta de un carril: se prueba una vez por versión y sale su tarjeta."""
        pull = pulls[0]
        key, sha = LANES[kind] + name, pull['head']['sha']
        if any((o['kind'], o['target']) == (kind, name) and 'at' in o and o['main'] != published
               for o in self.state.get('offers', {}).values()):     # se probó sobre otro código
            self.state['seen'].pop(key, None)
        if not self.due(key, sha, now):
            return
        day = SATURDAY if kind == 'etiqueta' and spec.get('market') else None
        if day is not None and automatic() and dt.datetime.fromtimestamp(now).weekday() != FRIDAY:
            return          # probarla antes no sirve: el código puede cambiar hasta el sábado
        files = self.hub('GET', f"/repos/{spec['repo']}/pulls/{pull['number']}/files?per_page=100")
        flaws = {}
        trial = self.rehearse_pull(name, spec, pull, published, files, flaws, build=have != published or not borrowed(files))
        if trial is WAIT:
            return
        card = proposal(name, pull, spec.get('market'))
        if self.failed(trial):
            self.unfit(kind, name, spec, pulls, files, card, trial)
        else:
            hand = self.held(spec, pull, files, have == published) or self.worse(flaws)
            gone = flaws.get('before', 0) - len(flaws.get('after') or ()) if flaws.get('after') is not None else 0
            if gone > 0:
                card += f"\n🛡 Quita {gone} de los {flaws['before']} fallos graves con corrección de su imagen."
            if flaws.get('tables'):
                rows = f"{flaws['rows']:,}".replace(',', '.')
                card += f"\n🗄 Comparadas en el clon {flaws['tables']} tablas y {rows} filas, iguales."
            self.propose(kind, name, card, trial, now, 'Integrar y desplegar', f'{sha} {published}', hand=hand,
                         link=pull['html_url'], pull=pull['number'], sha=sha, main=published,
                         **({} if day is None else {'day': day}))
        self.mark(key, sha, now)
        if kind == 'desplegar':
            self.state['seen'].pop('codigo-' + name, None)      # si se cierra, vuelve lo que hubiera

    @staticmethod
    def held(spec, pull, files, current):
        """Por qué esta propuesta espera a que alguien la vea, o '' si puede entrar sola."""
        kind = pull['head']['ref'].partition('/')[2].partition('-')[0]
        if spec.get('boton'):
            return 'Así lo tienes puesto en los ajustes.'
        if kind == 'base':
            return 'Cambia la versión de la base de datos, y volver atrás es restaurar el snapshot: se perdería lo guardado después.'
        if kind not in VERSIONS or 'La IA ha cambiado código' in (pull.get('body') or ''):
            return 'Lleva texto escrito por la IA.'
        if not current:
            return 'Tienes código en GitHub sin desplegar, y entraría con ella.'
        return beyond_versions(files)

    @staticmethod
    def worse(flaws):
        if flaws.get('after') is None:
            return 'No he podido contar los fallos que deja.'
        if len(flaws['after']) > flaws['before']:
            return f"Deja más fallos graves con corrección que ahora ({len(flaws['after'])}, y hay {flaws['before']})."
        return ''

    # --- la prueba ------------------------------------------------------------------
    def rehearse_pull(self, name, spec, pull, published, files, flaws, build=True):
        """En el clon se une al código de ahora, como hará GitHub, y se construye desde cero si algo suyo cambia."""
        sha = pull['head']['sha']
        if not self.box or not all(re.fullmatch(r'[0-9a-f]{3,40}', x) for x in (sha, published)):
            return None
        own = self.concerned(spec, pull)
        flaws['before'] = self.counted(spec, own)
        rows = self.rows(spec) if lane(pull) == 'base' else {}

        def check(clone):
            reasons = self.healthy(spec, clone)
            if not reasons and spec.get('url'):
                local = urllib.parse.urlsplit(spec['url'])
                host = f'localhost:{local.port}' if local.port else 'localhost'
                reasons = self.pages(dict(spec, ct=clone, url=local._replace(netloc=host).geturl()), 3)
            if not reasons and lane(pull) == 'base':
                reasons, flaws['tables'], flaws['rows'] = self.changed_rows(spec, clone, rows)
            if not reasons and flaws['before'] is not None:
                flaws['after'] = self.remaining(clone, own)
            return reasons

        day = dt.datetime.now().strftime('%Y-%m-%d')
        orders = [f'git checkout -q {published} && git -c user.name=atalaya -c user.email=atalaya@localhost '
                  f'merge -q --no-edit {sha}']
        if any(COMPOSE.search(f['filename']) for f in files):
            orders.append(self.MISSING)
        if build:
            orders.append(f"docker compose build --pull --no-cache --build-arg PARCHES={day} {spec['service']}")
        raised, _ = self.resources(spec['ct'], name)
        return self.rehearse(spec['ct'], dict(resources=raised, online=[self.inside(spec, x) for x in orders],
                                              start=[self.inside(spec, 'docker compose up -d')], check=check))

    MISSING = 'docker compose pull -q --policy missing --ignore-buildable'     # las que cambian de versión

    def concerned(self, spec, pull):
        """Los contenedores que cambian: los de imagen propia y los de la imagen fijada."""
        try:
            return self.homemade(spec) | self.serving(spec, pinned(pull.get('body') or ''))
        except politicas.ERRORS + (AttributeError,):
            return set()

    def counted(self, spec, own):
        """Los fallos graves con corrección que tienen ahora. None si no se sabe."""
        text = self.node.read(spec['ct'], self.central.FINDINGS) if own else ''
        try:
            return len(self.fixable(json.loads(text), own)) if text else None
        except ValueError:
            return None

    # --- cuando no la supera --------------------------------------------------------
    def unfit(self, kind, name, spec, pulls, files, card, trial):
        """El agente corrige la receta, dos veces como mucho. Si no puede, se cierra para dejar paso."""
        pull, tries = pulls[0], self.state.setdefault('recipes', {})
        recipe = any(re.search(r'(?:^|/)Dockerfile', f['filename']) for f in files)
        why = ''
        if kind == 'desplegar' and recipe and trial.get('log') and tries.get(name, 0) < TRIES:
            tries[name] = tries.get(name, 0) + 1
            self.save()
            try:
                answer = self.corrected(spec, pull, trial['log'])
            except politicas.ERRORS as exc:
                answer = dict(motivo=str(exc)[-200:])
            if answer.get('estado') == 'pr':
                return self.say(f'🟡 <b>{html.escape(short(name))}: la propuesta no se construye</b>\nEl CT real no se ha '
                                'tocado. El agente ha escrito otra receta: la pruebo y te digo.')
            why = answer.get('motivo') or ''
        self.refuse(kind, name, card, dict(trial, notes=trial['notes'] + ([f'El agente: {why}'] if why else [])))
        tries.pop(name, None)
        path = f"/repos/{spec['repo']}"
        # Una receta corregida va encima de otra propuesta que ya había fallado: se cierran las dos.
        failed = [p for p in pulls if p is pull or pull['head']['ref'].startswith('agente/receta-')
                  and not p['head']['ref'].startswith('agente/arreglo-')]
        for one in failed:
            self.hub('PATCH', f"{path}/pulls/{one['number']}", {'state': 'closed'})
            self.hub('POST', f"{path}/issues/{one['number']}/comments",
                     {'body': 'No ha superado la prueba en un clon. El detalle está en Telegram.'})

    def corrected(self, spec, pull, log):
        agents = next((ct for ct, machine in self.node.eligible() if machine == AGENTS), None)
        if agents is None:
            raise RuntimeError('No encuentro el equipo de agentes.')
        out = self.node.run(agents, 'python3', '/opt/agente/propuesta.py', 'corregir', spec['repo'],
                            str(pull['number']), input=redact(log), timeout=1800)
        return json.loads(out.strip().splitlines()[-1])

    # --- a su hora ------------------------------------------------------------------
    def moved_on(self, offer):
        """¿Ya no es lo que se probó? Tanto la propuesta como el código al que se une."""
        spec = DEPLOY[offer['target']]
        pull = self.hub('GET', f"/repos/{spec['repo']}/pulls/{offer['pull']}")
        return pull['state'] != 'open' or pull['head']['sha'] != offer['sha'] \
            or set(self.heads(spec)) != {offer['main']}

    def joined(self, spec, offer, published):
        """¿Lo que ha quedado en GitHub es la unión exacta de las dos cosas que se probaron?"""
        return self.git(spec, f'git rev-list --parents -n 1 {published}').split()[1:] == [offer['main'], offer['sha']]
