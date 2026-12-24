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
from . import comprobacion
from .ciclo import BRANCH, ahead_card
from .comun import DATABASES, DEPLOY, WAIT, automatic
from .dependencias import names
from .mandos import moment
from .sincronia import levels
from .telegram import REPLACED
from .textos import STEPS, pinned, proposal, short, undeployed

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
        gone = self.diverged(name, spec, have, published) if changes else None
        self.remember_gone(name, gone)
        if gone and self.hub:
            try:
                self.prepare_undo(name, spec, gone, pulls, have, published)
            except politicas.ERRORS as exc:     # la tarjeta que lo cuenta sale igual; se intenta otra vez en la próxima vuelta
                print(f'{name}: sin preparar la propuesta que lo deshace: {exc}', file=sys.stderr, flush=True)
        waiting = [p for p in ours if p['state'] == 'open']
        self.unblock(name, pulls, LANES)
        told = self.state.get('tracked', {})        # la que constaba sin terminar se sigue hasta el final
        for pull in waiting + [p for p in ours if p not in waiting and (p is ours[0] or told.get(p['html_url'], [3])[0] < STEPS['desplegado'])]:
            self.track(name, pull, have == published, now)
        self.note('codigo:' + name, len(changes), now,
                  dict(tipo='codigo', repo=name, sin_desplegar=len(changes),
                       url=f"https://github.com/{spec['repo']}/commits"))   # fija: una serie
        if self.locked(spec['ct']):
            return
        # Primero la que otra necesita.
        for kind, prefix in sorted(LANES.items(), key=lambda x: not any(
                lane(p) == x[0] and self.needed_by(name, p['number']) for p in waiting)):
            mine = [p for p in waiting if lane(p) == kind]
            if mine:
                self.consider(kind, name, spec, mine, have, published, now, [p for p in waiting if lane(p) != kind])
            elif kind != 'desplegar':
                self.due(prefix + name, None, now)
            else:
                self.state.get('recipes', {}).pop(name, None)
        if any(lane(p) == 'desplegar' for p in waiting):
            return
        if self.due('codigo-' + name, published if changes else None, now):
            self.offer('desplegar', name, undeployed(name, spec['ct'], changes, ours, gone and ahead_card(
                name, spec['ct'], gone, moment(gone['cuando']))), now, 'Desplegar')
            self.mark('codigo-' + name, published, now)

    def consider(self, kind, name, spec, pulls, have, published, now, others=()):
        """La última propuesta abierta de un carril: se prueba una vez por versión y sale su tarjeta."""
        pull = pulls[0]
        key, sha = LANES[kind] + name, pull['head']['sha']
        if any((o['kind'], o['target']) == (kind, name) and o.get('main', published) != published
               for o in self.state.get('offers', {}).values()):     # se probó sobre otro código
            self.state['seen'].pop(key, None)
        if not self.due(key, sha, now):
            return
        day = SATURDAY if kind == 'etiqueta' and spec.get('market') else None
        if day is not None and automatic() and dt.datetime.fromtimestamp(now).weekday() != FRIDAY:
            return          # probarla antes no sirve: el código puede cambiar hasta el sábado
        outdated = self.fits(spec, published, sha)
        if outdated:
            self.discard(spec, pull, outdated)
            self.withdraw(kind, name, outdated)
            return self.mark(key, sha, now)
        files = self.hub('GET', f"/repos/{spec['repo']}/pulls/{pull['number']}/files?per_page=100")
        flaws = {}
        trial = self.rehearse_pull(name, spec, pull, published, files, flaws, build=have != published or not borrowed(files))
        if trial is WAIT:
            return
        card = proposal(name, pull, spec.get('market'))
        if self.failed(trial):
            if self.unfit(kind, name, spec, pulls, files, card, trial, others, now) is WAIT:
                return
        else:
            self.waits().pop(f"{name}#{pull['number']}", None)
            wanted = self.needed_by(name, pull['number'])
            if wanted:
                card += f"\n🔗 {names(wanted).capitalize()} espera{'n' * (len(wanted) > 1)} a esta."
            hand = self.held(spec, pull, files, have == published, self.state.get('divergencias', {}).get(name)) or self.why_not(flaws.get('uno'))
            gone = levels(flaws['uno']['fuera']) if flaws.get('uno') else ''
            if gone:
                card += f'\n🛡 Quita {gone} de su imagen, comprobados uno a uno.'
            if flaws.get('tables'):
                rows = f"{flaws['rows']:,}".replace(',', '.')
                card += f"\n🗄 Comparadas en el clon {flaws['tables']} tablas y {rows} filas, iguales."
            self.propose(kind, name, card, trial, now, 'Integrar y desplegar', f'{sha} {published}', hand=hand,
                         link=pull['html_url'], pull=pull['number'], sha=sha, main=published,
                         esperado=comprobacion.promised(flaws.get('uno')),
                         **({} if day is None else {'day': day}))
        self.mark(key, sha, now)
        if kind == 'desplegar':
            self.state['seen'].pop('codigo-' + name, None)      # si se cierra, vuelve lo que hubiera

    @staticmethod
    def held(spec, pull, files, current, gone=None):
        """Por qué esta propuesta espera a que alguien la vea, o '' si puede entrar sola."""
        kind = pull['head']['ref'].partition('/')[2].partition('-')[0]
        if spec.get('boton'):
            return 'Así lo tienes puesto en los ajustes.'
        if pull['head']['ref'].startswith(BRANCH):
            return 'Es la que deshace en GitHub lo que en el equipo ya se deshizo.'
        if kind == 'base':
            return 'Cambia la versión de la base de datos, y volver atrás es restaurar el snapshot: se perdería lo guardado después.'
        if kind not in VERSIONS or 'La IA ha cambiado código' in (pull.get('body') or ''):
            return 'Lleva texto escrito por la IA.'
        if gone and not current:
            return f"Lleva dentro lo que se deshizo el {moment(gone['cuando'])}: {gone['porque'][:200]}" if not gone['cortada'] else gone['porque']
        if not current:
            return 'Tienes código en GitHub sin desplegar, y entraría con ella.'
        return beyond_versions(files)

    def remember_gone(self, name, gone):
        """Para el panel: lo que GitHub lleva y aquí no, y por qué. Se calcula en cada vuelta."""
        kept = self.state.setdefault('divergencias', {})
        if kept.get(name) != gone:
            kept.update({name: gone}) if gone else kept.pop(name, None)
            self.save()

    # --- la prueba ------------------------------------------------------------------
    def rehearse_together(self, kind, name, spec, pull, other):
        have, published = self.heads(spec)
        files = [f for p in (pull, other) for f in
                 self.hub('GET', f"/repos/{spec['repo']}/pulls/{p['number']}/files?per_page=100")]
        return self.rehearse_pull(name, spec, pull, published, files, {}, extra=other)

    def rehearse_pull(self, name, spec, pull, published, files, flaws, build=True, extra=None):
        """En el clon se une al código de ahora, como hará GitHub, y se construye desde cero si algo suyo cambia."""
        sha = pull['head']['sha']
        both, more = [pull] + [extra] * bool(extra), extra['head']['sha'] if extra else ''
        if not self.box or not all(re.fullmatch(r'[0-9a-f]{3,40}', x) for x in (sha, published, more or sha)):
            return None
        own, base = set().union(*(self.concerned(spec, p) for p in both)), any(lane(p) == 'base' for p in both)
        rows = self.rows(spec) if base else {}

        def check(clone):
            reasons = self.healthy(spec, clone)
            if not reasons and spec.get('url'):
                local = urllib.parse.urlsplit(spec['url'])
                host = f'localhost:{local.port}' if local.port else 'localhost'
                reasons = self.pages(dict(spec, ct=clone, url=local._replace(netloc=host).geturl()), 3)
            if not reasons and base:
                reasons, flaws['tables'], flaws['rows'] = self.changed_rows(spec, clone, rows)
            if not reasons:
                flaws['uno'] = self.examine(spec['ct'], clone, own)
            return reasons

        day = dt.datetime.now().strftime('%Y-%m-%d')
        orders = [f'git checkout -q {published} && git -c user.name=atalaya -c user.email=atalaya@localhost '
                  f'merge -q --no-edit {sha}']
        if extra:
            orders.append(f'git -c user.name=atalaya -c user.email=atalaya@localhost merge -q --no-edit {more}')
        if any(COMPOSE.search(f['filename']) for f in files):
            orders.append(self.MISSING)
        if build:
            orders.append(f"docker compose build --pull --no-cache --build-arg PARCHES={day} {spec['service']}")
        raised, _ = self.resources(spec['ct'], name)
        return self.rehearse(spec['ct'], dict(objetivo=f"{lane(pull)} {name}", resources=raised, online=[self.inside(spec, x) for x in orders],
                                              start=[self.inside(spec, 'docker compose up -d')], check=check))

    MISSING = 'docker compose pull -q --policy missing --ignore-buildable'     # las que cambian de versión

    def concerned(self, spec, pull):
        """Los contenedores que cambian: los de imagen propia y los de la imagen fijada."""
        try:
            return self.homemade(spec) | self.serving(spec, pinned(pull.get('body') or ''))
        except politicas.ERRORS + (AttributeError,):
            return set()

    # --- cuando no la supera --------------------------------------------------------
    def unfit(self, kind, name, spec, pulls, files, card, trial, others=(), now=0):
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
        held = self.hold(kind, name, spec, pull, others, trial, now)
        if held is None:
            return WAIT
        if held:
            return self.withdraw(kind, name, REPLACED) if not self.waits()[f"{name}#{pull['number']}"].get('juntas') else None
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
        out = self.ask_agent('corregir', spec['repo'], str(pull['number']), input=redact(log), timeout=1800)
        return json.loads(out.strip().splitlines()[-1])

    # --- a su hora ------------------------------------------------------------------
    def moved_on(self, offer):
        """¿Ya no es lo que se probó? Tanto la propuesta como el código al que se une."""
        spec = DEPLOY[offer['target']]
        pull = self.hub('GET', f"/repos/{spec['repo']}/pulls/{offer['pull']}")
        if pull.get('merged') and offer.get('retomada'):        # la integramos nosotros antes del corte
            have, published = self.heads(spec)
            return have != offer['main'] or not self.joined(spec, offer, published)
        return pull['state'] != 'open' or pull['head']['sha'] != offer['sha'] \
            or set(self.heads(spec)) != {offer['main']}

    def joined(self, spec, offer, published):
        """¿Lo que ha quedado en GitHub es la unión exacta de las dos cosas que se probaron?"""
        return self.git(spec, f'git rev-list --parents -n 1 {published}').split()[1:] == [offer['main'], offer['sha']]
