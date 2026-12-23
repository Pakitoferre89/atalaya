"""Las imágenes de Monitoring: buscar la versión que quita sus fallos, probarla en un clon y ponerla.

Solo se mira la que tiene fallos críticos o altos con corrección. De las publicadas se coge la que
menos cambia: primero su misma serie, después otra de la misma versión mayor. Trivy la analiza en
el registro, sin bajarla, y solo se propone si quita fallos de verdad. Todas van en una tarjeta.

Grafana y los saltos de versión mayor esperan siempre al botón: que un panel se descoloque no lo
ve una prueba automática. Si algo no responde después, el CT vuelve entero a su snapshot: se
pierden unos minutos de medidas, no datos de nadie.
"""
import html
import json
import re
import subprocess
import sys
import urllib.request

import politicas
from . import comprobacion
from .comun import CFG, MONITOR, Untouched, WAIT, parts

HOME = '/opt/monitor-compose'
WHERE = dict(ct=MONITOR, folder=HOME, space=3000)
EVERY = 'monitoring'                    # la tarjeta que las lleva a todas juntas
BY_HAND = ('grafana',)
SERIES = 4                              # cuántas series distintas se analizan como mucho
REF = re.compile(r'([\w./-]+):(v?\d[\w.-]*)')
STABLE = {'nginx': lambda version: version[1] % 2 == 0}     # las impares son las de desarrollo
TIMERS = ('infra-avisos.timer', 'infra-guard.timer', 'infra-report.timer')
# Se pregunta desde dentro del collector, que ve a los demás. Escribe los que contestan bien; de
# Prometheus y Loki se exige que conserven lo que ya tenían guardado.
PROBE = r'''
import urllib.request
for name, url, wanted in (
        ('grafana', 'http://grafana:3000/api/health', '"ok"'),
        ('prometheus', 'http://prometheus:9090/api/v1/query?query=count(up%20offset%201h)', '"value"'),
        ('loki', 'http://loki:3100/loki/api/v1/labels?since=24h', '"data":["'),
        ('alertmanager', 'http://alertmanager:9093/-/ready', ''),
        ('blackbox', 'http://blackbox:9115/-/healthy', '')):
    try:
        with urllib.request.urlopen(url, timeout=10) as answer:
            if wanted in answer.read().decode().replace('": ', '":'):
                print(name)
    except OSError:
        pass
'''


def published(image):
    """Las etiquetas de una imagen pública de Docker Hub o ghcr.io, sin credenciales."""
    first, _, rest = image.partition('/')
    if '.' in first:
        host, path, token = first, rest, f'https://{first}/token?scope=repository:{rest}:pull'
    else:
        host, path = 'registry-1.docker.io', image if '/' in image else f'library/{image}'
        token = f'https://auth.docker.io/token?service=registry.docker.io&scope=repository:{path}:pull'

    def ask(url, **headers):
        request = urllib.request.Request(url, headers={'User-Agent': 'monitoring', **headers})
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response), response.headers.get('Link', '')
    key = 'Bearer ' + ask(token)[0]['token']
    found, url = [], f'https://{host}/v2/{path}/tags/list?n=1000'
    for _ in range(20):
        page, link = ask(url, Authorization=key)
        found += page.get('tags') or []
        more = re.search(r'<([^>]+)>;\s*rel="next"', link)
        if not more:
            break
        url = more[1] if more[1].startswith('http') else f'https://{host}{more[1]}'
    return found


def choices(service, ref, tags):
    """(las de su misma versión mayor, las de otra), por orden de preferencia.

    Solo cuentan las que se escriben igual que la que hay: ni pruebas ni otras variantes."""
    image, _, tag = ref.rpartition(':')
    shape = re.compile(re.sub(r'\d+', r'\\d+', re.escape(tag)))
    good, have = STABLE.get(image, lambda version: True), parts(tag)
    # Una etiqueta de serie («1.28-alpine») se vuelve a publicar con el mismo nombre.
    newer = [t for t in tags if shape.fullmatch(t) and good(parts(t)) and
             (parts(t) > have or len(have) == 2 and t == tag)]
    best = {}
    for candidate in newer:
        series = parts(candidate)[:2]
        best[series] = max(best.get(series, candidate), candidate, key=parts)
    same = best.pop(have[:2], None)
    rest = sorted(best.values(), key=parts, reverse=True)
    near = [t for t in rest if parts(t)[0] == have[0]][:SERIES]
    near.sort(key=lambda t: len(parts(t)) > 2 and parts(t)[2] == 0)     # la «.0» recién salida, al final
    far = [t for t in rest if parts(t)[0] != have[0]][:1]
    return [f'{image}:{t}' for t in ([same] if same else []) + near], [f'{image}:{t}' for t in far]


def unpack(pin):
    """{servicio: (imagen con su etiqueta, huella)}"""
    found = {}
    for item in pin.split():
        service, _, rest = item.partition('=')
        found[service] = tuple(rest.rsplit('@', 1))
    return found


class Plataforma:
    # --- qué hay y qué convendría ---------------------------------------------------
    def composed(self):
        """[(contenedor, imagen, servicio)] de Monitoring, sin las que se construyen aquí."""
        lines = self.git(WHERE, "docker inspect --format '{{.Name}} {{.Config.Image}} "
                                '{{index .Config.Labels "com.docker.compose.service"}}\' $(docker compose ps -q)')
        rows = [line.strip().lstrip('/').split() for line in lines.split('\n')]
        return [tuple(row) for row in rows if len(row) == 3 and REF.fullmatch(row[1])]

    def digests(self, ref):
        return [d.split('@')[1] for d in json.loads(
            self.git(WHERE, f"docker image inspect --format '{{{{json .RepoDigests}}}}' '{ref}'")) or []]

    def flaws(self, ref):
        """(críticos, altos) con corrección que tiene una imagen publicada, sin bajarla al disco."""
        data = self.node.trivy('image', '--image-src', 'remote', '--cache-backend', 'memory', ref)
        if not data.get('Results'):
            raise RuntimeError(f'Trivy no devolvió resultados para {ref}')      # vacío no es limpio
        found = {(v['Severity'], v['VulnerabilityID'], v['PkgName']) for result in data['Results']
                 for v in result.get('Vulnerabilities') or [] if v.get('FixedVersion')}
        return tuple(sum(level == wanted for level, *_ in found) for wanted in ('CRITICAL', 'HIGH'))

    def better(self, service, ref):
        """La que quita fallos cambiando lo menos posible, o None."""
        image = ref.rpartition(':')[0]
        near, far = choices(service, ref, published(image))
        if not near and not far:
            return None
        now = self.flaws(f'{image}@{self.digests(ref)[0]}')
        for options, big in ((near, False), (far, True)):
            best, left = None, now
            for option in options:
                score = self.flaws(option)
                if score < left:
                    best, left = option, score
                if left == (0, 0):
                    break
            if best:
                return dict(old=ref, ref=best, digest=self.remote_digest(WHERE, best), before=now, after=left, big=big)
        return None

    def new_platform(self, now):
        """Las imágenes de Monitoring con fallos que otra versión ya no tiene."""
        if MONITOR not in dict(self.machines()) or self.locked(MONITOR):
            return
        rows = self.listed(MONITOR) or []
        together, alone, unknown = {}, {}, False
        errors = politicas.ERRORS
        running = self.composed() if self.fixable(rows, {str(r.get('fuente', '')).removeprefix('Trivy / ')
                                                         for r in rows}) else []
        for container, ref, service in running:
            if not self.fixable(rows, {container}):
                continue
            try:
                with self.lock():
                    pick = self.better(service, ref)
            except errors as exc:
                print(f'{service}: {type(exc).__name__}: {str(exc)[-200:]}', file=sys.stderr, flush=True)
                unknown = True
                continue
            if pick:
                (alone if pick['big'] or service in BY_HAND else together)[service] = pick
        groups = {**({EVERY: together} if together else {}), **{name: {name: pick} for name, pick in alone.items()}}
        for target, picks in groups.items():
            self.offer_platform(target, picks, now)
        if not unknown:         # sin respuesta no se sabe si sigue pendiente
            for key in [k for k in self.state.get('seen', {}) if k.startswith('plataforma-')]:
                if key.removeprefix('plataforma-') not in groups:
                    self.due(key, None, now)
        self.save()

    def offer_platform(self, target, picks, now):
        pin = ' '.join(f"{service}={pick['ref']}@{pick['digest']}" for service, pick in sorted(picks.items()))
        if not self.due('plataforma-' + target, pin, now):
            return
        card = self.platform_card(target, picks)
        left = []
        trial = self.rehearse_platform(pin, left)
        if trial is WAIT:
            return
        if self.failed(trial):
            self.refuse('plataforma', target, card, trial)
        elif target == EVERY:
            self.propose('plataforma', target, card, trial, now, 'Actualizar', pin, hand=self.why_not(left[0] if left else None),
                         esperado=comprobacion.promised(left[0] if left else None))
        else:
            self.offer('plataforma', target, card + self.tested(trial), now, pin=pin, esperado=comprobacion.promised(left[0] if left else None))
        self.mark('plataforma-' + target, pin, now)

    @staticmethod
    def platform_card(target, picks):
        def bare(ref):
            return re.sub(r'^v|-.*$', '', ref.rpartition(':')[2])

        names = [f"{ref.rpartition(':')[0].rpartition('/')[2]} {bare(ref)} → "
                 + (bare(pick['ref']) if pick['ref'] != ref else 'la misma, vuelta a publicar')
                 for pick in picks.values() for ref in [pick['old']]]
        critical, high = (sum(pick['before'][n] - pick['after'][n] for pick in picks.values()) for n in (0, 1))
        title = (f"{len(picks)} imágenes con arreglos" if len(picks) > 1 else 'una imagen con arreglos') \
            if target == EVERY else f'{target} con arreglos'
        text = (f'🔵 <b>Monitoring: {title}</b>\nCT {MONITOR}\n\n<blockquote>' + html.escape('\n'.join(names))
                + f'</blockquote>\nQuita {critical} fallos críticos y {high} altos. Mientras se cambia, unos '
                  'minutos sin paneles ni avisos.')
        if any(pick['big'] for pick in picks.values()):
            text += '\n⚠️ Es un salto grande de versión: no se aplica sin tu botón.'
        if target in BY_HAND:
            text += '\n⚠️ Después mira los paneles: una prueba automática no ve si algo se descoloca.'
        return text

    # --- ¿sigue todo contestando? -----------------------------------------------------
    def answering(self, ct):
        """Las piezas de Monitoring que contestan bien en ese CT."""
        found = set()
        try:
            found |= set(self.git(dict(WHERE, ct=ct), 'docker compose exec -T collector python -', input=PROBE).split())
        except politicas.ERRORS:
            pass
        try:
            self.node.run(ct, 'curl', '-fksS', '--max-time', '10', '-o', '/dev/null',
                          f"https://{CFG['monitoring_ip']}/api/health")
            found.add('la web')
        except politicas.ERRORS:
            pass
        return found

    def silent(self, ct, wanted, tries=20):
        """Lo que contestaba y ya no; espera hasta cinco minutos a que vuelva."""
        missing = set(wanted)
        for attempt in range(tries):
            if attempt:
                self.sleep(15)
            missing = wanted - self.answering(ct)
            if not missing:
                break
        return [f'{name} no responde' for name in sorted(missing)]

    # --- cambiarlas -------------------------------------------------------------------
    @staticmethod
    def bring(pin):
        """Bajarlas y comprobar que son exactamente las analizadas."""
        return ' && '.join(f"docker pull -q {ref} && docker image inspect --format '{{{{json .RepoDigests}}}}' "
                           f'{ref} | grep -qF {digest}' for ref, digest in unpack(pin).values())

    @staticmethod
    def rewrite(pin):
        """Apuntar las nuevas. También en los respaldos de los paneles: al rehacerlos se repone el
        compose.yaml guardado, y bajaría las versiones sin que nadie lo viera."""
        rules = ' '.join(f"-e 's|^( *image: *){re.escape(ref.rpartition(':')[0])}:.*$|\\1{ref}|'"
                         for ref, _ in unpack(pin).values())
        return f'find . -name compose.yaml -type f -exec sed -i -E {rules} {{}} +'

    def rehearse_platform(self, pin, left):
        if not self.box:
            return None
        wanted = self.answering(MONITOR)        # el de verdad solo se consulta
        own = {container for container, _, service in self.composed() if service in unpack(pin)}

        def check(clone):
            reasons = self.silent(clone, wanted)
            if not reasons:
                left.append(self.examine(MONITOR, clone, own))
            return reasons

        return self.rehearse(MONITOR, dict(
            objetivo='imágenes de Monitoring', services=TIMERS, online=[self.inside(WHERE, self.bring(pin))],
            # El clon ya no tiene red: la dirección de Monitoring solo existe dentro de él.
            start=[f"ip addr add {CFG['monitoring_ip']}/32 dev lo 2>/dev/null || true",
                   self.inside(WHERE, self.rewrite(pin) + ' && docker compose up -d')],
            check=check))

    def platform(self, offer, now):
        names = ', '.join(ref for ref, _ in unpack(offer['pin']).values())
        dot, text = self.change(MONITOR, 'plataforma', f'imágenes de Monitoring: {names}',
                                lambda op: self.replacing(op, offer['pin'], now), offer.get('esperado', ()))
        self.tell(dot, 'Monitoring: imágenes' + (' actualizadas' if dot == '🟢' else ''), text,
                  'Monitoring · imágenes', now, MONITOR)
        self.show(dot, MONITOR)

    def replacing(self, op, pin, now):
        errors, services = (RuntimeError, OSError, subprocess.TimeoutExpired), ' '.join(unpack(pin))
        copies, _ = self.copied(WHERE, projects=False)
        saved = self.copy_line(copies, now)
        wanted, old = self.answering(MONITOR), {service: ref for _, ref, service in self.composed()}
        if not wanted:
            raise Untouched('Monitoring ya no respondía antes de empezar.')
        before, snapshot = self.secured(op, MONITOR, now, copies)
        try:
            self.git(WHERE, self.bring(pin), timeout=3600)
        except errors as exc:
            return '🟠', f'No se han podido bajar; Monitoring sigue como estaba. {str(exc)[-200:]}', {}
        try:
            self.git(WHERE, self.rewrite(pin) + f' && docker compose up -d {services}', timeout=900)
            reasons = self.silent(MONITOR, wanted) or self.settled(MONITOR, before)
        except errors as exc:
            reasons = [str(exc)[-200:]]
        if not reasons:
            gone = ' '.join(sorted({old[s] for s in unpack(pin) if s in old} - {ref for ref, _ in unpack(pin).values()}))
            if gone:            # la vuelta atrás es el snapshot, que las conserva
                self.central.tidy(self.git, WHERE, f'docker image rm {gone} || true')
            return '🟢', f'En marcha y comprobadas.{saved}{self.undo_line(now)}', {}
        op.step('vuelta atrás')
        try:
            self.node.rollback(MONITOR, snapshot)
            missing = self.silent(MONITOR, wanted) or self.settled(MONITOR, before)
        except errors as exc:
            missing = [str(exc)[-200:]]
        if missing:
            return '🔴', f"REVISAR A MANO: {'; '.join(missing)}.{saved}", \
                self.kept(snapshot, recuperacion='no ha funcionado')
        return '🟠', f"Ha vuelto a como estaba: {'; '.join(reasons)}.{saved}", \
            dict(recuperacion='vuelta al snapshot, comprobado')

    def in_place(self, pin):
        """¿Ya están puestas justo esas?"""
        running = {service: ref for _, ref, service in self.composed()}
        return all(running.get(service) == ref and digest in self.digests(ref)
                   for service, (ref, digest) in unpack(pin).items())

    def replaced(self, pin):
        """¿Han publicado otra con el mismo nombre desde la prueba?"""
        return any(self.remote_digest(WHERE, ref) != digest for ref, digest in unpack(pin).values())
