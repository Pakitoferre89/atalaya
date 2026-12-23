"""Cambiar un CT: parches, versiones, imágenes y despliegues, y su ensayo previo en un clon."""
import base64
import contextlib
import datetime as dt
import html
import json
import re
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

import politicas
import recuperacion
from . import impacto, sincronia
from .comun import APPS, CFG, DATABASES, DEPLOY, KEEP, MONITOR, USELESS, Untouched, WAIT, newer, number
from .propuestas import COMPOSE, images_only
from .textos import pinned, reason, short


STOPS, AFTER_STOP = 3, 6 * 3600             # veces que se intenta una prueba que hubo que parar, y cada cuánto


class Despliegues:
    def installed(self, name):
        spec = APPS[name]
        return number(self.node.run(spec['ct'], 'sh', '-c', spec['version']))

    def pending(self, ct):
        self.node.refresh(ct)
        return self.central.security_details(self.node.simulation(ct))

    def git(self, spec, command, timeout=300, **options):
        return self.node.run(spec['ct'], 'sh', '-c', self.inside(spec, command),
                             timeout=timeout, **options)

    def heads(self, spec):
        """Lo que hay en el CT y lo que hay en GitHub."""
        command = 'git fetch -q && echo $(git rev-parse HEAD) $(git rev-parse @{u})'
        if not self.token:
            return self.git(spec, command).split()
        # Por la entrada: no queda en el CT ni se ve en la lista de procesos.
        header = base64.b64encode(f'x-access-token:{self.token}'.encode()).decode()
        auth = ('read -r t && export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=1 '
                'GIT_CONFIG_KEY_0=http.https://github.com/.extraheader '
                'GIT_CONFIG_VALUE_0="AUTHORIZATION: Basic $t" && ')
        return self.git(spec, auth + command, input=header + '\n').split()

    def rehearse(self, ct, plan):
        """Prueba el cambio en un clon sin red. Sin clon de pruebas configurado, no hace nada."""
        if not self.box:
            return None
        key, stopped = f"{ct} {plan.get('objetivo', '')}", self.state.setdefault('paradas', {})
        if not self.quiet() or self.clock() < stopped.get(key, [0])[0]:
            impacto.postponed(f'prueba {ct}', self.clock())
            return WAIT
        with self.lock():
            try:
                with self.policy.permit(ct, 'prueba', 'prueba', 'antes de tocar el de verdad',
                                        objetivo=plan.get('objetivo', '')) as op:
                    trial = self.box.probe(ct, plan, op.step)
                    self.swept = self.swept and not trial.get('left')      # lo que no se pudo borrar, se reintenta
                    op.finish('sin probar' if not trial['tested'] else 'probado' if trial['ok']
                              else 'no la supera', '; '.join(trial['notes']))
                    times = stopped.pop(key, [0, 0])[1] + 1
                    if trial.get('parada') and times < STOPS:       # molestaba a otros equipos: se repite más tarde
                        stopped[key] = [self.clock() + AFTER_STOP, times]
                        self.save()
                        return WAIT
                    return trial
            except politicas.Refused as no:     # bloqueado o sin sitio: ya se ha avisado de eso
                return dict(tested=False, ok=False, minutes=0, notes=[no.text + ' Lo probaré al terminar.']) \
                    if no.code == 'pausa' else WAIT

    @staticmethod
    def failed(trial):
        return bool(trial) and trial['tested'] and not trial['ok']

    @staticmethod
    def tested(trial):
        """La línea de la tarjeta: qué se probó y cómo salió."""
        if not trial:
            return ''
        if not trial['tested']:
            return '\n\n⚠️ <b>Sin probar</b>: ' + html.escape(' '.join(trial['notes']))[:300]
        return (f"\n\n🧪 <b>Probado en un clon sin red</b>: arranca y responde · "
                f"{trial['minutes']} min")

    @staticmethod
    def refusal(card, trial):
        reasons = html.escape('; '.join(trial['notes']))[:600]
        return (card.split('\n\n')[0] + '\n\n🔴 <b>No se actualiza.</b> La prueba en un clon ha '
                f'fallado y el CT real no se ha tocado:\n<blockquote>{reasons}</blockquote>')

    def inside(self, spec, command):
        """La orden tal como se ejecuta dentro del CT del proyecto, en su carpeta."""
        trust = ''
        if spec.get('foreign'):     # carpeta de otro usuario: se confía solo en esta orden
            trust = f'git() {{ command git -c safe.directory={spec["folder"]} "$@"; }}; '
        return f"cd {spec['folder']} && {trust}{command}"

    def databases(self, spec):
        """Los contenedores del proyecto que son un servidor de base de datos."""
        listed = self.git(spec, "docker inspect --format '{{.Name}} {{json .Config.Cmd}}' "
                                '$(docker compose ps -q)')
        found = []
        for line in listed.split('\n'):
            container, _, command = line.strip().lstrip('/').partition(' ')
            try:
                first = str((json.loads(command) or [''])[0]).rsplit('/', 1)[-1]
            except (ValueError, TypeError, KeyError, IndexError):
                continue
            if first in self.central.DATABASES and re.fullmatch(r'[\w.-]+', container):
                found.append((container, first))
        return found

    @staticmethod
    def copy_line(copies, now):
        """Qué bases se han copiado y cuándo, sin rutas: se leen en el móvil."""
        if not copies:
            return ''
        names = [re.sub(r'^ct\d+\.|\.\d{14}\.\w+\.gz$', '', Path(c).name) for c in copies]
        more = f' y {len(names) - 3} más' if len(names) > 3 else ''
        when = dt.datetime.fromtimestamp(now).strftime('%d/%m %H:%M')
        return f'\nCopia de la base: {", ".join(names[:3])}{more} ({when})'

    @staticmethod
    def undo_line(now):
        limit = dt.datetime.fromtimestamp(now + KEEP).strftime('%d/%m %H:%M')
        return f'\nMarcha atrás: snapshot hasta el {limit}'

    def database_note(self, ct):
        """Para la tarjeta: qué bases hay en el CT, dicho tras mirarlo."""
        unknown = 'No he podido comprobar si hay base de datos; si la hay, antes se guarda una copia.'
        if ct is None:
            return unknown
        try:
            found = self.central.databases(self.node, ct)
        except (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired):
            return unknown
        if not found:
            return 'Sin base de datos: no hace falta copia.'
        return (f'Tiene base de datos ({self.central.describe(found)}): antes se guarda una copia '
                'en el nodo.')

    def tables(self, spec):
        """Cuántas tablas responde cada base; None si no contesta."""
        counts = {}
        for container, server in self.databases(spec):
            try:
                answer = self.node.run(spec['ct'], 'docker', 'exec', container, 'sh', '-c',
                                       self.central.DATABASES[server][1])
                counts[container] = int(answer.strip())
            except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired):
                counts[container] = None
        return counts

    def rows(self, spec):
        """{(contenedor, tabla): filas} de las bases que se saben contar. Falla si alguna no contesta."""
        counts = {}
        for container, server in self.databases(spec):
            if server in self.central.ROWS:
                out = self.node.run(spec['ct'], 'docker', 'exec', container, 'sh', '-c', self.central.ROWS[server],
                                    timeout=900)
                counts.update({(container, line.split('\t')[0]): int(line.split('\t')[1])
                               for line in out.strip().splitlines()})
        return counts

    def changed_rows(self, spec, clone, before):
        """(problemas, tablas, filas) del clon. La de verdad sigue en uso mientras se copia, así que cada
        tabla tiene que estar entre lo que tenía antes de la prueba y lo que tiene ahora."""
        after, copy = self.rows(spec), self.rows(dict(spec, ct=clone))
        if not before or not copy:
            return ['no se han podido contar las filas de la base'], 0, 0
        wrong = [table for (container, table), n in before.items() if (container, table) in after and not
                 min(n, after[container, table]) <= copy.get((container, table), -1) <= max(n, after[container, table])]
        return [f'la tabla {table} no tiene las mismas filas' for table in wrong[:5]], len(copy), sum(copy.values())

    def lost(self, spec, before):
        """Espera a que las bases contesten y avisa si alguna tiene menos tablas que antes."""
        errors = (RuntimeError, OSError, subprocess.TimeoutExpired)
        for attempt in range(20):
            try:
                now = self.tables(spec)
            except errors:
                now = {}
            waiting = [c for c in before if now.get(c) is None]
            if not waiting:
                break
            self.sleep(15)
        reasons = [f'la base de {c} no responde' for c in waiting]
        reasons += [f'la base de {c} tiene {now[c]} tablas y antes tenía {n}'
                    for c, n in before.items() if n is not None and now.get(c) is not None
                    and now[c] < n]
        return reasons

    def healthy(self, spec, clone):
        """Lo que se mira en un clon: que arranque y que las bases sigan enteras."""
        copy = dict(spec, ct=clone)
        reasons = self.started(copy)
        if reasons:
            return reasons
        try:
            before = self.tables(spec)     # la real solo se lee
        except (RuntimeError, OSError, subprocess.TimeoutExpired):
            before = {}
        return self.lost(copy, before)

    def rehearse_app(self, name, have):
        spec = APPS[name]
        raised, _ = self.resources(spec['ct'], name) if self.box else ([], [])

        def check(clone):
            try:
                new = number(self.node.run(clone, 'sh', '-c', spec['version']))
            except (RuntimeError, subprocess.TimeoutExpired):
                new = None
            problems = [] if new and newer(new, have) else [f'la versión sigue en {have}']
            return problems + self.active(dict(spec, ct=clone))

        return self.rehearse(spec['ct'], dict(objetivo=f'app {name}', online=[spec['update']], services=spec['services'],
                                              resources=raised, check=check))

    def rehearse_image(self, name, spec):
        def check(clone):
            return self.healthy(spec, clone)

        raised, _ = self.resources(spec['ct'], name)
        return self.rehearse(spec['ct'], dict(
            objetivo=f'imagen {name}', resources=raised, online=[self.inside(spec, 'docker compose pull')],
            start=[self.inside(spec, 'docker compose up -d')], check=check))

    def remote_digest(self, spec, image):
        remote = self.git(spec, 'docker buildx imagetools inspect --format '
                                f"'{{{{json .Manifest}}}}' '{image}'")
        return json.loads(remote)['digest']

    def standing(self, spec):
        """[(contenedor, imagen, servicio)] de los que hay en marcha."""
        lines = self.git(spec, "docker inspect --format '{{.Name}} {{.Config.Image}} "
                               '{{index .Config.Labels "com.docker.compose.service"}}\' $(docker compose ps -q)')
        rows = [line.strip().lstrip('/').split() for line in lines.split('\n')]
        return [row for row in rows if len(row) == 3]

    def serving(self, spec, services):
        return {name for name, _, service in self.standing(spec) if service in services} if services else set()

    def homemade(self, spec):
        """Los contenedores del proyecto cuya imagen se construye en el propio CT.

        Lo dice Compose. La huella de la imagen no sirve: desde Docker 29 también la llevan las
        construidas en casa."""
        services = json.loads(self.git(spec, 'docker compose config --format json'))['services']
        rows = self.standing(spec)
        built = {image for _, image, service in rows if services.get(service, {}).get('build')}
        return {name for name, image, _ in rows if image in built}

    @staticmethod
    def fixable(rows, containers):
        """Los CVE críticos o altos con corrección publicada que hay en esos contenedores."""
        return {row['cve'] for row in rows if str(row.get('fuente', '')).removeprefix('Trivy / ') in containers
                and row.get('corregida', '—') != '—' and row.get('prioridad') in ('critica', 'alta')}

    def stale(self, name, spec, now):
        """(contenedores con imagen propia, sus fallos con corrección que aún no se han intentado).

        La fecha de la imagen no dice nada: un despliegue de hoy reutiliza la capa del sistema de
        hace meses. None si ahora no toca mirarlo: hay código sin desplegar, que ya reconstruye."""
        have, published = self.heads(spec)
        if have != published:
            return None
        own = self.homemade(spec)
        found, last = self.fixable(self.listed(spec['ct']) or [], own), self.state.get('rebuilt', {}).get(name)
        if last and now - last['at'] < USELESS:
            found -= set(last['had'])
        return own, found

    def known(self, spec):
        """Los fallos con corrección apuntados en ese CT, sin mirar de qué contenedor son."""
        try:
            rows = self.listed(spec['ct']) or []
        except politicas.ERRORS:
            return set()
        return self.fixable(rows, {str(row.get('fuente', '')).removeprefix('Trivy / ') for row in rows})

    def tried(self, name, flaws, now):
        """Ya se ha reconstruido, o probado a hacerlo, con esos fallos: los que sigan no se quitan así."""
        self.state.setdefault('rebuilt', {})[name] = dict(at=now, had=sorted(flaws))

    @staticmethod
    def rebuild_command(spec, now):
        day = dt.datetime.fromtimestamp(now).strftime('%Y-%m-%d')
        return f"docker compose build --pull --no-cache --build-arg PARCHES={day} {spec['service']}"

    def rehearse_rebuild(self, name, spec, now, own=(), left=None):
        """Construye en el clon. En «left» deja qué quita, qué queda y qué trae."""
        def check(clone):
            reasons = self.healthy(spec, clone)
            if not reasons and left is not None:
                left.append(self.examine(spec['ct'], clone, own))
            return reasons

        raised, _ = self.resources(spec['ct'], name)
        return self.rehearse(spec['ct'], dict(
            objetivo=f'reconstruir {name}', resources=raised, online=[self.inside(spec, self.rebuild_command(spec, now))],
            start=[self.inside(spec, 'docker compose up -d')], check=check))

    def images(self, spec):
        """Las imágenes en marcha y su nombre, para poder volver a ellas."""
        command = ("docker inspect --format '{{.Image}} {{.Config.Image}}' "
                   f"$(docker compose ps -q {spec['service']})")
        try:
            lines = self.git(spec, command).split('\n')
        except (RuntimeError, OSError, subprocess.TimeoutExpired):
            return []
        return sorted({tuple(line.split()) for line in lines if len(line.split()) == 2})

    def started(self, spec):
        """Espera hasta cinco minutos a que el contenedor quede sano."""
        command = (f"docker inspect --format '{{{{.State.Status}}}} "
                   f"{{{{if .State.Health}}}}{{{{.State.Health.Status}}}}{{{{end}}}}' "
                   f"$(docker compose ps -q {spec['service']})")
        state = ''
        for _ in range(20):
            self.sleep(15)
            states = [x.strip() for x in self.git(spec, command).strip().split('\n')]
            if all(x in ('running', 'running healthy') for x in states):
                return []
            state = ', '.join(states)
        return [f'el contenedor queda «{state}»']

    def pages(self, spec, attempts=1):
        """La página de «url» y sus propios ficheros js y css responden desde dentro del CT."""
        url = spec['url']

        def ask(target, *extra):
            return self.node.run(spec['ct'], 'curl', '-fsS', '--max-time', '10', *extra, target)

        for attempt in range(attempts):
            if attempt:
                self.sleep(10)
            target = url
            try:
                page = ask(url)
                for found in re.findall(r'(?:src|href)="([^"]+\.(?:js|css))"', page)[:6]:
                    target = urllib.parse.urljoin(url, found)
                    if urllib.parse.urlsplit(target).netloc == urllib.parse.urlsplit(url).netloc:
                        ask(target, '-o', '/dev/null')
                return []
            except (RuntimeError, OSError, subprocess.TimeoutExpired):
                pass
        return [f'{target} no responde']

    doing = None                # la actuación en marcha

    def change(self, ct, kind, reason, work, expected=()):
        """Lo común a todo cambio: cerrojo, permiso y cierre.

        «work» hace el cambio y devuelve (color, texto, datos para el historial). Con 🔴 el CT
        queda bloqueado, y su tarjeta la manda deliver(). «expected»: los fallos que la prueba dijo
        que desaparecerían; se exigen en el análisis de después."""
        with self.lock(), self.permit(ct, kind, reason, **self.ordered()) as op:
            began, self.doing = self.clock(), op
            try:
                dot, text, data = work(op)
            except Untouched as exc:
                dot, text, data = '🟠', f'{exc} No se ha tocado.', {}
            finally:
                self.doing = None
            if dot == '🔴':
                self.policy.review(op, text, **data)
            else:
                if op.changed:          # antes de cerrar: si se corta la luz, queda apuntado
                    sincronia.note(ct, kind, self.clock(), began, op.id, expected=expected if dot == '🟢' else ())
                op.finish('sin cambios' if not op.changed else 'hecho' if dot == '🟢' else 'deshecho',
                          text, **data)
        return dot, text

    def ordered(self):
        """Lo que se pidió, para no repetirlo solo si luego se deshace."""
        offer = self.giving
        return dict(orden=dict(clase=offer['kind'], destino=str(offer['target']), pin=offer.get('pin'))) if offer else {}

    def tell(self, dot, head, text, name, now, ct=None):
        """Cuenta el resultado de un cambio y lo apunta para el resumen de cierre."""
        self.record(name, dot == '🟢', text, now)
        if dot == '🔴':
            self.said.append('🔴')      # la tarjeta del bloqueo ya lo explica
            self.deliver()
        else:
            self.announce(dot, ct, f'{dot} <b>{head}</b>\n{html.escape(text)}')

    def announce(self, dot, ct, card):
        """Cuenta un cambio. Si falta comprobarlo, lo dice: la misma tarjeta se completa después."""
        pending = dot == '🟢' and ct and sincronia.Cola().get(ct)
        self.notify(card + ('\n\n' + sincronia.CHECKING if pending else ''), self.back_button(ct) if dot == '🟢' else None,
                    ct=ct if pending else None)

    def copied(self, spec, projects=True):
        """Copia de las bases y cuántas tablas tienen; sin copia no se sigue."""
        if self.node.free_mb(spec['ct']) < spec['space']:
            raise Untouched(f"Sin espacio: hacen falta {spec['space']} MB libres en el CT {spec['ct']}.")
        try:
            copies = self.central.backup(self.node, spec['ct'])
            return copies, self.tables(spec) if copies and projects else {}
        except politicas.ERRORS as exc:
            raise Untouched(f'No se ha podido copiar la base de datos ({str(exc)[-200:]}).') from exc

    def secured(self, op, ct, now, copies):
        """Apunta cómo está el CT y le hace un snapshot. A partir de aquí ya se puede cambiar."""
        before = self.node.health(ct)
        snapshot = 'antes_app_' + dt.datetime.fromtimestamp(now).strftime('%Y%m%d%H%M')
        op.step('snapshot', snapshot=snapshot, copias=[Path(copy).name for copy in copies])
        try:
            self.node.snapshot(ct, snapshot)
        except politicas.ERRORS as exc:
            self.central.tidy(self.node.remove, ct, snapshot)       # por si quedó a medio hacer
            raise Untouched(f'No se ha podido hacer el snapshot ({str(exc)[-200:]}).') from exc
        op.step('cambio', antes=recuperacion.packed(before))
        return before, snapshot

    def settled(self, ct, before, extra=None):
        if self.doing and self.doing.ct == ct:
            self.doing.step('comprobar')
        return recuperacion.settled(self.node, ct, before, self.sleep, extra)

    def kept(self, snapshot, **data):
        """Tras volver atrás, el snapshot se guarda: la base de datos no ha retrocedido."""
        self.state.setdefault('keep', []).append(snapshot)
        return dict(snapshot=snapshot, **data)

    def deploy(self, offer, now):
        name, rebuild = offer['target'], offer.get('kind') == 'reconstruir'
        spec = DEPLOY[name]
        reason = ('reconstruir la imagen con sus arreglos' if rebuild else
                  f"propuesta {offer['pull']}" if offer.get('pull') else 'código nuevo')
        dot, text = self.change(spec['ct'], offer.get('kind') or 'desplegar', f'{name}: {reason}',
                                lambda op: self.deploying(op, spec, offer, rebuild, now), offer.get('esperado', ()))
        self.tell(dot, name, text, name, now, spec['ct'])
        good = dot == '🟢'
        if good:
            self.review_again(now)
        url = f"https://github.com/{spec['repo']}/pull/{offer['pull']}" if offer.get('pull') else ''
        try:                    # el aviso ya salió; el panel es secundario
            if not rebuild:     # reconstruir no es una propuesta del agente
                self.push([dict(tipo='propuesta', repo=name, estado='desplegado' if good else 'fallo',
                                url=url, motivo='' if good else text, hora=int(now))],
                          int(now) * 10 ** 9 + 2000)
            if good:            # las tablas del panel, sin esperar a la ronda
                self.project(name, spec, now)
        except politicas.ERRORS as exc:
            print(f'panel: {exc}', file=sys.stderr, flush=True)
        self.show(dot, spec['ct'])

    def deploying(self, op, spec, offer, rebuild, now):
        errors = (RuntimeError, OSError, subprocess.TimeoutExpired)
        ct, name, service, pins = spec['ct'], offer['target'], spec['service'], []
        if self.git(spec, 'git status --porcelain --untracked-files=no').strip():
            raise Untouched(f"Hay cambios hechos a mano en {spec['folder']}.")
        copies, tables = self.copied(spec)
        saved = self.copy_line(copies, now)
        if offer.get('pull'):
            path = f"/repos/{spec['repo']}/pulls/{offer['pull']}"
            pull = self.hub('GET', path)
            if not pull.get('merged'):
                if pull['state'] != 'open' or pull['head']['sha'] != offer['sha']:
                    raise Untouched('La propuesta ha cambiado desde el aviso.')
                if 'main' in offer and set(self.heads(spec)) != {offer['main']}:
                    raise Untouched('El código de GitHub ha cambiado desde la prueba; la repito antes.')
                self.hub('PUT', path + '/merge', {'sha': offer['sha']})
                if 'main' in offer and not self.joined(spec, offer, self.heads(spec)[1]):
                    raise Untouched('Ha entrado otro código en GitHub a la vez; te lo ofrezco con botón.')
                for number, sha in offer.get('con', ()):
                    self.hub('PUT', f"/repos/{spec['repo']}/pulls/{number}/merge", {'sha': sha})
            pins = pinned(pull.get('body') or '')
        have, published = self.heads(spec)
        if have == published and not rebuild:
            return '🟢', 'Ya estaba desplegado. No se ha tocado.', {}
        # Solo se exige lo que ya respondía antes de tocar nada.
        web = bool(spec.get('url')) and not self.pages(spec)
        before, snapshot = self.secured(op, ct, now, copies)
        every = ' '.join([service] + pins)      # el servicio y las imágenes fijadas que cambian
        whole, up = dict(spec, service=every), f'docker compose up -d {every}'
        # Otra imagen auxiliar (la que prepara la base, por ejemplo) no está en esa lista: se arranca todo.
        lines = [] if rebuild else [x for x in self.git(
            spec, f"git diff -U0 {have} {published} -- '*compose*.yml' '*compose*.yaml'").split('\n')
            if re.match(r'[+-]\s*image:', x)]
        # Si solo cambian imágenes de otros, la aplicación no se reconstruye: tampoco se hizo en la prueba.
        borrowed = bool(lines) and self.only_compose(spec, have, published)
        helpers, engine = bool(lines) and not pins, any(DATABASES.search(x) for x in lines)
        up = 'docker compose up -d' if helpers else up

        def working():
            return self.started(whole) or self.lost(spec, tables) or (self.pages(spec, 3) if web else []) \
                or self.settled(ct, before)

        if engine:      # la base ya no se abre con la versión anterior: solo vale volver al snapshot
            op.step('base de datos')
        with self.boost(ct, name, op):
            images = self.images(whole)
            if images and not engine:
                op.step('versión anterior', vuelta=dict(proyecto=name, codigo=have, hasta=published, imagenes=images,
                                                        servicio=every, arranque=up))
            try:
                if rebuild:     # el mismo código, sin caché: también se repite el «upgrade»
                    self.git(spec, self.rebuild_command(spec, now), timeout=3600)
                else:
                    self.git(spec, 'git merge --ff-only @{u}')
                if not rebuild and not borrowed:
                    # «--pull»: la imagen base al día, con sus fallos corregidos.
                    day = dt.datetime.fromtimestamp(now).strftime('%Y-%m-%d')
                    self.git(spec, f'docker compose build --pull --build-arg PARCHES={day} '
                                   f'{service}', timeout=3600)
                if pins:
                    self.git(spec, 'docker compose pull ' + ' '.join(pins), timeout=3600)
                if helpers:
                    self.git(spec, self.MISSING, timeout=3600)
            except errors as exc:
                self.git(spec, f'git reset --hard {have}')
                return '🟠', f'No compila; {name} sigue como estaba. {str(exc)[-200:]}', {}
            try:
                self.git(spec, up, timeout=900)
                reasons = working()
            except errors as exc:
                reasons = [str(exc)[-200:]]
            if not reasons:
                if rebuild:
                    self.tried(name, self.known(spec), now)
                unchecked = ' La dirección de comprobación ya no respondía antes: no se ha ' \
                            'comprobado la web.' if spec.get('url') and not web else ''
                return '🟢', f'Desplegado y en marcha.{unchecked}{saved}{self.undo_line(now)}', {}
            if engine:
                return self.restored(op, ct, snapshot, before, reasons, saved)
            # Se vuelve al código anterior; restaurar el CT perdería lo guardado desde entonces.
            op.step('vuelta atrás')
            try:
                self.git(spec, f'git reset --hard {have}')
                if images:      # las de antes, tal cual: reconstruir usaría la base nueva
                    for image, tag in images:
                        self.git(spec, f'docker tag {image} {tag}')
                else:
                    self.git(spec, f'docker compose build {service}', timeout=3600)
                self.git(spec, up, timeout=900)
                missing = working()
            except errors as exc:
                missing = [str(exc)[-200:]]
            if missing:
                return '🔴', f"REVISAR A MANO: {'; '.join(missing)}.{saved}", \
                    self.kept(snapshot, recuperacion='no ha funcionado')
            return '🟠', f"Ha vuelto la versión anterior: {'; '.join(reasons)}. Snapshot " \
                         f'guardado: {snapshot}.{saved}', \
                self.kept(snapshot, recuperacion='versión anterior, comprobada')

    def only_compose(self, spec, have, published):
        names = self.git(spec, f'git diff --name-only {have} {published}').split()
        return bool(names) and all(COMPOSE.search(name) for name in names) and images_only(
            self.git(spec, f'git diff -U0 {have} {published}'))

    def restored(self, op, ct, snapshot, before, reasons, saved):
        """El equipo entero, al snapshot de antes."""
        op.step('vuelta atrás')
        try:
            self.node.rollback(ct, snapshot)
            missing = self.settled(ct, before)
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            missing = [str(exc)[-200:]]
        if missing:
            return '🔴', f"REVISAR A MANO: {'; '.join(missing)}.{saved}", \
                self.kept(snapshot, recuperacion='no ha funcionado')
        return '🟠', f"Ha vuelto a como estaba: {'; '.join(reasons)}.{saved}", \
            dict(recuperacion='vuelta al snapshot, comprobado')

    def forward(self, ct, now, name, key):
        """Envía un fichero de sucesos si es nuevo. Devuelve lo enviado."""
        try:
            events = json.loads(self.node.run(ct, 'cat', '/var/lib/agente/' + name))
            made = max(event['hora'] for event in events)
        except (RuntimeError, ValueError, KeyError, TypeError):
            return []                   # aún no ha hecho nada
        if made <= self.state.get(key, 0):
            return []
        start = int(now) * 10 ** 9 + (1000 if key == 'proposed' else 0)
        self.push(events, start)
        self.state[key] = made          # solo si llegó: si falla, se reintenta
        self.save()
        return events

    def patch(self, ct, machine):
        with self.lock():
            done = self.central.patch(self.node, ct, policy=self.policy, **self.facts())
            status = self.node.patch_status(ct) or {}
            state = status.get('estado', '') if done else \
                'No había nada que instalar, o esos mismos parches ya fallaron antes.'
            dot = '🟢' if state.startswith('Actualizado') else '🔴' if state.startswith('REVISAR') else '🟠'
            listed = '\n'.join(status.get('detalle', [])[:12]) if dot == '🟢' else ''
            self.record(f'Parches · {machine}', dot == '🟢', state, time.time())
            if dot == '🔴':
                self.said.append(dot)
                self.deliver()
            else:
                self.announce(dot, ct, f'{dot} <b>Parches · {html.escape(machine)}</b>\n{html.escape(state)}'
                              + (f'\n<blockquote>{html.escape(listed)}</blockquote>' if listed else ''))
        self.show(dot, ct)

    def active(self, spec):
        stopped = []
        for service in spec['services']:
            state = self.node.run(spec['ct'], 'sh', '-c', f'systemctl is-active {service} || true')
            if state.strip() != 'active':
                stopped.append(f'el servicio {service} no está activo')
        return stopped

    def refresh(self, name, now, image=''):
        """Baja la imagen nueva de un servicio de terceros. Si no arranca, vuelve la anterior."""
        spec = DEPLOY[name]
        dot, text = self.change(spec['ct'], 'imagen', f'{name}: imagen nueva {image}'.strip(),
                                lambda op: self.refreshing(op, spec, name, now, image))
        done = ' actualizada' if dot == '🟢' else ''
        self.tell(dot, f'{html.escape(short(name))}: imagen{done}', text, f'{name} · imagen', now, spec['ct'])
        self.show(dot, spec['ct'])

    def refreshing(self, op, spec, name, now, image):
        errors, ct = (RuntimeError, OSError, subprocess.TimeoutExpired), spec['ct']
        copies, tables = self.copied(spec)
        saved = self.copy_line(copies, now)
        web = bool(spec.get('url')) and not self.pages(spec)
        before, snapshot = self.secured(op, ct, now, copies)

        def working():
            return self.started(spec) or self.lost(spec, tables) or (self.pages(spec, 3) if web else []) \
                or self.settled(ct, before)

        with self.boost(ct, name, op):
            command = ("docker inspect --format '{{.Image}} {{.Config.Image}}' "
                       '$(docker compose ps -q)')
            old = sorted({tuple(line.split()) for line in self.git(spec, command).split('\n')
                          if len(line.split()) == 2})
            try:
                self.git(spec, 'docker compose pull', timeout=3600)
                self.git(spec, 'docker compose up -d', timeout=900)
                reasons = working()
            except errors as exc:
                reasons = [str(exc)[-200:]]
            if not reasons:
                what = f'{image}, en marcha y comprobada.' if image else 'En marcha y comprobada.'
                return '🟢', f'{what}{saved}{self.undo_line(now)}', {}
            op.step('vuelta atrás')
            try:                # las de antes, tal cual; la base de datos no retrocede
                for previous, tag in old:
                    self.git(spec, f'docker tag {previous} {tag}')
                self.git(spec, 'docker compose up -d', timeout=900)
                missing = working()
            except errors as exc:
                missing = [str(exc)[-200:]]
            if missing:
                return '🔴', f"REVISAR A MANO: {'; '.join(missing)}.{saved}", \
                    self.kept(snapshot, recuperacion='no ha funcionado')
            return '🟠', f"Ha vuelto la imagen anterior: {'; '.join(reasons)}. Snapshot " \
                         f'guardado: {snapshot}.{saved}', \
                self.kept(snapshot, recuperacion='imagen anterior, comprobada')

    def within_node(self, wanted, now):
        """Lo pedido, sin pasarse de lo que el nodo tiene: ni más núcleos, ni la RAM que no sobra."""
        wanted = dict(wanted)
        try:
            if 'cores' in wanted:
                wanted['cores'] = min(wanted['cores'], int(self.node.host('nproc').strip()))
        except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired, AttributeError):
            pass                    # sin saber cuántos hay, se pide lo configurado
        if 'memory' in wanted:
            try:
                free = int(self.node.host('awk', '/MemAvailable/ {print int($2/1024)}',
                                          '/proc/meminfo').strip())
                missing = wanted['memory'] - int(now.get('memory', 0))
                if missing > free - 1024:       # un GB de margen para el nodo
                    del wanted['memory']
            except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired, AttributeError):
                del wanted['memory']            # sin saber qué sobra, no se arriesga
        return wanted

    @contextlib.contextmanager
    def boost(self, ct, name, op):
        """Más máquina mientras dura el cambio; después, lo que había, pase lo que pase."""
        back = []
        try:
            raised, back = self.resources(ct, name)
            if back:
                op.step('recursos', recursos=back)      # si se corta, se sabe con qué se deja
            if raised:
                self.node.pct('set', str(ct), *raised)
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            print(f'recursos del CT {ct}: {exc}', file=sys.stderr, flush=True)
        try:
            yield
        finally:
            if back:
                try:
                    recuperacion.give_back(self.node, ct, back, self.sleep)
                except (RuntimeError, subprocess.TimeoutExpired):
                    self.outbox.put(f'🟠 <b>CT {ct}</b>\nNo se han podido devolver los recursos: '
                                    f'{" ".join(back)}. Ponlos a mano.')

    def resources(self, ct, name):
        """Lo que hay que cambiar para actualizar y con qué se deja como estaba."""
        wanted = CFG['apps_recursos'].get(name)
        if wanted is None:           # sin cifras propias: el perfil general
            wanted = CFG.get('recursos_actualizar') or {}
        normal = wanted.get('normal') or {}
        wanted = wanted.get('actualizar', {} if normal else wanted)
        now = dict(re.findall(r'^(cores|memory|swap): *(\d+)', self.node.pct('config', str(ct)), re.M))
        wanted = self.within_node(wanted, now)
        raised, back = [], []
        for key in ('cores', 'memory', 'swap'):
            # Sin la línea «cores» el CT ya usa todos los núcleos.
            current = now.get(key, '512' if key == 'swap' else None)
            during = current
            if key in wanted and current is not None and int(current) < wanted[key]:
                raised += ['--' + key, str(wanted[key])]
                during = str(wanted[key])
                back += [] if key in normal else ['--' + key, current]
            if key in normal and str(normal[key]) != during:
                back += ['--' + key, str(normal[key])]
        return raised, back

    def update(self, name, now):
        spec = APPS[name]
        dot, text = self.change(spec['ct'], 'app', f"{spec['title']}: versión nueva",
                                lambda op: self.updating(op, spec, name, now))
        self.tell(dot, spec['title'], text, spec['title'], now, spec['ct'])
        self.show(dot, spec['ct'])

    def updating(self, op, spec, name, now):
        errors, ct = (RuntimeError, OSError, subprocess.TimeoutExpired), spec['ct']
        copies, _ = self.copied(spec, projects=False)
        old = self.installed(name)
        before, snapshot = self.secured(op, ct, now, copies)
        try:
            with self.boost(ct, name, op):
                self.node.run(ct, 'sh', '-c', spec['update'], timeout=3 * 3600)
                self.sleep(60)      # que vuelvan a arrancar
                reasons = self.settled(ct, before, lambda: self.active(spec))
                new = self.installed(name)
                if not new or not newer(new, old or '0'):
                    reasons.append(f'la versión sigue en {old}')
        except errors as exc:
            reasons = [str(exc)[-200:]]
        if not reasons:
            return '🟢', f'Actualizado de {old} a {new}.{self.copy_line(copies, now)}{self.undo_line(now)}', \
                dict(versiones=[f'{old} → {new}'])
        op.step('vuelta atrás')
        try:
            self.node.rollback(ct, snapshot)
            self.sleep(60)
            missing = self.settled(ct, before)
        except errors as exc:
            missing = [str(exc)[-200:]]
        if missing:
            return '🔴', f"REVISAR A MANO: {'; '.join(missing)}.", \
                self.kept(snapshot, recuperacion='no ha funcionado')
        # El snapshot sobra, pero no se borra ahora: caduca solo, y así un corte no lo deja a medias.
        return '🟠', 'Deshecho, todo como antes: ' + '; '.join(reasons), \
            dict(recuperacion='vuelta al snapshot, comprobado')
