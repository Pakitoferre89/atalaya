"""De quién es cada fallo. Nadie tiene que ir señalándolos: se reparten todos y se cuenta lo que se atasca.

Cada vez que se buscan novedades se leen los análisis de todos los equipos y cada fallo grave recibe
una vía, que es quien lo puede quitar. Si uno tiene corrección y en una semana sigue ahí, se dice una
vez, con el motivo. Los lunes, el balance.

También entran solas las aplicaciones nuevas: lo que lleve Docker Compose con imágenes de terceros y los
programas de Community Scripts que se sepan actualizar. Un proyecto tuyo de GitHub se pregunta, porque
hay que dar permiso al agente sobre ese repositorio.
"""
import datetime as dt
import html
import json
import re
import sys

import politicas
from .comun import AGENTS, APPS, CATALOG, CFG, DATABASES, DEPLOY, MONITOR, PLANNED
from .limpieza import OWN

ROUTES = {              # vía -> quién lo quita, en el orden en que se cuenta
    'parches': 'los parches de las 04:00', 'sobra': 'quitar programas que sobran',
    'agente': 'las propuestas del agente', 'base': 'otra versión de la base de datos',
    'imagen': 'una imagen nueva de su creador', 'app': 'una versión nueva del programa',
    'plataforma': 'las imágenes de Monitoring', 'nadie': 'nadie: hay que verlo a mano',
    'espera': 'esperan a que se publique la corrección'}
STUCK = 7 * 86400
AGAIN = 30 * 86400      # lo atascado se recuerda como mucho una vez al mes
MAKER = 'Su creador todavía no ha publicado una versión sin ellos.'
WHY = {'parches': 'Se instalan de noche y siguen saliendo en el análisis.', 'imagen': MAKER, 'app': MAKER,
       'plataforma': MAKER, 'agente': 'El agente no ha encontrado una versión que los quite.',
       'base': 'Espera a que aceptes la propuesta.', 'sobra': 'Se quitarán con la próxima limpieza.',
       'nadie': 'Ninguna de las vías automáticas llega hasta ahí.'}
SLUGS = {'adguard': 'adguard', 'nginxproxymanager': 'npm', 'vaultwarden': 'vaultwarden'}      # Community Scripts
EXACT = re.compile(r':v?\d+\.\d+\.\d+\S*$')


def first_word(row):
    return str(row.get('paquete')).split(' (')[0]


def serious(rows):
    return [row for row in rows if row.get('prioridad') in ('critica', 'alta')]


def tally(rows):
    """[críticos, altos]. Un fallo que está en varios paquetes hermanos se cuenta una vez."""
    once = {}
    for row in rows:
        once.setdefault((row.get('equipo'), row.get('fuente'), row.get('cve')), []).append(row['prioridad'])
    critical = sum('critica' in levels for levels in once.values())
    return [critical, len(once) - critical]


def amount(pair):
    names = (('crítico', 'críticos'), ('alto', 'altos'))
    return ' y '.join(f'{n} {name[n != 1]}' for n, name in zip(pair, names) if n) or 'ninguno'


class Rutas:
    # --- el reparto ------------------------------------------------------------------
    @staticmethod
    def route(row, place):
        """La vía de un fallo. «espera» es que nadie ha publicado todavía cómo corregirlo."""
        source, fixed = str(row.get('fuente')), row.get('corregida') not in (None, '', '—')
        if source == OWN and first_word(row) in place['spare']:
            return 'sobra'
        if not fixed:
            return 'espera'
        if source == OWN:
            return 'parches' if place['patched'] else 'nadie'
        if source == 'Trivy / Programas a mano':
            return place['rest']
        return place['containers'].get(source.removeprefix('Trivy / '), place['rest'])

    def context(self, ct, machine):
        """Lo que hace falta saber de un equipo para repartir sus fallos."""
        containers = {}
        for name, spec in DEPLOY.items():
            if spec['ct'] != ct:
                continue
            own = self.homemade(spec) if spec.get('repo') else set()
            changing = any(o['kind'] == 'base' and o['target'] == name for o in self.state.get('offers', {}).values())
            for container, image, _ in self.standing(spec):
                containers[container] = ('agente' if container in own else 'base' if changing and DATABASES.search(image)
                                         else 'agente' if spec.get('repo') and EXACT.search(image) else 'imagen')
        known = machine == AGENTS or any(spec['ct'] == ct for spec in APPS.values())
        return dict(containers=containers, rest='plataforma' if ct == MONITOR else 'app' if known else 'nadie',
                    spare=set(self.state.get('spares', {}).get(str(ct), ())),
                    patched=ct not in self.central.NEVER_PATCH and (ct != MONITOR or CFG['parchear_monitoring']))

    def assign(self, now):
        """Reparte todos los fallos graves y apunta desde cuándo está cada uno que ya tiene arreglo."""
        old = self.state.get('routes', {})
        since, by_route, unread = {}, {}, []
        for ct, machine in self.machines():
            before = {key: flaws for key, flaws in old.get('since', {}).items() if key.split('|')[0] == str(ct)}
            try:
                rows, place = serious(self.listed(ct)), self.context(ct, machine)
            except politicas.ERRORS + (TypeError, AttributeError):
                unread.append(machine)          # sin leerlo no se da nada por arreglado
                since.update(before)
                continue
            for row in rows:
                route = self.route(row, place)
                by_route.setdefault(route, []).append(row)
                if route != 'espera':
                    key, flaw = f"{ct}|{row['fuente']}|{route}", f"{row['cve']} {first_word(row)}"
                    since.setdefault(key, {})[flaw] = min(before.get(key, {}).get(flaw, now), now)
        told = {key: at for key, at in old.get('told', {}).items() if key in since and now - at < AGAIN}
        self.state['routes'] = dict(at=now, since=since, told=told, unread=unread,
                                    totals={route: tally(rows) for route, rows in by_route.items()})
        self.stuck(now)
        self.balance(now)
        self.save()

    # --- lo que no avanza ------------------------------------------------------------
    def stuck(self, now):
        """Lo que tiene arreglo y lleva una semana igual: una tarjeta con el motivo de cada uno."""
        found, names = [], dict(self.machines())
        for key, flaws in self.state['routes']['since'].items():
            ct, source, route = key.split('|')
            late = sum(now - at >= STUCK for at in flaws.values())
            why = self.why(int(ct), route) if late else ''
            if why and key not in self.state['routes']['told'] and not self.locked(int(ct)):
                found.append((key, f"<b>{html.escape(names.get(int(ct), 'CT ' + ct))}</b> · "
                                   f"{html.escape(source.removeprefix('Trivy / '))}: {late}. {html.escape(why)}"))
        if found:
            self.say('🟡 <b>Fallos graves que no avanzan</b>\nTienen corrección y llevan más de una semana.\n\n'
                     + '\n'.join(text for _, text in found[:12])
                     + (f'\n… y {len(found) - 12} más' if len(found) > 12 else ''))
            self.state['routes']['told'].update({key: now for key, _ in found})

    def why(self, ct, route):
        """Por qué siguen ahí, o '' si ya están en camino."""
        offers = [o for o in self.state.get('offers', {}).values()
                  if now_open(o, self.clock()) and str(self.offer_ct(o)) == str(ct)]
        if any('at' in offer for offer in offers):
            return ''
        if offers:
            return 'Espera tu botón: ' + self.titled(offers[0], {}) + '.'
        failed = self.state.get('refused', {}).get(str(ct))
        return f'La última prueba no salió bien: {failed}' if failed else WHY[route]

    # --- el balance ------------------------------------------------------------------
    def shares(self):
        """Una línea por vía, para /pendientes y la tarjeta de los lunes."""
        totals = self.state.get('routes', {}).get('totals', {})
        return [f'{amount(totals[route])}: {who}' for route, who in ROUTES.items() if any(totals.get(route, ()))]

    def balance(self, now):
        """Los lunes, cuántos había y cuántos quedan."""
        day, last = dt.datetime.fromtimestamp(now), self.state.get('balance')
        routes = self.state['routes']
        if routes['unread'] or day.weekday() != 0 and last or last and now - last['at'] < 2 * 86400:
            return                  # a medio leer, el número engañaría
        left = [sum(pair[i] for pair in routes['totals'].values()) for i in (0, 1)]
        self.state['balance'] = dict(at=now, left=left)
        if not last:
            return
        gone = sum(last['left']) - sum(left)
        word = f'{gone} menos' if gone > 0 else f'{-gone} más' if gone else 'los mismos'
        self.say(f"{'🟢' if gone > 0 else '🟡'} <b>Fallos graves · balance de la semana</b>\nQuedan {amount(left)}: {word} que hace "
                 f"una semana ({amount(last['left'])}).\n\n<b>Quién los quita</b>\n" + '\n'.join(self.shares()))

    # --- aplicaciones nuevas ------------------------------------------------------------
    def remember(self):
        """Las que se encontraron solas otras veces."""
        for name, spec in self.state.get('found', {}).items():
            DEPLOY.setdefault(name, dict(spec, service='', space=2000, repo=''))
        for key, ct in self.state.get('found_apps', {}).items():
            APPS.setdefault(key, dict(CATALOG[key], ct=ct))

    def discover(self, now):
        for ct, machine in self.node.eligible():
            if self.locked(ct):
                continue
            try:
                self.new_program(ct, machine)
                self.new_projects(ct, machine, now)
            except politicas.ERRORS as exc:
                print(f'aplicaciones del CT {ct}: {str(exc)[-200:]}', file=sys.stderr, flush=True)
        self.save()

    def new_program(self, ct, machine):
        script = self.node.run(ct, 'sh', '-c', 'cat /usr/bin/update 2>/dev/null || true')
        slug = re.search(r'UPDATE_SCRIPT_NAME=\W*([a-z0-9-]+)|/ct/([a-z0-9-]+)\.sh', script)
        key = SLUGS.get(slug[1] or slug[2]) if slug else None
        if machine == AGENTS and 'npm-agente' not in APPS \
                and 'si' in self.node.run(ct, 'sh', '-c', 'test -x /usr/local/bin/npm && echo si || true'):
            key = 'npm-agente'
        if key and key not in APPS:
            self.state.setdefault('found_apps', {})[key] = ct
            self.remember()
            self.say(f'🆕 <b>{html.escape(machine)}: {CATALOG[key]["title"]}</b>\nDesde ahora lo vigilo y lo actualizo solo, '
                     'con prueba en un clon.')

    def new_projects(self, ct, machine, now):
        out = self.node.run(ct, 'sh', '-c', 'docker ps --format \'{{.Label "com.docker.compose.project"}}|'
                            '{{.Label "com.docker.compose.project.working_dir"}}|{{.Image}}\' 2>/dev/null || true')
        known = {spec.get('folder') for spec in DEPLOY.values() if spec['ct'] == ct}
        mine = [key for key, spec in APPS.items() if spec['ct'] == ct]
        for label, folder in sorted({tuple(line.split('|')[:2]) for line in out.splitlines() if line.count('|') == 2}):
            if not re.fullmatch(r'[\w.-]+', label) or not re.fullmatch(r'/[\w./-]+', folder) or folder in known \
                    or any(key in (label + folder).lower() for key in mine):
                continue
            spec = dict(ct=ct, folder=folder)
            services = json.loads(self.git(spec, 'docker compose config --format json'))['services']
            if not any(service.get('build') for service in services.values()):
                name = label if label not in DEPLOY else f'{label}-{ct}'
                self.state.setdefault('found', {})[name] = spec
                self.remember()
                self.say(f'🆕 <b>{html.escape(machine)}: {html.escape(name)}</b>\nHe encontrado esta aplicación. Desde ahora '
                         'miro sus imágenes y las actualizo solo, con prueba en un clon.')
            elif f'nuevo-{ct}-{label}' not in self.state.setdefault('seen', {}):      # una sola vez
                remote = self.git(spec, 'git remote get-url origin 2>/dev/null || true')
                there = re.search(r'github\.com[:/]([\w.-]+/[\w.-]+?)(?:\.git)?\s*$', remote)
                self.say(f'🆕 <b>{html.escape(machine)}: {html.escape(label)}</b>\n' + (
                    f'Es un proyecto tuyo de GitHub (<code>{html.escape(there[1])}</code>). Para que lo mantenga al día '
                    'tengo que poder escribir en ese repositorio: añádelo con <code>atalaya</code>, en «Añadir un proyecto».'
                    if there else 'Se construye aquí y no está en GitHub: puedo avisarte de sus fallos, pero no corregirlos.'))
                self.mark(f'nuevo-{ct}-{label}', 'si', now)


def now_open(offer, now):
    return now - offer['made'] <= PLANNED
