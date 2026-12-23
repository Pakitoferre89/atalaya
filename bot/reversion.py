"""«Volver atrás»: deshacer un cambio que salió bien pero que no quieres.

Se elige la manera que menos pierde: la versión anterior de la aplicación, sin tocar sus datos; los
mismos paquetes otra vez; o el equipo entero como estaba. Antes de confirmar se dice qué cambió, qué
vuelve y qué se perdería. Deshacer es otro cambio más: con su snapshot, su comprobación y su apunte.
"""
import contextlib
import datetime as dt
import html
import re
import subprocess

import politicas

from . import fallos
from .comun import APPS, DEPLOY, KEEP, MONITOR, Untouched
from .mandos import KINDS, moment
from .telegram import keyboard
from .textos import short

KINDS_BACK = ('parches', 'app', 'imagen', 'desplegar', 'etiqueta', 'base', 'reconstruir', 'plataforma', 'propias', 'sobra',
              'sistema', 'retroporte', 'reversion')
SETTINGS = '/var/lib/atalaya/quitados-{}.tgz'       # la configuración de lo que se quita, dentro del CT
SAVE = ("umask 077; mkdir -p /var/lib/atalaya; dpkg-query -W -f '${{Conffiles}}\\n' {names} 2>/dev/null | awk 'NF > 1 {{print $1}}' "
        '| tar czf {path} --ignore-failed-read -T - 2>/dev/null || true')
NOT_YET = 'No he podido prepararlo: '


class Reversion:
    # --- qué se puede deshacer y cómo ---------------------------------------------------
    def undoable(self, ct=None, now=None):
        """Los cambios que siguen puestos y guardan cómo estaba todo, el más reciente primero."""
        found = []
        with contextlib.suppress(OSError):
            for op in self.policy.journal.operations(ct):
                if op.get('resultado') == 'hecho' and op.get('snapshot') and op.get('tipo') in KINDS_BACK \
                        and not self.undone(op) and (now is None or now - op.get('fin', 0) < KEEP):
                    found.insert(0, op)
        return found

    @staticmethod
    def undone(op):
        return any(step == 'revertida' for step, _ in op['pasos'])

    def back_button(self, ct):
        """El botón del último cambio de un equipo, para la tarjeta que lo cuenta."""
        last = next(iter(self.undoable(ct)), None) if ct else None
        return keyboard(('Volver atrás', 'v:' + last['id'])) if last else None

    def undoing(self, ident):
        """(el cambio, la manera de deshacerlo, lo que vino después). Falla diciendo por qué no se puede."""
        op = next((op for op in self.policy.journal.operations() if op['id'] == ident), None)
        if not op or op.get('resultado') != 'hecho':
            raise Untouched('Ese cambio ya no consta como hecho.')
        if self.undone(op):
            raise Untouched('Ese cambio ya se deshizo.')
        later = [o for o in self.policy.journal.operations(op['ct']) if o['inicio'] > op['fin'] and not self.undone(o)
                 and o.get('resultado') == 'hecho' and any(step == 'cambio' for step, _ in o['pasos'])]
        if self.version_ready(op, later):
            return op, 'version', []
        if op.get('anteriores') and self.can_lower(op):
            return op, 'retroporte', []
        if op.get('quitados') and self.packages_ready(op):
            return op, 'paquetes', []
        if op.get('snapshot') in re.findall(r'\bantes_\w+', self.node.pct('listsnapshot', str(op['ct']))):
            return op, 'snapshot', later
        raise Untouched(f'Lo que se guardó de antes ya se ha borrado: se conserva {KEEP // 3600} horas, o hasta los siguientes parches.')

    def version_ready(self, op, later):
        """¿Sigue el código donde lo dejó y están aún las imágenes de antes?"""
        kept, spec = op.get('vuelta') or {}, DEPLOY.get((op.get('vuelta') or {}).get('proyecto'))
        if not spec or not kept.get('imagenes') or any((o.get('vuelta') or {}).get('proyecto') == kept['proyecto'] or
                                                       o.get('tipo') == 'reversion' for o in later):
            return False
        try:
            here = self.git(spec, 'git rev-parse HEAD').strip()
            clean = not self.git(spec, 'git status --porcelain --untracked-files=no').strip()
            self.git(spec, "docker image inspect --format '{{.Id}}' " + ' '.join(image for image, _ in kept['imagenes']))
        except politicas.ERRORS:
            return False
        return clean and bool(here) and here.startswith(kept['hasta'])

    def packages_ready(self, op):
        ask = f"apt-get install -s -q {' '.join(op['quitados'])} >/dev/null 2>&1 && echo si || echo no"
        with contextlib.suppress(*politicas.ERRORS):
            return self.node.run(op['ct'], 'sh', '-c', ask, timeout=300).strip() == 'si'
        return False

    # --- contarlo antes ------------------------------------------------------------------
    def explain(self, op, how, later, now):
        """Todo lo que hay que saber antes de confirmar."""
        ct, when = op['ct'], next((at for step, at in op['pasos'] if step == 'cambio'), op['inicio'])
        name = html.escape(dict(self.machines()).get(ct) or f'CT {ct}')
        done = ', '.join(op.get('versiones') or [])[:400] or op.get('motivo') or KINDS.get(op.get('tipo'), '')
        lines = [f'↩️ <b>Volver atrás · {name}</b>', f"<b>Qué se cambió</b> ({moment(op['fin'])}): {html.escape(done)}"]
        if how == 'version':
            kept = op['vuelta']
            lines += [f"<b>Qué vuelve:</b> {html.escape(short(kept['proyecto']))}, a su versión anterior "
                      f"({kept['codigo'][:7]}) y con sus imágenes de entonces.",
                      '<b>Datos:</b> no se toca ninguno. Lo guardado desde entonces se queda.',
                      '<b>Servicio:</b> se corta un momento.',
                      '<b>Hasta cuándo:</b> mientras no haya otro cambio de esta aplicación.']
        elif how == 'paquetes':
            lines += [f"<b>Qué vuelve:</b> {html.escape(', '.join(op['quitados'])[:400])}, con su configuración.",
                      '<b>Datos:</b> no se toca ninguno.', '<b>Servicio:</b> no se corta.',
                      '<b>Hasta cuándo:</b> mientras Debian siga publicando esas versiones.']
        elif how == 'retroporte':
            lines += [f"<b>Qué vuelve:</b> {html.escape(', '.join(op['anteriores'])[:400])}, las versiones normales de Debian. Se quita el repositorio de backports"
                      + (f" y lo que trajo: {html.escape(', '.join(op['nuevos'])[:200])}" if op.get('nuevos') else '') + '.',
                      '⚠️ <b>Vuelve también el fallo que corregía.</b>', '<b>Datos:</b> no se toca ninguno.', '<b>Servicio:</b> se reinicia el del paquete.',
                      '<b>Hasta cuándo:</b> mientras Debian siga publicando esas versiones.']
        else:
            made = dt.datetime.strptime(op['snapshot'][-12:], '%Y%m%d%H%M').timestamp()
            hours = max(1, round((now - when) / 3600))
            lines += [f'<b>Qué vuelve:</b> el equipo entero, como estaba el {moment(when)}.',
                      f"⚠️ <b>Datos: se pierde todo lo guardado en él en {'la última hora' if hours == 1 else f'las últimas {hours} horas'}.</b> "
                      'Antes copio sus bases de datos y hago otro snapshot, por si te arrepientes.',
                      '<b>Servicio:</b> el equipo se reinicia; unos minutos parado.'
                      + (' Sin paneles mientras tanto, y con un hueco en las gráficas.' if ct == MONITOR else ''),
                      f'<b>Hasta cuándo:</b> {moment(made + KEEP)}.']
            if later:
                also = ', '.join(dict.fromkeys(str(KINDS.get(o.get('tipo'), o.get('tipo'))) for o in later))
                lines.append(f'<b>También se deshace</b> lo que vino después: {html.escape(also)}.')
        with contextlib.suppress(*politicas.ERRORS):
            solved = len(fallos.outcome(ct, op['inicio'])['resueltos'])
            if solved:
                lines.append(f"🛡 {'Volvería 1 fallo que se corrigió' if solved == 1 else f'Volverían hasta {solved} fallos que se corrigieron'}.")
        if DEPLOY.get((op.get('vuelta') or {}).get('proyecto'), {}).get('market') or \
                any(spec['ct'] == ct and spec.get('market') for spec in DEPLOY.values()):
            lines.append('Comprueba que el mercado esté cerrado.')
        lines.append('Lo mismo no volverá a aplicarse solo.')
        return '\n'.join(lines)

    def ask_back(self, ident, now):
        """Han pulsado «Volver atrás»: se explica y se pide confirmarlo."""
        try:
            op, how, later = self.undoing(ident)
        except politicas.ERRORS + (Untouched,) as exc:
            why = str(exc) if isinstance(exc, Untouched) else NOT_YET + str(exc)[-200:]
            return self.notify(f'🟠 <b>No se puede volver atrás</b>\n{html.escape(why)}')
        self.withdraw('reversion', ident, 'Hay otra tarjeta más reciente.')
        self.offer('reversion', ident, self.explain(op, how, later, now), now, 'Volver atrás', ct=op['ct'], manera=how,
                   junto=[o['id'] for o in later], sure=True)

    def list_back(self, now):
        """(texto, botones) de /volver."""
        names, kept = dict(self.machines()), {}
        for ct in {op['ct'] for op in self.undoable(now=now)} & set(names):
            with contextlib.suppress(*politicas.ERRORS):
                kept[ct] = self.node.pct('listsnapshot', str(ct))
        rows = [op for op in self.undoable(now=now) if op['snapshot'] in kept.get(op['ct'], '')][:8]
        if not rows:
            return f'↩️ <b>No hay nada que deshacer</b>\nSe puede volver atrás durante {KEEP // 3600} horas.', None
        what = [f"{names.get(op['ct'], 'CT ' + str(op['ct']))} · {KINDS.get(op['tipo'], op['tipo'])}" for op in rows]
        text = '↩️ <b>Lo que se puede deshacer</b>\n' + '\n'.join(
            f"{n}. {html.escape(row)} · {moment(op['fin'])}" for n, (row, op) in enumerate(zip(what, rows), 1))
        return text, dict(inline_keyboard=[[{'text': f'{n}. {row}'[:60], 'callback_data': 'v:' + op['id']}]
                                           for n, (row, op) in enumerate(zip(what, rows), 1)])

    # --- hacerlo -------------------------------------------------------------------------
    def go_back(self, offer, now):
        ident, ct = offer['target'], offer['ct']
        done = {}
        dot, text = self.change(ct, 'reversion', f"volver atrás: {offer.get('manera')}",
                                lambda op: self.going_back(op, ident, offer, now, done))
        name = dict(self.machines()).get(ct) or f'CT {ct}'
        if dot == '🟢':
            self.settled_back(done['op'], done['junto'])
        self.tell(dot, f"{html.escape(name)}: {'vuelta atrás hecha' if dot == '🟢' else 'no se ha vuelto atrás'}", text,
                  f'{name} · vuelta atrás', now, ct)
        self.show(dot, ct)

    def going_back(self, op, ident, offer, now, done):
        old, how, later = self.undoing(ident)
        if (how, [o['id'] for o in later]) != (offer.get('manera'), offer.get('junto')):
            raise Untouched('Ha cambiado algo desde que te lo expliqué. Pulsa otra vez «Volver atrás».')
        done.update(op=old, junto=later)
        op.step('preparar', deshace=[ident] + offer['junto'], manera=how)
        return dict(version=self.back_to_version, paquetes=self.back_to_packages, retroporte=self.back_to_stable, snapshot=self.back_to_snapshot)[how](op, old, now)

    def back_to_version(self, op, old, now):
        kept, errors = old['vuelta'], (RuntimeError, OSError, subprocess.TimeoutExpired)
        spec = DEPLOY[kept['proyecto']]
        copies, tables = self.copied(spec)
        whole = dict(spec, service=kept['servicio'])
        web = bool(spec.get('url')) and not self.pages(spec)
        before, snapshot = self.secured(op, spec['ct'], now, copies)
        present = self.images(whole)

        def put(code, images):
            """Pone ese código y esas imágenes, y dice qué no funciona."""
            try:
                self.git(spec, f'git reset --hard {code}')
                for image, tag in images:
                    self.git(spec, f'docker tag {image} {tag}')
                self.git(spec, kept['arranque'], timeout=900)
                return self.started(whole) or self.lost(spec, tables) or (self.pages(spec, 3) if web else []) \
                    or self.settled(spec['ct'], before)
            except errors as exc:
                return [str(exc)[-200:]]

        reasons = put(kept['codigo'], kept['imagenes'])
        if not reasons:
            return '🟢', f'Ha vuelto la versión anterior y está en marcha. Los datos no se han tocado.{self.undo_line(now)}', {}
        op.step('vuelta atrás')
        missing = put(kept['hasta'], present)
        if missing:
            return '🔴', f"REVISAR A MANO: {'; '.join(missing)}.", self.kept(snapshot, recuperacion='no ha funcionado')
        return '🟠', f"La versión anterior no funciona con los datos de ahora: {'; '.join(reasons)}. Sigue la que había.", \
            self.kept(snapshot, recuperacion='versión de ahora, comprobada')

    def back_to_packages(self, op, old, now):
        ct = old['ct']
        copies = self.central.backup(self.node, ct)
        before, snapshot = self.secured(op, ct, now, copies)
        saved = SETTINGS.format(old['id'])
        try:
            self.node.run(ct, 'sh', '-c', 'DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends '
                          + ' '.join(old['quitados']) + f' && if [ -s {saved} ]; then tar xzf {saved} -C /; fi', timeout=1800)
            missing = {item.partition('=')[0] for item in old['quitados']} - self.installed_packages(ct)
            reasons = [f"no se ha instalado {', '.join(sorted(missing))}"] if missing else self.settled(ct, before)
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            reasons = [str(exc)[-200:]]
        if reasons:
            return self.restored(op, ct, snapshot, before, reasons, '')
        return '🟢', f'Los paquetes están otra vez, con su configuración.{self.undo_line(now)}', {}

    def back_to_snapshot(self, op, old, now):
        ct = old['ct']
        try:
            copies = self.central.backup(self.node, ct)
        except politicas.ERRORS as exc:
            raise Untouched(f'No se ha podido copiar la base de datos ({str(exc)[-200:]}).') from exc
        before, snapshot = self.secured(op, ct, now, copies)
        then = tuple(set(part) for part in old.get('antes') or ([], [], []))
        try:
            self.node.rollback(ct, old['snapshot'])
            reasons = self.settled(ct, then)
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            reasons = [str(exc)[-200:]]
        if reasons:             # como estaba hace un momento
            return self.restored(op, ct, snapshot, before, reasons, '')
        return '🟢', f'El equipo está como antes del cambio, y en marcha.{self.copy_line(copies, now)}{self.undo_line(now)}', {}

    # --- lo que queda apuntado --------------------------------------------------------------
    def settled_back(self, op, later):
        """El cambio deja de constar como puesto, y el mismo no vuelve a entrar solo."""
        for item in [op] + later:
            self.policy.journal.write(id=item['id'], ct=item['ct'], suceso='paso', paso='revertida')
            order = item.get('orden') or {}
            if order.get('pin'):
                self.state.setdefault('vetoed', {})[f"{order['clase']}:{order['destino']}"] = order['pin']
            if item.get('tipo') == 'parches' and item.get('pedidos'):       # se esperan versiones nuevas
                self.node.save_patch(item['ct'], dict(self.node.patch_status(item['ct']) or {}, fallidos=item['pedidos'],
                                                      estado='Deshecho con tu botón'))
        self.save()
