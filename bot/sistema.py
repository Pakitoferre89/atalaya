"""Pasar un CT a la versión siguiente de Debian, cuando la suya acumula fallos que ya no se corrigen.

Cambia el equipo entero, así que siempre espera al botón: primero se hace en un clon, y la tarjeta
cuenta cómo ha ido. Después, copia de sus bases, snapshot, cambio, reinicio y comprobación; si algo no
vuelve como estaba, el CT vuelve a su snapshot.
"""
import html
import re
import subprocess
import sys

import politicas
from .comun import APPS, DEPLOY, MONITOR, Untouched, WAIT
from .limpieza import OWN
from .retroportes import LIST, PINS
from .rutas import amount, serious, tally

NEXT = {'bullseye': 'bookworm', 'bookworm': 'trixie'}
NUMBER = {'bookworm': '12', 'trixie': '13'}
SPACE = 4000            # MB libres que pide el cambio
OFFICIAL = re.compile(r'https?://(?:deb|security|ftp\.\w+)\.debian\.org\b')
SOURCES = 'cat /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null || true'
CONTAINERS = "command -v docker >/dev/null && docker ps --format '{{.Names}}' || true"


def raising(old, new):
    """Las órdenes del cambio. Con «confold» se respeta la configuración que haya."""
    apt = ('DEBIAN_FRONTEND=noninteractive apt-get -y -q -o Dpkg::Options::=--force-confdef '
           '-o Dpkg::Options::=--force-confold ')
    # La versión nueva ya trae lo que se puso de backports, y su repositorio puede no existir todavía.
    return (f'set -e; export LC_ALL=C; rm -f {LIST} {PINS}; find /etc/apt/sources.list /etc/apt/sources.list.d -type f '
            f"\\( -name '*.list' -o -name '*.sources' \\) -exec sed -i 's/\\b{old}\\b/{new}/g' {{}} + ; "
            f'apt-get update -q; {apt}upgrade --without-new-pkgs; {apt}full-upgrade; {apt}autoremove; apt-get clean')


class Sistema:
    def release(self, ct):
        out = self.node.run(ct, 'sh', '-c', '. /etc/os-release; echo "$ID $VERSION_CODENAME"').split()
        return out[1] if len(out) == 2 and out[0] == 'debian' else ''

    def held_back(self, ct):
        """Por qué no se puede cambiar solo: paquetes que no son de Debian y podrían no existir en la otra."""
        lines = [x for x in self.node.run(ct, 'sh', '-c', SOURCES).splitlines() if re.match(r'\s*(deb|URIs:)', x)]
        return [x for x in lines if not OFFICIAL.search(x)]

    def new_releases(self, now):
        """Se ofrece solo donde hay fallos que ganar y nada más que mantener: ni aplicaciones ni contenedores."""
        if not self.box:            # sin probarlo antes en un clon no se ofrece
            return
        busy = {spec['ct'] for spec in [*APPS.values(), *DEPLOY.values()]} | {MONITOR}
        for ct, machine in self.node.eligible():
            if ct in busy or self.locked(ct):
                continue
            try:
                old = self.release(ct)
                new = NEXT.get(old)
                rows = [r for r in serious(self.listed(ct) or [])
                        if r.get('fuente') == OWN and r.get('corregida') in (None, '', '—')]
                pin = f'{old} {new}' if new and rows and not self.held_back(ct) \
                    and not self.node.run(ct, 'sh', '-c', CONTAINERS).strip() else None
                if not self.due(f'sistema-{ct}', pin, now):
                    continue
                trial = self.rehearse_release(ct, old, new)
            except politicas.ERRORS + (TypeError,) as exc:
                print(f'Debian del CT {ct}: {str(exc)[-200:]}', file=sys.stderr, flush=True)
                continue
            if trial is WAIT:
                continue
            card = (f'🔵 <b>{html.escape(machine)}: Debian {NUMBER[old]} → {NUMBER[new]}</b>\nCT {ct}\n\n'
                    f'Tiene {amount(tally(rows))} sin corregir en su versión de Debian; la siguiente ya trae muchos '
                    'corregidos. Se reinicia una vez y está unos minutos sin servicio. Mientras dure, no guardes nada en él: '
                    'si hubiera que volver atrás, se perdería.')
            if not trial['ok']:
                self.refuse('sistema', str(ct), card, trial)
            else:
                self.offer('sistema', str(ct), card + self.tested(trial) + '\n\n👤 <b>Espera tu botón:</b> cambia el '
                           'equipo entero.', now, f'Pasar a Debian {NUMBER[new]}', pin=pin)
            self.mark(f'sistema-{ct}', pin, now)
        self.save()

    def upgraded(self, ct, new):
        """Reinicia y mira que haya quedado bien."""
        self.node.pct('reboot', str(ct))
        self.sleep(60)
        reasons = [] if self.release(ct) == new else ['no ha quedado en la versión nueva']
        if self.node.run(ct, 'dpkg', '--audit').strip():
            reasons.append('dpkg tiene paquetes a medias')
        return reasons

    def rehearse_release(self, ct, old, new):

        def check(clone):       # hasta aquí ya se ha visto que todo sigue en pie: falta que aguante el reinicio
            before = self.node.health(clone)
            return self.upgraded(clone, new) + self.settled(clone, before)

        return self.rehearse(ct, dict(objetivo=f'pasar a {new}', online=[raising(old, new)], check=check))

    def raise_release(self, offer, now):
        ct = int(offer['target'])
        machine, (old, new) = dict(self.machines()).get(ct, f'CT {ct}'), offer['pin'].split()
        dot, text = self.change(ct, 'sistema', f'pasar a Debian {NUMBER[new]}',
                                lambda op: self.raising_release(op, ct, old, new, now))
        self.tell(dot, f'{html.escape(machine)}: ' + (f'ya en Debian {NUMBER[new]}' if dot == '🟢' else 'cambio de Debian'),
                  text, f'{machine} · Debian', now, ct)
        self.show(dot, ct)

    def raising_release(self, op, ct, old, new, now):
        if self.release(ct) != old:
            raise Untouched('Ya no está en la versión de Debian que se probó.')
        if self.node.free_mb(ct) < SPACE:
            raise Untouched(f'Sin espacio: hacen falta {SPACE} MB libres.')
        try:
            copies = self.central.backup(self.node, ct)
        except politicas.ERRORS as exc:
            raise Untouched(f'No se ha podido copiar la base de datos ({str(exc)[-200:]}).') from exc
        saved = self.copy_line(copies, now)
        before, snapshot = self.secured(op, ct, now, copies)
        try:
            self.node.run(ct, 'sh', '-c', raising(old, new), timeout=2 * 3600)
            reasons = self.upgraded(ct, new) or self.settled(ct, before)
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            reasons = [str(exc)[-200:]]
        if not reasons:
            return '🟢', f'En marcha y comprobado.{saved}{self.undo_line(now)}', {}
        return self.restored(op, ct, snapshot, before, reasons, saved)
