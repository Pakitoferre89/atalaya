"""Instalar la versión de «backports» de Debian cuando la normal no corrige un fallo que nos afecta de verdad.

Los backports son paquetes oficiales y firmados de una Debian más nueva, compilados para la de ahora, pero sin
la misma cobertura de seguridad. Por eso siempre van con botón. Se añade el repositorio bloqueado para todo menos
los paquetes aprobados, se prueba en un clon con reinicio, y «Volver atrás» repone las versiones y lo quita.

El analizador no los reconoce: mira solo la versión de Debian y seguirá contando el fallo. Aquí no se maquilla:
ese fallo no pasa a «corregida y verificada»; se dice que la versión instalada ya lleva la corrección.
"""
import html
import re
import subprocess

import politicas

from . import aplicabilidad, fallos
from .comun import WAIT, Untouched
from .consultas import Consultas

LIST, PINS = '/etc/apt/sources.list.d/atalaya-backports.sources', '/etc/apt/preferences.d/atalaya-backports'
APT = 'DEBIAN_FRONTEND=noninteractive apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold '
# Si uno de estos sale mal no queda equipo con el que volver atrás, o son datos: van por otro camino.
NEVER = re.compile(r'^(?:linux|glibc|gcc-|systemd|dbus|util-linux|pam|openssl|apt|dpkg|bash|coreutils|base-|debian-|init|udev|proxmox|pve|mysql|mariadb|postgres|mongo|redis|valkey|sqlite)')
CODENAME, SOURCE = re.compile(r'[a-z]{3,20}'), re.compile(r'[a-z0-9][a-z0-9.+-]{1,60}')
LINE = re.compile(r'([a-z0-9][a-z0-9.+-]*)=([\w.+:~-]+)')
# Además de que todo siga en pie: que lo cambiado funcione de verdad.
PROOFS = {'openssh': 'export PATH=$PATH:/usr/sbin; if command -v sshd >/dev/null; then sshd -t && p=$(sshd -T | awk \'tolower($1)=="port" {print $2; exit}\') '
                     '&& timeout 20 ssh-keyscan -p "$p" 127.0.0.1 2>/dev/null | grep -q . ; else ssh -V; fi'}


def adding(release, source):
    """Añade el repositorio, cerrado a todo menos a lo que sale de ese paquete fuente: una versión nueva puede venir en más piezas."""
    if not CODENAME.fullmatch(release) or not SOURCE.fullmatch(source):
        raise ValueError('Ese paquete no es válido.')
    suite = f'{release}-backports'
    return (f"set -e; export LC_ALL=C; printf 'Types: deb\\nURIs: http://deb.debian.org/debian\\nSuites: {suite}\\nComponents: main\\n"
            f"Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg\\n' > {LIST}; "
            f"printf 'Package: *\\nPin: release n={suite}\\nPin-Priority: -1\\n\\nPackage: src:{source}\\nPin: release n={suite}\\nPin-Priority: 500\\n' > {PINS}; "
            'apt-get update -q')


def raising(packages):
    """Solo sube esos. Si hubiera que quitar algo, apt se niega."""
    return f'{APT}--only-upgrade --no-remove install ' + ' '.join(sorted(packages))


# Para descargar, el clon para sus contenedores: hay que volver a ponerlos en marcha antes de juzgar nada.
WAKING = ("command -v docker >/dev/null || exit 0; docker ps -aq | xargs -r docker inspect --format '{{.HostConfig.RestartPolicy.Name}} {{.Id}}' "
          "| awk '$1 != \"no\" && $2 {print $2}' | xargs -r docker start")
REMOVING = f'rm -f {LIST} {PINS}; apt-get update -q'
LEAVES = re.compile(r'^Remv (\S+)', re.M)


def rehearsing(order):
    """La misma orden, sin hacer nada: solo cuenta lo que haría."""
    return 'export LC_ALL=C; ' + order.replace('apt-get ', 'apt-get -s ', 1)


class Retroportes:
    def our_packages(self, ct, source):
        """{paquete: versión} de los que salen de ese paquete fuente."""
        names = set()
        for result in (fallos.load_inventory(ct).get('Paquetes del CT') or {}).get('Results') or []:
            names |= {p['Name'] for p in result.get('Packages') or [] if (p.get('SrcName') or p['Name']) == source}
        return {name: v for name, v in self.package_versions(ct).items() if name in names}

    def reasons_for(self, case, ct):
        """Los CVE del caso que en ese equipo está verificado que nos afectan, cuando se decidió y también ahora. Lo de uno no vale para los demás."""
        then = {r['cve'] for r in case['decision'].get('aplica', []) if r['ct'] == ct and r['componente'] == 'Paquetes del CT' and aplicabilidad.proven(r) == 'afecta'}
        return sorted(then & {r['cve'] for r in fallos.active(ct) if r['componente'] == 'Paquetes del CT' and aplicabilidad.proven(r.get('aplica')) == 'afecta'})

    def already_fixes(self, source, cves, version, menu):
        """De esos CVE, los que Debian da por corregidos en la versión de la que sale el backport."""
        base, good = re.sub(r'~bpo\d+\+\d+$', '', version), []
        if base == version:
            raise politicas.ERRORS[0](f'{version} no es un backport.')
        for cve in cves:
            menu.sources.about(cve, ('Debian',))
            states = [s for d in menu.sources.docs.values() if d['quien'] == 'Debian' and d['sobre'] == cve for s in d['estados']]
            fixed = {s['version'] for s in states if s['paquete'] == source and s['estado'] == 'corregido' and '~' not in s['version']}
            if any(self.at_least(base, one) for one in fixed):
                good.append(cve)
        return good

    def at_least(self, have, wanted):
        return self.node.host('sh', '-c', 'dpkg --compare-versions "$1" ge "$2" && echo si || echo no', 'sh', have, wanted).strip() == 'si'

    def offer_backport(self, case, now):
        """Uno por equipo donde haga falta de verdad. Devuelve (los ofrecidos, por qué no en los demás)."""
        source, done, left = case['firma'].rpartition('|')[2], [], {}
        for ct in case['cts']:
            cves = self.reasons_for(case, ct)
            try:
                left[ct] = self.backport(ct, source, cves, case, now) if cves else 'ninguno de esos fallos le afecta con pruebas'
            except (*politicas.ERRORS, ValueError) as exc:
                left[ct] = str(exc)[-200:]
            if not left[ct]:
                done.append(ct)
                del left[ct]
        return done, left

    def backport(self, ct, source, cves, case, now):
        """Lo prueba y lo ofrece. Devuelve por qué no, o vacío."""
        if NEVER.match(source) or not SOURCE.fullmatch(source):
            return f'{source} es demasiado delicado para un backport'
        with self.lock():
            release, before = self.release(ct), self.our_packages(ct, source)
        if not release or not before:
            return 'no es Debian o no tiene ese paquete'
        if any(r['corregida'] != '—' for r in fallos.active(ct) if r['cve'] in cves and r['componente'] == 'Paquetes del CT' and r['paquete'] in before):
            return 'la versión normal ya trae la corrección'
        left = []
        trial = self.rehearse_backport(ct, source, release, before, left)
        if not trial or trial is WAIT:
            raise RuntimeError('No se ha podido probar en un clon.')
        if self.failed(trial) or not trial['tested']:
            return 'no supera la prueba: ' + '; '.join(trial['notes'])[:200]
        after, seen = left
        fixed = self.already_fixes(source, cves, after[min(before)], Consultas(self))
        if not fixed:
            return 'el backport publicado no corrige los que le afectan'
        worse = [r['cve'] for r in (seen or {}).get('nuevos', []) if fallos.ORDER.get(r['prioridad'], 4) <= 1]
        if worse:
            return f"traería fallos graves nuevos: {', '.join(worse[:4])}"
        pin = ' '.join(f'{name}={version}' for name, version in sorted(after.items()))
        self.offer('retroporte', f'{ct}|{source}', self.backport_card(ct, source, before, after, fixed, cves, case) + self.tested(trial)
                   + '\n\n👤 <b>Espera tu botón.</b> Los backports siempre los apruebas tú.', now, 'Instalar el backport', pin=pin, origen=source, caso=case['firma'], cves=fixed)
        return ''

    def rehearse_backport(self, ct, source, release, before, left):
        was = self.package_versions(ct)

        def check(clone):
            restart = self.node.health(clone)
            self.node.pct('reboot', str(clone))
            self.sleep(45)
            after = {name: v for name, v in self.package_versions(clone).items() if name in before or was.get(name) != v}
            reasons = self.backport_wrong(clone, source, before, after) + self.settled(clone, restart)
            if not reasons:
                left.extend([after, self.examine(ct, clone, {self.central.SYSTEM})])
            return reasons

        return self.rehearse(ct, dict(objetivo=f'backport de {source}', online=[adding(release, source), raising(before)], start=[WAKING], check=check))

    def backport_wrong(self, ct, source, before, after):
        still = sorted(name for name in before if '~bpo' not in after.get(name, ''))
        reasons = [f"no ha cambiado {', '.join(still)}"] if still else []
        if self.node.run(ct, 'dpkg', '--audit').strip():
            reasons.append('dpkg tiene paquetes a medias')
        if source in PROOFS and not reasons:
            try:
                self.node.run(ct, 'sh', '-c', PROOFS[source], timeout=60)
            except politicas.ERRORS as exc:
                reasons.append(f'{source} no pasa su prueba: {str(exc)[-120:]}')
        return reasons

    def backport_card(self, ct, source, before, after, fixed, cves, case):
        name, found = dict(self.machines()).get(ct, f'CT {ct}'), case['decision']
        ruled = [f"{v['que']}: {v['motivo']}" for v in found.get('vias', []) if v['estado'] in ('no sirve', 'descartada') and v['motivo']]
        change = '\n'.join(f"{p}: {before.get(p, 'no estaba')} → {after[p]}" for p in sorted(after))
        rest = sorted(set(cves) - set(fixed))
        lines = [f'🔵 <b>{html.escape(name)}: instalar el backport oficial de {html.escape(source)}</b>', f'CT {ct}', '', f'<blockquote>{html.escape(change)}</blockquote>',
                 f"<b>Por qué hace falta:</b> {html.escape(', '.join(fixed))} {'nos afectan' if len(fixed) > 1 else 'nos afecta'} y Debian no lo ha corregido en su versión normal."]
        if rest:
            lines.append(f"<b>No corrige:</b> {html.escape(', '.join(rest))}.")
        if ruled:
            lines.append(f"<b>Qué se ha descartado:</b> {html.escape('; '.join(ruled[:3])[:500])}")
        lines.append('<b>Ten en cuenta:</b> es un paquete oficial de Debian, pero los backports no tienen la misma cobertura de seguridad que la versión normal. '
                     'El análisis lo seguirá contando, porque solo mira la versión normal.')
        return '\n'.join(lines)

    # --- con el botón -------------------------------------------------------------------------
    def install_backport(self, offer, now):
        ct = self.offer_ct(offer)
        name = dict(self.machines()).get(ct, f'CT {ct}')
        dot, text = self.change(ct, 'retroporte', f"backport de {offer['origen']}", lambda op: self.installing_backport(op, ct, offer, now))
        self.tell(dot, f"{html.escape(name)}: backport de {html.escape(offer['origen'])}" + (' instalado' if dot == '🟢' else ''), text, f'{name} · backport', now, ct)
        self.show(dot, ct)

    def installing_backport(self, op, ct, offer, now):
        source, wanted = offer['origen'], dict(LINE.findall(offer['pin']))
        release, before = self.release(ct), self.our_packages(ct, source)
        was = self.package_versions(ct)
        fresh = sorted(set(wanted) - set(was))
        if not before or not set(before) <= set(wanted) or not release:
            raise Untouched('Ese equipo ya no es como cuando se probó.')
        try:
            copies = self.central.backup(self.node, ct)
        except politicas.ERRORS as exc:
            raise Untouched(f'No se ha podido copiar la base de datos ({str(exc)[-200:]}).') from exc
        saved = self.copy_line(copies, now)
        there, snapshot = self.secured(op, ct, now, copies)
        try:
            self.node.run(ct, 'sh', '-c', adding(release, source), timeout=600)
            plan = self.node.run(ct, 'sh', '-c', rehearsing(raising(before)), timeout=300)
            coming = dict(re.findall(r'^Inst (\S+) (?:\[[^\]]*\] )?\((\S+)', plan, re.M))
            if coming != wanted or LEAVES.search(plan):
                raise RuntimeError('ahora instalaría algo distinto de lo que se probó')
            self.node.run(ct, 'sh', '-c', raising(before), timeout=1800)
            op.step('retroporte', anteriores=[f'{p}={was[p]}' for p in sorted(wanted) if p in was], nuevos=fresh,
                    versiones=[f"{p} {was.get(p, 'no estaba')} → {wanted[p]}" for p in sorted(wanted)])
            after = {p: v for p, v in self.package_versions(ct).items() if p in before}
            reasons = self.backport_wrong(ct, source, before, after) + self.settled(ct, there)
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            reasons = [str(exc)[-200:]]
        if not reasons:
            return '🟢', f"Instalado y comprobado. La versión puesta lleva la corrección de {', '.join(offer['cves'])}.{saved}{self.undo_line(now)}", {}
        return self.restored(op, ct, snapshot, there, reasons, saved)

    def backport_in(self, ct, pin):
        have = self.package_versions(ct)
        return all(have.get(p) == v for p, v in LINE.findall(pin))

    # --- volver atrás ---------------------------------------------------------------------------
    @staticmethod
    def lowering(old):
        """Las versiones de antes, sin las piezas que trajo el backport. Nada más puede irse."""
        fresh = [f'{name}-' for name in old.get('nuevos') or []]
        return f"{APT}--allow-downgrades {'' if fresh else '--no-remove '}install {' '.join(old['anteriores'] + fresh)}"

    def can_lower(self, op):
        """¿Siguen publicadas las versiones de antes?"""
        names = ' '.join(LINE.fullmatch(item)[1] for item in op['anteriores'])
        try:
            listed = self.node.run(op['ct'], 'sh', '-c', f'apt-cache madison {names}', timeout=120)
        except politicas.ERRORS:
            return False
        there = {tuple(part.strip() for part in line.split('|')[:2]) for line in listed.splitlines()}
        return all(tuple(item.split('=', 1)) in there for item in op['anteriores'])

    def back_to_stable(self, op, old, now):
        ct = old['ct']
        copies = self.central.backup(self.node, ct)
        before, snapshot = self.secured(op, ct, now, copies)
        try:
            self.node.run(ct, 'sh', '-c', REMOVING, timeout=600)
            leaving = set(LEAVES.findall(self.node.run(ct, 'sh', '-c', rehearsing(self.lowering(old)), timeout=300)))
            if leaving - set(old.get('nuevos') or []):
                raise RuntimeError(f"habría que quitar también {', '.join(sorted(leaving - set(old.get('nuevos') or [])))}")
            self.node.run(ct, 'sh', '-c', self.lowering(old), timeout=1800)
            have = self.package_versions(ct)
            wrong = [name for name in old.get('nuevos') or [] if name in have] + [item for item in old['anteriores'] if have.get(item.split('=')[0]) != item.split('=', 1)[1]]
            reasons = [f"no ha vuelto {', '.join(wrong)}"] if wrong else self.settled(ct, before)
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            reasons = [str(exc)[-200:]]
        if reasons:
            return self.restored(op, ct, snapshot, before, reasons, '')
        return '🟢', f'Han vuelto las versiones normales de Debian y se ha quitado el repositorio de backports.{self.undo_line(now)}', {}
