"""Programas que nadie usa y tienen fallos que Debian no ha corregido: la única forma de quitarlos
es desinstalarlos.

Solo se pide quitar lo de una lista corta. «apt» dice antes qué se llevaría por delante, y si hay
algo que no esté en ella no se toca. Se prueba en un clon, se aplica con lo demás que pasó la
prueba y, si algo deja de funcionar, el CT vuelve a su snapshot.

También sobran los restos de la versión anterior de Debian: figuran con corrección, pero es la de la
versión nueva y ningún parche se la va a poner.

En el CT de agentes sobran además los lenguajes que ningún repositorio usa. El propio agente los
instala el día que hacen falta.
"""
import hashlib
import html
import json
import re
import subprocess
import sys

import politicas
from . import comprobacion, fallos, reversion
from .comun import AGENTS, APPS, BACK, COMMUNITY, COMPILERS, Untouched, WAIT

# Utilidades de consola que trae la plantilla de Proxmox y las bibliotecas que solo usan ellas.
ALONG = frozenset((
    'bind9-dnsutils', 'bind9-host', 'bind9-libs', 'liblmdb0', 'libxml2', 'shared-mime-info', 'vim', 'vim-tiny',
    'vim-common', 'vim-runtime', 'inetutils-telnet', 'telnet', 'nmap', 'nmap-common', 'reportbug',
    'python3-reportbug', 'python3-debianbts'))
LANGUAGES = {
    'go': ('golang-go',), 'java': ('default-jdk-headless', 'maven'), 'rust': ('cargo',),
    'php': ('php-cli', 'php-xml', 'php-mbstring', 'composer'), 'ruby': ('ruby-full', 'bundler')}
SPARE_NODE = ('npm', 'nodejs')          # los de Debian; el agente usa el de /usr/local
USED = '/var/lib/agente/tecnologias.json'       # lo escribe el agente: lo que usan sus repositorios
KEEP = re.compile(r'^(ifupdown|openssh|ssh$|docker|containerd|samba|systemd|dbus|python3$|python3-(minimal|apt|venv)'
                  r'|curl$|git$|sudo$|ca-certificates$|apt$|dpkg$|bash$|libc6$|nginx|openresty|postgres|mariadb'
                  r'|mysql|alloy)')
PART = 'Paquetes del CT'
OWN = f'Trivy / {PART}'
ALWAYS = {'apt', 'bash', 'dpkg'}        # si dice que tampoco los tiene Debian, es que faltan sus listas
# Los compiladores que un programa de Community Scripts solo usa al actualizarse. Llevan detrás las
# cabeceras del núcleo, con sus fallos. Se apuntan, y el actualizador los repone antes de empezar.
HEADERS = 'linux-libc-dev'
COMPILER = re.compile(r'^(build-essential|dpkg-dev|rpcsvc-proto|libc-dev-bin|linux-libc-dev|(?:g\+\+|gcc|cpp)[\w.+-]*'
                      r'|[a-z0-9][\w.+-]*-dev(?:-compat|-bin)?)$')
NOTE = (f"export LC_ALL=C; apt-get -s purge {HEADERS} | sed -n 's/^Purg \\([^ ]*\\).*/\\1/p' | sort > /tmp/fuera; "
        f'mkdir -p /etc/infra; apt-mark showmanual | sort | comm -12 - /tmp/fuera > {COMPILERS}; ')
# Firmar y verificar, descargar, copiar y restaurar, y diagnosticar. Se usan de tarde en tarde y a mano,
# así que no encontrar quién las usa no demuestra que sobren.
MAINTENANCE = re.compile(r'^(gnupg.*|gpg.*|dirmngr|libgcrypt\d*|libgpg-error\d*|wget|cpio|iputils-ping|less|patch|unzip|zip'
                         r'|xz-utils|bzip2|attr|acl|rsync|nmap|tcpdump|strace|lsof|bind9-(host|dnsutils)|openssl)$')
# Dónde se mira quién usa los programas y bibliotecas de un paquete: programas, tareas y servicios. Solo se
# abren ficheros que pueden ejecutar o configurar algo; documentos, fotos, copias y carpetas compartidas, no.
# De lo encontrado sale qué clase de cosa es, nunca su nombre ni su ruta.
USES = ('una tarea programada', 'un servicio', 'un proceso en marcha, una tarea o un healthcheck', 'un programa instalado a mano', 'un script')
REFERENCES = r"""
export LC_ALL=C
extra=$(mktemp); list=$(mktemp); own=$(mktemp); trap 'rm -f "$extra" "$list" "$own"' EXIT
R=${R:-}
ps -eo pid=,ppid=,args= > "$own" 2>/dev/null
{ crontab -l; awk -v me=$$ '$1 != me && $2 != me' "$own"; command -v docker >/dev/null && docker ps -aq | xargs -r docker inspect --format '{{json .Config.Healthcheck}}'; } > "$extra" 2>/dev/null
asked="$*"
set -f; IFS='
'
set --
for d in $(testparm -s 2>/dev/null | sed -n 's/^[[:space:]]*path = //p'); do set -- "$@" -path "$R$d" -prune -o; done
unset IFS
{ echo "$extra"
  for d in /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron /etc/systemd/system; do
    [ -e "$R$d" ] && find "$R$d" -type f -size -1024k -print
  done
  for d in /usr/local /opt /root /home /srv /etc/network /etc/apt/apt.conf.d /etc/logrotate.d; do
    [ -e "$R$d" ] || continue
    find "$R$d" "$@" -type d \( -name node_modules -o -name .git -o -name site-packages -o -name .cache -o -name .npm -o -name share -o -name pod -o -name locale \
         -o -iname '*backup*' -o -iname '*respaldo*' -o -iname '*copias*' -o -iname '*compartid*' -o -iname documentos -o -iname documents -o -iname fotos \
         -o -iname photos -o -iname pictures -o -iname uploads -o -iname media -o -iname descargas -o -iname downloads -o -iname datos -o -iname data \) -prune \
      -o -type f -size -1024k \( -name '*.sh' -o -name '*.bash' -o -name '*.py' -o -name '*.pl' -o -name '*.pm' -o -name '*.rb' -o -name '*.php' -o -name '*.js' \
         -o -name '*.mjs' -o -name '*.ts' -o -name '*.inc' -o -name '*.service' -o -name '*.timer' -o -name '*.conf' -o -name '*.cfg' -o -name '*.ini' \
         -o -name '*.yml' -o -name '*.yaml' -o -name '*.toml' -o -name 'Dockerfile*' -o -name Makefile -o -name package.json -o -name .gitconfig \
         -o -name .bashrc -o -name .profile -o \( -perm -u+x ! -name '*.*' \) \) -print
  done
} 2>/dev/null > "$list"
set -- $asked
set +f
for p in "$@"; do
  dpkg -L "$p" > "$own" 2>/dev/null || continue
  words=$( { sed -nE 's#^/(usr/)?s?bin/([A-Za-z0-9_.+-]+)$#\2#p' "$own" | sed 's/[.+]/\\&/g'
             sed -nE 's#^/usr/lib/python3/dist-packages/([A-Za-z0-9_]+)(/__init__)?\.py$#(import|from) +\1#p' "$own"
             sed -nE 's#^/usr/share/perl5/(.+)\.pm$#(use|require) +\1#p' "$own" | sed 's#/#::#g'; } | sort -u | paste -sd'|' - )
  [ -n "$words" ] || continue
  found=$(grep -vxF -f "$own" "$list" | tr '\n' '\0' | xargs -0 -r grep -IlwE -- "$words" 2>/dev/null | head -1)
  [ -n "$found" ] || continue
  case "$found" in
    "$extra") kind='un proceso en marcha, una tarea o un healthcheck' ;;
    "$R"/etc/cron*|"$R"/var/spool/cron*) kind='una tarea programada' ;;
    "$R"/etc/systemd/*) kind='un servicio' ;;
    "$R"/usr/local/*|"$R"/opt/*) kind='un programa instalado a mano' ;;
    *) kind='un script' ;;
  esac
  printf '%s\t%s\n' "$p" "$kind"
done
exit 0
"""


class Limpieza:
    def references(self, ct, packages):
        """{paquete: dónde se usa}. No encontrarlo no demuestra que sobre; encontrarlo sí que se usa."""
        if not packages:
            return {}
        out = self.node.run(ct, 'sh', '-c', REFERENCES, 'sh', *sorted(packages), timeout=600)
        found = dict(line.split('\t', 1) for line in out.splitlines() if '\t' in line)
        return {name: kind if kind in USES else 'algo del equipo' for name, kind in found.items()}

    def removal(self, ct, asked, orphans=False):
        """Todo lo que «apt» quitaría. No cambia nada."""
        if not asked:
            return set()
        options = ['--autoremove'] if orphans else []
        out = self.node.run(ct, 'env', 'LC_ALL=C', 'apt-get', '-s', 'purge', *options, *asked, timeout=300)
        return set(re.findall(r'^(?:Purg|Remv) (\S+)', out, re.M))

    def installed_packages(self, ct):
        out = self.node.run(ct, 'dpkg-query', '-W', '-f', '${Package} ${db:Status-Status}\n')
        return {line.split()[0] for line in out.splitlines() if line.endswith(' installed')}

    def manual_packages(self, ct):
        return set(self.node.run(ct, 'apt-mark', 'showmanual').split())

    def unused_languages(self, ct, installed):
        """Los del CT de agentes que no necesita ningún repositorio. Sin saber cuáles usan, ninguno."""
        used = json.loads(self.node.read(ct, USED) or 'null')
        if not isinstance(used, list):
            return []
        spare = [p for name, packages in LANGUAGES.items() if name not in used for p in packages]
        if 'si' in self.node.run(ct, 'sh', '-c', 'test -x /usr/local/bin/node && echo si || true'):
            spare += SPARE_NODE
        return [p for p in spare if p in installed]

    def abandoned(self, ct):
        """Los instalados que ya no están en ningún repositorio del equipo."""
        out = self.node.run(ct, 'sh', '-c', "LC_ALL=C apt list '~o' 2>/dev/null || true", timeout=120)
        found = set(re.findall(r'^([^/\s]+)/.*\[.*installed', out, re.M))
        return set() if found & ALWAYS else found

    def remains(self, ct, listed, tools):
        """Los restos de otra versión de Debian con fallos, si quitarlos no se lleva nada que siga vivo."""
        names = {str(row.get('paquete')).split(' (')[0] for row in listed}
        names |= {row['paquete'] for row in fallos.records(ct).values() if row['componente'] == PART and row['estado'] not in fallos.CLOSED}
        gone = self.abandoned(ct)
        asked = sorted(names & gone)
        if not asked:
            return []
        lost = self.removal(ct, tools + asked, orphans=True)
        out = self.node.run(ct, 'env', 'LC_ALL=C', 'apt-get', '-s', 'autoremove', timeout=300)
        loose = set(re.findall(r'^(?:Purg|Remv) (\S+)', out, re.M))     # lo que apt ya da por suelto: se va igual
        return asked if lost <= gone | ALONG | loose and not any(KEEP.match(p) for p in lost) else []

    def spare(self, ct, machine):
        """(lo que se pide quitar, todo lo que se iría, sus fallos), o None si no hay nada que ganar."""
        listed = [row for row in self.listed(ct) or [] if row.get('fuente') == OWN]
        grave = [row for row in listed if row.get('prioridad') in ('critica', 'alta')]
        rows = [row for row in grave if row.get('corregida', '—') == '—']       # con parche no hace falta quitarlo
        flawed = {str(row.get('paquete')).split(' (')[0] for row in rows}
        if not grave:
            return None
        installed = self.installed_packages(ct)
        every = tools = sorted(flawed & ALONG & installed)
        gone = self.removal(ct, tools)
        if not gone <= ALONG:           # alguno arrastra algo que se usa: de uno en uno
            tools = [p for p in tools if self.removal(ct, [p]) <= ALONG]
            gone = self.removal(ct, tools)
        if HEADERS in flawed & installed and any(spec['ct'] == ct and spec['update'] == COMMUNITY for spec in APPS.values()):
            compilers = self.removal(ct, [HEADERS])
            if all(COMPILER.match(p) for p in compilers):
                tools, gone = tools + [HEADERS], gone | compilers
        asked = tools
        old = self.remains(ct, listed, [p for p in tools if p != HEADERS]) if len(rows) < len(grave) else []
        if old and HEADERS not in tools:        # los compiladores se quitan sin arrastrar nada más: cada cosa en su tarjeta
            lost = self.removal(ct, tools + old, orphans=True)
            fixed = [row for row in grave if row not in rows and str(row['paquete']).split(' (')[0] in lost]
            if fixed:
                asked, gone, rows = tools + old, lost, rows + fixed
        languages = self.unused_languages(ct, installed) if machine == AGENTS else []
        if languages:
            by_hand = self.manual_packages(ct)
            more = self.removal(ct, every + languages, orphans=True)
            if not any(KEEP.match(p) for p in more) and more & by_hand <= ALONG | set(languages):
                asked, gone = every + languages, more
        found = [row for row in rows if str(row['paquete']).split(' (')[0] in gone]
        return (asked, gone, found) if found else None

    @staticmethod
    def sealed(asked, gone):
        """Lo pedido y la huella de todo lo que se va: al aplicarlo tiene que ser lo mismo."""
        return ' '.join(asked) + ' #' + hashlib.sha256(' '.join(sorted(gone)).encode()).hexdigest()[:16]

    def still_the_same(self, ct, pin):
        asked = pin.partition(' #')[0].split()
        return self.sealed(asked, self.removal(ct, asked, self.with_orphans(asked))) == pin

    @staticmethod
    def with_orphans(asked):
        return bool(set(asked) - ALONG - {HEADERS})

    def purge(self, pin):
        asked = pin.partition(' #')[0].split()
        return ((NOTE if HEADERS in asked else '') + 'DEBIAN_FRONTEND=noninteractive apt-get purge -y -q '
                + ('--autoremove ' if self.with_orphans(asked) else '') + ' '.join(asked))

    def leftovers(self, ct, pin):
        """Lo que no quedó bien después de quitarlos."""
        still = set(pin.partition(' #')[0].split()) & self.installed_packages(ct)
        reasons = [f"sigue instalado: {', '.join(sorted(still))}"] if still else []
        if self.node.run(ct, 'dpkg', '--audit').strip():
            reasons.append('dpkg tiene paquetes a medias')
        if set(pin.split()) & set(SPARE_NODE):
            self.node.run(ct, 'sh', '-c', 'export PATH=/usr/local/bin:$PATH; node --version && npm --version '
                                          '&& git --version')        # si falla, lanza
        return reasons

    def new_spares(self, now):
        for ct, machine in self.machines():
            if self.locked(ct):
                continue
            try:
                with self.lock():
                    found = self.spare(ct, machine)
                pin = self.sealed(*found[:2]) if found else None
                if not found:
                    self.state.get('spares', {}).pop(str(ct), None)
                    if any(o['kind'] == 'sobra' and str(o['target']) == str(ct) and o.get('caso') for o in self.state.get('offers', {}).values()):
                        continue            # lo ofreció una investigación: sigue esperando tu botón
                if not self.due(f'sobra-{ct}', pin, now):
                    continue
                card, left = self.spare_card(ct, machine, *found), []
                trial = self.rehearse_spare(ct, pin, left)
            except politicas.ERRORS + (TypeError,) as exc:
                print(f'sobra en el CT {ct}: {type(exc).__name__}: {str(exc)[-200:]}', file=sys.stderr, flush=True)
                continue
            if trial is WAIT:
                continue
            if self.failed(trial):
                self.refuse('sobra', str(ct), card, trial)
                self.state.get('spares', {}).pop(str(ct), None)
            else:
                self.propose('sobra', str(ct), card, trial, now, 'Quitarlos', pin, hand=self.why_not(left[0] if left else None),
                             esperado=comprobacion.promised(left[0] if left else None))
                self.state.setdefault('spares', {})[str(ct)] = sorted(found[1])
            self.mark(f'sobra-{ct}', pin, now)
        self.save()

    @staticmethod
    def spare_card(ct, machine, asked, gone, found):
        critical = sum(row['prioridad'] == 'critica' for row in found)
        shown = sorted(gone) if len(gone) <= 14 else asked
        what = ', '.join(shown) + (f' y {len(gone) - len(asked)} más que solo servían para ellos'
                                   if len(gone) > len(shown) else '')
        return (f'🔵 <b>{html.escape(machine)}: quitar programas que sobran</b>\nCT {ct}\n\n'
                f'<blockquote>{html.escape(what)}</blockquote>\nQuita {critical} fallos críticos y '
                f'{len(found) - critical} altos ' + ('que ningún parche va a quitar: hay restos de la versión anterior de Debian.'
                                                     if any(row.get('corregida', '—') != '—' for row in found) else 'que Debian no ha corregido.')
                + ' Nada de lo instalado depende de ellos.'
                + (' Los compiladores solo los usa su actualizador. Se vuelven a poner solos antes de cada versión nueva.'
                   if HEADERS in asked else ''))

    def rehearse_spare(self, ct, pin, left):
        if not self.box:
            return None

        def check(clone):
            reasons = self.leftovers(clone, pin)
            if not reasons:
                left.append(self.examine(ct, clone, {self.central.SYSTEM}))
            return reasons

        back = [self.purge(pin), BACK] if HEADERS in pin.split() else []        # ¿se pueden reponer?
        return self.rehearse(ct, dict(objetivo='limpieza', online=back, start=[self.purge(pin)], check=check))

    def strip(self, offer, now):
        ct, names = int(offer['target']), dict(self.machines())
        machine = names.get(ct, f'CT {ct}')
        dot, text = self.change(ct, 'sobra', 'quitar programas que sobran', lambda op: self.stripping(op, ct, offer, now),
                                offer.get('esperado', ()))
        self.tell(dot, f'{html.escape(machine)}: programas que sobraban' + (' quitados' if dot == '🟢' else ''), text,
                  f'{machine} · limpieza', now, ct)
        self.show(dot, ct)

    def stripping(self, op, ct, offer, now):
        pin, errors = offer['pin'], (RuntimeError, OSError, subprocess.TimeoutExpired)
        if not self.still_the_same(ct, pin):
            raise Untouched('Ahora se quitaría algo distinto de lo que se probó.')
        try:
            copies = self.central.backup(self.node, ct)
        except politicas.ERRORS as exc:
            raise Untouched(f'No se ha podido copiar la base de datos ({str(exc)[-200:]}).') from exc
        saved = self.copy_line(copies, now)
        before, snapshot = self.secured(op, ct, now, copies)
        try:
            versions = self.package_versions(ct)
            self.keep_settings(op, ct, pin)
            self.node.run(ct, 'sh', '-c', self.purge(pin), timeout=1800)
            left = self.installed_packages(ct)
            op.step('quitados', quitados=[f'{name}={v}' for name, v in sorted(versions.items()) if name not in left])
            reasons = self.leftovers(ct, pin) + self.settled(ct, before)
        except errors as exc:
            reasons = [str(exc)[-200:]]
        if not reasons:
            return '🟢', f'Quitados, y todo sigue en marcha.{saved}{self.undo_line(now)}', {}
        return self.restored(op, ct, snapshot, before, reasons, saved)

    def package_versions(self, ct):
        listing = self.node.run(ct, 'dpkg-query', '-W', '-f', '${Package}=${Version} ${db:Status-Status}\\n')
        rows = [line.split() for line in listing.splitlines()]
        return dict(row[0].split('=', 1) for row in rows if len(row) == 2 and row[1] == 'installed' and '=' in row[0])

    def keep_settings(self, op, ct, pin):
        """La configuración de lo que se va, por si se vuelve atrás."""
        asked = pin.partition(' #')[0].split()
        gone = sorted(self.removal(ct, asked, self.with_orphans(asked)))
        self.node.run(ct, 'sh', '-c', reversion.SAVE.format(names=' '.join(gone), path=reversion.SETTINGS.format(op.id)))

    def stripped(self, ct, pin):
        return not set(pin.partition(' #')[0].split()) & self.installed_packages(ct)
