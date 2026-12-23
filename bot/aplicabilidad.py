"""¿Ese fallo nos afecta de verdad? La IA dice qué condiciones hacen falta; aquí se comprueban y se pone el nivel.

Lo que diga la IA es una opinión. El nivel sale siempre de lo mismo: si lo dice quien manda sobre ese paquete, si
la frase está tal cual en su página y si las condiciones se dan o no en cada equipo. «No afecta» no resuelve nada:
el fallo sigue abierto, con su gravedad y en todos los totales, y la etiqueta caduca sola si algo cambia.
"""
import hashlib
import re

import politicas

from . import fallos
from .fuentes import OWNER, numbers

LEVELS = {'verificado': 'Verificado', 'documentado': 'Documentado', 'probable': 'Probable', 'contradictorio': 'Contradictorio', 'indeterminado': 'Indeterminado'}
SAID = ('afecta', 'no afecta', 'no se sabe')
LASTS = 7 * 86400          # lo que vale una etiqueta como mucho
CT = ('Paquetes del CT', 'Programas a mano')
PLAIN = re.compile(r'[A-Za-z0-9][\w.+:@-]{0,80}')
FILE = re.compile(r'/(?:usr|lib|lib64|bin|sbin)/[\w./+@-]{1,160}')
OPTION = re.compile(r'(sshd|ssh|samba|sysctl)/([a-z0-9][a-z0-9 ._-]{1,60})')
LIBC = {'debian': 'glibc', 'ubuntu': 'glibc', 'wolfi': 'glibc', 'chainguard': 'glibc', 'oracle': 'glibc', 'redhat': 'glibc', 'centos': 'glibc',
        'rocky': 'glibc', 'alma': 'glibc', 'fedora': 'glibc', 'alpine': 'musl'}
HELP = {
    'libc': 'la librería C: glibc | musl. Ejemplo: libc=musl',
    'distribucion': 'la familia del sistema. Ejemplo: distribucion=alpine',
    'version': 'la versión instalada de un paquete, comparada. Ejemplo: version:openssl=<3.5.2-1',
    'instalado': 'si un paquete está: si | no. Ejemplo: instalado:nginx=si',
    'enlaza': 'si un programa usa una librería. Ejemplo: enlaza:/usr/sbin/sshd=libpam',
    'en_uso': 'si algún programa en marcha tiene cargado ese paquete ahora: si | no. Ejemplo: en_uso:libxml2=si',
    'escucha': 'si un programa acepta conexiones: red | local | no. Ejemplo: escucha:sshd=red',
    'opcion': 'el valor real de una opción de sshd, ssh, samba o sysctl. Ejemplo: opcion:sshd/permittunnel=yes',
    'modulo': 'si el núcleo del nodo tiene cargado un módulo: si | no. Ejemplo: modulo:nf_tables=si',
    'codigo': 'si un paquete de Debian o Ubuntu trae algo que se pueda ejecutar, aparte de documentación y ficheros de cabecera: si | no. Ejemplo: codigo:linux-libc-dev=si',
    'fichero': 'si un fichero del sistema existe: si | no. Ejemplo: fichero:/usr/lib/x.so=si'}
# Esto es lo que ya mira Trivy: por sí solo no demuestra que nos afecte.
SAME_AS_TRIVY = ('version', 'instalado', 'distribucion', 'fichero')


class Mal(ValueError):
    """Lo que se pide no está en la lista, y se dice por qué."""


def conditions(text):
    """«libc=musl; opcion:sshd/usepam=no» -> [(que, sobre, valor)]"""
    out = []
    for piece in filter(None, (p.strip() for p in str(text).split(';'))):
        left, sign, value = piece.partition('=')
        name, _, about = left.strip().partition(':')
        name, about, value = name.strip().lower(), about.strip(), value.strip()
        if name not in HELP or not sign or not value:
            raise Mal(f'No entiendo «{piece[:80]}». Se escribe que:sobre=valor, separando con «;». Puede ser: ' + '; '.join(f'{k}: {v}' for k, v in HELP.items()))
        if name in ('libc', 'distribucion'):
            about = ''
        elif name == 'opcion':
            about = about.lower()
            if not OPTION.fullmatch(about):
                raise Mal('Las opciones se escriben sshd/usepam, ssh/…, samba/… o sysctl/….')
        elif not (FILE.fullmatch(about) if name == 'fichero' else PLAIN.fullmatch(about) or name == 'enlaza' and FILE.fullmatch(about)) or '..' in about:
            raise Mal(f'«{about[:60]}» no es un nombre válido para {name}.')
        if name == 'version' and not re.fullmatch(r'(?:<=|>=|<|>)?\s*[A-Za-z0-9][\w.+:~-]*', value):
            raise Mal('Una versión se compara con <, <=, >= o >, por ejemplo version:openssl=<3.5.2-1.')
        out.append((name, about, value.lower() if name != 'version' else value.replace(' ', '')))
    if not out:
        raise Mal('Faltan las condiciones. Puede ser: ' + '; '.join(f'{k}: {v}' for k, v in HELP.items()))
    return out[:8]


def meets(name, wanted, seen, compare=None):
    """¿Se cumple? None si no se ha podido saber."""
    if seen is None:
        return None
    if name == 'version':
        sign, version = re.fullmatch(r'(<=|>=|<|>)?(.+)', wanted).groups()
        found = [(compare or by_numbers)(one, sign or '=', version) for one in seen.split('/')]
        return None if None in found else any(found)
    if name == 'enlaza':
        return wanted in seen.lower()
    return seen.lower() == wanted or name == 'distribucion' and seen.lower().split(' ')[0] == wanted


def by_numbers(have, sign, wanted):
    a, b = numbers(have), numbers(wanted)
    if not a or not b or a == b and have != wanted:
        return None                                  # solo cambia algo que no son números: no se adivina
    return {'<': a < b, '<=': a <= b, '>': a > b, '>=': a >= b, '=': have == wanted}[sign]


class Comprobador:
    """Mira en los equipos. Cada comprobación es una orden fija que solo lee; lo que pide la IA entra como argumento."""

    def __init__(self, bot):
        self.bot, self.seen = bot, {}

    def observe(self, site, name, about):
        ident = (site['ct'], site['componente'], name, about)
        if ident not in self.seen:
            try:
                self.seen[ident] = getattr(self, 'c_' + name)(site, about)
            except (*politicas.ERRORS, TypeError, LookupError, AttributeError):
                self.seen[ident] = None
        return self.seen[ident]

    def compare(self, site):
        """Las versiones de Debian y Ubuntu las compara su propia herramienta."""
        if site.get('tipo') not in ('debian', 'ubuntu'):
            return by_numbers
        sign = {'<': 'lt', '<=': 'le', '>': 'gt', '>=': 'ge', '=': 'eq'}
        return lambda have, how, wanted: self.bot.node.host('sh', '-c', 'dpkg --compare-versions "$1" "$2" "$3" && echo si || echo no', 'sh', have, sign[how], wanted).strip() == 'si'

    def packages(self, site):
        found = {}
        for result in (fallos.load_inventory(site['ct']).get(site['componente']) or {}).get('Results') or []:
            for package in result.get('Packages') or []:
                found.setdefault(package['Name'], set()).add(fallos.full_version(package))
        return found

    def system(self, site):
        return ((fallos.read(site['ct']) or {}).get('cobertura', {}).get(site['componente']) or {}).get('sistema', '')

    def inside(self, site, script, *args):
        """Dentro del equipo. Un contenedor se mira desde fuera, por su proceso: no se ejecuta nada en él."""
        find = 'R=/proc/$(docker inspect -f "{{.State.Pid}}" "$1")/root; [ -d "$R/" ] || exit 3; ' if site['componente'] not in CT else 'R=; '
        return self.bot.node.run(site['ct'], 'sh', '-c', 'export LC_ALL=C; ' + find + script, 'sh', site['componente'], *args).strip()

    # --- cada una -------------------------------------------------------------------------
    def c_libc(self, site, _):
        return LIBC.get(self.system(site).split(' ')[0].lower())

    def c_distribucion(self, site, _):
        return self.system(site).lower() or None

    def c_version(self, site, package):
        return '/'.join(sorted(self.packages(site).get(package, ()))) or None

    def c_instalado(self, site, package):
        known = self.packages(site)
        return ('si' if package in known else 'no') if known else None

    def c_enlaza(self, site, program):
        if site['componente'] not in CT:
            return None
        return self.inside(site, 'p=$(command -v "$2") || exit 3; l=$(ls /lib64/ld-linux-x86-64.so.2 /lib/ld-linux-aarch64.so.1 2>/dev/null | head -1); '
                                 '"$l" --list "$p" | sed -E "s/^\\s*(\\S+).*/\\1/" | tr "\\n" " "', program) or None

    def c_en_uso(self, site, package):
        out = self.inside(site, 'f=$(cat "$R"/var/lib/dpkg/info/"$2".list "$R"/var/lib/dpkg/info/"$2":*.list 2>/dev/null | grep -E "\\.so|/s?bin/|/libexec/|/lib/"); [ -n "$f" ] || exit 3; '
                                'if [ -n "$R" ]; then g=$(cut -d: -f3 "${R%/root}/cgroup" | head -1); else g=; fi; '
                                'for m in /proc/[0-9]*; do if [ -n "$g" ]; then grep -qF "$g" "$m/cgroup" 2>/dev/null || continue; else grep -q docker "$m/cgroup" 2>/dev/null && continue; fi; '
                                'awk \'$6 ~ /^\\// {print $6}\' "$m/maps" 2>/dev/null; done | sort -u | while read -r x; do case "$x" in /usr/*) echo "$x"; echo "${x#/usr}";; *) echo "$x";; esac; done '
                                '| grep -qxF "$f" && echo si || echo no', package)
        return out if out in ('si', 'no') else None

    def c_escucha(self, site, program):
        if site['componente'] not in CT:
            return None
        out = self.inside(site, 'command -v ss >/dev/null || exit 3; ss -Hltunp; echo fin')
        if not out.endswith('fin'):
            return None
        mine = [line.split()[4] for line in out.splitlines() if f'(("{program}' in line or f'"{program}"' in line]
        return 'no' if not mine else 'local' if all(where.startswith(('127.', '[::1]')) for where in mine) else 'red'

    def c_opcion(self, site, about):
        if site['componente'] not in CT:
            return None
        program, key = OPTION.fullmatch(about).groups()
        if program == 'samba':
            return self.inside(site, 'command -v testparm >/dev/null || exit 3; testparm -sv --parameter-name="$2" 2>/dev/null', key).lower() or None
        if program == 'sysctl':
            return self.inside(site, 'sysctl -n "$2"', key).lower() or None
        out = self.inside(site, {'sshd': 'command -v sshd >/dev/null || PATH=$PATH:/usr/sbin; sshd -T', 'ssh': 'ssh -G localhost'}[program] + ' 2>/dev/null | grep -iE "^$2 " | head -1', key)
        # Un bloque «Match» puede cambiarla para algunos: entonces no se puede asegurar el valor.
        if program == 'sshd' and self.inside(site, 'cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | awk \'tolower($1)=="match"{m=1} m && tolower($1)==tolower(k)\' k="$2"', key):
            return None
        return out.partition(' ')[2].strip().lower() or None

    def c_modulo(self, site, name):
        return 'si' if re.search(rf'^{re.escape(name)}\s', self.bot.node.host('lsmod'), re.M) else 'no'

    def c_codigo(self, site, package):
        """«no» solo si todos sus ficheros son cabeceras (o enlaces entre ellas) o documentación y ninguno es un programa disfrazado."""
        # De una vez, no fichero a fichero: son miles, y con un proceso por cada uno tarda demasiado.
        out = self.inside(site, 'f=$(cat "$R"/var/lib/dpkg/info/"$2".list "$R"/var/lib/dpkg/info/"$2":*.list 2>/dev/null | sed "s|^|$R|"); [ -n "$f" ] || exit 3; '
                                r'{ echo "$f" | xargs -d "\n" sh -c '
                                r"""'find "$@" -maxdepth 0 ! -type d ! \( -type f \( -path "*/usr/share/doc/*" -o -name "*.h" ! -perm /111 \) \) ! \( -type l -name "*.h" -lname "*.h" ! -lname "/*" \)' sh 2>&1; """
                                r'echo "$f" | grep "[.]h$" | xargs -r -d "\n" head -qc 4 2>&1 | tr -d "\000" | grep -aoE "ELF|#!|!<ar"; } | grep -q . && echo si || echo no', package)
        return out if out in ('si', 'no') else None

    def c_fichero(self, site, path):
        return self.inside(site, '[ -e "$R$2" ] && echo si || echo no', path) or None


# --- el nivel ------------------------------------------------------------------------------
def named_in(quote, name, about, value):
    """¿Habla la frase de esa condición? Si no, la condición no sale de la fuente."""
    said = re.sub(r'[^a-z0-9]', '', quote.lower())
    if name == 'version':
        return '.'.join(map(str, numbers(value)[:2])) in quote or value in quote
    words = {'libc': [value], 'distribucion': [value.split(' ')[0]], 'enlaza': [re.sub(r'^lib', '', value.split('.so')[0])], 'opcion': [about.partition('/')[2]]}.get(name, [about.rsplit('/', 1)[-1]])
    return all(len(w := re.sub(r'[^a-z0-9]', '', word.lower())) > 2 and w in said for word in words)


def owners(site):
    return OWNER.get(site.get('tipo', ''), ())


def judge(claim, site, sources, checks):
    """El nivel de lo que dice la IA sobre un CVE en un sitio, con lo que lo justifica."""
    asked = [dict(que=f"{name}{':' + about if about else ''}={value}", hallado=(seen := checks.observe(site, name, about)), cumple=meets(name, value, seen, checks.compare(site)), nombre=name, sobre=about, valor=value)
             for name, about, value in claim['condiciones']]
    doc, quoted = sources.docs.get(claim['fuente']) or {}, sources.says(claim['fuente'], claim['cita'])
    speaks = quoted and doc.get('quien') in owners(site) and (doc.get('sobre') == claim['cve'] or claim['cve'].lower() in doc['texto'].lower())
    official = quoted and doc.get('clase') != 'publico'
    false = [c for c in asked if c['cumple'] is False]
    said = claim['dictamen']
    row = dict(ct=site['ct'], componente=site['componente'], cve=claim['cve'], dictamen=said, porque=claim['porque'], cita=claim['cita'] if quoted else '',
               fuente=doc.get('url', '') if quoted else '', quien=doc.get('quien', '') if quoted else '', huella=digest(doc) if quoted else '', consultado=doc.get('hora', 0) if quoted else 0,
               condiciones=[{k: c[k] for k in ('que', 'hallado', 'cumple')} for c in asked])

    def level(name, why):
        return dict(row, nivel=name, motivo=why)

    if said == 'no se sabe':
        return level('indeterminado', claim['porque'] or 'Faltan datos.')
    opposite = [d['quien'] for d in sources.docs.values() if d['sobre'] == claim['cve'] and d['quien'] in owners(site) and d['estados'] and {s['estado'] for s in d['estados']} == {'no afectado'}]
    if said == 'afecta' and (false or opposite):
        return level('contradictorio', f"En el equipo no se cumple {false[0]['que']}." if false else f'{opposite[0]} dice que no le afecta.')
    if said == 'no afecta' and asked and all(c['cumple'] for c in asked):
        return level('contradictorio', 'En el equipo se cumplen todas las condiciones que harían falta para que afecte.')
    if not quoted:
        return level('indeterminado', 'La frase citada no está en esa página.' if claim['cita'] else 'No cita ninguna fuente.')
    if said == 'no afecta':
        proof = [c for c in false if c['nombre'] != 'en_uso' and named_in(claim['cita'], c['nombre'], c['sobre'], c['valor'])]
        if not false:
            return level('documentado' if speaks else 'probable', 'Falta comprobar en el equipo: ' + ', '.join(c['que'] for c in asked if c['cumple'] is None)[:200])
        if not proof:
            return level('documentado' if speaks else 'probable', f"La fuente no dice que haga falta {false[0]['que']}.")
        return level('verificado', f"{row['quien']} lo dice y en el equipo no se cumple {proof[0]['que']} (hay {proof[0]['hallado']}).") if speaks else \
            level('probable', 'Lo dice una fuente que no manda sobre ese paquete.')
    unknown = [c for c in asked if c['cumple'] is None]
    if not speaks:
        return level('probable', 'Lo dice una fuente que no manda sobre ese paquete.' if official else 'Solo lo apoya una fuente en la que escribe cualquiera.')
    if unknown:
        return level('documentado', 'Falta comprobar en el equipo: ' + ', '.join(c['que'] for c in unknown)[:200])
    if all(c['nombre'] in SAME_AS_TRIVY for c in asked):
        return level('documentado', 'Tiene la versión con el fallo, pero no se ha comprobado que se use de la forma que lo hace peligroso.')
    return level('verificado', f"{row['quien']} lo dice y en el equipo se cumple todo lo que hace falta.")


def proven(label):
    """«afecta» o «no afecta» solo si está verificado en el equipo; si no, vacío.

    Es la única regla: la usan el panel, Telegram, los backports y quien ejecuta. Que lo documente quien mantiene
    el paquete no basta: sigue pendiente de comprobar aquí."""
    return label['dictamen'] if label and label['nivel'] == 'verificado' and label['dictamen'] in SAID[:2] else ''


def digest(doc):
    """Lo que dice la fuente, sin lo que cambia cada vez que se abre."""
    return hashlib.sha256((doc.get('resumen') or doc.get('texto', '')).encode()).hexdigest()[:24]


def overall(rows):
    """El nivel de una conclusión entera: el del eslabón más flojo."""
    levels = [row['nivel'] for row in rows]
    for name in ('contradictorio', 'indeterminado', 'probable', 'documentado'):
        if name in levels:
            return name
    return 'verificado' if levels else 'indeterminado'


def sites(case):
    """Dónde está cada fallo de un caso: [dict(ct, componente, tipo, cves, paquetes, hechas)]."""
    found, books = {}, {}
    for ct, key in case.get('claves', []):
        if ct not in books:
            books[ct] = fallos.records(ct)
        row = books[ct].get(key)
        if row and row['estado'] not in fallos.CLOSED:
            site = found.setdefault((ct, row['componente'], row['tipo']), dict(ct=ct, componente=row['componente'], tipo=row['tipo'], cves={}, paquetes=[], hechas={}))
            site['cves'][row['cve']] = min(site['cves'].get(row['cve'], row['prioridad']), row['prioridad'], key=lambda p: fallos.ORDER.get(p, 4))
            site['paquetes'] = sorted({*site['paquetes'], row['paquete']})
            if row.get('aplica'):
                site['hechas'][row['cve']] = [row['aplica']['dictamen'], row['aplica']['nivel']]
    return list(found.values())


def order_text(rows):
    """Lo que se le contesta a la IA: el nivel de cada equipo y qué falta para subirlo."""
    groups = {}
    for row in rows:
        seen = ', '.join(f"{c['que']}: {'se cumple' if c['cumple'] else 'no se sabe' if c['cumple'] is None else 'no se cumple'} (hay {c['hallado']})" for c in row['condiciones'])
        groups.setdefault((row['nivel'], row['motivo'], seen), []).append(f"{row['ct']}{'' if row['componente'] in CT else '/' + row['componente']}")
    return '\n'.join(f"{LEVELS[level]} en {', '.join(where)}. {why}\n  {seen}" for (level, why, seen), where in groups.items())


# --- las etiquetas en las fichas --------------------------------------------------------------
def put(rows, attacked, now):
    """Deja en la ficha de cada fallo lo que se ha concluido de él."""
    for ct in {row['ct'] for row in rows}:
        mine = {(row['componente'], row['cve']): row for row in rows if row['ct'] == ct}
        labels = {}
        for name, record in fallos.records(ct).items():
            row = mine.get((record['componente'], record['cve']))
            if row:
                labels[name] = dict({k: v for k, v in row.items() if k not in ('ct', 'componente', 'cve')}, hora=int(now), kev=record['cve'] in attacked)
        fallos.labelled(ct, labels, now)


def stale(record, site, sources, checks, attacked, now):
    """Por qué esa etiqueta ya no vale, o vacío. Lo que hoy no se puede leer no la quita, pero caduca igual."""
    how, why = standing(record, site, sources, checks, attacked, now)
    return why if how == 'obsoleta' else ''


def standing(record, site, sources, checks, attacked, now):
    """(cómo está, por qué): vacío si vale, «obsoleta» si algo ha cambiado, «ilegible» si algo no se deja leer."""
    label, blind = record['aplica'], ''
    if now - label['hora'] > LASTS:
        return 'obsoleta', f'Han pasado {LASTS // 86400} días'
    if (record['cve'] in attacked) != label['kev']:
        return 'obsoleta', 'Ha cambiado en CISA KEV'
    for one in label['condiciones']:
        name, about, value = conditions(one['que'])[0]
        good = meets(name, value, checks.observe(site, name, about), checks.compare(site))
        if good is not None and one['cumple'] is not None and good != one['cumple']:
            return 'obsoleta', f"Ha cambiado en el equipo: {one['que']}"
        if good is None and one['cumple'] is not None:
            blind = f"no se puede comprobar {one['que']}"
    if label['fuente']:
        doc = sources.again(label['fuente'], record['cve'])
        if doc and digest(doc) != label['huella']:
            return 'obsoleta', f"Ha cambiado lo que dice {label['quien']}"
        blind = blind or ('' if doc else f"no se puede leer lo que dice {label['quien']}")
    return ('ilegible', blind) if blind else ('', '')


def recheck(cts, sources, checks, attacked, now):
    """Repasa todas las etiquetas y quita las que ya no valen. Devuelve {(ct, clave): por qué}."""
    gone, said = {}, {}
    for ct in cts:
        for name, record in fallos.records(ct).items():
            if not record.get('aplica') or record['estado'] in fallos.CLOSED:
                continue
            ident = (ct, record['componente'], record['cve'])
            if ident not in said:
                said[ident] = stale(record, dict(ct=ct, componente=record['componente'], tipo=record['tipo']), sources, checks, attacked, now)
            if said[ident]:
                gone[ct, name] = said[ident]
    return gone
