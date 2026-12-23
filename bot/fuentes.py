"""El catálogo de fuentes públicas: a quién se le puede preguntar, sobre qué tiene autoridad y cómo se lee.

La IA pide por nombre («qué se sabe de este CVE», «abre este enlace») y nunca escribe una dirección: solo se
abre lo que está en esta lista o lo que ha salido en una respuesta anterior, si además es de un sitio de la
lista. Hacia fuera solo van identificadores públicos. Lo que llega son datos escritos por otros: se guarda de
dónde ha salido y cuándo, y no autoriza nada. Añadir un sitio aquí es ampliar lo que Atalaya puede alcanzar:
la IA puede proponerlo, pero no hacerlo.
"""
import concurrent.futures
import json
import re
import urllib.parse

from .lector import Fallo, Fuera

# Quién responde y con qué autoridad: «distribucion» manda sobre los paquetes que ella compila; «registro» recoge
# avisos; «proyecto» es quien hace el programa; en «publico» escribe cualquiera, así que solo da pistas.
SITES = {
    **{f'{name}.debian.org': ('Debian', 'distribucion') for name in (
        'security-tracker', 'packages', 'lists', 'tracker', 'sources', 'www', 'metadata.ftp-master', 'api.ftp-master', 'backports', 'release')},
    'bugs.debian.org': ('Debian, avisos de usuarios', 'publico'), 'salsa.debian.org': ('Debian, repositorios', 'publico'),
    'wiki.debian.org': ('Debian, wiki', 'publico'),
    'ubuntu.com': ('Ubuntu', 'distribucion'), 'api.launchpad.net': ('Ubuntu', 'distribucion'),
    'security.alpinelinux.org': ('Alpine', 'distribucion'), 'pkgs.alpinelinux.org': ('Alpine', 'distribucion'),
    'alpinelinux.org': ('Alpine', 'distribucion'), 'www.alpinelinux.org': ('Alpine', 'distribucion'),
    'access.redhat.com': ('Red Hat', 'distribucion'), 'linux.oracle.com': ('Oracle Linux', 'distribucion'),
    'packages.wolfi.dev': ('Wolfi', 'distribucion'), 'www.suse.com': ('SUSE', 'distribucion'),
    'services.nvd.nist.gov': ('NVD', 'registro'), 'nvd.nist.gov': ('NVD', 'registro'), 'cveawg.mitre.org': ('CVE.org', 'registro'),
    'www.cisa.gov': ('CISA', 'registro'), 'api.first.org': ('EPSS', 'registro'), 'api.osv.dev': ('OSV', 'registro'),
    'osv.dev': ('OSV', 'registro'), 'vuln.go.dev': ('Go', 'registro'), 'pkg.go.dev': ('Go', 'registro'),
    'endoflife.date': ('endoflife.date', 'registro'),
    'registry.npmjs.org': ('npm', 'registro'), 'pypi.org': ('PyPI', 'registro'), 'crates.io': ('crates.io', 'registro'),
    'proxy.golang.org': ('Go', 'registro'), 'rubygems.org': ('RubyGems', 'registro'), 'repo.packagist.org': ('Packagist', 'registro'),
    'repo1.maven.org': ('Maven Central', 'registro'), 'hub.docker.com': ('Docker Hub', 'registro'),
    'api.github.com': ('GitHub', 'publico'), 'github.com': ('GitHub', 'publico'), 'raw.githubusercontent.com': ('GitHub', 'publico'),
    'www.openwall.com': ('oss-security', 'publico'), 'marc.info': ('Listas públicas', 'publico'), 'seclists.org': ('Listas públicas', 'publico'),
    **{host: (name, 'proyecto') for name, hosts in {
        'OpenSSH': ('www.openssh.com', 'www.openssh.org'), 'Docker': ('docs.docker.com',), 'Node.js': ('nodejs.org',), 'Python': ('docs.python.org', 'www.python.org'),
        'Go': ('go.dev',), 'Samba': ('www.samba.org',), 'SQLite': ('sqlite.org', 'www.sqlite.org'), 'OpenSSL': ('openssl-library.org', 'www.openssl.org'),
        'curl': ('curl.se',), 'nginx': ('nginx.org',), 'MariaDB': ('mariadb.com', 'mariadb.org'), 'PostgreSQL': ('www.postgresql.org',), 'Redis': ('redis.io',),
        'PHP': ('www.php.net',), 'Grafana': ('grafana.com',), 'Prometheus': ('prometheus.io',), 'Proxmox': ('pve.proxmox.com', 'www.proxmox.com'),
        'Kernel de Linux': ('www.kernel.org', 'docs.kernel.org', 'lore.kernel.org'), 'systemd': ('systemd.io',), 'GNOME': ('gitlab.gnome.org',),
        'React': ('react.dev',), 'Next.js': ('nextjs.org',), 'FastAPI': ('fastapi.tiangolo.com',), 'Vite': ('vite.dev',)}.items() for host in hosts}}
OPEN = ('github.com', 'api.github.com', 'raw.githubusercontent.com')
# De quién es la palabra sobre cada tipo de componente (el «tipo» de las fichas).
OWNER = {'debian': ('Debian',), 'ubuntu': ('Ubuntu',), 'alpine': ('Alpine',), 'wolfi': ('Wolfi',), 'chainguard': ('Wolfi',), 'oracle': ('Oracle Linux',),
         **dict.fromkeys(('redhat', 'centos', 'rocky', 'alma', 'fedora'), ('Red Hat',)),
         **dict.fromkeys(('node-pkg', 'python-pkg', 'jar', 'gobinary', 'npm', 'pip', 'gomod', 'bundler', 'gemspec', 'composer', 'cargo', 'rustbinary'),
                         ('GitHub, avisos revisados', 'OSV', 'Go'))}
CVE = re.compile(r'CVE-\d{4}-\d{4,7}')
IDENT = re.compile(r'(?:CVE-\d{4}-\d{4,7}|GHSA(?:-[0-9a-z]{4}){3}|GO-\d{4}-\d{4,6})')
REPO = re.compile(r'[A-Za-z0-9][\w.-]{0,38}/[\w.-]{1,100}')
GITHUB = re.compile(r'github\.com[/:]([A-Za-z0-9][\w.-]{0,38}/[\w.-]{1,100}?)(?:\.git)?(?:[/#?].*)?$')
VERSION = re.compile(r'[A-Za-z0-9][\w.+:~-]{0,60}')
ROOM = 7000                 # lo que cabe en una respuesta
SHOWN = 14                  # enlaces que se enseñan de cada página
STATES = {'vulnerable': 'vulnerable', 'fixed': 'corregido', 'not-affected': 'no afectado', 'Not affected': 'no afectado', 'released': 'corregido',
          'Affected': 'vulnerable', 'needed': 'vulnerable', 'pending': 'vulnerable', 'deferred': 'vulnerable', 'ignored': 'vulnerable',
          'Will not fix': 'vulnerable', 'Fix deferred': 'vulnerable', 'Out of support scope': 'sin decidir', 'Under investigation': 'sin decidir'}


def numbers(version):
    return tuple(int(x) for x in re.findall(r'\d+', re.sub(r'^\d+:', '', version))[:5])


def flat(value, most=700):
    return ' '.join(str(value or '').split())[:most]


# --- cómo se lee cada una: texto -> (resumen, estados, enlaces que importan) ---------------------
def debian(text):
    """La ficha de Debian, con sus notas enteras: ahí es donde dice si de verdad afecta a lo que ella compila."""
    states, package = [], ''
    for line in text.splitlines():
        cells = [cell.strip() for cell in line.split('|')]
        if len(cells) == 4 and cells[3] in ('vulnerable', 'fixed'):
            package, cells = cells[0].replace('(PTS)', '').strip(), cells[1:]
        if len(cells) == 3 and cells[2] in ('vulnerable', 'fixed') and package:
            states += [dict(paquete=package, donde=suite.strip(), version=cells[1], estado=STATES[cells[2]]) for suite in cells[0].split(',')]
    kept = [line for line in text.splitlines() if line and not line.startswith(('Source | CVE', 'The table below', 'Home - Debian', 'The information below', 'Search for'))]
    return '\n'.join(kept)[:3500], states, re.findall(r'https://\S+', text)


def ubuntu(text):
    found = json.loads(text)
    states = [dict(paquete=p['name'], donde=s['release_codename'], version=s.get('description', ''), estado=STATES.get(s['status'], 'sin decidir'))
              for p in found.get('packages') or [] for s in p.get('statuses') or []]
    notes = '\n'.join(note['note'] for note in found.get('notes') or [])
    rows = '\n'.join(f"{s['paquete']} · {s['donde']}: {s['estado']} {s['version']}".rstrip() for s in states if s['donde'] != 'upstream')
    return (f"Prioridad: {found.get('priority')}\n{flat(found.get('description'))}\nNotas:\n{notes or '—'}\nMitigación: {flat(found.get('mitigation')) or '—'}\n{rows[:900]}"
            + (f"\nAvisos: {', '.join(found.get('notices_ids') or [])}" if found.get('notices_ids') else '')), states, found.get('references') or []


def redhat(text):
    found = json.loads(text)
    releases, products = found.get('affected_release') or [], found.get('package_state') or []
    releases, products = ([x] if isinstance(x, dict) else x for x in (releases, products))
    states = [dict(paquete=p.get('package_name', ''), donde=p.get('product_name', ''), version='', estado=STATES.get(p.get('fix_state'), 'sin decidir')) for p in products]
    states += [dict(paquete=str(r.get('package', '')), donde=r.get('product_name', ''), version=str(r.get('package', '')), estado='corregido') for r in releases]
    solution = found.get('mitigation')
    return (f"Gravedad: {found.get('threat_severity')}\nDeclaración: {flat(found.get('statement')) or '—'}\nDetalles: {flat(' '.join(found.get('details') or []), 900)}\n"
            f"Mitigación: {flat(solution.get('value') if isinstance(solution, dict) else solution, 900) or '—'}\n"
            + '\n'.join(f"{s['paquete']} · {s['donde']}: {s['estado']}" for s in states[:12])), states, []


def alpine(text):
    found = json.loads(text)
    states = []
    for row in found.get('state') or []:
        package, version = str(row['packageVersion']).rsplit('/', 2)[-2:]
        states.append(dict(paquete=package, donde=row.get('repo', ''), version=version, estado='corregido' if row.get('fixed') else 'vulnerable'))
    rows = '\n'.join(f"{s['paquete']} · {s['donde']} · {s['version']}: {s['estado']}" for s in states[:20])
    return f"{flat(found.get('description'))}\n{rows or 'Ningún paquete de Alpine figura como afectado o corregido.'}", states, [r['rel'] for r in found.get('ref') or [] if r.get('rel')]


def nvd(text):
    rows = json.loads(text).get('vulnerabilities') or []
    if not rows:
        raise Fallo('NVD no tiene ese identificador.', missing=True)
    found = rows[0]['cve']
    described = next((d['value'] for d in found['descriptions'] if d['lang'] == 'en'), '')
    cisa = f"\nCISA lo da por explotado desde {found['cisaExploitAdd']}: {flat(found.get('cisaRequiredAction'), 300)}" if found.get('cisaExploitAdd') else ''
    vectors = [m['cvssData']['vectorString'] for ms in (found.get('metrics') or {}).values() for m in ms if isinstance(m, dict) and 'cvssData' in m]
    return f"Estado: {found.get('vulnStatus')}\n{flat(described, 900)}\nCVSS: {', '.join(vectors[:2]) or '—'}{cisa}", [], [r['url'] for r in found.get('references') or []]


def cveorg(text):
    found = json.loads(text)
    if (found.get('cveMetadata') or {}).get('state') == 'REJECTED':
        return 'Este CVE está retirado: no se considera una vulnerabilidad.', [], []
    cna = found['containers']['cna']
    rows = [f"{p.get('vendor')} {p.get('product')}: " + ', '.join(f"{v.get('status')} {v.get('version')}{' hasta antes de ' + v['lessThan'] if v.get('lessThan') else ''}" for v in (p.get('versions') or [])[:6])
            for p in (cna.get('affected') or [])[:8]]
    more = [flat(w.get('value'), 500) for key in ('workarounds', 'solutions', 'configurations') for w in cna.get(key) or []]
    return '\n'.join([flat(next((d['value'] for d in cna.get('descriptions') or []), ''), 900), *rows, *more]), [], [r['url'] for r in cna.get('references') or []]


def epss(text):
    rows = json.loads(text).get('data') or []
    if not rows:
        raise Fallo('EPSS no tiene ese identificador.', missing=True)
    return f"Probabilidad de que lo ataquen en 30 días: {float(rows[0]['epss']):.1%} (por encima del {float(rows[0]['percentile']):.0%} de los demás). {rows[0].get('date', '')}", [], []


def osv(text):
    found = json.loads(text)
    rows = []
    for item in found.get('affected') or []:
        package = item.get('package') or {}
        fixed = sorted({e['fixed'] for span in item.get('ranges') or [] for e in span.get('events') or [] if e.get('fixed')})
        parts = [s for imp in (item.get('ecosystem_specific') or {}).get('imports') or [] for s in imp.get('symbols') or []]
        rows.append(f"{package.get('ecosystem', '¿?')} · {package.get('name', '¿?')}: " + ('corregido en ' + ', '.join(fixed) if fixed else 'sin versión corregida')
                    + (f" · solo si se usa: {', '.join(parts[:12])}" if parts else ''))
    links = sorted(found.get('references') or [], key=lambda r: ['FIX', 'ADVISORY', 'REPORT', 'WEB'].index(r.get('type')) if r.get('type') in ('FIX', 'ADVISORY', 'REPORT', 'WEB') else 9)
    return (f"{flat(found.get('summary'), 300)}\n{flat(found.get('details'), 1500)}\nTambién: {', '.join(found.get('aliases') or []) or '—'}\n" + '\n'.join(rows[:25])), [], [r['url'] for r in links]


def advisory(text):
    found = json.loads(text)
    found = found[0] if isinstance(found, list) and found else found
    if not found:
        raise Fallo('GitHub no tiene ningún aviso de ese CVE.', missing=True)
    rows = [f"{v['package']['ecosystem']} · {v['package']['name']}: {v.get('vulnerable_version_range')} → corregido en {v.get('first_patched_version') or '—'}"
            + (f" · funciones: {', '.join(v['vulnerable_functions'][:8])}" if v.get('vulnerable_functions') else '') for v in found.get('vulnerabilities') or []]
    return (f"{found['ghsa_id']} · {'revisado por GitHub' if found.get('github_reviewed_at') else 'sin revisar'}\n{flat(found.get('summary'), 300)}\n{flat(found.get('description'), 1800)}\n"
            + '\n'.join(rows)), [dict(revisado=bool(found.get('github_reviewed_at')))], [found['html_url'], *(found.get('references') or [])]


def oracle(text):
    return text[:2500], [], []


def wolfi(ident):
    def parse(text):
        rows = [dict(paquete=p['pkg']['name'], donde='wolfi', version=version, estado='no afectado' if version == '0' else 'corregido')
                for p in json.loads(text)['packages'] for version, known in p['pkg']['secfixes'].items() if ident in known]
        if not rows:
            raise Fallo('Wolfi todavía no dice nada de ese CVE.', missing=True)
        return '\n'.join(f"{r['paquete']}: {'no le afecta' if r['version'] == '0' else 'corregido en ' + r['version']}" for r in rows[:30]), rows, []
    return parse


JSON = 'application/json'
# quién, dirección, formato que se pide, cómo se lee
CATALOG = {
    'debian': ('Debian', 'https://security-tracker.debian.org/tracker/{id}', '', debian),
    'ubuntu': ('Ubuntu', 'https://ubuntu.com/security/cves/{id}.json', JSON, ubuntu),
    'alpine': ('Alpine', 'https://security.alpinelinux.org/vuln/{id}', JSON, alpine),
    'redhat': ('Red Hat', 'https://access.redhat.com/hydra/rest/securitydata/cve/{id}.json', JSON, redhat),
    'oracle': ('Oracle Linux', 'https://linux.oracle.com/cve/{id}.html', '', oracle),
    'wolfi': ('Wolfi', 'https://packages.wolfi.dev/os/security.json', JSON, wolfi),
    'cve': ('CVE.org', 'https://cveawg.mitre.org/api/cve/{id}', JSON, cveorg),
    'nvd': ('NVD', 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={id}', JSON, nvd),
    'osv': ('OSV', 'https://api.osv.dev/v1/vulns/{id}', JSON, osv),
    'github': ('GitHub, avisos', 'https://api.github.com/advisories?cve_id={id}', JSON, advisory),
    'epss': ('EPSS', 'https://api.first.org/data/v1/epss?cve={id}', JSON, epss)}
ALWAYS = ('debian', 'ubuntu', 'alpine', 'redhat', 'cve', 'nvd', 'osv', 'github', 'epss')
ONLY = {'Wolfi': 'wolfi', 'Oracle Linux': 'oracle'}


def passages(text, search, room):
    """Los trozos donde aparece lo que se busca, o el principio."""
    words = [w.lower() for w in re.split(r'[,;|]', search) if len(w.strip()) > 1]
    words = [w.strip() for w in words]
    if not words:
        return text[:room], len(text) > room
    lines = text.splitlines() if text.count('\n') > len(text) / 2000 else re.findall(r'.{1,400}', text, re.S)
    hits, out, last = [n for n, line in enumerate(lines) if any(w in line.lower() for w in words)], [], -1
    for n in hits:
        start, end = max(last + 1, n - 4), min(len(lines), n + 7)
        if start < end:
            out += (['[…]'] if out and start > last + 1 else []) + lines[start:end]
            last = end - 1
        if sum(map(len, out)) > room:
            break
    joined = '\n'.join(out)
    return joined[:room], len(joined) > room or bool(hits) and hits[-1] > last


class Fuentes:
    """Lo consultado fuera en una investigación. «read» es Lector.read; «private», las palabras que no pueden salir."""

    def __init__(self, read, private=(), kev=lambda ident: None):
        self.read, self.kev = read, kev
        self.private = sorted({re.sub(r'[^a-z0-9]', '', str(w).lower()) for w in private} - {''}, key=len)
        self.docs, self.links, self.offered, self.sent, self.tried = {}, {}, set(), [], {}

    # --- lo que sale -----------------------------------------------------------------------
    def guard(self, *texts):
        """Nada tuyo sale: ni nombres de tus equipos o proyectos, ni direcciones, ni correos, ni claves."""
        for text in texts:
            plain = re.sub(r'[^a-z0-9]', '', text.lower())
            words = {re.sub(r'[^a-z0-9]', '', w) for w in re.split(r'[\s/:@,;]+', text.lower())}
            if any(w in words or len(w) > 5 and w in plain for w in self.private):
                raise Fallo('Eso lleva un nombre tuyo y no puede salir. Pregunta solo por nombres públicos.')
            if re.search(r'\b\d{1,3}(?:\.\d{1,3}){3}\b|[\w.+-]+@[\w-]+\.[a-z]{2,}|(?=[^\s-]*\d)(?=[^\s-]*[a-z])[A-Za-z0-9_=]{28,}', text):
                raise Fallo('Eso parece una dirección, un correo o una clave y no puede salir.')

    def fetch(self, url, quien='', accept='', **more):
        """Descarga y lo apunta. El sitio dice quién es: la IA no puede cambiarlo."""
        if url not in self.sent:
            self.sent = (self.sent + [url])[-200:]
        return self.read(url, accept=accept, **more)

    def data(self, url, limit=3_000_000):
        return json.loads(self.fetch(url, accept=JSON, limit=limit)['texto'])

    # --- lo que llega ------------------------------------------------------------------------
    def keep(self, page, quien='', summary='', states=(), links=(), about=''):
        """Apunta una página leída y devuelve su número (F1…)."""
        host = urllib.parse.urlsplit(page['final']).hostname
        name, kind = SITES[host]
        reviewed = quien == 'GitHub, avisos' and any(s.get('revisado') for s in states)
        doc = dict(url=page['url'], quien='GitHub, avisos revisados' if reviewed else quien or name, clase='registro' if reviewed else kind, hora=page['hora'],
                   huella=page['huella'], texto=page['texto'], resumen=summary, estados=[s for s in states if 'estado' in s], sobre=about)
        ident = next((k for k, d in self.docs.items() if (d['url'], d['sobre']) == (doc['url'], about)), f'F{len(self.docs) + 1}')
        self.docs[ident] = doc
        for url in [*links, *(where for _, where in page['enlaces'])]:
            self.offered.add(self.tidy(url))
        return ident

    @staticmethod
    def tidy(url):
        return re.sub(r'^http://', 'https://', urllib.parse.urldefrag(str(url).rstrip('.,;)'))[0])

    def offer(self, urls):
        """Los enlaces que puede abrir, numerados. Los de sitios que no están en el catálogo se dicen aparte."""
        inside, outside = [], []
        for url in dict.fromkeys(map(self.tidy, urls)):
            host = urllib.parse.urlsplit(url).hostname or ''
            if host in SITES:
                ident = next((k for k, u in self.links.items() if u == url), None) or f'E{len(self.links) + 1}'
                self.links[ident] = url
                inside.append(f'{ident} {url}')
            elif host:
                outside.append(host)
        out = ['Enlaces que puedes abrir: ' + ' · '.join(inside[:SHOWN])] if inside else []
        return '\n'.join(out + (['También citan sitios que no están en el catálogo: ' + ', '.join(list(dict.fromkeys(outside))[:8])] if outside else []))

    def head(self, ident):
        doc = self.docs[ident]
        weight = dict(distribucion='manda sobre los paquetes que ella compila', proyecto='es quien hace el programa', registro='recoge avisos',
                      publico='aquí escribe cualquiera: solo es una pista')[doc['clase']]
        return f"{ident} · {doc['quien']} ({weight}) · {doc['url']}"

    # --- preguntas ----------------------------------------------------------------------------
    def about(self, ident, owners=()):
        """Todo lo que dicen de un CVE las fuentes oficiales, quien manda primero."""
        if not IDENT.fullmatch(ident):
            raise Fallo('Ese identificador no es válido.')
        keys = [*ALWAYS, *(ONLY[o] for o in owners if o in ONLY)] if ident.startswith('CVE') else ['osv']
        keys.sort(key=lambda k: CATALOG[k][0] not in owners)

        def one(key):
            name, url, accept, parse = CATALOG[key]
            try:
                page = self.fetch(url.format(id=ident), accept=accept, **({'limit': 20_000_000} if key == 'wolfi' else {}))
                return key, page, (wolfi(ident) if key == 'wolfi' else parse)(page['texto'])
            except Fallo as exc:
                return key, exc.falta, str(exc)
            except (ValueError, KeyError, TypeError, AttributeError, IndexError):
                return key, False, 'Ha contestado algo que no se entiende.'

        with concurrent.futures.ThreadPoolExecutor(5) as pool:
            found = list(pool.map(one, keys))
        out, refs, silent, missing = [], [], [], []
        self.tried[ident] = {CATALOG[key][0]: 'leida' if isinstance(page, dict) else 'no lo tiene' if page else 'no contesta' for key, page, _ in found}
        for key, page, rest in found:
            name = CATALOG[key][0]
            if not isinstance(page, dict):
                (missing if page else silent).append(name if page else f'{name} ({rest})')
                continue
            summary, states, links = rest
            number = self.keep(page, name, summary, states, links, ident)
            refs += links
            room = 3600 if name in owners else 1000
            out.append(self.head(number) + '\n' + (summary[:room] + ' […]' if len(summary) > room else summary))
        known = self.kev(ident)
        out.append('CISA KEV: ' + (f"explotado, en la lista desde {known.get('dateAdded', '¿?')}. {flat(known.get('requiredAction'), 200)}" if known else 'no está en la lista guardada.'))
        if missing:
            out.append('No lo tienen: ' + ', '.join(missing))
        if silent:
            out.append('NO HAN CONTESTADO, así que no se sabe qué dicen: ' + ', '.join(silent))
        clash = self.clash(ident)
        return '\n\n'.join(out + ([clash] if clash else []) + ([self.offer(refs)] if refs else [])), any(isinstance(p, dict) for _, p, _ in found)

    def clash(self, ident):
        """¿Hay distribuciones que digan lo contrario? No es un error: cada una compila a su manera."""
        said = {}
        for doc in self.docs.values():
            if doc['sobre'] == ident and doc['clase'] == 'distribucion':
                states = {s['estado'] for s in doc['estados']}
                if 'no afectado' in states and 'vulnerable' not in states:
                    said[doc['quien']] = 'no le afecta'
                elif 'vulnerable' in states:
                    said[doc['quien']] = 'vulnerable'
        return ('NO COINCIDEN: ' + '; '.join(f'{who} dice «{what}»' for who, what in said.items()) + '. Averigua por qué: manda quien compila lo instalado, y lee sus notas.'
                if len(set(said.values())) > 1 else '')

    def open(self, link, search=''):
        """Abre un enlace que ya ha salido y busca dentro."""
        if link in self.docs:
            ident, doc = link, self.docs[link]
        else:
            url = self.links.get(link) or self.tidy(link)
            if url not in self.offered and url not in self.links.values():
                raise Fallo('Solo puedes abrir enlaces que hayan salido en una respuesta (F1, E3…).')
            host = urllib.parse.urlsplit(url).hostname
            if host not in SITES:
                raise Fuera(f'{host} no está en el catálogo. Si es una fuente oficial que hace falta, propónla con «falta_fuente».')
            ident = self.keep(self.fetch(url))
            doc = self.docs[ident]
        text, more = passages(doc['texto'], search, ROOM)
        if not text:
            return f'{self.head(ident)}\nNo aparece «{search}» en esta página ({len(doc["texto"])} letras). Eso no demuestra nada por sí solo.', True
        near = [url for url in re.findall(r'https?://[^\s"\'<>|]+', text)]
        return '\n'.join([self.head(ident), text + ('\n[…] Hay más: busca una palabra concreta.' if more else ''), *([self.offer(near)] if near else [])]), True

    def versions(self, kind, name):
        """Versiones publicadas en los ecosistemas que no tienen su propia consulta."""
        self.guard(name)
        quoted = urllib.parse.quote(name, safe='@')
        if kind == 'ubuntu':
            rows = self.data('https://api.launchpad.net/1.0/ubuntu/+archive/primary?ws.op=getPublishedSources&exact_match=true&status=Published&source_name=' + quoted)['entries']
            return '\n'.join(f"{r['distro_series_link'].rsplit('/', 1)[1]} · {r['pocket']}: {r['source_package_version']}" for r in rows[:40])
        if kind == 'alpine':
            return self.open(self.docs_of(f'https://pkgs.alpinelinux.org/packages?name={quoted}&branch=edge&repo=&arch=x86_64'))[0]
        if kind == 'go':
            low = re.sub(r'[A-Z]', lambda m: '!' + m[0].lower(), name)
            found = self.fetch(f'https://proxy.golang.org/{urllib.parse.quote(low, safe="/!")}/@v/list')['texto'].split()
            return '\n'.join(sorted(found, key=numbers, reverse=True)[:30])
        if kind == 'crates':
            return '\n'.join(f"{v['num']} · {v['created_at'][:10]}{' · retirada' if v.get('yanked') else ''}" for v in self.data('https://crates.io/api/v1/crates/' + quoted)['versions'][:25])
        if kind == 'rubygems':
            return '\n'.join(f"{v['number']} · {v['created_at'][:10]}" for v in self.data(f'https://rubygems.org/api/v1/versions/{quoted}.json')[:25])
        if kind == 'packagist':
            return '\n'.join(f"{v['version']} · {str(v.get('time'))[:10]}" for v in self.data(f'https://repo.packagist.org/p2/{urllib.parse.quote(name)}.json')['packages'][name][:25])
        if kind == 'maven':
            group, _, item = name.partition(':')
            text = self.fetch(f"https://repo1.maven.org/maven2/{urllib.parse.quote(group.replace('.', '/'))}/{urllib.parse.quote(item)}/maven-metadata.xml")['texto']
            return '\n'.join(sorted(re.findall(r'<version>([^<]+)</version>', text), key=numbers, reverse=True)[:30])
        raise Fallo('El ecosistema es uno de: debian, ubuntu, alpine, npm, pypi, docker, go, crates, rubygems, packagist, maven.')

    def docs_of(self, url):
        return self.keep(self.fetch(url))

    def project(self, kind, name):
        """El repositorio oficial de un paquete, según su registro. En «github» lo dice quien pregunta."""
        quoted = urllib.parse.quote(name, safe='@')
        if kind == 'github' and REPO.fullmatch(name):
            return name
        if kind == 'npm':
            said = [(self.data('https://registry.npmjs.org/' + quoted, 40_000_000).get('repository') or {})]
            said = [r.get('url', '') if isinstance(r, dict) else str(r) for r in said]
        elif kind == 'pypi':
            info = self.data(f'https://pypi.org/pypi/{quoted}/json', 40_000_000)['info']
            said = [*(info.get('project_urls') or {}).values(), info.get('home_page') or '']
        elif kind == 'crates':
            said = [self.data('https://crates.io/api/v1/crates/' + quoted)['crate'].get('repository') or '']
        elif kind == 'go':
            said = [name]
        else:
            raise Fallo('El ecosistema es uno de: debian, npm, pypi, crates, go, github (propietario/repositorio).')
        found = next((m[1] for url in said if (m := GITHUB.search(url))), None)
        if not found:
            raise Fallo('Su registro no dice dónde está su código en GitHub.')
        return found

    def news(self, kind, name, since='', until=''):
        """Qué ha cambiado entre dos versiones: el changelog de Debian o las notas del proyecto."""
        self.guard(name)
        if any(v and not VERSION.fullmatch(v) for v in (since, until)):
            raise Fallo('Esa versión no es válida.')
        if kind == 'debian':
            return self.changelog(name, since, until)
        repo = self.project(kind, name)
        url = f'https://api.github.com/repos/{repo}/releases?per_page=60'
        page = self.fetch(url, accept=JSON, limit=20_000_000)
        rows = [r for r in json.loads(page['texto']) if not r.get('draft')]
        rows = [r for r in rows if (not since or numbers(r['tag_name']) > numbers(since)) and (not until or numbers(r['tag_name']) <= numbers(until))]
        text = '\n\n'.join(f"{r['tag_name']} · {str(r.get('published_at'))[:10]}{' · prueba' if r.get('prerelease') else ''} · {r['html_url']}\n{(r.get('body') or '')[:2500]}" for r in rows)
        ident = self.keep(dict(page, texto=text), f'{repo}, notas de versión', links=[r['html_url'] for r in rows])
        return f"{self.head(ident)}\n{text[:ROOM] or 'No hay notas de versión en ese tramo.'}" + ('\n[…] Hay más: ábrelo con «leer» y busca una palabra.' if len(text) > ROOM else ''), bool(rows)

    def changelog(self, name, since, until):
        found = self.data('https://api.ftp-master.debian.org/madison?f=json&package=' + urllib.parse.quote(name))
        rows = [(suite, version, more) for pkg in found for suites in pkg.values() for suite, versions in suites.items() for version, more in versions.items()]
        row = next((r for r in rows if r[1] == until), None) or next((r for r in rows if r[0] == until), None) or next((r for r in rows if r[0] == 'unstable'), None)
        if not row:
            raise Fallo('Debian no tiene ese paquete o esa versión. Mira antes las publicadas.', missing=True)
        source, version = row[2].get('source') or name, re.sub(r'^\d+:', '', row[2].get('source_version') or row[1])
        folder = source[:4] if source.startswith('lib') else source[0]
        url = f"https://metadata.ftp-master.debian.org/changelogs//{row[2].get('component') or 'main'}/{folder}/{source}/{source}_{version}_changelog"
        page = self.fetch(url)
        out = []
        for entry in re.split(r'\n(?=\S+ \([^)]+\) )', page['texto']):
            said = re.match(r'\S+ \(([^)]+)\)', entry)
            if said and since and said[1] == since or not since and len(out) >= 4:
                break
            out.append(entry.strip())
        text = '\n\n'.join(out)
        ident = self.keep(page, 'Debian')
        return f"{self.head(ident)}\n{text[:ROOM]}" + ('\n[…] Hay más: ábrelo con «leer» y busca una palabra.' if len(text) > ROOM else ''), True

    def issues(self, repo, words):
        """Lo que otros han contado en el repositorio de un proyecto. Pistas, no pruebas."""
        if not REPO.fullmatch(repo):
            raise Fallo('El repositorio se escribe propietario/nombre.')
        self.guard(repo, words)
        words = ' '.join(re.findall(r'[\w.+-]+', words)[:8])
        page = self.fetch('https://api.github.com/search/issues?per_page=10&q=' + urllib.parse.quote(f'repo:{repo} {words}'), accept=JSON)
        rows = json.loads(page['texto']).get('items') or []
        text = '\n\n'.join(f"{r['state']} · {r['created_at'][:10]} · {r['title']}\n{r['html_url']}\n{flat(r.get('body'), 500)}" for r in rows)
        ident = self.keep(dict(page, texto=text), f'{repo}, incidencias', links=[r['html_url'] for r in rows])
        return f"{self.head(ident)}\n{text[:ROOM] or 'Nadie ha contado nada con esas palabras. Eso no demuestra que no pase.'}" + ('\n' + self.offer([r['html_url'] for r in rows]) if rows else ''), bool(rows)

    def support(self, product):
        """Hasta cuándo tiene soporte cada versión."""
        self.guard(product)
        if not re.fullmatch(r'[a-z0-9][a-z0-9.+-]{0,50}', product):
            raise Fallo('El producto se escribe en minúsculas, por ejemplo: debian, nodejs, mysql.')
        page = self.fetch(f'https://endoflife.date/api/{product}.json', accept=JSON)
        rows = [f"{r['cycle']}: última {r.get('latest', '—')}, soporte hasta {r.get('eol')}" + (f", ampliado hasta {r['extendedSupport']}" if r.get('extendedSupport') else '') for r in json.loads(page['texto'])[:15]]
        ident = self.keep(dict(page, texto='\n'.join(rows)))
        return self.head(ident) + '\n' + '\n'.join(rows), True

    # --- pruebas --------------------------------------------------------------------------------
    def again(self, url, about):
        """Vuelve a leer lo que sostiene una etiqueta. None si hoy no se puede leer: eso no demuestra que haya cambiado."""
        entry = next((e for e in CATALOG.values() if e[1].format(id=about) == url), None)
        try:
            page = self.fetch(url, accept=entry[2] if entry else '')
            parse = entry and (wolfi(about) if entry is CATALOG['wolfi'] else entry[3])
            return self.docs[self.keep(page, entry[0] if entry else '', *(parse(page['texto']) if entry else ()), about=about if entry else '')]
        except (Fallo, ValueError, KeyError, TypeError, AttributeError, IndexError):
            return None

    def says(self, ident, quote):
        """¿Está esa frase, tal cual, en esa página? Los espacios y los saltos de línea no cuentan."""
        doc, wanted = self.docs.get(ident), ' '.join(str(quote).split()).strip(' "«»“”.').lower()
        return bool(doc) and len(wanted) >= 20 and wanted in ' '.join(doc['texto'].replace('\\n', ' ').replace('\\"', '"').split()).lower()

    def evidence(self):
        """Lo que se guarda con la conclusión: de dónde sale cada cosa y cuándo se miró."""
        return [dict(id=ident, quien=d['quien'], clase=d['clase'], url=d['url'], hora=d['hora'], huella=d['huella'], sobre=d['sobre']) for ident, d in self.docs.items()]
