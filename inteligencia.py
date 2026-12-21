"""De dónde sale lo que importa primero de cada CVE: qué se explota, qué es probable, qué tiene arreglo.

Solo se descargan listas públicas (CISA KEV y EPSS de FIRST) y solo se envía a OSV.dev el
identificador público del CVE. Si no hay red se usa la última copia; si es muy vieja se dice
«sin datos» (nunca se afirma que no hay nada).
"""
import datetime
import gzip
import io
import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
EPSS_URL = 'https://epss.cyentia.com/epss_scores-current.csv.gz'
OSV_URL = 'https://api.osv.dev/v1/vulns/'
FOLDER = Path('/var/lib/analisis-cve')
TRIVY_DB = '/root/.cache/trivy/db/metadata.json'
DAY = 86400
STALE = 7 * DAY               # una copia más vieja se tiene por «sin datos»
MAX_BYTES = 40 * 1024 * 1024
CVE = re.compile(r'CVE-\d{4}-\d{4,7}')


def download(url, limit=MAX_BYTES, timeout=60):
    request = urllib.request.Request(url, headers={'User-Agent': 'atalaya'})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f'{url} es demasiado grande')
    return data


def osv_json(ident):
    request = urllib.request.Request(OSV_URL + ident, headers={'User-Agent': 'atalaya'})
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)


def parse_kev(raw):
    items = json.loads(raw)['vulnerabilities']
    return {item['cveID'] for item in items if CVE.fullmatch(item.get('cveID', ''))}


def parse_epss(raw):
    scores = {}
    for line in gzip.decompress(raw).decode('utf-8').splitlines():
        if line.startswith('#') or line.startswith('cve,'):
            continue
        cve, _, rest = line.partition(',')
        if CVE.fullmatch(cve):
            scores[cve] = float(rest.split(',')[0])
    if not scores:
        raise ValueError('EPSS vacío')
    return scores


def parse_time(text):
    text = re.sub(r'(\.\d{6})\d+', r'\1', text.strip()).replace('Z', '+00:00')
    return datetime.datetime.fromisoformat(text).timestamp()


def db_age(text, now):
    """Horas desde la última actualización de la base de Trivy; None si no se puede leer."""
    try:
        return max(0, round((now - parse_time(json.loads(text)['UpdatedAt'])) / 3600))
    except (TypeError, ValueError, KeyError):
        return None


def has_fix(entry):
    return any('fixed' in event for item in entry.get('affected', [])
               for rng in item.get('ranges', []) for event in rng.get('events', []))


class Intel:
    def __init__(self, folder=FOLDER, fetch=download, clock=time.time, limit=300):
        self.folder, self.fetch, self.clock, self.limit = Path(folder), fetch, clock, limit
        self.memory = {}

    def store(self, path, data):
        self.folder.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=self.folder, delete=False) as out:
            out.write(data)
        os.replace(out.name, path)
        now = self.clock()
        os.utime(path, (now, now))

    def load(self, name, url, parse):
        if name in self.memory:
            return self.memory[name]
        path = self.folder / name
        age = self.clock() - path.stat().st_mtime if path.is_file() else None
        value = None
        if age is not None and age < DAY:
            try:
                value = parse(path.read_bytes())
            except (OSError, ValueError, KeyError, EOFError):
                value = None
        if value is None:
            try:
                raw = self.fetch(url)
                value = parse(raw)
                self.store(path, raw)
            except (OSError, ValueError, KeyError, EOFError, TypeError):
                value = None
                if age is not None and age < STALE:
                    try:
                        value = parse(path.read_bytes())
                    except (OSError, ValueError, KeyError, EOFError):
                        value = None
        self.memory[name] = value
        return value

    def kev(self):
        """CVE que se están explotando (CISA KEV), o None si no hay datos fiables."""
        return self.load('kev.json', KEV_URL, parse_kev)

    def kev_notes(self, cves):
        """Nombre y resumen (en inglés, tal como los publica CISA) de cada CVE de la lista KEV.

        Lee la lista que ya descargó kev(); sin ella devuelve {} (el aviso sale igual, sin resumen)."""
        try:
            items = json.loads((self.folder / 'kev.json').read_text(encoding='utf-8'))['vulnerabilities']
        except (OSError, ValueError, KeyError, TypeError):
            return {}
        wanted = set(cves)
        return {item['cveID']: dict(name=str(item.get('vulnerabilityName', '')),
                                    summary=str(item.get('shortDescription', '')))
                for item in items if isinstance(item, dict) and item.get('cveID') in wanted}

    def epss(self):
        """Probabilidad de explotación de cada CVE (EPSS), o None si no hay datos fiables."""
        return self.load('epss.csv.gz', EPSS_URL, parse_epss)

    def other_source(self, cves, fetch=osv_json):
        """Los CVE para los que OSV.dev conoce una versión corregida."""
        path = self.folder / 'osv.json'
        try:
            known = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            known = {}
        now, asked, found = self.clock(), 0, set()
        for cve in dict.fromkeys(c for c in cves if CVE.fullmatch(c)):
            seen = known.get(cve)
            if seen and now - seen[0] < STALE:
                answer = seen[1]
            elif asked >= self.limit:
                continue
            else:
                asked += 1
                try:
                    answer = has_fix(fetch(cve))
                except urllib.error.HTTPError as exc:
                    if exc.code != 404:
                        continue
                    answer = False
                except (OSError, ValueError, AttributeError):
                    continue
                known[cve] = [now, answer]
            if answer:
                found.add(cve)
        if asked:
            self.store(path, json.dumps(known).encode('utf-8'))
        return found
