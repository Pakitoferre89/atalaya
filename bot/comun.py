"""Lo que comparten las piezas del bot: configuración, catálogo de aplicaciones y ayudas pequeñas."""
import contextlib
import json
import re
import urllib.request

import ajustes

VALID = 24 * 3600          # un botón caduca
PLANNED = 7 * 86400        # lo programado aguanta si alguna noche no se puede aplicar
REMIND = 7 * 86400         # lo ignorado se vuelve a ofrecer
USELESS = 30 * 86400       # lo que reconstruir no arregló no se vuelve a intentar hasta entonces
SCAN_EVERY = 6 * 3600
KEEP = 48 * 3600           # vida del snapshot de una actualización
CARRY_EVERY = 120       # lo que cuentan los agentes, para que el panel lo enseñe enseguida
RELAY_EVERY = 600
CFG = ajustes.load()
PANEL = CFG['monitoring_ip'] and ajustes.grafana(CFG) + '/d/infra-agentes'
AGENTS = CFG['agentes_nombre']         # nombre del CT donde corre agente.py
MONITOR = CFG['monitoring_ct']
# Loki solo se alcanza desde dentro de los contenedores de Monitoring.
PUSH = ("import sys,urllib.request;urllib.request.urlopen(urllib.request.Request("
        "'http://loki:3100/loki/api/v1/push',sys.stdin.buffer.read(),"
        "{'Content-Type':'application/json'}),timeout=30)")
# Los actualizadores de Community Scripts descargan código y preguntan: PHS_SILENT elige solo.
# Los compiladores que se quitaron por tener fallos y que esos actualizadores necesitan.
COMPILERS = '/etc/infra/compiladores'
BACK = (f'[ ! -s {COMPILERS} ] || {{ apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q '
        f'$(cat {COMPILERS}) && rm {COMPILERS}; }} || exit 1; ')
COMMUNITY = (BACK + 'export HOME=/root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; '
             'PHS_SILENT=1 TERM=dumb /usr/bin/update </dev/null')

CATALOG = {      # aplicaciones que sabe actualizar; en qué CT están lo dice la configuración
    'adguard': dict(
        title='AdGuard', repo='AdguardTeam/AdGuardHome', space=1000,
        version='/opt/AdGuardHome/AdGuardHome --version',
        update='/opt/AdGuardHome/AdGuardHome --update && systemctl restart AdGuardHome',
        services=['AdGuardHome'], warning='La resolución de nombres se corta unos segundos.'),
    'npm': dict(
        title='Nginx Proxy Manager', repo='NginxProxyManager/nginx-proxy-manager',
        space=2000, version='cat /app/package.json', update=COMMUNITY,
        services=['npm', 'openresty'],
        warning='Tarda varios minutos y las webs publicadas se caen mientras.'),
    'vaultwarden': dict(
        title='Vaultwarden', repo='dani-garcia/vaultwarden', space=5000,
        version='/opt/vaultwarden/bin/vaultwarden --version', update=COMMUNITY,
        services=['vaultwarden'],
        warning='Compila durante mucho rato. Hasta que acabe no guardes contraseñas nuevas: '
                'si hay que deshacer, se perderían.'),
    'npm-agente': dict(
        title='npm de los agentes', registry='npm', space=500, version='/usr/local/bin/npm --version',
        update='export HOME=/root PATH=/usr/local/bin:$PATH; npm install -g npm@latest && npm --version', services=[],
        warning='El agente no puede revisar dependencias mientras se cambia.'),
    'omniroute': dict(
        title='OmniRoute', repo='diegosouzapw/OmniRoute', space=2000,
        version='docker exec "$(docker ps --format "{{.Names}} {{.Image}}" | grep -i omniroute '
                "| head -1 | cut -d' ' -f1)\" cat /app/package.json",
        update='cd /opt/omniroute && docker compose pull && docker compose up -d',
        services=[], warning='OmniRoute se reinicia.'),
}

APPS = {key: dict(CATALOG[key], ct=ct) for key, ct in CFG['apps'].items() if key in CATALOG}
# Proyectos propios desplegados con docker compose: git pull y reconstruir.
DEPLOY = CFG['despliegues']
WEBS = CFG['webs']                      # dominio -> proyecto, si no se quiere buscar
DIAGNOSE = CFG['ia_diagnostico']        # la IA investiga los errores 5xx de las webs publicadas
ARREGLO_AUTO = CFG['ia_arreglo_automatico']    # el PR de arreglo se abre solo, sin botón
FIXES_PER_DAY = 2
SUSPECTS = '/var/lib/infra/avisos/state.json'     # estado de telegram-elite, en el CT de Monitoring
DIAGNOSES_PER_DAY = 6
FIXABLE = re.compile(r'^\s*arreglo en c[oó]digo:\s*s[ií]\s*\.?\s*$', re.I | re.M)


def market(ct):
    """¿Ese CT lleva algo que solo se toca con el mercado cerrado?"""
    return any(spec['ct'] == ct and spec.get('market') for spec in DEPLOY.values())


def number(text):
    for pattern in (r'"version"\s*:\s*"v?', r'version v?', r'(?:^|\s)v?'):
        found = re.search(pattern + r'(\d+(?:\.\d+)+)', text)
        if found:
            return found.group(1)
    return None


def parts(version):
    return tuple(int(x) for x in re.findall(r'\d+', version))


def newer(latest, installed):
    return parts(latest) > parts(installed)


def github(name):
    package = APPS[name].get('registry')
    url = f'https://registry.npmjs.org/{package}/latest' if package else \
        f"https://api.github.com/repos/{APPS[name]['repo']}/releases/latest"
    request = urllib.request.Request(url, headers={'User-Agent': 'monitoring'})
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)['version' if package else 'tag_name'].lstrip('v')


@contextlib.contextmanager
def shared_lock(wait=True):
    """El mismo cerrojo que el análisis y los parches de las 04:00: nunca a la vez."""
    import fcntl  # solo existe en Linux
    with open('/run/analisis-cve.lock', 'w') as handle:
        fcntl.flock(handle, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def now_or_never():
    """El cerrojo sin esperar: lanza BlockingIOError si alguien está trabajando."""
    return shared_lock(wait=False)


def automatic():
    return bool((CFG.get('sandbox') or {}).get('automatico'))


FIXES = ('i', 'I', 'p', 'z', 'Z')       # los botones de bot/autocorreccion.py


def keyboard(*buttons):
    return {'inline_keyboard': [[{'text': text, 'callback_data': data} for text, data in buttons]]}
# Las imágenes que guardan datos: cambiar su versión no tiene vuelta atrás sin restaurar.
DATABASES = re.compile(r'\b(?:mysql|mariadb|percona|postgres\w*|postgis|pgvector|timescale\w*|mongo\w*|redis|valkey|'
                       r'influxdb|elasticsearch|opensearch|clickhouse|mssql)\b', re.I)


class Untouched(RuntimeError):
    """Se ha parado antes de cambiar nada."""


STALE_HOURS = 72      # una base de Trivy con más horas sin actualizarse se avisa
WAIT = dict(wait=True)       # el nodo está cargado: la prueba se aplaza
