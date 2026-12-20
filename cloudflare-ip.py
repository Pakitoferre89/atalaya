#!/usr/bin/env python3
"""Guarda IP, ruta, método, navegador y país de cada bloqueo de Cloudflare. Se ejecuta en el nodo.

El país lo da DB-IP (la base que usa browserleaks): se le envía solo la IP atacante.

    python3 cloudflare-ip.py instalar
    python3 cloudflare-ip.py revertir
"""
import argparse
import datetime as dt
import json
import re
import subprocess
import urllib.request
import sys
from pathlib import Path

GUARD = Path('/opt/monitor-compose/guard-v4/guard.py')
COPY = GUARD.with_name('guard.py.sin-ip')
CONFIG = Path('/opt/monitor-compose/runtime/collector/guard.json')
API = 'https://api.cloudflare.com/client/v4/graphql'
FIELDS = ('datetime action source clientRequestHTTPHost clientCountryName clientIP '
          'clientRequestPath clientRequestHTTPMethodName userAgent rayName ruleId')
# Se recortan: una ruta o un navegador pueden traer cualquier cosa y muy larga.
ROW = ("pais=lugar(v,state),pais_cf=v['clientCountryName'],ip=v.get('clientIP',''),"
       "ruta=str(v.get('clientRequestPath') or '')[:120],"
       "metodo=str(v.get('clientRequestHTTPMethodName') or '')[:10],"
       "agente=str(v.get('userAgent') or '')[:120],")
# Se pregunta una vez por IP; si DB-IP falla se queda el país de Cloudflare.
LOOKUP = '''def lugar(v,state):
    other=v['clientCountryName']
    try:ip=ipaddress.ip_address(v.get('clientIP') or '')
    except ValueError:return other
    if not ip.is_global:return other
    known=state.setdefault('paises',{})
    ip=str(ip)
    if ip in known:return known[ip]
    if time.time()<state.get('dbip_pausa',0):return other
    try:code=str(api('https://api.db-ip.com/v2/free/'+ip).get('countryCode'))
    except Exception:
        state['dbip_pausa']=time.time()+600
        return other
    if not re.fullmatch('[A-Z]{2}',code) or code=='ZZ':return other
    while len(known)>=3000:del known[next(iter(known))]
    known[ip]=code
    return code
'''
CHANGES = ((r'datetime action source clientRequestHTTPHost clientCountryName [\w ]*?ruleId', FIELDS),
           (r"pais=(?:lugar\(v,state\),pais_cf=)?v\['clientCountryName'\],(?:ip=v\.get\('clientIP',''\),)?"
            r"(?:ruta=.*?\[:120\],metodo=.*?\[:10\],agente=.*?\[:120\],)?", ROW))


def patch(text):
    for pattern, new in CHANGES:
        text, count = re.subn(pattern, lambda _: new, text)
        if count != 1:
            raise ValueError('guard.py no es el esperado. No se modifica nada.')
    if 'def lugar(' not in text:
        text = text.replace('def cloud(', LOOKUP + 'def cloud(', 1)
    return text


def ask(query, zone, token):
    now = dt.datetime.now(dt.timezone.utc)
    stamp = lambda t: t.strftime('%Y-%m-%dT%H:%M:%SZ')
    body = {'query': query, 'variables': {'zone': zone, 'filter': {
        'datetime_geq': stamp(now - dt.timedelta(minutes=10)), 'datetime_lt': stamp(now)}}}
    request = urllib.request.Request(API, json.dumps(body).encode(), {
        'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token})
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)


def verify(call, config, query=''):
    """Antes de escribir: si Cloudflare rechaza los campos nuevos, se perdería la recogida."""
    for zone in config['zones']:
        errors = call(query, zone, config['token']).get('errors')
        if errors:
            raise SystemExit('Cloudflare no admite los campos nuevos: '
                             + str(errors[0].get('message'))[:200] + '. No se modifica nada.')


def install():
    text = GUARD.read_text(encoding='utf-8')
    patched = patch(text)
    if patched == text:
        print('Ya estaba instalado.')
        return
    compile(patched, str(GUARD), 'exec')
    query = re.search(r"q='''(query Events.*?)'''", patched, re.S)
    config = json.loads(CONFIG.read_text(encoding='utf-8')).get('cf') if CONFIG.is_file() else None
    if not query or not config:
        raise SystemExit('Falta configurar Cloudflare (monitoring, opción 08). No se modifica nada.')
    verify(ask, config, query.group(1))
    if not COPY.exists():  # la copia es siempre la original, también al ampliar
        COPY.write_text(text, encoding='utf-8')
    GUARD.write_text(patched, encoding='utf-8')
    print('Instalado. Los bloqueos nuevos llevarán IP, ruta y país de DB-IP en unos 5 minutos. Copia en', COPY)


def revert():
    if not COPY.is_file():
        raise SystemExit('No hay copia que restaurar.')
    GUARD.write_text(COPY.read_text(encoding='utf-8'), encoding='utf-8')
    COPY.unlink()
    print('Restaurado.')


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('accion', choices=('instalar', 'revertir'))
    parser.add_argument('--dentro', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.dentro:
        return install() if args.accion == 'instalar' else revert()
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import ajustes                      # solo en el nodo; dentro del CT no existe
    cfg = ajustes.load()
    subprocess.run(['pct', 'exec', str(cfg['monitoring_ct']), '--', 'python3', '-', args.accion,
                    '--dentro'],
                   input=Path(__file__).read_text(encoding='utf-8'), text=True, check=True)


if __name__ == '__main__':
    main()
