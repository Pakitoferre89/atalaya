"""El informe de Atalaya, sacado de lo guardado: cifras, investigaciones y qué haría si se le dejara actuar.

  python3 inventory/informe.py [salida.md]          en el nodo, como root

Solo lee. La simulación usa el mismo código que decidiría de verdad, con todo lo que escribe desactivado.
"""
import collections
import copy
import json
import sys
import time
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
from bot import afectados, autonomia, cobertura, cuaderno  # noqa: E402
from bot.ejecutor import GROUPS, Acciones  # noqa: E402
from bot.investigador import SETTLED, Casos, limits  # noqa: E402
from bot.memoria import Memoria  # noqa: E402
import politicas  # noqa: E402

GRAVE = {'critica': 'Crítica', 'alta': 'Alta', 'media': 'Media', 'baja': 'Baja'}
WHERE = {afectados.YES: 'Nos afecta', afectados.NO: 'No nos afecta'}
COLUMNS = dict(equipo='Equipo', problema='Problema', accion='Decisión', resultado='Qué haría', motivo='Motivo', evidencias='Evidencias', cambios='Cambios', pruebas='Pruebas',
               riesgo='Riesgo', vuelta='Vuelta atrás', aprobacion='¿Tu aprobación?', falla='Si falla', recupera='Cómo se recupera', otros='Otros equipos')


def cell(value, size=220):
    text = ' '.join(str(value if value not in (None, '') else '—').split()).replace('|', '¦')
    return text if len(text) <= size else text[:size - 1] + '…'


def table(heads, rows, size=220):
    return '\n'.join(['| ' + ' | '.join(heads) + ' |', '|' + '---|' * len(heads), *('| ' + ' | '.join(cell(v, size) for v in row) + ' |' for row in rows)]) if rows else 'Nada.'


def count(rows):
    """Hallazgos y CVE únicas: siempre las dos unidades, para que nadie las mezcle."""
    return len(rows), len({r['cve'] for r in rows})


def verdict(row):
    return WHERE.get(row['estado']) or ('Con documentación, falta comprobarlo' if row['documentado'] else 'Por determinar')


def figures(service):
    rows = [dict(r, ct=ct) for ct, book in service.books().items() for r in afectados.census(book)]     # la misma cuenta que los paneles
    groups = {'Gravedad': lambda r: GRAVE.get(r['prioridad'], 'Desconocida'), 'Aplicabilidad': verdict,
              'Corrección': lambda r: 'Publicada' if r['arreglo'] else 'Sin publicar', 'Equipo': lambda r: f"{r['ct']} · {service.machine(int(r['ct']))}"}
    yield '**{} hallazgos, {} CVE únicas.** Un hallazgo es un CVE en un componente de un equipo.'.format(*count(rows))
    for title, key in groups.items():
        parts = collections.defaultdict(list)
        for row in rows:
            parts[key(row)].append(row)
        order = {name: n for n, name in enumerate([*GRAVE.values(), 'Desconocida'])} if title == 'Gravedad' else {}
        yield table([title, 'Hallazgos', 'CVE únicas', 'Con corrección'], [
            [name, *count(mine), count([r for r in mine if r['arreglo']])[0]]
            for name, mine in sorted(parts.items(), key=lambda x: (order.get(x[0], 9), x[0]))])


def studied(cases, now):
    rows = []
    for case in sorted(cases.values(), key=lambda c: -c.get('fin', 0)):
        found = case.get('decision')
        if case['estado'] in SETTLED and found:
            before = (case.get('antes') or [{}])[-1]
            rows.append([case['equipo'], case['que'], before.get('accion') or 'primera vez', found['accion'], found.get('confianza') or 'sin nivel', case.get('consultas', 0),
                         'sí' if any((case.get('ayuda') or {}).values()) else 'no', found.get('causa') or found['explicacion']])
    return table(['Equipo', 'Problema', 'Antes', 'Ahora', 'Confianza', 'Consultas', 'Con pistas', 'Causa'], rows)


def readable(hub):
    """GitHub, solo para mirar."""
    def ask(method, path, body=None):
        if method != 'GET':
            raise RuntimeError('El informe solo lee.')
        return hub(method, path)
    return hub and ask


def proposals(service):
    """Qué pasará con cada propuesta abierta, sin que nadie haga nada más."""
    from bot.comun import DEPLOY
    from bot.mandos import moment
    from bot.propuestas import lane
    rows = []
    for name, spec in DEPLOY.items():
        if not (service.hub and spec.get('repo')):
            continue
        try:
            have, published = service.heads(spec)
            pulls = service.hub('GET', f"/repos/{spec['repo']}/pulls?state=open&per_page=50")
        except (*politicas.ERRORS, ValueError) as exc:
            rows.append([name, f'No se ha podido leer: {exc}', '—', '—', '—'])
            continue
        for pull in pulls:
            ours = pull['head']['ref'].startswith('agente/') and str((pull['head'].get('repo') or {}).get('full_name')).lower() == spec['repo'].lower()
            offer = next((o for o in service.state.get('offers', {}).values() if o['target'] == name and o.get('pull') == pull['number']), None) if ours else None
            hand = ours and service.held(spec, pull, service.hub('GET', f"/repos/{spec['repo']}/pulls/{pull['number']}/files?per_page=100"), have == published,
                                         service.state.get('divergencias', {}).get(name))
            what = ('No es del agente: no se toca' if not ours else f"Probada; entra sola el {moment(offer['at'])}" if offer and offer.get('at') else 'Probada; espera tu botón' if offer
                    else f'Se probará y esperará tu botón: {hand}' if hand
                    else 'Se prueba el viernes y entra sola el sábado, si la supera' if lane(pull) == 'etiqueta' and spec.get('market') else 'Se probará en un clon y, si la supera, entrará sola')
            rows.append([name, f"{pull['number']} · {pull['title']}", what, 'Sí' if not ours or hand or offer and not offer.get('at') else 'No',
                         '—' if not ours else 'Antes de integrar no ha pasado nada; después, el equipo vuelve a su snapshot y GitHub queda señalado como por delante'])
    return table(['Proyecto', 'Propuesta', 'Qué pasará', '¿Tu aprobación?', 'Si falla'], rows, 320)


def scheduled(service):
    from bot.mandos import moment
    offers = sorted(service.state.get('offers', {}).values(), key=lambda o: (not o.get('at'), o.get('at') or 0, str(o['target'])))
    return table(['Qué', 'Dónde', 'Cuándo'], [[o['kind'], o['target'], moment(o['at']) if o.get('at') else 'Con tu botón'] for o in offers])


def simulation(service, now):
    rows = service.simulate(now)
    yield table(['Qué pasaría', 'Decisiones'], [[name, sum(r['grupo'] == key for r in rows)] for key, name in GROUPS.items()])
    for key, name in GROUPS.items():
        mine = [r for r in rows if r['grupo'] == key]
        if mine:
            yield f'### {name} ({len(mine)})'
            yield table(COLUMNS.values(), [[r[c] for c in COLUMNS] for r in mine])


def report(service, now):
    cases, book = Casos().rows, Acciones().rows
    seen = autonomia.measure(cases, service.told_operations(), cuaderno.lessons(), Memoria().entries, book, now)
    covered = cobertura.Libro().data.get('cifras') or {}
    limit = limits()
    pair = lambda key: '{} / {}'.format(*covered.get(key, (0, 0)))
    yield f"# Informe de Atalaya\n\n{time.strftime('%d/%m/%Y %H:%M', time.localtime(now))} · `activa` {'sí' if limit['activa'] else 'no'} · `actua` {'sí' if limit['actua'] else 'no'} · `corrige` {'sí' if limit['corrige'] else 'no'}"
    yield '## Vulnerabilidades'
    yield from figures(service)
    yield '## Cobertura'
    yield table(['', 'Hallazgos / CVE únicas'], [['Total', pair('total')], ['Determinados por reglas', pair('reglas')], ['Determinados por la IA', pair('ia')],
                                                ['Investigados sin poder determinarlo', pair('sin_determinar')], ['Sin investigar', pair('sin_investigar')]])
    yield covered.get('sin_fecha') or (f"Primera pasada completa hacia el {time.strftime('%d/%m/%Y', time.localtime(covered['fin']))}, a este ritmo." if covered.get('fin') else 'Todavía no hay cifras.')
    yield '## Autonomía, últimos 30 días'
    yield table(['', 'Investigaciones'], [[name, seen[key]] for key, name in autonomia.KINDS.items()])
    yield '## Investigaciones terminadas'
    yield studied(cases, now)
    yield '## Lo que ya está en su camino'
    yield scheduled(service)
    yield '## Propuestas abiertas en GitHub'
    yield proposals(service)
    yield '## Si `actua` se activara ahora'
    yield 'Lo decidido antes de activarlo es historia: no se ejecuta sin volver a comprobarlo, y después va de una en una.'
    yield from simulation(service, now)


def reader(state, central, node, hub, token=''):
    """El servicio de siempre sobre una copia de su estado: ni guarda, ni avisa, ni tiene clon."""
    import aprobaciones

    def silent(*_):
        raise RuntimeError('El informe solo lee.')
    return aprobaciones.Service(central, node, silent, 0, copy.deepcopy(state), save=lambda: None, hub=readable(hub), token=token)


def main():
    import aprobaciones
    config = json.loads(aprobaciones.CONFIG.read_text(encoding='utf-8'))
    central = aprobaciones.load_central()
    service = reader(aprobaciones.read_state(aprobaciones.STATE), central, central.Node(), aprobaciones.github_api(config['github']) if config.get('github') else None,
                     config.get('github', ''))
    text = '\n\n'.join(report(service, time.time())) + '\n'
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(text, encoding='utf-8')
    else:
        print(text)


if __name__ == '__main__':
    main()
