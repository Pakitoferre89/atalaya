"""El otro examen: problemas de verdad que nadie ha mirado, elegidos al azar y con el código ya congelado.

  python3 inventory/generalizacion.py elegir 12 SEMILLA > casos.json       en el nodo, como root
  python3 inventory/generalizacion.py responder casos.json respuestas.json
  python3 inventory/generalizacion.py corregir casos.json clave.json respuestas.json

La clave la escribe una persona con las fuentes oficiales, entre «elegir» y «responder», y quien responde no
la recibe. Es la misma investigación de siempre, pero sin memoria y sin guardar nada: el caso sigue en la
cola como si no se hubiera mirado. Lo que valga para mejorar algo pasa a examen.py y aquí se cambia por otro.
"""
import json
import random
import sys
import time
from pathlib import Path
from unittest import mock

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
from bot import aplicabilidad, cobertura  # noqa: E402
from bot.consultas import Consultas  # noqa: E402
from bot.cuota import BACK, EXAM, Cuota  # noqa: E402
from bot.investigador import OPEN, Casos, limits  # noqa: E402
from bot.mecanico import Freno, Investigacion  # noqa: E402

KEPT = ('estado', 'accion', 'via', 'confianza', 'consultas', 'causa', 'objetivo', 'explicacion', 'condicion', 'pruebas', 'falto', 'quedan')


def never(service, now):
    """Todo lo que no ha investigado nadie, sea grave o no."""
    seen = {name for name, case in Casos().rows.items() if case.get('decision') or case.get('antes') or case.get('consultas')}
    found = {name: case for name, case in Casos().rows.items() if case['clase'] == 'cve' and case['estado'] in OPEN and name not in seen}
    with mock.patch.object(cobertura, 'QUEUED', 10 ** 9):
        found.update((case['firma'], case) for case in service.minor_flaws(now) if case['firma'] not in seen)
    return found


def kind(case, rows):
    """De qué clase es: la peor gravedad, de quién es el paquete y si va en una imagen."""
    mine = [rows[ct][key] for ct, key in case['claves'] if key in rows.get(ct, {})]
    worst = next((level for level in ('critica', 'alta', 'media', 'baja') if any(r['prioridad'] == level for r in mine)), 'desconocida')
    return worst, mine[0]['tipo'] if mine else '', 'equipo' if all(r['componente'] == 'Paquetes del CT' for r in mine) else 'imagen'


def draw(cases, rows, count, seed):
    """Al azar, pero sin que se los lleve todos la clase más numerosa: uno de cada clase, y vuelta a empezar."""
    dice, groups = random.Random(seed), {}
    for name in sorted(cases):
        groups.setdefault(kind(cases[name], rows), []).append(name)
    order = sorted(groups)
    dice.shuffle(order)
    for names in groups.values():
        dice.shuffle(names)
    out = []
    while len(out) < count and any(groups.values()):
        out += [groups[group].pop() for group in order if groups[group]]
    return out[:count]


def answer(service, case, model):
    """Se investiga como siempre, sin pistas de otros casos y sin apuntar nada."""
    limit = limits()
    told = dict(case, sitios=aplicabilidad.sites(case), explotados=sorted(service.exploited()))
    found = Investigacion(told, Consultas(service, case=told), model, Freno(limit['turnos'], limit['maximo'], limit['atascada']), [], lambda _: None).run()
    return dict({k: found.get(k) for k in KEPT}, citadas=[d['url'] for d in found.get('fuentes') or [] if d['citada']],
                aplica=[[r['cve'], r['ct'], r['dictamen'], r['nivel'], r['motivo']] for r in found.get('aplica') or []])


def mark(key, found):
    """(bien, por qué). Un «verificado» que contradice a la clave es un fallo aunque la acción valga."""
    if found.get('error'):
        return None, 'Sin contestar: ' + found['error']
    wrong = [row for row in found['aplica'] if row[3] == 'verificado' and key.get('cves', {}).get(row[0]) not in (None, '', row[2])]
    if wrong:
        return False, f"Da por verificado que {wrong[0][0]} {wrong[0][2]}, y no es así."
    if found['estado'] != 'decidida':
        return False, 'No llega a decidir.'
    return (True, 'Coincide.') if found['accion'] in key['acciones'] else (False, f"Decide «{found['accion']}» y valía: {', '.join(key['acciones'])}.")


def respond(service, cases, path):
    """Una a una y por detrás de todo lo demás. Lo ya contestado no se repite."""
    done = json.loads(path.read_text(encoding='utf-8')) if path.exists() else {}
    for case in cases:
        name = case['firma']
        while name not in done:
            if Cuota().may(EXAM, time.time()):
                time.sleep(300)
                continue
            began = time.time()
            try:
                done[name] = dict(answer(service, case, service.ask_ai), minutos=round((time.time() - began) / 60, 1))
            except Exception as exc:            # un caso que falla se apunta y se sigue
                if BACK.search(str(exc)):
                    time.sleep(300)
                    continue
                done[name] = dict(error=f'{type(exc).__name__}: {exc}'[-300:])
            path.write_text(json.dumps(done, ensure_ascii=False, indent=1), encoding='utf-8')
            print(name, done[name].get('accion') or done[name].get('error'), flush=True)


def main():
    order, *rest = sys.argv[1:]
    read = lambda name: json.loads(Path(name).read_text(encoding='utf-8'))
    if order == 'corregir':
        cases, keys, found = map(read, rest)
        marks = {case['firma']: mark(keys[case['firma']], found.get(case['firma'], dict(error='no se ha hecho'))) for case in cases}
        for name, (good, why) in marks.items():
            print({True: 'bien', False: 'mal ', None: '—   '}[good], name, '·', why)
        print(f"{sum(good is True for good, _ in marks.values())} de {sum(good is not None for good, _ in marks.values())} bien")
        return
    import aprobaciones
    import informe
    central = aprobaciones.load_central()
    service = informe.reader(aprobaciones.read_state(aprobaciones.STATE), central, central.Node(), None)
    if order == 'elegir':
        cases = never(service, time.time())
        print(json.dumps([cases[name] for name in draw(cases, service.books(), int(rest[0]), rest[1])], ensure_ascii=False, indent=1))
    else:
        respond(service, read(rest[0]), Path(rest[1]))


if __name__ == '__main__':
    main()
