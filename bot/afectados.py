"""La segunda perspectiva de los fallos: cuáles nos afectan de verdad, demostrado, y cuáles están por determinar.

Sale de la misma ficha que los demás números y no la cambia. El total es siempre el mismo que se ha detectado:
confirmados + no aplicables verificados + por determinar. Sin prueba, un fallo está por determinar.
"""
import json

from . import fallos
from .aplicabilidad import proven

YES, NO, OPEN = 'si', 'no', '?'
STATES = (YES, NO, OPEN)
LEVELS = ('critica', 'alta', 'media', 'baja', 'desconocida')
PIECE = 180_000                 # Loki no guarda líneas de más de 256 KB: lo que no quepa va en otra


def standing(rows):
    """Lo demostrado de un CVE en un sitio. Tanto el «sí» como el «no» exigen haberlo verificado en el equipo."""
    labels = [row.get('aplica') for row in rows]
    if not all(labels):
        return OPEN, False
    if any(label['nivel'] == 'contradictorio' for label in labels):
        return OPEN, True
    if any(proven(label) == 'afecta' for label in labels):
        return YES, False
    return (NO if all(proven(label) == 'no afecta' for label in labels) else OPEN), False


def census(book, attacked=()):
    """Una fila por CVE y componente, la unidad del panel de Seguridad."""
    groups = {}
    for row in book.values():
        if row['estado'] not in fallos.CLOSED:
            groups.setdefault((row['componente'], row['cve']), []).append(row)
    out = []
    for (part, cve), rows in groups.items():
        state, clash = standing(rows)
        worst = min(rows, key=lambda row: fallos.ORDER.get(row['prioridad'], 4))
        labels = [row['aplica'] for row in rows if row.get('aplica')]
        out.append(dict(componente=part, cve=cve, estado=state, contradice=clash, documentado=state == OPEN and any(label['nivel'] == 'documentado' for label in labels), prioridad=worst['prioridad'] if worst['prioridad'] in LEVELS else 'desconocida',
                        paquete=', '.join(sorted({row['paquete'] for row in rows})), arreglo=any(row['corregida'] != '—' for row in rows), kev=cve in attacked,
                        imagen=worst.get('imagen') or '', prueba=next(iter(labels), None)))
    return out


def tally(rows):
    """Las cifras de unas filas. Las tres primeras suman siempre el total."""
    yes, no, unsure = ([row for row in rows if row['estado'] == state] for state in STATES)
    return dict(total=len(rows), si=len(yes), no=len(no), pendientes=len(unsure), si_arreglo=sum(r['arreglo'] for r in yes), si_sin=sum(not r['arreglo'] for r in yes),
                si_kev=sum(r['kev'] for r in yes), kev_pendientes=sum(r['kev'] for r in unsure), contradicen=sum(r['contradice'] for r in unsure),
                documentados=sum(r['documentado'] for r in unsure))


def told(count):
    """Lo mismo, en una frase para Telegram."""
    if not count['total']:
        return ''
    flaws = lambda n: f'{n:,}'.replace(',', '.')
    known = [f"{flaws(count['documentados'])} con documentación, falta comprobar en el equipo" if count['documentados'] else '',
             f"{count['contradicen']} con pruebas que se contradicen" if count['contradicen'] else '']
    return (f"Comprobado con fuentes oficiales: {flaws(count['si'])} nos {'afecta' if count['si'] == 1 else 'afectan'}, {flaws(count['no'])} no, "
            f"y {flaws(count['pendientes'])} por determinar" + (f" ({'; '.join(filter(None, known))})" if any(known) else '') + '.')


def sheet(books, names, projects, attacked=()):
    """Lo que dibuja el panel, junto por paquete para que quepa todo. {totales, equipos, partes, pruebas, grupos}."""
    machines, parts, proofs, groups, every = [], [], {}, {}, []
    for ct, book in books.items():
        rows = census(book, attacked)
        every += rows
        here = {}
        machines.append([ct, names(ct), projects.get(ct, '')])
        for row in rows:
            if row['componente'] not in here:
                here[row['componente']] = len(parts)
                parts.append([len(machines) - 1, row['componente'], row['imagen']])
            seen = row['prueba']
            proof = -1
            if seen:
                text = json.dumps([seen['dictamen'], seen['nivel'], seen['motivo'][:300], seen['cita'][:400], seen['fuente'], seen['quien'], seen['consultado'],
                                   [[c['que'], c['hallado'], c['cumple']] for c in seen['condiciones']]], ensure_ascii=False)
                proof = proofs.setdefault(text, len(proofs))
            key = (here[row['componente']], row['paquete'][:300], STATES.index(row['estado']), LEVELS.index(row['prioridad']), int(row['arreglo']), int(row['kev']), int(row['contradice']), proof)
            groups.setdefault(key, []).append(row['cve'].removeprefix('CVE-'))
    return dict(totales=tally(every), equipos=machines, partes=parts, pruebas=[json.loads(text) for text in proofs],
                grupos=[[*key, sorted(cves)] for key, cves in sorted(groups.items(), key=lambda pair: (pair[0][2], -pair[0][5], pair[0][3], -pair[0][4], -pair[0][6]))])


def pieces(part, most=PIECE):
    """La hoja en líneas que Loki acepta. Cada una dice cuántas son: si falta alguna, se nota.
    Cada línea lleva las pruebas de sus grupos, numeradas desde cero."""
    size = lambda value: len(json.dumps(value, ensure_ascii=False).encode()) + 2
    head = {k: v for k, v in part.items() if k not in ('grupos', 'pruebas')}
    out = [dict(pruebas=[], grupos=[])]
    used, here = min(size(head), most // 2), {}              # la primera carga además con los nombres
    for group in part['grupos']:
        proof = group[7]
        fresh = proof >= 0 and proof not in here
        long = size(group) + (size(part['pruebas'][proof]) if fresh else 0)
        if out[-1]['grupos'] and used + long > most:
            out.append(dict(pruebas=[], grupos=[]))
            used, here, fresh = 0, {}, proof >= 0
            long = size(group) + (size(part['pruebas'][proof]) if fresh else 0)
        if fresh:
            here[proof] = len(out[-1]['pruebas'])
            out[-1]['pruebas'].append(part['pruebas'][proof])
        out[-1]['grupos'].append([*group[:7], here.get(proof, -1), *group[8:]])
        used += long
    return [dict(head if not n else {}, trozo=n, trozos=len(out), **piece) for n, piece in enumerate(out)]
