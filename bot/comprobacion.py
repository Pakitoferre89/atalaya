"""Comprueba un cambio fallo a fallo, con la misma vara en el clon y en el equipo de verdad.

En el clon se analiza la pieza que cambia y se juzga como si ya fuera la real: qué fallos quita, cuáles
deja y cuáles trae. Lo que promete se guarda y, después de aplicarlo, se exige en el equipo real.
"""
import copy
import sys

import politicas

from . import fallos

SERIOUS = fallos.ORDER['alta']


def rank(row):
    return fallos.ORDER.get(row['prioridad'], len(fallos.ORDER))


def named(rows, most=4):
    names = list(dict.fromkeys(row['cve'] for row in rows))
    return ', '.join(names[:most]) + (f' y {len(names) - most} más' if len(names) > most else '')


def compared(ct, found, parts, rescan):
    """Cómo quedarían las fichas de esas piezas. No escribe nada. None si no hay con qué comparar."""
    before = fallos.read(ct)
    if not before or found.at - before['hora'] > fallos.OLD:
        return None
    book = {name: copy.deepcopy(record) for name, record in fallos.records(ct).items()
            if record['componente'] in parts and record['estado'] not in fallos.CLOSED}
    known = {(record['componente'], record['cve']) for record in book.values()}
    book = fallos.compare(book, before, found, rescan).values()
    here = {(r['componente'], r['cve']) for r in book if r['estado'] not in fallos.CLOSED}
    return dict(
        fuera=fallos.once(r for r in book if r['estado'] in fallos.SOLVED and (r['componente'], r['cve']) not in here),
        claves=[fallos.key(r) for r in book if r['estado'] in fallos.SOLVED and (r['componente'], r['cve']) not in here],
        siguen=fallos.once(r for r in book if r['estado'] not in fallos.CLOSED and (r['componente'], r['cve']) in known),
        nuevos=fallos.once(r for r in book if r.get('por_cambio') and (r['componente'], r['cve']) not in known),
        ciegas=sorted(part for part in parts if found.blind(part, False)
                      or any(r['componente'] == part and r['estado'] == 'sin_analizar' for r in book)))


def objection(result, wanted=(), exploited=()):
    """Por qué el cambio no puede entrar solo, o '' si cumple."""
    if result is None:
        return 'No he podido comprobar sus fallos uno a uno.'
    if result['ciegas']:
        return f"No se ha podido analizar cómo queda {', '.join(result['ciegas'])[:150]}."
    targets = {(name.split('|')[0], name.split('|')[2]) for name in wanted}
    left = [r for r in result['siguen'] if (r['componente'], r['cve']) in targets]
    if left:
        return f'No quita lo que tenía que quitar: {named(left)}.'
    burning = [r for r in result['nuevos'] if r['cve'] in exploited]
    if burning:
        return f'Trae un fallo que se está explotando: {named(burning)}.'
    limit = min(map(rank, result['fuera']), default=SERIOUS)
    worse = [r for r in result['nuevos'] if rank(r) <= limit]
    return f'Trae fallos tan graves como los que quita, o más: {named(worse)}.' if worse else ''


def promised(result):
    """Lo que habrá que ver desaparecer también en el equipo de verdad."""
    return result['claves'] if result else []


def unkept(ct, wanted):
    """De lo prometido, lo que el último análisis del equipo no da por resuelto."""
    book = fallos.records(ct)
    here = {(r['componente'], r['cve']): r for r in book.values() if r['estado'] not in fallos.CLOSED}
    return fallos.once(here[ident] for ident in ((name.split('|')[0], name.split('|')[2]) for name in wanted) if ident in here)


class Comprobacion:
    def examine(self, ct, clone, parts):
        """Analiza en el clon las piezas que cambian y las compara con lo que hay en el equipo. None si no se puede."""
        found, seen = fallos.Analisis(ct, self.clock()), {}
        try:
            if self.central.SYSTEM in parts:
                files = {path: self.node.read(clone, path) for path in self.central.SYSTEM_FILES}
                found.add(self.central.SYSTEM, '', self.node.scan_system(clone, {k: v for k, v in files.items() if v is not None}))
            for container, image, size in self.node.containers(clone):
                if container in parts:
                    if image not in seen:
                        seen[image] = self.node.scan_image(clone, image, size)
                    found.add(container, image, seen[image])
            found.scanner = self.node.scanner()
            return compared(ct, found, parts, lambda name, raw: self.node.rescan(raw)) if parts else None
        except politicas.ERRORS as exc:
            print(f'clon del CT {ct} sin comprobar: {type(exc).__name__}: {str(exc)[-150:]}', file=sys.stderr, flush=True)
            return None

    def why_not(self, result):
        """Lo que impide que entre solo."""
        try:
            exploited = self.node.intelligence()[0].kev() or ()
        except (AttributeError, *politicas.ERRORS):
            exploited = ()
        return objection(result, exploited=exploited)
