"""Cuánto ha resuelto la IA por sí misma. Cada investigación de los últimos 30 días cae en un solo grupo.

«Correcta» exige una comprobación ajena a la IA: que un análisis posterior ya no encuentre el fallo o que la misma
prueba salga bien después. Mientras no la haya, está sin contrastar. Lo que rompe el proveedor no cuenta ni a favor ni
en contra, y ver antes una solución (en la memoria o en lo que hizo una persona) no es resolverlo sola.
"""
KINDS = {'sola': 'Correctas por sí misma', 'pistas': 'Correctas con pistas del historial', 'persona': 'Correctas tras una intervención tuya',
         'incorrecta': 'Incorrectas', 'incompleta': 'Incompletas', 'error': 'Error de infraestructura o del proveedor', 'sin_contrastar': 'Sin contrastar todavía'}
CHECKED = ('sola', 'pistas', 'persona', 'incorrecta')
PEOPLE = ('boton', 'consola')
DAY, MONTH = 86400, 30 * 86400


def helped_by_hand(name, case, operations, lessons):
    """¿Pulsó o arregló algo una persona mientras el caso estaba abierto?"""
    return any(name in row.get('casos', ()) for row in lessons) or any(
        op.get('quien') in PEOPLE and op.get('ct') in case.get('cts', ()) and case['desde'] <= op.get('fin', 0) <= case['fin'] + DAY
        and op.get('resultado') == 'hecho' for op in operations)


def kind(name, case, operations, lessons, memory, actions):
    """El grupo de un caso; «no_afecta» si se ha demostrado eso, o vacío si no hay nada que medir."""
    if case['estado'] == 'aplazada':
        return 'error' if case.get('fallos_ia') else ''
    found = case.get('decision')
    if not found:
        return ''
    if case['estado'] == 'resuelta':
        help_ = case.get('ayuda') or {}
        return 'persona' if helped_by_hand(name, case, operations, lessons) else 'pistas' if help_.get('pistas') or help_.get('vio') else 'sola'
    if case['estado'] not in ('decidida', 'estancada'):
        return ''
    if memory.get(name, {}).get('estado') == 'fallida' or actions.get(name, {}).get('estado') == 'fallo':
        return 'incorrecta'
    if case['estado'] == 'estancada' or found.get('quedan'):
        return 'incompleta'
    return 'no_afecta' if found['accion'] == 'documentar' else 'sin_contrastar'


def measure(cases, operations, lessons, memory, actions, now):
    count = dict.fromkeys([*KINDS, 'no_afecta'], 0)
    for name, case in cases.items():
        if now - case.get('fin', 0) <= MONTH or case['estado'] == 'aplazada':
            group = kind(name, case, operations, lessons, memory, actions)
            if group:
                count[group] += 1
    return dict({name: count[name] for name in KINDS}, no_afectan=count['no_afecta'], contrastadas=sum(count[name] for name in CHECKED))


def by_hand(op, name):
    """¿Es algo que hizo una persona con lo mismo que trata este caso?"""
    words = [word for word in str(name).split('|')[1:] if len(word) > 3 and word not in ('equipos', 'sistema', 'menor')]
    return op.get('quien') in PEOPLE and any(word in str(op) for word in words)
