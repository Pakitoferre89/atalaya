"""El cerebro de Atalaya: cómo se plantea un problema, qué se mira antes, qué se recuerda y cómo se cuenta.

Lee un JSON por la entrada y escribe otro. No importa nada de Atalaya, no toca nada y no puede: el núcleo lo
arranca como un usuario sin permisos, sin red y sin ver el nodo (bot/cerebro.py), y revisa lo que contesta.
Por eso es la única parte que Atalaya puede corregirse sola. Las reglas no están aquí.

    python3 -I pensar.py <función> < entrada.json
"""
import json
import re
import sys

METHOD = (
    'Trabaja así: 1) formula una hipótesis, 2) haz la consulta que mejor la confirme o la descarte, 3) no '
    'repitas consultas, 4) si una vía no sirve, apúntalo con «via» y estudia la siguiente. Distingue el síntoma de la '
    'causa: pregunta por qué ha pasado y por qué ahora. Mira si el fallo está en lo que se probaba o en cómo se probó. '
    'Que una distribución no haya publicado un parche no agota las alternativas: una versión con soporte, otra imagen '
    'base, quitar lo que no se usa o una mitigación oficial también cuentan.')
FLAWS = (
    'Con vulnerabilidades, además: a) empieza por «fuentes» de cada CVE y lee entera la respuesta de quien mantiene el paquete, sobre todo '
    'sus notas; b) saca qué tiene que darse para que afecte (librería, opción, versión, forma de uso) y compruébalo en cada equipo. «Afecta» es que ese programa, en esa versión y con esas condiciones, tiene el fallo; si es fácil de aprovechar o está muy '
    'expuesto cambia la prisa, no la respuesta, y se cuenta aparte; c) dilo '
    'con «aplicabilidad», CVE a CVE: lo que vale para uno no vale para los demás, aunque sean del mismo paquete; d) si las fuentes no coinciden, '
    'abre sus páginas hasta saber por qué, y manda quien compila lo que hay instalado; e) si una fuente no contesta, no supongas lo que diría; '
    'f) lo que sí afecta necesita salida: estudia las vías; lo que está demostrado que no, se documenta. Que lo llamen «menor» o «poco importante» '
    'no dice que no afecte.')
COMMON = {'sistema', 'paquetes', 'equipo', 'fallos', 'graves', 'propuesta', 'prueba', 'error', 'clon', 'contenedor'}


def plantear(data):
    """Cómo se trabaja y con qué se empieza."""
    parts = [f"Problema: {data['que']}", f"Equipo: {data['equipo'] or 'varios'}", f"Datos conocidos:\n{data['datos']}"]
    if data['vias']:
        parts.append('Vías posibles:\n' + '\n'.join(f'{way}: {text}' for way, text in data['vias'].items()))
    if data['pistas']:
        parts.append('Investigaciones anteriores parecidas. Son pistas, no pruebas: compruébalas.\n' + '\n'.join(data['pistas']))
    return dict(metodo=METHOD + (' ' + FLAWS if data.get('clase') == 'cve' else ''), apertura='\n\n'.join(parts))


def ordenar(data):
    """Primero lo más urgente. Lo que ya se ha mirado cede el paso a lo nuevo."""
    rows = sorted(data['casos'], key=lambda c: (-(c['urgencia'] - 25 * c['veces']), c['desde']))
    return [row['firma'] for row in rows]


def words(text):
    return {w for w in re.findall(r'[a-z0-9][a-z0-9.+_-]{3,}', str(text).lower()) if not w.isdigit()} - COMMON


def recordar(data):
    """Lo más parecido que se ha visto, lo verificado primero."""
    case, found = data['caso'], []
    mine = words(case['que'] + ' ' + case['datos'])
    for entry in data['entradas']:
        shared = len(mine & words(entry['problema'] + ' ' + entry['contexto']))
        if entry['firma'] == case['firma'] or entry['clase'] == case['clase'] and shared >= 2:
            found.append((entry['firma'] == case['firma'], entry['estado'] == 'verificada', shared, entry['firma']))
    return [name for *_, name in sorted(found, reverse=True)[:3]]


def contar(data):
    """Las líneas de una tarjeta: [etiqueta, texto]. El título, los botones y las cifras los pone el núcleo."""
    found, act = data['decision'], data['accion']
    if data['resuelta']:
        return [['Por qué ocurría', found['causa']], ['Qué se ha hecho', act['que']]]
    rows = [['Por qué ocurre', found['causa']]] if found['causa'] else []
    rows.append(['Qué he averiguado', found['explicacion']])
    if act['que'] and act['que'] != found['explicacion']:
        rows.append(['Volveré a intentarlo si' if act['estado'] == 'agotada' else 'Qué queda', act['que']])
    return rows


FUNCTIONS = dict(plantear=plantear, ordenar=ordenar, recordar=recordar, contar=contar)

if __name__ == '__main__':
    json.dump(FUNCTIONS[sys.argv[1]](json.loads(sys.stdin.buffer.read())), sys.stdout)
