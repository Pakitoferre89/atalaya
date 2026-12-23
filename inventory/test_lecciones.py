"""Las lecciones: lo que tuvo que arreglar una persona no se da por aprendido sin una prueba que lo demuestre."""
import ast
import json
import unittest
from pathlib import Path

here = Path(__file__).resolve().parent
import test_regresiones  # noqa: F401  (pone la ruta)
from bot import cuaderno
from bot.mecanico import GAPS

LESSONS = json.loads((here / 'lecciones.json').read_text(encoding='utf-8'))
FIELDS = {'fecha', 'que', 'falta', 'faltaba', 'mejora', 'prueba', 'casos', 'estado'}


def exists(name):
    """«examen: caso» o «fichero.Clase.prueba». Tiene que estar escrita de verdad."""
    if name.startswith('examen: '):
        import examen
        return name.removeprefix('examen: ') in examen.CASES
    file, _, rest = name.partition('.')
    path = here / f'{file}.py'
    if not path.is_file() or not file.startswith('test_') or '.' not in rest:
        return False
    owner, test = rest.split('.', 1)
    return any(isinstance(node, ast.ClassDef) and node.name == owner and any(isinstance(f, ast.FunctionDef) and f.name == test for f in node.body)
               for node in ast.parse(path.read_text(encoding='utf-8')).body)


def wrong(lesson):
    """Lo que le falta a una lección para poder estar como está."""
    if set(lesson) != FIELDS:
        return f'sobran o faltan datos: {set(lesson) ^ FIELDS}'
    if lesson['falta'] not in GAPS or not lesson['que'] or not lesson['faltaba']:
        return 'no dice qué pasó y qué faltaba'
    if lesson['estado'] not in ('pendiente', 'cerrada'):
        return 'el estado no existe'
    if lesson['estado'] == 'cerrada' and not (lesson['mejora'] and exists(lesson['prueba'])):
        return 'está cerrada sin la mejora o sin una prueba que exista'
    return ''


class Lecciones(unittest.TestCase):
    def test_every_lesson_says_what_was_missing_and_the_closed_ones_prove_it(self):
        self.assertTrue(LESSONS)
        self.assertEqual({row['que'][:60]: wrong(row) for row in LESSONS if wrong(row)}, {})

    def test_the_panel_and_the_count_read_the_real_file(self):
        self.assertEqual(cuaderno.lessons(), LESSONS)

    def test_a_lesson_cannot_be_closed_without_an_improvement_and_a_real_test(self):
        good = dict(LESSONS[0])
        self.assertEqual(wrong(good), '')
        for change in (dict(prueba=''), dict(prueba='test_lecciones.Lecciones.test_no_existe'), dict(prueba='examen: inventado'), dict(mejora=''), dict(faltaba=''), dict(falta='suerte'), dict(estado='bien')):
            self.assertTrue(wrong(dict(good, **change)), change)
        self.assertEqual(wrong(dict(good, estado='pendiente', mejora='', prueba='')), '')


if __name__ == '__main__':
    unittest.main()
