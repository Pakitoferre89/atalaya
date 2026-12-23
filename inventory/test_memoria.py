"""La memoria de las investigaciones: distingue lo que se cree de lo que se ha demostrado."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root))
import simulador  # noqa: F401
from bot import memoria

NOW = 1798000000


def case(name='cve|web|npm', que='Fallos graves de lodash en web', **more):
    return dict(dict(firma=name, clase='cve', que=que, datos='tar 6.1 y lodash 4.17', circunstancias={'lodash': '4.17', 'node': '20'}, decision=dict(
        causa='Versión vieja', confianza='confirmada', accion='actualizar', objetivo='lodash', explicacion='Subir a 4.18', pruebas=['fallos web'],
        vias=[dict(via='paquete', estado='sirve', motivo='Hay 4.18'), dict(via='base', estado='descartada', motivo='x')])), **more)


class Memory(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.enterContext(mock.patch.dict(os.environ, ATALAYA_DATOS=folder.name))
        self.memory = memoria.Memoria()
        self.memory.learn(case(), NOW)

    def entry(self):
        return memoria.Memoria().entries['cve|web|npm']     # lo que queda en el disco

    def test_what_is_learnt_is_only_a_hypothesis(self):
        self.assertEqual((self.entry()['estado'], self.entry()['verificada']), ('hipotesis', 0))
        self.assertEqual([v['via'] for v in self.entry()['alternativas']], ['paquete'])

    def test_it_remembers_which_sources_helped_but_not_as_a_proof(self):
        fresh = case()
        fresh['decision']['fuentes'] = [dict(quien='Debian', url='https://www.debian.org/a', citada=True), dict(quien='X', url='https://x.org', citada=False)]
        self.memory.learn(fresh, NOW)
        self.assertEqual(self.entry()['fuentes'], [['Debian', 'https://www.debian.org/a']])
        self.assertIn('Lo decía: https://www.debian.org/a', self.memory.hints(case('cve|blog|npm', 'Fallos graves de lodash en blog'))[0])

    def test_only_a_proof_makes_it_verified(self):
        self.memory.result('cve|web|npm', True, 'El análisis ya no lo encuentra', NOW + 9)
        self.assertEqual((self.entry()['estado'], self.entry()['verificada']), ('verificada', NOW + 9))

    def test_a_failed_try_is_remembered_with_its_reason(self):
        self.memory.result('cve|web|npm', False, 'No construye', NOW)
        self.memory.learn(case(), NOW + 5)              # se investiga otra vez
        self.assertEqual(self.entry()['intentos'], [[NOW, False, 'No construye']])

    def test_when_the_circumstances_change_it_is_no_longer_valid(self):
        self.memory.result('cve|web|npm', True, 'ok', NOW)
        self.assertEqual(self.memory.review('cve|web|npm', {'lodash': '4.17', 'node': '20'}), [])
        self.assertEqual(self.memory.review('cve|web|npm', {'lodash': '4.17', 'node': None}), [])       # hoy no se sabe
        self.assertEqual(self.memory.review('cve|web|npm', {'lodash': '5.0', 'node': '20'}), ['lodash'])
        self.assertEqual(self.entry()['estado'], 'invalidada')

    def test_a_similar_problem_gets_it_as_a_clue_with_its_state(self):
        hint = self.memory.hints(case('cve|blog|npm', 'Fallos graves de lodash en blog'))
        self.assertIn('[Hipótesis]', hint[0])
        self.assertIn('actualizar lodash', hint[0])
        self.assertEqual(self.entry()['usos'], 1)

    def test_something_else_gets_nothing(self):
        self.assertEqual(self.memory.hints(case('x', 'No arranca samba', datos='smbd parado', clase='servicio')), [])

    def test_an_unreadable_file_starts_again(self):
        self.memory.path.write_text('{roto', encoding='utf-8')
        self.assertEqual(memoria.Memoria().entries, {})

    def test_it_does_not_grow_for_ever(self):
        for n in range(memoria.KEEP + 5):
            self.memory.entries[f'v{n}'] = dict(self.memory.entries['cve|web|npm'], hora=n)
        self.memory.save()
        self.assertEqual(len(memoria.Memoria().entries), memoria.KEEP)
        self.assertIn('cve|web|npm', memoria.Memoria().entries)


if __name__ == '__main__':
    unittest.main()
