"""El informe solo lee, y cuenta lo mismo que los paneles."""
import copy
import unittest

from test_fallos import scan  # noqa: F401  (pone la carpeta del proyecto en el camino)
from test_vigencia import Base

import informe
from bot import afectados, fallos
from bot.investigador import Casos


class Informe(Base):
    def setUp(self):
        super().setUp()
        self.swap(type(self.bot), 'heads', lambda *_: ('a1', 'a1'))

    def text(self):
        return '\n\n'.join(informe.report(self.bot, self.house.now))

    def test_it_reads_everything_and_writes_nothing(self):
        self.ready()
        self.bot.policy.blocks()
        folder = Casos().path.parent
        state, files, sent = copy.deepcopy(self.state), {p: p.read_bytes() for p in folder.rglob('*') if p.is_file()}, len(self.house.messages)
        text = self.text()
        self.assertEqual((self.state, len(self.house.messages)), (state, sent))
        self.assertEqual({p: p.read_bytes() for p in folder.rglob('*') if p.is_file()}, files)
        for part in ('## Vulnerabilidades', '## Cobertura', '## Autonomía', '## Investigaciones terminadas', '## Propuestas abiertas', '### Solo la probaría en un clon (1)'):
            self.assertIn(part, text)

    def test_documented_is_not_proven(self):
        self.assertEqual(informe.verdict(dict(aplica=dict(dictamen='afecta', nivel='documentado'))), 'Con documentación, falta comprobarlo')
        self.assertEqual(informe.verdict(dict(aplica=dict(dictamen='afecta', nivel='verificado'))), 'Nos afecta')
        self.assertEqual(informe.verdict({}), 'Por determinar')

    def test_findings_and_unique_flaws_are_told_apart(self):
        rows = [dict(cve='CVE-1'), dict(cve='CVE-1'), dict(cve='CVE-2')]
        self.assertEqual(informe.count(rows), (3, 2))

    def test_the_same_figure_as_the_panel(self):
        books = self.bot.books()
        mine = sum(r['estado'] not in fallos.CLOSED for book in books.values() for r in book.values())
        self.assertIn(f'**{mine} hallazgos', self.text())
        self.assertGreater(mine, 0)
        self.assertTrue(afectados)

    def test_github_is_only_read(self):
        asked = []
        hub = informe.readable(lambda method, path: asked.append((method, path)) or [])
        hub('GET', '/x')
        with self.assertRaises(RuntimeError):
            hub('PUT', '/x')
        self.assertEqual(asked, [('GET', '/x')])
        self.assertIsNone(informe.readable(None))

    def test_the_copy_cannot_touch_the_real_state(self):
        state = dict(self.state)
        twin = informe.reader(state, self.bot.central, self.bot.node, None)
        twin.state['seen'].clear()
        twin.save()
        self.assertIn('sobra-112', state['seen'])
        with self.assertRaises(RuntimeError):
            twin.post('sendMessage', {})


class Abiertas(unittest.TestCase):
    """Qué se dice de cada propuesta."""
    def told(self, offer=None, held='', ref='agente/imagen-1', market=False):
        from types import SimpleNamespace
        from unittest import mock
        pull = dict(number=7, title='Imagen al día', head=dict(ref=ref, repo=dict(full_name='usuario/tienda')))
        bot = SimpleNamespace(hub=lambda _, path: [] if 'files' in path else [pull], heads=lambda _: ('a', 'a'), state=dict(offers={'1': offer} if offer else {}), held=lambda *_: held)
        with mock.patch.dict('bot.comun.DEPLOY', {'tienda': dict(ct=105, repo='usuario/tienda', market=market)}, clear=True):
            return informe.proposals(bot)

    def test_each_one_says_what_will_happen(self):
        ready = dict(kind='desplegar', target='tienda', pull=7)
        self.assertIn('entra sola el', self.told(dict(ready, at=1798095600)))
        self.assertIn('espera tu botón', self.told(ready))
        self.assertIn('| Sí |', self.told(ready))
        self.assertIn('Cambia la base', self.told(held='Cambia la base de datos.'))
        self.assertIn('sábado', self.told(ref='agente/etiqueta-1', market=True))
        self.assertIn('no se toca', self.told(ref='otra/cosa'))


if __name__ == '__main__':
    unittest.main()
