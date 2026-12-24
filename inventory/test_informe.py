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
        row = dict(estado='pendiente', componente='web', cve='CVE-1', paquete='zlib', prioridad='alta', corregida='—')
        told = lambda **label: informe.verdict(afectados.census({'a': dict(row, aplica=label or None)})[0])
        self.assertEqual(told(dictamen='afecta', nivel='documentado'), 'Con documentación, falta comprobarlo')
        self.assertEqual(told(dictamen='afecta', nivel='verificado'), 'Nos afecta')
        self.assertEqual(told(), 'Por determinar')

    def test_findings_and_unique_flaws_are_told_apart(self):
        rows = [dict(cve='CVE-1'), dict(cve='CVE-1'), dict(cve='CVE-2')]
        self.assertEqual(informe.count(rows), (3, 2))

    def test_the_same_figure_as_the_panel(self):
        """Un CVE en tres paquetes de la misma imagen es un hallazgo, no tres: 24/12, salían 18.803 y eran 8.848."""
        book = self.bot.books()
        ct, rows = next((ct, rows) for ct, rows in book.items() if any(r['estado'] not in fallos.CLOSED for r in rows.values()))
        one = next(r for r in rows.values() if r['estado'] not in fallos.CLOSED)
        rows['otro'] = dict(one, paquete='otro-del-mismo-fuente')
        self.swap(type(self.bot), 'books', lambda *_: book)
        panel = [afectados.tally(afectados.census(rows))['total'] for rows in book.values()]
        self.assertIn(f'**{sum(panel)} hallazgos', self.text())
        self.assertEqual(self.bot.machine(int(ct)) in self.text(), True)
        self.assertGreater(sum(panel), 0)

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
        twin = informe.reader(state, self.bot.central, self.bot.node, None, 'clave')
        self.assertEqual(twin.token, 'clave')       # sin ella no se leen los repositorios privados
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

    def test_one_that_cannot_be_read_does_not_hide_the_rest(self):
        from types import SimpleNamespace
        from unittest import mock
        def heads(spec):
            if spec['ct'] == 105:
                raise RuntimeError('CT 105: sin acceso')
            return 'a', 'a'
        bot = SimpleNamespace(hub=lambda *_: [dict(number=8, title='Otra', head=dict(ref='otra/cosa', repo=None))], heads=heads, state={})
        with mock.patch.dict('bot.comun.DEPLOY', {'tienda': dict(ct=105, repo='u/tienda'), 'club': dict(ct=106, repo='u/club')}, clear=True):
            text = informe.proposals(bot)
        self.assertIn('No se ha podido leer: CT 105: sin acceso', text)
        self.assertIn('8 · Otra', text)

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
