"""Lo que la IA puede mirar: solo lectura, sin claves y sin que lo que escribe llegue a una orden."""
import base64
import json
import re
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root))
from bot import consultas as c
from historial import redact
from test_fuentes import ID, reader

OPS = [dict(id='a1', inicio=1798000000, fin=1798000900, ct=112, tipo='prueba', resultado='sin probar',
            texto='una orden tardó más de 900 s', pasos=[['snapshot', 1798000001], ['clon', 1798000002]])]


class Node:
    def __init__(self):
        self.orders = []

    def host(self, *args):
        return 'cores: 2\nmemory: 2048\nnet0: name=eth0,ip=192.0.2.9/24\nrootfs: local-lvm:vm-112-disk-0,size=55G\ndescription: clave secreta\n'

    def run(self, ct, *args, **more):
        self.orders.append((ct, args))
        return 'web fallo en 192.0.2.7 de ana@example.com MYSQL_ROOT_PASSWORD=abc'


def bot(**more):
    return types.SimpleNamespace(**dict(dict(
        node=Node(), machines=lambda: [(100, 'archivos'), (112, 'tienda')], hub=None, state={}, waiting=lambda: [],
        policy=types.SimpleNamespace(journal=types.SimpleNamespace(operations=lambda ct=None: OPS), blocks=lambda: {})), **more))


class Queries(unittest.TestCase):
    def setUp(self):
        self.bot = bot()
        self.menu = c.Consultas(self.bot)
        self.enterContext(mock.patch.dict(c.DEPLOY, {'web': dict(ct=112, repo='casa/web')}, clear=True))

    def test_every_tool_has_its_query_and_its_fields(self):
        for one in c.TOOLS:
            code = getattr(c.Consultas, 'q_' + one['name']).__code__
            self.assertEqual(code.co_argcount - 1, len(one['input_schema']['required']), one['name'])

    def test_nothing_private_goes_out(self):
        text, good = self.menu.answer('registro', dict(equipo='tienda', contenedor='web-1'))
        self.assertTrue(good)
        for secret in ('192.0.2.7', 'ana@example.com', 'abc'):
            self.assertNotIn(secret, text)

    def test_the_machine_shows_its_resources_but_not_its_network(self):
        text, _ = self.menu.answer('equipo', dict(equipo='112'))
        self.assertIn('size=55G', text)
        self.assertNotIn('eth0', text)
        self.assertNotIn('secreta', text)

    def test_what_the_model_writes_never_becomes_part_of_an_order(self):
        for name, inputs in (('registro', dict(equipo='tienda', contenedor='x; rm -rf /')), ('paquete', dict(equipo='tienda', paquete='$(id)')),
                             ('servicio', dict(equipo='tienda', servicio='--all')), ('registro', dict(equipo='tienda', contenedor='../x'))):
            self.assertFalse(self.menu.answer(name, inputs)[1], name)
        self.assertEqual(self.bot.node.orders, [])
        self.menu.answer('paquete', dict(equipo='tienda', paquete='openssl'))
        order = self.bot.node.orders[0][1]
        self.assertEqual(order[-1], 'openssl')
        self.assertNotIn('openssl', order[2])

    def test_every_order_only_reads(self):
        source = (root / 'bot/consultas.py').read_text(encoding='utf-8')
        self.assertIsNone(re.search(r'\b(?:rm|mv|kill|restart|stop|start|tee|chmod|apt-get (?!-s )|docker (?:exec|run|compose|rm)|pct (?!config))\b(?=[^\n]*sh)', source))
        self.assertNotIn('node.write', source)
        for method in re.findall(r"hub\('(\w+)'", source):
            self.assertEqual(method, 'GET')

    def test_an_unknown_machine_or_query_says_what_there_is(self):
        text, good = self.menu.answer('equipo', dict(equipo='999'))
        self.assertFalse(good)
        self.assertIn('112 (tienda)', text)
        self.assertEqual(self.menu.answer('borrar', {})[1], False)

    def test_a_failure_is_told_not_raised(self):
        self.bot.node.run = mock.Mock(side_effect=RuntimeError('CT 112: sh falló'))
        self.assertEqual(self.menu.answer('contenedores', dict(equipo='112')), ('No se ha podido consultar: CT 112: sh falló', False))

    def test_an_intervention_step_by_step(self):
        text, _ = self.menu.answer('intervencion', dict(id='a1'))
        self.assertIn('clon', text)
        self.assertIn('tardó más de 900 s', text)
        self.assertIn('15 min', self.menu.answer('historial', dict(equipo='todos'))[0])

    def test_no_secret_file_of_a_project_can_be_read(self):
        asked = []

        def hub(method, path):
            asked.append(path)
            if 'trees' in path:
                return dict(tree=[dict(type='blob', path=p) for p in ('Dockerfile', '.env', 'src/a.py', 'config/passwords.json', 'server.key')])
            return dict(content=base64.b64encode(b'FROM node:20').decode())

        self.bot.hub = hub
        self.assertEqual(self.menu.answer('proyecto', dict(proyecto='web', ruta=''))[0], 'Dockerfile\nsrc/a.py')
        self.assertEqual(self.menu.answer('proyecto', dict(proyecto='web', ruta='Dockerfile'))[0], 'FROM node:20')
        for path in ('.env', 'a/.env.local', '../otro/x.py', 'config/passwords.json', 'server.key', '.git/config'):
            self.assertFalse(self.menu.answer('proyecto', dict(proyecto='web', ruta=path))[1], path)
        self.assertEqual(len(asked), 2)

    def outside(self, **case):
        self.read = reader()
        return c.Consultas(self.bot, self.read, case=case)

    def test_only_the_identifier_of_a_cve_goes_outside(self):
        site = dict(ct=112, componente='Paquetes del CT', tipo='debian', cves={ID: 'baja'}, paquetes=['openssh-server'])
        menu = self.outside(sitios=[site])
        text, good = menu.answer('fuentes', dict(id=ID))
        self.assertTrue(good)
        self.assertTrue(text.startswith('F1 · Debian (manda'))          # quien compila lo instalado, primero
        self.assertIn(f'https://security-tracker.debian.org/tracker/{ID}', text)
        self.assertTrue(all(ID in url for url in self.read.asked))
        self.assertFalse(menu.answer('fuentes', dict(id='https://example.com'))[1])

    def test_your_names_do_not_go_outside_but_public_programs_do(self):
        with mock.patch.dict(c.APPS, {'grafana': dict(repo='grafana/grafana')}, clear=True):
            names = c.own_names([(100, 'grafana'), (112, 'mitienda')])
        self.assertIn('mitienda', names)
        self.assertIn('casa/web', names)
        self.assertNotIn('grafana', names)
        menu = self.outside()
        for name, inputs in (('incidencias', dict(repositorio='casa/web', palabras='falla')), ('publicadas', dict(ecosistema='npm', paquete='casa')),
                             ('incidencias', dict(repositorio='a/b', palabras='en 192.0.2.7'))):
            self.assertFalse(menu.answer(name, inputs)[1], name)
        self.assertEqual(self.read.asked, [])

    def test_a_source_that_does_not_answer_is_not_a_no(self):
        menu = c.Consultas(self.bot, reader(broken=('https',)))
        text, good = menu.answer('fuentes', dict(id=ID))
        self.assertFalse(good)
        self.assertIn('NO HAN CONTESTADO', text)

    def test_checking_a_condition_in_a_machine(self):
        with mock.patch.object(c.fallos, 'read', lambda ct: dict(cobertura={'Paquetes del CT': dict(sistema='debian 13')})):
            text, good = self.menu.answer('comprobar', dict(equipo='tienda', condiciones='libc=musl; distribucion=debian'))
            self.assertTrue(good)
            self.assertIn('libc=musl: no se cumple (hay glibc)', text)
            self.assertIn('distribucion=debian: se cumple', text)
            self.assertIn('No entiendo', self.menu.answer('comprobar', dict(equipo='tienda', condiciones='rm -rf /'))[0])
            self.assertFalse(self.menu.answer('comprobar', dict(equipo='tienda/otro', condiciones='libc=musl'))[1])

    def test_it_can_read_the_code_of_atalaya_but_not_its_settings(self):
        text, good = self.menu.answer('atalaya', dict(texto='class Freno'))
        self.assertTrue(good)
        self.assertIn('bot/mecanico.py', text)
        self.assertNotIn('config.json', {p.name for p in self.menu.home.glob('bot/*.py')})


class Clean(unittest.TestCase):
    def test_passwords_with_a_longer_name_and_inside_addresses(self):
        for text, secret in (('MYSQL_ROOT_PASSWORD=hunter', 'hunter'), ('  DB_PASS: "hunter"', 'hunter'), ('mysql://web:hunter@db:3306/x', 'hunter'),
                             ('JWT_SECRET: hunter', 'hunter'), ('"client_secret": "hunter"', 'hunter'), ('X_API_KEY=hunter', 'hunter'),
                             ('PGPASSWORD=hunter psql', 'hunter')):
            self.assertNotIn(secret, redact(text), text)

    def test_what_is_not_a_secret_stays(self):
        for text in ('npm ci --no-audit falla en la línea 12', 'https://example.com/a/b', 'passed: 12', 'compass: 3', 'monkey: 2'):
            self.assertEqual(redact(text), text)


if __name__ == '__main__':
    unittest.main()
