"""Cada fallo grave tiene quien lo quite, y lo que se atasca se dice una vez."""
import json
import unittest
from unittest import mock

from test_limpieza import finding
from test_regresiones import DAY, Escenario, app, central

from bot import comun, rutas

MONDAY = 1798441200         # lunes 28/12/2026 por la mañana


class Rutas(Escenario):
    def setUp(self):
        super().setUp()
        for known in (app.DEPLOY, app.APPS):        # lo que se descubra no pasa a la siguiente prueba
            patcher = mock.patch.dict(known)
            patcher.start()
            self.addCleanup(patcher.stop)
        for ct in self.house.cts:
            self.put(ct)

    def put(self, ct, *findings):
        self.house.cts[ct]['files'][central.FINDINGS] = json.dumps(list(findings))

    def assign(self, now=None):
        self.bot.assign(now or self.house.now)
        return self.state['routes']

    def said(self, word):
        return [text for text in self.house.texts() if word in text]


class Reparto(Rutas):
    PLACE = dict(spare={'libxml2'}, patched=True, rest='nadie', containers={'tienda-app-1': 'agente', 'tienda-db-1': 'imagen'})

    def route(self, *args, place=(), **more):
        return self.bot.route(finding(*args, **more), dict(self.PLACE, **dict(place)))

    def test_each_kind_has_someone(self):
        for expected, args, more in (
                ('parches', ('curl', 'alta', '2'), {}), ('sobra', ('libxml2 (+1)',), {}), ('espera', ('perl',), {}),
                ('agente', ('zlib', 'alta', '2'), dict(source='Trivy / tienda-app-1')),
                ('imagen', ('zlib', 'alta', '2'), dict(source='Trivy / tienda-db-1')),
                ('espera', ('zlib', 'alta'), dict(source='Trivy / tienda-app-1')),
                ('nadie', ('zlib', 'alta', '2'), dict(source='Trivy / otro')),
                ('nadie', ('tar', 'alta', '2'), dict(source='Trivy / Programas a mano')),
                ('nadie', ('curl', 'alta', '2'), dict(place=dict(patched=False))),
                ('app', ('tar', 'alta', '2'), dict(source='Trivy / Programas a mano', place=dict(rest='app')))):
            self.assertEqual(self.route(*args, **more), expected, (args, more))

    def test_every_route_has_a_name_and_a_reason(self):
        self.assertEqual(set(rutas.WHY) | {'espera'}, set(rutas.ROUTES))

    def test_nothing_is_lost_in_the_count(self):
        self.put(112, finding('curl', 'alta', '2'), finding('perl'), finding('perl', 'media'))
        self.put(102, finding('zlib', 'critica', '2', source='Trivy / tienda-app-1'),
                 finding('stdlib', 'alta', '2', source='Trivy / tienda-db-1'))
        self.assertEqual(self.assign()['totals'], dict(parches=[0, 1], espera=[1, 0], agente=[1, 0], imagen=[0, 1]))

    def test_pending_says_who_removes_each(self):
        self.put(112, finding('curl', 'alta', '2'), finding('perl'))
        self.assign()
        text = self.bot.awaiting(self.house.now)
        self.assertIn('1 alto: los parches de las 04:00', text)
        self.assertIn('1 crítico: esperan a que se publique la corrección', text)


class Atascos(Rutas):
    def test_after_a_week_it_says_so_once_and_why(self):
        self.put(112, finding('curl', 'alta', '2'))
        start = self.house.now
        for day in range(12):
            self.house.now = start + day * DAY
            self.assign()
        (text,) = self.said('no avanzan')
        self.assertIn('archivos', text)
        self.assertIn('Se instalan de noche', text)

    def test_what_nobody_has_fixed_yet_is_not_stuck(self):
        self.put(112, finding('perl'))
        self.assign()
        self.house.now += 20 * DAY
        self.assign()
        self.assertEqual(self.said('no avanzan'), [])

    def test_an_unread_machine_does_not_start_again_from_zero(self):
        self.put(112, finding('curl', 'alta', '2'))
        self.assign()
        self.house.now += 4 * DAY
        self.house.cts[112]['files'][central.FINDINGS] = 'roto'
        self.assertEqual(self.assign()['unread'], ['archivos'])
        self.put(112, finding('curl', 'alta', '2'))
        self.house.now += 4 * DAY
        self.assign()
        self.assertEqual(len(self.said('no avanzan')), 1)

    def test_what_is_already_scheduled_is_not_stuck_and_a_failed_trial_is_the_reason(self):
        self.put(112, finding('curl', 'alta', '2'))
        self.assign()
        self.house.now += 8 * DAY
        self.state['offers'] = {'a': dict(kind='sobra', target='112', text='', made=self.house.now, at=self.house.now + 60)}
        self.assign()
        self.assertEqual(self.said('no avanzan'), [])
        self.state['offers'] = {}
        self.bot.refuse('sobra', '112', 'tarjeta', dict(ok=False, tested=True, notes=['no arranca samba'], minutes=1))
        self.assign()
        self.assertIn('no arranca samba', self.said('no avanzan')[0])


class Balance(Rutas):
    def test_on_mondays_it_compares_with_the_week_before(self):
        self.put(112, finding('curl', 'alta', '2'), finding('perl'), finding('vim', cve='CVE-2'))
        self.assign(MONDAY)
        self.assertEqual(self.said('balance'), [])          # todavía no hay con qué comparar
        self.put(112, finding('perl'))
        self.assign(MONDAY + 3 * DAY)
        self.assertEqual(self.said('balance'), [])
        self.assign(MONDAY + 7 * DAY)
        self.assign(MONDAY + 7 * DAY + 6 * 3600)
        (text,) = self.said('balance')
        self.assertIn('Quedan 1 crítico: 2 menos que hace una semana (2 críticos y 1 alto)', text)


class NpmDelAgente(Escenario):
    def test_the_npm_of_the_agents_is_watched_like_any_program(self):
        with mock.patch.object(rutas, 'AGENTS', 'archivos'), mock.patch.dict(rutas.APPS):
            self.bot.discover(self.house.now)
            self.assertNotIn('npm-agente', rutas.APPS)
            self.house.cts[112]['files']['/usr/local/bin/npm'] = 'x'
            self.bot.discover(self.house.now)
            self.bot.discover(self.house.now)
            self.assertEqual(rutas.APPS['npm-agente']['ct'], 112)
        self.assertEqual(self.text().count('npm de los agentes'), 1)

    def test_its_version_is_read_from_the_npm_registry(self):
        with mock.patch.dict(rutas.APPS, {'npm-agente': dict(rutas.CATALOG['npm-agente'], ct=112)}), \
                mock.patch('urllib.request.urlopen') as web:
            web.return_value.__enter__.return_value.read.return_value = b'{"version": "12.2.3"}'
            self.assertEqual(comun.github('npm-agente'), '12.2.3')
            self.assertIn('registry.npmjs.org/npm/latest', web.call_args[0][0].full_url)


class Descubrir(Rutas):
    def setUp(self):
        super().setUp()
        self.compose, self.remote, self.script = {'db': dict(image='x')}, '', ''
        self.projects = {112: 'foto|/opt/foto|foto/app:latest\n'}
        plain = central.Node.run

        def run(node, ct, *args, **more):
            if '/usr/bin/update' in args[-1]:
                return self.script if ct == 112 else ''
            if 'compose.project.working_dir' in args[-1]:
                return self.projects.get(ct, '')
            if 'compose config' in args[-1]:
                return json.dumps(dict(services=self.compose))
            if 'git remote' in args[-1]:
                return self.remote
            return plain(node, ct, *args, **more)
        patcher = mock.patch.object(central.Node, 'run', run)
        patcher.start()
        self.addCleanup(patcher.stop)

    def look(self):
        self.bot.discover(self.house.now)

    def test_a_third_party_application_is_watched_from_then_on(self):
        self.look()
        self.look()
        self.assertEqual(len(self.said('foto')), 1)
        self.assertEqual((app.DEPLOY['foto']['ct'], app.DEPLOY['foto']['folder']), (112, '/opt/foto'))
        del app.DEPLOY['foto']
        self.start()                        # tras reiniciar se acuerda
        self.assertIn('foto', app.DEPLOY)

    def test_a_project_of_yours_is_asked_once_and_never_touched(self):
        self.compose, self.remote = {'app': dict(build='.')}, 'git@github.com:usuario/foto.git\n'
        self.look()
        self.house.now += 20 * DAY
        self.look()
        self.assertEqual(len(self.said('usuario/foto')), 1)
        self.assertNotIn('foto', app.DEPLOY)

    def test_what_is_already_declared_is_not_new(self):
        folder = app.DEPLOY['tienda']['folder']
        self.projects = {102: f'tienda|{folder}|tienda-app\n', 100: 'adguard|/opt/adguard|adguard\n'}
        self.look()
        self.assertEqual(self.said('🆕'), [])

    def test_a_program_it_knows_how_to_update_enters_alone(self):
        self.projects = {}
        app.APPS.pop('vaultwarden', None)
        self.script = 'export UPDATE_SCRIPT_NAME="vaultwarden"\n'
        self.look()
        self.assertEqual(app.APPS['vaultwarden']['ct'], 112)
        self.assertEqual(len(self.said('Vaultwarden')), 1)


if __name__ == '__main__':
    unittest.main()
