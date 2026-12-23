"""Las propuestas del agente: cuáles entran solas, cuáles esperan al botón y qué se comprueba antes."""
import datetime
import json
import unittest
from unittest import mock

import test_aprobaciones as base
from test_aprobaciones import NOW, app, central, comun

DAY = 86400
MANIFEST = [dict(filename='package.json', status='modified', patch='@@\n-  "x": "1"\n+  "x": "2"'),
            dict(filename='package-lock.json', status='modified')]
PIN = '@@ -3 +3 @@\n   ib-gateway:\n-    image: x/y:1.2.3\n+    image: x/y:1.2.4'


class Hub(base.Hub):
    def __init__(self, node, **more):
        super().__init__(node, **more)
        self.files, self.closed, self.said, self.owner = list(MANIFEST), [], [], 'usuario/tienda'

    def pull(self):
        found = super().pull()
        found['head']['repo'] = {'full_name': self.owner}
        return found

    def __call__(self, method, path, body=None):
        if '/files' in path:
            return self.files
        if method == 'PATCH':
            self.closed.append(body)
            self.state = 'closed'
            return {}
        if method == 'POST' and '/comments' in path:
            self.said.append(body['body'])
            return {}
        return super().__call__(method, path, body)


class Box(base.FakeBox):
    """Mientras se prueba, el clon tiene ya la imagen nueva."""
    log = ''

    def probe(self, ct, plan, note=None):
        return dict(super().probe(ct, plan, note), log=self.log)


class Integration(base.DeployBase):
    def setUp(self):
        super().setUp()
        self.hub = self.service.hub = Hub(self.node)
        self.box = self.service.box = Box()
        self.found = dict(fuera=[], claves=[], siguen=[], nuevos=[], ciegas=[])
        self.service.examine = lambda ct, clone, parts: self.found
        for switch in (mock.patch.dict(app.CFG, sandbox=dict(activo=True, automatico=True)),
                       mock.patch.dict(central.CFG, no_parchear=[])):
            switch.start()
            self.addCleanup(switch.stop)

    def offers(self):
        return list(self.state.get('offers', {}).values())

    def look(self, now=NOW):
        self.service.projects(now)
        return next((o for o in self.offers() if o.get('pull')), None)

    def alone(self):
        """¿Quedaría programada para entrar sola?"""
        self.state.clear()
        self.bot.calls.clear()
        offer = self.look()
        self.assertIsNotNone(offer)
        return 'at' in offer


class Stopped(Integration):
    """Una prueba que se paró porque molestaba se repite sola más tarde. Ni se da por fallida ni se olvida una semana."""
    def setUp(self):
        super().setUp()
        self.bother, probe = True, self.box.probe
        self.box.probe = lambda ct, plan, note=None: dict(ok=False, tested=False, parada=True, minutes=1, notes=['Se ha parado']) if self.bother else probe(ct, plan, note)
        self.tries = lambda: len([o for o in self.service.policy.journal.operations() if o.get('tipo') == 'prueba'])

    def look(self, now=NOW):
        self.service.clock = lambda: now
        return super().look(now)

    def test_it_waits_and_tries_again_without_a_card(self):
        self.assertIsNone(self.look())
        self.assertIsNone(self.look(NOW + 600))
        self.assertEqual((self.tries(), self.bot.texts()), (1, []))
        self.bother = False
        self.assertIn('at', self.look(NOW + 7 * 3600))
        self.assertEqual(self.state.get('paradas'), {})

    def test_the_third_time_it_says_it_could_not_be_tried(self):
        for turn in range(3):
            offer = self.look(NOW + turn * 7 * 3600)
        self.assertEqual(self.tries(), 3)
        self.assertNotIn('at', offer)
        self.assertIn('Sin probar', self.bot.texts()[-1])


class Alone(Integration):
    def test_new_versions_that_pass_are_scheduled_and_can_be_stopped(self):
        offer = self.look()
        self.assertEqual(datetime.datetime.fromtimestamp(offer['at']).strftime('%H:%M'), '04:30')
        self.assertEqual((offer['pull'], offer['sha'], offer['main']), (7, 'f00', 'aaa1111'))
        card = self.bot.texts()[-1]
        self.assertIn('Se aplicará sola', card)
        self.assertIn('Probado en un clon', card)
        self.assertNotIn('mercado cerrado', card)
        self.assertEqual([b.split(':')[0] for b in self.bot.buttons()], ['a', 'x'])
        self.assertIn('/pull/7', str(self.bot.calls[-1]))

    def test_at_its_hour_it_merges_the_tried_commit_and_deploys_it(self):
        self.service.run_due(self.look()['at'] + 60)
        self.assertEqual(self.hub.merged, ['f00'])
        self.assertEqual(self.node.head, 'bbb2222')
        self.assertIn('snapshot', self.node.kinds())
        self.assertIn('🟢', self.bot.results())
        self.assertEqual([o for o in self.offers() if o.get('pull')], [])

    def test_what_is_tried_is_the_merge_and_from_scratch(self):
        self.look()
        ct, plan = self.box.asked[0]
        self.assertIn('git checkout -q aaa1111', plan['online'][0])
        self.assertIn('merge -q --no-edit f00', plan['online'][0])
        self.assertIn('build --pull --no-cache', ' '.join(plan['online']))
        self.assertEqual(len(self.box.asked), 1)

    def test_every_proposal_is_tried_not_only_the_risky_ones(self):
        self.hub.title = 'Imagen al día'
        self.look()
        self.assertEqual(len(self.box.asked), 1)

    def test_all_the_kinds_that_only_change_versions(self):
        for kind in ('dependencias', 'mayores', 'paquete', 'imagen'):
            self.hub.ref = f'agente/{kind}-1'
            self.assertTrue(self.alone(), kind)

    def test_every_file_with_versions_counts(self):
        for name in ('requirements.txt', 'front/Dockerfile', 'web/package-lock.json', 'back/Dockerfile.prod'):
            self.hub.files = [dict(filename=name, status='modified', patch='@@\n-a\n+b')]
            self.assertTrue(self.alone(), name)
        self.hub.files = [dict(filename='docker-compose.yml', status='modified', patch=PIN)]
        self.assertTrue(self.alone())


class ByHand(Integration):
    """Lo que nunca puede entrar solo."""

    def test_what_the_model_wrote(self):
        for ref in ('agente/arreglo-1', 'agente/receta-1', 'agente/otra-1'):
            self.hub.ref = ref
            self.assertFalse(self.alone(), ref)
            self.assertIn('Espera tu botón', self.bot.texts()[-1])
        self.hub.ref = 'agente/dependencias-1'
        self.hub.body += '\n**La IA ha cambiado código, revísalo:** a.ts'
        self.assertFalse(self.alone())

    def test_any_file_that_is_not_a_list_of_versions(self):
        for name, status in (('src/a.ts', 'modified'), ('Dockerfile.sh', 'modified'), ('scripts/start.sh', 'modified'),
                             ('Dockerfile', 'added'), ('package.json', 'removed'), ('.github/workflows/x.yml', 'modified')):
            self.hub.files = MANIFEST + [dict(filename=name, status=status, patch='@@\n+x')]
            self.assertFalse(self.alone(), name)
        self.hub.files = MANIFEST * 50           # GitHub corta la lista en cien
        self.assertFalse(self.alone())
        self.hub.files = []
        self.assertFalse(self.alone())

    def test_a_database_or_anything_else_in_compose(self):
        for patch in (PIN + '\n+    privileged: true', '@@\n-    image: mysql:8.0\n+    image: mysql:8.4',
                      '@@\n-    image: postgres:16\n+    image: postgres:17', '@@\n+      - /:/host', None):
            self.hub.files = [dict(filename='docker-compose.yml', status='modified', patch=patch)]
            self.assertFalse(self.alone(), patch)

    def test_when_the_owner_says_so(self):
        with mock.patch.dict(app.DEPLOY['tienda'], boton=True):
            self.assertFalse(self.alone())

    def test_code_of_the_owner_that_would_come_along(self):
        self.node.remote = 'ccc3333'
        self.assertFalse(self.alone())
        self.assertIn('sin desplegar', self.bot.texts()[-1])

    def test_when_it_leaves_more_flaws_or_nobody_knows(self):
        self.found['nuevos'] = [dict(componente='tienda-app-1', paquete='x', cve='CVE-7', prioridad='alta')]
        self.assertFalse(self.alone())
        self.assertIn('CVE-7', self.bot.texts()[-1])
        self.found = None
        self.assertFalse(self.alone())

    def test_what_the_trial_removed_is_told_and_will_be_demanded(self):
        self.found.update(fuera=[dict(componente='tienda-app-1', paquete='x', cve='CVE-7', prioridad='alta')],
                          claves=['tienda-app-1|x|CVE-7'])
        self.assertEqual(self.look()['esperado'], ['tienda-app-1|x|CVE-7'])
        self.assertIn('Quita 1 alto', self.bot.texts()[-1])

    def test_without_a_trial(self):
        self.box.result['tested'] = False
        self.assertFalse(self.alone())
        self.service.box = None
        self.assertFalse(self.alone())

    def test_a_branch_with_that_name_from_someone_else_is_not_even_offered(self):
        self.hub.owner = 'ajeno/tienda'
        self.assertIsNone(self.look())
        self.assertEqual(self.box.asked, [])


class Changes(Integration):
    """Entre la prueba y la hora puede cambiar todo."""

    def test_another_commit_in_the_proposal_is_tried_again(self):
        at = self.look()['at'] + 60
        self.hub.sha = 'e11'
        self.service.run_due(at)
        self.assertEqual((self.hub.merged, self.node.kinds()), ([], []))
        self.assertEqual(self.offers(), [])
        self.service.projects(at + 600)
        self.assertEqual(len(self.box.asked), 2)

    def test_new_code_in_the_branch_is_tried_again_without_waiting(self):
        self.look()
        self.node.head = self.node.remote = 'ccc3333'       # lo has desplegado tú
        self.assertEqual(self.look(NOW + 600)['main'], 'ccc3333')
        self.assertEqual(len(self.box.asked), 2)

    def test_closed_by_hand_it_does_not_go_in(self):
        at = self.look()['at'] + 60
        self.hub.state = 'closed'
        self.service.run_due(at)
        self.assertEqual(self.hub.merged, [])

    def test_if_github_does_not_answer_it_waits(self):
        at = self.look()['at'] + 60
        self.service.hub = mock.Mock(side_effect=OSError('sin red'))
        self.service.run_due(at)
        self.assertEqual(self.node.kinds(), [])
        self.assertEqual(len(self.offers()), 1)

    def test_something_that_slipped_in_while_merging_is_not_deployed(self):
        at = self.look()['at'] + 60
        self.node.parents = 'bbb2222 ddd4444 f00\n'
        self.service.run_due(at)
        self.assertEqual(self.node.head, 'aaa1111')
        self.assertEqual(self.node.kinds()[-1], 'borrar snapshot')      # se integra con la vuelta atrás ya hecha
        self.assertIn('no se ha tocado', self.bot.results().lower())


class Gateway(Integration):
    """La imagen fijada de un equipo con mercado: al reiniciarse puede pedir confirmación en el móvil."""

    def setUp(self):
        super().setUp()
        self.hub.ref, self.hub.files = 'agente/etiqueta-1', [dict(filename='docker-compose.yml', status='modified', patch=PIN)]
        self.friday = NOW + (4 - datetime.datetime.fromtimestamp(NOW).weekday()) % 7 * DAY

    def test_it_is_tried_on_friday_for_saturday(self):
        for back in (1, 2, 3):
            self.assertIsNone(self.look(self.friday - back * DAY))
        self.assertEqual(self.box.asked, [])
        offer = self.look(self.friday)
        self.assertEqual(datetime.datetime.fromtimestamp(offer['at']).weekday(), 5)
        self.assertEqual(offer['kind'], 'etiqueta')

    def test_a_saturday_that_could_not_be_waits_for_the_next(self):
        offer = self.look(self.friday)
        self.service.run_due(offer['at'] + 10 * 3600)
        moved = datetime.datetime.fromtimestamp(self.offers()[0]['at'])
        self.assertEqual(moved.weekday(), 5)
        self.assertGreater(moved.timestamp(), self.friday + 2 * DAY)

    def test_without_a_market_any_day_is_good(self):
        with mock.patch.dict(app.DEPLOY, tienda={**app.DEPLOY['tienda'], 'market': False}):
            self.assertIn('at', self.look(self.friday - 2 * DAY))

    def test_it_goes_before_the_code_of_that_day(self):
        waiting = dict(a=dict(kind='desplegar', target='tienda'), b=dict(kind='etiqueta', target='tienda'))
        self.assertEqual([i for i, _ in self.service.in_order(waiting)], ['b', 'a'])


class Lanes(Integration):
    """La base de datos y la imagen fijada van por su cuenta: no hacen esperar al resto."""

    def test_the_database_waits_for_its_button_and_the_rest_goes_on(self):
        plain, other = self.hub.pull, dict(ref='agente/base-1', sha='abc', repo={'full_name': 'usuario/tienda'})
        files = [dict(filename='docker-compose.yml', status='modified', patch='@@\n-    image: mysql:8.0\n+    image: mysql:8.4')]
        call = Hub.__call__

        def hub(method, path, body=None):
            if 'state=all' in path:
                return [dict(plain(), number=8, head=other, title='Versión de la base de datos'), plain()]
            return files if '/pulls/8/files' in path else call(self.hub, method, path, body)
        self.service.hub, self.service.changed_rows = hub, lambda *args: ([], 2, 9)
        self.look()
        found = {o['kind']: o for o in self.offers()}
        self.assertEqual(sorted(found), ['base', 'desplegar'])
        self.assertNotIn('at', found['base'])
        self.assertIn('at', found['desplegar'])
        self.assertEqual((found['base']['pull'], found['desplegar']['pull']), (8, 7))


class DatabaseVersion(Integration):
    """MySQL a otra versión: con botón, filas comparadas en el clon y vuelta por snapshot."""

    def setUp(self):
        super().setUp()
        self.hub.ref, self.hub.files = 'agente/base-1', [dict(
            filename='docker-compose.yml', status='modified', patch='@@\n-    image: mysql:8.0\n+    image: mysql:8.4')]
        self.rows = {102: 'club.socios\t120\nclub.reservas\t900\n', 999: 'club.socios\t120\nclub.reservas\t900\n'}
        self.names, plain = '', self.node.run

        def run(ct, *args, **options):
            if 'git diff --name-only' in args[-1]:
                return self.names
            if '.Config.Cmd' in args[-1]:
                return '/tienda-db-1 ["mysqld"]\n'
            if 'count(*) from `' in args[-1]:
                return self.rows[ct]
            if 'information_schema' in args[-1]:
                return '2\n'
            if 'git diff -U0' in args[-1]:
                return '-    image: mysql:8.0\n+    image: mysql:8.4\n'
            return plain(ct, *args, **options)
        self.node.run = run

    def test_the_card_says_what_was_compared_and_what_going_back_costs(self):
        offer = self.look()
        self.assertEqual((offer['kind'], 'at' in offer), ('base', False))
        self.assertIn('2 tablas y 1.020 filas, iguales', self.bot.texts()[-1])
        self.assertIn('restaurar el snapshot', self.bot.texts()[-1])

    def test_it_does_not_depend_on_the_application_being_built(self):
        """Solo cambia la imagen de otro: si la receta de la aplicación falla, no es culpa suya."""
        self.look()
        plan = self.box.asked[-1][1]
        self.assertNotIn('docker compose build', ' '.join(map(str, plan['online'])))
        self.assertIn('--policy missing', ' '.join(map(str, plan['online'])))
        self.names = 'docker-compose.yml\n'
        self.accept(self.bot.buttons()[0])
        self.assertIn('🟢', self.bot.results())
        self.assertNotIn('docker compose build', ' '.join(self.node.orders()))

    def test_with_anything_else_in_it_the_application_is_built(self):
        self.hub.files = self.hub.files + list(MANIFEST)
        self.look()
        self.assertIn('docker compose build', ' '.join(map(str, self.box.asked[-1][1]['online'])))
        self.names = 'docker-compose.yml\npackage.json\n'
        self.accept(self.bot.buttons()[0])
        self.assertIn('docker compose build', ' '.join(self.node.orders()))

    def test_code_waiting_in_github_would_come_along_so_it_is_built(self):
        with mock.patch.object(self.service, 'heads', lambda spec: ('aaa', 'bbb')), \
                mock.patch.object(self.service, 'git', lambda *args, **more: 'otro cambio'):
            self.look()
        self.assertIn('docker compose build', ' '.join(map(str, self.box.asked[-1][1]['online'])))

    def test_a_row_missing_in_the_clone_is_a_failure(self):
        self.rows[999] = self.rows[999].replace('900', '899')
        self.assertIsNone(self.look())
        self.assertIn('club.reservas', self.bot.texts()[-1])

    def test_rows_that_cannot_be_counted_are_a_failure_too(self):
        self.rows[999] = ''
        self.assertIsNone(self.look())

    def test_if_it_goes_wrong_the_whole_machine_goes_back(self):
        self.look()
        self.node.state_of_app = 'restarting '
        self.accept(self.bot.buttons()[0])
        self.assertIn('rollback', self.node.kinds())
        self.assertNotIn('docker tag', ' '.join(self.node.orders()))
        self.assertIn('Ha vuelto a como estaba', self.bot.results())

    def test_when_it_goes_well_every_container_of_the_project_is_started(self):
        self.look()
        self.accept(self.bot.buttons()[0])
        self.assertIn('🟢', self.bot.results())
        self.assertTrue(any(o.endswith('docker compose up -d') for o in self.node.orders()))
        self.assertIn('--policy missing', ' '.join(self.node.orders()))
        self.assertNotIn('rollback', self.node.kinds())


class Recipe(Integration):
    def test_when_the_corrected_recipe_fails_the_first_one_is_closed_too(self):
        """Si no, la primera volvería a probarse cada noche."""
        plain, call, gone = self.hub.pull, Hub.__call__, []
        corrected = dict(ref='agente/receta-1', sha='abc', repo={'full_name': 'usuario/tienda'})
        self.hub.ref = 'agente/imagen-1'

        def hub(method, path, body=None):
            if method == 'PATCH':
                gone.append(path.rsplit('/', 1)[-1])
            if 'state=all' in path:
                return [dict(plain(), number=8, head=corrected), plain()]
            return call(self.hub, method, path, body)
        self.service.hub = hub
        self.box.result = dict(ok=False, tested=True, notes=['no construye'], minutes=1)
        self.look()
        self.assertEqual(sorted(gone), ['7', '8'])


class Failing(Integration):
    def setUp(self):
        super().setUp()
        self.box.result = dict(ok=False, tested=True, notes=['no construye'], minutes=5)
        self.box.log = 'npm error code EINTEGRITY\nTOKEN=abcdef0123456789abcdef'
        self.hub.files = [dict(filename='Dockerfile', status='modified', patch='@@\n-a\n+b')]
        self.answer, self.sent = dict(estado='pr', url='https://github.com/usuario/tienda/pull/8'), []
        plain, eligible = self.node.run, self.node.eligible
        self.node.eligible = lambda: eligible() + [(111, comun.AGENTS)]

        def run(ct, *args, **options):
            if 'corregir' in args:
                self.sent.append((args[-2:], options['input']))
                return json.dumps(self.answer) + '\n'
            return plain(ct, *args, **options)
        self.node.run = run

    def test_the_agent_gets_the_whole_error_to_correct_the_recipe(self):
        self.look()
        self.assertEqual(self.sent[0][0], ('usuario/tienda', '7'))
        self.assertIn('EINTEGRITY', self.sent[0][1])
        self.assertNotIn('abcdef0123456789abcdef', self.sent[0][1])
        self.assertEqual((self.hub.closed, self.offers()), ([], []))
        self.assertIn('otra receta', self.bot.texts()[-1])

    def test_two_tries_and_then_it_is_closed_and_told(self):
        for sha in ('aa1', 'aa2', 'aa3'):
            self.hub.sha = sha
            self.look()
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(self.hub.closed, [{'state': 'closed'}])
        self.assertIn('no construye', self.bot.texts()[-1])
        self.assertEqual(len(self.hub.said), 1)

    def test_if_the_agent_has_no_idea_it_is_closed_so_the_rest_can_go_on(self):
        self.answer = dict(estado='nada', motivo='No está en el Dockerfile.')
        self.look()
        self.assertEqual(self.hub.closed, [{'state': 'closed'}])

    def test_a_proposal_without_a_recipe_is_not_sent_to_it(self):
        self.hub.files = list(MANIFEST)
        self.look()
        self.assertEqual(self.sent, [])
        self.assertEqual(self.hub.closed, [{'state': 'closed'}])

    def test_what_the_owner_opened_is_never_closed(self):
        self.hub.ref = 'mejora'
        self.look()
        self.assertEqual((self.hub.closed, self.sent), ([], []))


if __name__ == '__main__':
    unittest.main()
