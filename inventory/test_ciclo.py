"""El camino entero de una propuesta: de la prueba al equipo, los cortes a mitad y las vueltas atrás."""
import concurrent.futures
import json
import unittest
import urllib.error
from unittest import mock

import test_integracion as base          # primero: pone la carpeta del proyecto en el camino
import historial
from simulador import Corte
from test_aprobaciones import NOW, app
from test_noche import FOUR, Noche

DAY = 86400


class Hub(base.Hub):
    """Recuerda el orden de lo que pasa en GitHub y en el equipo, y sabe negarse."""
    refuses, made, cut, undoing = None, (), False, None

    def list(self, found):
        return found + [self.undoing] if self.undoing and isinstance(found, list) else found

    def __call__(self, method, path, body=None):
        if method == 'PUT':
            self.node.log.append(('integrar', path))
            if self.refuses:
                raise urllib.error.HTTPError(path, self.refuses, 'no', {}, None)
            found = super().__call__(method, path, body)
            if self.cut:
                self.cut = False
                raise Corte
            return found
        if '/git/' in path or method == 'POST' and path.endswith('/pulls'):
            self.made = (*self.made, (method, path, body))
            if path.endswith('/pulls'):
                self.undoing = dict(self.pull(), number=8, state='open', merged=False, merged_at=None, title=body['title'], body=body['body'],
                                    head=dict(ref=body['head'], sha='c0ffee1', repo=dict(full_name=self.owner)))
            return dict(sha='c0ffee1', tree=dict(sha='7ree'), html_url='https://github.com/usuario/tienda/pull/8', number=8)
        if method == 'GET' and self.undoing and path.endswith('/pulls/8'):
            return self.undoing
        found = super().__call__(method, path, body)
        return self.list(found) if '/pulls?' in path else found


class Ciclo(base.Integration):
    def setUp(self):
        super().setUp()
        self.hub = self.service.hub = Hub(self.node)
        self.service.clock = lambda: self.now
        self.box.sweep = lambda: None
        self.now, run = NOW, self.node.run

        def answer(ct, *args, **more):
            command = args[-1]
            if 'git rev-list' in command and '..' in command:           # lo que GitHub lleva por delante
                have, published = command.rpartition(' ')[2].split('..')
                return '' if have == published else self.ahead
            if 'image inspect' in command and '.Id' in command:
                return 'sha256:vieja\n'
            if 'rev-parse HEAD' in command and 'fetch' not in command:
                return self.node.head + '\n'
            return run(ct, *args, **more)
        self.node.run, self.ahead = answer, 'bbb2222\nf00\n'

    def apply(self, offer=None):
        offer = offer or self.look()
        self.now = offer['at'] + 60
        self.service.run_due(self.now)

    def operation(self, kind='desplegar'):
        return [op for op in historial.Journal().operations() if op['tipo'] == kind][-1]

    def steps(self):
        return [step for step, _ in self.operation()['pasos']]

    def fails(self):
        """El despliegue falla y vuelve la versión anterior: GitHub se queda por delante."""
        self.node.broken = 'up -d'
        broken, run = self.node, self.node.run

        def once(ct, *args, **more):
            if 'up -d' in args[-1] and self.node.head != 'aaa1111':
                broken.log.append(('orden', ct, args[-1]))
                raise RuntimeError('salió con error')
            return run(ct, *args, **more)
        self.node.broken, self.node.run = None, once
        self.apply()
        self.node.run = run


class Orden(Ciclo):
    def test_it_is_merged_only_with_the_copy_and_the_snapshot_done(self):
        self.apply()
        kinds = self.node.kinds()
        self.assertLess(kinds.index('snapshot'), kinds.index('integrar'))
        self.assertEqual(self.hub.merged, ['f00'])
        self.assertLess(self.steps().index('integrar'), self.steps().index('cambio'))
        self.assertEqual(self.operation()['integra'], dict(proyecto='tienda', pull=7, sha='f00', main='aaa1111'))
        self.assertEqual(self.operation()['resultado'], 'hecho')

    def test_without_snapshot_nothing_is_merged(self):
        self.node.snapshot = mock.Mock(side_effect=RuntimeError('sin sitio'))
        self.apply()
        self.assertEqual((self.hub.merged, self.node.head), ([], 'aaa1111'))
        self.assertEqual(self.operation()['resultado'], 'sin cambios')

    def test_what_changes_while_copying_is_not_merged(self):
        offer, snapshot = self.look(), self.node.snapshot

        def meanwhile(ct, name):
            snapshot(ct, name)
            self.hub.sha = 'otro'
        self.node.snapshot = meanwhile
        self.apply(offer)
        self.assertEqual((self.hub.merged, self.node.head), ([], 'aaa1111'))
        self.assertIn('borrar snapshot', self.node.kinds())
        self.assertIn('ha cambiado', self.bot.results())

    def test_if_github_refuses_it_says_so_and_nothing_is_touched(self):
        for code, why in ((409, 'ha cambiado'), (405, 'no deja integrarla')):
            with self.subTest(code=code):
                self.setUp()
                self.hub.refuses = code
                self.apply()
                self.assertEqual((self.node.head, self.operation()['resultado']), ('aaa1111', 'sin cambios'))
                self.assertIn(why, self.bot.results())
                self.doCleanups()

    def test_merged_by_hand_meanwhile_is_not_merged_twice(self):
        offer = self.look()
        self.service.moved_on = lambda offer: False
        self.hub.state, self.node.remote = 'merged', 'bbb2222'
        self.apply(offer)
        self.assertNotIn('integrar', self.node.kinds())
        self.assertEqual(self.node.head, 'bbb2222')


class Cortes(Ciclo):
    def cut_after_merging(self):
        self.hub.cut = True
        with self.assertRaises(Corte):
            self.apply()
        self.assertEqual((self.hub.merged, self.node.head), (['f00'], 'aaa1111'))

    def back(self, after=120):
        self.now += after
        self.service.order, self.service.giving = dict(who='boton'), None       # el servicio arranca de cero
        self.service.recover(self.now)
        self.service.run_due(self.now)

    def test_cut_between_merging_and_deploying_it_goes_on_once(self):
        self.cut_after_merging()
        self.back()
        self.assertEqual((self.hub.merged, self.node.head), (['f00'], 'bbb2222'))
        self.assertEqual(self.operation()['resultado'], 'hecho')
        self.assertEqual([op.get('tipo') for op in historial.Journal().open()], [])

    def test_a_second_cut_waits_for_the_button(self):
        self.cut_after_merging()
        with mock.patch.object(self.service, 'copied', side_effect=Corte), self.assertRaises(Corte):
            self.back()
        self.bot.calls.clear()
        self.back()
        self.service.projects(self.now)
        self.assertEqual((self.hub.merged, self.node.head), (['f00'], 'aaa1111'))
        self.assertIn('se cortó', self.bot.texts()[-1])
        self.assertTrue(self.bot.buttons()[0].startswith('a:'))

    def test_with_an_old_trial_or_more_code_it_waits_for_the_button(self):
        for why in ('vieja', 'otro código'):
            with self.subTest(why=why):
                self.setUp()
                self.cut_after_merging()
                if why == 'otro código':
                    self.node.remote, self.node.parents = 'ccc3333', 'ccc3333 bbb2222 abc\n'
                self.back(8 * DAY if why == 'vieja' else 120)
                self.service.projects(self.now)
                self.assertEqual(self.node.head, 'aaa1111')
                self.assertTrue([o for o in self.offers() if o['kind'] == 'desplegar' and 'at' not in o])
                self.doCleanups()

    def test_cut_before_merging_nothing_enters(self):
        with mock.patch.object(self.node, 'snapshot', side_effect=Corte), self.assertRaises(Corte):
            self.apply()
        self.back()
        self.assertEqual((self.hub.merged, self.node.head), ([], 'aaa1111'))


class Divergencia(Ciclo):
    def test_a_failed_deploy_is_remembered_with_its_reason(self):
        self.fails()
        self.assertEqual(self.node.head, 'aaa1111')
        spec = app.DEPLOY['tienda']
        gone = self.service.diverged('tienda', spec, 'aaa1111', 'bbb2222')
        self.assertEqual((gone['codigo'], gone['hasta'], gone['pull']), ('aaa1111', 'bbb2222', 7))
        self.assertIn('salió con error', gone['porque'])
        self.service.projects(self.now + 60)
        card = next(t for t in reversed(self.bot.texts()) if 'por delante' in t)
        for part in ('se desplegó', 'se deshizo', 'salió con error', 'No se vuelve a desplegar sola', 'aaa1111'):
            self.assertIn(part, card)

    def test_one_that_does_not_build_is_the_same(self):
        offer, run = self.look(), self.node.run

        def once(ct, *args, **more):
            if 'compose build' in args[-1]:
                raise RuntimeError('salió con error')
            return run(ct, *args, **more)
        self.node.run = once
        self.apply(offer)
        self.assertEqual((self.hub.merged, self.node.head), (['f00'], 'aaa1111'))
        self.assertIn('No compila', self.service.diverged('tienda', app.DEPLOY['tienda'], 'aaa1111', 'bbb2222')['porque'])

    def test_the_panel_gets_it(self):
        self.fails()
        self.service.projects(self.now + 60)
        row, = self.service.ahead_rows()
        self.assertEqual((row['app'], row['codigo'], row['pull']), ('tienda', 'aaa1111', 7))
        self.assertNotIn('ct', row)

    def test_undone_with_the_button_is_the_same(self):
        self.apply()
        self.service.settled_back(self.operation(), [])
        self.node.head = 'aaa1111'
        gone = self.service.diverged('tienda', app.DEPLOY['tienda'], 'aaa1111', 'bbb2222')
        self.assertIn('Volver atrás', gone['porque'])

    def test_nothing_is_said_when_it_was_solved(self):
        self.fails()
        self.ahead = ''                                 # el código en marcha ya lo lleva
        self.assertIsNone(self.service.diverged('tienda', app.DEPLOY['tienda'], 'ddd', 'ddd'))
        self.assertIsNone(self.service.diverged('tienda', app.DEPLOY['tienda'], 'ddd', 'eee'))

    def test_it_never_goes_back_in_alone_not_even_inside_another(self):
        self.fails()
        for hour in range(1, 24 * 9, 6):
            self.service.projects(self.now + hour * 3600)
            self.service.run_due(self.now + hour * 3600)
        self.assertEqual(self.node.head, 'aaa1111')
        self.assertFalse([o for o in self.offers() if 'at' in o])
        self.hub.merged, self.hub.state, self.hub.sha, self.hub.ref = [], 'open', 'f11', 'agente/dependencias-2'
        self.service.projects(self.now + 10 * DAY)
        mine = [o for o in self.offers() if o.get('pull')]
        self.assertTrue(mine)
        self.assertNotIn('at', mine[0])
        self.assertIn('se deshizo', self.bot.texts()[-1])

    def test_a_pull_request_that_undoes_it_is_prepared_once(self):
        self.fails()
        self.service.projects(self.now + 60)
        self.service.projects(self.now + 7200)
        ways = [(method, path.rsplit('/', 1)[-1]) for method, path, _ in self.hub.made]
        self.assertEqual(ways, [('GET', 'aaa1111'), ('POST', 'commits'), ('POST', 'refs'), ('POST', 'pulls')])
        commit, ref, pull = (body for method, _, body in self.hub.made if method == 'POST')
        self.assertEqual((commit['tree'], commit['parents']), ('7ree', ['bbb2222']))
        self.assertEqual(ref['ref'], 'refs/heads/agente/revertir-bbb2222')
        self.assertIn('se deshizo', pull['body'])
        self.assertEqual([m for m, *_ in self.hub.made if m in ('PATCH', 'DELETE')], [])      # nunca se fuerza

    def test_if_github_refuses_it_is_told_all_the_same(self):
        self.fails()
        call = type(self.hub).__call__

        def refuse(hub, method, path, body=None):
            if '/git/' in path:
                raise urllib.error.HTTPError(path, 403, 'no', {}, None)
            return call(hub, method, path, body)
        with mock.patch.object(Hub, '__call__', refuse):
            self.service.projects(self.now + 60)
        self.assertTrue(any('por delante' in t for t in self.bot.texts()))

    def test_rebuilding_what_runs_is_not_putting_what_github_has(self):
        self.fails()
        self.service.deploy(dict(kind='reconstruir', target='tienda', made=self.now, text='x', pin='si'), self.now + 60)
        kept = self.operation('reconstruir')
        self.assertEqual({kept[k]['hasta'] for k in ('despliegue', 'vuelta') if k in kept}, {'aaa1111'})

    def test_with_more_code_on_top_it_is_not_prepared(self):
        self.fails()
        self.node.remote, self.ahead = 'ccc3333', 'ccc3333\nbbb2222\nf00\n'
        self.service.projects(self.now + 60)
        self.assertEqual(self.hub.made, ())

    def test_the_one_that_undoes_it_waits_for_the_button(self):
        pull = dict(self.hub.pull(), head=dict(ref='agente/revertir-bbb2222', sha='c0ffee1', repo={}))
        self.assertIn('deshace', self.service.held(app.DEPLOY['tienda'], pull, self.hub.files, False))


class Tarjetas(Ciclo):
    def keys(self):
        return next(b['reply_markup']['inline_keyboard'] for m, b in reversed(self.bot.calls) if b.get('reply_markup'))

    def test_alone_it_offers_to_hurry_or_stop_it(self):
        self.look()
        names = [b['text'] for row in self.keys() for b in row]
        self.assertEqual(names, ['Aplicar ahora', 'No aplicar', 'Ver PR'])
        self.assertIn('No tienes que hacer nada', self.bot.texts()[-1])

    def test_with_permission_it_can_be_turned_down(self):
        self.hub.ref = 'agente/arreglo-1'
        offer = self.look()
        self.assertEqual([b['text'] for row in self.keys() for b in row], ['Integrar y desplegar', 'Rechazar', 'Ver PR'])
        self.assertIn('Si no pulsas nada, no se hará', self.bot.texts()[-1])
        self.press(next(b['callback_data'] for row in self.keys() for b in row if b['text'] == 'Rechazar'), self.now + 60)
        self.assertEqual(self.hub.closed, [{'state': 'closed'}])
        self.assertIn('rechazad', self.hub.said[0].lower())
        self.assertNotIn(offer, self.offers())
        self.assertEqual(tuple(self.operation('propuesta')[k] for k in ('ct', 'quien', 'resultado')), (102, 'boton', 'rechazada'))

    def test_silence_authorises_nothing(self):
        self.hub.ref = 'agente/arreglo-1'
        self.look()
        for hour in range(1, 24 * 9, 5):
            self.service.projects(self.now + hour * 3600)
            self.service.run_due(self.now + hour * 3600)
        self.assertEqual((self.hub.merged, self.node.head), ([], 'aaa1111'))

    def test_if_github_does_not_answer_the_card_stays(self):
        self.hub.ref = 'agente/arreglo-1'
        self.look()
        key = self.keys()[0][1]['callback_data']
        self.service.hub = mock.Mock(side_effect=OSError('sin red'))
        self.press(key, self.now + 60)
        self.assertEqual(len([o for o in self.offers() if o.get('pull')]), 1)


class Escenarios(Ciclo):
    """Lo que puede pasarle a una propuesta mientras espera."""
    def test_changed_after_the_trial_it_is_tried_again(self):
        offer = self.look()
        self.hub.sha = 'f01'
        self.apply(offer)
        self.assertEqual(self.hub.merged, [])
        self.service.projects(self.now)
        self.assertEqual((len(self.box.asked), next(o for o in self.offers() if o.get('pull'))['sha']), (2, 'f01'))

    def test_after_a_week_waiting_it_is_tried_again(self):
        self.look()
        self.now += 7 * DAY + 60
        self.service.scan(self.now)
        self.service.projects(self.now)
        self.assertEqual(len(self.box.asked), 2)

    def test_no_longer_needed_or_in_conflict_it_is_closed_saying_why(self):
        for answer, why in (('0 igual igual\n', 'ya está'), ('1 x igual\n', 'Choca')):
            with self.subTest(why=why):
                self.setUp()
                run = self.node.run
                self.node.run = lambda ct, *args, **more: answer if 'merge-tree' in args[-1] else run(ct, *args, **more)
                self.look()
                self.assertEqual(self.hub.closed, [{'state': 'closed'}])
                self.assertIn(why, self.hub.said[0])
                self.doCleanups()


class CorteEnCadaPaso(Noche):
    """La casa simulada entera: se corta la luz en cada orden del despliegue, y todo tiene que quedar explicado."""
    def night(self, cut=0, how='corte'):
        house, seen = self.house, []
        for ct in (100, 112, 113, 114):
            house.cts[ct].inside.update(pending=[])
        self.act(self.service_look)
        self.assertTrue([o for o in self.state['offers'].values() if o.get('pull') and 'at' in o])
        house.now, count = FOUR + 1860, [0]

        def trap(argv):
            running = (self.state.get('running') or {}).get('offer', {})
            if running.get('kind') == 'desplegar':
                count[0] += 1
                seen.append(argv)
                if count[0] == cut:
                    house.trap = None
                    return how
        house.trap = trap
        self.turns(FOUR + 3 * 3600)
        house.trap = None
        self.turns(house.now + 1800)
        return seen

    def service_look(self):
        self.state['scanned'] = 0
        self.turn()

    def after(self, cut, how):
        """Qué queda después de cortar en esa orden, y lo que no se cumple."""
        self.night(cut, how)
        puts = sum(o[:2] == ['github', 'PUT'] for o in self.house.orders)
        blocked = ['CT 102 bloqueado'] if '102' in json.loads(self.read('bloqueos.json') or '{}') else []
        ends = [op.get('resultado') for op in historial.Journal().operations(102) if op['tipo'] == 'desplegar']
        return puts, self.house.cts[102]['code'], ends, blocked + self.check()

    def test_every_cut_ends_deployed_or_explained_and_never_merged_twice(self):
        steps = self.night()
        self.assertEqual(self.house.cts[102]['code'], 'fff0001')
        order = lambda *words, at=0: next(n for n, argv in enumerate(steps, 1) if n > at and all(w in ' '.join(argv) for w in words))
        merge, change, web = order('github PUT'), order('git merge --ff-only'), order('curl', 'localhost:3000', at=order('up -d'))
        cases = [(cut, how) for how in ('corte', 'corte después') for cut in range(1, len(steps) + 1)]
        with concurrent.futures.ProcessPoolExecutor() as pool:
            found = dict(zip(cases, pool.map(cut_at, cases, chunksize=6)))
        for (cut, how), (puts, code, ends, wrong) in found.items():
            with self.subTest(how=how, step=' '.join(steps[cut - 1])[:120]):
                self.assertEqual(wrong, [])
                self.assertEqual(puts, 0 if cut < merge else 1)
                done = cut + (how == 'corte después')
                if done <= merge:
                    self.assertEqual((code, set(ends) - {'sin cambios'}), ('aaa0001', set()))        # no llegó a integrarse
                elif cut < change:
                    self.assertEqual((code, ends), ('fff0001', ['sin cambios', 'hecho']))    # se retoma, una vez
                elif done <= web:
                    self.assertEqual((code, ends), ('aaa0001', ['deshecho']))                # vuelve la anterior
                elif done > web + 1:
                    self.assertEqual((code, ends), ('fff0001', ['hecho']))                   # ya funcionaba


def cut_at(case):
    night = CorteEnCadaPaso()
    night.setUp()
    try:
        return night.after(*case)
    finally:
        night.doCleanups()


if __name__ == '__main__':
    unittest.main()
