"""Qué se investiga, en qué orden y cuándo se da por resuelto, en la casa simulada."""
import json
import unittest
from unittest import mock

from test_fallos import scan
from test_regresiones import Escenario, central
from test_sincronia import Sincro, WEB
from test_mecanico import call, done

import historial
from bot import fallos, investigador
from bot.investigador import Casos
from bot.memoria import Memoria


class Vigia(Sincro):
    """La IA contesta lo que diga «answers»; nada de lo que haga toca un equipo."""
    def setUp(self):
        super().setUp()
        self.answers, self.asked = [[done(accion='persona', confianza='sin pistas', via='')]], []
        self.enterContext(mock.patch.dict(investigador.CFG, investigacion=dict(activa=True)))
        self.enterContext(mock.patch.object(type(self.bot), 'ask_ai', self.ai))
        self.enterContext(mock.patch.object(type(self.bot), 'own_errors', lambda *_: []))

    def ai(self, system, messages, tools):
        self.asked.append(messages)
        turn = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(turn, Exception):
            raise turn
        return turn

    def think(self, later=0):
        self.house.now += later
        self.bot.looked = 0
        return self.bot.think(self.house.now)

    def cases(self):
        return Casos().rows

    def failed(self, text='falla npm ci', result='no la supera', aim='base tienda', ct=112, kind='prueba'):
        with mock.patch.object(historial.time, 'time', self.house.time):
            op = self.bot.policy.journal.begin(ct, kind, 'prueba', 'x', objetivo=aim)
            op.finish(result, text)


class Encontrar(Vigia):
    def test_a_trial_that_failed_is_a_case_with_its_proof_fixed_from_the_start(self):
        self.failed()
        self.think()
        case = next(c for c in self.cases().values() if c['clase'] == 'construccion')
        self.assertIn('falla npm ci', case['datos'])
        self.assertIn('se construye desde cero', case['prueba'])

    def test_the_same_failure_with_another_number_is_the_same_case(self):
        self.failed('tardó más de 900 s')
        self.think()
        self.failed('tardó más de 901 s')
        self.think(60)
        self.assertEqual(sum(c['clase'] != 'cve' for c in self.cases().values()), 1)

    def test_a_good_trial_of_something_else_does_not_hide_it(self):
        self.failed()
        self.failed('', 'probado', 'limpieza')
        self.think()
        case = next(c for c in self.cases().values() if c['clase'] == 'construccion')
        self.assertNotEqual(case['estado'], 'resuelta')
        self.failed('', 'probado')
        self.think(60)
        self.assertEqual(self.cases()[case['firma']]['estado'], 'resuelta')

    def test_the_flaws_nobody_fixes_are_one_case_per_origin(self):
        self.think()
        rows = [c for c in self.cases().values() if c['clase'] == 'cve']
        self.assertEqual(len(rows), 1)
        self.assertIn('CVE-2', rows[0]['datos'])            # la que espera a Debian también se investiga
        self.assertEqual(sorted(k for _, k in rows[0]['claves'])[-1], 'web-1|zlib|CVE-1')

    def test_what_already_has_a_date_is_left_alone(self):
        self.state.setdefault('offers', {})['x'] = dict(kind='parches', target='112', at=self.house.now + 9, made=0, text='x')
        self.think()
        self.assertFalse(any('CVE-1' in c['datos'] for c in self.cases().values()))

    def test_the_most_urgent_goes_first(self):
        self.state['kev2'] = ['CVE-1|112']
        self.failed()
        self.think()
        first = next(c for c in self.cases().values() if c['estado'] != 'pendiente')
        self.assertEqual(first['clase'], 'cve')
        self.assertIn('Explotados ahora: CVE-1', first['datos'])

    def rescan(self, *flaws):
        self.trivy = {WEB: ('a', scan(dict(zlib='1', curl='1'), list(flaws)))}
        central.analyze(central.Node(), 112)

    def test_what_is_being_exploited_counts_whatever_its_severity_says(self):
        self.rescan(('zlib', 'CVE-1', 'CRITICAL', '2'), ('curl', 'CVE-9', 'LOW', ''))
        self.state['kev2'] = ['CVE-9|112']
        self.think()
        first = next(c for c in self.cases().values() if c['estado'] != 'pendiente')
        self.assertIn('Explotados ahora: CVE-9', first['datos'])

    def test_what_is_being_exploited_does_not_wait_for_another_change_of_that_machine(self):
        self.state['kev2'] = ['CVE-1|112']
        self.state.setdefault('offers', {})['x'] = dict(kind='sobra', target='112', at=self.house.now + 9, made=0, text='x')
        self.think()
        self.assertTrue(any('CVE-1' in c['datos'] for c in self.cases().values()))

    def test_what_may_be_fixed_goes_before_what_nobody_has_fixed(self):
        self.rescan(('zlib', 'CVE-1', 'CRITICAL', ''))
        self.failed()
        self.think()
        first = next(c for c in self.cases().values() if c['estado'] != 'pendiente')
        self.assertEqual(first['clase'], 'construccion')
        flaw = next(c for c in self.cases().values() if c['clase'] == 'cve')
        self.rescan(('zlib', 'CVE-1', 'CRITICAL', '2'))
        self.think(60)
        self.assertGreater(self.cases()[flaw['firma']]['urgencia'], first['urgencia'])


class Resolver(Vigia):
    def flaw(self):
        return next(c for c in self.cases().values() if c['clase'] == 'cve')

    def test_what_the_ai_decides_does_not_close_the_case(self):
        self.answers = [[call('fallos', equipo='112', filtro='')], [done(accion='actualizar', via='paquete', confianza='confirmada')]]
        self.think()
        self.assertEqual((self.flaw()['estado'], self.flaw()['decision']['accion']), ('decidida', 'actualizar'))
        self.assertEqual(Memoria().entries[self.flaw()['firma']]['estado'], 'hipotesis')

    def test_only_a_later_analysis_closes_it_and_the_memory_learns(self):
        self.test_what_the_ai_decides_does_not_close_the_case()
        self.trivy = {WEB: ('b', scan(dict(zlib='2', curl='2'), []))}
        with mock.patch.object(fallos, 'CONFIRM', 0):
            self.house.now += 600
            central.analyze(central.Node(), 112)
        self.think(60)
        self.assertEqual(self.flaw()['estado'], 'resuelta')
        self.assertIn('ya no encuentra', self.flaw()['resultado'])
        self.assertEqual(Memoria().entries[self.flaw()['firma']]['estado'], 'verificada')

    def test_it_is_not_asked_twice_unless_something_changes(self):
        self.test_what_the_ai_decides_does_not_close_the_case()
        before = len(self.asked)
        self.think(3600)
        self.assertEqual(len(self.asked), before)
        self.trivy = {WEB: ('a', scan(dict(zlib='1', curl='1'), [('zlib', 'CVE-1', 'CRITICAL', '2'), ('curl', 'CVE-2', 'HIGH', '9')]))}
        central.analyze(central.Node(), 112)        # ya hay corrección para la otra
        self.answers = [[done(accion='persona', confianza='sin pistas', via='')]]
        self.think(60)
        self.assertGreater(len(self.asked), before)
        self.assertEqual(Memoria().entries[self.flaw()['firma']]['estado'], 'invalidada')

    def test_a_provider_that_does_not_answer_waits_longer_each_time_and_loses_nothing(self):
        self.answers = [RuntimeError('la IA respondió 503')]
        self.think()
        self.assertEqual(self.flaw()['estado'], 'aplazada')
        self.assertEqual(len(self.asked), 1)
        self.think(60)
        self.assertEqual(len(self.asked), 1)
        self.think(900)
        self.assertEqual(len(self.asked), 2)
        self.think(901)
        self.assertEqual(len(self.asked), 2)        # la segunda vez espera una hora
        self.answers = [[done(accion='persona', confianza='sin pistas', via='')]]
        self.think(3600)
        self.assertEqual(self.flaw()['estado'], 'decidida')

    def test_cut_half_way_it_starts_again(self):
        self.think()
        cases = Casos()
        cases.rows[self.flaw()['firma']]['estado'] = 'investigando'
        cases.save()
        before = len(self.asked)
        self.think(60)
        self.assertGreater(len(self.asked), before)

    def test_the_daily_limit_is_a_setting(self):
        self.failed()
        with mock.patch.dict(investigador.CFG, investigacion=dict(activa=True, al_dia=1, repaso=0)):
            self.assertTrue(self.think())
            self.assertFalse(self.think(60))
            self.assertTrue(self.think(86400))

    def test_switched_off_it_does_not_look_at_anything(self):
        with mock.patch.dict(investigador.CFG, investigacion={}):
            self.assertFalse(self.think())
        self.assertEqual(self.cases(), {})

    def test_it_never_changes_a_machine(self):
        orders = []
        inner = type(self.bot.node).run

        def run(node, ct, *args, **more):
            orders.append(' '.join(map(str, args)))
            return inner(node, ct, *args, **more)

        self.failed()
        before = json.dumps(self.state, sort_keys=True, default=str)
        with mock.patch.object(type(self.bot.node), 'run', run):
            self.think()
            self.think(60)
        self.assertEqual(json.dumps(self.state, sort_keys=True, default=str), before)
        self.assertFalse([o for o in orders if any(x in o for x in ('install', 'compose', 'rm ', 'restart'))])

    def test_a_memory_reaches_the_next_similar_case(self):
        self.test_what_the_ai_decides_does_not_close_the_case()
        self.asked.clear()
        cases = Casos()
        Casos.move(cases.rows[self.flaw()['firma']], 'pendiente', self.house.now)
        cases.save()
        self.think(60)
        self.assertIn('Son pistas, no pruebas', self.asked[0][0]['content'])


class Propios(unittest.TestCase):
    def test_an_error_atalaya_repeats_all_day_is_a_case(self):
        bot = investigador.Investigador()
        bot.node = mock.Mock()
        bot.node.host.return_value = '\n'.join(['mandos: URLError 1'] * 6 + ['scan: KeyError x', 'Hecho.'] * 2)
        found = list(bot.own_errors(1798000000))
        self.assertEqual([c['que'] for c in found], ['Atalaya repite un error: mandos: URLError 1'])


del Escenario, Sincro
if __name__ == '__main__':
    unittest.main()
