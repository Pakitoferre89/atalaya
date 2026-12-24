"""La IA es un recurso compartido: lo urgente va primero, y lo que se corta a medias sigue donde estaba."""
import io
import json
import time
import unittest
import urllib.error
from unittest import mock


from test_investigador import LOST, Vigia

from test_mecanico import call
from test_propuesta import p as propuesta

import historial
from bot import cuota, investigador
from bot.cuota import EXAM, INCIDENT, MINOR, SERIOUS, Cuota
from bot.investigador import Casos

HOUR = 3600
NOON = int(time.mktime((2026, 12, 23, 12, 0, 0, 0, 0, -1)))
LIMIT = RuntimeError('la IA respondió 429 (vuelve en 7200 s): límite')


class Reparto(Vigia):
    def test_with_the_real_figure_the_least_urgent_stop_first(self):
        q = Cuota()
        for left, allowed in ((.9, {1, 2, 3, 4}), (.42, {1, 2, 3}), (.3, {1, 2}), (.2, {1})):
            q.reading(dict(queda=left, vuelve=0), NOON)
            self.assertEqual({level for level in (1, 2, 3, 4) if not Cuota().may(level, NOON)}, allowed, left)

    def test_the_share_that_is_kept_can_be_changed(self):
        self.enterContext(mock.patch.dict(investigador.CFG, investigacion=dict(activa=True, reserva=60)))
        Cuota().reading(dict(queda=.5, vuelve=0), NOON)
        self.assertTrue(Cuota().may(SERIOUS, NOON))

    def test_an_old_figure_or_one_already_renewed_is_not_used(self):
        q = Cuota()
        q.reading(dict(queda=0, vuelve=NOON + 600), NOON)
        self.assertTrue(q.may(SERIOUS, NOON))
        self.assertEqual(q.may(SERIOUS, NOON + 601), '')
        q.reading(dict(queda=0, vuelve=0), NOON)
        self.assertEqual(q.may(SERIOUS, NOON + 2 * HOUR), '')

    def test_without_the_figure_the_hours_of_the_nightly_work_are_kept_free(self):
        at = lambda hour, minute=0: int(time.mktime((2026, 12, 23, hour, minute, 0, 0, 0, -1)))
        for when, allowed in ((at(1), {1, 2, 3, 4}), (at(2), {1, 2}), (at(4), {1}), (at(8, 29), {1}), (at(8, 30), {1, 2, 3, 4})):
            self.assertEqual({level for level in (1, 2, 3, 4) if not Cuota().may(level, when)}, allowed)

    def test_it_learns_from_the_limits_and_says_it_is_an_estimate(self):
        q = Cuota()
        self.assertEqual(q.left(NOON), (None, ''))              # sin haber llegado nunca, no se inventa
        for n in range(100):
            q.turn(NOON - HOUR + n)
        q.hit(NOON, 600)
        later = NOON + 6 * HOUR
        for n in range(80):
            q.turn(later - n)
        left, how = q.left(later)
        self.assertAlmostEqual(left, .2)
        self.assertEqual(how, 'estimación')
        self.assertTrue(q.may(SERIOUS, later))
        self.assertEqual(q.may(INCIDENT, later), '')

    def test_what_was_spent_before_it_came_back_no_longer_counts(self):
        """24/12: volvió a las 23:20 y, dos horas después, todo seguía parado por lo gastado antes del límite."""
        q = Cuota()
        q.turn(NOON - HOUR, 27)
        q.hit(NOON, 1800)
        self.assertEqual(q.left(NOON + 1801), (1., 'estimación'))
        self.assertEqual(q.may(EXAM, NOON + 1801), '')
        q.turn(NOON + 3600, 9)
        self.assertAlmostEqual(q.left(NOON + 3700)[0], 2 / 3)
        q.turn(NOON + 3600, 11)
        q.hit(NOON + 4300, 600)                     # y lo que cupo entre un límite y otro es lo que se aprende
        self.assertEqual([used for _, used in q.data['limites']], [27, 20])

    def test_a_limit_already_surpassed_is_not_a_limit(self):
        """24/12: con 27 aprendidas y 41 hechas después sin que nadie frenara, todo se paró a las 27 siguientes."""
        q = Cuota()
        q.turn(NOON - HOUR, 27)
        q.hit(NOON, 600)
        q.turn(NOON + HOUR, 25)
        self.assertEqual(q.left(NOON + HOUR)[1], 'estimación')          # aún no la ha superado: sigue valiendo
        q.turn(NOON + HOUR + 600, 16)
        self.assertEqual(q.left(NOON + HOUR + 700), (None, ''))
        later = NOON + 7 * HOUR
        q.turn(later, 27)
        self.assertEqual((q.left(later), q.may(EXAM, later)), ((None, ''), ''))
        q.hit(later + 60, 7200)                     # el siguiente aviso sí enseña, y mientras dure se respeta
        self.assertTrue(q.may(SERIOUS, later + 120))
        self.assertEqual(q.left(later + 7300), (1., 'estimación'))

    def test_what_was_saved_before_is_corrected_too(self):
        q = Cuota()
        q.change(vuelve=NOON, limites=[[NOON - 600, 27]], turnos=[[NOON + 600, 1], [NOON + 1200, 40], [NOON + 7 * HOUR, 27]])
        self.assertEqual(q.may(EXAM, NOON + 7 * HOUR), '')

    def test_after_a_limit_all_wait_until_it_says(self):
        q = Cuota()
        q.hit(NOON, 7200)
        self.assertIn('14:00', q.may(SERIOUS, NOON + 60))
        self.assertEqual(q.may(INCIDENT, NOON + 60), '')        # una incidencia lo intenta igual: puede haber otro modelo
        self.assertEqual(q.may(SERIOUS, NOON + 7300), '')


class Orden(Vigia):
    def case(self, name, **more):
        return dict(dict(firma=name, clase='cve', que=name, equipo='', cts=[], datos='', urgencia=10, desde=1, estado='pendiente', prueba=''), **more)

    def pick(self, *rows, turn=0):
        cases = Casos()
        cases.rows = {row['firma']: row for row in rows}
        cases.data['turno'] = turn
        return (self.bot.next_case(cases, NOON) or {}).get('firma')

    def test_exams_are_always_last(self):
        blind = self.case('ciega', a_ciegas=True, urgencia=100)
        self.assertEqual(self.pick(blind, self.case('grave', urgencia=1)), 'grave')
        self.assertEqual(self.pick(blind, self.case('leve', menor=True, urgencia=1)), 'leve')
        self.assertEqual(self.pick(blind), 'ciega')

    def test_one_in_four_is_for_the_oldest_minor_one_even_with_serious_ones_waiting(self):
        rows = [self.case('grave 1'), self.case('grave 2'), self.case('nueva', menor=True, desde=9), self.case('vieja', menor=True, desde=2)]
        self.assertEqual([self.pick(*rows, turn=n) for n in range(4)].count('vieja'), 1)

    def test_what_was_cut_halfway_goes_on_first(self):
        self.assertEqual(self.pick(self.case('grave', urgencia=90), self.case('leve', menor=True, a_medias=True)), 'leve')

    def test_without_room_for_the_minor_ones_the_serious_go_on(self):
        Cuota().reading(dict(queda=.3, vuelve=0), NOON)
        self.assertEqual(self.pick(self.case('leve', menor=True), self.case('grave'), turn=3), 'grave')
        self.assertIsNone(self.pick(self.case('leve', menor=True), turn=3))


class Retomar(Vigia):
    def setUp(self):
        super().setUp()
        for source in ('standing_flaws', 'missed_tasks'):       # un solo caso, para seguirlo
            self.enterContext(mock.patch.object(type(self.bot), source, lambda *_: []))

    def halfway(self):
        self.failed()
        self.answers = [[call('servicio', nombre='x')], LIMIT, [LOST]]
        self.think()
        return next(iter(self.cases().values()))

    def test_a_limit_halfway_is_not_a_failure_and_goes_on_where_it_was(self):
        case = self.halfway()
        self.assertEqual(case['estado'], 'aplazada')
        self.assertNotIn('fallos_ia', case)
        self.assertIn('sigue donde estaba', case['historia'][-1][2])
        asked = len(self.asked)
        self.think(3600)
        self.assertEqual(len(self.asked), asked)                # todavía no
        self.think(3700)
        self.assertEqual(self.asked[-1][0], self.asked[0][0])   # la misma conversación
        self.assertGreater(len(self.asked[-1]), 2)
        case = next(iter(self.cases().values()))
        self.assertEqual((case['estado'], case['consultas']), ('decidida', 1))
        self.assertFalse(list((historial.folder() / 'conversaciones').glob('*')))

    def test_if_it_got_solved_meanwhile_nothing_else_is_asked(self):
        self.halfway()
        self.failed(result='hecho', text='bien')
        asked = len(self.asked)
        self.think(7300)
        self.assertEqual(next(iter(self.cases().values()))['estado'], 'resuelta')
        self.assertEqual(len(self.asked), asked)

    def test_if_something_changed_it_starts_again_with_the_new_data(self):
        self.halfway()
        self.state['version'] = 'otra'
        self.think(7300)
        self.assertEqual(len(self.asked[-1]), 2)            # el planteamiento y su respuesta: nada de antes

    def test_a_restart_halfway_also_goes_on(self):
        self.failed()
        self.answers = [[call('servicio', nombre='x')], KeyboardInterrupt(), [LOST]]        # como si se apagara
        with mock.patch.object(type(self.bot), 'ask_ai', self.stops):
            with self.assertRaises(KeyboardInterrupt):
                self.think()
        self.think(60)
        self.assertGreater(len(self.asked[-1]), 2)

    def stops(self, system, messages, tools):
        self.asked.append(messages)
        turn = self.answers.pop(0)
        if isinstance(turn, BaseException):
            raise turn
        return turn

    def test_an_old_conversation_is_not_taken_up(self):
        self.halfway()
        self.think(2 * 86400)
        self.assertEqual(len(self.asked[-1]), 2)            # el planteamiento y su respuesta: nada de antes


class Agente(unittest.TestCase):
    """Lo que se pregunta a OmniRoute sobre el uso propio, y qué pasa si no lo dice."""
    AI = dict(url='http://ia.test', key='k')

    def ask(self, answers):
        def opened(request, timeout):
            self.assertEqual(request.get_header('Authorization'), 'Bearer k')
            found = answers.get(request.full_url.removeprefix('http://ia.test'))
            if found is None:
                raise urllib.error.HTTPError(request.full_url, 404, '', {}, io.BytesIO())
            return io.BytesIO(json.dumps(found).encode())
        with mock.patch.object(propuesta.urllib.request, 'urlopen', opened):
            return propuesta.quota(self.AI)

    USAGE = dict(byProvider=[dict(provider='otro', requests=1), dict(provider='codex', requests=9)])

    def pool(self, *dimensions):
        return dict(pools=[dict(dimensions=[], accounts=[dict(dimensions=list(dimensions))])])

    def window(self, used, status='ok', back='2026-12-23T15:00:00Z', **share):
        return dict(unit='percent', window='5h', limit=100, account=dict(used=used, status=status, resetAt=back),
                    yourShare=dict(dict(fairShare=100, consumed=None, remaining=None, status='unavailable'), **share))

    def test_the_tightest_window_counts(self):
        found = self.ask({'/v1/me/usage?range=1d': self.USAGE, '/v1/me/quota/codex': self.pool(self.window(30), self.window(80, back='2026-12-28T00:00:00Z'))})
        self.assertAlmostEqual(found['queda'], .2)
        self.assertEqual(time.strftime('%d', time.gmtime(found['vuelve'])), '28')

    def test_the_share_of_the_key_counts_too(self):
        found = self.ask({'/v1/me/usage?range=1d': self.USAGE, '/v1/me/quota/codex': self.pool(self.window(30, status='ok', fairShare=50, remaining=5, consumed=45))})
        self.assertEqual(found['queda'], .7)        # lo de la clave no estaba al día
        found = self.ask({'/v1/me/usage?range=1d': self.USAGE, '/v1/me/quota/codex': self.pool(dict(self.window(30), yourShare=dict(fairShare=50, remaining=5, consumed=45, status='ok')))})
        self.assertAlmostEqual(found['queda'], .1)

    def test_what_is_not_read_is_not_a_figure(self):
        for answers in ({}, {'/v1/me/usage?range=1d': self.USAGE}, {'/v1/me/usage?range=1d': self.USAGE, '/v1/me/quota/codex': self.pool(self.window(10, status='unavailable'))}):
            found = self.ask(answers)
            self.assertNotIn('queda', found)
            self.assertTrue(found['motivo'])


if __name__ == '__main__':
    unittest.main()
