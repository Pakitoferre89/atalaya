"""Qué se investiga, en qué orden y cuándo se da por resuelto, en la casa simulada."""
import json
import time
import unittest
from unittest import mock

from test_fallos import scan
from test_regresiones import Escenario, central
from test_sincronia import Sincro, WEB
from test_fuentes import reader
from test_mecanico import call, done

import historial
from bot import aplicabilidad, consultas, fallos, investigador
from bot.investigador import Casos
from bot.mecanico import Investigacion
from bot.memoria import Memoria

LOST = done(accion='persona', opinion='sin pistas', via='', motivo='agotado', falto='contexto: no se ve')


class Vigia(Sincro):
    """La IA contesta lo que diga «answers»; nada de lo que haga toca un equipo."""
    def setUp(self):
        super().setUp()
        self.answers, self.asked = [[LOST]], []
        self.enterContext(mock.patch.dict(investigador.CFG, investigacion=dict(activa=True)))
        self.enterContext(mock.patch.object(type(self.bot), 'ask_ai', self.ai))
        self.enterContext(mock.patch.object(type(self.bot), 'own_errors', lambda *_: []))
        self.read = reader()
        self.enterContext(mock.patch.object(consultas.lector, 'Lector', lambda *_, **__: mock.Mock(read=lambda *a, **k: self.read(*a, **k))))
        self.enterContext(mock.patch.object(Investigacion, 'unproven', lambda *_: ''))      # las pruebas de «Demostrar» sí lo exigen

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

    def test_a_review_reads_each_file_of_flaws_only_once(self):
        """Releer los ficheros para cada caso cuesta más cuantos más fallos hay."""
        self.think()
        seen, load = [], fallos.load
        with mock.patch.object(fallos, 'load', lambda where: (seen.append(where.name), load(where))[1]):
            self.bot.review(self.house.now + 60)
            books = [name for name in seen if name.endswith('-fichas.json')]
            self.assertTrue(books)
            self.assertEqual(len(books), len(set(books)))
            seen.clear()
            fallos.records(112), fallos.records(112)        # fuera del repaso se lee siempre lo último
            self.assertEqual(len(seen), 2)

    def test_what_the_ai_decides_does_not_close_the_case(self):
        self.answers = [[call('fallos', equipo='112', filtro='')], [done(accion='actualizar', via='paquete', opinion='convencida')]]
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
        self.answers = [[LOST]]
        self.think(60)
        self.assertGreater(len(self.asked), before)
        self.assertEqual(Memoria().entries[self.flaw()['firma']]['estado'], 'invalidada')

    def test_if_the_provider_says_when_it_comes_back_it_waits_until_then(self):
        self.answers = [RuntimeError('la IA respondió 429 (vuelve en 9000 s): agotado')]
        self.think()
        self.think(8900)
        self.assertEqual(len(self.asked), 1)
        self.answers = [[LOST]]
        self.think(200)
        self.assertEqual(self.flaw()['estado'], 'decidida')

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
        self.answers = [[LOST]]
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


class Etiquetas(Vigia):
    """«Nos afecta» y «no nos afecta» van con el fallo, no lo cierran y caducan solas."""
    NOTE = 'Only a build with the musl libc library is affected by this problem'
    URL = 'https://security-tracker.debian.org/tracker/CVE-1'

    def setUp(self):
        super().setUp()
        self.answers = [[call('fallos', equipo='112', filtro='')], [done(accion='actualizar', via='paquete', opinion='convencida')]]

    def label(self, **more):
        self.think()
        row = dict(ct=112, componente='web-1', cve='CVE-1', dictamen='no afecta', nivel='verificado', motivo='x', porque='y', cita=self.NOTE, fuente=self.URL, quien='Debian',
                   huella=aplicabilidad.digest(dict(texto=self.NOTE)), consultado=1, condiciones=[dict(que='libc=musl', hallado='glibc', cumple=False)])
        aplicabilidad.put([dict(row, **more)], set(self.bot.exploited()), self.house.now)
        cases = Casos()
        for case in cases.rows.values():
            case['circunstancias'] = self.bot.circumstances(case)
        cases.data['etiquetas'] = self.house.now
        cases.save()

    def tag(self):
        return fallos.records(112)['web-1|zlib|CVE-1'].get('aplica')

    def later(self, seconds, page=None, libc='glibc'):
        self.read = lambda url, **_: dict(url=url, final=url, hora=1, texto=page or self.NOTE, enlaces=[], huella='x')
        with mock.patch.object(aplicabilidad.Comprobador, 'c_libc', lambda *_: libc), \
                mock.patch.object(consultas.fuentes.Fuentes, 'again', lambda s, url, about: dict(texto=self.read(url)['texto'])):
            self.think(seconds)

    def test_it_changes_no_state_no_severity_and_no_total(self):
        self.think()
        before = {k: (r['estado'], r['prioridad']) for k, r in fallos.records(112).items()}
        self.label()
        self.assertEqual({k: (r['estado'], r['prioridad']) for k, r in fallos.records(112).items()}, before)
        self.assertEqual(self.tag()['nivel'], 'verificado')
        self.assertNotIn(next(iter(self.cases().values()))['estado'], ('resuelta', 'sin objeto'))

    def test_while_nothing_changes_it_stays_and_a_new_analysis_keeps_it(self):
        self.label()
        central.analyze(central.Node(), 112)
        self.later(86401)
        self.assertTrue(self.tag())

    def test_it_goes_when_the_note_the_machine_or_kev_change_and_when_it_is_old(self):
        for name, more in (('nota', dict(page='Now every build is affected by this problem')), ('equipo', dict(libc='musl'))):
            with self.subTest(name):
                self.label()
                self.later(86401, **more)
                self.assertIsNone(self.tag())
        self.label()
        self.state['kev2'] = ['CVE-1|112']
        self.later(86401)
        self.assertIsNone(self.tag())
        self.label()
        self.later(8 * 86400)
        self.assertIsNone(self.tag())

    def test_it_goes_with_another_version(self):
        self.label()
        self.trivy = {WEB: ('b', scan(dict(zlib='1.1', curl='1'), [('zlib', 'CVE-1', 'CRITICAL', '2')]))}
        central.analyze(central.Node(), 112)
        self.assertIsNone(self.tag())


class DeNuevo(Vigia):
    """Al cambiar la manera de investigar, lo de antes se repite una vez sin contarle lo que se concluyó."""

    def test_the_old_conclusion_is_kept_apart_and_never_shown(self):
        self.answers = [[call('fallos', equipo='112', filtro='')], [done(accion='actualizar', via='paquete', causa='SECRETO DE ANTES')]]
        self.think()
        name = next(iter(self.cases()))
        cases = Casos()
        cases.rows[name]['decision']['metodo'] = 1
        cases.save()
        self.asked.clear()
        self.answers = [[call('fallos', equipo='112', filtro='')], [done(accion='actualizar', via='paquete', causa='Otra')]]
        with mock.patch.dict(investigador.CFG, investigacion=dict(activa=True, al_dia=0, a_ciegas=5)):
            self.think(60)                                      # tiene su propio límite
            self.think(60)
        case = self.cases()[name]
        self.assertNotIn('SECRETO DE ANTES', json.dumps(self.asked))
        self.assertEqual((case['decision']['causa'], case['antes'][0]['causa'], 'a_ciegas' in case), ('Otra', 'SECRETO DE ANTES', False))
        before = len(self.asked)
        self.think(60)
        self.assertEqual(len(self.asked), before)               # una vez y ya

    def test_what_is_repeated_leaves_the_ai_free_for_the_early_hours(self):
        self.answers = [[call('fallos', equipo='112', filtro='')], [done(accion='actualizar', via='paquete', causa='x')]]
        self.think()
        cases = Casos()
        next(iter(cases.rows.values()))['decision']['metodo'] = 1
        cases.save()
        self.asked.clear()
        self.house.now += (4 - time.localtime(self.house.now).tm_hour) % 24 * 3600
        self.think()
        self.assertEqual(len(self.asked), 0)


class Propios(unittest.TestCase):
    def test_an_error_atalaya_repeats_all_day_is_a_case(self):
        bot = investigador.Investigador()
        bot.node, bot.state = mock.Mock(), {}
        bot.node.host.return_value = '\n'.join(['mandos: URLError 1'] * 6 + ['scan: KeyError x', 'Hecho.'] * 2)
        found = list(bot.own_errors(1798000000))
        self.assertEqual([c['que'] for c in found], ['Atalaya repite un error: mandos: URLError 1'])

    def bot(self, lines, **state):
        bot = investigador.Investigador()
        bot.node, bot.state, bot.unread = mock.Mock(), dict(version='b', **state), []
        bot.node.host.return_value = '\n'.join(lines)
        bot.policy = mock.Mock()
        bot.policy.journal.operations.return_value = []
        bot.problems = lambda now: {c['firma']: c for c in bot.own_errors(now)}
        return bot

    def test_only_what_the_version_in_use_has_written_counts(self):
        now = 1798000000
        for since, asked in ((now - 3600, now - 3600), (now - 9 * 86400, now - 86400), (0, now - 86400)):
            bot = self.bot([], version_desde=since)
            list(bot.own_errors(now))
            args = bot.node.host.call_args[0]
            self.assertEqual(args[args.index('--since') + 1], f'@{asked}')

    def case(self, state, now, **more):
        return {**dict(firma='atalaya|x: URLError', clase='atalaya', cts=[], que='x', datos='', hechos={}, texto='x: URLError', urgencia=30, desde=now - 9000,
                       estado=state, historia=[], veces=1, visto=now - 9000, prueba=''), **more}

    def test_a_new_version_does_not_reopen_an_error_that_no_longer_happens(self):
        now, settled = 1798000000, dict(fin=1798000000 - 8000, decision=dict(metodo=investigador.METHOD), circunstancias={'Atalaya': 'a'})
        for lines, state in (([], 'decidida'), (['x: URLError'] * 6, 'pendiente')):
            cases = Casos()
            cases.rows.clear()
            cases.rows['atalaya|x: URLError'] = self.case('decidida', now, **settled)
            cases.save()
            self.assertEqual(self.bot(lines).review(now).rows['atalaya|x: URLError']['estado'], state)

    def test_an_error_that_has_stopped_waits_without_spending(self):
        now = 1798000000 + 8 * 3600         # fuera de la franja reservada
        for seen, chosen in ((now, True), (now - 3600, False)):
            cases, bot = Casos(), self.bot([])
            cases.rows.clear()
            cases.rows['atalaya|x: URLError'] = self.case('pendiente', now, visto=seen)
            bot.looked = now
            self.assertEqual(bool(bot.next_case(cases, now)), chosen)


del Escenario, Sincro
if __name__ == '__main__':
    unittest.main()
