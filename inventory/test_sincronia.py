"""Tras cada cambio, los datos se ponen al día solos: cola, reintentos, cortes y aviso con el resultado."""
import json
import time
import unittest
from unittest import mock

from test_fallos import scan
from test_regresiones import Escenario, central
from simulador import Corte

import historial
from bot import fallos, sincronia
from bot.textos import STEPS

WEB = 'web-1'
BAD = {WEB: ('a', scan(dict(zlib='1', curl='1'), [('zlib', 'CVE-1', 'CRITICAL', '2'), ('curl', 'CVE-2', 'HIGH', '')]))}
GOOD = {WEB: ('b', scan(dict(zlib='2', curl='1'), [('curl', 'CVE-2', 'HIGH', '')]))}


class Sincro(Escenario):
    """La casa simulada con un Trivy y un Prometheus de mentira."""
    def setUp(self):
        super().setUp()
        self.looked, self.trivy, self.broken, self.lost, self.sent, self.stored = [], dict(BAD), '', False, [], set()
        house = self.house

        def analyze(node, ct):
            self.looked.append(ct)
            if self.broken:
                raise RuntimeError(self.broken)
            found = fallos.Analisis(ct, house.now, dict(version='1', base='lunes'))
            for name, (image, data) in self.trivy.items():
                found.add(name, image, data)
            fallos.store(found, lambda *_: set(), central.author(ct))
            mark = str(float(house.now))
            sincronia.Cola().analyzed(ct, found.at, mark)
            node.send(ct)

        def send(node, ct):
            self.sent.append(ct)
            if not self.lost:
                self.stored.add(float(house.now))
        inner = central.Node.run

        def run(node, ct, *argv, **options):
            if sincronia.ASK in argv:
                if self.lost == 'caído':
                    raise RuntimeError('Prometheus no contesta')
                return json.dumps(sorted(self.stored))
            return inner(node, ct, *argv, **options)
        for name, value in (('analyze', analyze),):
            self.swap(central, name, value)
        self.swap(central.Node, 'send', send)
        self.swap(central.Node, 'run', run)
        self.swap(central.Node, 'has_agent', lambda node, ct: True)
        self.house.cts[112].inside['pending'] = [('zlib', '1', '2')]
        analyze(central.Node(), 112)            # el de esta mañana
        self.settle()
        self.looked.clear()
        self.sent.clear()
        self.house.now += 3600

    def swap(self, where, name, value):
        patcher = mock.patch.object(where, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    @property
    def queue(self):
        return sincronia.Cola().pending()

    def settle(self, minutes=5):
        for _ in range(minutes):
            self.bot.sync(self.house.now)
            self.house.now += 60

    def patch(self, after=GOOD):
        self.trivy = dict(after)
        self.bot.patch(112, 'archivos')

    def last(self, word):
        return next(m['text'] for m in reversed(list(self.house.messages.values())) if word in m['text'])


class ElCaminoNormal(Sincro):
    def test_after_patching_the_flaw_is_gone_everywhere_and_telegram_says_so(self):
        self.patch()
        self.assertEqual((self.looked, self.queue), ([112], {}))
        self.assertEqual([r['cve'] for r in self.bot.listed(112)], ['CVE-2'])
        text = self.last('Parches')
        self.assertIn('1 fallo eliminado', text)
        self.assertIn('1 crítico', text)
        self.assertNotIn('Comprobando', text)
        self.assertEqual(sum('Parches' in m['text'] for m in self.house.messages.values()), 1)     # la misma tarjeta
        seen = sincronia.Cola().machines()['112']
        self.assertLessEqual(seen['cambio'], seen['analisis'])
        self.assertLessEqual(seen['analisis'], seen['sincronizado'])

    def test_the_updated_package_shows_its_new_version(self):
        self.patch()
        kept = fallos.load_inventory(112)[WEB]['Results']
        self.assertIn(('zlib', '2'), {(p['Name'], p['Version']) for r in kept for p in r.get('Packages', [])})
        done = next(r for r in fallos.records(112).values() if r['cve'] == 'CVE-1')
        self.assertEqual((done['antes'], done['despues']), (['1'], ['2']))

    def test_what_is_flawed_and_what_is_solved_never_overlap(self):
        self.patch()
        here = {r['cve'] for r in fallos.listed(112, self.house.now)}
        solved = {r['cve'] for r in fallos.records(112).values() if r['estado'] in fallos.SOLVED}
        self.assertEqual((here, solved), ({'CVE-2'}, {'CVE-1'}))

    def test_a_newly_exploited_flaw_refreshes_that_machine_without_calling_it_a_change(self):
        before = sincronia.Cola().machines()['112'].get('cambio')
        self.swap(central.Node, 'intelligence', lambda node: (mock.Mock(kev=lambda: {'CVE-2'}, kev_notes=lambda cves: {}), 1))
        self.bot.new_exploited(self.house.now)
        self.assertIn('112', self.queue)
        self.assertEqual(sincronia.Cola().machines()['112'].get('cambio'), before)
        self.settle()
        self.assertEqual((self.looked, self.queue), ([112], {}))

    def test_what_the_agents_say_reaches_the_panel_in_two_minutes(self):
        with mock.patch.object(type(self.bot), 'relay') as relay, mock.patch.object(type(self.bot), 'projects') as projects:
            bot, start = self.bot, self.house.now       # el reloj de la casa corre con cada espera
            for second in range(0, 601, 20):
                bot.turn(start + second)
        self.assertEqual((relay.call_count, projects.call_count), (6, 2))

    def test_an_integrated_proposal_changes_its_state_by_itself(self):
        told, pull = [], dict(state='open', title='Al día', html_url='https://github.com/usuario/tienda/pull/7')
        self.swap(type(self.bot), 'push', lambda bot, events, start, **_: told.extend(events))
        self.bot.track('tienda', pull, True, self.house.now)
        self.bot.track('tienda', pull, True, self.house.now + 600)          # lo mismo no se repite
        self.bot.track('tienda', dict(pull, state='closed', merged_at='hoy'), False, self.house.now + 1200)
        self.bot.track('tienda', dict(pull, state='closed', merged_at='hoy'), True, self.house.now + 1800)
        self.assertEqual([e['paso'] for e in told], [STEPS[name] for name in ('pr', 'integrado', 'desplegado')])

    def test_an_updated_dependency_leaves_the_pending_ones(self):
        told, reports = [], []
        self.swap(type(self.bot), 'push', lambda bot, events, start, **_: told.extend(events))
        inner = central.Node.run
        self.swap(central.Node, 'run', lambda node, ct, *argv, **more: json.dumps(reports) if '/var/lib/agente/ultimo.json' in argv
                  else inner(node, ct, *argv, **more))

        def pending():                      # lo que enseña el panel: solo las filas del último repaso
            newest = max(e['hora'] for e in told if e['tipo'] == 'repaso')
            return [e['nombre'] for e in told if e['tipo'] == 'dependencia' and e['hora'] == newest]
        for hour, names in ((100, ['axios', 'vite']), (200, ['vite'])):
            reports[:] = [dict(tipo='repaso', hora=hour), *(dict(tipo='dependencia', nombre=n, hora=hour) for n in names)]
            self.bot.forward(111, self.house.now, 'ultimo.json', 'relayed')
        self.assertEqual(pending(), ['vite'])
        self.assertEqual(self.bot.forward(111, self.house.now, 'ultimo.json', 'relayed'), [])      # no se manda dos veces

    def test_the_card_is_sent_before_the_long_analysis(self):
        def slow(node, ct):
            self.assertIn('Comprobando', self.last('Parches'))
        self.swap(central, 'analyze', slow)
        self.patch()

    def test_a_verified_empty_list_clears_the_previous_ones(self):
        self.patch({WEB: ('b', scan(dict(zlib='2', curl='2')))})
        self.assertEqual(self.bot.listed(112), [])

    def test_what_does_not_change_anything_analyses_nothing(self):
        self.house.cts[112].inside['pending'] = []
        self.patch()
        self.assertEqual(self.looked, [])

    def test_only_the_machine_that_changed_is_analysed(self):
        self.house.registry['mysql:8'] = 'sha256:nueva'
        self.bot.refresh('tienda', self.house.now, 'mysql:8')
        self.assertEqual(self.looked, [102])

    def test_undoing_a_change_is_analysed_too(self):
        self.house.bad[('zlib', '2')] = 'servicio'
        self.patch(BAD)
        self.assertEqual((self.looked, self.queue), ([112], {}))
        self.assertEqual(fallos.records(112)[f'{WEB}|zlib|CVE-1']['estado'], 'pendiente')

    def test_a_flaw_that_stays_is_not_told_as_fixed(self):
        self.patch(BAD)
        self.assertIn('ningún fallo', self.last('Parches'))


class LoPrometido(Sincro):
    """Lo que la prueba del clon dijo que se quitaría se exige después en el equipo de verdad."""
    def promise(self, after):
        self.trivy = dict(after)
        self.house.cts[112].inside['pending'] = [('zlib', '1', '2')]
        self.bot.change(112, 'sobra', 'x', self.work, [f'{WEB}|zlib|CVE-1'])
        self.bot.show('🟢', 112)
        return next(op for op in reversed(self.bot.policy.journal.operations(112)) if op['tipo'] == 'sobra')

    @staticmethod
    def work(op):
        op.step('cambio')
        return '🟢', 'hecho', {}

    def test_kept(self):
        op = self.promise(GOOD)
        self.assertEqual((op['cumple'], op['faltan'], op['resultado']), (True, [], 'hecho'))

    def test_not_kept_it_stays_open_and_says_so(self):
        self.assertEqual(self.promise(BAD)['faltan'], ['CVE-1'])
        self.assertIn('CVE-1 y sigue ahí', sincronia.verdict(112, self.house.now - 3600, [f'{WEB}|zlib|CVE-1']))

    def test_the_clone_is_really_analysed_and_compared_with_the_machine(self):
        del self.bot.examine            # aquí, el de verdad
        self.swap(central.Node, 'containers', lambda node, ct: [(WEB, 'sha256:b', 1), ('otro-1', 'c', 1)])
        self.swap(central.Node, 'scan_image', lambda node, ct, image, size: GOOD[WEB][1])
        self.swap(central.Node, 'scanner', lambda node: dict(version='1', base='lunes'))
        found = self.bot.examine(112, 999, {WEB})
        self.assertEqual(([r['cve'] for r in found['fuera']], [r['cve'] for r in found['siguen']], self.bot.why_not(found)),
                         (['CVE-1'], ['CVE-2'], ''))

    def test_a_clone_that_cannot_be_analysed_waits_for_you(self):
        del self.bot.examine
        def broken(node, ct):
            raise RuntimeError('sin espacio')
        self.swap(central.Node, 'containers', broken)
        self.assertIn('uno a uno', self.bot.why_not(self.bot.examine(112, 999, {WEB})))


class CuandoFalla(Sincro):
    def test_a_failed_analysis_is_tried_again_without_repeating_the_change(self):
        self.broken = 'Trivy no contesta'
        self.patch()
        self.assertIn('pendiente de verificar', self.last('Parches'))
        self.assertEqual(self.queue['112']['fase'], 'analizar')
        self.assertEqual([r['cve'] for r in self.bot.listed(112)], ['CVE-1', 'CVE-2'])      # el último válido
        done = self.changes(112)
        self.broken = ''
        self.settle()
        self.assertEqual((self.queue, self.changes(112)), ({}, done))
        self.assertIn('1 fallo eliminado', self.last('Parches'))

    def test_it_waits_longer_each_time_and_tells_only_once(self):
        self.broken = 'Trivy no contesta'
        self.patch()
        self.settle(24 * 60)
        self.assertLess(len(self.looked), 32)
        self.assertGreater(len(self.looked), 20)
        self.assertEqual(sum('sin actualizar' in m['text'] for m in self.house.messages.values()), 1)
        self.broken = ''
        self.settle(70)
        self.assertEqual(self.queue, {})
        self.assertEqual(sum('Datos al día' in m['text'] for m in self.house.messages.values()), 1)

    def test_data_that_does_not_arrive_is_sent_again(self):
        self.lost = True
        self.patch()
        self.assertEqual(self.queue['112']['fase'], 'confirmar')
        self.lost = False
        self.settle(10)
        self.assertEqual(self.looked, [112])                    # no hace falta analizar otra vez
        self.assertGreater(len(self.sent), 1)

    def test_with_prometheus_down_nothing_is_lost(self):
        self.lost = 'caído'
        self.patch()
        self.assertIn('1 fallo eliminado', self.last('Parches'))            # el resultado ya se sabe
        self.lost = False
        self.stored.add(float(self.queue['112']['marca']))
        self.settle(10)
        self.assertEqual((self.queue, self.looked), ({}, [112]))

    def test_with_telegram_down_the_card_arrives_with_the_result(self):
        self.house.silent = lambda now: True
        self.patch()
        self.house.silent = lambda now: False
        self.bot.deliver()
        text = self.last('Parches')
        self.assertIn('1 fallo eliminado', text)
        self.assertNotIn('Comprobando', text)

    def test_a_restart_does_not_lose_it(self):
        self.broken = 'sin red'
        self.patch()
        self.broken = ''
        self.start()
        self.house.now += 120
        self.turn()
        self.settle(3)
        self.assertEqual(self.queue, {})
        self.assertIn('1 fallo eliminado', self.last('Parches'))

    def test_a_power_cut_after_the_change_leaves_it_in_the_queue(self):
        def cut(node, ct):
            raise Corte
        with mock.patch.object(central, 'analyze', cut), self.assertRaises(Corte):
            self.patch()
        self.assertEqual(self.queue['112']['fase'], 'analizar')

    def test_a_machine_that_is_off_waits_without_alarming(self):
        self.broken = 'x'
        self.patch()
        self.looked.clear()
        self.house.cts[112].running = False
        self.settle(300)
        self.assertEqual(self.looked, [])
        self.assertFalse(any('sin actualizar' in m['text'] for m in self.house.messages.values()))
        self.assertIn('112', self.queue)


class SinPisarse(Sincro):
    def test_changes_of_the_same_machine_are_grouped(self):
        cola = sincronia.Cola()
        for n in range(4):
            cola.put(112, f'cambio {n}', self.house.now + n)
        self.assertEqual(len(self.queue), 1)
        self.settle()
        self.assertEqual(self.looked, [112])

    def test_an_analysis_from_before_the_change_does_not_count(self):
        cola = sincronia.Cola()
        cola.put(112, 'parches', self.house.now)
        cola.analyzed(112, self.house.now - 50, '1.0')
        self.assertEqual(self.queue['112']['fase'], 'analizar')

    def test_the_night_analysis_satisfies_what_was_waiting(self):
        sincronia.Cola().put(112, 'parches', self.house.now)
        self.house.now += 5
        central.analyze(central.Node(), 112)
        self.settle()
        self.assertEqual((self.looked, self.queue), ([112], {}))

    def test_while_the_node_is_busy_it_waits_its_turn(self):
        sincronia.Cola().put(112, 'parches', self.house.now)
        with mock.patch.object(self.bot, 'trylock', side_effect=BlockingIOError):
            self.bot.sync(self.house.now)
        self.assertEqual((self.looked, self.queue['112']['intentos']), ([], 0))

    def test_the_patches_of_the_night_go_through_the_queue_too(self):
        self.trivy, self.broken = dict(GOOD), 'sin red'
        self.patches()
        self.assertEqual(self.queue['112']['fase'], 'analizar')
        self.broken = ''
        self.settle()
        self.assertEqual(self.queue, {})

    def test_a_damaged_queue_does_not_stop_the_bot(self):
        sincronia.Cola().path.write_text('{"pend', encoding='utf-8')
        self.patch()
        self.assertEqual(self.queue, {})


if __name__ == '__main__':
    unittest.main()
