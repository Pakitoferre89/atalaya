"""El cuaderno: lo que enseña el panel 08 sale de lo demostrado, y la revisión diaria no se deja nada."""
import json
import time
import unittest
from unittest import mock

from test_ejecutor import Manos
from test_sincronia import WEB, GOOD
from test_regresiones import central

import historial
from bot import cuaderno, fallos, investigador, sincronia
from bot.autocorreccion import Correcciones
from bot.investigador import Casos

TODAY = time.mktime((2026, 12, 20, 12, 0, 0, 0, 0, -1))


def record(state='corregido', cve='CVE-1', at=TODAY - 60, **more):
    return dict(dict(componente='web', paquete='zlib', cve=cve, estado=state, prioridad='critica', desde=int(at - 3600), verificado=int(at),
                     duracion=3600, antes=['1'], despues=['2'], operacion='op1', quien='noche'), **more)


def operation(ident='op1', result='hecho', steps=(), **more):
    return dict(dict(id=ident, ct=112, tipo='parches', inicio=int(TODAY - 600), fin=int(TODAY - 300), resultado=result, quien='noche',
                     pasos=[list(s) for s in steps]), **more)


def repairs(ops, book, pending=None):
    return cuaderno.repairs(ops, {112: {str(n): r for n, r in enumerate(book)}}, pending or {}, lambda ct: 'archivos', TODAY)


class Arreglado(unittest.TestCase):
    def test_only_what_an_analysis_proved_counts_as_removed(self):
        found = repairs([operation()], [record(), record('pendiente', 'CVE-2'), record('retirado', 'CVE-3'), record('eliminado', 'CVE-4')])
        self.assertEqual((found['eliminadas'], found['filas'][0]['quitados'], found['filas'][0]['comprobado']), (2, 2, 'si'))
        self.assertEqual(found['dias'][-1][1:], [2, 0, 0])

    def test_one_flaw_in_three_packages_counts_once(self):
        self.assertEqual(repairs([operation()], [record(), record(paquete='zlib-dev')])['eliminadas'], 1)

    def test_what_has_no_fix_is_counted_like_in_the_security_panel(self):
        rows = [record('sin_correccion', paquete=p) for p in ('zlib', 'zlib-dev')] + [record('sin_correccion', cve='CVE-2', prioridad='baja')]
        self.assertEqual(repairs([], rows)['sin_correccion'], 1)

    def test_what_came_back_and_what_was_undone_are_told_apart(self):
        found = repairs([operation(steps=[('cambio', 1), ('revertida', 2)]), operation('op2', 'deshecho')],
                        [record('reaparecido', reapariciones=[int(TODAY - 60)])])
        self.assertEqual((found['eliminadas'], found['reaparecidas'], found['revertidas'], found['bien'], found['mal']), (0, 1, 2, 0, 2))
        self.assertEqual(found['filas'][0]['resultado'], 'revertida')

    def test_a_broken_promise_and_a_pending_check_are_visible(self):
        found = repairs([operation(cumple=False, faltan=['CVE-9'])], [])
        self.assertEqual((found['filas'][0]['comprobado'], found['filas'][0]['faltan']), ('no', ['CVE-9']))
        found = repairs([operation()], [], {'112': dict(op='op1')})
        self.assertEqual((found['filas'][0]['comprobado'], found['verificar']), ('pendiente', 1))

    def test_the_time_to_fix_does_not_invent_when_it_began(self):
        self.assertEqual(repairs([], [record(desde_antes=True, duracion=5)])['tiempo'], 0)
        self.assertEqual(repairs([], [record(), record(cve='CVE-2', desde_antes=True, duracion=5)])['tiempo'], 3600)

    def test_trials_and_what_was_not_allowed_are_not_repairs(self):
        self.assertEqual(repairs([operation(tipo='prueba'), operation(result='impedida')], [])['filas'], [])


class Panel(Manos):
    def setUp(self):
        super().setUp()
        self.told = []
        self.swap(type(self.bot), 'push', lambda bot, events, start, **labels: self.told.extend(dict(e, etiqueta=labels.get('tipo')) for e in events))

    def last(self, kind):
        return next(e for e in reversed(self.told) if e['etiqueta'] == kind)

    def publish(self, later=60):
        self.house.now += later
        self.bot.publish_notebook(self.house.now)

    def test_it_says_what_since_when_why_what_it_waits_for_and_what_comes_next(self):
        self.decide('esperar')
        self.act()
        self.publish()
        row = self.last('investigaciones')['filas'][0]
        self.assertEqual(row['estado'], 'Sin solución segura')
        for field in ('que', 'desde', 'por', 'causa', 'decision', 'espera', 'siguiente'):
            self.assertTrue(row[field], field)

    def test_observing_never_looks_like_acting(self):
        with mock.patch.dict(investigador.CFG, investigacion=dict(activa=True)):
            self.decide('repetir')
            self.publish()
        row = self.last('investigaciones')['filas'][0]
        self.assertEqual((row['estado'], row['espera']), ('Decidida', 'Solo observa: todavía no actúa'))

    def test_its_own_corrections_are_seen_with_the_rest(self):
        book, now = Correcciones(), int(self.house.now)
        for name, state in (('a', 'puesta'), ('b', 'revertida'), ('c', 'descartada'), ('d', 'probando')):
            book.rows[name] = dict(hora=now - 600, fin=now - 60, que='Ordenaba mal', causa='Un signo al revés', explicacion='Ahora va bien', estado=state,
                                   alcance='cerebro', motivo='', pruebas=1700)
        book.save()
        rows = self.bot.write_reparacion(self.house.now)['filas']
        self.assertEqual([(r['equipo'], r['resultado']) for r in rows], [('Atalaya', 'hecho'), ('Atalaya', 'deshecho'), ('Atalaya', 'descartada')])
        self.assertEqual({r['quitados'] for r in rows}, {0})

    def test_the_four_parts_agree_with_each_other(self):
        self.trivy = dict(GOOD)
        self.bot.patch(112, 'archivos')
        self.decide('persona')
        self.act()
        self.publish()
        today, fixed, cases = self.last('hoy'), self.last('reparacion'), self.last('investigaciones')
        self.assertEqual((today['eliminadas'], today['bloqueados']), (fixed['eliminadas'], cases['bloqueados']))
        self.assertEqual(today['eliminadas'], 1)

    def test_nothing_is_sent_again_if_nothing_changes(self):
        self.publish()
        before = len(self.told)
        self.publish()
        self.assertEqual(len(self.told), before)
        self.decide('persona')
        self.publish()
        self.assertEqual({e['etiqueta'] for e in self.told[before:]}, {'investigaciones', 'aprendizaje', 'hoy'})

    def test_a_hundred_cases_fit_in_one_line(self):
        cases = Casos()
        self.decide('persona', name='base')
        base = Casos().rows['base']
        long = 'ñandú ' * 400
        for n in range(150):
            cases.rows[str(n)] = dict(base, firma=str(n), que=long, datos=long, vias=[dict(que='x' * 60, estado='sirve', motivo=long)] * 12,
                                      decision=dict(base['decision'], causa=long, explicacion=long))
        cases.save()
        self.publish()
        found = self.last('investigaciones')
        self.assertLess(len(json.dumps(found, ensure_ascii=False).encode()), 250_000)
        self.assertEqual((found['abiertas'], len(found['filas']) > 20), (150, True))


class Revision(Manos):
    def at(self, hour, minute=0):
        day = time.localtime(self.house.now)
        self.house.now = time.mktime((day.tm_year, day.tm_mon, day.tm_mday + 1, hour, minute, 0, 0, 0, -1))

    def review(self):
        return fallos.load(historial.folder() / 'revision.json')

    def test_once_a_day_from_half_past_eight(self):
        self.at(8, 10)
        self.think()
        self.assertIsNone(self.review())
        self.house.now += 1800
        self.think()
        first = self.review()['hora']
        self.think(3600)
        self.assertEqual(self.review()['hora'], first)
        self.think(86400)
        self.assertGreater(self.review()['hora'], first)

    def test_what_is_not_solved_carries_its_reason_and_what_would_change_it(self):
        self.decide('esperar')
        self.at(9)
        with mock.patch.object(type(self.bot), 'problems', lambda *_: {}):
            self.think()
        left, = self.review()['pendientes']
        self.assertEqual(left['motivo'], 'La versión es vieja.')
        self.assertTrue(left['cambio'])

    def test_it_can_look_at_a_few_more_even_if_the_day_is_spent(self):
        self.at(9)
        with mock.patch.dict(investigador.CFG, investigacion=dict(activa=True, al_dia=0, repaso=1)):
            self.assertTrue(self.think())
            self.assertFalse(self.think(60))

    def tasks(self, last):
        inner = central.Node.host
        self.swap(central.Node, 'host', lambda node, *argv: json.dumps([dict(unit='analisis-cve.timer', last=int(last * 1e6))])
                  if 'list-timers' in argv else inner(node, *argv))

    def test_a_task_that_did_not_run_is_a_case_and_closes_when_it_runs_again(self):
        self.tasks(self.house.now - 3 * 86400)
        self.think()
        name = 'tarea|analisis-cve.timer'
        self.assertIn('no se ejecuta desde', self.cases()[name]['datos'])
        self.tasks(self.house.now)
        self.think(60)
        self.assertEqual(self.cases()[name]['estado'], 'resuelta')

    def test_not_being_able_to_look_does_not_close_it(self):
        self.tasks(self.house.now - 3 * 86400)
        self.think()

        def broken(*_):
            raise RuntimeError('systemd no contesta')
        self.swap(central.Node, 'host', broken)
        self.think(60)
        self.assertNotEqual(self.cases()['tarea|analisis-cve.timer']['estado'], 'resuelta')


if __name__ == '__main__':
    unittest.main()
