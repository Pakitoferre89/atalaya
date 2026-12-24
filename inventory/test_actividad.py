"""Lo que Grafana enseña de Atalaya mientras trabaja: qué hace, por dónde va y si los datos son de ahora."""
import json
import unittest
from unittest import mock

from test_sincronia import GOOD, Sincro
from test_regresiones import central

import historial
from bot import actividad, sincronia


class Actividad(Sincro):
    def setUp(self):
        super().setUp()
        self.pushed = []
        self.swap(type(self.bot), 'push', lambda bot, events, start, **labels: self.pushed.extend(
            dict(event, etiquetas=labels) for event in events))
        self.bot.publish(self.house.now)

    def shot(self):
        self.pushed.clear()
        self.bot.shown = None
        self.bot.publish(self.house.now)
        return next(e for e in self.pushed if e['tipo'] == 'estado')

    def during(self, where, name, work):
        """Cómo se ve justo cuando se llama a esa orden."""
        seen, inner = [], getattr(where, name)

        def spy(*args, **options):
            with mock.patch.object(type(self.bot), 'confirm_arrivals', lambda *_: None):     # aún no han llegado
                seen.append(self.shot())
            return inner(*args, **options)
        with mock.patch.object(where, name, spy):
            work()
        return seen


class Estados(Actividad):
    def test_quiet_and_up_to_date(self):
        shot = self.shot()
        self.assertEqual((shot['estado'], shot['operaciones']), ('sincronizado', []))
        self.assertEqual(shot['hora'], int(self.house.now))
        self.assertLessEqual(shot['analisis'], shot['sincronizado'])
        self.assertLess(shot['sincronizado'], shot['hora'])         # la fecha del dato no es la de mirar

    def test_while_it_installs_it_says_what(self):
        first = self.during(central.Node, 'upgrade', self.patch)[0]
        self.assertEqual((first['estado'], first['texto']), ('actualizando', 'Instalando 1 paquete en archivos'))
        op, = first['operaciones']
        self.assertEqual((op['ct'], op['nombre'], op['estado']), (112, 'archivos', 'Actualizando'))
        self.assertEqual([s['e'] for s in op['pasos']], ['ok', 'ya', '', '', ''])
        self.assertEqual(op['pct'], 20)

    def test_while_it_analyses_and_then_synchronises(self):
        shot = self.during(central, 'analyze', self.patch)[0]
        self.assertEqual((shot['estado'], shot['operaciones'][0]['estado']), ('analizando', 'Analizando'))
        self.assertEqual(shot['operaciones'][0]['pct'], 60)
        self.house.cts[112].inside['pending'] = [('curl', '1', '2')]
        op = self.during(type(self.bot), 'arrived', self.patch)[0]['operaciones'][0]
        self.assertEqual((op['estado'], op['pct']), ('Sincronizando', 80))

    def test_the_flaws_removed_are_in_the_steps(self):
        op = self.during(type(self.bot), 'arrived', self.patch)[0]['operaciones'][0]
        self.assertIn('1 vulnerabilidad eliminada', [s['t'] for s in op['pasos']])

    def test_when_it_ends_it_is_complete_and_verified_and_then_goes_away(self):
        self.patch()
        shot = self.shot()
        self.assertEqual((shot['estado'], shot['operaciones'][0]['estado']), ('sincronizado', 'Completada y verificada'))
        self.assertEqual(shot['operaciones'][0]['pct'], 100)
        self.house.now += 1200
        self.assertEqual(self.shot()['operaciones'], [])

    def test_undone_is_never_complete(self):
        self.house.bad[('zlib', '2')] = 'servicio'
        back = self.during(central.Node, 'rollback', self.patch)[0]
        self.assertEqual(back['operaciones'][0]['estado'], 'Revirtiendo')
        self.assertEqual(self.shot()['operaciones'][0]['estado'], 'Revertida')

    def test_waiting_for_the_analysis_is_not_verified(self):
        self.broken = 'sin red'
        self.patch()
        shot = self.shot()
        self.assertEqual((shot['estado'], shot['texto']), ('pendiente', '1 comprobación pendiente'))
        self.assertEqual(shot['operaciones'][0]['estado'], 'Pendiente de verificación')
        self.settle(60)
        self.assertEqual(self.shot()['estado'], 'error')

    def test_old_data_is_said_to_be_old(self):
        self.house.now += 2 * 86400
        shot = self.shot()
        self.assertEqual(shot['estado'], 'antiguo')
        self.assertIn('archivos', shot['texto'])

    def test_a_routine_analysis_is_shown_with_its_progress(self):
        with sincronia.analysing(112) as say:
            say(3, 9, 'web-1')
            shot = self.shot()
        self.assertEqual((shot['estado'], shot['operaciones'][0]['pct']), ('analizando', 33))
        self.assertEqual(self.shot()['operaciones'], [])

    def test_an_analysis_that_was_killed_does_not_stay_for_ever(self):
        (historial.folder() / 'analizando.json').write_text(json.dumps(dict(
            ct=112, hecho=1, total=2, que='x', pid=2 ** 30, desde=self.house.now)), encoding='utf-8')
        self.assertEqual(self.shot()['estado'], 'sincronizado')

    def test_what_is_planned_and_what_waits_for_you(self):
        self.state['offers'] = {
            'a': dict(kind='imagen', target='x', text='🔵 <b>Tienda: imagen nueva</b>\nmás', made=1, at=self.house.now + 60),
            'b': dict(kind='sistema', target='112', text='🔵 <b>Archivos: Debian 13</b>', made=1)}
        self.assertEqual([(e['que'], e['estado']) for e in self.shot()['espera']],
                         [('Tienda: imagen nueva', 'Programada'), ('Archivos: Debian 13', 'Esperando aprobación')])

    def test_everything_that_waits_is_told_with_its_kind_and_machine(self):
        """24/12: esperaban 20 y la hoja enseñaba 8 sin decirlo."""
        self.state['offers'] = {str(n): dict(kind='parches', target='112', text='1 parche', made=1) for n in range(12)}
        self.state['offers']['r'] = dict(kind='desplegar', target='mi_tienda', text='MI_TIENDA · LISTA', made=1)
        rows = self.shot()['espera']
        self.assertEqual(len(rows), 13)
        self.assertEqual({(r['tipo'], r['equipo']) for r in rows}, {('parches', 'archivos'), ('desplegar', 'mi_tienda')})


class ConElBotOcupado(Actividad):
    """El hilo principal espera a que acabe un análisis largo; el que lo cuenta, no."""
    def analysed(self, **more):
        central.analyze(central.Node(), 112)
        if more:
            sincronia.Cola().update(112, **more)

    def test_a_routine_analysis_is_closed_as_soon_as_its_data_arrive(self):
        self.lost = True
        self.analysed()
        self.assertEqual(self.shot()['pendientes'], 1)
        self.stored.add(float(self.house.now))
        self.house.now += 11
        shot = self.shot()
        self.assertEqual((shot['pendientes'], shot['estado'], shot['sincronizado']), (0, 'sincronizado', int(self.house.now)))

    def test_what_has_to_be_told_waits_for_the_main_thread_but_the_panel_does_not(self):
        self.analysed(texto='Hecho', mensaje=None)
        self.shot()
        self.assertTrue(sincronia.landed(self.queue['112']))
        with mock.patch.object(type(self.bot), 'arrived', side_effect=AssertionError('ya se sabe')):
            self.settle(1)
        self.assertEqual(self.queue, {})

    def test_what_arrives_at_the_second_try_is_not_pending(self):
        """24/12: la tarjeta decía «Paneles al día» y la cabecera, «1 comprobación pendiente»."""
        self.lost = True
        self.analysed(texto='Hecho', mensaje=None, intentos=1, avisado=True)
        self.assertEqual(self.shot()['estado'], 'error')
        self.stored.add(float(self.house.now))
        self.house.now += 11
        self.shot()
        self.assertTrue(sincronia.landed(self.queue['112']))
        self.assertEqual((self.shot()['estado'], self.shot()['texto']), ('sincronizado', ''))

    def test_a_newer_change_is_not_closed_by_old_data(self):
        self.analysed()
        inner = type(self.bot).received

        def meanwhile(bot):
            found = inner(bot)
            sincronia.Cola().put(112, 'parches', self.house.now + 1)
            return found
        with mock.patch.object(type(self.bot), 'received', meanwhile):
            self.shot()
        self.assertEqual(self.queue['112']['fase'], 'analizar')

    def test_with_prometheus_down_it_does_not_insist(self):
        self.analysed()
        with mock.patch.object(type(self.bot), 'received', side_effect=RuntimeError('caído')) as asked:
            for _ in range(5):
                self.shot()
                self.house.now += 5
        self.assertEqual(asked.call_count, 1)


class Envio(Actividad):
    def test_only_what_changes_is_sent_and_a_beat_every_minute(self):
        self.pushed.clear()
        for _ in range(21):
            self.bot.publish(self.house.now)
            self.house.now += 3
        self.assertEqual(len(self.pushed), 1)       # el latido

    def test_each_finished_change_is_an_event_only_once(self):
        self.pushed.clear()
        self.patch()
        self.bot.publish(self.house.now)
        self.start()                                # y tras reiniciar no se repite
        self.bot.publish(self.house.now + 5)
        done = [e for e in self.pushed if e['tipo'] == 'cambio']
        self.assertEqual([(e['ct'], e['que'], e['resultado']) for e in done], [(112, 'Parches', 'hecho')])

    def test_with_loki_down_the_event_is_sent_later(self):
        self.patch()
        with mock.patch.object(type(self.bot), 'push', side_effect=RuntimeError('loki')), self.assertRaises(RuntimeError):
            self.bot.publish(self.house.now)
        self.pushed.clear()
        self.bot.publish(self.house.now + 61)
        self.assertIn('cambio', [e['tipo'] for e in self.pushed])


if __name__ == '__main__':
    unittest.main()
