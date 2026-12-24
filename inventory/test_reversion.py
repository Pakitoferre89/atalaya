"""El botón «Volver atrás», contra el Proxmox simulado."""
import unittest

from test_limpieza import PLAIN, Limpieza, finding
from test_regresiones import DAY, FOUR, Escenario

import historial


class Vuelta(Escenario):
    def ops(self, ct, kind):
        return [op for op in historial.Journal().operations(ct) if op.get('tipo') == kind]

    def press(self, label, containing=''):
        ident = self.house.press(label, containing)
        self.bot.poll(self.house.now, wait=0)
        return ident

    def last(self):
        return self.house.texts()[-1]

    def go_back(self, containing=''):
        self.press('Volver atrás', containing)
        self.house.now += 60
        self.press('Volver atrás', 'Qué vuelve')


class ElEquipoEntero(Vuelta):
    def setUp(self):
        super().setUp()
        self.house.cts[112].inside['pending'] = [('zlib', '1', '2')]
        self.bot.patch(112, 'archivos')
        self.house.now += 3 * 3600

    def something_else(self):
        def work(op):
            self.bot.secured(op, 112, self.house.now, [])
            return '🟢', 'hecho', {}
        self.bot.change(112, 'sobra', 'otra cosa', work)

    def test_the_result_card_brings_the_button(self):
        self.press('Volver atrás', 'Parches')
        text = self.last()
        for part in ('zlib 1 → 2', 'el equipo entero', 'las últimas 3 horas', 'se pierde todo lo guardado', 'Hasta cuándo',
                     'no volverá a aplicarse solo'):
            self.assertIn(part, text)
        self.assertEqual(self.ops(112, 'reversion'), [])          # solo lo ha explicado

    def test_confirmed_it_goes_back_and_is_written_down(self):
        self.go_back('Parches')
        self.assertEqual(self.house.cts[112].inside['pending'], [('zlib', '1', '2')])
        (op,) = self.ops(112, 'reversion')
        self.assertEqual((op['resultado'], op['quien'], op['manera']), ('hecho', 'boton', 'snapshot'))
        self.assertIn('revertida', [step for step, _ in self.ops(112, 'parches')[0]['pasos']])
        self.assertEqual(self.house.faults, [])

    def test_the_same_patches_do_not_come_back_that_night(self):
        self.go_back('Parches')
        self.patches()
        self.assertEqual(len(self.ops(112, 'parches')), 1)
        self.house.cts[112].inside['pending'] = [('zlib', '1', '3')]       # sale otra versión: eso ya es distinto
        self.patches(self.house.now + DAY)
        self.assertEqual(len(self.ops(112, 'parches')), 2)

    def test_cancel_leaves_everything_as_it_is(self):
        self.press('Volver atrás', 'Parches')
        self.press('Cancelar', 'Qué vuelve')
        self.assertEqual((self.ops(112, 'reversion'), self.house.cts[112].inside['pending']), ([], []))

    def test_twice_is_not_possible(self):
        self.go_back('Parches')
        self.press('Volver atrás', 'Parches')
        self.assertIn('ya se deshizo', self.last())

    def test_going_back_can_be_undone_too(self):
        self.go_back('Parches')
        self.house.now += 600
        self.go_back('vuelta atrás hecha')
        self.assertEqual(self.house.cts[112].inside['pending'], [])

    def test_without_its_snapshot_it_says_so(self):
        self.house.cts[112].snaps.clear()
        self.press('Volver atrás', 'Parches')
        self.assertIn('ya se ha borrado', self.last())

    def test_what_came_later_is_said_and_undone_with_it(self):
        self.something_else()
        self.press('Volver atrás', 'zlib')
        self.assertIn('También se deshace</b> lo que vino después: quitar lo que sobra', self.last())
        self.press('Volver atrás', 'Qué vuelve')
        for kind in ('parches', 'sobra'):
            self.assertIn('revertida', [s for s, _ in self.ops(112, kind)[0]['pasos']])

    def test_new_patches_take_the_place_of_the_old_snapshot_and_it_is_not_offered(self):
        self.house.cts[112].inside['pending'] = [('curl', '7', '8')]
        self.bot.patch(112, 'archivos')
        self.assertEqual(self.bot.list_back(self.house.now)[0].count('archivos'), 1)

    def test_if_something_else_changed_since_it_was_explained_it_stops(self):
        self.press('Volver atrás', 'Parches')
        self.something_else()
        self.press('Volver atrás', 'Qué vuelve')
        self.assertIn('Ha cambiado algo', self.text())
        self.assertEqual(self.house.cts[112].inside['pending'], [])

    def test_if_going_back_does_not_work_it_stays_as_it_was_a_moment_ago(self):
        old = self.ops(112, 'parches')[0]['snapshot']
        self.house.cts[112].snaps[old][0]['ports'].discard('22')
        self.go_back('Parches')
        self.assertEqual(self.ops(112, 'reversion')[0]['resultado'], 'deshecho')
        self.assertEqual(self.house.cts[112].inside['pending'], [])
        self.assertIn('no se ha vuelto atrás', self.text())

    def test_a_blocked_machine_is_not_touched(self):
        self.press('Volver atrás', 'Parches')
        self.bot.policy.block(112, 'mal', None, 'x')
        self.press('Volver atrás', 'Qué vuelve')
        self.assertEqual(self.ops(112, 'reversion')[0]['resultado'], 'impedida')

    def test_the_command_lists_what_can_be_undone(self):
        self.house.write('/volver')
        self.bot.poll(self.house.now, wait=0)
        self.assertIn('archivos · parches', self.last())
        self.press('1. archivos · parches')
        self.assertIn('Qué vuelve', self.last())

    def test_after_two_days_there_is_nothing_to_undo(self):
        self.house.now += 2 * DAY
        self.house.write('/volver')
        self.bot.poll(self.house.now, wait=0)
        self.assertIn('No hay nada que deshacer', self.last())


class LosPaquetes(Limpieza, Vuelta):
    def setUp(self):
        super().setUp()
        self.look()
        self.press('Aplicar ahora', 'quitar programas')
        self.press('Confirmar', 'quitar programas')
        self.assertNotIn('libxml2', self.packages())

    def test_they_come_back_with_their_version_and_settings_and_no_data_is_lost(self):
        (op,) = self.ops(112, 'sobra')
        self.assertIn('libxml2=1', op['quitados'])
        self.go_back('programas que sobraban')
        self.assertIn('no se toca ninguno', ' '.join(self.house.texts()))
        self.assertIn('libxml2', self.packages())
        self.assertEqual(self.ops(112, 'reversion')[0]['manera'], 'paquetes')

    def test_the_same_cleaning_does_not_go_in_alone_again(self):
        self.go_back('programas que sobraban')
        self.state['seen'].clear()
        offer = self.look()['112']
        self.assertNotIn('at', offer)

    def test_nor_when_the_same_is_asked_for_in_another_way(self):
        self.go_back('programas que sobraban')
        self.state['seen'].clear()
        self.put(112, self.house.cts[112].inside['packages'], finding('libxml2', 'alta'))      # hoy solo falla uno de los dos
        offer = self.look()['112']
        self.assertNotIn('at', offer)
        self.assertIn('no se repite sin ti', offer['text'])

    def test_one_already_scheduled_stops_being_so(self):
        self.go_back('programas que sobraban')
        kept = self.state['vetoed'].pop('sobra:112')
        self.state['seen'].clear()
        self.assertIn('at', self.look()['112'])
        self.state['vetoed']['sobra:112'] = kept
        self.bot.run_due(self.house.now)
        offer = self.look()['112']
        self.assertNotIn('at', offer)
        self.assertIn('no se repite sin ti', self.house.texts()[-1] + self.last())
        before = self.packages()
        self.bot_until(FOUR + 7200)
        self.assertEqual(self.packages(), before)
        self.press('Aplicar ahora', 'no se repite sin ti')          # con su botón, sí
        self.press('Confirmar', 'no se repite sin ti')
        self.assertNotIn('libxml2', self.packages())

    def test_if_debian_no_longer_has_that_version_the_whole_machine_goes_back(self):
        self.house.mirror['libxml2'] = '9'
        self.press('Volver atrás', 'programas que sobraban')
        self.assertIn('el equipo entero', self.last())


class LaVersion(Vuelta):
    """La tienda recibe código nuevo con el botón de «Desplegar»."""
    def setUp(self):
        super().setUp()
        self.before = 'aaa0001'
        self.house.cts[102].inside['code'] = 'aaa0001'
        self.house.registry['codigo'] = 'fff0001'
        self.house.github = dict(sha='f00d001', main='aaa0001', state='merged')
        self.start()
        self.look()
        self.press('Desplegar', 'ienda')
        self.press('Confirmar', 'ienda')
        self.assertEqual(self.house.cts[102]['code'], 'fff0001')

    def test_the_previous_version_comes_back_without_touching_the_data(self):
        self.house.cts[102].inside['rows'] += 5
        rows = self.house.cts[102]['rows']
        self.press('Volver atrás', 'Desplegado')
        self.assertIn('no se toca ninguno', self.last())
        self.press('Volver atrás', 'Qué vuelve')
        self.assertEqual((self.house.cts[102]['code'], self.house.cts[102]['rows']), (self.before, rows))
        self.assertNotIn(('rollback'), [w.split()[0] for w in self.changes(102)])

    def test_if_the_old_images_are_gone_the_whole_machine_goes_back_and_says_what_is_lost(self):
        self.house.pruned = True
        self.press('Volver atrás', 'Desplegado')
        self.assertIn('se pierde todo lo guardado', self.last())

    def test_if_the_previous_version_does_not_work_any_more_todays_stays(self):
        answers = iter([['no arranca con estos datos'], []])
        self.bot.started = lambda spec: next(answers)
        self.go_back('Desplegado')
        self.assertEqual(self.house.cts[102]['code'], 'fff0001')
        self.assertEqual(self.ops(102, 'reversion')[0]['resultado'], 'deshecho')
        self.assertIn('Sigue la que había', self.text())

    def test_if_neither_works_it_is_blocked_for_you(self):
        self.bot.started = lambda spec: ['no arranca']
        self.go_back('Desplegado')
        self.assertIn('102', self.bot.policy.blocks())

    def test_a_cut_while_going_back_leaves_the_machine_as_it_was(self):
        self.press('Volver atrás', 'Desplegado')
        order = self.house.exec
        def cut(ct, argv, input):
            if 'git reset --hard aaa0001' in ' '.join(argv):
                order(ct, argv, input)
                raise KeyboardInterrupt
            return order(ct, argv, input)
        self.house.exec = cut
        with self.assertRaises(KeyboardInterrupt):
            self.press('Volver atrás', 'Qué vuelve')
        self.house.exec = order
        self.start()
        self.turn()
        self.assertEqual(self.house.cts[102]['code'], 'fff0001')
        self.assertEqual(self.bot.policy.journal.open(), [])

    def test_the_same_code_is_not_offered_to_go_in_alone(self):
        self.go_back('Desplegado')
        self.look()
        self.assertFalse([o for o in self.state['offers'].values() if o['kind'] == 'desplegar' and 'at' in o])


if __name__ == '__main__':
    unittest.main()
