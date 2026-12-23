"""Pasar un CT a otra versión de Debian: probado en un clon, con botón y con vuelta atrás."""
import json
import unittest

from test_limpieza import finding
from test_regresiones import Escenario, central

import historial
import recuperacion


class Sistema(Escenario):
    def setUp(self):
        super().setUp()
        self.house.cts[112].inside.update(debian='bookworm', containers={})
        self.house.cts[112]['files'][central.FINDINGS] = json.dumps([finding('libldb2'), finding('vim', 'alta')])

    def look(self):
        self.bot.new_releases(self.house.now)
        return [o for o in self.state.get('offers', {}).values() if o['kind'] == 'sistema']

    def results(self):
        return [op.get('resultado') for op in historial.Journal().operations(112) if op['tipo'] == 'sistema']

    def accept(self):
        self.house.press('Pasar a Debian 13')
        self.turn()
        if not self.results():
            self.house.press('Confirmar')
            self.turn()

    def test_it_is_tried_in_a_clone_and_waits_for_the_button(self):
        (offer,) = self.look()
        self.assertNotIn('at', offer)
        self.assertIn('Debian 12 → 13', self.text())
        self.assertIn('Espera tu botón', self.text())
        self.assertEqual(self.house.cts[112]['debian'], 'bookworm')
        self.look()
        self.assertEqual(self.text().count('Debian 12 → 13'), 1)

    def test_a_pause_during_the_trial_does_not_lose_it(self):
        """Se probará al acabar la pausa, y no a la semana siguiente."""
        self.bot.policy.pause(self.house.now + 3600, 'telegram')
        self.look()
        self.assertEqual(self.state.get('untried'), ['sistema-112'])

    def test_what_is_forgotten_is_offered_again(self):
        (offer,) = self.look()
        ident = next(i for i, o in self.state['offers'].items() if o is offer)
        self.bot.forget(ident, offer)
        self.assertEqual(self.state['offers'], {})
        self.assertEqual(len(self.look()), 1)

    def test_with_the_button_it_changes_and_stays(self):
        self.look()
        self.accept()
        self.assertEqual((self.house.cts[112]['debian'], self.results()), ('trixie', ['hecho']))
        self.assertEqual(self.house.faults, [])

    def test_if_a_service_does_not_come_back_the_machine_returns(self):
        self.look()
        self.house.bad[('debian', 'trixie')] = 'servicio'
        self.accept()
        self.assertEqual((self.house.cts[112]['debian'], self.results()), ('bookworm', ['deshecho']))

    def test_if_the_clone_fails_it_is_not_offered(self):
        self.house.bad[('debian', 'trixie')] = 'puerto'
        self.assertEqual(self.look(), [])
        self.assertIn('La prueba en un clon ha fallado', self.text())

    def test_only_where_there_is_something_to_win_and_nothing_foreign(self):
        for change in (dict(debian='trixie'), dict(foreign='deb https://otro.example/debian bookworm main')):
            self.setUp()
            self.house.cts[112].inside.update(change)
            self.assertEqual(self.look(), [], change)
        self.setUp()
        self.house.cts[112]['files'][central.FINDINGS] = '[]'
        self.assertEqual(self.look(), [])

    def test_with_containers_it_is_left_alone(self):
        self.house.cts[112].inside['containers'] = self.house.cts[102]['containers']
        self.assertEqual(self.look(), [])

    def test_machines_with_applications_are_left_alone(self):
        self.house.cts[102].inside['debian'] = self.house.cts[100].inside['debian'] = 'bookworm'
        for ct in (100, 102):
            self.house.cts[ct]['files'][central.FINDINGS] = json.dumps([finding('libldb2')])
        self.assertEqual([o['target'] for o in self.look()], ['112'])

    def test_cut_at_any_step_it_ends_whole(self):
        """Un corte en cada orden: al volver, o está todo hecho o como antes, sin candados ni nada a medias."""
        step = 0
        while True:
            self.tearDown_and_again() if step else None
            offer = self.look()[0]
            count, limit = [0], step

            def trap(argv):
                count[0] += 1
                return 'corte después' if count[0] == limit + 1 else None
            self.house.trap = trap
            try:
                self.bot.execute(offer, self.house.now)
            except BaseException as exc:
                if type(exc).__name__ != 'Corte':
                    raise
            finished = count[0] <= limit
            self.house.trap = None
            if finished:
                break
            self.house.reboot()
            recuperacion.recover(central.Node(), self.bot.policy, self.house.sleep, self.house.now)
            machine = self.house.cts[112]
            self.assertEqual((machine.lock, self.bot.policy.journal.open(), self.bot.policy.blocks()), ('', [], {}), step)
            self.assertTrue(machine.running, step)
            self.assertIn(machine.inside['debian'], ('bookworm', 'trixie'), step)
            step += 1
        self.assertGreater(step, 10)

    def tearDown_and_again(self):
        self.doCleanups()
        self.setUp()


if __name__ == '__main__':
    unittest.main()
