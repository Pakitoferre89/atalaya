"""Las imágenes que Monitoring construye: cuándo se rehacen, qué se prueba y qué pasa si fallan."""
import json
import re
import unittest
from unittest import mock

from test_plataforma import Plataforma, finding
from test_regresiones import central

import historial
import recuperacion
from bot import propias
from simulador import contenedor

BASE = 'python:3.13-slim-trixie'


class Propias(Plataforma):
    def setUp(self):
        super().setUp()
        self.house.registry[BASE] = 'sha256:py'
        self.house.cts[110].inside['containers']['infra-monitor-ai-1'] = contenedor(
            'infra-monitor-ai', ref='sha256:c', service='ai')
        self.flawed('collector', 'ai')
        self.after = []
        for target, name, value in ((propias, 'newest', lambda now: '51.0.1'),
                                    (self.bot, 'remaining', lambda clone, own: set(self.after))):
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def look(self):
        self.bot.new_homegrown(self.house.now)
        return [o for o in self.state.get('offers', {}).values() if o['kind'] == 'propias']

    def outcome(self):
        return [op.get('resultado') for op in historial.Journal().operations(110) if op['tipo'] == 'propias']

    def apply(self):
        (offer,) = self.look()
        self.bot.execute(offer, self.house.now)

    def built(self):
        return self.house.cts[110].inside.get('built')

    def test_it_is_tried_and_scheduled_once(self):
        (offer,) = self.look()
        self.assertIn('at', offer)
        self.assertEqual(offer['pin'], f'51.0.1 {BASE} sha256:py')
        self.assertIn('Quita 1 fallo grave', self.text())
        self.look()
        self.assertEqual(self.text().count('imágenes propias'), 1)
        self.assertIsNone(self.built())                 # solo se ha construido en el clon

    def test_a_pause_during_the_trial_does_not_lose_it(self):
        """Se probará al acabar la pausa, y no a la semana siguiente."""
        self.bot.policy.pause(self.house.now + 3600, 'telegram')
        self.look()
        self.assertEqual(self.state.get('untried'), ['propias-monitoring'])

    def test_what_is_forgotten_is_offered_again(self):
        (offer,) = self.look()
        ident = next(i for i, o in self.state['offers'].items() if o is offer)
        self.bot.forget(ident, offer)
        self.assertEqual(self.state['offers'], {})
        self.assertEqual(len(self.look()), 1)

    def test_when_there_is_nothing_left_the_card_goes(self):
        self.look()
        self.house.cts[110]['files'][central.FINDINGS] = json.dumps([finding('collector', fix='—'), finding('ai', fix='—')])
        self.assertEqual(self.look(), [])

    def test_without_flaws_with_a_fix_nothing_is_rebuilt(self):
        self.house.cts[110]['files'][central.FINDINGS] = json.dumps([finding('collector', fix='—')])
        self.assertEqual(self.look(), [])

    def test_a_rebuild_that_removes_nothing_is_refused(self):
        self.after = ['CVE-1']
        self.assertEqual(self.look(), [])
        self.assertIn('no quita fallos', self.text())

    def test_it_is_applied_and_checked(self):
        self.apply()
        self.assertEqual((self.outcome(), self.built()), (['hecho'], '51.0.1'))
        self.assertEqual(self.house.faults, [])

    def test_if_it_cannot_cipher_the_machine_returns(self):
        (offer,) = self.look()
        self.house.bad['51.0.1'] = 'mudo'
        self.bot.execute(offer, self.house.now)
        self.assertEqual((self.outcome(), self.built()), (['deshecho'], None))

    def test_the_recipe_keeps_what_was_there_until_it_is_built(self):
        order = propias.recipe('51.0.1', BASE, 'sha256:py', ['b', 'a'])
        self.assertTrue(order.startswith('set -e; rm -rf app.new; cp -a app app.new;'))
        self.assertIsNone(re.search(r'(?:rm|mv|cp|sed -i)[^;]* app/', order))
        self.assertIn('-t a -t b app.new', order)

    def test_the_newest_stable_version_that_has_rested(self):
        def files(day, **more):
            return [dict(upload_time_iso_8601=f'2026-12-{day}T00:00:00Z', yanked=False, **more)]
        answer = dict(releases={'9.0.0': files('01'), '51.0.1': files('04'), '52.0.0': files('22'), '51.0.2': [],
                                '53.0.0rc1': files('01'), '51.0.3': [dict(files('05')[0], yanked=True)]})
        mock.patch.stopall()
        with mock.patch('urllib.request.urlopen') as web:
            web.return_value.__enter__.return_value.read.return_value = json.dumps(answer).encode()
            self.assertEqual(propias.newest(1798020000), '51.0.1')      # 23/12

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
            machine = self.house.cts[110]
            self.assertEqual((machine.lock, self.bot.policy.journal.open(), self.bot.policy.blocks()), ('', [], {}), step)
            self.assertTrue(machine.running, step)
            self.assertIn(machine.inside.get('built'), (None, '51.0.1'), step)
            step += 1
        self.assertGreater(step, 10)

    def tearDown_and_again(self):
        self.doCleanups()
        self.setUp()


del Plataforma

if __name__ == '__main__':
    unittest.main()
