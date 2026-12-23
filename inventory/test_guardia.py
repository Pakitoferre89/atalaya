"""Atalaya deja señales de vida al guardián y cuenta lo que él ha hecho."""
import json
import threading
import unittest
from unittest import mock

from test_investigador import Vigia

import historial
from bot import fallos


class Guardia(Vigia):
    def notice(self, *kinds, **more):
        rows = [dict(dict(id=f'{n}-{kind}', hora=self.house.now, tipo=kind, motivo='Atalaya no arranca (<parada>)', version='abc', origen='despliegue',
                          cambio='mejora de prueba', ficheros=['bot/parte.py']), **more) for n, kind in enumerate(kinds)]
        historial.write_atomic(historial.folder() / 'guardian.json', json.dumps(dict(estado='recuperado', avisos=rows)))

    def told(self):
        self.said = []
        self.swap(type(self.bot), 'notify', lambda bot, text, *more: self.said.append(text))
        self.bot.tell_guardian(self.house.now)
        return self.said

    def test_every_task_leaves_a_heartbeat(self):
        self.bot.attempt(lambda now: None, self.house.now)
        self.assertAlmostEqual(fallos.load(historial.folder() / 'latido.json')['hora'], self.house.now, delta=61)

    def test_another_thread_does_not_hide_a_hang(self):
        path = historial.folder() / 'latido.json'
        path.unlink(missing_ok=True)
        self.bot.beaten = 0
        thread = threading.Thread(target=self.bot.attempt, args=(lambda now: None, self.house.now))
        thread.start()
        thread.join()
        self.assertFalse(path.exists())

    def test_a_long_chain_of_changes_beats_at_every_step(self):
        path = historial.folder() / 'latido.json'
        op = self.bot.policy.journal.begin(112, 'prueba', 'prueba')
        for act in (lambda: op.step('clon'), lambda: op.finish('probado')):
            self.house.now += 3600
            act()
            self.assertEqual(fallos.load(path)['hora'], self.house.now)

    def test_if_the_heartbeat_cannot_be_written_the_work_goes_on(self):
        done, self.bot.beaten = [], 0
        with mock.patch.object(historial, 'write_atomic', side_effect=OSError('disco lleno')):
            self.assertTrue(self.bot.attempt(lambda now: done.append(now), self.house.now))
        self.assertEqual(len(done), 1)

    def test_a_recovery_is_told_once_with_what_caused_it(self):
        self.notice('recuperado')
        text, = self.told()
        for part in ('ha recuperado Atalaya', '(&lt;parada&gt;)', 'mejora de prueba', 'bot/parte.py', 'datos y el historial no se han tocado'):
            self.assertIn(part, text)
        self.assertEqual(self.told(), [])

    def test_what_the_guardian_already_said_and_routine_notes_are_not_repeated(self):
        self.notice('confianza', 'aviso')
        self.assertEqual(self.told(), [])
        self.notice('sin_salida', dicho=True)
        self.assertEqual(self.told(), [])


if __name__ == '__main__':
    unittest.main()
