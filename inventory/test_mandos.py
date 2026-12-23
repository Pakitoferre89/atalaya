"""Los mandos de Telegram y la pausa, sobre el Proxmox simulado."""
import json
import unittest
from unittest import mock

from test_regresiones import DAY, FOUR, Escenario, app, central

import historial
import politicas
from simulador import ME

HOUR = 3600


class Mandos(Escenario):
    def order(self, text, **more):
        """Escribe y devuelve lo que contesta."""
        before = len(self.house.messages)
        self.house.write(text, **more)
        self.turn()
        return '\n'.join(self.house.texts()[before:])

    def why(self, ct=112, kind='parches', who='noche', **facts):
        no = self.bot.policy.decide(ct, kind, who, **facts)
        return no and no.code


class Pausa(Mandos):
    def test_nothing_automatic_until_it_ends(self):
        self.assertIsNone(self.why())
        self.assertIn('En pausa hasta', self.order('/pausar 24h'))
        for kind, who in (('parches', 'noche'), ('alta', 'noche'), ('prueba', 'prueba')):
            self.assertEqual(self.why(kind=kind, who=who), 'pausa', kind)
        self.assertEqual(self.why(kind='app', who='programada', now=self.house.now, at=self.house.now), 'pausa')
        self.assertIsNone(self.why(who='boton'))                 # el botón sigue siendo tuyo
        self.assertIsNone(self.why(kind='limpieza'))
        self.house.now += 25 * HOUR
        self.assertIsNone(self.why())

    def test_the_patches_of_that_night_wait_and_the_next_ones_do_not(self):
        self.house.cts[112].inside['pending'] = [('openssl', '1', '2')]
        self.order('/pausar 24h')
        self.start()                                             # aunque se reinicie Atalaya
        self.patches()
        self.assertEqual(self.changes(112), [])
        self.assertIn(102, self.house.copies)                    # las copias no se paran
        self.patches(FOUR + DAY)
        self.assertEqual(self.house.cts[112]['pending'], [])

    def test_what_was_scheduled_goes_to_the_next_night(self):
        self.house.published['adguard'] = '0.108.0'
        self.look()
        self.order('/pausar 1d')
        self.night()
        self.assertEqual(self.house.cts[100]['version'], '0.107.1')
        self.assertIn('no se ha aplicado hoy', self.text())
        self.night(FOUR + DAY)
        self.assertEqual(self.house.cts[100]['version'], '0.108.0')

    def test_news_still_arrive_and_are_tried_when_it_ends(self):
        self.order('/pausar 2h')
        self.house.published['adguard'] = '0.108.0'
        self.look()
        self.assertIn('Sin probar', self.text())
        self.assertNotIn('Se aplicará sola', self.text())
        self.assertFalse([e for e in self.house.touched if 'clone' in e[2]])
        self.house.now += 2 * HOUR
        self.turn()
        self.turn()
        self.assertIn('La pausa ha terminado', self.text())
        self.assertIn('Se aplicará sola', self.text())

    def test_its_end_is_told_only_once(self):
        self.order('/pausar 1h')
        self.house.now += 2 * HOUR
        self.turn()
        self.turn()
        self.assertEqual(self.text().count('La pausa ha terminado'), 1)

    def test_durations(self):
        now = self.house.now
        for text, hours in (('/pausar', 24), ('/pausar 3h', 3), ('/pausar 2d', 48), ('/pausar 5', 5),
                            ('/pausar 90d', 7 * 24), ('/PAUSAR@atalaya_bot 6H', 6)):
            self.house.now = now
            self.order(text)
            data = json.loads((historial.folder() / 'pausa.json').read_text(encoding='utf-8'))
            self.assertEqual(data['hasta'], now + hours * HOUR, text)

    def test_a_wrong_duration_changes_nothing(self):
        for text in ('/pausar mañana', '/pausar 0h', '/pausar -3h', '/pausar 24 horas y media'):
            self.assertIn('/pausar 24h', self.order(text))
        self.assertIsNone(self.why())

    def test_an_order_that_waited_counts_from_when_it_was_written(self):
        self.order('/pausar 2h', at=self.house.now - 3 * HOUR)
        self.assertIsNone(self.why())
        self.assertIn('ya habría terminado', self.text())

    def test_unreadable_means_paused_and_says_so_once(self):
        path = historial.folder() / 'pausa.json'
        path.parent.mkdir(parents=True, exist_ok=True)
        for broken in ('{"hasta"', '[]', '{"hasta": "luego"}'):
            path.write_text(broken, encoding='utf-8')
            self.assertEqual(self.why(), 'pausa', broken)
        self.turn()
        self.turn()
        self.assertEqual(self.text().count('no se puede leer'), 1)
        self.order('/reanudar')
        self.assertIsNone(self.why())

    def test_a_pause_that_cannot_be_saved_is_not_promised(self):
        with mock.patch.object(historial, 'write_atomic', side_effect=OSError('disco lleno')):
            text = self.bot.pause('24h', self.house.now)
        self.assertNotIn('En pausa hasta', text)
        self.assertIn('No se ha podido', text)

    def test_resuming_does_not_unlock_anything(self):
        self.bot.policy.block(112, 'no quedó bien')
        self.order('/pausar 24h')
        text = self.order('/reanudar')
        self.assertIn('Atalaya sigue', text)
        self.assertEqual(self.why(), 'bloqueado')
        self.assertIsNone(self.why(102))

    def test_both_are_in_the_history(self):
        self.order('/pausar 24h')
        self.order('/reanudar')
        self.assertEqual([op['tipo'] for op in historial.Journal().operations()], ['pausa', 'reanudar'])
        self.assertIn('Todos los equipos', '\n'.join(historial.Journal().lines()))


class Quien(Mandos):
    def test_a_stranger_gets_no_answer(self):
        for more in (dict(user=999), dict(chat=999), dict(user=999, chat=999)):
            self.assertEqual(self.order('/pausar 24h', **more), '')
            self.assertEqual(self.order('/estado', **more), '')
        self.assertIsNone(self.why())

    def test_ordinary_messages_are_ignored(self):
        self.assertEqual(self.order('hola'), '')
        self.house.updates.append(dict(update_id=50, message={'from': dict(id=ME), 'chat': dict(id=ME),
                                                              'message_id': 1, 'date': 1}))    # una foto
        self.turn()

    def test_an_unknown_order_lists_the_ones_there_are(self):
        text = self.order('/borrar')
        for name in ('/estado', '/pendientes', '/pausar', '/reanudar'):
            self.assertIn(name, text)

    def test_telegram_is_asked_for_both_messages_and_presses(self):
        asked = []
        post = self.bot.post
        self.bot.post = lambda method, body, *more: asked.append((method, body)) or post(method, body, *more)
        self.turn()
        body = next(b for m, b in asked if m == 'getUpdates')
        self.assertEqual(set(body['allowed_updates']), {'callback_query', 'message'})

    def test_the_menu(self):
        asked = []
        self.bot.post = lambda method, body, *more: asked.append((method, body))
        self.bot.menu()
        method, body = asked[0]
        self.assertEqual(method, 'setMyCommands')
        self.assertEqual({c['command'] for c in body['commands']}, {'estado', 'pendientes', 'pausar', 'reanudar', 'volver', 'app'})
        self.assertEqual(body['scope'], dict(type='chat', chat_id=ME))


class Preguntar(Mandos):
    def test_state(self):
        self.house.cts[150].running = False
        self.house.cts[112].inside['pending'] = [('openssl', '1', '2')]
        self.patches()
        self.bot.policy.block(102, 'no quedó bien')
        text = self.order('/estado')
        for part in ('4 en marcha', '1 parado', 'Tienda', 'bloqueado', 'local-lvm 17 %', 'data2 43 %',
                     'Ahora mismo no hace nada', 'archivos', 'parches', 'hecho'):
            self.assertIn(part, text)
        self.order('/pausar 24h')
        self.assertIn('En pausa hasta', self.order('/estado'))

    def test_state_says_what_affects_us_and_what_is_still_unknown(self):
        self.assertNotIn('por determinar', self.order('/estado'))       # sin nada analizado no se inventa un cero
        rows = [dict(cve=f'CVE-2026-100{n}', paquete='openssl', estado='pendiente') for n in range(3)]
        from bot import mandos
        with mock.patch.object(mandos.fallos, 'records', lambda ct: rows if ct == 112 else []), \
                mock.patch.object(mandos.afectados, 'census', lambda book, attacked=(): book), \
                mock.patch.object(mandos.afectados, 'tally', lambda found: dict(total=len(found), si=1, no=0, pendientes=2, contradicen=0, documentados=2)):
            text = self.order('/estado')
            self.assertIn('1 nos afecta, 0 no, y 2 por determinar', text)
            self.assertIn('2 con documentación, falta comprobar en el equipo', text)

    def test_state_when_the_node_does_not_answer(self):
        self.house.trap = lambda argv: 'falla' if argv[0] in ('pct', 'pvesm', 'lvs') else None
        self.assertIn('No he podido', self.order('/estado'))

    def test_nothing_pending(self):
        self.assertIn('No hay nada pendiente', self.order('/pendientes'))

    def test_pending(self):
        self.house.published['adguard'] = '0.108.0'
        self.house.cts[110].inside['pending'] = [('curl', '1', '2')]
        self.look()
        self.bot.policy.block(112, 'el servicio web no arranca')
        text = self.order('/pendientes')
        for part in ('AdGuard', '23/12 a las 04:30', 'Espera tu botón', 'Monitoring', 'archivos',
                     'el servicio web no arranca'):
            self.assertIn(part, text)

    def test_what_the_night_already_did_is_not_pending(self):
        self.house.cts[112].inside['pending'] = [('openssl', '1', '2')]
        self.look()
        self.assertIn('Parches · archivos', self.order('/pendientes'))
        self.patches()                                           # lo hace el otro programa, no el bot
        self.assertIn('No hay nada pendiente', self.order('/pendientes'))
        card = next(m for m in self.house.messages.values() if '1 parche' in m['text'])
        self.assertIn('Ya está al día', card['text'])            # sin esperar al repaso de cada 6 horas
        self.assertFalse(card.get('keys'))

    def test_an_image_already_updated_by_hand_is_not_pending(self):
        self.state.setdefault('offers', {})['vieja'] = dict(
            kind='imagen', target='archivos|postgres:16-alpine', text='x', made=self.house.now, confirm=False)
        with mock.patch.object(self.bot, 'newest', return_value=('sha256:1', False)):
            self.assertIn('postgres:16-alpine', self.order('/pendientes'))
        with mock.patch.object(self.bot, 'newest', return_value=('sha256:1', True)), \
                mock.patch.dict('bot.programacion.DEPLOY', archivos=dict(ct=112)):
            self.assertNotIn('postgres:16-alpine', self.order('/pendientes'))

    def test_the_picture_already_says_it_all(self):
        sent = []
        post = app.illustrated(lambda method, body, files=None: sent.append((method, body)) or {'message_id': 1},
                               lambda art: b'PNG', {}, lambda: None, 'grafico')
        text = '🔵 <b>Pendiente</b>\n<b>Espera tu botón</b>\n👆 Parches · archivos\n✅ hecho'
        post('sendMessage', dict(chat_id=1, text=text, pie=self.bot.under(text)))
        self.assertEqual(sent[-1][0], 'sendPhoto')
        self.assertEqual(sent[-1][1]['caption'], '🔵 <b>Pendiente</b>')
        self.assertNotIn('pie', sent[-1][1])
        paused = '⏸ <b>En pausa</b>\nNada se instala solo.\n\nPara quitarla antes: /reanudar'
        self.assertEqual(self.bot.under(paused), '⏸ <b>En pausa</b>\nPara quitarla antes: /reanudar')  # se puede tocar
        plain = app.illustrated(lambda method, body, files=None: sent.append((method, body)), None, {}, None, 'texto')
        plain('sendMessage', dict(chat_id=1, text=text, pie='x'))
        self.assertEqual(sent[-1], ('sendMessage', dict(chat_id=1, text=text)))

    def test_every_order_uses_the_short_text(self):
        asked = []
        post = self.bot.post
        self.bot.post = lambda method, body, *more: asked.append(body) or post(method, body, *more)
        self.order('/estado')
        self.assertIn('🟢 <b>Estado de Atalaya</b>', [body.get('pie') for body in asked])

    def test_asking_changes_nothing(self):
        self.house.published['adguard'] = '0.108.0'
        self.look()
        before, offers = len(self.house.touched), json.dumps(self.state['offers'])
        self.order('/estado')
        self.order('/pendientes')
        self.assertEqual(len(self.house.touched), before)
        self.assertEqual(json.dumps(self.state['offers']), offers)


class MientrasTrabaja(Mandos):
    """Una actualización larga no deja al bot callado."""

    def during(self, what):
        """Ejecuta «what» una vez, a mitad de una actualización pulsada con el botón."""
        self.house.published['adguard'] = '0.108.0'
        self.look()
        done = []

        def trap(argv):
            if '--update' in ' '.join(argv) and not done:
                done.append(1)
                self.house.trap = None
                what()
                self.house.trap = trap
        self.house.press('Aplicar ahora', 'AdGuard')
        self.turn()
        self.house.trap = trap
        self.house.press('Confirmar', 'AdGuard')
        self.turn()
        self.assertTrue(done)

    def test_a_question_is_answered_right_away_and_only_once(self):
        def ask():
            self.house.write('/estado')
            self.bot.peek()
            self.bot.peek()
            self.assertIn('actualización · adguard (CT 100)', self.house.texts()[-1])
        self.during(ask)
        self.turn()
        self.start()
        self.turn()
        self.assertEqual(self.text().count('Estado de Atalaya'), 1)
        self.assertIn('🟢 <b>AdGuard', self.text())                 # y lo que hacía acaba bien
        self.assertIn('✅ Terminado', self.text())

    def test_a_press_is_left_for_when_it_finishes(self):
        self.house.cts[112].inside['pending'] = [('curl', '1', '2')]
        with mock.patch.dict(central.CFG, no_parchear=[112]):
            self.during(lambda: (self.house.press('Actualizar', 'archivos'), self.house.write('/pendientes'),
                                 self.bot.peek(), self.assertNotIn('Confirma', self.house.texts()[-1])))
            self.turn()
        self.assertTrue(any('Confirma' in t and 'archivos' in t for t in self.house.texts()))

    def test_pausing_does_not_interrupt_what_is_under_way(self):
        self.during(lambda: (self.house.write('/pausar 24h'), self.bot.peek()))
        self.assertEqual(self.house.cts[100]['version'], '0.108.0')
        self.assertEqual(self.why(), 'pausa')

    def test_it_never_asks_telegram_twice_at_once(self):
        asked = []
        post = self.bot.post

        def nested(method, body, *more):
            if method == 'getUpdates':
                asked.append(1)
                self.bot.peek()             # el otro hilo lo intenta justo ahora
            return post(method, body, *more)
        self.bot.post = nested
        self.bot.poll(self.house.now, wait=0)
        self.assertEqual(len(asked), 1)

    def test_the_helper_survives_anything(self):
        self.bot.post = mock.Mock(side_effect=OSError('sin red'))
        self.assertFalse(self.bot.peek())
        self.bot.post = mock.Mock(side_effect=ValueError('raro'))
        self.assertFalse(self.bot.peek())


class Consola(Mandos):
    def test_from_the_console_too(self):
        with mock.patch.object(app, 'rules', lambda: self.bot.policy):
            app.pause_from_console('3h')
            self.assertEqual(self.why(), 'pausa')
            app.resume_from_console()
        self.assertIsNone(self.why())
        with self.assertRaises(SystemExit), mock.patch.object(app, 'rules', lambda: self.bot.policy):
            app.pause_from_console('mañana')


if __name__ == '__main__':
    unittest.main()
