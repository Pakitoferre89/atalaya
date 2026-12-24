"""Pruebas de telegram-elite.py con Prometheus y Telegram simulados."""
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import urllib.error
import urllib.parse
import sys
from pathlib import Path
from unittest import mock

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root))
import ajustes
spec = importlib.util.spec_from_file_location('avisos', root / 'telegram-elite.py')
avisos = importlib.util.module_from_spec(spec)
spec.loader.exec_module(avisos)
os.environ['ATALAYA_CONFIG'] = str(Path(__file__).with_name('config-pruebas.json'))
avisos.GRAFANA = 'https://192.168.1.14'      # lo que la instalación escribe en la copia
avisos.MONITORING = '192.168.1.14'

NOW = 1797715200  # 2026-12-19 22:20 en Madrid (21:20 UTC)
NAMES = {'ct-102': 'Tienda', 'ct-100': 'adguard'}


def alert(name, state='firing', value='1', **labels):
    return {'labels': dict(labels, alertname=name), 'state': state, 'value': value,
            'activeAt': '2026-12-19T21:14:00.123456789Z'}


def down(route='NPM'):
    return alert('ServicioInaccesible', web='academia.ejemplo.es',
                 instance='academia.ejemplo.es', ruta=route)


class Bot:
    def __init__(self):
        self.sent = []
        self.broken = False

    def __call__(self, message):
        if self.broken:
            raise OSError('sin red')
        self.sent.append(message)


class Base(unittest.TestCase):
    def setUp(self):
        self.state, self.bot = {}, Bot()

    def cycle(self, alerts=(), patches=(), minute=0):
        avisos.cycle(self.state, list(alerts), list(patches), NAMES, self.bot, NOW + 60 * minute)
        return self.bot.sent


class Selection(Base):
    def test_minor_alerts_are_ignored(self):
        noise = [alert(n, equipo='ct-102') for n in
                 ('AvisoCritico', 'ActualizacionesDeSeguridad', 'CPUAlta',
                  'CloudflareDesactualizado', 'NginxSinEstado')]
        self.assertEqual(self.cycle(noise), [])

    def test_pending_alerts_are_not_announced(self):
        self.assertEqual(self.cycle([alert('AgenteSinDatos', 'pending', equipo='ct-102')]), [])

    def test_a_successful_patch_is_not_news(self):
        patch = {'equipo': 'ct-100', 'dependencia': 'Actualizado', 'version': '21',
                 'declarada': '2026-12-19'}
        self.assertEqual(self.cycle(patches=[patch]), [])

    def test_patch_problems_are_graded_and_sent_only_once(self):
        bad = {'equipo': 'ct-100', 'dependencia': 'REVISAR A MANO, falta nginx', 'version': '0',
               'declarada': '2026-12-19'}
        undone = dict(bad, equipo='ct-102', dependencia='Deshecho: puerto 80')
        self.cycle(patches=[bad, undone])
        self.cycle(minute=1)
        for minute in range(2, 8):
            self.cycle(patches=[bad, undone], minute=minute)
        self.assertEqual(len(self.bot.sent), 2)
        texts = {m['text'].split('\n')[0] for m in self.bot.sent}
        self.assertEqual(texts, {'🔴 <b>CRÍTICO · Parche para revisar a mano</b>',
                                 '🟠 <b>ATENCIÓN · Parche no aplicado</b>'})


class Internet(Base):
    def test_a_link_down_is_critical_and_recovers(self):
        avisos.cycle(self.state, [], [], NAMES, self.bot, NOW, [{'nombre': 'WAN_DHCP'}])
        self.assertEqual(self.bot.sent[0]['text'].split('\n')[:2],
                         ['🔴 <b>CRÍTICO · Salida a Internet caída</b>', 'WAN_DHCP'])
        for minute in range(1, 4):
            self.cycle(minute=minute)
        self.assertIn('RESUELTO', self.bot.sent[1]['text'])

    def test_without_opnsense_only_the_cause_is_said_and_with_its_own_advice(self):
        for down, subject, advice in ((('Router', 'Internet', 'DNS'), 'Router', 'encendido'),
                                      (('Internet', 'DNS'), 'Internet', 'la línea'), (('DNS',), 'DNS', 'servidor DNS')):
            found = avisos.current([], [], NAMES, NOW, [{'nombre': name} for name in down])
            self.assertEqual([item['subject'] for item in found.values()], [subject])
            item, = found.values()
            self.assertIn(advice, item['advice'])
            self.assertNotIn('OPNsense', item['advice'])

    def test_it_waits_three_minutes_before_calling_a_link_down(self):
        asked = []

        def get(url):
            asked.append(urllib.parse.unquote_plus(url))
            return {'alerts': []} if url.endswith('alerts') else {'result': []}

        with tempfile.TemporaryDirectory() as tmp:
            avisos.run(Path(tmp) / 'state.json', get, self.bot, NOW)
        self.assertTrue(any('max_over_time(infra_gateway[3m]) == 0' in url for url in asked))


class Cards(Base):
    def test_web_down_on_both_routes_is_one_card_with_buttons(self):
        sent = self.cycle([down('NPM'), down('DNS local')])
        self.assertEqual(len(sent), 1)
        text = sent[0]['text']
        self.assertTrue(text.startswith('🔴 <b>CRÍTICO · Web caída</b>\nacademia.ejemplo.es'))
        self.assertIn('<blockquote>', text)
        self.assertNotIn('<pre>', text)  # Telegram le pone un recuadro «copiar»
        self.assertIn('<b>Desde:</b> 22:14 · hace 6 min', text)
        self.assertIn('DNS local, NPM', text)
        self.assertEqual([(b['text'], b['url']) for b in sent[0]['buttons']],
                         [('Abrir panel', 'https://192.168.1.14/d/infra-inicio'),
                          ('Abrir web', 'https://academia.ejemplo.es')])

    def test_machines_use_their_names_and_share_a_card(self):
        sent = self.cycle([alert('ContenedorDetenido', equipo='ct-102', contenedor='tienda-db-1'),
                           alert('ServicioFallido', equipo='ct-102', servicio='ssh.service')])
        self.assertEqual(len(sent), 1)
        self.assertIn('\nTienda\n', sent[0]['text'])
        self.assertIn('tienda-db-1', sent[0]['text'])
        self.assertIn('ssh.service', sent[0]['text'])
        self.assertNotIn('ct-102', sent[0]['text'])

    def test_disk_shows_how_full_it_is(self):
        sent = self.cycle([alert('RecursosElevados', value='9.13e+01', equipo='ct-100')])
        self.assertIn('ATENCIÓN', sent[0]['text'])
        self.assertIn('91 %', sent[0]['text'])

    def test_text_from_labels_is_escaped(self):
        sent = self.cycle([alert('ServicioFallido', equipo='x', servicio='<b>&')])
        self.assertIn('&lt;b&gt;&amp;', sent[0]['text'])


class Lifecycle(Base):
    def test_no_repeats_while_it_lasts(self):
        for minute in range(300):
            self.cycle([down()], minute=minute)
        self.assertEqual(len(self.bot.sent), 1)

    def test_resolved_after_three_quiet_cycles_with_duration(self):
        self.cycle([down()])
        self.cycle(minute=10)
        self.cycle(minute=11)
        self.assertEqual(len(self.bot.sent), 1)
        self.cycle(minute=12)
        self.assertEqual(len(self.bot.sent), 2)
        self.assertTrue(self.bot.sent[1]['text'].startswith('🟢 <b>RESUELTO · Web caída</b>'))
        self.assertIn('<b>Duración:</b> 16 min', self.bot.sent[1]['text'])

    def test_a_blink_does_not_announce_anything(self):
        self.cycle([down()])
        self.cycle(minute=1)
        self.cycle([down()], minute=2)
        self.assertEqual(len(self.bot.sent), 1)

    def test_a_failed_send_is_retried_in_order(self):
        self.bot.broken = True
        self.cycle([down()])
        self.bot.broken = False
        self.assertEqual(len(self.cycle([down()], minute=1)), 1)

    def test_nothing_is_resolved_when_prometheus_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'avisos/state.json'

            def broken(url):
                raise OSError('caído')

            avisos.save(path, {'open': {'x': {}}, 'queue': []})
            for _ in range(5):
                with self.assertRaises(OSError):
                    avisos.run(path, broken, self.bot, NOW)
            self.assertIn('x', json.loads(path.read_text(encoding='utf-8'))['open'])


def reader(incidents=(), attacks=(), secrets=(), guard=1, broken=False, webs=(), blocks=(),
           pending=(), who=(), answers=(), proxy=()):
    """Loki y Prometheus simulados: cada consulta contesta según lo que pide."""
    def rows(items):
        return {'result': [{'metric': labels, 'value': [0, str(value)]} for labels, value in items]}

    def get(url):
        text = urllib.parse.unquote_plus(url)
        if url.endswith('alerts'):
            return {'alerts': []}
        if 'loki' in url and broken:
            raise OSError('sin Loki')
        if 'infra_incident' in text:
            return rows(incidents)
        if 'infra_guard' in text:
            return rows([({}, guard)] if guard else [])
        if 'infra_waf' in text and 'web,estado' in text:
            return rows(answers)
        if 'infra_web' in text:
            return rows(proxy)
        if 'infra_waf' in text and 'web,ip' in text:
            if who is None:
                raise OSError('esta consulta falla')
            return rows(who)
        if 'infra_waf' in text:
            return rows(blocks if '[24h]' in text else attacks)
        if 'job="npm"' in text:
            return rows(secrets)
        if 'probe_success' in text:
            return rows(webs)
        if 'infra_seguridad' in text:
            return rows(pending)
        return {'result': []}
    return get


class Events(unittest.TestCase):
    """Lo que pasa en las webs y en Cloudflare."""

    def setUp(self):
        self.bot = Bot()
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name) / 'state.json'

    def tearDown(self):
        self.folder.cleanup()

    def run_at(self, minute=0, cloudflare=True, **data):
        avisos.run(self.path, reader(**data), self.bot, NOW + 60 * minute, cloudflare=cloudflare)
        return [m['text'] for m in self.bot.sent]

    def test_a_traffic_peak_is_a_warning_with_the_figure(self):
        sent = self.run_at(incidents=[({'tipo': 'Pico de tráfico', 'web': 'a.es',
                                        'cantidad': '420'}, 1)])
        self.assertEqual(len(sent), 1)
        self.assertTrue(sent[0].startswith('🟠 <b>ATENCIÓN · Muchas peticiones</b>\na.es'))
        self.assertIn('420 en 1 min', sent[0])

    def test_tried_passwords_name_the_address_and_the_webs(self):
        sent = self.run_at(incidents=[({'tipo': 'Accesos denegados', 'ip': '8.8.8.8',
                                        'web': 'v.es', 'cantidad': '25'}, 1)])
        self.assertIn('Contraseñas probadas', sent[0])
        self.assertIn('8.8.8.8', sent[0])
        self.assertIn('25 rechazos en 5 min en v.es', sent[0])

    def test_monitoring_itself_is_not_an_attacker(self):
        self.assertEqual(self.run_at(incidents=[({'tipo': 'Accesos denegados', 'ip': '192.168.1.14',
                                                  'web': 'v.es', 'cantidad': '25'}, 1)]), [])

    def test_my_own_public_address_is_not_an_attacker(self):
        mine = [({'tipo': 'Accesos denegados', 'ip': '203.0.113.7', 'web': 'v.es',
                  'cantidad': '13'}, 1)]
        self.assertIn('203.0.113.7', self.run_at(incidents=mine)[0])      # sin declararla, avisa
        self.bot.sent.clear()
        avisos.OWN = ('203.0.113.7',)
        try:
            self.assertEqual(self.run_at(minute=600, incidents=mine), [])
        finally:
            avisos.OWN = ()

    def test_an_answered_secret_to_my_own_address_is_not_announced(self):
        avisos.OWN = ('203.0.113.7',)
        try:
            queries = []
            avisos.events(lambda query: queries.append(query) or [], NOW)
        finally:
            avisos.OWN = ()
        self.assertTrue(any(r'ip!~`203\.0\.113\.7`' in q for q in queries))

    def test_a_new_server_error_is_left_to_investigate(self):
        errors = [({'tipo': 'Errores 5xx', 'web': 'v.es', 'cantidad': '13'}, 1)]
        self.run_at(incidents=errors)
        state = json.loads(self.path.read_text(encoding='utf-8'))
        self.assertEqual([i['web'] for i in state['investigar']], ['v.es'])
        self.assertEqual(state['investigar'][0]['hora'], NOW)
        self.run_at(minute=5, incidents=errors)               # dentro del cooldown: no se repite
        state = json.loads(self.path.read_text(encoding='utf-8'))
        self.assertEqual(len(state['investigar']), 1)

    def test_other_incidents_are_not_investigated(self):
        self.run_at(incidents=[({'tipo': 'Pico de tráfico', 'web': 'v.es', 'cantidad': '420'}, 1),
                               ({'tipo': 'Accesos denegados', 'ip': '8.8.8.8', 'web': 'v.es',
                                 'cantidad': '25'}, 1)])
        state = json.loads(self.path.read_text(encoding='utf-8'))
        self.assertEqual(state.get('investigar', []), [])

    def test_an_attack_and_an_answered_secret(self):
        sent = self.run_at(attacks=[({'web': 'm.es'}, 63)],
                           secrets=[({'web': 's.es', 'ip': '1.1.1.1', 'ruta': '/.env',
                                      'estado': '200'}, 1)])
        text = '\n'.join(sent)
        self.assertIn('Ataque en Cloudflare', text)
        self.assertIn('63 bloqueos en 10 min', text)
        self.assertIn('🔴 <b>CRÍTICO · Secretos respondidos</b>', text)
        self.assertIn('/.env', text)

    def attack(self, who, value=66, **more):
        names = {'US': 'Estados Unidos', 'NL': 'Países Bajos'}
        with mock.patch.object(avisos, 'COUNTRIES', names):
            self.run_at(attacks=[({'web': 'm.es'}, value)],
                        who=who and [({'web': 'm.es', 'ip': ip, 'pais': country}, n) for ip, country, n in who], **more)
        return self.bot.sent[0]

    def test_an_attack_says_which_address_it_comes_from(self):
        sent = self.attack([('198.51.100.7', 'US', 66)])
        self.assertIn('<b>IP:</b> <code>198.51.100.7</code> · Estados Unidos', sent['text'])
        self.assertIn(('warn', '66 bloqueos en 10 min', '198.51.100.7 · Estados Unidos'), sent['art']['rows'])
        self.assertNotIn('mirar quién es', sent['text'])
        self.assertIn('<code>198.51.100.7</code>', avisos.caption(sent['text']))     # el pie de la imagen: para copiarla

    def test_an_attack_from_several_addresses_names_the_worst_ones(self):
        sent = self.attack([('198.51.100.1', 'NL', 9), ('198.51.100.2', 'US', 40), ('198.51.100.3', 'XX', 8),
                            ('198.51.100.4', 'US', 5)])
        lines = [row[1:] for row in sent['art']['rows']]
        self.assertEqual(lines[:4], [('66 bloqueos en 10 min', '9 de ellos, desde otras IP'),
                                     ('198.51.100.2', 'Estados Unidos · 40 bloqueos'),
                                     ('198.51.100.1', 'Países Bajos · 9 bloqueos'),
                                     ('198.51.100.3', 'XX · 8 bloqueos')])
        self.assertIn('<code>198.51.100.2</code> · Estados Unidos · 40 bloqueos', sent['text'])

    def test_a_long_address_also_reaches_the_caption(self):
        self.assertIn('<code>2001:db8::7</code>', avisos.caption(self.attack([('2001:db8::7', 'NL', 66)])['text']))

    def test_if_the_blocked_address_is_mine_it_says_so(self):
        with mock.patch.object(avisos, 'OWN', ('203.0.113.7',)):
            self.assertIn('<code>203.0.113.7</code> · es tu IP', self.attack([('203.0.113.7', 'US', 66)])['text'])

    def test_without_the_address_the_attack_is_still_announced(self):
        self.assertIn('66 bloqueos en 10 min', self.attack(None)['text'])

    def test_an_attack_together_with_a_secret_keeps_the_address(self):
        sent = self.attack([('198.51.100.7', 'US', 66)],
                           secrets=[({'web': 'm.es', 'ip': '1.1.1.1', 'ruta': '/.env', 'estado': '200'}, 1)])
        self.assertIn('• Ataque en Cloudflare: 66 bloqueos en 10 min · <code>198.51.100.7</code>', avisos.caption(sent['text']))
        self.assertIn(('bad', 'Ataque en Cloudflare', '66 bloqueos en 10 min · 198.51.100.7'), sent['art']['rows'])
        self.assertNotIn('hacer nada', sent['text'])             # el otro aviso sí pide algo

    def test_the_countries_reach_the_copy_inside_monitoring(self):
        source = (root / 'telegram-elite.py').read_text(encoding='utf-8')
        self.assertIn('Estados Unidos', avisos.countries()['US'])
        self.assertIn("'US': 'Estados Unidos'", ajustes.localize(source, COUNTRIES=avisos.countries()))

    def test_an_attack_on_a_web_that_is_not_live_is_not_announced(self):
        attacks = [({'web': 'viva.es'}, 63), ({'web': 'apagada.es'}, 63),
                   ({'web': 'sin-publicar.es'}, 63)]
        sent = self.run_at(attacks=attacks,
                           webs=[({'web': 'viva.es'}, 1), ({'web': 'apagada.es'}, 0)])
        self.assertEqual(len(sent), 1)
        self.assertIn('viva.es', sent[0])

    def test_an_attack_is_said_once_a_day(self):
        attack = [({'web': 'm.es'}, 63)]
        self.run_at(attacks=attack)
        self.run_at(5 * 60, attacks=attack)
        self.assertEqual(len(self.bot.sent), 1)
        self.run_at(25 * 60, attacks=attack)
        self.assertEqual(len([m for m in self.bot.sent if 'Ataque' in m['text']]), 2)

    def test_blind_collection_is_announced(self):
        self.assertIn('Cloudflare sin recogida', self.run_at(guard=0)[0])

    def test_not_repeated_for_four_hours_and_never_resolved(self):
        secret = [({'web': 's.es', 'ip': '1.1.1.1', 'ruta': '/.env', 'estado': '200'}, 1)]
        for minute in range(0, 239, 7):
            self.run_at(minute, secrets=secret)
        self.run_at(239)
        self.assertEqual(len(self.bot.sent), 1)
        self.run_at(241, secrets=secret)
        self.assertEqual(len(self.bot.sent), 2)

    def test_the_queries_say_what_counts(self):
        asked = []
        real = reader()

        def get(url):
            asked.append(urllib.parse.unquote_plus(url))
            return real(url)

        avisos.run(self.path, get, self.bot, NOW)
        text = '\n'.join(asked)
        for part in ('estado="Nueva"', '>= 50', 'estado=~"2.."', 'ip!="192.168.1.14"', '.env',
                     'cloudflare="OK"'):
            self.assertIn(part, text)

    def test_without_loki_the_rest_still_works(self):
        self.assertEqual(self.run_at(broken=True, attacks=[({'web': 'm.es'}, 63)]), [])

    def test_the_summary_counts_patches_that_carry_a_time(self):
        patch = {'equipo': 'ct-102', 'dependencia': 'Actualizado', 'version': '2',
                 'declarada': '2026-12-19 18:46'}
        card = avisos.summary(lambda expr: [], lambda expr: [], [patch], NAMES, [], NOW + 3600)
        self.assertIn('Tienda — Actualizado', card['text'])

    def test_the_summary_has_one_patch_per_line_and_air_between_sections(self):
        patches = [{'equipo': 'ct-102', 'dependencia': state, 'declarada': '2026-12-19 18:46'}
                   for state in ('Actualizado', 'Actualizado y reiniciado')]
        text = avisos.summary(lambda expr: [], lambda expr: [], patches, NAMES, [], NOW + 3600)['text']
        self.assertIn('<blockquote>• Tienda — Actualizado\n• Tienda — Actualizado y reiniciado</blockquote>',
                      text)
        for label in ('\n\n🌐 <b>Webs:</b>', '\n\n🔧 <b>Parches de ayer y hoy</b>\n',
                      '\n\n🔒 <b>Seguridad pendiente:</b> nada'):
            self.assertIn(label, text)

    def test_the_summary_without_patches_says_none(self):
        text = avisos.summary(lambda expr: [], lambda expr: [], [], NAMES, [], NOW)['text']
        self.assertIn('<b>Parches de ayer y hoy</b>\nninguno', text)

    def alone(self, now=NOW, **cambia):
        repaso = dict(hora=NOW - 1800, cambios=4, fallidos=1, eliminadas=12, investigadas=2, resueltas=1, sin_ejecutar=[], total=3)
        own = dict(aprobacion=2, verificar=0, repaso=dict(repaso, **cambia))
        return avisos.summary(lambda expr: [], lambda expr: [], [], NAMES, [], now, own=own)

    def test_the_summary_tells_what_was_done_alone(self):
        card = self.alone()
        self.assertIn('🤖 <b>Por su cuenta:</b> 4 cambios correctos, 1 fallido, 12 fallos eliminados y verificados', card['text'])
        self.assertIn('2 problemas investigados, 1 resuelto', card['text'])
        self.assertIn('Queda: 3 sin resolver · 2 esperan tu botón', card['text'])
        self.assertIn('Ver las investigaciones', str(card['buttons']))
        self.assertIn('12 fallos eliminados', str(card['art']['rows']))

    def test_a_quiet_day_is_one_short_line(self):
        card = self.alone(cambios=0, fallidos=0, eliminadas=0, investigadas=0, resueltas=0, total=0)
        self.assertIn('🤖 <b>Por su cuenta:</b> sin cambios', card['text'])

    def test_a_task_that_did_not_run_is_told(self):
        self.assertIn('⚠️ analisis no se ejecuta &lt;desde&gt; ayer', self.alone(sin_ejecutar=['analisis no se ejecuta <desde> ayer'])['text'])

    def test_an_old_review_is_never_passed_off_as_todays(self):
        text = self.alone(hora=NOW - 2 * 86400)['text']
        self.assertIn('la revisión de hoy no ha llegado', text)
        self.assertNotIn('4 cambios', text)

    def test_without_the_agent_on_the_node_nothing_is_said(self):
        self.assertNotIn('Por su cuenta', avisos.summary(lambda expr: [], lambda expr: [], [], NAMES, [], NOW)['text'])

    def test_the_review_is_read_from_loki_and_a_bad_line_is_ignored(self):
        line = lambda text: {'result': [{'stream': {}, 'values': [['1', text]]}]}
        self.assertEqual(avisos.own_activity(lambda url: line('{"tipo": "hoy", "repaso": {}}'), NOW)['tipo'], 'hoy')
        for answer in (line('{roto'), {'result': []}):
            self.assertIsNone(avisos.own_activity(lambda url: answer, NOW))

    def test_daily_summary_once_at_nine(self):
        nine = 11 * 60 - 20  # de las 22:20 a las 09:00 del día siguiente
        data = dict(webs=[({'web': 'a.es'}, 1), ({'web': 'b.es'}, 0)],
                    blocks=[({'web': 'm.es'}, 63), ({'web': 'o.es'}, 26)],
                    pending=[({'equipo': 'ct-102'}, 3)])
        self.run_at(nine - 1, **data)
        self.assertEqual(self.bot.sent, [])
        self.run_at(nine, **data)
        self.run_at(nine + 1, **data)
        self.assertEqual(len(self.bot.sent), 1)
        text = self.bot.sent[0]['text']
        for part in ('Resumen diario', '1 de 2', 'b.es', '89', 'm.es', '3'):
            self.assertIn(part, text)


class WithoutCloudflare(Events):
    """Los intentos los cuenta Nginx, que no para nada: los avisos no pueden decir otra cosa."""

    def run_at(self, minute=0, **data):
        return super().run_at(minute, cloudflare=False, **dict({'proxy': [({}, 3)]}, **data))

    def test_an_attack_and_an_answered_secret(self):
        sent = self.run_at(attacks=[({'web': 'm.es'}, 63)], who=[({'web': 'm.es', 'ip': '198.51.100.9', 'pais': 'NL'}, 63)],
                           answers=[({'web': 'm.es', 'estado': '404'}, 60), ({'web': 'm.es', 'estado': '200'}, 3)])
        self.assertIn('Intentos de ataque', sent[0])
        self.assertIn('63 intentos en 10 min', sent[0])
        self.assertIn('<code>198.51.100.9</code>', sent[0])
        self.assertIn('Nadie lo está bloqueando', sent[0])
        self.assertIn('La web respondió 404 (60) y 200 (3)', sent[0])

    def test_an_answered_attempt_is_critical(self):
        sent = self.run_at(attacks=[({'web': 'm.es'}, 63)], answers=[({'web': 'm.es', 'estado': '200'}, 3)])
        self.assertTrue(sent[0].startswith('🔴'))

    def test_an_attack_is_said_once_a_day(self):          # aquí nadie lo para: se recuerda como lo demás
        attack = [({'web': 'm.es'}, 63)]
        self.run_at(attacks=attack)
        self.run_at(239, attacks=attack)
        self.assertEqual(len(self.bot.sent), 1)
        self.run_at(241, attacks=attack)
        self.assertEqual(len(self.bot.sent), 2)

    def test_blind_collection_is_announced(self):
        self.assertIn('Ataques sin recogida', self.run_at(guard=0, proxy=[({}, 3)])[0])
        self.bot.sent.clear()
        self.path.unlink()
        self.assertEqual(self.run_at(guard=0, proxy=()), [])         # sin Nginx no hay nada que recoger

    def test_the_queries_say_what_counts(self):
        asked = []
        real = reader(proxy=[({}, 3)])
        avisos.run(self.path, lambda url: asked.append(urllib.parse.unquote_plus(url)) or real(url), self.bot, NOW,
                   cloudflare=False)
        text = '\n'.join(asked)
        self.assertIn('ataques="OK"', text)
        self.assertNotIn('cloudflare="OK"', text)

    def test_nothing_talks_about_cloudflare_or_about_blocking(self):
        nine = 11 * 60 - 20
        self.run_at(nine, attacks=[({'web': 'm.es'}, 63)], blocks=[({'web': 'm.es'}, 63)], proxy=[({}, 3)],
                    incidents=[({'tipo': 'Accesos denegados', 'ip': '8.8.8.8', 'web': 'v.es', 'cantidad': '25'}, 1)])
        said = json.dumps(self.bot.sent, ensure_ascii=False).replace('Nadie lo está bloqueando', '').replace('/d/infra-cloudflare', '')
        self.assertIn('Intentos 24 h', said)
        self.assertNotRegex(said, '(?i)cloudflare|bloqueos|parando')

    def test_without_nginx_the_summary_does_not_count_attacks(self):
        self.run_at(11 * 60 - 20, proxy=())
        said = json.dumps(self.bot.sent, ensure_ascii=False)
        self.assertIn('Resumen diario', said)
        self.assertNotRegex(said, 'Intentos|Bloqueos|Webs')

    def attack(self, *args, **more):
        self.skipTest('ya se prueba con Cloudflare')


class Source(unittest.TestCase):
    def test_cloudflare_is_what_its_configuration_says(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'guard.json'
            self.assertFalse(avisos.uses_cloudflare(path))
            for text, expected in (('{}', False), ('{"cf": {"zones": []}}', True), ('roto', True)):
                path.write_text(text, encoding='utf-8')
                self.assertEqual(avisos.uses_cloudflare(path), expected, text)


def drawer():
    if not importlib.util.find_spec('PIL'):
        raise unittest.SkipTest('Dibuja con Pillow, y aquí no está.')
    spec = importlib.util.spec_from_file_location('tarjetas', root / 'tarjetas.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Graphic(Base):
    def critical(self):
        return self.cycle([down()])[0]

    def post(self, fail=()):
        calls = []

        def post(method, body, files=None):
            calls.append((method, body, files))
            if method in fail:
                raise urllib.error.HTTPError('u', 400, 'BAD', {}, None)

        return post, calls

    def test_the_card_carries_what_the_picture_needs(self):
        art = self.critical()['art']
        self.assertEqual(art['tone'], 'bad')
        self.assertIn('academia.ejemplo.es', art['title'] + art['subtitle'])
        self.assertIn('NPM', json.dumps(art, ensure_ascii=False))

    def test_the_picture_does_not_repeat_its_own_heading(self):
        for message in avisos.examples(NOW):
            art = message['art']
            for _, title, detail in art['rows']:
                for text in (title, detail):
                    if text:
                        self.assertNotIn(text, art['title'])

    def test_the_caption_is_brief_and_keeps_what_you_copy(self):
        text = ('🔴 <b>CRÍTICO · Secretos respondidos</b>\nm.es\n\n<blockquote><b>Estado:</b> '
                'Respuesta 200 a 203.0.113.7\n<b>Ruta:</b> /.env\n<b>Desde:</b> 22:14</blockquote>'
                '\n➜ Cambiar las claves.')
        caption = avisos.caption(text)
        for part in ('Secretos respondidos', 'm.es', '203.0.113.7', '/.env', 'Cambiar las claves'):
            self.assertIn(part, caption)
        self.assertNotIn('Desde', caption)
        self.assertEqual(caption.count('<b>'), caption.count('</b>'))

    def test_by_default_every_card_is_drawn(self):
        import ajustes
        self.assertEqual(ajustes.DEFAULTS['telegram_modo'], 'grafico')
        self.assertEqual(avisos.MODE, 'grafico')

    def test_text_mode_never_draws(self):
        post, calls = self.post()
        avisos.send(post, '1', self.critical(), render=lambda art: self.fail(), mode='texto')
        self.assertEqual([c[0] for c in calls], ['sendMessage'])

    def test_graphic_mode_sends_the_picture_with_its_buttons(self):
        post, calls = self.post()
        avisos.send(post, '1', self.critical(), render=lambda art: b'PNG', mode='grafico')
        method, body, files = calls[0]
        self.assertEqual((method, files['photo']), ('sendPhoto', b'PNG'))
        self.assertIn('inline_keyboard', body['reply_markup'])
        self.assertLessEqual(len(body['caption']), 1024)

    def test_automatic_mode_draws_only_the_serious_ones(self):
        post, calls = self.post()
        warning = dict(self.critical(), art={'tone': 'warn'})
        for message in (self.bot.sent[0], warning):
            avisos.send(post, '1', message, render=lambda art: b'PNG', mode='auto')
        self.assertEqual([c[0] for c in calls], ['sendPhoto', 'sendMessage'])

    def test_a_broken_picture_falls_back_to_the_full_text(self):
        def broken(art):
            raise ImportError('PIL')

        for render, fail in ((broken, ()), (lambda art: b'PNG', ('sendPhoto',))):
            post, calls = self.post(fail)
            message = self.bot.sent[0] if self.bot.sent else self.critical()
            avisos.send(post, '1', message, render=render, mode='grafico')
            self.assertEqual(calls[-1][0], 'sendMessage')
            self.assertEqual(calls[-1][1]['text'], message['text'])

    def test_the_upload_is_a_multipart_form(self):
        kind, data = avisos.multipart({'chat_id': '1', 'reply_markup': {'inline_keyboard': []}},
                                      {'photo': b'\x89PNG'})
        self.assertTrue(kind.startswith('multipart/form-data; boundary='))
        for part in (b'name="chat_id"\r\n\r\n1\r\n', b'{"inline_keyboard": []}',
                     b'filename="photo.png"', b'\x89PNG'):
            self.assertIn(part, data)

    def test_the_daily_summary_is_an_infographic(self):
        card = avisos.summary(
            lambda expr: [({'web': 'a.es'}, 1), ({'web': 'b.es'}, 0)] if 'probe' in expr else [],
            lambda expr: [({'web': 'm.es'}, 63)], [], NAMES, [], NOW, hourly=[1, 4, 9])
        art = card['art']
        self.assertEqual(art['series'], [1, 4, 9])
        self.assertEqual(len(art['metrics']), 3)
        self.assertEqual([row[0] for row in art['bars']], ['b.es', 'a.es'])   # la peor, primero
        json.dumps(art)

    def test_a_long_text_card_grows_to_hold_it(self):
        tarjetas = drawer()
        few = tarjetas.card({'title': 't', 'tone': 'info', 'body': [['', False, 'una línea']]})
        many = tarjetas.card({'title': 't', 'body': [['good', True, 'palabra ' * 60]] * 5})
        self.assertGreater(many.height, few.height + 300)
        with self.assertRaises(ValueError):
            tarjetas.card({'title': 't', 'body': [['', False, 'x']] * 90})

    def test_a_long_title_takes_two_lines_instead_of_being_cut(self):
        tarjetas = drawer()
        ruler = tarjetas.ImageDraw.Draw(tarjetas.Image.new('RGB', (1, 1)))
        _, lines = tarjetas.headline(ruler, 'Vulnerabilidad conocida en tus equipos de casa', 800)
        self.assertEqual(len(lines), 2)
        self.assertNotIn('…', ''.join(lines))
        self.assertEqual(tarjetas.headline(ruler, 'Web caída', 800)[1], ['Web caída'])

    def test_every_card_can_be_drawn(self):
        tarjetas = drawer()
        for message in avisos.examples(NOW):
            self.assertEqual(tarjetas.card(message['art']).width, 1080)
        short = tarjetas.card({'title': 't'})
        long = tarjetas.card({'title': 't', 'bars': [('a.es', 1.0, '100 %', 'good')] * 4})
        self.assertGreater(long.height, short.height)


class Update(unittest.TestCase):
    def test_updating_the_script_asks_for_nothing(self):
        copied = []
        original = avisos.copy
        avisos.copy = lambda path, text: copied.append(path)
        ran, remote = [], avisos.remote
        avisos.remote = ran.append
        try:
            self.assertEqual(avisos.node('actualizar'), 0)
        finally:
            avisos.copy, avisos.remote = original, remote
        self.assertEqual(copied, [avisos.SCRIPT, avisos.DRAWER])
        self.assertEqual(ran, ['graficos'])


class PublicIp(unittest.TestCase):
    """Si cambia la IP con la que sales a Internet, se avisa, y la nueva pasa a ser tuya."""

    def setUp(self):
        self.state = {}
        own = avisos.OWN
        self.addCleanup(setattr, avisos, 'OWN', own)
        avisos.OWN = ()

    def check(self, address, minute):
        return avisos.ip_change(self.state, lambda: address, NOW + minute * 60)

    def test_the_first_address_is_noted_without_a_notice(self):
        self.assertIsNone(self.check('203.0.113.5', 0))
        self.assertEqual(self.state['ip']['seen'], ['203.0.113.5'])

    def test_a_change_is_told_once_with_both_addresses_and_a_picture(self):
        self.check('203.0.113.5', 0)
        message = self.check('198.51.100.7', 11)
        for text in (message['text'], avisos.caption(message['text'])):
            self.assertIn('203.0.113.5', text)
            self.assertIn('198.51.100.7', text)
        self.assertIn('198.51.100.7', str(message['art']))
        self.assertEqual(message['art']['stamp'], avisos.stamp(NOW + 660))
        self.assertIsNone(self.check('198.51.100.7', 22))

    def test_it_is_asked_every_ten_minutes_at_most(self):
        self.check('203.0.113.5', 0)
        self.assertIsNone(self.check('198.51.100.7', 5))

    def test_no_answer_and_ipv6_are_not_a_change(self):
        self.check('203.0.113.5', 0)

        def broken():
            raise OSError('sin red')
        self.assertIsNone(avisos.ip_change(self.state, broken, NOW + 660))
        self.assertIsNone(self.check('2001:db8::1', 22))
        for number, address in enumerate(('', '<html>', '192.168.1.1', '10.0.0.1', '172.' + '20.0.1', '100.64.0.9', '127.0.0.1')):
            self.assertIsNone(self.check(address, 33 + number * 11), address)     # las de casa y las compartidas no son tuyas
        self.assertEqual(self.state['ip']['seen'], ['203.0.113.5'])

    def test_your_own_addresses_stop_counting_as_an_attacker(self):
        for number in range(5):
            avisos.OWN = ('192.0.2.1',)     # cada ciclo es un proceso nuevo: parte de la configuración
            self.check(f'203.0.113.{number + 1}', number * 11)
        self.assertEqual(self.state['ip']['seen'], ['203.0.113.3', '203.0.113.4', '203.0.113.5'])
        # La configurada se conserva; de las aprendidas, las tres últimas.
        self.assertEqual(avisos.OWN, ('192.0.2.1', '203.0.113.3', '203.0.113.4', '203.0.113.5'))
        self.assertIn(r'203\.0\.113\.5', avisos.mine())

    def test_the_cycle_sends_the_notice(self):
        sent = []
        answers = {'alerts': {'alerts': []}}

        def get(url):
            return answers['alerts'] if url.endswith('alerts') else {'result': []}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'state.json'
            avisos.run(path, get, sent.append, NOW, lambda: '203.0.113.5')
            for later in (660, 1320, 86400):          # cada vuelta es un proceso nuevo: como tras un reinicio
                avisos.run(path, get, sent.append, NOW + later, lambda: '198.51.100.7')
        self.assertEqual([m['text'] for m in sent if 'IP pública' in m['text']].__len__(), 1)


class Telegram(unittest.TestCase):
    def test_buttons_rejected_by_telegram_become_links(self):
        calls = []

        def post(method, body):
            calls.append(body)
            if 'reply_markup' in body:
                raise urllib.error.HTTPError('u', 400, 'BUTTON_URL_INVALID', {}, None)

        avisos.send(post, '1', {'text': 'hola', 'buttons': [{'text': 'Abrir panel',
                                                            'url': 'https://192.168.1.14/d/x'}]})
        self.assertEqual(calls[-1]['parse_mode'], 'HTML')
        self.assertNotIn('reply_markup', calls[-1])
        self.assertIn('https://192.168.1.14/d/x', calls[-1]['text'])


class Install(unittest.TestCase):
    def test_refuses_when_another_telegram_sender_is_active(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self.assertEqual(avisos.conflicts(base), [])
            (base / 'runtime/alerts').mkdir(parents=True)
            (base / 'runtime/alerts/alert.yml').write_text('{"telegram_configs": []}')
            (base / 'runtime/collector').mkdir()
            (base / 'runtime/collector/guard.json').write_text('{"tg": {"chat": "1"}}')
            self.assertEqual(len(avisos.conflicts(base)), 2)


class Pillow(unittest.TestCase):
    def test_it_does_not_need_pip_installed(self):
        done = subprocess.run([sys.executable, '-c', avisos.PIP, '--version'], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn('_bundled', done.stdout)

    @unittest.skipUnless(shutil.which('sh'), 'sin sh')
    def test_no_trace_of_the_old_version_is_left(self):
        """Trivy lee esas fichas: con la vieja ahí, sus fallos se seguirían contando."""
        with tempfile.TemporaryDirectory() as folder:
            for name in ('pillow-11.2.1.dist-info', f'pillow-{avisos.PILLOW}.dist-info', 'PIL', 'otra-1.0.dist-info'):
                (Path(folder) / name).mkdir()

            def inbox(*argv, data=None, quiet=False):
                if 'find' in argv[2]:
                    return subprocess.run(argv).returncode
                return 0
            with mock.patch.object(avisos, 'inbox', inbox), mock.patch.object(avisos, 'LIB', Path(folder)), \
                    mock.patch.object(avisos.subprocess, 'run', side_effect=lambda argv, **more: (
                        REAL_RUN(argv, **more) if argv[0] == 'sh' else mock.Mock(stdout='/x/Inter.ttf'))), \
                    mock.patch.object(Path, 'read_bytes', lambda self: b''):
                avisos.graphics()
            self.assertEqual({p.name for p in Path(folder).iterdir()},
                             {f'pillow-{avisos.PILLOW}.dist-info', 'PIL', 'otra-1.0.dist-info'})


REAL_RUN = subprocess.run


if __name__ == '__main__':
    unittest.main()
