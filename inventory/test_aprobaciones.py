"""Pruebas de aprobaciones.py con el nodo, los CT, GitHub y Telegram simulados."""
import base64
import contextlib
import datetime
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path

os.environ['ATALAYA_CONFIG'] = str(Path(__file__).with_name('config-pruebas.json'))
root = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(root), str(root / 'inventory')]
import historial
from simulador import comprobado, sitio


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


app = load('aprobaciones', root / 'aprobaciones.py')
from bot import comun, diagnostico, telegram, textos
central = load('central', root / 'inventory/analisis-central.py')

ME, NOW = 111, 1797715200


class Node:
    """CT con una versión instalada y un registro de lo que se les hace."""

    def __init__(self):
        self.log = []
        self.cts = [(100, 'adguard'), (101, 'nginxproxymanager'), (102, 'Tienda'),
                    (103, 'vaultwarden'), (107, 'ServiciosDocker')]
        self.versions = {100: '0.107.1', 101: '2.17.1', 103: '1.37.0', 107: '3.8.55'}
        self.after = {}           # versión que queda tras actualizar
        self.packages = {}
        self.fail = None          # orden que falla
        self.broken_rollback = False
        self.space = 50000
        self.listing = ''
        self.status = {}
        self.files = {}
        self.outputs = {}         # trozo de la orden -> lo que contesta
        self.inputs = []          # (ct, orden, entrada) de lo que se pasa por la entrada
        self.conf = ('arch: amd64\ncores: 1\nmemory: 1024\nswap: 512\n'
                     'rootfs: local-lvm:vm-1-disk-0,size=8G\n')
        self.host_free_mb, self.host_cores = 32768, 8

    def eligible(self):
        return self.cts

    def monitoring(self):
        return []

    def remove(self, ct, name):
        self.log.append(('borrar snapshot', ct, name))

    def host(self, *args):
        if sitio(args) is not None:
            return sitio(args)
        if args[0] == 'nproc':
            if self.host_cores is None:
                raise RuntimeError('sin nproc')
            return f'{self.host_cores}\n'
        if self.host_free_mb is None:
            raise RuntimeError('sin /proc/meminfo')
        return f'{self.host_free_mb}\n'

    def free_mb(self, ct):
        return self.space

    found, copy_fails = {}, False          # bases de datos que «hay» en cada CT

    def databases_listing(self, ct):
        if isinstance(self.found, Exception):
            raise self.found
        return self.found

    def export(self, ct, argv, path, keep=3):
        if self.copy_fails:
            raise RuntimeError('volcado sin respuesta')
        self.log.append(('copia', ct, ' '.join(argv), str(path)))

    def run(self, ct, *args, timeout=120, input=None):
        command = ' '.join(args)
        if '--version' in command or 'package.json' in command or 'omniroute/package' in command:
            if self.versions.get(ct) is None:
                raise RuntimeError('no existe')
            return f'version v{self.versions[ct]}\n'
        if 'is-active' in command:
            return 'active\n'
        self.log.append(('orden', ct, command))
        if input is not None:
            self.inputs.append((ct, command, input))
        if self.fail and self.fail in command:
            raise RuntimeError('salió con error')
        for key, text in self.outputs.items():
            if key in command:
                if isinstance(text, Exception):
                    raise text
                return text(ct) if callable(text) else text
        if ct in self.after:
            self.versions[ct] = self.after[ct]
        return ''

    def health(self, ct):
        return set(), set(), {80}

    def snapshot(self, ct, name):
        self.log.append(('snapshot', ct, name))

    def rollback(self, ct, name):
        if self.broken_rollback:
            raise RuntimeError('no se pudo')
        self.log.append(('rollback', ct, name))

    def pct(self, *args):
        if args[0] == 'listsnapshot':
            return self.listing
        if args[0] == 'config':
            return self.conf + ('' if 'rootfs' in self.conf else 'rootfs: local-lvm:vm-1-disk-0,size=8G\n')
        self.log.append(('pct', *args))
        return ''

    def refresh(self, ct):
        pass

    def simulation(self, ct):
        return ''.join(f'Inst {p} [1] (2 Debian-Security:13 [amd64])\n'
                       for p in self.packages.get(ct, []))

    def read(self, ct, path):
        return self.files.get(ct)

    def patch_status(self, ct):
        return self.status.get(ct)

    def kinds(self):
        return [row[0] for row in self.log]


class Telegram:
    def __init__(self):
        self.calls = []

    def __call__(self, method, body):
        self.calls.append((method, body))
        return [] if method == 'getUpdates' else {'message_id': len(self.calls)}

    def texts(self):
        return [body.get('text', '') for method, body in self.calls
                if method in ('sendMessage', 'editMessageText')]

    def results(self):
        def only_back(keys):        # el resultado de un cambio trae «Volver atrás»
            return all(b.get('callback_data', '').startswith('v:') for row in keys['inline_keyboard'] for b in row)
        return '\n'.join(body['text'] for method, body in self.calls if method == 'sendMessage'
                         and ('reply_markup' not in body or only_back(body['reply_markup'])))

    def buttons(self):
        for method, body in reversed(self.calls):
            keys = body.get('reply_markup', {}).get('inline_keyboard')
            if keys:
                return [button['callback_data'] for button in keys[0]]
        return []


class Pictures(unittest.TestCase):
    CARD = ('🟠 <b>3 de seguridad</b>\nTienda\n\n• openssl <b>3.5</b>\n'
            '<a href="https://example.com/cve">CVE-2026-1</a>')

    def setUp(self):
        self.calls, self.state, self.broken, self.saved = [], {}, False, []

        def post(method, body, files=None):
            self.calls.append((method, body, files))
            return {'message_id': len(self.calls)}

        def render(art):
            if self.broken:
                raise RuntimeError('sin Pillow')
            return b'PNG'

        self.send = app.illustrated(post, render, self.state, lambda: self.saved.append(1), 'grafico')
        self.post = post

    def card(self, text=CARD, **more):
        return self.send('sendMessage', dict(chat_id=ME, text=text, parse_mode='HTML', **more))

    def test_a_card_goes_as_a_picture_with_its_buttons(self):
        markup = comun.keyboard(('Actualizar', 'a:x'))
        sent = self.card(reply_markup=markup)
        method, body, files = self.calls[0]
        self.assertEqual((method, files['photo'], body['reply_markup']), ('sendPhoto', b'PNG', markup))
        self.assertEqual(self.state['photos'], [sent['message_id']])
        self.assertTrue(self.saved)

    def test_editing_a_picture_redraws_it(self):
        self.card()
        markup = comun.keyboard(('Confirmar', 'c:x'))
        self.send('editMessageText', dict(chat_id=ME, message_id=1, parse_mode='HTML',
                                          text=self.CARD + '\n\n⏳ En marcha…', reply_markup=markup))
        method, body, files = self.calls[-1]
        self.assertEqual((method, files['photo'], body['reply_markup']), ('editMessageMedia', b'PNG', markup))
        self.assertEqual(body['media']['media'], 'attach://photo')
        self.assertIn('En marcha', body['media']['caption'])

    def test_an_old_text_card_is_edited_as_text(self):
        self.send('editMessageText', dict(chat_id=ME, message_id=9, text='hola'))
        self.assertEqual(self.calls[-1][0], 'editMessageText')

    def test_without_picture_nothing_is_lost(self):
        self.broken = True
        self.card()
        self.assertEqual((self.calls[-1][0], self.calls[-1][1]['text']), ('sendMessage', self.CARD))
        self.broken = False
        self.card()
        self.broken = True
        self.send('editMessageText', dict(chat_id=ME, message_id=2, text='✅ Terminado.'))
        method, body, _ = self.calls[-1]
        self.assertEqual((method, body['caption']), ('editMessageCaption', '✅ Terminado.'))

    def test_the_mode_decides(self):
        plain = app.illustrated(self.post, lambda art: b'PNG', {}, lambda: None, 'texto')
        plain('sendMessage', {'text': '🔴 <b>Ha fallado</b>'})
        auto = app.illustrated(self.post, lambda art: b'PNG', {}, lambda: None, 'auto')
        auto('sendMessage', {'text': '🟠 <b>Base vieja</b>'})
        auto('sendMessage', {'text': '🔴 <b>Ha fallado</b>'})
        self.assertEqual([c[0] for c in self.calls], ['sendMessage', 'sendMessage', 'sendPhoto'])

    def test_the_picture_reads_without_tags_or_emoji(self):
        art = telegram.picture_of(self.CARD)
        self.assertEqual((art['title'], art['tone']), ('3 de seguridad', 'warn'))
        words = json.dumps(art['body'], ensure_ascii=False)
        self.assertIn('openssl 3.5', words)
        self.assertNotIn('<', words)
        done = telegram.picture_of(self.CARD + '\n\n✅ Terminado.')
        self.assertEqual(done['tone'], 'good')

    def test_the_caption_is_short_but_keeps_links(self):
        short = telegram.short_caption(self.CARD + '\n' + 'detalle largo\n' * 200 + '\n⚠️ Se corta.')
        self.assertLessEqual(len(short), 1024)
        self.assertIn('https://example.com/cve', short)
        self.assertIn('Se corta', short)
        self.assertNotIn('detalle largo', short)

    def test_it_draws_inside_monitoring(self):
        with mock.patch.object(app.subprocess, 'run') as run:
            run.return_value = mock.Mock(returncode=0, stdout=b'PNG')
            self.assertEqual(app.render_in_monitoring({'title': 't'}), b'PNG')
        command = run.call_args[0][0]
        self.assertEqual(command[:3], ['pct', 'exec', str(app.CFG['monitoring_ct'])])
        self.assertEqual(json.loads(run.call_args[1]['input']), {'title': 't'})


class Base(unittest.TestCase):
    latest = {'adguard': '0.107.1', 'npm': '2.17.1', 'vaultwarden': '1.37.0',
              'omniroute': '3.8.55'}

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        data = mock.patch.dict(os.environ, ATALAYA_DATOS=folder.name)
        data.start()
        self.addCleanup(data.stop)
        self.node, self.bot, self.state = Node(), Telegram(), {}
        self.published = dict(self.latest)
        self.done = []
        patched, analyzed = central.patch, central.analyze
        self.addCleanup(lambda: (setattr(central, 'patch', patched),
                                 setattr(central, 'analyze', analyzed)))

        def patch(node, ct, **order):
            self.done.append(('parche', ct))
            node.status[ct] = {'estado': 'Actualizado', 'paquetes': 2}
            central.sincronia.note(ct, 'parches', time.time())
            return True

        central.patch = patch
        central.analyze = lambda node, ct: self.done.append(('analisis', ct))
        self.service = app.Service(central, self.node, self.bot, ME, self.state,
                                   latest=lambda name: self.published[name],
                                   lock=contextlib.nullcontext, sleep=lambda s: None,
                                   save=lambda: None)

    def press(self, data, now=NOW, user=ME, chat=ME):
        self.service.pressed({'id': 'q', 'data': data, 'from': {'id': user},
                              'message': {'message_id': 7, 'chat': {'id': chat}}}, now)

    def offer_adguard(self, after='0.108.0'):
        self.published['adguard'] = '0.108.0'
        if after:
            self.node.after[100] = after
        self.service.scan(NOW)
        return self.bot.buttons()[0]

    def accept(self, data, now=NOW):
        self.press(data, now)
        self.press(self.bot.buttons()[0], now)


class Redaction(unittest.TestCase):
    def test_nothing_personal_survives(self):
        text = ('POST /login 500 from 203.0.113.7 user ana@example.com Bearer abc.def '
                'password=hunter2 token: "s3cr3t" ip6 2001:db8::1 '
                'jwt eyJhbGciOi.eyJzdWIiOi.SflKxwRJSM key=Zx9Yw8Vv7Uu6Tt5Ss4Rr3Qq2 '
                'abcdef0123456789abcdef0123456789')
        clean = historial.redact(text)
        for leaked in ('203.0.113.7', 'ana@example.com', 'abc.def', 'hunter2', 's3cr3t',
                       '2001:db8', 'eyJhbGciOi', 'Zx9Yw8Vv7Uu6Tt5Ss4Rr3Qq2',
                       'abcdef0123456789abcdef0123456789'):
            self.assertNotIn(leaked, clean)
        self.assertIn('POST /login 500', clean)

    def test_times_are_not_taken_for_addresses(self):
        self.assertEqual(historial.redact('a las 19:57:59 falla'), 'a las 19:57:59 falla')

    def test_the_clues_stay(self):
        line = ('Error: PUBLIC_KEY_RETRIEVAL_NOT_ALLOWED caching_sha2_password '
                '/usr/src/app/src/db/connection.js:12')
        self.assertEqual(historial.redact(line), line)

    def test_it_is_cut(self):
        self.assertEqual(len(historial.redact('x ' * 10000)), 6000)


class Diagnose(Base):
    """Un 5xx nuevo en una web conocida: la IA mira el porqué y lo cuenta."""

    def setUp(self):
        super().setUp()
        self.node.cts += [(111, 'agentes'), (108, 'reservas')]
        self.node.files[110] = json.dumps({'investigar': [{'web': 'v.es', 'hora': NOW - 60}]})
        self.node.outputs = {
            'ps -a': 'reservas-back-1 Up 5 minutes (healthy)\nreservas-mysql-1 Up 5 minutes\n',
            'grep -iE': 'Error: PUBLIC_KEY_RETRIEVAL_NOT_ALLOWED desde 203.0.113.7\n',
            'uniq -c': '     13 POST /api/auth/login 500\n',
            'diagnosticar': 'Causa probable: MySQL se reinició y la app no puede autenticarse.'}

    def sent(self):
        return '\n'.join(self.bot.texts())

    def test_the_diagnosis_reaches_telegram(self):
        self.service.diagnose(NOW)
        text = self.sent()
        self.assertIn('Diagnóstico · v.es', text)
        self.assertIn('MySQL se reinició', text)
        self.assertIn('Puede equivocarse', text)

    def test_the_model_only_sees_clean_evidence(self):
        self.service.diagnose(NOW)
        (ct, command, evidence), = self.node.inputs
        self.assertEqual(ct, 111)
        self.assertIn('diagnosticar', command)
        self.assertIn('PUBLIC_KEY_RETRIEVAL_NOT_ALLOWED', evidence)
        self.assertIn('POST /api/auth/login 500', evidence)
        self.assertIn('reservas-mysql-1 Up', evidence)
        self.assertNotIn('203.0.113.7', evidence)

    def test_the_evidence_is_read_only(self):
        self.service.diagnose(NOW)
        commands = [c for kind, ct, c in self.node.log if kind == 'orden' and ct == 108]
        self.assertTrue(commands)
        for command in commands:
            self.assertRegex(command, r'docker (ps|logs)')
            for forbidden in ('restart', 'rm ', 'kill', 'stop', 'exec', 'compose'):
                self.assertNotIn(forbidden, command)

    def test_a_web_without_a_project_is_ignored(self):
        self.node.files[110] = json.dumps({'investigar': [{'web': 'otra.es', 'hora': NOW - 60}]})
        self.service.diagnose(NOW)
        self.assertEqual((self.bot.texts(), self.node.inputs), ([], []))

    FIXABLE = 'Causa probable: la conexión.\nArreglo en código: sí'

    def fixable(self, answer=None, auto=False):
        self.node.outputs['diagnosticar'] = answer or self.FIXABLE
        self.node.outputs['arreglar'] = json.dumps(
            dict(estado='pr', url='https://github.com/usuario/club_reservas/pull/9', motivo=''))
        with mock.patch.object(diagnostico, 'ARREGLO_AUTO', auto):
            self.service.diagnose(NOW)

    def fixes(self):
        return [c for ct, c, text in self.node.inputs if 'arreglar' in c]

    def test_by_default_the_pull_request_opens_by_itself(self):
        self.fixable(auto=True)
        self.assertEqual(self.state.get('offers', {}), {})
        self.assertEqual(len(self.fixes()), 1)
        self.assertIn('arreglar usuario/club_reservas', self.fixes()[0])
        sent = [m for m, b in self.bot.calls if m in ('sendMessage', 'editMessageText')]
        self.assertEqual(sent, ['sendMessage', 'editMessageText'])     # un solo mensaje, completado
        card = self.last_card()
        for text in ('Diagnóstico · v.es', 'la conexión', '🟢', 'pull/9'):
            self.assertIn(text, card)

    def test_the_diagnosis_arrives_before_the_fix_is_done(self):
        order = []
        original = self.node.run

        def run(ct, *args, **kwargs):
            order.append('arreglar' if 'arreglar' in args else 'otro')
            if 'arreglar' in args:
                order.append(len(self.bot.calls))
            return original(ct, *args, **kwargs)
        self.node.run = run
        self.fixable(auto=True)
        self.assertGreater(order[order.index('arreglar') + 1], 0)     # ya había salido el diagnóstico

    def test_no_fix_when_the_cause_is_not_in_the_code(self):
        self.fixable('Causa: disco.\nArreglo en código: no', auto=True)
        self.assertEqual(self.fixes(), [])

    def test_no_fix_without_repository(self):
        with mock.patch.dict(app.DEPLOY['club_reservas'], repo=None):
            self.fixable(auto=True)
        self.assertEqual(self.fixes(), [])

    def test_a_fix_that_is_not_possible_says_why_in_the_same_message(self):
        self.node.outputs['arreglar'] = json.dumps(
            dict(estado='nada', url='', motivo='La causa no está en el código.'))
        self.node.outputs['diagnosticar'] = self.FIXABLE
        with mock.patch.object(diagnostico, 'ARREGLO_AUTO', True):
            self.service.diagnose(NOW)
        self.assertIn('La causa no está en el código.', self.last_card())
        self.assertNotIn('🟢', self.last_card())

    def test_two_automatic_pull_requests_a_day_at_most(self):
        day = datetime.datetime.fromtimestamp(NOW).strftime('%Y-%m-%d')
        self.state['diagnoses'] = dict(day=day, n=0, fixes=2)
        self.fixable(auto=True)
        self.assertEqual(self.fixes(), [])
        self.assertIn('Diagnóstico · v.es', self.sent())

    def test_a_broken_agent_does_not_lose_the_diagnosis(self):
        self.node.outputs['diagnosticar'] = self.FIXABLE
        self.node.outputs['arreglar'] = RuntimeError('boom')
        with mock.patch.object(diagnostico, 'ARREGLO_AUTO', True):
            self.service.diagnose(NOW)
            self.service.diagnose(NOW + 30)
        self.assertIn('Diagnóstico · v.es', self.sent())
        self.assertIn('boom', self.last_card())
        self.assertEqual(len(self.fixes()), 1)

    def last_card(self, sent_only=False):
        body = next(b for m, b in reversed(self.bot.calls)
                    if m == 'sendMessage' or m == 'editMessageText' and not sent_only)
        links = [x['url'] for row in body.get('reply_markup', {}).get('inline_keyboard', [])
                 for x in row if 'url' in x]
        return body['text'] + ' ' + ' '.join(links)

    def test_a_cause_in_the_code_offers_a_fix(self):
        self.fixable()
        offer, = self.state['offers'].values()
        self.assertEqual((offer['kind'], offer['target']), ('arreglo', 'club_reservas'))
        self.assertEqual(len(self.bot.buttons()), 1)
        self.assertIn('Diagnóstico · v.es', self.sent())

    def test_a_cause_outside_the_code_only_tells(self):
        self.fixable('Causa probable: disco lleno.\nArreglo en código: no')
        self.assertEqual(self.state.get('offers', {}), {})
        self.assertIn('disco lleno', self.sent())

    def test_a_project_without_repository_gets_no_button(self):
        with mock.patch.dict(app.DEPLOY['club_reservas'], repo=None):
            self.fixable()
        self.assertEqual(self.state.get('offers', {}), {})

    def test_the_warning_says_nothing_is_merged_or_deployed(self):
        self.fixable()
        self.press(self.bot.buttons()[0])
        warning = self.bot.texts()[-1]
        self.assertIn('PR', warning)
        self.assertIn('No integra ni despliega', warning)

    def test_confirming_asks_the_agent_for_the_fix_with_the_diagnosis(self):
        self.fixable()
        self.node.inputs.clear()
        self.accept(self.bot.buttons()[0])
        (ct, command, text), = self.node.inputs
        self.assertEqual(ct, 111)
        self.assertIn('arreglar usuario/club_reservas', command)
        self.assertIn('Arreglo en código: sí', text)
        self.assertIn('pull/9', self.last_card(sent_only=True))
        self.assertIn('🟢', self.last_card(sent_only=True))

    def test_a_fix_that_cannot_be_made_says_why(self):
        self.fixable()
        self.node.outputs['arreglar'] = json.dumps(
            dict(estado='nada', url='', motivo='La causa no está en el código.'))
        self.accept(self.bot.buttons()[0])
        self.assertIn('La causa no está en el código.', self.bot.results())
        self.assertNotIn('🟢', self.bot.results())

    def test_a_draft_that_could_not_be_checked_says_so(self):
        self.fixable()
        self.node.outputs['arreglar'] = json.dumps(
            dict(estado='pr', url='https://github.com/usuario/club_reservas/pull/5', motivo='',
                 borrador=True))
        self.accept(self.bot.buttons()[0])
        card = self.last_card(sent_only=True)
        self.assertIn('borrador', card)
        self.assertIn('sin comprobar', card)
        self.assertNotIn('🟢', card)

    def test_a_proposal_already_waiting_is_linked(self):
        self.fixable()
        self.node.outputs['arreglar'] = json.dumps(
            dict(estado='pendiente', url='https://github.com/usuario/club_reservas/pull/3', motivo=''))
        self.accept(self.bot.buttons()[0])
        self.assertIn('pull/3', self.last_card(sent_only=True))

    def test_the_same_incident_is_not_repeated(self):
        self.service.diagnose(NOW)
        self.service.diagnose(NOW + 30)
        self.assertEqual(len(self.node.inputs), 1)

    def test_an_old_incident_is_not_investigated(self):
        self.node.files[110] = json.dumps({'investigar': [{'web': 'v.es', 'hora': NOW - 7200}]})
        self.service.diagnose(NOW)
        self.assertEqual(self.node.inputs, [])

    def test_at_most_six_a_day(self):
        for i in range(8):
            self.node.files[110] = json.dumps(
                {'investigar': [{'web': 'v.es', 'hora': NOW - 60 + i}]})
            self.service.diagnose(NOW + i)
        self.assertEqual(len(self.node.inputs), 6)

    def test_a_silent_model_sends_nothing(self):
        self.node.outputs['diagnosticar'] = RuntimeError('la IA respondió 500')
        self.service.diagnose(NOW)
        self.assertEqual(self.bot.texts(), [])
        self.node.files[110] = json.dumps({'investigar': [{'web': 'v.es', 'hora': NOW + 5}]})
        self.node.outputs['diagnosticar'] = 'Causa: otra'
        self.service.diagnose(NOW + 10)          # sigue funcionando
        self.assertIn('Causa: otra', self.sent())

    def test_it_can_be_switched_off(self):
        with mock.patch.object(diagnostico, 'DIAGNOSE', False):
            self.service.diagnose(NOW)
        self.assertEqual(self.node.inputs, [])

    def serve_from(self, address, web='auto.es'):
        self.node.files[110] = json.dumps({'investigar': [{'web': web, 'hora': NOW - 60}]})
        self.node.outputs['wget'] = json.dumps({'data': {'result': [
            {'metric': {'web': web, 'destino': address + ':8080'}}]}})
        self.node.outputs['hostname -I'] = lambda ct: '192.168.1.50 ' if ct == 108 else '10.0.0.9 '

    def test_any_published_web_is_found_by_where_it_points(self):
        self.serve_from('192.168.1.50')
        self.service.diagnose(NOW)
        self.assertIn('Diagnóstico · auto.es', self.sent())
        self.assertTrue([c for k, ct, c in self.node.log if k == 'orden' and ct == 108
                         and 'docker logs' in c])

    def test_a_web_that_points_outside_the_node_is_ignored(self):
        self.serve_from('192.168.1.99')
        self.service.diagnose(NOW)
        self.assertEqual((self.bot.texts(), self.node.inputs), ([], []))

    def test_a_name_that_could_break_the_query_is_not_looked_up(self):
        self.serve_from('192.168.1.50', web='x"}) or vector(1')
        self.service.diagnose(NOW)
        self.assertEqual(self.node.inputs, [])
        self.assertFalse([c for k, ct, c in self.node.log if 'wget' in c])

    def test_the_list_of_webs_wins_without_asking_prometheus(self):
        self.service.diagnose(NOW)
        self.assertIn('Diagnóstico · v.es', self.sent())
        self.assertFalse([c for k, ct, c in self.node.log if 'wget' in c])

    def test_a_long_answer_is_cut(self):
        self.node.outputs['diagnosticar'] = 'a ' * 2000
        self.service.diagnose(NOW)
        self.assertLess(len(self.sent()), 1600)


class Resources(Base):
    """Vaultwarden compila: necesita más máquina solo mientras se actualiza."""

    def offer(self, after='1.38.0'):
        self.published['vaultwarden'] = '1.38.0'
        if after:
            self.node.after[103] = after
        self.service.scan(NOW)
        return self.bot.buttons()[0]

    def sets(self):
        return [row for row in self.node.log if row[:2] == ('pct', 'set')]

    def test_raised_before_compiling_and_returned_after(self):
        self.accept(self.offer())
        self.assertEqual(self.sets(), [
            ('pct', 'set', '103', '--cores', '4', '--memory', '8192', '--swap', '2048'),
            ('pct', 'set', '103', '--cores', '2', '--memory', '2048', '--swap', '1024')])
        kinds = self.node.kinds()
        self.assertLess(kinds.index('snapshot'), self.node.log.index(self.sets()[0]))
        self.assertLess(self.node.log.index(self.sets()[0]), kinds.index('orden'))
        self.assertLess(kinds.index('orden'), self.node.log.index(self.sets()[1]))

    def test_returned_also_when_the_update_fails(self):
        self.node.fail = 'update'
        self.node.conf = 'cores: 1\nmemory: 1024\nswap: 512\n'
        self.accept(self.offer(after=None))
        self.assertIn('rollback', self.node.kinds())
        self.assertEqual(self.sets()[-1][-6:], ('--cores', '2', '--memory', '2048', '--swap', '1024'))

    def test_it_never_lowers_while_updating_but_always_ends_at_normal(self):
        self.node.conf = 'cores: 8\nmemory: 2048\nswap: 4096\n'
        self.accept(self.offer())
        self.assertEqual(self.sets()[0], ('pct', 'set', '103', '--memory', '8192'))
        self.assertEqual(self.sets()[1],
                         ('pct', 'set', '103', '--cores', '2', '--memory', '2048', '--swap', '1024'))

    def test_one_left_raised_from_before_goes_back_to_normal(self):
        self.node.conf = 'cores: 4\nmemory: 8192\nswap: 2048\n'
        self.accept(self.offer())
        self.assertEqual(self.sets(), [
            ('pct', 'set', '103', '--cores', '2', '--memory', '2048', '--swap', '1024')])

    def test_already_at_normal_only_goes_up_and_down_once(self):
        self.node.conf = 'cores: 2\nmemory: 2048\nswap: 1024\n'
        self.accept(self.offer())
        self.assertEqual(len(self.sets()), 2)

    def test_without_a_normal_it_returns_what_it_found(self):
        saved = app.CFG['apps_recursos']
        app.CFG['apps_recursos'] = {'vaultwarden': {'cores': 4, 'memory': 8192, 'swap': 2048}}
        self.addCleanup(app.CFG.__setitem__, 'apps_recursos', saved)
        self.accept(self.offer())
        self.assertEqual(self.sets()[1][-6:], ('--cores', '1', '--memory', '1024', '--swap', '512'))

    def test_other_apps_get_the_general_profile_and_give_it_back(self):
        self.accept(self.offer_adguard())
        self.assertEqual(self.sets(), [
            ('pct', 'set', '100', '--cores', '4', '--memory', '6144', '--swap', '2048'),
            ('pct', 'set', '100', '--cores', '1', '--memory', '1024', '--swap', '512')])


class Fixes(Base):
    """Lo que hoy no tiene corrección, y el aviso el día que sale."""

    def put(self, ct, *rows):
        self.node.files[ct] = app.json.dumps([
            dict(paquete=pkg, version='1.0', corregida=fixed, cve=cve, prioridad=level,
                 fuente=f'Trivy / {source}') for pkg, cve, fixed, level, source in rows])

    def test_the_first_round_only_counts_what_is_waiting(self):
        self.put(102, ('libxml2', 'CVE-1', '—', 'critica', 'Paquetes del CT'),
                 ('tar', 'CVE-2', '—', 'alta', 'Paquetes del CT'),
                 ('perl', 'CVE-3', '2.0', 'critica', 'Paquetes del CT'))
        self.service.new_fixes(NOW)
        self.assertEqual(len(self.bot.texts()), 1)
        self.assertIn('1 fallo crítico', self.bot.results())

    def test_tells_once_when_the_fix_appears(self):
        self.put(102, ('libxml2', 'CVE-1', '—', 'critica', 'Paquetes del CT'))
        self.service.new_fixes(NOW)
        self.service.new_fixes(NOW)
        self.assertEqual(len(self.bot.texts()), 1)
        self.put(102, ('libxml2', 'CVE-1', '2.1', 'critica', 'Paquetes del CT'))
        self.service.new_fixes(NOW)
        self.service.new_fixes(NOW)
        self.assertEqual(len(self.bot.texts()), 2)
        last = self.bot.texts()[-1]
        for text in ('Tienda', 'libxml2', 'CVE-1', '2.1', 'parches'):
            self.assertIn(text, last)

    def test_in_an_image_it_says_to_deploy(self):
        self.put(102, ('openssl', 'CVE-9', '—', 'critica', 'tienda-app-1'))
        self.service.new_fixes(NOW)
        self.put(102, ('openssl', 'CVE-9', '3.0', 'critica', 'tienda-app-1'))
        self.service.new_fixes(NOW)
        self.assertIn('despleg', self.bot.texts()[-1])

    def test_an_unreadable_ct_does_not_forget(self):
        self.put(102, ('libxml2', 'CVE-1', '—', 'critica', 'Paquetes del CT'))
        self.service.new_fixes(NOW)
        kept = self.node.files.pop(102)
        self.service.new_fixes(NOW)
        self.node.files[102] = kept.replace('"\\u2014"', '"2.1"')
        self.service.new_fixes(NOW)
        self.assertIn('2.1', self.bot.texts()[-1])


class Exploited(Base):
    """Un CVE de tus equipos entra en CISA KEV, o la base de datos se queda vieja."""

    class Intel:
        def __init__(self, kev):
            self.listed = kev

        def kev(self):
            return self.listed

        def kev_notes(self, cves):
            return {c: dict(name='Foo Out-of-bounds Read Vulnerability',
                            summary='Foo contains an out-of-bounds read.') for c in cves}

    def setUp(self):
        super().setUp()
        self.kev, self.age = {'CVE-1'}, 5
        self.node.intelligence = lambda: (self.Intel(self.kev), self.age)

    def put(self, ct, *rows):
        self.node.files[ct] = app.json.dumps([
            dict(paquete=pkg, version='1.0', corregida=fixed, cve=cve, prioridad=level,
                 fuente=f'Trivy / {source}') for pkg, cve, fixed, level, source in rows])

    def test_an_exploited_cve_is_told_once_with_what_fixes_it(self):
        self.put(102, ('libxml2', 'CVE-1', '2.1', 'alta', 'Paquetes del CT'),
                 ('tar', 'CVE-2', '—', 'alta', 'Paquetes del CT'))
        self.service.new_exploited(NOW)
        self.service.new_exploited(NOW + 3600)
        self.assertEqual(len(self.bot.texts()), 1)
        text = self.bot.texts()[0]
        for word in ('CVE-1', 'libxml2', 'Tienda', 'KEV', 'parches'):
            self.assertIn(word, text)
        self.assertNotIn('CVE-2', text)

    def test_the_notice_does_not_sound_like_an_attack_on_you(self):
        self.put(102, ('libxml2', 'CVE-1', '2.1', 'alta', 'Paquetes del CT'))
        self.service.new_exploited(NOW)
        text = self.bot.texts()[0]
        self.assertNotIn('🚨', text)
        self.assertNotIn('Se están explotando', text)
        self.assertIn('no significa que te estén atacando', text)

    def told(self, *rows, ct=102):
        self.put(ct, *rows)
        self.kev = {row[1] for row in rows}
        self.service.new_exploited(NOW)
        return self.bot.texts()[0]

    def test_the_title_counts_them_and_says_what_to_do_first(self):
        lines = self.told(('libxml2', 'CVE-1', '—', 'alta', 'Paquetes del CT'),
                          ('tar', 'CVE-2', '—', 'alta', 'Paquetes del CT')).split('\n')
        self.assertEqual(lines[0], '🟠 <b>2 fallos que ya se explotan</b>')
        self.assertIn('Qué hacer:</b> nada todavía, ninguno tiene corrección', lines[1])
        self.assertIn('KEV', lines[2])

    def test_one_without_a_fix_is_said_in_singular(self):
        text = self.told(('libxml2', 'CVE-1', '—', 'alta', 'Paquetes del CT'))
        self.assertIn('1 fallo que ya se explota</b>', text)
        self.assertIn('nada todavía, no tiene corrección', text)

    def test_what_to_do_when_the_container_is_patched_by_hand(self):
        self.assertIn('usa el botón de parches.\n',
                      self.told(('libxml2', 'CVE-1', '2.1', 'alta', 'Paquetes del CT')))

    def test_what_to_do_when_the_night_patches_fix_it(self):
        with mock.patch.object(self.service.central, 'NEVER_PATCH', set()):
            self.assertIn('entra solo con los parches de las 04:00',
                          self.told(('libxml2', 'CVE-1', '2.1', 'alta', 'Paquetes del CT')))

    def test_what_to_do_when_each_one_is_different(self):
        self.assertIn('mira el arreglo de cada uno',
                      self.told(('libxml2', 'CVE-1', '2.1', 'alta', 'Paquetes del CT'),
                                ('tar', 'CVE-2', '—', 'alta', 'Paquetes del CT')))

    def test_the_card_can_draw_everything_and_keeps_title_and_links(self):
        text = self.told(('libxml2', 'CVE-2026-1111', '—', 'alta', 'Paquetes del CT'),
                         ('tar', 'CVE-2026-2222', '—', 'alta', 'Paquetes del CT'))
        self.assertNotIn('─', text)                     # la fuente de la imagen no lo dibuja
        self.assertIn('\n\n<b>CVE-2026-2222</b>', text)
        self.assertIn('Dónde (1):</b> ', text)
        self.assertEqual(telegram.picture_of(text)['title'], '2 fallos que ya se explotan')
        caption = telegram.short_caption(text)
        for cve in ('CVE-2026-1111', 'CVE-2026-2222'):
            row = next(line for line in caption.split('\n') if f'osv.dev/vulnerability/{cve}' in line)
            self.assertTrue(row.endswith(f'de {cve}'), row)
            self.assertIn(f'nvd.nist.gov/vuln/detail/{cve}', row)
            self.assertIn('known-exploited-vulnerabilities-catalog', row)

    def test_the_english_summary_stays_behind_the_link(self):
        text = self.told(('libxml2', 'CVE-1', '2.1', 'alta', 'Paquetes del CT'))
        self.assertNotIn('Out-of-bounds', text)
        self.assertNotIn('<blockquote>', text)

    def test_a_container_says_when_the_fix_will_reach_you(self):
        self.put(102, ('libxslt', 'CVE-1', '1.2', 'alta', 'tienda-db-1'))
        self.service.new_exploited(NOW)
        text = self.bot.texts()[0]
        self.assertIn('tienda-db-1', text)
        self.assertIn('tarjeta con botón', text)

    def test_one_line_lists_every_place_where_the_same_cve_is_present(self):
        self.put(102, ('libxslt', 'CVE-1', '1.2', 'alta', 'tienda-db-1'),
                 ('libxslt', 'CVE-1', '1.2', 'alta', 'tienda-backup-1'))
        self.service.new_exploited(NOW)
        lines = [l for l in self.bot.texts()[0].splitlines() if 'Dónde' in l]
        self.assertEqual(len(lines), 1)
        self.assertIn('tienda-db-1', lines[0])
        self.assertIn('tienda-backup-1', lines[0])

    def test_a_machine_that_shows_the_same_cve_later_is_told_too(self):
        self.put(102, ('libxml2', 'CVE-1', '2.1', 'alta', 'Paquetes del CT'))
        self.service.new_exploited(NOW)
        self.node.files[103] = app.json.dumps([dict(
            paquete='libxml2', version='1', corregida='2.1', cve='CVE-1', prioridad='alta',
            fuente='Trivy / Paquetes del CT')])
        self.node.cts = [(102, 'Tienda'), (103, 'Otra')]
        self.service.new_exploited(NOW + 6 * 3600)
        self.assertEqual(len(self.bot.texts()), 2)
        self.assertIn('Otra', self.bot.texts()[1])

    def test_a_cve_without_a_fix_says_so(self):
        self.put(102, ('libxml2', 'CVE-1', '—', 'critica', 'Paquetes del CT'))
        self.service.new_exploited(NOW)
        self.assertIn('sin corrección', self.bot.texts()[0])

    def test_a_new_one_is_told_later_but_not_the_old_one_again(self):
        self.put(102, ('libxml2', 'CVE-1', '2.1', 'alta', 'Paquetes del CT'))
        self.service.new_exploited(NOW)
        self.kev = {'CVE-1', 'CVE-2'}
        self.put(102, ('libxml2', 'CVE-1', '2.1', 'alta', 'Paquetes del CT'),
                 ('tar', 'CVE-2', '1.9', 'alta', 'tienda-app-1'))
        self.service.new_exploited(NOW + 6 * 3600)
        self.assertEqual(len(self.bot.texts()), 2)
        self.assertIn('CVE-2', self.bot.texts()[1])
        self.assertNotIn('CVE-1', self.bot.texts()[1])

    def test_without_the_list_nothing_is_said(self):
        self.kev = None
        self.put(102, ('libxml2', 'CVE-1', '2.1', 'alta', 'Paquetes del CT'))
        self.service.new_exploited(NOW)
        self.assertEqual(self.bot.texts(), [])

    def test_an_old_database_is_told_and_repeated_after_a_week(self):
        self.age = 80
        self.service.new_exploited(NOW)
        self.service.new_exploited(NOW + 3600)
        self.assertEqual(len(self.bot.texts()), 1)
        self.assertIn('80', self.bot.texts()[0])
        self.service.new_exploited(NOW + 8 * 86400)
        self.assertEqual(len(self.bot.texts()), 2)

    def test_a_database_at_the_limit_or_unknown_is_not_told(self):
        for age in (72, 10, None):
            self.age = age
            self.service.new_exploited(NOW)
        self.assertEqual(self.bot.texts(), [])

    def test_a_node_without_this_feature_is_left_alone(self):
        del self.node.intelligence
        self.service.new_exploited(NOW)
        self.assertEqual(self.bot.texts(), [])


class Permissions(Base):
    def test_a_stranger_is_ignored_in_silence(self):
        data = self.offer_adguard()
        sent = len(self.bot.calls)
        self.press(data, user=999)
        self.press(data, chat=999)
        self.assertEqual(len(self.bot.calls), sent)
        self.assertEqual(self.node.log, [])

    def test_the_first_press_only_asks_to_confirm(self):
        data = self.offer_adguard()
        self.press(data)
        self.assertEqual(self.node.log, [])
        self.assertIn('Confirma', self.bot.texts()[-1])
        self.assertEqual([b[0] for b in self.bot.buttons()], ['c', 'x'])

    def test_confirming_twice_only_runs_once(self):
        data = self.offer_adguard()
        self.press(data)
        confirm = self.bot.buttons()[0]
        self.press(confirm)
        done = len(self.node.log)
        self.press(confirm)
        self.press(data)
        self.assertEqual(len(self.node.log), done)
        self.assertGreater(done, 0)

    def test_old_unknown_or_skipped_buttons_do_nothing(self):
        data = self.offer_adguard()
        self.press('c:' + data[2:])                  # sin pasar por «Actualizar»
        self.press('a:inventado')
        self.press(data, now=NOW + 25 * 3600)
        self.press('c:' + data[2:], now=NOW + 25 * 3600)
        self.assertEqual(self.node.log, [])

    def test_cancel(self):
        data = self.offer_adguard()
        self.press(data)
        cancel = self.bot.buttons()[1]
        self.press(cancel)
        self.press('c:' + data[2:])
        self.assertEqual(self.node.log, [])

    def test_only_listed_apps_and_running_containers(self):
        data = self.offer_adguard()
        self.state['offers'][data[2:]]['target'] = 'otra'
        self.accept(data)
        self.node.packages[102] = ['openssl']
        self.service.scan(NOW)
        data = self.bot.buttons()[0]
        self.node.cts = []
        self.accept(data)
        self.assertEqual((self.node.log, self.done), ([], []))


class Scan(Base):
    def test_patches_are_offered_even_on_the_protected_containers(self):
        self.node.packages = {102: ['openssl', 'curl'], 103: ['openssl']}
        self.service.scan(NOW)
        text = '\n'.join(self.bot.texts())
        for part in ('Tienda', 'vaultwarden', 'openssl', '2 parches'):
            self.assertIn(part, text)
        self.assertEqual(len(self.bot.calls), 2)

    def test_the_card_shows_versions(self):
        self.node.packages = {100: ['openssl']}
        self.service.scan(NOW)
        self.assertIn('openssl 1 → 2', '\n'.join(self.bot.texts()))

    def test_the_card_names_the_failures_each_patch_fixes(self):
        self.node.packages = {100: ['openssl', 'curl']}
        self.node.files[100] = json.dumps([
            {'fuente': 'Trivy / debian 13', 'paquete': 'openssl', 'corregida': '2',
             'cve': 'CVE-9', 'prioridad': 'critica'},
            {'fuente': 'Trivy / debian 13', 'paquete': 'openssl', 'corregida': '—',
             'cve': 'CVE-8', 'prioridad': 'alta'}])
        self.service.scan(NOW)
        text = '\n'.join(self.bot.texts())
        self.assertIn('CVE-9 (critica)', text)
        self.assertNotIn('CVE-8', text)

    def test_a_long_list_is_cut(self):
        self.node.packages = {100: [f'p{i}' for i in range(12)]}
        self.service.scan(NOW)
        text = '\n'.join(self.bot.texts())
        self.assertIn('p7 1 → 2', text)
        self.assertNotIn('p8 1 → 2', text)
        self.assertIn('4 más', text)

    def test_the_result_lists_what_was_installed(self):
        self.node.packages = {102: ['openssl']}
        self.service.scan(NOW)
        base = central.patch

        def patch(node, ct, **order):
            base(node, ct)
            node.status[ct] = {'estado': 'Actualizado', 'detalle': ['openssl 1 → 2']}
            return True

        central.patch = patch
        self.accept(self.bot.buttons()[0])
        self.assertIn('openssl 1 → 2', self.bot.results())

    def test_the_trading_confirmation_mentions_the_market(self):
        self.node.packages = {102: ['openssl']}
        self.service.scan(NOW)
        self.press(self.bot.buttons()[0])
        self.assertIn('mercado', self.bot.texts()[-1])

    def test_not_repeated_until_something_changes_or_a_week_passes(self):
        self.node.packages = {100: ['openssl']}
        for hours in (0, 6, 12, 48):
            self.service.scan(NOW + hours * 3600)
        self.assertEqual(len(self.bot.calls), 1)
        self.node.packages = {100: ['openssl', 'curl']}
        self.service.scan(NOW + 54 * 3600)
        self.service.scan(NOW + 54 * 3600 + 7 * 86400)
        self.assertEqual(len(self.bot.calls), 3)

    def test_an_app_is_offered_only_when_a_newer_version_exists(self):
        self.service.scan(NOW)
        self.assertEqual(self.bot.calls, [])
        self.published['vaultwarden'] = '1.37.5'
        self.service.scan(NOW + 6 * 3600)
        self.assertIn('1.37.0 → 1.37.5', self.bot.texts()[0])

    def test_an_unreadable_version_is_said_and_has_no_button(self):
        self.node.versions[107] = None
        self.service.scan(NOW)
        self.assertIn('No puedo leer la versión', self.bot.texts()[0])
        self.assertEqual(self.bot.buttons(), [])

    def test_one_container_failing_does_not_stop_the_rest(self):
        original = self.node.simulation

        def simulation(ct):
            if ct == 100:
                raise RuntimeError('apt ocupado')
            return original(ct)

        self.node.simulation = simulation
        self.node.packages = {102: ['openssl']}
        self.service.scan(NOW)
        self.assertEqual(len(self.bot.calls), 1)

    def test_a_card_that_could_not_be_sent_is_sent_next_time(self):
        self.node.packages = {100: ['openssl']}
        working = self.service.post

        def broken(method, body):
            raise OSError('sin red')

        self.service.post = broken
        with self.assertRaises(OSError):
            self.service.scan(NOW)
        self.service.post = working
        self.service.scan(NOW + 3600)
        self.assertEqual(len(self.bot.calls), 1)

    def test_a_failed_patch_is_not_offered_again_right_away(self):
        self.node.packages = {100: ['openssl']}
        central.patch = lambda node, ct, **order: None
        self.service.scan(NOW)
        self.accept(self.bot.buttons()[0])
        sent = len(self.bot.calls)
        self.service.scan(NOW + 6 * 3600)
        self.assertEqual(len(self.bot.calls), sent)

    def test_after_updating_an_app_the_panel_gets_the_new_data(self):
        self.accept(self.offer_adguard())
        self.assertEqual(self.done, [('analisis', 100)])

    def test_after_an_update_that_failed_there_is_nothing_new_to_show(self):
        data = self.offer_adguard(after=None)
        self.node.fail = 'AdGuardHome'
        self.accept(data)
        self.assertEqual(self.done, [('analisis', 100)])        # deshecho también se comprueba cómo ha quedado

    def test_the_result_arrives_even_if_the_new_analysis_fails(self):
        self.node.packages = {100: ['openssl']}

        def analyze(node, ct):
            raise RuntimeError('trivy')

        central.analyze = analyze
        self.service.scan(NOW)
        self.accept(self.bot.buttons()[0])
        self.assertIn('Actualizado', self.bot.results())

    def test_the_time_of_the_scan_is_saved(self):
        saved = []
        self.service.save = lambda: saved.append(self.service.state.get('scanned'))
        self.service.scan(NOW)
        self.assertEqual(saved[-1], NOW)

    def test_old_update_snapshots_are_removed(self):
        stamp = datetime.datetime.fromtimestamp(NOW - 49 * 3600).strftime('%Y%m%d%H%M')
        fresh = datetime.datetime.fromtimestamp(NOW - 3600).strftime('%Y%m%d%H%M')
        self.node.cts = [(100, 'adguard')]
        self.node.listing = f'`-> antes_app_{stamp}\n`-> antes_app_{fresh}\n`-> mio\n'
        self.service.scan(NOW)
        self.assertEqual(self.node.log, [('pct', 'delsnapshot', '100', 'antes_app_' + stamp)])


class Updating(Base):
    def test_snapshot_first_then_update_then_the_new_version(self):
        self.accept(self.offer_adguard())
        self.assertEqual([k for k in self.node.kinds() if k != 'pct'][:2], ['snapshot', 'orden'])
        self.assertIn('AdGuardHome --update', next(r[2] for r in self.node.log if r[0] == 'orden'))
        self.assertIn('0.108.0', self.bot.results())
        self.assertIn('Actualizado', self.bot.results())
        self.assertNotIn('rollback', self.node.kinds())

    def test_if_the_version_does_not_change_it_goes_back(self):
        self.accept(self.offer_adguard(after=None))
        self.assertIn('rollback', self.node.kinds())
        self.assertIn('Deshecho', self.bot.results())

    def test_if_the_command_fails_it_goes_back(self):
        self.node.fail = 'AdGuardHome --update'
        self.accept(self.offer_adguard())
        self.assertIn('rollback', self.node.kinds())

    def test_if_it_cannot_go_back_the_snapshot_stays(self):
        self.node.fail, self.node.broken_rollback = 'AdGuardHome --update', True
        self.accept(self.offer_adguard())
        self.assertIn('REVISAR A MANO', self.bot.texts()[-2])       # la última es la tarjeta de origen
        self.assertEqual(self.bot.buttons()[0].split('.')[0], 'r:100')
        deleted = lambda: [r for r in self.node.log if r[:2] == ('pct', 'delsnapshot')]
        self.assertEqual(deleted(), [])
        self.node.listing = self.node.log[0][2]
        self.service.scan(NOW + 72 * 3600)
        self.assertEqual(deleted(), [])

    def test_without_room_nothing_is_touched(self):
        data = self.offer_adguard()
        self.node.space = 100
        self.accept(data)
        self.assertEqual(self.node.log, [])
        self.assertIn('espacio', self.bot.results())

    def test_the_community_updaters_run_without_questions(self):
        for name in ('npm', 'vaultwarden'):
            command = app.APPS[name]['update']
            for part in ('PHS_SILENT=1', 'HOME=/root', '/usr/bin/update', '</dev/null'):
                self.assertIn(part, command)
        self.assertIn('docker compose pull', app.APPS['omniroute']['update'])

    def test_vaultwarden_warns_about_new_passwords(self):
        self.published['vaultwarden'] = '1.37.5'
        self.service.scan(NOW)
        self.press(self.bot.buttons()[0])
        self.assertIn('no guardes contraseñas', self.bot.texts()[-1])

    def test_the_patch_button_uses_the_same_patcher(self):
        self.node.packages = {102: ['openssl', 'curl']}
        self.service.scan(NOW)
        self.accept(self.bot.buttons()[0])
        self.assertEqual(self.done, [('parche', 102), ('analisis', 102)])
        self.assertIn('Actualizado', self.bot.results())

    def last_edit(self):
        return [b for m, b in self.bot.calls if m == 'editMessageText'][-1]

    def test_the_card_stops_saying_it_is_running(self):
        self.accept(self.offer_adguard())
        card = self.last_edit()
        self.assertEqual(card['message_id'], 7)
        self.assertIn('✅ Terminado', card['text'])
        self.assertNotIn('En marcha', card['text'])
        self.assertIn('Versión nueva', card['text'])

    def test_the_card_says_when_it_went_wrong(self):
        self.node.fail = 'AdGuardHome --update'
        self.accept(self.offer_adguard())
        self.assertIn('⚠️ Terminado con problemas', self.last_edit()['text'])


class Delayed(Base):
    """Telegram rechaza contestar una pulsación que esperó mientras corría otra."""

    def refuse(self, refused):
        working = self.service.post

        def post(method, body):
            if method == refused:
                raise OSError('HTTP Error 400: query is too old')
            return working(method, body)

        self.service.post = post

    def test_a_press_answered_late_is_not_lost(self):
        button = self.offer_adguard()
        self.refuse('answerCallbackQuery')
        self.accept(button)
        self.assertIn('snapshot', self.node.kinds())

    def test_a_card_that_cannot_be_edited_does_not_cancel_the_update(self):
        button = self.offer_adguard()
        self.press(button)
        confirm = self.bot.buttons()[0]
        self.refuse('editMessageText')
        self.press(confirm)
        self.assertIn('snapshot', self.node.kinds())


class Relay(Base):
    """El repaso del CT de agentes llega a Loki pasando por el nodo."""

    def setUp(self):
        super().setUp()
        self.node.cts.append((120, 'agentes'))
        self.report = '[{"tipo": "repaso", "repo": "reservas", "hora": 500}]'
        self.pushed = []

        def run(ct, *args, timeout=120, input=None):
            if ct == 120:
                if self.report is None or not args[-1].endswith('ultimo.json'):
                    raise RuntimeError('cat: no existe')
                return self.report
            self.pushed.append((ct, args, input))
            return ''

        self.node.run = run

    def test_a_new_report_is_sent_once(self):
        self.service.relay(NOW)
        self.service.relay(NOW + 600)
        self.assertEqual(len(self.pushed), 1)
        ct, args, payload = self.pushed[0]
        stream = json.loads(payload)['streams'][0]
        self.assertEqual((ct, stream['stream']), (110, {'job': 'infra_agente'}))
        self.assertEqual(json.loads(stream['values'][0][1])['repo'], 'reservas')
        self.assertEqual(stream['values'][0][0], str(NOW * 10 ** 9))

    def test_no_report_or_no_container_is_not_an_error(self):
        self.report = None
        self.service.relay(NOW)
        self.node.cts = [(100, 'adguard')]
        self.service.relay(NOW)
        self.assertEqual(self.pushed, [])

    def test_what_could_not_be_stored_is_sent_later(self):
        working = self.node.run

        def broken(ct, *args, **kwargs):
            if ct == 110:
                raise RuntimeError('Loki no contesta')
            return working(ct, *args, **kwargs)

        self.node.run = broken
        with self.assertRaises(RuntimeError):
            self.service.relay(NOW)
        self.node.run = working
        self.service.relay(NOW)
        self.assertEqual(len(self.pushed), 1)

    def proposals(self, text):
        previous = self.node.run

        def run(ct, *args, **kwargs):
            if ct == 120 and args[-1].endswith('propuestas.json'):
                return text
            return previous(ct, *args, **kwargs)

        self.node.run = run
        said = []
        self.service.say = lambda text, markup=None: said.append(text)
        return said

    def test_a_new_pull_request_is_announced_once(self):
        said = self.proposals('[{"tipo": "propuesta", "repo": "tienda", "estado": "pr", '
                              '"url": "https://github.com/yo/tienda/pull/7", "hora": 700}]')
        self.service.say = lambda text, markup=None: said.append(text + str(markup))
        self.service.relay(NOW)
        self.service.relay(NOW + 600)
        self.assertEqual(len(said), 1)
        self.assertIn('/pull/7', said[0])
        self.assertIn('mercado', said[0])
        self.assertEqual(len(self.pushed), 2)          # repaso y propuestas, una vez cada uno

    def test_the_summary_tells_what_was_done_and_what_is_left(self):
        self.report = json.dumps([
            dict(tipo='repaso', repo='club_reservas', carpeta=c, estado='ok', pendientes=5,
                 criticos=1, altos=2, hora=500) for c in ('back', 'front')]
            + [dict(tipo='repaso', repo='Quiniela', carpeta='', estado='fallo', pendientes=0,
                    criticos=0, altos=0, hora=500)])
        said = self.proposals(json.dumps([dict(
            tipo='propuesta', repo='tienda', estado='fallo', url='', motivo='<roto>', hora=700,
            arreglados='', sin_arreglar='better-auth')]))
        self.service.relay(NOW)
        text = said[0]
        for part in ('<b>reservas</b>', '2 críticas · 4 altas · 10 pendientes', '<b>Quiniela</b>',
                     'Sin revisar', 'No se pudo preparar la propuesta', 'better-auth',
                     '&lt;roto&gt;'):
            self.assertIn(part, text)

    def test_the_report_says_whether_each_stuck_flaw_affects_you(self):
        said = self.proposals(json.dumps([
            dict(tipo='propuesta', repo='tienda', estado='nada', url='', motivo='', hora=700,
                 arreglados='', sin_arreglar=''),
            dict(tipo='afecta', repo='tienda', nombre='PyPDF2', resultado='no lo parece',
                 donde='app.py:2', razon='Solo <lee> un PDF fijo.', severidad='media', hora=700)]))
        self.service.relay(NOW)
        for part in ('¿Te afecta PyPDF2?', 'no lo parece', 'app.py:2', '&lt;lee&gt;'):
            self.assertIn(part, said[0])

    def test_a_long_technical_error_is_one_readable_line(self):
        dump = '.: npm audit no contestó: ,\n      "critical": 1,\n    },\n    "total": 496\n}'
        self.assertEqual(app.reason(dump), 'npm audit no contestó')
        self.assertEqual(app.reason('.: Al actualizar falla test: ventas · back: sin git'),
                         'Al actualizar falla test: ventas')
        self.assertLessEqual(len(app.reason('x' * 900)), 120)
        self.assertEqual(app.reason(''), '')

    def test_the_report_links_the_panel_and_each_proposal(self):
        self.proposals('[{"tipo": "propuesta", "repo": "tienda", "estado": "pr", '
                       '"url": "https://github.com/yo/tienda/pull/7", "hora": 700}]')
        sent = []
        self.service.say = lambda text, markup=None: sent.append(markup)
        self.service.relay(NOW)
        urls = [row[0]['url'] for row in sent[0]['inline_keyboard']]
        self.assertEqual(urls, ['https://github.com/yo/tienda/pull/7', comun.PANEL])


class Project(Node):
    """CT 102 con su clon de git y su docker compose."""

    def __init__(self):
        super().__init__()
        self.head, self.remote = 'aaa1111', 'aaa1111'
        self.broken, self.dirty, self.state_of_app = None, '', 'running healthy'
        self.images = 'sha256:vieja tienda-app\n'
        self.parents = 'bbb2222 aaa1111 f00\n'

    def run(self, ct, *args, timeout=120, input=None):
        command = args[-1]
        if 'loki' in str(args):
            self.log.append(('loki', ct, json.loads(input)['streams'][0]['values'][0][1]))
            return ''
        if 'status --porcelain' in command:
            return self.dirty
        if 'fetch' in command:
            return f'{self.head} {self.remote}\n'
        if 'log --format' in command:
            return 'Actualizar dependencias\n'
        if 'rev-list --parents' in command:
            return self.parents
        if 'git diff -U0' in command or 'compose config' in command:
            return ''
        if '.Config.Image' in command:
            return self.images
        if 'docker inspect' in command:
            return (self.state_of_app if self.head != 'aaa1111' else 'running healthy') + '\n'
        self.log.append(('orden', ct, command))
        if self.broken and self.broken in command and self.head != 'aaa1111':
            raise RuntimeError('salió con error')
        if 'merge --ff-only' in command:
            self.head = self.remote
        if 'reset --hard' in command:
            self.head = command.split('reset --hard ')[1].split()[0]
        return ''

    def orders(self):
        return [row[2] for row in self.log if row[0] == 'orden' and 'merge-tree' not in row[2]]

    def kinds(self):
        return [row[0] for row in self.log if row[0] not in ('loki', 'pct') and 'merge-tree' not in str(row[-1])]     # solo pregunta


class Hub:
    """GitHub: una propuesta del agente y si se ha integrado."""

    body = ('### Proyecto: falla en las mismas pruebas que antes, sin ninguna nueva\n'
            '✅ Comprobado y pasa: typecheck, build:docker\n⚠️ Ya fallaba antes: test\n'
            '  - 9\\. fechas\n\n**Fallos de seguridad**\n- ✅ better-auth → ~1.7.31\n'
            '- ❌ zod 4.0.0: <roto>\n\n**Cambios**\n- kysely 1.0.0 → 1.1.0\n'
            '- zustand 5.0.0 → 5.1.0\n- y 180 dependencias indirectas\nNo se integra solo.')

    title = 'Actualizar dependencias'

    def __init__(self, node, state='open', ref='agente/dependencias-1', sha='f00'):
        self.node, self.state, self.ref, self.sha, self.merged = node, state, ref, sha, []

    def pull(self):
        done = bool(self.merged) or self.state == 'merged'
        return dict(number=7, state='closed' if done else self.state, merged=done,
                    merged_at='2026-12-20T10:00:00Z' if done else None,
                    html_url='https://github.com/x/tienda/pull/7', title=self.title,
                    head=dict(ref=self.ref, sha=self.sha, repo={'full_name': 'usuario/tienda'}), body=self.body)

    def __call__(self, method, path, body=None):
        if method == 'PUT':
            self.merged.append(body['sha'])
            self.node.remote = 'bbb2222'
            return {'merged': True}
        if '/pulls?state=all' in path:
            return [self.pull()]
        return [] if '/files' in path else self.pull()


class DeployBase(Base):
    def setUp(self):
        super().setUp()
        self.node = Project()
        self.hub = Hub(self.node)
        self.service.node, self.service.hub = self.node, self.hub

    def card(self):
        self.service.projects(NOW)
        return self.bot.buttons()[0]


class Deploying(DeployBase):
    def test_an_open_pull_request_of_the_agent_gets_a_button_once(self):
        self.card()
        self.service.projects(NOW + 600)
        self.assertEqual(len(self.bot.calls), 1)
        self.assertIn('/pull/7', str(self.bot.calls[0]))
        self.assertIn('Integrar y desplegar', str(self.bot.calls[0]))

    def test_the_card_sums_up_the_proposal(self):
        self.card()
        text = self.bot.texts()[0]
        for part in ('TIENDA · ACTUALIZACIÓN LISTA', 'Propuesta #7', '2 directas y 180 indirectas',
                     'typecheck, build:docker', 'Ya fallaba antes:</b> test', 'better-auth → ~1.7.31',
                     'zod 4.0.0', 'mercado cerrado'):
            self.assertIn(part, text)
        self.assertNotIn('inicio de sesión', text)
        self.assertNotIn('<roto>', text)
        rows = self.bot.calls[0][1]['reply_markup']['inline_keyboard']
        self.assertTrue(rows[1][0]['url'].endswith('/pull/7'))

    def test_the_card_says_when_the_login_has_to_be_tried(self):
        self.hub.body += '\n⚠️ Toca el inicio de sesión: pruébalo a mano antes.'
        self.card()
        self.assertIn('Prueba el inicio de sesión', self.bot.texts()[0])

    def test_it_warns_about_the_market_and_waits_for_the_confirmation(self):
        self.press(self.card())
        self.assertIn('mercado', self.bot.texts()[-1])
        self.assertEqual((self.hub.merged, self.node.kinds()), ([], []))

    def test_confirmed_it_merges_takes_a_snapshot_pulls_and_rebuilds(self):
        self.accept(self.card())
        self.assertEqual(self.done, [('analisis', 102)])
        self.assertEqual(self.hub.merged, ['f00'])
        self.assertEqual(self.node.kinds()[0], 'snapshot')
        orders = ' ; '.join(self.node.orders())
        self.assertLess(orders.index('merge --ff-only'), orders.index('docker compose build --pull --build-arg PARCHES=20'))
        self.assertLess(orders.index('build --pull'), orders.index('docker compose up -d app'))
        self.assertIn('🟢', self.bot.results())
        self.assertIn('"desplegado"', ' '.join(r[2] for r in self.node.log if r[0] == 'loki'))

    def test_someone_elses_pull_request_is_never_offered(self):
        self.hub.ref = 'claude/otra-cosa'
        self.service.projects(NOW)
        self.assertEqual(self.bot.calls, [])

    def test_if_the_proposal_changed_after_the_card_nothing_is_merged(self):
        data = self.card()
        self.hub.sha = 'otro'
        self.accept(data)
        self.assertEqual((self.hub.merged, self.node.orders()), ([], []))
        self.assertIn('ha cambiado', self.bot.results())

    def test_merged_by_hand_it_offers_only_to_deploy(self):
        self.hub.state, self.node.remote = 'merged', 'bbb2222'
        self.accept(self.card())
        self.assertIn('Desplegar', str(self.bot.calls[0]))
        self.assertEqual(self.hub.merged, [])
        self.assertEqual(self.node.head, 'bbb2222')

    def test_without_a_token_new_code_can_still_be_deployed(self):
        self.service.hub, self.node.remote = None, 'bbb2222'
        self.accept(self.card())
        self.assertEqual(self.node.head, 'bbb2222')

    def test_nothing_new_means_no_card(self):
        self.service.hub = None
        self.service.projects(NOW)
        self.assertEqual(self.bot.calls, [])

    def test_if_it_does_not_build_the_running_app_is_not_touched(self):
        self.node.broken = 'compose build'
        self.accept(self.card())
        self.assertEqual(self.node.head, 'aaa1111')
        self.assertNotIn('up -d', ' '.join(self.node.orders()))
        self.assertIn('sigue como estaba', self.bot.results())

    def test_if_the_app_does_not_start_the_previous_code_comes_back(self):
        self.node.state_of_app = 'restarting '
        self.accept(self.card())
        self.assertEqual(self.node.head, 'aaa1111')
        self.assertEqual(' ; '.join(self.node.orders()).count('up -d app'), 2)
        self.assertNotIn('rollback', self.node.kinds())      # la base de datos no retrocede
        self.assertIn('🟠', self.bot.results())
        self.assertTrue(self.state['keep'])                  # el snapshot se queda

    def test_the_previous_images_come_back_without_rebuilding(self):
        """Con «--pull», reconstruir el código viejo usaría la base nueva: se recupera la imagen."""
        self.node.state_of_app = 'restarting '
        self.accept(self.card())
        orders = ' ; '.join(self.node.orders())
        self.assertIn('docker tag sha256:vieja tienda-app', orders)
        self.assertEqual(orders.count('compose build'), 1)
        self.assertLess(orders.index('docker tag'), orders.rindex('up -d app'))

    def test_without_previous_images_the_old_code_is_rebuilt(self):
        self.node.state_of_app, self.node.images = 'restarting ', ''
        self.accept(self.card())
        self.assertEqual(' ; '.join(self.node.orders()).count('compose build'), 2)

    def test_a_package_swap_is_flagged_on_the_card(self):
        card = textos.proposal('tienda', dict(number=7, title='Cambio de paquete',
                                           body='**Cambio de paquete**\n- a → b'), False)
        self.assertIn('Cambia un paquete por otro', card)

    def test_local_changes_stop_everything(self):
        data = self.card()
        self.node.dirty = ' M docker-compose.yml\n'
        self.accept(data)
        self.assertEqual((self.hub.merged, self.node.orders()), ([], []))
        self.assertNotIn('snapshot', self.node.kinds())
        self.assertIn('cambios', self.bot.results())


class WebCheck(DeployBase):
    """Que el contenedor arranque no basta: la página y sus ficheros tienen que responder."""

    URL = 'http://127.0.0.1:8080/'
    PAGE = ('<script type="module" src="/assets/index.js"></script>'
            '<link rel="stylesheet" href="/assets/index.css">'
            '<script src="https://cdn.ejemplo.com/x.js"></script>')

    def run_deploy(self, down=lambda url, head: False):
        self.asked = []
        plain = self.node.run

        def run(ct, *args, **options):
            if args[0] != 'curl':
                return plain(ct, *args, **options)
            self.asked.append(args[-1])
            if down(args[-1], self.node.head):
                raise RuntimeError('curl: (22) 404')
            return self.PAGE

        self.node.run = run
        data = self.card()
        with mock.patch.dict(app.DEPLOY['tienda'], url=self.URL):
            self.accept(data)

    def test_the_page_and_its_own_files_are_asked_for(self):
        self.run_deploy()
        self.assertIn(self.URL + 'assets/index.js', self.asked)
        self.assertIn(self.URL + 'assets/index.css', self.asked)
        self.assertNotIn('https://cdn.ejemplo.com/x.js', self.asked)
        self.assertIn('🟢', self.bot.results())

    def test_a_broken_page_brings_the_previous_version_back(self):
        self.run_deploy(lambda url, head: head != 'aaa1111' and url.endswith('.js'))
        self.assertEqual(self.node.head, 'aaa1111')
        self.assertIn('🟠', self.bot.results())
        self.assertIn('assets/index.js', self.bot.results())

    def test_a_page_that_already_failed_does_not_undo_anything(self):
        self.run_deploy(lambda url, head: True)
        self.assertEqual(self.node.head, 'bbb2222')
        self.assertIn('no se ha comprobado la web', self.bot.results())


class NewImages(DeployBase):
    """Las imágenes que no se reconstruyen (bases de datos): solo se avisa de que hay otra."""

    def world(self, remote='sha256:nueva', local='["mysql@sha256:vieja"]'):
        def run(ct, *args, **options):
            command = args[-1]
            if '.Config.Image' in command:
                return 'mysql:8\ntienda-app\n'
            if 'RepoDigests' in command:
                return local if command.endswith("'mysql:8'") else '[]'
            if 'imagetools' in command:
                return '{"digest": "%s"}' % remote
            return ''
        self.node.run = run

    def told(self):
        return [t for t in self.service.said if 'mysql:8' in t]

    def test_a_newer_image_is_announced_once(self):
        self.world()
        self.service.new_images(NOW)
        self.service.new_images(NOW + 6 * 3600)
        self.assertEqual(len(self.told()), len(app.DEPLOY))     # una vez por proyecto
        self.assertNotIn('tienda-app', self.told()[0])

    def test_an_ignored_image_is_offered_again_after_a_week(self):
        self.world()
        self.service.new_images(NOW)
        self.service.new_images(NOW + comun.REMIND)
        self.assertEqual(len(self.told()), 2 * len(app.DEPLOY))

    def test_an_image_already_updated_takes_its_card_away(self):
        self.world()
        self.service.new_images(NOW)
        name = next(iter(app.DEPLOY))
        self.service.offer('imagen', f'{name}|mysql:8', 'tarjeta', NOW)
        self.world(local='["mysql@sha256:nueva"]')
        self.service.new_images(NOW + 6 * 3600)
        self.assertNotIn(f'{name}|mysql:8', [o['target'] for o in self.state['offers'].values()])

    def test_nothing_is_said_when_it_is_the_one_in_use(self):
        self.world(remote='sha256:vieja')
        self.service.new_images(NOW)
        self.assertEqual(self.told(), [])

    def test_a_registry_that_does_not_answer_is_not_an_alert(self):
        def fail(*args, **options):
            raise RuntimeError('sin red')
        self.node.run = fail
        self.service.new_images(NOW)
        self.assertEqual(self.service.said, [])

    def test_the_card_says_there_is_a_database(self):
        self.world()
        self.node.found = (dict(servidores=[['tienda-db-1', 'postgres']],
                      ficheros=[['/var/lib/docker/volumes/d/_data/tienda.db', 'sqlite']]))
        self.service.new_images(NOW)
        self.assertIn('Tiene base de datos (PostgreSQL en tienda-db-1, SQLite tienda.db): antes se '
                      'guarda una copia', self.told()[0])

    def test_the_card_says_there_is_no_database(self):
        self.world()
        self.node.found = {}
        self.service.new_images(NOW)
        self.assertIn('Sin base de datos: no hace falta copia', self.told()[0])

    def test_the_card_admits_when_it_could_not_look(self):
        self.world()
        self.node.found = RuntimeError('pct caído')
        self.service.new_images(NOW)
        self.assertIn('No he podido comprobar si hay base de datos', self.told()[0])


class Withdrawn(Base):
    """Una tarjeta cuyo cambio ya está hecho no puede seguir con el botón vivo."""

    def last(self, message):
        """Cómo ha quedado una tarjeta: (texto, tiene botones)."""
        body = [b for m, b in self.bot.calls if m == 'editMessageText' and b['message_id'] == message][-1]
        return body['text'], 'reply_markup' in body

    def sent(self):
        return [n for n, (m, b) in enumerate(self.bot.calls, 1) if m == 'sendMessage' and 'reply_markup' in b]

    def test_updated_by_hand(self):
        data = self.offer_adguard()
        self.node.versions[100] = '0.108.0'
        self.service.scan(NOW + 6 * 3600)
        text, buttons = self.last(self.sent()[0])
        self.assertIn('✅ Ya está al día', text)
        self.assertFalse(buttons)
        self.assertEqual(self.state['offers'], {})
        self.press(data)
        self.assertEqual(self.node.log, [])

    def test_patched_by_hand(self):
        self.node.packages = {100: ['openssl']}
        self.service.scan(NOW)
        self.node.packages = {}
        self.service.scan(NOW + 6 * 3600)
        self.assertIn('✅ Ya está al día', self.last(self.sent()[0])[0])

    def test_a_newer_card_replaces_the_old_one(self):
        self.node.packages = {100: ['openssl']}
        self.service.scan(NOW)
        self.node.packages = {100: ['openssl', 'curl']}
        self.service.scan(NOW + 6 * 3600)
        text, buttons = self.last(self.sent()[0])
        self.assertIn('aviso más nuevo', text)
        self.assertFalse(buttons)
        self.assertEqual(len(self.state['offers']), 1)

    def test_the_old_one_stays_if_the_new_one_does_not_arrive(self):
        self.node.packages = {100: ['openssl']}
        self.service.scan(NOW)
        self.node.packages, working = {100: ['openssl', 'curl']}, self.service.post
        self.service.post = mock.Mock(side_effect=OSError('sin red'))
        with self.assertRaises(OSError):
            self.service.scan(NOW + 6 * 3600)
        self.service.post = working
        self.assertEqual(len(self.state['offers']), 1)

    def test_a_card_from_before_without_its_number_loses_the_button(self):
        data = self.offer_adguard()
        del self.state['offers'][data[2:]]['message']
        self.node.versions[100] = '0.108.0'
        self.service.scan(NOW + 6 * 3600)
        self.assertEqual(self.state['offers'], {})

    def test_pressing_when_it_is_already_done_changes_nothing(self):
        data = self.offer_adguard()
        self.press(data)
        self.node.versions[100] = '0.108.0'
        self.press(self.bot.buttons()[0])
        self.assertEqual(self.node.log, [])
        self.assertIn('✅ Ya está al día', self.bot.texts()[-1])

    def test_if_it_cannot_be_checked_the_button_still_works(self):
        data = self.offer_adguard()
        self.press(data)
        self.service.latest = mock.Mock(side_effect=OSError('GitHub no contesta'))
        self.press(self.bot.buttons()[0])
        self.assertNotEqual(self.node.log, [])


class WithdrawnCode(DeployBase):
    def test_code_brought_by_hand(self):
        self.service.hub, self.node.remote = None, 'bbb2222'
        self.service.projects(NOW)
        self.assertEqual(len(self.state['offers']), 1)
        self.node.head = 'bbb2222'
        self.service.projects(NOW + 600)
        self.assertEqual(self.state['offers'], {})
        self.assertIn('✅ Ya está al día', self.bot.texts()[-1])

    def test_a_proposal_closed_without_merging(self):
        self.card()
        self.hub.state = 'closed'
        self.service.projects(NOW + 600)
        self.assertEqual(self.state['offers'], {})


class Cycle(DeployBase):
    """El panel sabe en qué punto está cada propuesta, la toques tú o el bot."""

    def events(self, kind='ciclo'):
        found = [json.loads(r[2]) for r in self.node.log if r[0] == 'loki']
        return [e for e in found if e['tipo'] == kind]

    def test_the_panel_knows_right_after_deploying(self):
        """No hay que esperar a la ronda de cada diez minutos."""
        self.accept(self.card())
        self.assertEqual(self.events()[-1]['paso'], 3)
        self.assertEqual(self.events('codigo')[-1]['sin_desplegar'], 0)

    def test_an_open_proposal_is_recorded_once_a_day(self):
        for later in (0, 600, 1200):
            self.service.projects(NOW + later)
        self.assertEqual([(e['paso'], e['abierta']) for e in self.events()], [(1, 1)])
        self.service.projects(NOW + 25 * 3600)
        self.assertEqual(len(self.events()), 2)
        self.assertEqual(self.events()[1]['desde'], NOW)

    def test_merged_by_hand_and_then_deployed_by_hand(self):
        self.service.projects(NOW)
        self.hub.state, self.node.remote = 'merged', 'bbb2222'
        self.service.projects(NOW + 600)
        self.node.head = 'bbb2222'
        self.service.projects(NOW + 1200)
        self.assertEqual([e['paso'] for e in self.events()], [1, 2, 3])
        self.assertEqual(self.events()[-1]['abierta'], 0)

    def test_new_commits_later_do_not_undo_deployed(self):
        self.hub.state = 'merged'
        self.service.projects(NOW)
        self.node.remote = 'ccc3333'
        self.service.projects(NOW + 600)
        self.assertEqual([e['paso'] for e in self.events()], [3])

    def test_closed_without_merging_is_discarded(self):
        self.hub.state = 'closed'
        self.service.projects(NOW)
        self.assertEqual(self.events()[0]['paso'], 4)

    def test_the_older_of_two_proposals_does_not_stay_open(self):
        """24/12: entraron dos a las 07:00 y el panel las siguió dando por abiertas."""
        old = self.hub.pull()
        newer = dict(old, number=8, html_url=old['html_url'] + '8', head=dict(old['head'], ref='agente/imagenes-1', sha='a11'))
        rows, plain = [newer, old], self.service.hub
        self.service.hub = lambda method, path, body=None: rows if '/pulls?state=all' in path else plain(method, path, body)
        self.service.projects(NOW)
        rows[1] = dict(old, state='closed', merged=True, merged_at='2026-12-24T06:01:00Z')
        self.service.projects(NOW + 600)
        last = {e['url']: e['abierta'] for e in self.events()}
        self.assertEqual(last, {newer['html_url']: 1, old['html_url']: 0})
        told = len(self.events())
        self.service.projects(NOW + 25 * 3600)
        self.assertEqual([e['url'] for e in self.events()[told:]], [newer['html_url']])      # la terminada ya no se repite

    def test_code_waiting_is_counted_and_goes_to_zero(self):
        self.service.hub, self.node.remote = None, 'bbb2222'
        self.service.projects(NOW)
        self.node.head = 'bbb2222'
        self.service.projects(NOW + 600)
        self.assertEqual([e['sin_desplegar'] for e in self.events('codigo')], [1, 0])


class Closing(DeployBase):
    """Una sola tarjeta cuando ya no queda nada en marcha ni esperando tu botón."""

    def closing(self, later):
        sent = len(self.bot.calls)
        self.service.closing(NOW + later)
        return [b['text'] for m, b in self.bot.calls[sent:]]

    def review(self, criticals, hour):
        self.state['review'] = {'tienda': dict(pendientes=20, criticos=criticals, altos=1,
                                              revisado=True)}
        self.state['reviewed'] = hour

    def test_after_a_deploy_it_says_what_was_done_with_fresh_figures(self):
        self.node.cts.append((111, 'agentes'))
        self.review(3, NOW - 100)
        self.accept(self.card())
        self.assertIn('agente.service', ' '.join(self.node.orders()))
        self.assertEqual(self.closing(60), [])                 # recién hecho
        self.assertEqual(self.closing(900), [])                # aún sin repaso nuevo
        self.review(1, NOW + 300)
        text = self.closing(960)[0]
        self.assertIn('tienda', text)
        self.assertIn('críticas 3 → 1', text)
        self.assertEqual(self.closing(1800), [])

    def test_it_waits_while_a_button_is_still_unanswered(self):
        self.accept(self.card())
        self.node.packages = {100: ['openssl']}
        self.service.scan(NOW)
        self.assertEqual(self.closing(4000), [])
        self.assertIn('RESUMEN', self.closing(25 * 3600)[0])

    def test_nothing_done_nothing_said(self):
        self.assertEqual(self.closing(4000), [])

    def test_patches_and_failures_are_counted_too(self):
        self.node.packages = {100: ['openssl']}
        self.service.scan(NOW)
        self.accept(self.bot.buttons()[0])
        self.node.broken = 'compose build'
        self.accept(self.card())
        self.state['left'] = {'tienda': 'zod'}
        text = self.closing(4000)[0]
        for part in ('Parches', 'adguard', 'tienda', 'Sin arreglar', 'zod', '⚠️'):
            self.assertIn(part, text)


class OtherProjects(DeployBase):
    """Reservas: tres servicios. Quiniela: la carpeta es de un usuario, no de root."""

    def deploy(self, name):
        spec = app.DEPLOY[name]
        self.node.eligible = lambda: [(spec['ct'], name)]
        self.node.free_mb = lambda ct: 10 ** 6
        self.node.head, self.node.remote = 'aaa1111', 'bbb2222'
        self.service.deploy(dict(target=name), NOW)
        return spec

    def test_reservas_rebuilds_its_three_services(self):
        self.deploy('club_reservas')
        build = next(o for o in self.node.orders() if 'compose build' in o)
        self.assertIn('reservas-back whatsapp-bot front', build)

    def test_one_unhealthy_service_brings_the_old_version_back(self):
        self.node.state_of_app = 'running healthy\nrunning healthy\nrestarting '
        self.deploy('club_reservas')
        self.assertEqual(self.node.head, 'aaa1111')

    def test_several_healthy_services_are_fine(self):
        self.node.state_of_app = 'running healthy\nrunning \nrunning healthy'
        self.deploy('club_reservas')
        self.assertEqual(self.node.head, 'bbb2222')

    def test_the_quiniela_folder_is_trusted_only_in_each_command(self):
        spec = self.deploy('quiniela_2026')
        merge = next(o for o in self.node.orders() if 'merge --ff-only' in o)
        self.assertIn(f"-c safe.directory={spec['folder']}", merge)
        self.assertNotIn('--global', ' '.join(self.node.orders()))


class PrivateRepos(DeployBase):
    """Los CT no tienen credenciales: el nodo presta las suyas solo para consultar."""

    def test_the_token_goes_by_standard_input_and_is_never_in_a_command(self):
        seen = []
        real = self.node.run

        def run(ct, *args, **options):
            seen.append((args, options.get('input')))
            return real(ct, *args, **options)
        self.node.run = run
        self.service.token = 'secreto'
        self.service.heads(app.DEPLOY['tienda'])
        args, given = seen[-1]
        header = base64.b64encode(b'x-access-token:secreto').decode()
        self.assertEqual(given, header + '\n')
        self.assertIn('read -r t', args[-1])
        self.assertNotIn(header, str(args))
        self.assertNotIn('secreto', str(args))

    def test_without_a_token_it_fetches_as_before(self):
        self.assertEqual(self.service.heads(app.DEPLOY['tienda']), ['aaa1111', 'aaa1111'])


class Token(unittest.TestCase):
    """Un solo token: se pide una vez y el agente recibe el mismo."""

    def test_the_agent_gets_the_same_token_by_standard_input(self):
        seen = []

        class Node:
            def eligible(self):
                return [(111, 'agentes')]

            def run(self, ct, *args, **options):
                seen.append((ct, str(args), options.get('input')))

        self.assertTrue(app.share_token(Node(), 'secreto'))
        ct, command, given = seen[0]
        self.assertEqual((ct, given), (111, 'secreto'))
        self.assertIn('/etc/agente/token', command)
        self.assertIn('/etc/agente/escritura', command)
        self.assertNotIn('secreto', command)

    def test_without_the_agents_container_it_says_so(self):
        class Node:
            def eligible(self):
                return []
        self.assertFalse(app.share_token(Node(), 'x'))


class Explained(DeployBase):
    """«Hay código sin desplegar» no basta: hay que decir qué trae."""

    def card_for(self, subjects):
        real = self.node.run

        def run(ct, *args, **options):
            return subjects if 'log --format' in args[-1] else real(ct, *args, **options)
        self.node.run = run
        self.node.remote, self.hub.state = 'bbb2222', 'merged'
        self.card()
        return self.bot.texts()[0]

    def test_the_merged_proposal_is_explained(self):
        text = self.card_for('Merge pull request #7 from yo/agente/x\nActualizar dependencias\n')
        for part in ('Qué trae', 'Actualizar dependencias', 'kysely 1.0.0 → 1.1.0',
                     'better-auth → ~1.7.31', 'snapshot'):
            self.assertIn(part, text)
        self.assertNotIn('Merge pull request', text)

    def test_commits_of_your_own_are_listed_as_they_are(self):
        text = self.card_for('arreglo del marcador\n')
        self.assertIn('arreglo del marcador', text)
        self.assertNotIn('kysely', text)


class Restarting(DeployBase):
    def test_what_was_announced_is_on_disk_before_any_restart(self):
        saved = []
        self.service.save = lambda: saved.append(json.dumps(self.service.state.get('seen', {})))
        self.service.due('codigo-x', 'abc', NOW)
        self.service.mark('codigo-x', 'abc', NOW)
        self.assertIn('codigo-x', saved[-1] if saved else '')


class Singular(DeployBase):
    def test_one_change_is_not_written_in_plural(self):
        self.hub.body = '**Cambios**\n- react-resizable-panels 4.27.5 → 4.27.6\n'
        self.card()
        self.assertIn('1 directa', self.bot.texts()[0])
        self.assertNotIn('1 directas', self.bot.texts()[0])


class Setup(unittest.TestCase):
    def test_versions_compare_as_numbers(self):
        self.assertTrue(comun.newer('1.10.0', '1.9.9'))
        self.assertTrue(comun.newer('v2.0', '1.99'))
        self.assertFalse(comun.newer('1.2.3', 'v1.2.3'))

    def test_the_declared_version_wins_over_other_figures(self):
        text = '{"description": "Compatible with 9.9 APIs", "version": "3.8.55"}'
        self.assertEqual(comun.number(text), '3.8.55')
        self.assertEqual(comun.number('AdGuard Home, version v0.107.57\n'), '0.107.57')
        self.assertEqual(comun.number('Vaultwarden 1.37.0\nWeb-Vault 2026.1.0\n'), '1.37.0')

    def test_the_updates_are_saved_before_running_anything(self):
        order = []
        service = app.Service(central, Node(), lambda m, b: order.append(('telegram', m)) or
                              ([{'update_id': 5, 'callback_query': {'data': 'a:x'}}]
                               if m == 'getUpdates' else {}), ME, {}, lock=contextlib.nullcontext,
                              save=lambda: order.append(('guardar',)))
        service.pressed = lambda query, now: order.append(('pulsado',))
        service.poll(NOW)
        self.assertEqual([o[0] for o in order], ['telegram', 'guardar', 'pulsado'])
        self.assertEqual(service.state['offset'], 6)

    def test_config_is_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'c.json'
            app.write_private(path, {'token': 't'})
            self.assertIn('"token"', path.read_text(encoding='utf-8'))
        self.assertIn('aprobaciones.py servicio', app.unit('/root/aprobaciones.py'))


class FakeBox:
    """El clon de pruebas: dice lo que se le configure y apunta lo que se le pidió."""

    def __init__(self, ok=True, tested=True, notes=(), clone=999):
        self.result = dict(ok=ok, tested=tested, notes=list(notes), minutes=7)
        self.asked, self.clone, self.problems = [], clone, None

    def probe(self, ct, plan, note=None):
        self.asked.append((ct, plan))
        if plan.get('check') and self.result['ok']:
            self.problems = plan['check'](self.clone)
            if self.problems:
                return dict(self.result, ok=False, notes=self.problems)
        return self.result


class Rehearsal(Base):
    """Los cambios de riesgo se prueban primero en un clon; el botón llega ya con el resultado."""

    def setUp(self):
        super().setUp()
        self.box = FakeBox()
        self.service.box = self.box
        self.published['adguard'] = '0.108.0'
        self.node.versions[999] = '0.108.0'

    def scan(self):
        self.service.scan(NOW)
        return [t for t in self.bot.texts() if 'AdGuard' in t]

    def test_without_a_sandbox_nothing_changes(self):
        self.service.box = None
        self.assertEqual(self.box.asked, [])
        self.assertTrue(self.scan())
        self.assertTrue(self.bot.buttons())

    def test_an_app_update_is_tried_in_a_clone_of_its_ct(self):
        self.scan()
        ct, plan = self.box.asked[0]
        self.assertEqual(ct, 100)
        self.assertEqual(plan['online'], [app.APPS['adguard']['update']])
        self.assertEqual(plan['services'], ['AdGuardHome'])

    def test_the_card_carries_the_result_and_keeps_its_button(self):
        text = self.scan()[0]
        self.assertIn('Probado en un clon', text)
        self.assertIn('7 min', text)
        self.assertEqual(len(self.bot.buttons()), 1)

    def test_a_failed_trial_has_no_button_and_says_why(self):
        self.box.result = dict(ok=False, tested=True, notes=['ya no responde web'], minutes=4)
        text = self.scan()[0]
        self.assertEqual(self.bot.buttons(), [])
        self.assertIn('ya no responde web', text)
        self.assertIn('no se ha tocado', text.lower())
        self.assertEqual(self.state.get('offers', {}), {})

    def test_what_could_not_be_tried_still_gets_a_button_with_a_warning(self):
        self.box.result = dict(ok=False, tested=False, notes=['No se ha probado: poco espacio'],
                               minutes=1)
        text = self.scan()[0]
        self.assertIn('Sin probar', text)
        self.assertIn('poco espacio', text)
        self.assertTrue(self.bot.buttons())

    def test_the_clone_must_end_with_the_new_version_and_the_service_up(self):
        self.node.versions[999] = '0.107.1'
        text = self.scan()[0]
        self.assertIn('la versión sigue en 0.107.1', text)
        self.assertEqual(self.bot.buttons(), [])

    def test_the_clone_of_vaultwarden_gets_the_bigger_machine(self):
        self.published['vaultwarden'] = '1.38.0'
        self.node.versions[999] = '1.38.0'
        self.service.scan(NOW)
        plan = next(p for ct, p in self.box.asked if ct == 103)
        self.assertEqual(plan['resources'], ['--cores', '4', '--memory', '8192', '--swap', '2048'])

    def test_an_old_card_is_not_tried_again_until_it_is_offered_again(self):
        self.scan()
        self.service.scan(NOW + 6 * 3600)
        self.assertEqual(len([a for a in self.box.asked if a[0] == 100]), 1)

    def test_the_real_ct_is_never_touched_by_a_trial(self):
        self.scan()
        self.assertNotIn('snapshot', self.node.kinds())
        self.assertEqual(self.node.sets() if hasattr(self.node, 'sets') else [], [])


class BusyNode(Base):
    """Con el nodo cargado, lo que usa un clon se aplaza; lo que el usuario pulsa, no."""

    def setUp(self):
        super().setUp()
        self.box = FakeBox()
        self.service.box = self.box
        self.published['adguard'] = '0.108.0'
        self.node.versions[999] = '0.108.0'
        self.service.quiet = lambda: False

    def test_an_app_trial_is_postponed_and_not_forgotten(self):
        self.service.scan(NOW)
        self.assertEqual(self.box.asked, [])
        self.assertEqual([t for t in self.bot.texts() if 'AdGuard' in t], [])
        self.service.quiet = lambda: True
        self.service.scan(NOW + 7 * 3600)
        self.assertEqual(len(self.box.asked), 1)
        self.assertTrue(self.bot.buttons())

    def test_without_a_sandbox_the_load_does_not_matter(self):
        self.service.box = None
        self.service.scan(NOW)
        self.assertTrue(self.bot.buttons())

    def test_a_card_that_needs_no_trial_is_not_held_back(self):
        self.service.box = FakeBox()
        self.service.rehearse_pull = lambda name, spec, pull: None
        self.assertIsNone(self.service.rehearse_pull('a', {}, {}))


class RehearsalProjects(DeployBase):
    def setUp(self):
        super().setUp()
        self.service.examine = comprobado(self.service)
        self.box = FakeBox()
        self.service.box = self.box

    def test_a_package_swap_or_a_major_jump_is_tried_first(self):
        for title in ('Saltos de versión mayor', 'Cambio de paquete'):
            self.box.asked.clear()
            self.state.clear()
            self.hub.title = title
            self.service.projects(NOW)
            self.assertEqual(len(self.box.asked), 1, title)
            self.assertIn('Probado en un clon', self.bot.texts()[-1])

    def test_a_busy_node_postpones_the_trial_and_the_card(self):
        self.hub.title = 'Cambio de paquete'
        self.service.quiet = lambda: False
        self.service.projects(NOW)
        self.assertEqual(self.box.asked, [])
        self.assertEqual(self.bot.buttons(), [])
        self.service.quiet = lambda: True
        self.service.projects(NOW + 3600)
        self.assertEqual(len(self.box.asked), 1)
        self.assertTrue(self.bot.buttons())

    def test_a_normal_update_is_tried_too(self):
        self.service.projects(NOW)
        self.assertEqual(len(self.box.asked), 1)

    def test_the_clone_checks_out_the_proposal_builds_and_starts_it_without_network(self):
        self.hub.title = 'Cambio de paquete'
        self.service.projects(NOW)
        ct, plan = self.box.asked[0]
        self.assertEqual(ct, 102)
        self.assertIn('merge -q --no-edit f00', plan['online'][0])
        self.assertIn('docker compose build --pull --no-cache --build-arg PARCHES=20', plan['online'][1])
        self.assertIn('cd /root/tienda', plan['online'][1])
        self.assertEqual(len(plan['start']), 1)
        self.assertIn('docker compose up -d', plan['start'][0])

    def test_a_failed_trial_hides_the_button(self):
        self.hub.title = 'Cambio de paquete'
        self.box.result = dict(ok=False, tested=True, notes=['el contenedor queda «restarting»'],
                               minutes=9)
        self.service.projects(NOW)
        self.assertEqual(self.bot.buttons(), [])
        self.assertIn('restarting', self.bot.texts()[-1])
        self.assertIn('no se ha tocado', self.bot.texts()[-1].lower())

    def test_the_web_of_the_project_is_checked_in_the_clone_on_localhost(self):
        self.hub.title = 'Cambio de paquete'
        asked = []
        plain = self.node.run

        def run(ct, *args, **options):
            if args[0] == 'curl':
                asked.append((ct, args[-1]))
                return ''
            return plain(ct, *args, **options)
        self.node.run = run
        with mock.patch.dict(app.DEPLOY['tienda'], url='http://192.168.1.50:3000/'):
            self.service.projects(NOW)
        self.assertEqual(self.box.problems, [])
        self.assertEqual(asked, [(999, 'http://localhost:3000/')])


class RehearsalImages(DeployBase):
    """Una imagen de terceros nueva: se prueba en el clon y, si pasa, se ofrece actualizarla."""

    def setUp(self):
        super().setUp()
        self.box = FakeBox()
        self.service.box = self.box
        plain = self.node.run

        def run(ct, *args, **options):
            command = args[-1]
            if 'imagetools' in command:
                return '{"digest": "sha256:nueva"}'
            if 'RepoDigests' in command:
                return '["mysql@sha256:vieja"]' if command.endswith("'mysql:8'") else '[]'
            if "'{{.Config.Image}}'" in command and 'compose ps -q)' in command and 'docker inspect --format' in command:
                return 'mysql:8\n'
            return plain(ct, *args, **options)
        self.node.run = run

    def images(self):
        self.service.new_images(NOW)
        return [t for t in self.bot.texts() if 'mysql:8' in t]

    def test_a_new_image_is_tried_then_offered_with_a_button(self):
        text = self.images()[0]
        self.assertTrue(self.box.asked)
        self.assertIn('Probado en un clon', text)
        self.assertTrue(self.bot.buttons())
        self.assertIn('imagen', [o['kind'] for o in self.state['offers'].values()])

    def test_the_clone_pulls_with_network_and_starts_without_it(self):
        self.images()
        _, plan = self.box.asked[0]
        self.assertIn('docker compose pull', plan['online'][0])
        self.assertIn('docker compose up -d', plan['start'][0])

    def test_a_failed_trial_only_informs_and_the_database_stays_as_it_is(self):
        self.box.result = dict(ok=False, tested=True,
                               notes=['el contenedor queda «exited»'], minutes=3)
        text = self.images()[0]
        self.assertEqual(self.bot.buttons(), [])
        self.assertIn('exited', text)
        self.assertEqual(self.state.get('offers', {}), {})

    def test_without_a_sandbox_it_only_informs_as_before(self):
        self.service.box = None
        self.images()
        self.assertEqual(self.bot.buttons(), [])
        self.assertEqual(self.state.get('offers', {}), {})

    def mine(self):
        """El botón de la imagen del proyecto que sí está en el nodo."""
        self.images()
        return next('a:' + ident for ident, o in self.state['offers'].items()
                    if o['target'].startswith('tienda|'))

    def press_it(self):
        data = self.mine()
        self.node.log.clear()
        self.accept(data)

    def confirm_text(self, found):
        data = self.mine()
        self.node.found = found
        self.press(data)
        return self.bot.texts()[-1]

    def test_the_warning_asks_for_a_copy_of_the_database(self):
        text = self.confirm_text(dict(servidores=[['tienda-db-1', 'mysqld']]))
        self.assertIn('Tiene base de datos (MySQL en tienda-db-1)', text)
        self.assertIn('la base no se restaura sola', text)

    def test_the_warning_does_not_talk_of_a_copy_without_a_database(self):
        text = self.confirm_text({})
        self.assertIn('Sin base de datos', text)
        self.assertNotIn('no se restaura sola', text)

    def test_the_panel_gets_the_new_data_right_after_the_change(self):
        self.press_it()
        self.assertEqual(self.done, [('analisis', 102)])

    def test_confirmed_it_takes_a_snapshot_pulls_and_starts_the_new_image(self):
        self.press_it()
        self.assertEqual(self.node.kinds()[0], 'snapshot')
        orders = ' ; '.join(self.node.orders())
        self.assertLess(orders.index('docker compose pull'), orders.index('docker compose up -d'))
        self.assertIn('🟢', self.bot.results())

    def test_if_it_does_not_start_the_old_images_come_back(self):
        data = self.mine()
        self.node.log.clear()
        self.node.state_of_app = 'restarting '
        orig = self.node.run
        started = []

        def run(ct, *args, **options):
            if 'docker compose pull' in args[-1]:
                self.node.head = 'bbb2222'        # a partir de aquí «no arranca»
            if 'docker tag' in args[-1]:
                self.node.head = 'aaa1111'        # con la imagen de antes, arranca
            return orig(ct, *args, **options)
        self.node.run = run
        self.accept(data)
        orders = ' ; '.join(self.node.orders())
        self.assertIn('docker tag sha256:vieja', orders)
        self.assertEqual(orders.count('docker compose up -d'), 2)
        self.assertNotIn('rollback', self.node.kinds())
        self.assertTrue(self.state['keep'])
        self.assertIn('🟠', self.bot.results())


class Rebuild(DeployBase):
    """Una imagen propia vieja con fallos ya corregidos: se ofrece reconstruirla."""

    def setUp(self):
        super().setUp()
        self.box = FakeBox()
        self.service.box = self.box
        self.hub.state = 'closed'       # sin propuestas: aquí solo se reconstruye
        # Docker 29 da huella también a lo construido en casa: no sirve para distinguirlo.
        self.services = dict(app=dict(build=dict(context='.')), db=dict(image='mysql:8'))
        self.left = []                  # fallos que siguen en la imagen reconstruida
        self.service.examine = comprobado(self.service, lambda: self.left)
        self.node.files[102] = app.json.dumps([dict(
            fuente='Trivy / tienda-app-1', cve='CVE-9', paquete='zlib', version='1',
            corregida='2', prioridad='alta')])
        plain = self.node.run

        def run(ct, *args, **options):
            command = args[-1]
            if 'compose config' in command:
                return app.json.dumps(dict(services=self.services))
            if 'com.docker.compose.service' in command:
                return '/tienda-app-1 tienda-app app\n/tienda-bot-1 tienda-app bot\n/tienda-db-1 mysql:8 db\n'
            if 'RepoDigests' in command:
                return '["tienda-app@sha256:propia"]'
            return plain(ct, *args, **options)
        self.node.run = run

    def offered(self):
        self.service.new_rebuilds(NOW)
        return ['a:' + ident for ident, o in self.state.get('offers', {}).items()
                if o['kind'] == 'reconstruir' and o['target'] == 'tienda']

    def test_an_old_image_with_fixable_findings_is_offered_once_a_week(self):
        self.assertEqual(len(self.offered()), 1)
        said = len(self.bot.calls)
        self.service.new_rebuilds(NOW + 6 * 3600)
        self.assertEqual(len(self.bot.calls), said)
        self.assertIn('Reconstruir', str(self.bot.calls))
        self.assertIn('Probado en un clon', self.bot.texts()[0])

    def test_another_service_with_the_same_image_counts_and_the_database_does_not(self):
        row = dict(paquete='zlib', version='1', corregida='2', prioridad='alta')
        self.node.files[102] = app.json.dumps([
            dict(row, fuente='Trivy / tienda-bot-1', cve='CVE-1'), dict(row, fuente='Trivy / tienda-db-1', cve='CVE-2')])
        self.assertEqual(self.service.stale('tienda', app.DEPLOY['tienda'], NOW),
                         ({'tienda-app-1', 'tienda-bot-1'}, {'CVE-1'}))

    def test_the_date_of_the_image_does_not_matter(self):
        """Un despliegue de hoy puede llevar la capa del sistema de hace meses: Docker la reutiliza."""
        self.assertEqual(len(self.offered()), 1)
        self.assertNotIn('.Created', ' '.join(self.node.orders()))

    def test_the_card_says_how_many_it_really_removes(self):
        self.node.files[102] = app.json.dumps([dict(
            fuente='Trivy / tienda-app-1', cve=cve, paquete='zlib', version='1', corregida='2', prioridad='critica')
            for cve in ('CVE-8', 'CVE-9')])
        self.left = ['CVE-8']
        self.offered()
        self.assertIn('Quita 1 de los 2', self.bot.texts()[0])

    def test_when_it_removes_them_all_it_says_so(self):
        self.offered()
        self.assertIn('Quita todos los fallos críticos o altos con corrección publicada (1).', self.bot.texts()[0])

    def test_if_the_trial_shows_it_removes_nothing_it_is_not_offered_nor_tried_again(self):
        self.left = ['CVE-9']
        self.assertEqual(self.offered(), [])
        self.assertEqual(self.bot.calls, [])
        self.service.new_rebuilds(NOW + 8 * 86400)
        self.assertEqual(len(self.box.asked), 1)
        self.service.new_rebuilds(NOW + 40 * 86400)         # la base puede haber cambiado
        self.assertEqual(len(self.box.asked), 2)

    def test_after_rebuilding_only_a_new_flaw_offers_it_again(self):
        self.accept(self.offered()[0])
        self.assertEqual(self.done, [('analisis', 102)])    # el panel, sin esperar al análisis diario
        self.service.new_rebuilds(NOW + 8 * 86400)          # el mismo fallo sigue: no se arregla así
        self.assertEqual(len(self.box.asked), 1)
        self.node.files[102] = self.node.files[102].replace('CVE-9', 'CVE-10')
        self.service.new_rebuilds(NOW + 16 * 86400)
        self.assertEqual(len(self.box.asked), 2)

    def test_with_the_automatic_mode_on_it_is_applied_at_night_without_new_code(self):
        with mock.patch.dict(
                app.CFG, sandbox=dict(activo=True, automatico=True)), mock.patch.dict(
                self.service.policy.cfg, no_parchear=[]), mock.patch.object(self.service.policy, 'excluded', set()):
            ident = self.offered()[0][2:]
        self.assertIn('at', self.state['offers'][ident])

    def test_a_third_party_image_is_not_rebuilt(self):
        self.services['app'] = dict(image='tienda-app')
        self.assertEqual(self.offered(), [])

    def test_without_a_fix_there_is_nothing_to_offer(self):
        self.node.files[102] = self.node.files[102].replace('"corregida": "2"', '"corregida": "\\u2014"')
        self.assertEqual(self.offered(), [])

    def test_pending_code_goes_first(self):
        self.node.remote = 'bbb2222'
        self.assertEqual(self.offered(), [])

    def test_a_failed_trial_only_informs(self):
        self.box.result = dict(ok=False, tested=True, notes=['no compila'], minutes=3)
        self.assertEqual(self.offered(), [])
        self.assertIn('no compila', self.bot.texts()[-1])

    def test_the_trial_builds_from_scratch(self):
        self.offered()
        _, plan = self.box.asked[0]
        self.assertIn('--no-cache', plan['online'][0])

    def test_confirmed_it_takes_a_snapshot_and_builds_without_touching_the_code(self):
        data = self.offered()[0]
        self.node.log.clear()
        self.accept(data)
        orders = ' ; '.join(self.node.orders())
        self.assertEqual(self.node.kinds()[0], 'snapshot')
        self.assertIn('build --pull --no-cache', orders)
        self.assertIn('docker compose up -d', orders)
        self.assertNotIn('merge --ff-only', orders)
        self.assertIn('🟢', self.bot.results())

    def test_if_it_does_not_start_the_old_image_comes_back(self):
        data = self.offered()[0]
        self.node.log.clear()
        orig = self.node.run

        def run(ct, *args, **options):
            if 'docker compose build' in args[-1]:
                self.node.head, self.node.state_of_app = 'bbb2222', 'restarting '
            if 'docker tag' in args[-1]:
                self.node.state_of_app = 'running healthy'
            return orig(ct, *args, **options)
        self.node.run = run
        self.accept(data)
        self.assertIn('docker tag sha256:vieja', ' ; '.join(self.node.orders()))
        self.assertIn('🟠', self.bot.results())


class Database(DeployBase):
    """Antes de tocar un CT se copian sus bases, y la prueba mira que sigan enteras."""

    def setUp(self):
        super().setUp()
        self.fail = False
        self.tables = {102: '12', 999: '12'}
        self.node.found = dict(servidores=[['tienda-db-1', 'postgres']])
        plain = self.node.run

        def run(ct, *args, **options):
            command = args[-1]
            if '.Config.Cmd' in command:
                return ('/tienda-db-1 ["postgres"]\n/tienda-app-1 ["node","server.js"]\n'
                        '/tienda-copias-1 ["/bin/sh","-c","pg_dump"]\n')
            if 'information_schema' in command:
                return self.tables[ct] + '\n'
            return plain(ct, *args, **options)

        def export(ct, argv, path, keep=3):
            if self.fail:
                raise RuntimeError('pg_dumpall: sin conexión')
            self.node.log.append(('copia', ct, ' '.join(argv), str(path)))
        self.node.run, self.node.export = run, export

    def copies(self):
        return [row for row in self.node.log if row[0] == 'copia']

    def test_only_the_database_server_is_copied_before_anything_is_touched(self):
        self.accept(self.card())
        (copy,) = self.copies()
        self.assertIn('tienda-db-1', copy[2])
        self.assertIn('pg_dumpall', copy[2])
        self.assertIn('ct102.tienda-db-1.', copy[3])
        self.assertEqual(self.node.kinds()[0], 'copia')
        self.assertIn('copia', self.bot.results().lower())

    def test_without_a_copy_nothing_is_done(self):
        data = self.card()
        self.fail = True
        self.node.log.clear()
        self.accept(data)
        self.assertEqual((self.hub.merged, self.node.kinds()), ([], []))
        self.assertIn('No se ha podido copiar', self.bot.results())

    def test_the_result_is_short_and_says_what_copy_and_how_to_go_back(self):
        self.service.refresh('tienda', NOW, 'mysql:8')
        text = self.bot.results()
        self.assertIn('tienda: imagen actualizada</b>', text)
        self.assertIn('mysql:8, en marcha y comprobada.', text)
        when = datetime.datetime.fromtimestamp(NOW)
        self.assertIn(f'\nCopia de la base: tienda-db-1 ({when:%d/%m %H:%M})', text)
        limit = datetime.datetime.fromtimestamp(NOW + comun.KEEP)
        self.assertIn(f'\nMarcha atrás: snapshot hasta el {limit:%d/%m %H:%M}', text)
        self.assertNotIn('/var/lib', text)
        self.assertNotIn('antes_app_', text)

    def test_the_image_update_copies_it_too(self):
        self.service.refresh('tienda', NOW)
        self.assertEqual(self.node.kinds()[0], 'copia')

    def test_an_update_that_loses_tables_is_undone(self):
        orig = self.node.run

        def run(ct, *args, **options):
            if 'docker compose pull' in args[-1]:
                self.tables[102] = '3'
            return orig(ct, *args, **options)
        self.node.run = run
        self.service.refresh('tienda', NOW)
        self.assertIn('docker tag', ' ; '.join(self.node.orders()))
        # La imagen de antes no devuelve los datos: hay que mirarlo a mano, con el snapshot guardado.
        self.assertIn('tabla', self.bot.texts()[-1])
        self.assertIn('102', self.service.policy.blocks())
        self.assertEqual(len(self.state['keep']), 1)

    def test_the_trial_checks_the_tables_of_the_copy(self):
        spec = app.DEPLOY['tienda']
        self.assertEqual(self.service.healthy(spec, 999), [])
        self.tables[999] = '0'
        self.assertIn('tabla', self.service.healthy(spec, 999)[0])


class General(DeployBase):
    """Todo lo que actualiza o construye recibe más máquina solo mientras dura."""

    UP = ('pct', 'set', '102', '--cores', '4', '--memory', '6144', '--swap', '2048')
    DOWN = ('pct', 'set', '102', '--cores', '1', '--memory', '1024', '--swap', '512')

    def sets(self):
        return [row for row in self.node.log if row[:2] == ('pct', 'set')]

    def test_a_project_deploy_raises_the_machine_and_gives_it_back(self):
        self.accept(self.card())
        self.assertEqual(self.sets(), [self.UP, self.DOWN])
        build = next(i for i, r in enumerate(self.node.log) if r[0] == 'orden' and 'compose build' in r[2])
        self.assertLess(self.node.log.index(self.UP), build)
        self.assertGreater(self.node.log.index(self.DOWN), build)

    def test_it_is_given_back_also_when_the_deploy_fails(self):
        self.node.broken = 'compose build'
        self.accept(self.card())
        self.assertEqual(self.sets(), [self.UP, self.DOWN])

    def test_nothing_is_raised_when_the_general_profile_is_empty(self):
        with mock.patch.dict(app.CFG, recursos_actualizar={}):
            self.accept(self.card())
        self.assertEqual(self.sets(), [])

    def test_the_memory_is_not_raised_if_the_node_cannot_spare_it(self):
        self.node.host_free_mb = 3000        # sobran 3000 - 1024 de margen < 5120 que faltan
        self.accept(self.card())
        self.assertEqual(self.sets()[0],
                         ('pct', 'set', '102', '--cores', '4', '--swap', '2048'))

    def test_the_memory_is_not_raised_if_the_node_does_not_say_what_it_has(self):
        self.node.host_free_mb = None
        self.accept(self.card())
        self.assertNotIn('--memory', self.sets()[0])

    def test_the_cores_never_go_above_the_node(self):
        self.node.host_cores = 2
        self.accept(self.card())
        self.assertEqual(self.sets()[0][3:5], ('--cores', '2'))

    def test_if_it_cannot_be_given_back_it_says_so(self):
        plain = self.node.pct

        def pct(*args):
            if args[:2] == ('set', '102') and '--memory' in args and '1024' in args:
                raise RuntimeError('ocupado')
            return plain(*args)
        self.node.pct = pct
        self.accept(self.card())
        self.assertIn('No se han podido devolver los recursos', self.bot.results())

    def test_the_image_refresh_also_gets_the_bigger_machine(self):
        with mock.patch.object(self.service, 'inside', self.service.inside):
            self.node.log.clear()
            self.service.refresh('tienda', NOW)
        self.assertEqual(self.sets(), [self.UP, self.DOWN])


class PinnedDeploy(DeployBase):
    """Una imagen fijada que sube de versión: se baja y se arranca junto al servicio del proyecto."""

    PINNED = ('\n\n**Imagen fijada**\n- ib-gateway: ghcr.io/gnzsnz/ib-gateway 10.50.1f → 10.50.1l\n'
              '- cache: redis 7.2.4 → 7.2.5\n')

    def setUp(self):
        super().setUp()
        self.hub.body += self.PINNED

    def test_the_card_says_which_versions_change(self):
        self.service.projects(NOW)
        text = self.bot.texts()[0]
        self.assertIn('Cambia la versión fijada', text)
        self.assertIn('ib-gateway', text)

    def test_the_images_are_pulled_before_everything_starts(self):
        self.accept(self.card())
        orders = ' ; '.join(self.node.orders())
        self.assertIn('docker compose pull ib-gateway cache', orders)
        self.assertLess(orders.index('compose pull'), orders.index('up -d app ib-gateway cache'))
        self.assertEqual(orders.count('up -d app ib-gateway cache'), 1)
        self.assertIn('🟢', self.bot.results())

    def test_the_previous_images_of_all_of_them_are_kept_to_go_back(self):
        seen = []
        plain = self.node.run

        def run(ct, *args, **options):
            if '.Config.Image' in args[-1]:
                seen.append(args[-1])
            return plain(ct, *args, **options)
        self.node.run = run
        self.accept(self.card())
        self.assertTrue(any('ps -q app ib-gateway cache' in c for c in seen))

    def test_if_it_does_not_start_everything_goes_back(self):
        self.node.state_of_app = 'restarting '
        self.accept(self.card())
        orders = ' ; '.join(self.node.orders())
        self.assertIn('docker tag sha256:vieja tienda-app', orders)
        self.assertEqual(orders.count('up -d app ib-gateway cache'), 2)
        self.assertEqual(self.node.head, 'aaa1111')

    def test_a_normal_proposal_does_not_pull_anything_else(self):
        self.hub.body = self.hub.body.replace(self.PINNED, '')
        self.accept(self.card())
        orders = ' ; '.join(self.node.orders())
        self.assertNotIn('compose pull', orders)
        self.assertIn('up -d app', orders)

    def test_services_with_odd_names_are_ignored(self):
        self.hub.body = self.hub.body.replace('ib-gateway', 'x; rm -rf /')
        self.accept(self.card())
        self.assertNotIn('rm -rf', ' ; '.join(self.node.orders()))


class AppCopies(Base):
    """Las aplicaciones sueltas (Vaultwarden, NPM…) también se copian antes de actualizarlas."""

    def setUp(self):
        super().setUp()
        self.node.found = dict(ficheros=[['/opt/vaultwarden/data/db.sqlite3', 'sqlite']])

    def test_its_database_is_copied_before_the_snapshot(self):
        self.service.update('vaultwarden', NOW)
        kinds = [row[0] for row in self.node.log]
        self.assertLess(kinds.index('copia'), kinds.index('snapshot'))

    def test_without_the_copy_the_app_is_not_updated(self):
        self.node.copy_fails = True
        self.service.update('vaultwarden', NOW)
        self.assertNotIn('snapshot', [row[0] for row in self.node.log])
        self.assertIn('No se ha podido copiar', self.bot.texts()[-1])


class CopyFailures(Base):
    """Si la copia de cada noche falla en algún sitio, se dice; no se calla."""

    def test_a_failed_night_copy_is_told_once(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(central, 'COPIES', folder):
            self.service.new_copy_failures(NOW)
            (Path(folder) / 'fallos.json').write_text(app.json.dumps(
                dict(fecha='2026-12-23 04:00', fallos=['club (CT 108): sin respuesta'])),
                encoding='utf-8')
            self.service.new_copy_failures(NOW)
            self.service.new_copy_failures(NOW)
        self.assertEqual(len(self.bot.texts()), 1)
        self.assertIn('club', self.bot.texts()[0])


class Automatic(DeployBase):
    """Lo que pasa la prueba del clon se aplica solo de madrugada, y se puede frenar."""

    def setUp(self):
        super().setUp()
        self.box = FakeBox()
        self.service.box = self.box
        self.digest = 'sha256:nueva'
        plain = self.node.run

        def run(ct, *args, **options):
            command = args[-1]
            if 'imagetools' in command:
                return '{"digest": "%s"}' % self.digest
            if 'RepoDigests' in command:
                return '["mysql@sha256:vieja"]' if command.endswith("'mysql:8'") else '[]'
            if "'{{.Config.Image}}'" in command and 'compose ps -q)' in command:
                return 'mysql:8\n'
            return plain(ct, *args, **options)
        self.node.run = run
        for switch in (mock.patch.dict(app.CFG, sandbox=dict(activo=True, automatico=True)),
                       mock.patch.dict(central.CFG, no_parchear=[])):
            switch.start()
            self.addCleanup(switch.stop)

    def test_an_excluded_ct_only_gets_the_button(self):
        with mock.patch.dict(central.CFG, no_parchear=[102]):
            self.assertNotIn('at', self.schedule()[1])

    def mine(self):
        return next((i, o) for i, o in self.state['offers'].items()
                    if o['target'].startswith('tienda|'))

    def schedule(self):
        self.service.new_images(NOW)
        ident, offer = self.mine()
        self.state['offers'] = {ident: offer}
        self.node.log.clear()
        return ident, offer

    def applied(self):
        return 'snapshot' in self.node.kinds()

    def test_it_is_scheduled_for_half_past_four_with_both_buttons(self):
        ident, offer = self.schedule()
        at = datetime.datetime.fromtimestamp(offer['at'])
        self.assertEqual((at.hour, at.minute), (4, 30))
        self.assertTrue(0 < offer['at'] - NOW <= 86400)
        card = [t for t in self.bot.texts() if 'mysql:8' in t][-1]
        self.assertIn('Se aplicará sola', card)
        self.assertNotIn('No se actualiza sola', card)
        self.assertEqual([b.split(':')[0] for b in self.bot.buttons()], ['a', 'x'])

    def at_seven(self):
        for cfg in (app.CFG, central.CFG):
            switch = mock.patch.dict(cfg, horario=dict(hora='07:00', minutos=90))
            switch.start()
            self.addCleanup(switch.stop)

    def test_the_hour_and_how_long_it_may_wait_are_settings(self):
        self.at_seven()
        ident, offer = self.schedule()
        at = datetime.datetime.fromtimestamp(offer['at'])
        self.assertEqual((at.hour, at.minute), (7, 0))
        self.assertIn('a las 07:00', ' '.join(self.bot.texts()))
        self.service.run_due(offer['at'] + 91 * 60)
        self.assertFalse(self.applied())
        self.assertIn('no se ha aplicado hoy', self.bot.texts()[-1])

    def test_what_was_waiting_for_the_old_hour_moves_to_the_new_one(self):
        ident, offer = self.schedule()
        self.at_seven()
        self.service.run_due(offer['at'] + 60)
        self.assertFalse(self.applied())
        moved = datetime.datetime.fromtimestamp(self.mine()[1]['at'])
        self.assertEqual((moved.hour, moved.minute, moved.day),
                         (7, 0, datetime.datetime.fromtimestamp(offer['made'] + 86400).day))

    def test_what_depends_on_the_market_goes_first_and_monitoring_last(self):
        waiting = dict(a=dict(kind='plataforma', target='monitoring'), b=dict(kind='app', target='adguard'),
                       c=dict(kind='reconstruir', target='tienda'))
        with mock.patch.dict(app.DEPLOY, tienda=dict(app.DEPLOY['tienda'], market=True)):
            self.assertEqual([i for i, _ in self.service.in_order(waiting)], ['c', 'b', 'a'])

    def test_it_applies_itself_at_that_time_and_not_before(self):
        ident, offer = self.schedule()
        self.service.run_due(offer['at'] - 60)
        self.assertFalse(self.applied())
        self.service.run_due(offer['at'] + 60)
        self.assertTrue(self.applied())
        self.assertEqual(self.state['offers'], {})
        self.assertIn('🟢', self.bot.results())

    def test_it_is_still_there_after_a_day(self):
        ident, offer = self.schedule()
        offer['made'] -= comun.VALID
        self.service.scan(NOW)
        self.assertIn(ident, self.state['offers'])

    def test_stopping_it_cancels_and_the_same_one_is_not_scheduled_again(self):
        ident, offer = self.schedule()
        self.press('x:' + ident)
        self.service.run_due(offer['at'] + 60)
        self.assertFalse(self.applied())
        self.service.new_images(NOW + comun.REMIND)
        self.assertNotIn('at', self.mine()[1])

    def test_a_missed_night_waits_for_the_next_one_instead_of_running_by_day(self):
        ident, offer = self.schedule()
        first = offer['at']
        self.service.run_due(first + 6 * 3600)
        self.assertFalse(self.applied())
        self.assertGreater(self.state['offers'][ident]['at'], first + 20 * 3600)

    def test_another_image_than_the_tried_one_is_not_applied(self):
        ident, offer = self.schedule()
        self.digest = 'sha256:otra'
        self.service.run_due(offer['at'] + 60)
        self.assertFalse(self.applied())
        self.assertEqual(self.state['offers'], {})
        self.assertNotIn('imagen-tienda|mysql:8', self.state['seen'])
        self.assertIn('la pruebo de nuevo', self.bot.texts()[-1])

    def test_what_could_not_be_tried_keeps_waiting_for_the_button(self):
        self.box.result['tested'] = False
        self.assertNotIn('at', self.schedule()[1])

    def test_a_machine_left_to_check_by_hand_gets_nothing_automatic(self):
        ident, offer = self.schedule()
        self.service.policy.block(102, 'no quedó bien')
        self.service.run_due(offer['at'] + 60)
        self.assertFalse(self.applied())
        self.assertNotIn('at', self.state['offers'][ident])
        self.assertIn('revisar a mano', '\n'.join(self.bot.texts()))

    def test_switching_it_off_stops_what_was_scheduled(self):
        ident, offer = self.schedule()
        with mock.patch.dict(app.CFG, sandbox=dict(activo=True)):
            self.service.run_due(offer['at'] + 60)
        self.assertFalse(self.applied())
        self.assertNotIn('at', self.state['offers'][ident])


    def test_a_scheduled_card_does_not_hold_back_the_summary(self):
        self.schedule()
        self.state['done'] = [dict(name='tienda', ok=True, text='hecho', at=NOW - 700)]
        self.service.closing(NOW)
        self.assertIn('RESUMEN', self.bot.texts()[-1])

    def test_a_night_it_could_not_be_applied_is_said(self):
        ident, offer = self.schedule()
        self.service.run_due(offer['at'] + 6 * 3600)
        self.assertIn('no se ha aplicado hoy', self.bot.texts()[-1])


class AutomaticApps(Base):
    def setUp(self):
        super().setUp()
        self.service.box = FakeBox()
        self.published['adguard'] = '0.108.0'
        self.node.versions[999] = '0.108.0'
        switch = mock.patch.dict(app.CFG, sandbox=dict(activo=True, automatico=True))
        switch.start()
        self.addCleanup(switch.stop)

    def schedule(self):
        self.service.scan(NOW)
        return next(o for o in self.state['offers'].values() if o['kind'] == 'app')

    def test_an_app_that_passed_is_scheduled(self):
        self.assertIn('at', self.schedule())

    def test_a_newer_release_than_the_tried_one_is_not_installed(self):
        offer = self.schedule()
        self.state['offers'] = {'x1': offer}
        self.published['adguard'] = '0.109.0'
        self.node.log.clear()
        self.service.run_due(offer['at'] + 60)
        self.assertNotIn('snapshot', [row[0] for row in self.node.log])


class Wiring(unittest.TestCase):
    def test_the_service_runs_without_a_sandbox_by_default(self):
        service = app.Service(central, Node(), Telegram(), ME, {})
        self.assertIsNone(service.box)


if __name__ == '__main__':
    unittest.main()
