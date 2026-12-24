"""La vinculación de la app: el QR, el código que se compara, /app y «atalaya app»."""
import json
import unittest
from pathlib import Path
from unittest import mock

import test_aprobaciones         # noqa: F401 - primero: pone la carpeta del proyecto en el camino
from bot import telegram, vinculo
from bot.mandos import Mandos

ROOT = Path(__file__).resolve().parent.parent
# Certificados de prueba para 192.0.2.10: los dos primeros, con la misma clave.
CASA, RENOVADO, OTRA = (Path(__file__).with_name('certificados.txt').read_text(encoding='ascii').split('\n\n'))[:3]
CFG = dict(monitoring_ct=110, monitoring_ip='192.0.2.10')


class Codigo(unittest.TestCase):
    def test_the_fingerprint_is_of_the_key_and_not_of_the_certificate(self):
        self.assertEqual(len(vinculo.fingerprint(CASA)), 32)
        self.assertEqual(vinculo.fingerprint(CASA), vinculo.fingerprint(RENOVADO))
        self.assertNotEqual(vinculo.fingerprint(CASA), vinculo.fingerprint(OTRA))

    def test_it_is_the_one_openssl_gives(self):
        self.assertTrue(vinculo.fingerprint(CASA).hex().startswith('87e6eb5be48a3cf4d95ffe7979cb5fa4'))

    def test_a_file_that_is_not_a_certificate_gives_nothing(self):
        for bad in ('', 'hola', '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n'):
            self.assertIsNone(vinculo.fingerprint(bad))

    def test_the_short_code(self):
        self.assertEqual(vinculo.code(bytes(32)), '0000-0000-0000')
        self.assertEqual(vinculo.code(b'\xff' * 32), 'ZZZZ-ZZZZ-ZZZZ')
        self.assertRegex(vinculo.code(vinculo.fingerprint(CASA)), r'^([0-9A-HJKMNP-TV-Z]{4}-){2}[0-9A-HJKMNP-TV-Z]{4}$')

    def test_the_qr_only_has_the_address_the_name_and_the_key(self):
        text = vinculo.link('https://192.0.2.10', 'Atalaya · casa', vinculo.fingerprint(CASA))
        self.assertRegex(text, r'^atalaya:1\?d=192\.0\.2\.10&n=Atalaya%20%C2%B7%20casa&k=[\w-]{43}$')
        self.assertEqual(vinculo.link('https://casa.example:8443', 'x', None), 'atalaya:1?d=casa.example%3A8443&n=x')


class Servidor(unittest.TestCase):
    def look(self, installed=CASA, shown=CASA, public=False):
        with mock.patch.object(vinculo, 'installed', lambda cfg, run: installed), \
                mock.patch.object(vinculo, 'presented', lambda url: (shown, public)):
            return vinculo.look(CFG, None, 'casa')

    def test_with_its_own_certificate_the_key_goes_in(self):
        found = self.look()
        self.assertEqual((found['codigo'], found['aviso']), (vinculo.code(vinculo.fingerprint(CASA)), ''))
        self.assertIn('&k=', found['qr'])

    def test_a_public_certificate_is_not_pinned(self):
        """Su clave cambia en cada renovación: el QR no puede llevarla."""
        found = self.look(shown=OTRA, public=True)
        self.assertNotIn('&k=', found['qr'])
        self.assertEqual((found['codigo'], found['aviso']), ('', ''))

    def test_the_code_comes_from_what_is_installed_and_never_from_who_answers(self):
        found = self.look(shown=OTRA)
        self.assertEqual(found['codigo'], vinculo.code(vinculo.fingerprint(CASA)))
        self.assertIn('otra clave', found['aviso'])

    def test_without_an_answer_it_still_works(self):
        found = self.look(shown='')
        self.assertIn('&k=', found['qr'])
        self.assertIn('no contesta', found['aviso'])

    def test_without_the_certificate_nothing_is_made_up(self):
        with self.assertRaises(RuntimeError):
            self.look(installed='')

    def test_it_does_not_need_pip_installed(self):
        """La imagen de Monitoring se construye sin «pip»: instalando de cero, el QR no salía."""
        orders = []
        vinculo.ready(dict(monitoring_ct=205), lambda ct, *command: orders.append(' '.join(command)))
        self.assertIn('ensurepip', orders[0])
        self.assertNotRegex(orders[0], r'\| pip ')

    def test_the_qr_piece_is_pinned(self):
        self.assertRegex(vinculo.SEGNO, r'^segno==[\d.]+ --hash=sha256:[0-9a-f]{64}$')


class Telegram(unittest.TestCase):
    """/app, con el mismo envío que usa el bot."""
    def setUp(self):
        self.sent, self.art = [], []
        post = lambda method, body, files=None: self.sent.append((method, body, files)) or dict(message_id=5)
        self.bot = Mandos()
        self.bot.user, self.bot.node = 7, mock.Mock()
        self.bot.claim = lambda ident: True
        self.bot.post = telegram.illustrated(post, lambda art: self.art.append(art) or b'png', {}, lambda: None, 'auto')
        for name, value in (('installed', lambda cfg, run: CASA), ('presented', lambda url: (CASA, False)), ('ready', lambda cfg, run: None)):
            patch = mock.patch.object(vinculo, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def ask(self, who=7, chat=7):
        self.bot.command(dict(update_id=1, message=dict(chat=dict(id=chat), text='/app', **{'from': dict(id=who)})), 0)

    def test_it_sends_a_card_with_the_qr_the_download_and_the_steps(self):
        self.ask()
        (method, body, files), = self.sent
        self.assertEqual((method, files['photo']), ('sendPhoto', b'png'))
        self.assertTrue(self.art[0]['qr'].startswith('atalaya:1?d='))
        self.assertEqual([k['text'] for k in body['reply_markup']['inline_keyboard'][0]], ['Descargar', 'Instrucciones'])
        said = ' '.join(row[2] for row in self.art[0]['body'])
        for part in ('Descargar', 'escanea', 'atalaya app', 'usuario de Grafana', vinculo.version()):
            self.assertIn(part, said)

    def test_the_code_to_compare_never_travels_with_the_qr(self):
        self.ask()
        self.assertNotIn(vinculo.code(vinculo.fingerprint(CASA)), json.dumps([self.art, self.sent[0][1]], ensure_ascii=False))

    def test_only_for_you(self):
        self.ask(who=8)
        self.ask(chat=9)
        self.assertEqual(self.sent, [])

    def test_with_another_key_answering_there_is_no_qr(self):
        with mock.patch.object(vinculo, 'presented', lambda url: (OTRA, False)):
            self.ask()
        self.assertEqual(self.art, [])
        self.assertIn('otra clave', self.sent[0][1]['text'])

    def test_if_monitoring_does_not_answer_it_says_so(self):
        with mock.patch.object(vinculo, 'installed', mock.Mock(side_effect=RuntimeError('pct exec 110'))):
            self.ask()
        self.assertIn('No puedo preparar el QR', self.sent[0][1]['text'])


class Renovar(unittest.TestCase):
    def test_the_key_survives_a_new_certificate(self):
        script = (ROOT / 'v7/root/opt/monitor-compose/init.sh').read_text(encoding='utf-8')
        self.assertIn('-key runtime/tls/monitor.key', script)
        self.assertRegex(script, r'-s runtime/tls/monitor\.key.*\|\| \(umask 077; openssl genrsa')
        self.assertIn('-checkend', script)


class Version(unittest.TestCase):
    def test_there_is_only_one(self):
        self.assertRegex((ROOT / 'VERSION').read_text(encoding='ascii'), r'^\d+\.\d+\.\d+\n$')
        self.assertEqual(vinculo.version(), (ROOT / 'VERSION').read_text(encoding='ascii').strip())


if __name__ == '__main__':
    unittest.main()
