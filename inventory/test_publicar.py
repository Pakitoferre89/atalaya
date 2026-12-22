"""Lo que se va a publicar no lleva datos de nadie."""
import base64
import gzip
import importlib.util
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('publicar', ROOT / 'publicar.py')
publicar = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publicar)


class Finding(unittest.TestCase):
    def found(self, text, words=()):
        return publicar.problems(text, words)

    def test_home_addresses_but_not_the_private_ranges(self):
        self.assertTrue(self.found('url = "http://192.168.' '30.20:8"'))
        self.assertTrue(self.found('10.20.' '30.40'))
        self.assertEqual(self.found("nets = ('10.0.0.0/8', '192.168.0.0/16', '172.16.0.0/12')"), [])
        self.assertEqual(self.found('como 192.168.1.10'), [])      # la de ejemplo

    def test_the_address_of_the_repository_itself_is_allowed(self):
        line = 'https://raw.githubusercontent.com/MiNombre/atalaya/main/instalar.sh'
        self.assertEqual(publicar.problems(line.replace('MiNombre', publicar.OWNER),
                                           [publicar.OWNER[:5]]), [])

    def test_the_licence_names_its_owner_and_is_published(self):
        text = (ROOT / 'LICENSE').read_text(encoding='utf-8')
        self.assertIn('MIT License', text)
        self.assertIn(publicar.OWNER, text)
        self.assertEqual(publicar.problems(text, [publicar.OWNER[:5]]), [])
        self.assertIn('LICENSE', publicar.INCLUDE)
        self.assertIn('docs/*.svg', publicar.INCLUDE)

    def test_things_shaped_like_keys(self):
        for secret in ('ghp_' + 'a' * 36, 'github_pat_' + 'b' * 40, '123456789:' + 'C' * 35,
                       'sk-' + 'd' * 30):
            self.assertTrue(self.found(f'x = "{secret}"'), secret[:6])

    def test_your_own_words(self):
        self.assertTrue(self.found('el panel de MiCasa', ['micasa']))
        self.assertEqual(self.found('el panel', ['micasa']), [])

    def test_it_looks_inside_the_packed_code(self):
        packed = base64.b64encode(gzip.compress(b'ip = "192.168.' b'7.7"  # ' + b'x' * 80)).decode()
        self.assertTrue(self.found(f"exec(b64decode('{packed}'))"))


class Listing(unittest.TestCase):
    def test_what_the_code_and_the_readme_load_is_published(self):
        listed = publicar.files(ROOT)
        pictures = re.findall(r'src="(docs/[^"]+)"', (ROOT / 'README.md').read_text(encoding='utf-8'))
        self.assertIn('docs/portada.png', pictures)
        for name in ['tarjetas.py', 'grafana-atalaya.py', *pictures,
                     *('atalaya-ui/' + p.name for p in (ROOT / 'atalaya-ui').iterdir())]:
            self.assertIn(name, listed)

    def test_guides_archives_and_private_files_stay_home(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ('agente.py', 'instalar.sh', 'DOCUMENTACION.md', 'Guia-V6.md', 'x.pdf',
                         'Monitoring-V7-Sources.tar.gz', 'inventory/privado.txt',
                         'inventory/test_agente.py', 'v7/root/etc/machine-id',
                         'v7/root/opt/monitor-compose/compose.yaml', 'v7/old/x.py',
                         '__pycache__/a.pyc'):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text('x', encoding='utf-8')
            self.assertEqual(publicar.files(root), [
                'agente.py', 'instalar.sh', 'inventory/test_agente.py',
                'v7/root/opt/monitor-compose/compose.yaml'])


class Publishable(unittest.TestCase):
    def test_nothing_of_yours_is_in_what_would_be_published(self):
        private = ROOT / 'inventory/privado.txt'     # no se publica: en un clon no está
        words = private.read_text(encoding='utf-8').splitlines() if private.is_file() else []
        self.assertEqual(publicar.review(ROOT, words), [])


if __name__ == '__main__':
    unittest.main()
