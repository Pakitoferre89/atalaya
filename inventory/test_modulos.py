"""El bot está repartido en varios ficheros de bot/: que encajen y que nada quede suelto."""
import ast
import importlib.util
import os
import sys
import unittest
from pathlib import Path

os.environ['ATALAYA_CONFIG'] = str(Path(__file__).with_name('config-pruebas.json'))
root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root))
spec = importlib.util.spec_from_file_location('aprobaciones', root / 'aprobaciones.py')
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

FILES = [root / 'aprobaciones.py', *sorted((root / 'bot').glob('*.py'))]


class Modulos(unittest.TestCase):
    def test_no_piece_hides_a_method_of_another(self):
        """Con las piezas heredadas, dos métodos con el mismo nombre se taparían sin avisar."""
        seen = {}
        for cls in app.Service.__mro__[:-1]:
            for name in vars(cls):
                if not name.startswith('__'):
                    self.assertNotIn(name, seen, f'{name} está en {cls.__name__} y en {seen.get(name)}')
                    seen[name] = cls.__name__
        self.assertGreaterEqual(len(app.Service.__mro__), 6)

    def test_everything_a_piece_asks_of_the_service_exists(self):
        own = {'central', 'node', 'post', 'user', 'state', 'latest', 'lock', 'sleep', 'save', 'hub', 'token', 'box',
               'quiet', 'said', 'pushed', 'policy', 'outbox', 'trylock', 'clock', 'carried', 'relayed', 'swept',
               'asking', 'claiming', 'claimed'}
        known = own | {name for cls in app.Service.__mro__ for name in vars(cls)}
        pieces = {cls.__name__ for cls in app.Service.__mro__}
        for path in FILES:
            for part in ast.parse(path.read_text(encoding='utf-8')).body:
                if isinstance(part, ast.ClassDef) and part.name in pieces:
                    for node in ast.walk(part):
                        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == 'self':
                            self.assertIn(node.attr, known, f'{path.name}:{node.lineno}')

    def test_no_name_is_missing_in_any_file(self):
        """Un nombre sin importar solo fallaría de madrugada, al llegar a esa línea."""
        import builtins
        for path in FILES:
            tree = ast.parse(path.read_text(encoding='utf-8'))
            known = set(dir(builtins)) | {'__file__'}
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    known |= {(a.asname or a.name).split('.')[0] for a in node.names}
                elif isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                    known.add(node.name)
                elif isinstance(node, ast.arg):
                    known.add(node.arg)
                elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                    known.add(node.id)
                elif isinstance(node, ast.ExceptHandler) and node.name:
                    known.add(node.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Name):
                    self.assertIn(node.id, known, f'{path.name}:{node.lineno}')

    def test_no_file_grows_back_to_what_it_was(self):
        for path in FILES:
            self.assertLess(len(path.read_text(encoding='utf-8').splitlines()), 900, path.name)


if __name__ == '__main__':
    unittest.main()
