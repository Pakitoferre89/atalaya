"""Recetas de imagen: base con soporte, sin npm al arrancar y descargas fijadas."""
import datetime
import json
import sys
import tempfile
import unittest
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(root), str(root / 'inventory')]
import imagenes as im

TODAY = datetime.date(2026, 12, 23)
CYCLES = {
    'nodejs': [dict(cycle='26', lts='2026-10-28', eol='2029-04-30'), dict(cycle='25', lts=False, eol='2026-06-01'),
               dict(cycle='24', lts='2025-10-28', eol='2028-04-30'), dict(cycle='22', lts='2024-10-29', eol='2027-04-30'),
               dict(cycle='20', lts='2023-10-24', eol='2026-04-30')],
    'python': [dict(cycle='3.15', lts=False, eol='2031-10-31'), dict(cycle='3.13', lts=False, eol='2029-10-31'),
               dict(cycle='3.12', lts=False, eol='2028-10-31'), dict(cycle='3.10', lts=False, eol='2026-10-01')],
    'mysql': [dict(cycle='26.10', lts=False, eol=False), dict(cycle='9.7', lts=True, eol='2034-04-30'),
              dict(cycle='8.4', lts=True, eol='2032-04-30'), dict(cycle='8.0', lts=False, eol='2026-04-30')]}
TAGS = {'node': ['24', '24-slim', '24-bookworm', '24-bookworm-slim', '24-alpine', '24-alpine3.22', '26-alpine'],
        'python': ['3.13-slim', '3.13'], 'mysql': ['8.0', '8.4', '9.7', '8.0-debian']}
HEAD = 'a' * 40


class Io:
    """Lo que se pregunta fuera, de mentira."""
    model = None

    def __init__(self, **more):
        self.catalog = dict(TAGS, **more)

    def cycles(self, product):
        return CYCLES[product]

    def tags(self, image):
        return self.catalog.get(image, [])

    def commit(self, repo, before):
        assert before == TODAY - datetime.timedelta(days=3)
        return HEAD


class Base(unittest.TestCase):
    def tree(self, **files):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for name, text in files.items():
            path = self.root / name.replace('__', '/')
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding='utf-8')
        return self.root

    def renew(self, io=None, **files):
        return im.renew(self.tree(**files), io or Io(), TODAY)


class Support(unittest.TestCase):
    def test_the_closest_one_with_long_support(self):
        for product, current, wanted in (('nodejs', '20', '24'), ('mysql', '8.0', '8.4'), ('python', '3.10', '3.12')):
            self.assertEqual(im.successor(CYCLES[product], current, TODAY), wanted)

    def test_what_still_has_support_stays(self):
        for product, current in (('nodejs', '22'), ('nodejs', '24'), ('python', '3.12'), ('mysql', '8.4')):
            self.assertIsNone(im.successor(CYCLES[product], current, TODAY))

    def test_unknown_or_newest_is_left_alone(self):
        self.assertIsNone(im.successor(CYCLES['nodejs'], '99', TODAY))
        self.assertIsNone(im.successor([dict(cycle='1', lts=False, eol='2020-01-01')], '1', TODAY))


class Bases(Base):
    def test_every_stage_moves_and_keeps_its_system(self):
        done = self.renew(Dockerfile='FROM node:20-slim AS build\nRUN x\nFROM node:20-alpine\nCMD ["node", "a.js"]\n')
        text = done['files']['Dockerfile']
        self.assertIn('FROM node:24-bookworm-slim AS build', text)      # la 20-slim es bookworm: cambia solo Node
        self.assertIn('FROM node:24-alpine\n', text)
        self.assertIn('node 20 → 24', done['text'])

    def test_compose_helpers_move_too_but_never_the_database(self):
        text = 'services:\n  a:\n    image: node:20-slim\n  db:\n    image: mysql:8.0\n  pg:\n    image: postgres:12\n'
        done = self.renew(**{'docker-compose.yml': text})
        self.assertEqual(done['files'], {'docker-compose.yml': text.replace('node:20-slim', 'node:24-bookworm-slim')})

    def test_an_image_that_is_not_published_is_not_proposed(self):
        done = self.renew(Io(node=['24']), Dockerfile='FROM node:20-alpine\nARG PARCHES=\nCMD ["npm", "start"]\n')
        self.assertEqual(done['files'], {})

    def test_no_answer_about_support_does_not_stop_the_rest(self):
        io = Io()
        io.cycles = lambda product: (_ for _ in ()).throw(OSError('sin red'))
        done = self.renew(io, Dockerfile='FROM node:20-alpine\nCMD ["npm", "start"]\n')
        self.assertIn('FROM node:20-alpine\n', done['files']['Dockerfile'])
        self.assertIn('ARG PARCHES', done['files']['Dockerfile'])

    def test_digests_and_variables_are_left_alone(self):
        for line in ('FROM node:20@sha256:abc', 'FROM node:${V}', 'FROM registro/node:20'):
            text = f'{line}\nARG PARCHES=\nCMD ["npm", "start"]\n'
            self.assertEqual(self.renew(Dockerfile=text)['files'], {}, line)


SERVER = ('FROM node:22-bookworm-slim AS build\nRUN npm ci\nFROM node:22-bookworm-slim\nWORKDIR /app\n'
          'RUN npm install --no-save pg@8 \\\n && npm cache clean --force\nCOPY . .\n# quién lo ejecuta\nUSER node\n'
          'CMD ["/bin/sh", "/app/scripts/start.sh"]\n')


class WithoutNpm(Base):
    def text(self, dockerfile=SERVER, **files):
        files.setdefault('scripts__start.sh', '#!/bin/sh\n# antes: npm run x\nexec node server.mjs\n')
        done = self.renew(Dockerfile=dockerfile, **files)
        return done['files'].get('Dockerfile', dockerfile)

    def test_it_goes_away_after_its_last_use_and_before_losing_root(self):
        text = self.text()
        at = text.index('RUN rm -rf /usr/local/lib/node_modules/npm')
        self.assertLess(text.index('npm cache clean'), at)
        self.assertLess(at, text.index('USER node'))
        self.assertNotIn('npm@11', text)                # para qué ponerlo al día si se quita
        self.assertEqual(text.count('node_modules/npm'), 1)

    def test_it_stays_when_something_uses_it_to_start(self):
        keep = lambda **more: self.assertNotIn('rm -rf /usr/local', self.text(**more))
        keep(dockerfile=SERVER.replace('["/bin/sh", "/app/scripts/start.sh"]', '["npm", "start"]'))
        keep(dockerfile=SERVER + 'HEALTHCHECK CMD npx ping\n')
        keep(**{'scripts__start.sh': '#!/bin/sh\nnpm run migrate\n'})
        keep(**{'docker-compose.yml': 'services:\n  app:\n    build: .\n    command: npm run worker\n'})
        keep(**{'src__a.ts': "import { spawn } from 'child_process'; spawn('npm', ['run', 'x'])\n"})

    def test_a_helper_that_never_gets_into_the_image_does_not_count(self):
        helper = {'scripts__preview.mjs': "spawn('npm', ['run', 'dev'])\n"}
        named = SERVER.replace('COPY . .', 'COPY --from=build /app/dist ./dist\nCOPY --from=build /app/scripts/start.sh ./scripts/')
        self.assertIn('rm -rf /usr/local', self.text(dockerfile=named, **helper))
        self.assertNotIn('rm -rf /usr/local', self.text(**helper))           # con «COPY . .» sí entra
        whole = named.replace('/app/scripts/start.sh ./scripts/', '/app/scripts ./scripts')
        self.assertNotIn('rm -rf /usr/local', self.text(dockerfile=whole, **helper))

    def test_it_stays_when_it_cannot_tell(self):
        keep = lambda text: self.assertNotIn('rm -rf /usr/local', self.text(dockerfile=text))
        keep(SERVER.replace('start.sh', 'otro.sh'))                     # ese guion no está en el repositorio
        keep(SERVER.replace('CMD ["/bin/sh", "/app/scripts/start.sh"]\n', ''))
        keep(SERVER.replace('WORKDIR /app\n', 'WORKDIR /app\nUSER node\n'))    # npm se usa sin ser root
        keep(SERVER.replace('RUN npm install', 'RUN <<EOF\nnpm install\nEOF\nRUN npm install'))

    def test_one_that_already_removes_it_is_not_touched_twice(self):
        text = SERVER.replace('USER node', 'RUN rm -rf /usr/local/lib/node_modules/npm\nUSER node')
        self.assertEqual(self.text(dockerfile=text).count('node_modules/npm'), 1)
        self.assertNotIn('npm@11', self.text(dockerfile=text))


class Sources(Base):
    CLONE = ('FROM node:22-slim AS b\nRUN mkdir -p /opt/vendor \\\n && git clone --depth=1 https://github.com/uno/dos.git /tmp/dos \\\n'
             ' && cd /tmp/dos && npm pack\nFROM node:22-slim\nARG PARCHES=\nCMD ["npm", "start"]\n')
    LOCK = {'packages': {'': {}, 'node_modules/dos': {'version': '6.0.0', 'resolved': 'file:../../opt/vendor/dos.tgz', 'integrity': 'sha512-x'},
                         'node_modules/zod': {'version': '3.0.0', 'integrity': 'sha512-y'}}}

    def test_what_is_downloaded_from_git_stays_at_an_exact_commit(self):
        done = self.renew(Dockerfile=self.CLONE, **{'package-lock.json': json.dumps(self.LOCK)})
        self.assertIn(f'git clone -q https://github.com/uno/dos.git /tmp/dos && git -C /tmp/dos checkout -q {HEAD} \\\n',
                      done['files']['Dockerfile'])
        packages = json.loads(done['files']['package-lock.json'])['packages']
        self.assertNotIn('integrity', packages['node_modules/dos'])     # la huella era de otra versión
        self.assertEqual(packages['node_modules/zod']['integrity'], 'sha512-y')
        self.assertIn('uno/dos', done['text'])

    def test_a_pinned_one_stays_and_the_lock_too(self):
        text = self.CLONE.replace('/tmp/dos \\', '/tmp/dos && git -C /tmp/dos checkout -q ' + 'b' * 40 + ' \\')
        self.assertEqual(self.renew(Dockerfile=text, **{'package-lock.json': json.dumps(self.LOCK)})['files'], {})

    def test_a_package_kept_in_the_repository_keeps_its_fingerprint(self):
        done = self.renew(Dockerfile=self.CLONE, **{'package-lock.json': json.dumps(self.LOCK), 'vendor__dos.tgz': 'x'})
        self.assertNotIn('package-lock.json', done['files'])


class Database(Base):
    COMPOSE = 'services:\n  db:\n    image: mysql:8.0\n    restart: always\n  pg:\n    image: postgres:12\n'

    def test_only_mysql_without_support_and_on_its_own(self):
        done = im.raise_database(self.tree(**{'docker-compose.yml': self.COMPOSE}), Io(), TODAY)
        self.assertEqual(done['files'], {'docker-compose.yml': self.COMPOSE.replace('mysql:8.0', 'mysql:8.4')})
        self.assertIn('mysql 8.0 → 8.4', done['text'])

    def test_a_supported_one_stays(self):
        text = self.COMPOSE.replace('8.0', '8.4')
        self.assertEqual(im.raise_database(self.tree(**{'docker-compose.yml': text}), Io(), TODAY)['files'], {})

    def test_an_option_the_new_one_does_not_understand_stops_it(self):
        text = self.COMPOSE.replace('    restart', '    command: --default-authentication-plugin=mysql_native_password\n    restart')
        done = im.raise_database(self.tree(**{'docker-compose.yml': text}), Io(), TODAY)
        self.assertEqual(done['files'], {})


if __name__ == '__main__':
    unittest.main()
