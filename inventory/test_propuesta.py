"""Pruebas de propuesta.py con git, npm, GitHub y modelo simulados."""
import importlib.util
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root))
spec = importlib.util.spec_from_file_location('propuesta', root / 'propuesta.py')
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)

NOW = 1797715200


class Diagnosis(unittest.TestCase):
    def ask(self, evidence='== Contenedores\nweb Up', reply=None, status=None):
        sent = []

        def opener(request, timeout=0):
            if status:
                raise p.urllib.error.HTTPError('u', status, 'x', {}, __import__('io').BytesIO(b'no'))
            sent.append(json.loads(request.data))
            body = json.dumps({'content': [{'type': 'text', 'text': reply or 'Causa: X'}]})
            return mock.MagicMock(__enter__=lambda s: __import__('io').BytesIO(body.encode()),
                                  __exit__=lambda *a: False)

        with mock.patch.object(p.urllib.request, 'urlopen', opener):
            return p.diagnose(evidence, dict(url='http://ia:1/', key='k')), sent

    def test_the_model_gets_the_evidence_without_tools(self):
        text, sent = self.ask('== Contenedores\nweb Up 5 minutes')
        self.assertEqual(text, 'Causa: X')
        self.assertNotIn('tools', sent[0])
        self.assertIn('castellano', sent[0]['system'])
        self.assertIn('web Up 5 minutes', sent[0]['messages'][0]['content'])

    def test_text_blocks_only_and_tool_calls_are_dropped(self):
        text, _ = self.ask(reply='Causa: Y<invoke name="x">')
        self.assertEqual(text, 'Causa: Y')

    def test_a_refusal_is_a_clean_error(self):
        with self.assertRaises(RuntimeError):
            self.ask(status=500)


class Limite(unittest.TestCase):
    """El límite de uso dice cuándo vuelve, y eso llega a quien espera."""
    def told(self, code, body, headers=None):
        error = p.urllib.error.HTTPError('u', code, 'x', headers or {}, __import__('io').BytesIO(body))
        with mock.patch.object(p.urllib.request, 'urlopen', side_effect=error), self.assertRaises(RuntimeError) as seen:
            p.ask({}, dict(url='http://ia:1/', key='k'), 5)
        return str(seen.exception)

    def test_it_says_when_it_comes_back(self):
        self.assertIn('429 (vuelve en 10887 s)', self.told(429, b'{"error":{"message":"quota","retry_after":10887}}'))
        self.assertIn('(vuelve en 60 s)', self.told(429, b'no', {'retry-after': '60'}))
        self.assertNotIn('vuelve', self.told(429, b'no'))
        self.assertNotIn('vuelve', self.told(500, b'{"retry_after":5}'))


class Thinking(unittest.TestCase):
    """Atalaya lleva la conversación desde el nodo; aquí solo se entrega al modelo, y la clave no sale."""

    def think(self, text, reply=None):
        sent = []

        def opener(request, timeout=0):
            sent.append((json.loads(request.data), request.headers))
            return mock.MagicMock(__enter__=lambda s: __import__('io').BytesIO(json.dumps(
                reply or {'content': [{'type': 'text', 'text': 'ya'}], 'usage': {'input_tokens': 9}}).encode()),
                __exit__=lambda *a: False)

        with mock.patch.object(p.urllib.request, 'urlopen', opener):
            return p.think(text, dict(url='http://ia:1/', key='clave-de-mentira')), sent

    def test_the_conversation_goes_as_it_comes_and_only_the_answer_returns(self):
        asked = dict(system='Investiga', messages=[{'role': 'user', 'content': 'por qué'}],
                     tools=[{'name': 'concluir', 'description': 'x', 'input_schema': {'type': 'object'}}])
        answer, sent = self.think(json.dumps(asked))
        self.assertEqual(json.loads(answer), {'content': [{'type': 'text', 'text': 'ya'}]})
        self.assertEqual({k: sent[0][0][k] for k in asked}, asked)
        self.assertNotIn('model', sent[0][0])       # el que esté puesto en el servidor de IA
        self.assertNotIn('clave-de-mentira', answer)

    def test_nothing_else_can_be_slipped_into_the_request(self):
        _, sent = self.think(json.dumps(dict(system='s', messages=[], tools=[], model='otro', metadata={'x': 1})))
        self.assertEqual(set(sent[0][0]), {'system', 'messages', 'max_tokens'})


def lock(versions, extra=None):
    packages = {'': {}}
    packages.update({'node_modules/' + n: {'version': v} for n, v in versions.items()})
    packages.update(extra or {})
    return json.dumps({'packages': packages})


class World:
    """Un repositorio, su npm, su GitHub y su modelo, todo de mentira."""

    osv = staticmethod(lambda ident: {})
    lifetimes = {}                  # {producto: ciclos}; sin ellos nadie contesta

    def cycles(self, product):
        if product not in self.lifetimes:
            raise OSError('sin red')
        return self.lifetimes[product]

    def tags(self, image):
        return []

    def image(self, name, tag):
        return 'sha256:' + tag.encode().hex().ljust(64, '0')[:64], '2020-01-01T00:00:00Z'

    def __init__(self, scripts=None, new=None, broken=(), pulls=(), model=None, vulns=None):
        self.vulns = vulns or {}
        self.scripts = scripts or {'typecheck': 't', 'test': 't', 'build:docker': 'b', 'build': 'b'}
        self.old = {'kysely': '0.28.18', 'zod': '3.0.0'}
        self.new = {'kysely': '0.28.21', 'zod': '3.0.0'} if new is None else new
        self.broken = broken          # función(carpeta, paso) -> texto del fallo o None
        self.pulls = list(pulls)
        self.model = model
        self.ran, self.sent, self.published = [], [], None
        self.declared = {}
        self.outdated = {}

    def clone(self, repo, target):
        target = Path(target)
        (target / 'src').mkdir(parents=True)
        (target / 'src/a.ts').write_text('viejo', encoding='utf-8')
        (target / 'package.json').write_text(json.dumps(
            {'scripts': self.scripts,
             'dependencies': {'kysely': '^0.28.18', 'zod': '^3', **self.declared}}),
            encoding='utf-8')
        (target / 'package-lock.json').write_text(lock(self.old), encoding='utf-8')

    def run(self, folder, *args):
        step = ' '.join(a for a in args if not a.startswith('--'))
        self.ran.append(step)
        if args[0] == 'outdated':
            return 1, json.dumps(self.outdated)
        if args[0] == 'audit':
            return 1, json.dumps({'vulnerabilities': self.vulns})
        if args[0] == 'install':
            name, _, version = args[1].rpartition('@')
            manifest, locked = Path(folder) / 'package.json', Path(folder) / 'package-lock.json'
            data, packages = json.loads(manifest.read_text()), json.loads(locked.read_text())
            data['dependencies'][name] = version
            packages['packages']['node_modules/' + name] = {'version': version.lstrip('^~')}
            manifest.write_text(json.dumps(data), encoding='utf-8')
            locked.write_text(json.dumps(packages), encoding='utf-8')
            return 0, ''
        if args[0] == 'update':
            (Path(folder) / 'package-lock.json').write_text(lock(self.new), encoding='utf-8')
            manifest = Path(folder) / 'package.json'
            text = manifest.read_text(encoding='utf-8')
            if self.new.get('kysely') != self.old['kysely']:
                manifest.write_text(text.replace('^0.28.18', '^' + self.new['kysely']),
                                    encoding='utf-8')
            return 0, ''
        failure = self.broken and self.broken(Path(folder), step)
        return (1, failure) if failure else (0, '')

    def api(self, method, path, body=None):
        self.sent.append((method, path, body))
        if method == 'GET' and '/pulls' in path:
            return self.pulls
        if method == 'GET':
            return {'default_branch': 'main'}
        return {'html_url': 'https://github.com/yo/app/pull/7'}

    def publish(self, folder, branch, files, message):
        self.published = dict(branch=branch, files={
            f: (Path(folder) / f).read_text(encoding='utf-8') for f in files})

    def propose(self, send=True):
        return p.propose('yo/app', self, now=NOW, send=send)

    def body(self):
        return next(b['body'] for m, path, b in self.sent if m == 'POST')


class Images(unittest.TestCase):
    def test_debian_stage_is_upgraded_right_after_its_from(self):
        text = 'FROM node:22-bookworm-slim AS deps\nRUN npm ci\nFROM node:22-bookworm-slim\nUSER node\n'
        done = p.refresh_image(text)
        last = done.split('FROM node:22-bookworm-slim\n')[-1]
        self.assertLess(last.index('ARG PARCHES'), last.index('USER node'))
        self.assertIn('apt-get upgrade -y', last)
        self.assertIn('npm install -g npm@11', last)
        self.assertEqual(done.count('ARG PARCHES'), 1)

    def test_alpine_without_node_only_upgrades_the_system(self):
        done = p.refresh_image('FROM node:20-alpine AS build\nRUN x\nFROM nginx:1.27-alpine\n')
        self.assertIn('apk upgrade --no-cache', done)
        self.assertNotIn('npm@11', done)

    def test_a_stage_built_on_another_inherits_its_system(self):
        done = p.refresh_image('FROM --platform=linux/amd64 node:20-alpine AS base\nFROM base\n')
        self.assertIn('apk upgrade --no-cache && npm install -g npm@11', done)

    def test_what_it_does_not_know_is_left_alone(self):
        for text in ('FROM scratch\n', 'FROM gcr.io/distroless/nodejs22\n', 'FROM ${BASE}\n',
                     'FROM node:18-alpine\nARG PARCHES=\n', 'RUN x\n'):
            self.assertEqual(p.refresh_image(text), text)

    def test_old_node_keeps_its_npm(self):
        self.assertNotIn('npm@11', p.refresh_image('FROM node:18-alpine\n'))

    def test_it_goes_first_because_it_removes_the_most_flaws(self):
        world = ImageWorld()
        world.new = {'kysely': '0.28.21', 'zod': '3.0.0'}
        event = world.propose()
        self.assertEqual(event['estado'], 'pr')
        self.assertEqual(sorted(world.published['files']), ['front/Dockerfile'])
        self.assertTrue(world.published['branch'].startswith('agente/imagen-'))
        self.assertIn('**Imagen**', world.body())

    def test_a_closed_one_is_not_proposed_again(self):
        world = ImageWorld(closed=[{'head': {'ref': 'agente/imagen-1'}, 'merged_at': None}])
        self.assertEqual(world.propose()['estado'], 'nada')
        self.assertIsNone(world.published)


class ImageWorld(World):
    def __init__(self, closed=()):
        super().__init__(new={'kysely': '0.28.18', 'zod': '3.0.0'})
        self.closed = list(closed)

    def clone(self, repo, target):
        super().clone(repo, target)
        (Path(target) / 'front').mkdir()
        (Path(target) / 'front/Dockerfile').write_text('FROM nginx:alpine\n', encoding='utf-8')

    def api(self, method, path, body=None):
        if 'state=closed' in path:
            return self.closed
        return super().api(method, path, body)


COMPOSE = """services:
  app:
    build: .
    depends_on: [ib-gateway]
  ib-gateway:
    image: ghcr.io/gnzsnz/ib-gateway:10.50.1f
    restart: always
  db:
    image: postgres:16-alpine
  cache:
    image: "redis:7.2.4"
"""
TAGS = {'ghcr.io/gnzsnz/ib-gateway': ['10.50.1e', '10.50.1f', '10.50.1g', '10.50.1l', '10.50.1l-stable',
                                       '10.50', '10.54.1b', 'latest', 'stable'],
        'redis': ['7.2.4', '7.2.5', '7.4.1', '7.2', 'latest']}


class Pinned(unittest.TestCase):
    def test_the_newest_of_the_same_series_wins(self):
        tags = TAGS['ghcr.io/gnzsnz/ib-gateway']
        self.assertEqual(p.newer_tag('10.50.1f', tags), '10.50.1l')

    def test_other_series_are_not_proposed_but_are_known(self):
        tags = TAGS['ghcr.io/gnzsnz/ib-gateway']
        self.assertEqual(p.other_series('10.50.1f', tags), '10.54.1b')

    def test_only_a_pinned_version_is_followed(self):
        for current in ('10', '8.0', 'latest', '16-alpine', '1.2.3-beta', '${TAG}'):
            self.assertIsNone(p.newer_tag(current, ['99.99.99', '8.0.9']), current)

    def test_nothing_newer_means_nothing(self):
        self.assertIsNone(p.newer_tag('10.50.1l', TAGS['ghcr.io/gnzsnz/ib-gateway']))

    def test_the_shape_of_the_tag_is_kept(self):
        self.assertEqual(p.newer_tag('7.2.4', ['7.2.5', '7.2.5a', '7.2.6-rc1']), '7.2.5')

    def test_a_new_patch_number_beats_a_later_letter(self):
        self.assertEqual(p.newer_tag('10.50.1f', ['10.50.1g', '10.50.2a']), '10.50.2a')


class PinWorld(World):
    def __init__(self, closed=(), compose=COMPOSE, tags=None):
        super().__init__(new={'kysely': '0.28.18', 'zod': '3.0.0'})
        self.closed, self.compose, self.catalog = list(closed), compose, TAGS if tags is None else tags
        self.asked = []

    def clone(self, repo, target):
        super().clone(repo, target)
        (Path(target) / 'docker-compose.yml').write_text(self.compose, encoding='utf-8')

    def tags(self, image):
        self.asked.append(image)
        return self.catalog.get(image, [])

    def api(self, method, path, body=None):
        if 'state=closed' in path or 'state=all' in path:
            return self.closed
        return super().api(method, path, body)

    def pin(self):
        return p.propose_aside('etiqueta', 'yo/app', self, NOW) or dict(estado='nada')


class PinnedProposal(unittest.TestCase):
    def test_a_pinned_image_with_a_newer_version_is_proposed(self):
        world = PinWorld()
        self.assertEqual(world.pin()['estado'], 'pr')
        self.assertTrue(world.published['branch'].startswith('agente/etiqueta-'))
        text = world.published['files']['docker-compose.yml']
        self.assertIn('image: ghcr.io/gnzsnz/ib-gateway:10.50.1l', text)
        self.assertNotIn('10.50.1f', text)

    def test_only_the_pinned_lines_change(self):
        world = PinWorld()
        world.pin()
        text = world.published['files']['docker-compose.yml']
        self.assertIn('image: postgres:16-alpine', text)
        self.assertIn('image: "redis:7.4.1"' if False else 'image: "redis:7.2.5"', text)
        self.assertEqual(text.count('restart: always'), 1)

    def test_the_body_names_the_service_the_image_and_the_other_series(self):
        world = PinWorld()
        world.pin()
        body = world.body()
        self.assertIn('**Imagen fijada**', body)
        self.assertIn('- ib-gateway: ghcr.io/gnzsnz/ib-gateway 10.50.1f → 10.50.1l', body)
        self.assertIn('- cache: redis 7.2.4 → 7.2.5', body)
        self.assertIn('10.54.1b', body)            # otra serie: solo se cuenta

    def test_with_the_image_current_the_dependencies_have_their_turn(self):
        world = PinWorld(compose='services:\n  a:\n    image: postgres:16-alpine\n')
        world.new = {'kysely': '0.28.21', 'zod': '3.0.0'}
        self.assertEqual(world.propose()['estado'], 'pr')
        self.assertTrue(world.published['branch'].startswith('agente/dependencias-'))

    def test_a_version_just_published_waits_and_the_one_before_goes(self):
        world = PinWorld(compose='services:\n  a:\n    image: x/y:1.2.3\n', tags={'x/y': ['1.2.4', '1.2.5']})
        recent = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(NOW - 86400))
        world.image = lambda name, tag: ('sha256:' + 'c' * 64, recent if tag == '1.2.5' else '2020-01-01T00:00:00.123456789Z')
        world.pin()
        self.assertIn('image: x/y:1.2.4', world.published['files']['docker-compose.yml'])

    def test_tag_and_fingerprint_change_together(self):
        world = PinWorld(compose=f"services:\n  a:\n    image: x/y:1.2.3f@sha256:{'a' * 64}\n", tags={'x/y': ['1.2.3l']})
        world.image = lambda name, tag: ('sha256:' + 'b' * 64, '2020-01-01T00:00:00Z')
        world.pin()
        self.assertIn(f"image: x/y:1.2.3l@sha256:{'b' * 64}\n", world.published['files']['docker-compose.yml'])

    def test_without_the_new_fingerprint_it_stays_as_it_was(self):
        world = PinWorld(compose=f"services:\n  a:\n    image: x/y:1.2.3@sha256:{'a' * 64}\n", tags={'x/y': ['1.2.4']})
        for answer in (lambda name, tag: (_ for _ in ()).throw(OSError('sin red')), lambda name, tag: ('otra cosa', '2020-01-01T00:00:00Z')):
            world.image = answer
            self.assertEqual(world.pin()['estado'], 'nada')

    def test_a_closed_one_is_not_proposed_again(self):
        world = PinWorld(closed=[{'head': {'ref': 'agente/etiqueta-1'}, 'merged_at': None}])
        self.assertEqual(world.pin()['estado'], 'nada')

    def test_nothing_to_do_when_everything_is_current_or_floating(self):
        compose = 'services:\n  a:\n    image: postgres:16-alpine\n  b:\n    image: ghcr.io/gnzsnz/ib-gateway:10.50.1l\n'
        world = PinWorld(compose=compose)
        self.assertEqual(world.pin()['estado'], 'nada')

    def test_a_registry_that_does_not_answer_is_not_a_failure(self):
        world = PinWorld()
        world.tags = lambda image: (_ for _ in ()).throw(OSError('sin red'))
        self.assertEqual(world.pin()['estado'], 'nada')

    def test_variables_and_digests_are_left_alone(self):
        compose = 'services:\n  a:\n    image: x/y:${TAG}\n  b:\n    image: x/z@sha256:abc\n'
        world = PinWorld(compose=compose)
        self.assertEqual(world.pin()['estado'], 'nada')
        self.assertEqual(world.asked, [])

    def test_only_compose_files_are_read(self):
        world = PinWorld(compose='services:\n  a:\n    image: redis:7.2.4\n')
        original = world.clone

        def clone(repo, target):
            original(repo, target)
            (Path(target) / 'notas.md').write_text('image: redis:7.2.4\n', encoding='utf-8')
        world.clone = clone
        world.pin()
        self.assertEqual(list(world.published['files']), ['docker-compose.yml'])


class Declined(unittest.TestCase):
    """Lo que se cerró sin entrar no se repite cada noche, pero tampoco se olvida para siempre."""

    def closed(self, prefix, days, **more):
        when = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(NOW - days * 86400))
        return dict(dict(head={'ref': f'agente/{prefix}-1'}, state='closed', merged_at=None, closed_at=when), **more)

    def test_it_comes_back_after_some_days(self):
        for prefix, rest in (('dependencias', 7), ('imagen', 30), ('etiqueta', 30), ('base', 30), ('mayores', 30)):
            self.assertTrue(p.declined([self.closed(prefix, rest - 1)], prefix, NOW), prefix)
            self.assertFalse(p.declined([self.closed(prefix, rest + 1)], prefix, NOW), prefix)

    def test_only_its_own_kind_counts_and_only_if_it_did_not_go_in(self):
        self.assertFalse(p.declined([self.closed('imagen', 1)], 'dependencias', NOW))
        self.assertFalse(p.declined([self.closed('imagen', 1, merged_at='2026-01-01T00:00:00Z')], 'imagen', NOW))
        self.assertFalse(p.declined([self.closed('imagen', 1, state='open', closed_at=None)], 'imagen', NOW))

    def test_without_a_date_it_counts_as_recent(self):
        self.assertTrue(p.declined([self.closed('imagen', 1, closed_at=None)], 'imagen', NOW))

    def retry(self, pulls, said='No ha superado la prueba en un clon. El detalle está en Telegram.', moved=1):
        """¿Se descarta? «moved»: hace cuántas horas cambió el código; la propuesta se cerró hace 24."""
        world = ImageWorld()
        when = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(NOW - moved * 3600))

        def api(method, path, body=None):
            return [dict(body=said)] if '/comments' in path else [dict(commit=dict(committer=dict(date=when)))]
        world.api = api
        return p.declined(pulls, 'base', NOW, world, 'yo/app')

    def test_a_failed_trial_is_repeated_when_the_code_has_changed(self):
        """Pudo fallar por algo que ya se ha corregido: nadie tiene que acordarse de reabrirla."""
        one = self.closed('base', 1, number=10)
        self.assertFalse(self.retry([one]))
        self.assertTrue(self.retry([one], moved=48))                    # el código sigue igual
        self.assertTrue(self.retry([one], said='No me interesa'))       # la cerró una persona
        self.assertTrue(self.retry([one, dict(one, number=9)]))         # dos fallos seguidos: descansa

    def test_what_the_bot_says_when_it_closes_is_what_is_looked_for(self):
        self.assertIn(p.FAILED, (Path(p.__file__).parent / 'bot/propuestas.py').read_text(encoding='utf-8'))

    def test_one_that_only_clashed_is_made_again_at_once(self):
        self.assertIn(p.CLASH, (Path(p.__file__).parent / 'bot/dependencias.py').read_text(encoding='utf-8'))
        world = ImageWorld()
        world.api = lambda method, path, body=None: [dict(body=p.CLASH + ' después de prepararla.')] if '/comments' in path else []
        both = [self.closed('dependencias', 1, number=4), self.closed('dependencias', 2, number=3)]
        self.assertFalse(p.declined(both, 'dependencias', NOW, world, 'yo/app'))
        world.api = lambda method, path, body=None: [dict(body='No me gusta')] if '/comments' in path else []
        self.assertTrue(p.declined(both, 'dependencias', NOW, world, 'yo/app'))

    def test_dependencies_that_failed_leave_the_turn_to_the_next(self):
        world = ImageWorld(closed=[self.closed('imagen', 1), self.closed('dependencias', 1)])
        world.new = {'kysely': '0.28.21', 'zod': '3.0.0'}
        world.propose()
        self.assertFalse((world.published or {'branch': ''})['branch'].startswith(('agente/imagen-', 'agente/dependencias-')))


class DatabaseWorld(PinWorld):
    lifetimes = {'mysql': [dict(cycle='8.4', lts=True, eol='2099-04-30'), dict(cycle='8.0', lts=False, eol='2020-04-30')]}

    def __init__(self, history=(), **more):
        super().__init__(compose='services:\n  db:\n    image: mysql:8.0\n', tags={'mysql': ['8.0', '8.4']}, **more)
        self.history = list(history)

    def api(self, method, path, body=None):
        return self.history if 'state=all' in path else super().api(method, path, body)


class DatabaseProposal(unittest.TestCase):
    def test_it_goes_in_a_proposal_of_its_own(self):
        world = DatabaseWorld()
        event = p.propose_aside('base', 'yo/app', world, NOW)
        self.assertEqual(event['estado'], 'pr')
        self.assertTrue(world.published['branch'].startswith('agente/base-'))
        self.assertIn('image: mysql:8.4', world.published['files']['docker-compose.yml'])
        self.assertIn('snapshot', world.body())

    def test_it_is_proposed_once(self):
        for state, merged in (('open', None), ('closed', None)):
            world = DatabaseWorld([{'head': {'ref': 'agente/base-1'}, 'state': state, 'merged_at': merged}])
            self.assertIsNone(p.propose_aside('base', 'yo/app', world, NOW))
            self.assertIsNone(world.published)

    def test_nothing_to_do_or_no_answer_says_nothing(self):
        self.assertIsNone(p.propose_aside('base', 'yo/app', PinWorld(), NOW))
        world = DatabaseWorld()
        world.lifetimes = {}
        self.assertIsNone(p.propose_aside('base', 'yo/app', world, NOW))

    def test_waiting_on_its_own_does_not_stop_the_other_proposals(self):
        for ref in ('agente/base-1', 'agente/etiqueta-1'):
            world = World(pulls=[{'head': {'ref': ref}, 'html_url': 'x'}])
            self.assertEqual(world.propose()['estado'], 'pr')

    def test_the_round_makes_both(self):
        world = DatabaseWorld()
        world.new = {'kysely': '0.28.21', 'zod': '3.0.0'}
        events = p.propose_all(['yo/app'], world, NOW, True, {}, calm=lambda: True)
        self.assertEqual([e['estado'] for e in events], ['pr', 'pr'])


class Fresh(unittest.TestCase):
    """Lo recién publicado espera tres días: una versión envenenada suele durar menos."""

    def commands(self, world):
        real, seen = world.run, []
        world.run = lambda folder, *args: (seen.append(args), real(folder, *args))[1]
        event = world.propose()
        return event, seen

    def test_the_ordinary_update_only_takes_what_has_been_out_for_days(self):
        _, seen = self.commands(World())
        limit = time.strftime('%Y-%m-%d', time.gmtime(NOW - 3 * 86400))
        self.assertIn(f'--before={limit}', next(a for a in seen if a[0] == 'update'))

    def test_a_fix_for_a_flaw_does_not_wait(self):
        world = World(vulns={'zod': {'fixAvailable': {'name': 'zod', 'version': '3.0.1'}}})
        _, seen = self.commands(world)
        self.assertFalse([a for a in next(a for a in seen if a[0] == 'install') if a.startswith('--before')])

    def test_going_back_is_not_an_update(self):
        world = World(new={'kysely': '0.28.17', 'zod': '3.0.0'})
        self.assertEqual(self.commands(world)[0]['estado'], 'nada')

    def test_too_new_is_not_a_failure(self):
        world = World()
        real = world.run
        world.run = lambda folder, *args: (1, 'npm error notarget No matching version found for x@2 with a date before') \
            if args[0] == 'update' else real(folder, *args)
        self.assertEqual(world.propose()['estado'], 'nada')


class RecipeWorld(ImageWorld):
    LOG = 'npm error code EINTEGRITY'
    PULL = {'number': 7, 'state': 'open', 'html_url': 'x', 'body': 'antes', 'title': 'Imagen al día',
            'head': {'ref': 'agente/imagen-1', 'sha': 'd' * 40, 'repo': {'full_name': 'yo/app'}}}

    def __init__(self, path='front/Dockerfile', pull=None, **more):
        super().__init__(**more)
        self.pull, self.moved = pull or self.PULL, None
        written = iter([reply('escribir', ruta=path, contenido='FROM nginx:alpine\nRUN true\n'),
                        reply('terminar', explicacion='Faltaba un paso.')])
        self.model = lambda messages, tools: next(written)

    def checkout(self, folder, repo, sha):
        self.moved = (repo, sha)

    def api(self, method, path, body=None):
        return self.pull if method == 'GET' and path.endswith('/pulls/7') else super().api(method, path, body)


def reply(name, **inputs):
    return {'content': [{'type': 'tool_use', 'id': 'a', 'name': name, 'input': inputs}]}


class Recipe(unittest.TestCase):
    def test_a_build_that_fails_is_corrected_on_top_of_the_same_proposal(self):
        world = RecipeWorld()
        event = p.correct('yo/app', 7, world.LOG, world, now=NOW)
        self.assertEqual(event['estado'], 'pr')
        self.assertEqual(world.moved, ('yo/app', 'd' * 40))
        self.assertTrue(world.published['branch'].startswith('agente/receta-'))
        self.assertEqual(list(world.published['files']), ['front/Dockerfile'])
        self.assertIn('Faltaba un paso.', world.body())
        self.assertIn('IA', world.body())

    def test_the_model_can_only_write_recipes_that_already_exist(self):
        for path in ('docker-compose.yml', 'src/a.ts', 'otro/Dockerfile', '../Dockerfile', '.github/workflows/x.yml', 'package.json'):
            world = RecipeWorld(path=path)
            self.assertEqual(p.correct('yo/app', 7, world.LOG, world, now=NOW)['estado'], 'nada', path)
            self.assertIsNone(world.published)

    def test_only_a_proposal_of_the_agent_that_is_still_open(self):
        head = RecipeWorld.PULL['head']
        for change in (dict(state='closed'), dict(head=dict(head, ref='otra')), dict(head=dict(head, repo={'full_name': 'ajeno/app'}))):
            world = RecipeWorld(pull=dict(RecipeWorld.PULL, **change))
            self.assertEqual(p.correct('yo/app', 7, world.LOG, world, now=NOW)['estado'], 'fallo')
            self.assertIsNone(world.published)


class Gentle(unittest.TestCase):
    def test_the_units_ask_to_yield(self):
        text = p.units('/opt/agente/propuesta.py')['agente-propuestas.service']
        for line in ('Nice=15', 'IOSchedulingClass=idle', 'CPUQuota=400%', 'CPUWeight=20'):
            self.assertIn(line, text)

    def test_the_proposals_run_at_night_by_default(self):
        self.assertIn('OnCalendar=*-*-* 01:00',
                      p.units('/x')['agente-propuestas.timer'])

    def test_the_children_get_few_cores_and_a_low_priority(self):
        calls = []
        with mock.patch.object(p.os, 'sched_getaffinity', lambda pid: {0, 1, 2, 3, 4, 5, 6, 7},
                               create=True), \
                mock.patch.object(p.os, 'sched_setaffinity', lambda pid, cpus: calls.append(
                    ('cpus', sorted(cpus))), create=True), \
                mock.patch.object(p.os, 'nice', lambda value: calls.append(('nice', value)),
                                  create=True):
            p.limit_cpu(2)()
        self.assertEqual(calls, [('cpus', [0, 1]), ('nice', 10)])

    def test_a_machine_with_one_core_is_not_left_without_any(self):
        calls = []
        with mock.patch.object(p.os, 'sched_getaffinity', lambda pid: {3}, create=True), \
                mock.patch.object(p.os, 'sched_setaffinity', lambda pid, cpus: calls.append(
                    sorted(cpus)), create=True), \
                mock.patch.object(p.os, 'nice', lambda value: None, create=True):
            p.limit_cpu(2)()
        self.assertEqual(calls, [[3]])

    def test_tests_run_with_that_limit(self):
        seen = {}

        class Process:
            def wait(self, timeout=None):
                return 0

            def poll(self):
                return 0

        def popen(command, **kwargs):
            seen.update(kwargs)
            return Process()

        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(p.subprocess, 'Popen', popen):
            p.Real('t').execute(folder, ['true'])
        self.assertTrue(callable(seen.get('preexec_fn')))

    def test_refreshing_the_units_rewrites_them_without_asking_anything(self):
        with tempfile.TemporaryDirectory() as folder:
            ran = []
            p.refresh_units('/opt/agente/propuesta.py', Path(folder), ran.append)
            self.assertIn('CPUQuota=400%',
                          (Path(folder) / 'agente-propuestas.service').read_text(encoding='utf-8'))
            self.assertEqual(ran, [['systemctl', 'daemon-reload']])

    def test_a_busy_node_postpones_each_repository(self):
        asked = []
        world = World()
        events = p.propose_all(['yo/app', 'yo/otro'], world, NOW, True, {},
                               calm=lambda *args, **kwargs: asked.append(1) or False)
        self.assertEqual(len(asked), 2)
        self.assertEqual([e['estado'] for e in events], ['nada', 'nada'])
        self.assertIn('cargado', events[0]['motivo'])
        self.assertEqual(world.published, None)

    def test_a_quiet_node_proposes_as_usual(self):
        world = ImageWorld()
        events = p.propose_all(['yo/app'], world, NOW, True, {}, calm=lambda *a, **k: True)
        self.assertEqual(events[0]['estado'], 'pr')


class Proposing(unittest.TestCase):
    def test_a_working_update_becomes_a_pull_request(self):
        world = World()
        event = world.propose()
        self.assertEqual((event['estado'], event['url']), ('pr', 'https://github.com/yo/app/pull/7'))
        self.assertEqual(sorted(world.published['files']), ['package-lock.json', 'package.json'])
        self.assertIn('0.28.21', world.published['files']['package-lock.json'])
        self.assertTrue(world.published['branch'].startswith('agente/'))
        self.assertIn('kysely 0.28.18 → 0.28.21', world.body())
        self.assertNotIn('zod', world.body())          # no ha cambiado

    def test_it_runs_types_tests_and_the_docker_build(self):
        world = World()
        world.propose()
        self.assertIn('run typecheck', world.ran)
        self.assertIn('run test', world.ran)
        self.assertIn('run build:docker', world.ran)
        self.assertNotIn('run build', world.ran)       # build migra la base de datos

    def test_manifests_are_computed_without_running_anything(self):
        calls = []
        world = World()
        real = world.run
        world.run = lambda folder, *args: (calls.append(args), real(folder, *args))[1]
        world.propose()
        update = next(a for a in calls if a[0] == 'update')
        self.assertIn('--package-lock-only', update)
        self.assertIn('--ignore-scripts', update)

    def test_nothing_new_opens_nothing(self):
        world = World(new={'kysely': '0.28.18', 'zod': '3.0.0'})
        self.assertEqual(world.propose()['estado'], 'nada')
        self.assertIsNone(world.published)

    def test_an_update_that_breaks_the_tests_is_not_proposed(self):
        world = World(broken=lambda folder, step: step == 'run test'
                      and '0.28.21' in (folder / 'package-lock.json').read_text()
                      and 'falla la prueba de ventas')
        event = world.propose()
        self.assertEqual(event['estado'], 'fallo')
        self.assertIn('falla la prueba de ventas', event['motivo'])
        self.assertIsNone(world.published)

    def test_what_already_failed_before_is_said_and_does_not_block(self):
        world = World(broken=lambda folder, step: step == 'run typecheck' and 'tipos mal')
        self.assertEqual(world.propose()['estado'], 'pr')
        self.assertIn('Ya fallaba antes: typecheck', world.body())

    def test_if_it_cannot_even_install_nothing_is_touched(self):
        world = World(broken=lambda folder, step: step == 'ci' and 'sin red')
        event = world.propose()
        self.assertEqual(event['estado'], 'fallo')
        self.assertNotIn('update', world.ran)

    def test_without_tests_the_pull_request_says_so(self):
        world = World(scripts={'build': 'vite build'})
        world.propose()
        self.assertIn('solo compila, sin probar', world.body())

    def test_an_open_proposal_is_not_duplicated(self):
        world = World(pulls=[{'head': {'ref': 'agente/dependencias-20261201'},
                              'html_url': 'https://github.com/yo/app/pull/3'}])
        event = world.propose()
        self.assertEqual((event['estado'], event['url']),
                         ('pendiente', 'https://github.com/yo/app/pull/3'))
        self.assertEqual(world.ran, [])

    def test_a_rehearsal_sends_nothing_to_github(self):
        world = World()
        event = world.propose(send=False)
        self.assertEqual(event['estado'], 'ensayo')
        self.assertIsNone(world.published)
        self.assertEqual([m for m, _, _ in world.sent if m != 'GET'], [])

    def test_a_local_package_keeps_its_original_entry(self):
        old = json.loads(lock({'a': '1.0.0'}, {'node_modules/s': {'version': '2', 'resolved':
                                                   'file:../opt/s.tgz', 'integrity': 'X'}}))
        new = json.loads(lock({'a': '1.0.1'}, {'node_modules/s': {'version': '2', 'resolved':
                                                   'file:../../opt/s.tgz', 'integrity': 'Y'}}))
        self.assertEqual(p.keep_local(old, new)['packages']['node_modules/s']['integrity'], 'X')


class AlreadyFailing(unittest.TestCase):
    """Que algo fallase antes no puede tapar lo que rompa la actualización."""

    def world(self, before, after):
        def broken(folder, step):
            updated = '0.28.21' in (folder / 'package-lock.json').read_text()
            return step == 'run test' and (after if updated else before)
        return World(broken=broken)

    def test_one_more_failing_test_stops_the_update(self):
        event = self.world('✖ fechas (1.2ms)', '✖ fechas (9.9ms)\n✖ ventas (3ms)').propose()
        self.assertEqual(event['estado'], 'fallo')
        self.assertIn('ventas', event['motivo'])

    def test_the_same_failures_as_before_let_it_through_and_are_said(self):
        world = self.world('✖ fechas (1.2ms)', '✖ fechas (9.9ms)')
        self.assertEqual(world.propose()['estado'], 'pr')
        self.assertIn('mismas pruebas que antes', world.body())
        self.assertIn('fechas', world.body())

    def test_the_tap_format_of_node_22_is_read_too(self):
        event = self.world('not ok 1 - fechas', 'not ok 1 - fechas\nnot ok 2 - ventas').propose()
        self.assertEqual(event['estado'], 'fallo')

    def test_a_crash_is_not_taken_for_the_old_failures(self):
        self.assertEqual(self.world('✖ fechas', 'SyntaxError').propose()['estado'], 'fallo')

    def test_a_test_that_fails_only_once_does_not_block(self):
        seen = []

        def broken(folder, step):
            if step == 'run test' and '0.28.21' in (folder / 'package-lock.json').read_text():
                seen.append(step)
                return len(seen) == 1 and '✖ puerto ocupado'
        self.assertEqual(World(broken=broken).propose()['estado'], 'pr')

    def test_the_body_says_what_passed_and_keeps_both_lists_apart(self):
        world = self.world('✖ 9. fechas', '✖ 9. fechas')
        world.propose()
        body = world.body()
        self.assertIn('Comprobado y pasa: typecheck, build:docker', body)
        self.assertIn('  - 9\\. fechas', body)          # «9.» no abre una lista numerada
        self.assertIn('\n\n**Cambios**\n', body)


def flaw(name, fix, severity='critical'):
    return {'severity': severity, 'fixAvailable':
            {'name': name, 'version': fix, 'isSemVerMajor': True} if fix else False}


class Security(unittest.TestCase):
    """Lo que la subida normal no arregla porque el límite no lo permite."""

    def test_a_flaw_behind_the_limit_is_fixed_keeping_the_style_of_the_limit(self):
        world = World(vulns={'kysely': flaw('kysely', '1.7.31')})
        event = world.propose()
        self.assertEqual(event['estado'], 'pr')
        self.assertIn('install kysely@^1.7.31', world.ran)
        self.assertIn('1.7.31', world.published['files']['package.json'])
        self.assertIn('✅ kysely', world.body())
        self.assertIn('salto de versión mayor', world.body())
        self.assertEqual(event['arreglados'], 'kysely')

    def test_a_fix_that_breaks_the_tests_is_left_out_and_the_rest_goes(self):
        def broken(folder, step):
            return step == 'run test' and '2.0.0' in (folder / 'package.json').read_text() \
                and '✖ ventas'
        world = World(broken=broken, vulns={'zod': flaw('zod', '2.0.0'),
                                            'kysely': flaw('kysely', '1.7.31')})
        event = world.propose()
        self.assertEqual(event['estado'], 'pr')
        self.assertIn('1.7.31', world.published['files']['package.json'])
        self.assertNotIn('2.0.0', world.published['files']['package.json'])
        self.assertIn('❌ zod', world.body())
        self.assertIn('zod', event['sin_arreglar'])

    def test_security_is_fixed_even_if_there_is_nothing_else_to_update(self):
        world = World(new={'kysely': '0.28.18', 'zod': '3.0.0'},
                      vulns={'zod': flaw('zod', '4.0.0')})
        self.assertEqual(world.propose()['estado'], 'pr')

    def test_warnings_around_the_audit_report_do_not_hide_it(self):
        report = json.dumps({'vulnerabilities': {'zod': 1}}, indent=2)
        for noise in ('npm warn config {algo} en desuso\n' + report,
                      report + '\nnpm notice hay una versión nueva de npm\n'):
            self.assertEqual(p.audit_report(noise), {'zod': 1})
        with self.assertRaises(RuntimeError):
            p.audit_report('npm error code ENOTFOUND')

    def test_a_second_proposal_the_same_day_uses_another_branch(self):
        # La rama de la anterior sigue en GitHub aunque el PR ya esté integrado.
        branches = []
        for hour in (0, 2):
            world = World()
            p.propose('yo/tienda', world, now=1797771000 + hour * 3600)
            branches.append(world.published['branch'])
        self.assertNotEqual(*branches)

    def test_when_the_only_fix_breaks_the_reason_is_kept(self):
        def broken(folder, step):
            return step == 'run test' and '2.0.0' in (folder / 'package.json').read_text() \
                and '✖ ventas ' + 'x' * 280
        world = World(new={'kysely': '0.28.18', 'zod': '3.0.0'}, broken=broken,
                      vulns={'zod': flaw('zod', '2.0.0')})
        event = world.propose()
        self.assertEqual(event['estado'], 'fallo')
        self.assertIn('zod 2.0.0: Al actualizar falla test: ventas', event['motivo'])

    def test_a_flaw_without_fix_is_said(self):
        world = World(vulns={'zod': flaw('zod', None)})
        event = world.propose()
        self.assertIn('Sin arreglo publicado: zod', world.body())
        self.assertIn('zod', event['sin_arreglar'])


def use(name, **inputs):
    return {'content': [{'type': 'tool_use', 'id': name, 'name': name, 'input': inputs}],
            'stop_reason': 'tool_use'}


class Model:
    def __init__(self, *replies):
        self.replies, self.asked = list(replies), []

    def __call__(self, messages, tools):
        self.asked.append((json.loads(json.dumps(messages)), tools))
        return self.replies.pop(0) if self.replies else {
            'content': [{'type': 'text', 'text': 'Cambios menores.'}]}


class Fixing(unittest.TestCase):
    def broken(self, folder, step):
        if step == 'run test' and '0.28.21' in (folder / 'package-lock.json').read_text() \
                and (folder / 'src/a.ts').read_text() != 'nuevo':
            return 'cambió la función'

    def test_the_model_fixes_the_code_and_the_pull_request_warns(self):
        model = Model(use('leer', ruta='src/a.ts'),
                      use('escribir', ruta='src/a.ts', contenido='nuevo'),
                      use('terminar', explicacion='He adaptado la llamada.'))
        world = World(broken=self.broken, model=model)
        self.assertEqual(world.propose()['estado'], 'pr')
        self.assertEqual(world.published['files']['src/a.ts'], 'nuevo')
        self.assertIn('La IA ha cambiado código', world.body())
        self.assertIn('src/a.ts', world.body())
        self.assertIn('viejo', json.dumps(model.asked[1][0]))     # leyó el fichero de verdad

    def test_a_fix_that_does_not_work_is_not_proposed(self):
        model = Model(use('escribir', ruta='src/a.ts', contenido='otra cosa'),
                      use('terminar', explicacion='Creo que ya está.'))
        world = World(broken=self.broken, model=model)
        self.assertEqual(world.propose()['estado'], 'fallo')

    def test_it_stops_if_the_model_never_finishes(self):
        model = Model(*[use('listar')] * 100)
        World(broken=self.broken, model=model).propose()
        self.assertLessEqual(len(model.asked), p.TURNS)
        self.assertGreaterEqual(p.TURNS, 40)

    def test_a_model_that_does_not_answer_is_noted(self):
        def down(messages, tools):
            raise RuntimeError('sin respuesta')
        event = World(broken=self.broken, model=down).propose()
        self.assertEqual(event['estado'], 'fallo')
        self.assertIn('sin respuesta', event['motivo'])

    def test_the_explanation_is_told_what_was_checked_and_carries_no_tool_calls(self):
        model = Model({'content': [{'type': 'text', 'text':
                       'Riesgo bajo.\n\n<invoke name="terminar">\n<parameter name="x">y'}]})
        world = World(model=model)
        world.propose()
        self.assertIn('Riesgo bajo.', world.body())
        self.assertNotIn('<invoke', world.body())
        self.assertNotIn('parameter', world.body())
        self.assertIn('pasa las pruebas', model.asked[0][0][0]['content'])

    def library(self, folder, step):
        target = folder / 'node_modules/kit/index.d.ts'
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text('export declare function oauthNuevo(): void\n', encoding='utf-8')
        return self.broken(folder, step)

    def answers(self, model):
        return [r['content'] for m in model.asked[-1][0] if m['role'] == 'user'
                and isinstance(m['content'], list) for r in m['content']]

    def test_the_model_can_search_and_read_the_new_library(self):
        model = Model(use('buscar', texto='oauthnuevo', carpeta='node_modules/kit'),
                      use('leer', ruta='node_modules/kit/index.d.ts'),
                      use('terminar', explicacion='visto'))
        World(broken=self.library, model=model).propose()
        found, content = self.answers(model)[:2]
        self.assertIn('node_modules/kit/index.d.ts:1: export declare function oauthNuevo', found)
        self.assertIn('oauthNuevo', content)

    def test_the_model_checks_its_change_before_finishing(self):
        model = Model(use('comprobar'),
                      use('escribir', ruta='src/a.ts', contenido='nuevo'),
                      use('comprobar'),
                      use('terminar', explicacion='Adaptado.'))
        world = World(broken=self.broken, model=model)
        self.assertEqual(world.propose()['estado'], 'pr')
        before, _, after = self.answers(model)[:3]
        self.assertIn('cambió la función', before)
        self.assertIn('Todo pasa', after)

    def test_the_model_is_told_what_was_upgraded(self):
        model = Model()
        World(broken=self.broken, model=model).propose()
        self.assertIn('npm update', model.asked[0][0][0]['content'])

    def test_a_change_that_touches_the_login_says_so(self):
        world = World(vulns={'kit-auth': flaw('kit-auth', '2.0.0')})
        world.declared = {'kit-auth': '^1.0.0'}
        world.propose()
        self.assertIn('inicio de sesión', world.body())
        plain = World()
        plain.propose()
        self.assertNotIn('inicio de sesión', plain.body())

    def test_the_instructions_to_use_tools_go_only_with_tools(self):
        self.assertNotIn('system', p.request_body([], []))
        self.assertIn('terminar', p.request_body([], p.TOOLS)['system'])


class Limits(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)

    def test_reading_never_leaves_the_project(self):
        (self.folder / 'node_modules/a').mkdir(parents=True)
        (self.folder / 'node_modules/a/index.js').write_text('x', encoding='utf-8')
        self.assertTrue(p.readable(self.folder, 'node_modules/a/index.js'))
        self.assertTrue(p.readable(self.folder, 'node_modules/a/package.json'))
        for path in ('../fuera.ts', '/etc/passwd', 'C:/x.ts', '.env', 'node_modules/a/.npmrc',
                     'node_modules/../../x.js', 'clave.pem', ''):
            self.assertFalse(p.readable(self.folder, path), path)
        self.assertEqual(p.search(self.folder, 'x', '..'), 'No permitido o no existe.')

    def test_the_model_only_touches_source_code(self):
        for path in ('src/a.ts', 'scripts/b.mjs', 'src/c.tsx'):
            self.assertTrue(p.allowed(self.folder, path), path)
        for path in ('../fuera.ts', '/etc/passwd', 'C:/x.ts', '.env', '.github/workflows/x.yml',
                     'src/.oculto.ts', 'node_modules/a/index.js', 'package.json',
                     'package-lock.json', 'secretos.json', 'clave.pem', 'Dockerfile',
                     'src/../../x.ts'):
            self.assertFalse(p.allowed(self.folder, path), path)

    def test_the_build_gets_no_tokens_or_keys(self):
        env = p.clean_env('/tmp/casa')
        self.assertEqual(env['HOME'], '/tmp/casa')
        self.assertEqual([k for k in env if 'TOKEN' in k or 'KEY' in k or 'GIT_CONFIG' in k], [])

    def test_only_agent_branches_are_ever_pushed(self):
        with self.assertRaises(ValueError):
            p.push_command('main')
        self.assertEqual(p.push_command('agente/x')[-1], 'agente/x:refs/heads/agente/x')


class LocalPackages(unittest.TestCase):
    """Reservas: libsignal no está en npm; su Dockerfile lo empaqueta en /opt/vendor."""

    lock = {'packages': {
        'node_modules/libsignal': {'version': '6.0.0', 'integrity': 'sha512-x',
                                   'resolved': 'file:../../opt/vendor/libsignal.tgz'},
        'node_modules/zod': {'version': '3.0.0', 'integrity': 'sha512-z',
                             'resolved': 'https://registry/zod.tgz'}}}

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        (self.folder / 'package.json').write_text('{}', encoding='utf-8')
        (self.folder / 'package-lock.json').write_text(json.dumps(self.lock), encoding='utf-8')

    def test_the_rebuilt_package_does_not_fail_the_check(self):
        p.verify(World(), self.folder)
        packages = json.loads((self.folder / 'package-lock.json').read_text())['packages']
        self.assertNotIn('integrity', packages['node_modules/libsignal'])
        self.assertIn('integrity', packages['node_modules/zod'])

    def test_it_is_packaged_only_when_missing(self):
        self.assertEqual(p.missing_vendor(self.folder, self.folder / 'vendor'), ['libsignal.tgz'])
        (self.folder / 'vendor').mkdir()
        (self.folder / 'vendor/libsignal.tgz').write_text('x')
        self.assertEqual(p.missing_vendor(self.folder, self.folder / 'vendor'), [])
        self.assertIn('WhiskeySockets/libsignal-node', p.VENDOR['libsignal.tgz'])


class Majors(unittest.TestCase):
    """Los saltos mayores van aparte, cuando lo seguro ya no tiene nada que proponer."""

    def world(self, **options):
        world = World(new={'kysely': '0.28.18', 'zod': '3.0.0'}, **options)
        world.outdated = {'zod': {'latest': '4.0.0'}, 'kysely': {'latest': '0.28.18'}}
        return world

    def test_a_major_jump_gets_its_own_pull_request(self):
        world = self.world()
        event = world.propose()
        self.assertEqual(event['estado'], 'pr')
        self.assertIn('install zod@^4.0.0', world.ran)
        self.assertTrue(world.published['branch'].startswith('agente/mayores-'))
        self.assertIn('salto de versión mayor', world.body())

    def test_it_waits_while_the_safe_update_has_something(self):
        world = World()
        world.outdated = {'zod': {'latest': '4.0.0'}}
        world.propose()
        self.assertTrue(world.published['branch'].startswith('agente/dependencias-'))
        self.assertNotIn('install zod@^4.0.0', world.ran)

    def test_a_jump_that_fails_is_not_retried_until_there_is_a_new_version(self):
        def broken(folder, step):
            return step == 'run test' and '4.0.0' in (folder / 'package.json').read_text() \
                and '✖ ventas'
        failed = {}
        first = self.world(broken=broken)
        event = p.propose('yo/app', first, now=NOW, failed=failed)
        self.assertEqual(event['estado'], 'fallo')
        self.assertEqual(failed, {'zod': '4.0.0'})
        second = self.world(broken=broken)
        self.assertEqual(p.propose('yo/app', second, now=NOW, failed=failed)['estado'], 'nada')
        self.assertNotIn('install zod@^4.0.0', second.ran)


class PeerWorld(World):
    """«kysely» declara que necesita a «zod»: por separado, npm no deja subir ninguno."""

    def __init__(self, together=True, **options):
        super().__init__(new={'kysely': '0.28.18', 'zod': '3.0.0'}, **options)
        self.together = together
        self.outdated = {'zod': {'latest': '4.0.0'}, 'kysely': {'latest': '1.0.0'}}

    def clone(self, repo, target):
        super().clone(repo, target)
        path = Path(target, 'package-lock.json')
        data = json.loads(path.read_text(encoding='utf-8'))
        data['packages']['node_modules/kysely']['peerDependencies'] = {'zod': '^3'}
        path.write_text(json.dumps(data), encoding='utf-8')

    def run(self, folder, *args):
        if args[0] != 'install':
            return super().run(folder, *args)
        specs = [a for a in args[1:] if not a.startswith('--')]
        self.ran.append('install ' + ' '.join(specs))
        if len(specs) == 1 or not self.together:
            return 1, 'npm error ERESOLVE unable to resolve dependency tree'
        manifest, locked = Path(folder) / 'package.json', Path(folder) / 'package-lock.json'
        data, packages = json.loads(manifest.read_text()), json.loads(locked.read_text())
        for spec in specs:
            name, _, version = spec.rpartition('@')
            data['dependencies'][name] = version
            packages['packages'].setdefault('node_modules/' + name, {})['version'] = version[1:]
        manifest.write_text(json.dumps(data), encoding='utf-8')
        locked.write_text(json.dumps(packages), encoding='utf-8')
        return 0, ''


class Peers(unittest.TestCase):
    """Dependencias ligadas (vite y su plugin): solo suben a la vez."""

    def test_linked_packages_are_raised_together(self):
        world = PeerWorld()
        event = world.propose()
        self.assertEqual(event['estado'], 'pr')
        self.assertIn('install kysely@^1.0.0 zod@^4.0.0', world.ran)
        self.assertIn('kysely 0.28.18 → 1.0.0', world.body())
        self.assertIn('zod 3.0.0 → 4.0.0', world.body())
        self.assertNotIn('❌', world.body())

    def test_if_not_even_together_each_is_reported_and_the_pair_tried_once(self):
        world = PeerWorld(together=False)
        failed = {}
        event = p.propose('yo/app', world, now=NOW, failed=failed)
        self.assertEqual(event['estado'], 'fallo')
        self.assertEqual(failed, {'kysely': '1.0.0', 'zod': '4.0.0'})
        self.assertEqual(world.ran.count('install kysely@^1.0.0 zod@^4.0.0'), 1)


PINS = {'flask/json': {'info': {'version': '3.1.0'},
                       'releases': {'2.0.0': [{}], '2.3.0': [{}], '3.1.0': [{}]}},
        'flask/2.0.0/json': {'vulnerabilities': [{'fixed_in': ['2.3.0']}]}}


class FreshPython(unittest.TestCase):
    def found(self, flaws=()):
        when = time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(time.time() - 86400))
        answers = {'flask/json': {'info': {'version': '2.3.1'}, 'releases': {
            '2.0.0': [{}], '2.3.0': [{'upload_time': '2020-01-01T00:00:00'}], '2.3.1': [{'upload_time': when}]}},
            'flask/2.0.0/json': {'vulnerabilities': list(flaws)}}
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, 'requirements.txt').write_text('flask==2.0.0\n', encoding='utf-8')
            return p.agente.review_python(Path(folder), answers.__getitem__, lambda ident: {})[0]['compatible']

    def test_what_was_published_yesterday_waits(self):
        self.assertEqual(self.found(), '2.3.0')

    def test_unless_there_is_a_flaw_to_fix(self):
        self.assertEqual(self.found([{'id': 'x', 'fixed_in': ['2.3.1']}]), '2.3.1')


class PyWorld(World):
    def __init__(self, requirements='flask==2.0.0\n', bad=(), model=None):
        super().__init__(model=model)
        self.requirements, self.bad, self.checked = requirements, bad, []
        self.pypi = PINS.__getitem__

    def clone(self, repo, target):
        Path(target, 'requirements.txt').write_text(self.requirements, encoding='utf-8')
        Path(target, 'app.py').write_text('viejo', encoding='utf-8')

    def pycheck(self, folder):
        text = (Path(folder) / 'requirements.txt').read_text()
        self.checked.append(text)
        broken = [v for v in self.bad if v in text
                  and (Path(folder) / 'app.py').read_text() != 'nuevo']
        return {'import': 'ImportError: ' + broken[0]} if broken else {}


class Python(unittest.TestCase):
    def test_pinned_versions_are_raised_without_jumping(self):
        world = PyWorld()
        event = world.propose()
        self.assertEqual((event['estado'], event['arreglados']), ('pr', 'flask'))
        self.assertEqual(world.published['files']['requirements.txt'], 'flask==2.3.0\n')
        self.assertIn('flask 2.0.0 → 2.3.0', world.body())

    def test_what_breaks_is_not_proposed_and_the_reason_is_kept(self):
        world = PyWorld(bad=('flask==2.3.0', 'flask==3.1.0'))
        event = world.propose()
        self.assertEqual(event['estado'], 'fallo')
        self.assertIn('ImportError', event['motivo'])
        self.assertIsNone(world.published)

    def test_the_model_can_fix_the_python_code(self):
        model = Model(use('escribir', ruta='app.py', contenido='nuevo'), use('comprobar'),
                      use('terminar', explicacion='Adaptado.'))
        world = PyWorld(bad=('flask==2.3.0',), model=model)
        self.assertEqual(world.propose()['estado'], 'pr')
        self.assertEqual(world.published['files']['app.py'], 'nuevo')

    def test_the_major_jump_of_a_python_project_goes_apart(self):
        world = PyWorld(requirements='flask==2.3.0\n')
        PINS['flask/2.3.0/json'] = {'vulnerabilities': []}
        event = world.propose()
        self.assertEqual(event['estado'], 'pr')
        self.assertEqual(world.published['files']['requirements.txt'], 'flask==3.1.0\n')
        self.assertTrue(world.published['branch'].startswith('agente/mayores-'))


class ImpactWorld(PyWorld):
    """Un paquete abandonado con un fallo, usado en app.py."""

    CODE = 'import os\nimport PyPDF2\n'

    def __init__(self, *replies, code=CODE):
        super().__init__(requirements='PyPDF2==3.0.1\n', model=Model(*replies))
        self.code = code
        self.pypi = {'PyPDF2/json': {'info': {'version': '3.0.1'}, 'releases': {}},
                     'PyPDF2/3.0.1/json': {'vulnerabilities': [
                         {'id': 'x-1', 'fixed_in': ['3.9.0'],
                          'details': 'Bucle sin fin al leer un PDF preparado.'}]}}.__getitem__
        self.osv = lambda ident: {}

    def clone(self, repo, target):
        super().clone(repo, target)
        Path(target, 'app.py').write_text(self.code, encoding='utf-8')

    def assess(self, cache, left=()):
        return p.assess('yo/app', self, now=NOW, left=set(left), cache=cache)


def verdict(result='te afecta', file='app.py', line='2'):
    return use('veredicto', resultado=result, fichero=file, linea=line, razon='Lee PDF ajenos.')


class Impact(unittest.TestCase):
    """«¿Me afecta?»: la IA solo lee, y lo que cita se comprueba."""

    def test_a_verdict_with_a_real_line_is_kept(self):
        [event] = ImpactWorld(verdict()).assess({})
        self.assertEqual((event['tipo'], event['nombre'], event['resultado'], event['donde']),
                         ('afecta', 'PyPDF2', 'te afecta', 'app.py:2'))
        self.assertEqual(event['severidad'], 'alta')

    def test_a_line_that_does_not_use_the_package_is_not_believed(self):
        for reply in (verdict(line='1'), verdict(line='99'), verdict(file='no.py'),
                      verdict('no lo parece', file='', line='')):
            [event] = ImpactWorld(reply).assess({})
            self.assertEqual((event['resultado'], event['donde']), ('no se puede saber', ''))

    def test_a_wrong_citation_is_corrected_once_and_then_accepted(self):
        world = ImpactWorld(verdict(line='1'), verdict(line='2'))
        [event] = world.assess({})
        self.assertEqual((event['resultado'], event['donde']), ('te afecta', 'app.py:2'))
        self.assertIn('no nombra', json.dumps(world.model.asked[1][0], ensure_ascii=False))

    def test_it_does_not_insist_forever_on_a_wrong_citation(self):
        world = ImpactWorld(*[verdict(line='1')] * 5)
        [event] = world.assess({})
        self.assertEqual(event['resultado'], 'no se puede saber')
        self.assertLessEqual(len(world.model.asked), 3)

    def test_the_model_cannot_write_and_gets_the_advisory_as_data(self):
        world = ImpactWorld(use('escribir', ruta='app.py', contenido='x'), verdict())
        world.assess({})
        messages, tools = world.model.asked[0]
        self.assertEqual({t['name'] for t in tools}, {'listar', 'buscar', 'leer', 'veredicto'})
        self.assertIn('Bucle sin fin', messages[0]['content'])
        self.assertIn('No permitido', json.dumps(world.model.asked[1][0]))
        self.assertIn('datos', p.request_body([], tools)['system'])

    def test_it_is_not_asked_again_while_the_cited_file_does_not_change(self):
        cache = {}
        ImpactWorld(verdict()).assess(cache)
        again = ImpactWorld(verdict('no lo parece'))
        self.assertEqual(again.assess(cache)[0]['resultado'], 'te afecta')
        self.assertEqual(again.model.asked, [])
        changed = ImpactWorld(verdict('no lo parece'), code='import os\nimport PyPDF2  # ya\n')
        self.assertEqual(changed.assess(cache)[0]['resultado'], 'no lo parece')

    def test_without_an_ai_nothing_is_said(self):
        world = ImpactWorld()
        world.model = None
        self.assertEqual(world.assess({}), [])


class SwapWorld(ImpactWorld):
    def __init__(self, bad=(), requirements='PyPDF2==3.0.1\nflask==2.0.0\n'):
        super().__init__(code='import PyPDF2\n\nlector = PyPDF2.PdfReader\n')
        self.requirements, self.bad, self.model = requirements, bad, None
        old = self.pypi
        extra = {'pypdf/json': {'info': {'version': '7.0'}, 'releases': {}},
                 'flask/json': {'info': {'version': '2.0.0'}, 'releases': {}},
                 'flask/2.0.0/json': {}}
        self.pypi = lambda path: extra[path] if path in extra else old(path)


class Swap(unittest.TestCase):
    """Un paquete abandonado se cambia por su sucesor, nunca por otro."""

    def test_the_requirement_and_the_imports_move_to_the_successor(self):
        world = SwapWorld()
        event = world.propose()
        self.assertEqual(event['estado'], 'pr')
        files = world.published['files']
        self.assertEqual(files['requirements.txt'], 'pypdf==7.0\nflask==2.0.0\n')
        self.assertEqual(files['app.py'], 'import pypdf\n\nlector = pypdf.PdfReader\n')
        self.assertTrue(world.published['branch'].startswith('agente/paquete-'))
        self.assertIn('Cambio de paquete', world.body())
        self.assertIn('PyPDF2 3.0.1 → pypdf 7.0', world.body())
        self.assertIn('app.py', world.body())

    def test_if_it_does_not_start_nothing_is_proposed_and_it_is_remembered(self):
        world = SwapWorld(bad=('pypdf==',))
        failed = {}
        event = p.propose('yo/app', world, now=NOW, failed=failed)
        self.assertEqual(event['estado'], 'fallo')
        self.assertEqual(failed, {'PyPDF2': '7.0'})
        self.assertIsNone(world.published)

    def test_an_import_that_cannot_be_rewritten_stops_the_swap(self):
        world = SwapWorld()
        world.code = 'import os, PyPDF2\n'
        self.assertEqual(world.propose()['estado'], 'fallo')
        self.assertIsNone(world.published)


class Refused(unittest.TestCase):
    """Un «400 Bad Request» sin el motivo no se puede corregir."""

    def test_the_reason_the_model_gives_is_kept(self):
        import io as streams
        import urllib.error
        from unittest import mock

        def refuse(request, timeout):
            raise urllib.error.HTTPError(request.full_url, 400, 'Bad Request', {},
                                         streams.BytesIO(b'{"error": "prompt is too long"}'))
        real = p.Real('', {'url': 'http://ia', 'key': 'k', 'model': 'm'})
        with mock.patch('urllib.request.urlopen', refuse):
            with self.assertRaises(RuntimeError) as raised:
                real.model([{'role': 'user', 'content': 'hola'}], [])
        self.assertIn('400', str(raised.exception))
        self.assertIn('prompt is too long', str(raised.exception))

    def test_empty_text_is_never_sent_back(self):
        sent = []
        replies = [{'content': [{'type': 'text', 'text': ''},
                                {'type': 'tool_use', 'id': '1', 'name': 'listar', 'input': {}}]},
                   {'content': [{'type': 'text', 'text': 'listo'}]}]

        class Fake:
            def model(self, messages, tools):
                sent.append(json.loads(json.dumps(messages)))
                return replies[len(sent) - 1]
        with tempfile.TemporaryDirectory() as folder:
            p.fix(Fake(), Path(folder), {'build': 'x'})
        self.assertEqual([b['type'] for b in sent[1][1]['content']], ['tool_use'])


class Remedy(unittest.TestCase):
    DIAGNOSIS = 'Causa probable: la conexión a MySQL.\nArreglo en código: sí'

    def test_it_reads_whether_the_cause_is_in_the_code(self):
        self.assertTrue(p.fixable('Causa: X\nArreglo en código: sí'))
        self.assertTrue(p.fixable('Causa: X\narreglo en codigo: Sí.'))
        self.assertFalse(p.fixable('Causa: X\nArreglo en código: no'))
        self.assertFalse(p.fixable('Causa: arreglo en código: sí, quizá'))
        self.assertFalse(p.fixable('Causa: X'))

    def test_the_diagnosis_asks_for_that_line(self):
        self.assertIn('Arreglo en código', p.DIAGNOSIS)

    def test_a_pull_request_with_the_diagnosis_and_the_change(self):
        model = Model(use('escribir', ruta='src/a.ts', contenido='nuevo'),
                      use('terminar', explicacion='He añadido la opción.'))
        world = World(model=model)
        event = p.remedy('yo/app', self.DIAGNOSIS, world, now=NOW)
        self.assertEqual((event['estado'], event['url']), ('pr', 'https://github.com/yo/app/pull/7'))
        self.assertTrue(world.published['branch'].startswith('agente/arreglo-'))
        self.assertEqual(world.published['files'], {'src/a.ts': 'nuevo'})
        body = world.body()
        for text in ('conexión a MySQL', 'He añadido la opción.', 'No se integra solo'):
            self.assertIn(text, body)
        self.assertIn('conexión a MySQL', model.asked[0][0][0]['content'])

    def test_nothing_changed_nothing_proposed(self):
        world = World(model=Model(use('terminar', explicacion='No está en el código.')))
        event = p.remedy('yo/app', self.DIAGNOSIS, world, now=NOW)
        self.assertEqual(event['estado'], 'nada')
        self.assertIn('No está en el código', event['motivo'])
        self.assertIsNone(world.published)

    def test_a_change_that_breaks_the_checks_is_not_proposed(self):
        def broken(folder, step):
            if step == 'run test' and (folder / 'src/a.ts').read_text() == 'nuevo':
                return 'falla algo'
        model = Model(use('escribir', ruta='src/a.ts', contenido='nuevo'),
                      use('terminar', explicacion='Listo.'))
        world = World(model=model, broken=broken)
        event = p.remedy('yo/app', self.DIAGNOSIS, world, now=NOW)
        self.assertEqual(event['estado'], 'fallo')
        self.assertIsNone(world.published)

    def test_an_open_proposal_is_not_duplicated(self):
        model = Model()
        world = World(model=model, pulls=[{'head': {'ref': 'agente/dependencias-1'},
                                           'html_url': 'https://github.com/yo/app/pull/3'}])
        event = p.remedy('yo/app', self.DIAGNOSIS, world, now=NOW)
        self.assertEqual((event['estado'], event['url']),
                         ('pendiente', 'https://github.com/yo/app/pull/3'))
        self.assertEqual(model.asked, [])

    def test_a_project_without_a_known_technology_proposes_nothing_if_nothing_changes(self):
        world = World(model=Model())
        world.clone = lambda repo, target: Path(target).mkdir(parents=True, exist_ok=True)
        self.assertEqual(p.remedy('yo/app', self.DIAGNOSIS, world, now=NOW)['estado'], 'nada')


class Anything(World):
    """Un repositorio de cualquier tecnología: marcadores y código, y comandos de mentira."""

    def __init__(self, files, model=None, broken=None, pycheck=None):
        super().__init__(model=model)
        self.files, self.commands, self.broken_by = files, [], broken
        self.checks = pycheck or (lambda folder: {})

    def clone(self, repo, target):
        for name, text in self.files.items():
            path = Path(target) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding='utf-8')

    def execute(self, folder, command):
        self.commands.append(' '.join(command))
        failure = self.broken_by and self.broken_by(Path(folder))
        return (1, failure) if failure else (0, '')

    def pycheck(self, folder):
        self.commands.append('pycheck')
        return self.checks(Path(folder))


def with_tools(*present):
    return mock.patch.object(p.shutil, 'which', lambda tool: '/bin/' + tool if
                             not present or tool in present else None)


class Technologies(unittest.TestCase):
    DIAGNOSIS = 'Causa: X\nArreglo en código: sí'

    def steps(self, *files, present=()):
        with tempfile.TemporaryDirectory() as folder:
            for name in files:
                Path(folder, name).parent.mkdir(parents=True, exist_ok=True)
                Path(folder, name).write_text('x', encoding='utf-8')
            with with_tools(*present):
                found = p.steps_for(Path(folder))
        return found and (found[0], [' '.join(c) for _, c in found[1]])

    def test_java_tools_keep_their_caches_in_the_disposable_home(self):
        env = p.clean_env('/tmp/casa')
        self.assertIn('-Duser.home=/tmp/casa', env['MAVEN_OPTS'])
        self.assertRegex(env['GRADLE_USER_HOME'], r'casa.\.gradle$')

    def test_every_technology_is_recognised_by_its_marker(self):
        expected = {'go.mod': ('Go', 'go build ./...'), 'pom.xml': ('Java', 'mvn -q -B test'),
                    'gradlew': ('Java', 'sh ./gradlew -q test'),
                    'composer.json': ('PHP', 'composer install'),
                    'Gemfile': ('Ruby', 'bundle install'), 'Cargo.toml': ('Rust', 'cargo build')}
        for marker, (tech, first) in expected.items():
            found = self.steps(marker)
            self.assertEqual(found[0], tech, marker)
            self.assertTrue(found[1][0].startswith(first), (marker, found))

    def test_go_and_rust_also_run_the_tests(self):
        self.assertIn('go test ./...', self.steps('go.mod')[1])
        self.assertIn('cargo test', self.steps('Cargo.toml')[1])

    def test_php_and_ruby_also_check_the_syntax(self):
        self.assertTrue(any('php -l' in c for c in self.steps('composer.json')[1]))
        self.assertTrue(any('ruby -c' in c for c in self.steps('Gemfile')[1]))

    def test_a_missing_tool_means_nothing_can_be_checked(self):
        self.assertEqual(self.steps('go.mod', present=('cargo',)), ('Go', []))

    def test_an_unknown_technology_is_not_recognised(self):
        self.assertIsNone(self.steps('Program.cs', 'App.csproj'))

    def test_code_of_all_of_them_can_be_written_but_not_their_manifests(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ('main.go', 'a.py', 'A.java', 'a.php', 'a.rb', 'a.rs', 'go.mod',
                         'requirements.txt', 'pom.xml', 'Cargo.toml', 'composer.json'):
                Path(folder, name).write_text('x', encoding='utf-8')
            for name in ('main.go', 'a.py', 'A.java', 'a.php', 'a.rb', 'a.rs'):
                self.assertTrue(p.allowed(folder, name), name)
            for name in ('go.mod', 'requirements.txt', 'pom.xml', 'Cargo.toml', 'composer.json'):
                self.assertFalse(p.allowed(folder, name), name)

    def remedy(self, world):
        with with_tools():
            return p.remedy('yo/app', self.DIAGNOSIS, world, now=NOW)

    def test_a_go_project_gets_its_pull_request_after_building_and_testing(self):
        model = Model(use('escribir', ruta='main.go', contenido='nuevo'),
                      use('terminar', explicacion='Arreglado.'))
        world = Anything({'go.mod': 'module x', 'main.go': 'viejo'}, model)
        event = self.remedy(world)
        self.assertEqual(event['estado'], 'pr')
        self.assertEqual(world.published['files'], {'main.go': 'nuevo'})
        self.assertTrue(any(c.startswith('go test') for c in world.commands))
        post = next(b for m, path, b in world.sent if m == 'POST')
        self.assertFalse(post.get('draft'))

    def test_a_change_that_breaks_the_build_is_not_proposed_in_any_language(self):
        for files, name in (({'go.mod': 'm', 'main.go': 'viejo'}, 'main.go'),
                            ({'Cargo.toml': 'm', 'src/main.rs': 'viejo'}, 'src/main.rs'),
                            ({'pom.xml': 'm', 'A.java': 'viejo'}, 'A.java')):
            model = Model(use('escribir', ruta=name, contenido='nuevo'),
                          use('terminar', explicacion='Listo.'))
            world = Anything(files, model,
                             broken=lambda folder: 'no compila' if any(
                                 f.read_text() == 'nuevo' for f in folder.rglob('*')
                                 if f.is_file()) else None)
            self.assertEqual(self.remedy(world)['estado'], 'fallo', name)
            self.assertIsNone(world.published)

    def test_a_python_project_is_fixed_and_checked_in_a_clean_copy(self):
        model = Model(use('escribir', ruta='app.py', contenido='nuevo'),
                      use('terminar', explicacion='Arreglado.'))
        world = Anything({'requirements.txt': 'flask==3.0.0\n', 'app.py': 'viejo'}, model)
        event = self.remedy(world)
        self.assertEqual(event['estado'], 'pr')
        self.assertEqual(world.published['files'], {'app.py': 'nuevo'})
        self.assertIn('pycheck', world.commands)

    def test_a_python_change_that_breaks_the_import_is_not_proposed(self):
        model = Model(use('escribir', ruta='app.py', contenido='nuevo'),
                      use('terminar', explicacion='Listo.'))
        world = Anything({'requirements.txt': 'flask==3.0.0\n', 'app.py': 'viejo'}, model,
                         pycheck=lambda folder: {'import': 'SyntaxError'}
                         if (folder / 'app.py').read_text() == 'nuevo' else {})
        self.assertEqual(self.remedy(world)['estado'], 'fallo')
        self.assertIsNone(world.published)

    def test_what_cannot_be_checked_is_proposed_as_a_draft_and_says_so(self):
        model = Model(use('escribir', ruta='Program.cs', contenido='nuevo'),
                      use('terminar', explicacion='Arreglado.'))
        world = Anything({'App.csproj': 'x', 'Program.cs': 'viejo'}, model)
        event = self.remedy(world)
        self.assertEqual((event['estado'], event['borrador']), ('pr', True))
        post = next(b for m, path, b in world.sent if m == 'POST')
        self.assertTrue(post['draft'])
        self.assertIn('No se ha podido comprobar', post['body'])

    def test_without_the_tool_it_is_a_draft_too(self):
        model = Model(use('escribir', ruta='main.go', contenido='nuevo'),
                      use('terminar', explicacion='Arreglado.'))
        world = Anything({'go.mod': 'module x', 'main.go': 'viejo'}, model)
        with with_tools('cargo'):
            event = p.remedy('yo/app', self.DIAGNOSIS, world, now=NOW)
        self.assertTrue(event['borrador'])


class Languages(unittest.TestCase):
    def test_it_installs_the_compilers_when_there_is_room(self):
        ran = []
        p.install_languages(run=lambda command, **kw: ran.append(command),
                            disk=lambda path: mock.Mock(free=20 * 1024 ** 3))
        installed = ' '.join(ran[-1])
        self.assertEqual(ran[0][:2], ['apt-get', 'update'])
        for package in ('golang-go', 'default-jdk-headless', 'maven', 'php-cli', 'composer',
                        'ruby-full', 'cargo'):
            self.assertIn(package, installed)

    def test_only_what_is_asked_for(self):
        ran = []
        p.install_languages(['Ruby'], run=lambda command, **kw: ran.append(command),
                            disk=lambda path: mock.Mock(free=20 * 1024 ** 3))
        self.assertIn('ruby-full', ran[-1])
        self.assertNotIn('golang-go', ran[-1])

    def test_a_missing_language_is_installed_when_a_repository_needs_it(self):
        asked, tools = [], {'npm'}

        def install(names):
            asked.extend(names)
            tools.add('go')
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(p.shutil, 'which', lambda name: name in tools or None):
            Path(folder, 'go.mod').write_text('module x', encoding='utf-8')
            self.assertEqual(p.steps_for(Path(folder)), ('Go', []))
            tech, steps = p.steps_for(Path(folder), install)
        self.assertEqual((tech, asked), ('Go', ['Go']))
        self.assertTrue(steps)

    def test_if_it_cannot_be_installed_it_goes_on_without_checking(self):
        def install(names):
            raise p.subprocess.CalledProcessError(100, 'apt-get')
        with tempfile.TemporaryDirectory() as folder, with_tools('npm'):
            Path(folder, 'go.mod').write_text('module x', encoding='utf-8')
            self.assertEqual(p.steps_for(Path(folder), install), ('Go', []))

    def used(self, repos):
        def clone(repo, target):
            if repos[repo] is None:
                raise RuntimeError('GitHub no contesta')
            for name in repos[repo]:
                path = Path(target, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('x', encoding='utf-8')
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder, 'tecnologias.json')
            p.note_technologies(list(repos), mock.Mock(clone=clone), target)
            return json.loads(target.read_text(encoding='utf-8')) if target.exists() else None

    def test_it_writes_down_what_the_repositories_use(self):
        self.assertEqual(self.used({'yo/a': ['package.json', 'node_modules/x/go.mod'],
                                    'yo/b': ['servicios/api/composer.json', 'tool/Cargo.toml']}), ['php', 'rust'])
        self.assertEqual(self.used({'yo/a': ['package.json']}), [])

    def test_if_one_could_not_be_read_nothing_is_written(self):
        self.assertIsNone(self.used({'yo/a': ['package.json'], 'yo/b': None}))
        self.assertIsNone(self.used({}))

    def test_it_does_not_install_without_room(self):
        ran = []
        with self.assertRaises(RuntimeError):
            p.install_languages(run=lambda command, **kw: ran.append(command),
                                disk=lambda path: mock.Mock(free=1024 ** 3))
        self.assertEqual(ran, [])


class Installing(unittest.TestCase):
    def test_no_model_is_named_so_omniroute_uses_its_own(self):
        self.assertNotIn('model', p.request_body([], []))
        source = Path(p.__file__).read_text(encoding='utf-8')
        self.assertIn('ia=dict(url=url)', source)
        self.assertNotIn('/v1/models', source)

    def test_it_proposes_every_day_at_night(self):
        units = p.units('/opt/agente/propuesta.py')
        self.assertIn('propuesta.py proponer', units['agente-propuestas.service'])
        self.assertIn('01:00', units['agente-propuestas.timer'])


if __name__ == '__main__':
    unittest.main()
