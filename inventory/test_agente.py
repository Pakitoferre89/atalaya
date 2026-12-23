"""Pruebas de agente.py con git y npm simulados."""
import importlib.util
import json
import tempfile
import shutil
import unittest
from pathlib import Path
from unittest import mock

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('agente', root / 'agente.py')
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)

NOW = 1797715200


def project(folder, deps, locked=None, lock=True):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / 'package.json').write_text(json.dumps({'dependencies': deps}), encoding='utf-8')
    if lock:
        packages = {'node_modules/' + name: {'version': version}
                    for name, version in (locked or {}).items()}
        (folder / 'package-lock.json').write_text(json.dumps({'packages': packages}),
                                                  encoding='utf-8')


class Npm:
    def __init__(self, outdated=None, audit=None):
        self.outdated = outdated or {}
        self.audit = {'vulnerabilities': audit or {}}
        self.calls = []

    def __call__(self, folder, *args):
        self.calls.append(args)
        return json.dumps(self.outdated if args[0] == 'outdated' else self.audit)


class Base(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)


class Finding(Base):
    def test_only_folders_with_dependencies_and_lockfile(self):
        project(self.folder / 'back/src', {'express': '^4'})
        project(self.folder / 'front', {})
        project(self.folder / 'sin-lock', {'a': '1'}, lock=False)
        project(self.folder / 'back/src/node_modules/express', {'b': '1'})
        self.assertEqual([p.relative_to(self.folder).as_posix()
                          for p in agent.manifests(self.folder)], ['back/src'])

    def test_how_big_each_jump_is(self):
        self.assertEqual(agent.jump('4.22.1', '4.22.3'), 'parche')
        self.assertEqual(agent.jump('4.21.0', '4.22.3'), 'menor')
        self.assertEqual(agent.jump('4.22.3', '5.3.0'), 'mayor')
        self.assertEqual(agent.jump('0.3.1', '0.4.0'), 'mayor')  # en 0.x rompe igual

    def test_new_versions_say_what_is_safe_and_what_is_not(self):
        project(self.folder, {'express': '^4'}, {'express': '4.21.0'})
        npm = Npm({'express': {'wanted': '4.22.3', 'latest': '5.3.0'}})
        self.assertEqual(agent.review(self.folder, npm), [dict(
            nombre='express', actual='4.21.0', compatible='4.22.3', ultima='5.3.0',
            salto='mayor', severidad='', arreglo='')])

    def test_what_is_already_up_to_date_is_not_pending(self):
        # Sin node_modules, npm lista como pendiente hasta lo que ya está al día.
        project(self.folder, {'cmdk': '^1'}, {'cmdk': '1.1.1', 'firma': '6.0.0', 'start': '1.169.3',
                                              'beta': '1.0.0-rc.1'})
        npm = Npm({'cmdk': {'wanted': '1.1.1', 'latest': '1.1.1'},
                   'firma': {'wanted': 'git', 'latest': 'git'},
                   'start': {'wanted': '1.170.1', 'latest': '1.131.50'},
                   'beta': {'wanted': '1.0.0', 'latest': '1.0.0'}})
        found = {d['nombre']: d['salto'] for d in agent.review(self.folder, npm)}
        self.assertEqual(found, {'start': 'menor', 'beta': 'parche'})

    def test_vulnerabilities_say_whether_they_have_a_fix(self):
        project(self.folder, {'mailer': '^6'}, {'mailer': '6.0.0', 'proxy': '1.0.0',
                                                 'old': '1.0.0'})
        npm = Npm(audit={
            'mailer': {'severity': 'high', 'fixAvailable': {'version': '10.0.0',
                                                            'isSemVerMajor': True}},
            'proxy': {'severity': 'critical', 'fixAvailable': True},
            'old': {'severity': 'low', 'fixAvailable': False}})
        found = {d['nombre']: (d['severidad'], d['arreglo']) for d in agent.review(self.folder, npm)}
        self.assertEqual(found, {'mailer': ('alta', 'con salto mayor'),
                                 'proxy': ('crítica', 'sin salto mayor'),
                                 'old': ('baja', 'sin arreglo')})

    def test_nothing_from_the_repository_is_executed(self):
        project(self.folder, {'a': '1'}, {'a': '1.0.0'})
        npm = Npm()
        agent.review(self.folder, npm)
        for args in npm.calls:
            self.assertIn('--package-lock-only', args)
            self.assertIn('--ignore-scripts', args)

    def test_an_npm_error_is_not_read_as_all_up_to_date(self):
        project(self.folder, {'a': '1'}, {'a': '1.0.0'})
        with self.assertRaises(RuntimeError):
            agent.review(self.folder, lambda folder, *args: '{"error": {"code": "E500"}}')
        with self.assertRaises(RuntimeError):
            agent.review(self.folder, lambda folder, *args: 'sin red')


    def test_the_reason_npm_gives_is_kept(self):
        project(self.folder, {'a': '1'}, {'a': '1.0.0'})
        for reply in ('{"message": "400 Bad Request - audit", "error": {"code": null}}',
                      '{"error": {"code": null, "summary": "400 Bad Request - audit"}}'):
            with self.assertRaisesRegex(RuntimeError, '400 Bad Request'):
                agent.review(self.folder, lambda folder, *args: reply)


class Config(Base):
    def test_reinstalling_keeps_what_the_proposals_saved(self):
        path = self.folder / 'config.json'
        path.write_text('{"repos": ["yo/a"], "proponer": ["yo/b"], "ia": {"model": "m"}}',
                        encoding='utf-8')
        self.assertEqual(agent.merged(path, repos=['yo/c']),
                         {'repos': ['yo/c'], 'proponer': ['yo/b'], 'ia': {'model': 'm'}})
        self.assertEqual(agent.merged(self.folder / 'no-existe', repos=[]), {'repos': []})


class Report(Base):
    def clone(self, repo, target):
        if repo == 'yo/roto':
            raise RuntimeError('no se pudo clonar')
        project(Path(target) / 'src', {'proxy': '^1'}, {'proxy': '1.0.0'})

    def report(self, repos):
        npm = Npm(audit={'proxy': {'severity': 'critical', 'fixAvailable': True}})
        return agent.report(repos, self.clone, npm, NOW)

    def test_one_summary_per_folder_and_one_line_per_dependency(self):
        events = self.report(['yo/reservas'])
        self.assertEqual([e['tipo'] for e in events], ['repaso', 'dependencia'])
        self.assertEqual(events[0], dict(tipo='repaso', repo='reservas', carpeta='src', estado='ok',
                                         pendientes=1, mayores=0, criticos=1, altos=0,
                                         motivo='', hora=NOW))
        self.assertEqual(events[1]['repo'], 'reservas')

    def test_what_could_not_be_reviewed_is_said_and_the_rest_goes_on(self):
        events = self.report(['yo/roto', 'yo/reservas'])
        self.assertEqual((events[0]['repo'], events[0]['estado'], events[0]['motivo']),
                         ('roto', 'fallo', 'no se pudo clonar'))
        self.assertEqual(events[1]['estado'], 'ok')

    def test_a_repository_without_anything_to_review_is_not_up_to_date(self):
        events = agent.report(['yo/vacio'], lambda repo, target: None, Npm(), NOW)
        self.assertEqual(events[0]['estado'], 'fallo')
        self.assertIn('package-lock', events[0]['motivo'])


class Setup(unittest.TestCase):
    def test_each_run_says_how_long_it_took_and_what_failed(self):
        events = [dict(tipo='repaso', estado='ok', motivo='', hora=900),
                  dict(tipo='repaso', estado='fallo', motivo='sin acceso', hora=900)]
        run = agent.health('repaso', events, 900, 960.4)
        self.assertEqual(run, dict(tipo='ejecucion', agente='repaso', duracion=60,
                                   llamadas_ia=0, fallos=1, motivo='sin acceso', hora=900))

    def test_the_token_never_goes_in_the_command_line(self):
        command, env = agent.clone_command('yo/reservas', '/tmp/x', 'github_pat_secreto')
        self.assertNotIn('secreto', ' '.join(command))
        self.assertIn('--depth=1', command)
        self.assertTrue(any('Basic' in value for value in env.values()))

    def test_only_owner_and_name_are_accepted_as_repository(self):
        for bad in ('--upload-pack=x/y', 'yo/../x', 'https://otro/x', 'yo'):
            with self.assertRaises(ValueError, msg=bad):
                agent.clone_command(bad, '/tmp/x', 't')

    def test_the_timer_runs_every_day(self):
        units = agent.units('/opt/agente/agente.py')
        self.assertIn('OnCalendar=*-*-* 07:00', units['agente.timer'])
        self.assertIn('agente.py revisar', units['agente.service'])
        self.assertIn('User=agente', units['agente.service'])


class Gentle(unittest.TestCase):
    """Lo pesado cede ante el resto del nodo: prioridad baja, tope de CPU y espera si está cargado."""

    def test_the_units_ask_to_yield(self):
        for text in (agent.units('/x/agente.py')['agente.service'],):
            for line in ('Nice=15', 'IOSchedulingClass=idle', 'CPUQuota=400%', 'CPUWeight=20'):
                self.assertIn(line, text)

    def test_it_starts_at_once_when_the_node_is_quiet(self):
        slept = []
        self.assertTrue(agent.calm(5, 600, sleep=slept.append, load=lambda: 1.0))
        self.assertEqual(slept, [])

    def test_it_waits_until_the_load_drops(self):
        loads, slept, now = iter([9, 8, 3]), [], [0]
        sleep = lambda seconds: (slept.append(seconds), now.__setitem__(0, now[0] + seconds))
        self.assertTrue(agent.calm(5, 3600, sleep=sleep, clock=lambda: now[0],
                                   load=lambda: next(loads), step=300))
        self.assertEqual(slept, [300, 300])

    def test_it_gives_up_after_the_wait(self):
        now = [0]
        sleep = lambda seconds: now.__setitem__(0, now[0] + seconds)
        self.assertFalse(agent.calm(5, 900, sleep=sleep, clock=lambda: now[0],
                                    load=lambda: 9, step=300))
        self.assertEqual(now[0], 900)

    def test_the_load_is_the_five_minute_average(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, 'loadavg')
            path.write_text('1.50 6.25 3.00 2/1366 1307133\n', encoding='utf-8')
            self.assertEqual(agent.load5(path), 6.25)

    def test_without_a_reading_it_does_not_hold_anything_back(self):
        self.assertEqual(agent.load5(Path('/no/existe/loadavg')), 0.0)

    def test_a_busy_node_leaves_the_review_for_the_next_turn(self):
        original, config = agent.calm, agent.CONFIG
        self.addCleanup(lambda: (setattr(agent, 'calm', original), setattr(agent, 'CONFIG', config)))
        agent.calm = lambda *args, **kwargs: False
        agent.CONFIG = Path('/no/existe/config.json')
        agent.check(None)          # no lee nada ni falla: lo deja para otro turno

    def test_refreshing_the_units_rewrites_them_and_keeps_the_schedule_overrides(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder)
            (target / 'agente.timer.d').mkdir()
            (target / 'agente.timer.d/atalaya.conf').write_text('[Timer]\nOnCalendar=*-*-* 09:00\n')
            ran = []
            agent.refresh_units('/opt/agente/agente.py', target, ran.append)
            self.assertIn('Nice=15', (target / 'agente.service').read_text(encoding='utf-8'))
            self.assertIn('09:00', (target / 'agente.timer.d/atalaya.conf').read_text())
            self.assertEqual(ran, [['systemctl', 'daemon-reload']])


PYPI = {
    'flask/json': {'info': {'version': '3.1.0'}, 'releases': {
        '2.0.0': [{}], '2.3.0': [{}], '2.4.0': [{'yanked': True}], '2.9.0rc1': [{}],
        '3.1.0': [{}]}},
    'flask/2.0.0/json': {'vulnerabilities': [{'fixed_in': ['2.3.0']}]},
    'pytz/json': {'info': {'version': '2024.1'}, 'releases': {'2024.1': [{}]}},
    'pytz/2024.1/json': {'vulnerabilities': []},
}


class NodeCopies(unittest.TestCase):
    def tree(self, node=True):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        (root / 'n/versions/node/22.24.0/lib').mkdir(parents=True)
        (root / 'bin').mkdir()
        if node:
            (root / 'bin/node').write_text('x', encoding='utf-8')
        return root

    def test_the_download_cache_of_n_goes_away_because_it_keeps_an_old_npm(self):
        root = self.tree()
        agent.drop_node_cache(root)
        self.assertFalse((root / 'n').exists())
        self.assertTrue((root / 'bin/node').exists())
        agent.drop_node_cache(root)         # otra vez no falla

    def test_it_stays_when_it_is_the_only_node(self):
        root = self.tree(node=False)
        agent.drop_node_cache(root)
        self.assertTrue((root / 'n/versions/node/22.24.0').exists())

    def test_local_programs_come_first_whoever_starts_it(self):
        with mock.patch.dict(agent.os.environ, PATH='/sbin:/bin'):
            agent.local_first()
            self.assertEqual(agent.os.environ['PATH'], '/usr/local/bin:/sbin:/bin')
            agent.local_first()
            self.assertEqual(agent.os.environ['PATH'], '/usr/local/bin:/sbin:/bin')


class Python(unittest.TestCase):
    def folder(self, text):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        (root / 'requirements.txt').write_text(text, encoding='utf-8')
        return root

    def test_it_reviews_the_pinned_versions_against_pypi(self):
        root = self.folder('# web\nflask==2.0.0\npytz==2024.1\n')
        found = agent.review_python(root, PYPI.__getitem__)
        self.assertEqual(found, [dict(nombre='flask', actual='2.0.0', compatible='2.3.0',
                                      ultima='3.1.0', salto='mayor', severidad='alta',
                                      arreglo='sin salto mayor')])

    def test_a_python_repository_is_reported_like_the_others(self):
        source = self.folder('flask==2.0.0\npytz==2024.1\n')
        events = agent.report(['yo/quiniela'], lambda repo, target: shutil.copytree(
            source, target, dirs_exist_ok=True), None, 5, PYPI.__getitem__)
        self.assertEqual([(e['estado'], e['pendientes'], e['altos'], e['mayores'])
                          for e in events if e['tipo'] == 'repaso'], [('ok', 1, 1, 1)])

    def abandoned(self, name):
        """PyPI da como corregida una versión que este paquete no publica: está en otro."""
        answers = {f'{name}/json': dict(info=dict(version='3.0.1'), releases={}),
                   f'{name}/3.0.1/json': dict(vulnerabilities=[dict(fixed_in=['3.9.0'])])}
        return agent.review_python(self.folder(f'{name}==3.0.1\n'), answers.__getitem__)[0]

    def test_a_fix_that_this_package_never_published_is_not_an_update(self):
        self.assertEqual(self.abandoned('cualquiera')['arreglo'], 'sin arreglo')

    def test_a_known_successor_is_named(self):
        self.assertEqual(self.abandoned('PyPDF2')['arreglo'], 'cambiar a pypdf')

    def graded(self, flaws, osv):
        answers = {'x/json': dict(info=dict(version='2.0'), releases={'2.0': [{}]}),
                   'x/1.0/json': dict(vulnerabilities=flaws)}
        return agent.review_python(self.folder('x==1.0\n'), answers.__getitem__,
                                   osv)[0]['severidad']

    @staticmethod
    def levels(**known):
        def osv(ident):
            if ident not in known:
                raise OSError('no esta')
            return {'database_specific': {'severity': known[ident]}}
        return osv

    def test_the_severity_is_the_one_osv_gives(self):
        flaw = dict(id='PYSEC-1', aliases=['CVE-1', 'GHSA-aaaa'], fixed_in=['2.0'])
        self.assertEqual(self.graded([flaw], self.levels(**{'GHSA-aaaa': 'MODERATE'})), 'media')

    def test_the_worst_of_several_flaws_counts(self):
        flaws = [dict(id='GHSA-a', fixed_in=['2.0']), dict(id='GHSA-b', fixed_in=['2.0'])]
        self.assertEqual(self.graded(flaws, self.levels(**{'GHSA-a': 'LOW',
                                                           'GHSA-b': 'CRITICAL'})), 'crítica')

    def test_an_unknown_severity_is_never_lowered(self):
        flaws = [dict(id='GHSA-a', fixed_in=['2.0']), dict(id='GHSA-b', fixed_in=['2.0'])]
        self.assertEqual(self.graded(flaws, self.levels(**{'GHSA-a': 'LOW'})), 'alta')

    def test_unpinned_requirements_are_said(self):
        source = self.folder('flask\nrequests\n')
        events = agent.report(['yo/quiniela'], lambda repo, target: shutil.copytree(
            source, target, dirs_exist_ok=True), None, 5, PYPI.__getitem__)
        self.assertEqual(events[0]['estado'], 'fallo')
        self.assertIn('sin versiones fijadas', events[0]['motivo'])


if __name__ == '__main__':
    unittest.main()
