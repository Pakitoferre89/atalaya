"""Pruebas del agente que corre en cada contenedor, con Docker simulado."""
import importlib.util
import json
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('agente_ct', ROOT / 'v7/root/opt/monitor-compose/agent.py')
agente = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agente)


def container(name, status, code=0, restart='no'):
    return {'Name': '/' + name, 'Config': {'Image': 'img'}, 'RestartCount': 0,
            'State': {'Status': status, 'ExitCode': code},
            'HostConfig': {'RestartPolicy': {'Name': restart}}}


class Docker(unittest.TestCase):
    def reported(self, *containers):
        known = {c['Name'][1:]: c for c in containers}

        def run(*args):
            if args[:3] == ('docker', 'ps', '-aq'):
                return '\n'.join(known)
            if args[:2] == ('docker', 'inspect'):
                return json.dumps([known[args[2]]])
            return ''

        def read(path, *args, **kwargs):      # los ficheros de /proc que mira el agente
            return {'meminfo': 'MemTotal: 10\nMemAvailable: 5\n',
                    'stat': 'cpu 1 1 1 1 1 1 1 1\n'}.get(path.name, '1 1')

        with mock.patch.object(agente, 'run', run), \
                mock.patch.object(Path, 'read_text', read), \
                mock.patch.object(agente.os, 'sysconf', lambda key: 100, create=True), \
                mock.patch('platform.freedesktop_os_release', lambda: {}, create=True), \
                mock.patch.object(agente.shutil, 'which', lambda name: name == 'docker'):
            return [row[0] for row in agente.collect()['docker']]

    def test_a_start_up_task_that_ended_well_is_not_reported(self):
        self.assertEqual(self.reported(container('app', 'running', restart='always'),
                                       container('init', 'exited', 0, 'no')), ['app'])

    def test_whatever_should_be_running_is_still_reported(self):
        self.assertEqual(self.reported(container('broke', 'exited', 1, 'no'),
                                       container('stopped', 'exited', 0, 'unless-stopped'),
                                       container('always', 'exited', 0, 'always')),
                         ['broke', 'stopped', 'always'])


if __name__ == '__main__':
    unittest.main()
