import importlib.util
import json
import unittest
from pathlib import Path
from unittest import mock

PATH = Path(__file__).resolve().parents[1] / 'v7/root/opt/monitor-compose/guard-v4/guard.py'
spec = importlib.util.spec_from_file_location('guard', PATH)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

NOW = 1_700_000_000


def spikes(requests, usual=5):
    """Avisos tras 20 minutos con «usual» peticiones y uno con «requests»."""
    state = {'samples': {str(NOW // 60 * 60 - 60 * i): {'web.test': usual} for i in range(1, 21)}}
    rows = [({'web': 'web.test', 'estado': '200'}, requests)]
    return [e for e in guard.signals(state, NOW, rows, []).values() if e['tipo'] == 'Pico de tráfico']


class Spikes(unittest.TestCase):
    def test_one_person_browsing_a_quiet_site_is_not_a_spike(self):
        self.assertEqual(spikes(76), [])

    def test_a_quiet_site_warns_from_150(self):
        self.assertEqual(len(spikes(150)), 1)

    def test_a_busy_site_still_needs_four_times_its_usual_traffic(self):
        self.assertEqual(spikes(200, usual=80), [])

    def test_300_always_warns(self):
        self.assertEqual(len(spikes(300, usual=200)), 1)


def collect(count=1, fail=False):
    row = dict(datetime='2023-11-14T22:00:00Z', action='block', source='waf', clientCountryName='ES',
               clientRequestHTTPHost='web.test', ruleId='r')

    def api(url, body=None, token=None):
        if 'graphql' not in url:
            return None
        if fail:
            raise OSError
        rows = [dict(row, rayName=str(i)) for i in range(count)]
        return {'data': {'viewer': {'zones': [{'firewallEventsAdaptive': rows}]}}}

    real, guard.api = guard.api, api
    try:
        return guard.cloud({'zones': ['z'], 'token': 't'}, {}, NOW)
    finally:
        guard.api = real


class Nginx(unittest.TestCase):
    """Sin Cloudflare, los intentos salen del registro de Nginx."""

    def collect(self, *rows, state=None, fail=False):
        self.asked, self.pushed, self.places = [], [], []
        base = dict(web='web.test', ip='8.8.8.8', pais='-', metodo='GET', ruta='/.env', estado=404, ua='curl/8', agente='Otro')

        def api(url, body=None, token=None):
            if 'query_range' in url:
                self.asked.append(dict(guard.parse.parse_qsl(url.split('?')[1])))
                values = [[str((NOW - 60) * 10**9 + n), row if isinstance(row, str) else json.dumps(dict(base, **row))]
                          for n, row in enumerate(rows)]
                return {'status': 'error' if fail else 'success', 'data': {'result': [{'values': values}]}}
            if 'db-ip' in url:
                self.places.append(url)
                return {'countryCode': 'NL'}
            self.pushed += [json.loads(line) for s in body['streams'] for _, line in s['values']]
            self.job = body['streams'][0]['stream']['job']

        self.state = {} if state is None else state
        with mock.patch.object(guard, 'api', api):
            self.result = guard.nginx(self.state, NOW)
        return self.pushed

    def test_an_attempt_is_kept_like_a_block_with_what_the_web_answered(self):
        row, = self.collect({})
        self.assertEqual(self.job, 'infra_waf')
        self.assertEqual(row, dict(fecha='2023-11-14T22:12:20Z', web='web.test', accion='rechazada', fuente='sondeo',
                                   pais='NL', ip='8.8.8.8', ruta='/.env', metodo='GET', agente='curl/8', estado='404'))

    def test_an_answered_one_is_told_apart(self):
        rows = self.collect({'estado': 200}, {'ruta': '/privado', 'estado': 403})
        self.assertEqual([(r['accion'], r['fuente']) for r in rows], [('respondida', 'sondeo'), ('rechazada', 'rechazo')])

    def test_the_home_network_does_not_attack_and_rubbish_is_skipped(self):
        self.assertEqual(self.collect({'ip': '192.168.1.5'}, {'ip': 'x'}, {'estado': '-'}, 'no es json'), [])
        self.assertEqual(self.places, [])

    def test_each_minute_continues_where_it_left(self):
        self.collect({})
        state = self.state
        self.assertEqual(int(self.asked[0]['end']) - int(self.asked[0]['start']), 600 * 10**9)
        self.assertEqual(state['nginx'], NOW - 30)
        self.collect(state=dict(state, nginx=NOW - 90))
        self.assertEqual(int(self.asked[0]['start']), (NOW - 90) * 10**9)
        self.collect(state={'nginx': NOW - 30})
        self.assertEqual(self.asked, [])

    def test_if_loki_fails_it_is_asked_again_next_time(self):
        state = {'nginx': NOW - 90}
        with self.assertRaises(ValueError):
            self.collect({}, state=state, fail=True)
        self.assertEqual(state['nginx'], NOW - 90)

    def test_the_cycle_uses_nginx_only_without_cloudflare(self):
        for config, expected in (({}, ['nginx']), ({'cf': {'zones': [], 'token': 't'}}, ['cloud'])):
            used, pushed = [], []
            with mock.patch.object(guard, 'nginx', lambda *a: used.append('nginx') or 'OK'), \
                    mock.patch.object(guard, 'cloud', lambda *a: used.append('cloud') or 'OK'), \
                    mock.patch.object(guard, 'query', lambda expr: []), \
                    mock.patch.object(guard, 'api', lambda *a: {'data': {'alerts': []}}), \
                    mock.patch.object(guard, 'persist', lambda state: None), \
                    mock.patch.object(guard, 'push', lambda job, rows: pushed.append((job, rows))):
                guard.cycle(config, {}, NOW)
            self.assertEqual(used, expected)
            self.assertEqual(pushed[-1][1][0].get('ataques'), None if config else 'OK')


class Cloudflare(unittest.TestCase):
    def test_a_flood_of_blocks_is_still_a_working_collection(self):
        self.assertEqual(collect(200), 'OK')

    def test_a_failed_request_is_not(self):
        self.assertEqual(collect(fail=True), 'Parcial o error')


if __name__ == '__main__':
    unittest.main()
