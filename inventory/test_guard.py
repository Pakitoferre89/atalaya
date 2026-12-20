import importlib.util
import unittest
from pathlib import Path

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


class Cloudflare(unittest.TestCase):
    def test_a_flood_of_blocks_is_still_a_working_collection(self):
        self.assertEqual(collect(200), 'OK')

    def test_a_failed_request_is_not(self):
        self.assertEqual(collect(fail=True), 'Parcial o error')


if __name__ == '__main__':
    unittest.main()
