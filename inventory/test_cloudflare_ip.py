import importlib.util
import ipaddress
import re
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('cloudflare_ip', ROOT / 'cloudflare-ip.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

# Las líneas de guard.py que se tocan, tal como vienen en V7.
GUARD = """def cloud(v,state):
    q='''query { viewer { zones {
        firewallEventsAdaptive(filter:$filter) {
          datetime action source clientRequestHTTPHost clientCountryName rayName ruleId
        }
    } } }'''
    return dict(fecha=v['datetime'],accion=v['action'],pais=v['clientCountryName'],ray=v['rayName'],regla=v['ruleId'])
"""


def event(ip='8.8.8.8', **extra):
    return dict({'datetime': 'x', 'action': 'block', 'clientCountryName': 'NL', 'clientIP': ip,
                 'rayName': 'r', 'ruleId': '1'}, **extra)


class Base(unittest.TestCase):
    def setUp(self):
        self.asked = []
        self.answer = {'countryCode': 'HK'}

    def api(self, url):
        self.asked.append(url)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def load(self, text):
        scope = {'api': self.api, 'ipaddress': ipaddress, 're': re, 'time': time}
        exec(compile(text, 'guard.py', 'exec'), scope)
        return scope['cloud']


class Patch(Base):
    def test_the_query_asks_for_the_ip_and_the_row_keeps_it(self):
        patched = module.patch(GUARD)
        for field in ('clientIP', 'clientRequestPath', 'clientRequestHTTPMethodName', 'userAgent'):
            self.assertIn(field, patched)
        row = self.load(patched)(event(clientRequestPath='/.env', clientRequestHTTPMethodName='GET',
                                       userAgent='x' * 500), {})
        self.assertEqual((row['ip'], row['ruta'], row['metodo']), ('8.8.8.8', '/.env', 'GET'))
        self.assertEqual(len(row['agente']), 120)

    def test_the_installed_versions_are_upgraded(self):
        ip_only = GUARD.replace('clientCountryName rayName', 'clientCountryName clientIP rayName').replace(
            "pais=v['clientCountryName'],", "pais=v['clientCountryName'],ip=v.get('clientIP',''),")
        full = GUARD.replace('clientCountryName rayName', module.FIELDS.split('source clientRequestHTTPHost ')[1].replace(' ruleId', '')).replace(
            "pais=v['clientCountryName'],",
            "pais=v['clientCountryName'],ip=v.get('clientIP',''),"
            "ruta=str(v.get('clientRequestPath') or '')[:120],"
            "metodo=str(v.get('clientRequestHTTPMethodName') or '')[:10],"
            "agente=str(v.get('userAgent') or '')[:120],")
        for old in (ip_only, full):
            self.assertEqual(module.patch(old), module.patch(GUARD))

    def test_nothing_is_written_if_cloudflare_refuses_the_new_fields(self):
        config = {'token': 't', 'zones': ['z']}
        with self.assertRaises(SystemExit):
            module.verify(lambda *a: {'errors': [{'message': 'unknown field'}]}, config)
        module.verify(lambda *a: {'data': {}, 'errors': None}, config)

    def test_applying_twice_changes_nothing(self):
        once = module.patch(GUARD)
        self.assertEqual(module.patch(once), once)

    def test_an_unknown_guard_is_left_alone(self):
        with self.assertRaises(ValueError):
            module.patch('print(1)\n')


class SameCode(unittest.TestCase):
    def test_the_new_guard_already_carries_the_country_lookup(self):
        guard = ROOT / 'v7/root/opt/monitor-compose/guard-v4/guard.py'
        self.assertIn(module.LOOKUP, guard.read_text(encoding='utf-8'))


class Country(Base):
    def setUp(self):
        super().setUp()
        self.cloud = self.load(module.patch(GUARD))

    def test_the_country_comes_from_dbip_and_cloudflare_is_kept_aside(self):
        row = self.cloud(event(), {})
        self.assertEqual((row['pais'], row['pais_cf']), ('HK', 'NL'))
        self.assertEqual(self.asked, ['https://api.db-ip.com/v2/free/8.8.8.8'])

    def test_each_address_is_asked_only_once(self):
        state = {}
        self.cloud(event(), state)
        self.assertEqual(self.cloud(event(), state)['pais'], 'HK')
        self.assertEqual(len(self.asked), 1)

    def test_if_dbip_fails_cloudflare_is_used_and_it_is_not_insisted_on(self):
        self.answer = OSError()
        state = {}
        self.assertEqual(self.cloud(event('8.8.8.8'), state)['pais'], 'NL')
        self.assertEqual(self.cloud(event('1.1.1.1'), state)['pais'], 'NL')
        self.assertEqual(len(self.asked), 1)

    def test_a_useless_answer_is_ignored(self):
        for answer in ({'errorCode': 'OVER_QUERY_LIMIT'}, {'countryCode': 'ZZ'}, {'countryCode': 'x<y'}):
            self.answer = answer
            self.assertEqual(self.cloud(event(), {})['pais'], 'NL', answer)

    def test_private_or_broken_addresses_are_never_sent_out(self):
        for ip in ('192.168.1.14', '', 'no-es-ip', '8.8.8.8/../x'):
            self.assertEqual(self.cloud(event(ip), {})['pais'], 'NL', ip)
        self.assertEqual(self.asked, [])

    def test_the_memory_of_addresses_does_not_grow_forever(self):
        state = {'paises': {str(i): 'ES' for i in range(3000)}}
        self.cloud(event(), state)
        self.assertLessEqual(len(state['paises']), 3000)


if __name__ == '__main__':
    unittest.main()
