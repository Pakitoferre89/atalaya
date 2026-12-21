"""Pruebas de inteligencia.py: CISA KEV, EPSS, OSV y la edad de la base de Trivy, sin red."""
import gzip
import importlib.util
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('inteligencia', root / 'inteligencia.py')
intel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(intel)

DAY = 86400
KEV = json.dumps({'vulnerabilities': [
    {'cveID': 'CVE-2024-0001', 'vulnerabilityName': 'Foo Out-of-bounds Read Vulnerability',
     'shortDescription': 'Foo contains an out-of-bounds read.', 'knownRansomwareCampaignUse': 'Known'},
    {'cveID': 'CVE-2023-9999'}]}).encode()
EPSS = gzip.compress(b'#model_version:v2025.03.14,score_date:2026-12-20\n'
                     b'cve,epss,percentile\nCVE-2024-0001,0.91000,0.99\nCVE-2022-1111,0.00200,0.20\n')


class Net:
    """Un internet de mentira: URL -> bytes, o un fallo."""

    def __init__(self, **pages):
        self.pages, self.asked = pages, []

    def __call__(self, url, **kwargs):
        self.asked.append(url)
        page = self.pages.get(url)
        if isinstance(page, Exception):
            raise page
        if page is None:
            raise urllib.error.URLError('sin red')
        return page


class Base(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.now = [1_800_000_000]
        self.net = Net(**{intel.KEV_URL: KEV, intel.EPSS_URL: EPSS})

    def make(self, net=None, **options):
        return intel.Intel(Path(self.folder.name), net or self.net, lambda: self.now[0], **options)


class Lists(Base):
    def test_the_name_and_summary_of_what_is_exploited_come_from_the_same_list(self):
        box = self.make()
        box.kev()
        notes = box.kev_notes({'CVE-2024-0001', 'CVE-2022-5555'})
        self.assertEqual(set(notes), {'CVE-2024-0001'})
        self.assertEqual(notes['CVE-2024-0001']['name'], 'Foo Out-of-bounds Read Vulnerability')
        self.assertEqual(notes['CVE-2024-0001']['summary'], 'Foo contains an out-of-bounds read.')

    def test_without_the_list_there_are_no_notes_and_no_failure(self):
        self.assertEqual(self.make(Net()).kev_notes({'CVE-2024-0001'}), {})

    def test_a_cve_without_description_still_has_empty_text(self):
        box = self.make()
        box.kev()
        self.assertEqual(box.kev_notes({'CVE-2023-9999'})['CVE-2023-9999'], dict(name='', summary=''))

    def test_kev_is_a_set_of_cves(self):
        self.assertEqual(self.make().kev(), {'CVE-2024-0001', 'CVE-2023-9999'})

    def test_epss_maps_each_cve_to_its_probability(self):
        scores = self.make().epss()
        self.assertEqual(scores['CVE-2024-0001'], 0.91)
        self.assertEqual(scores['CVE-2022-1111'], 0.002)

    def test_a_fresh_cache_is_not_downloaded_again(self):
        self.make().kev()
        self.now[0] += 3600
        self.make().kev()
        self.assertEqual(self.net.asked.count(intel.KEV_URL), 1)

    def test_an_old_cache_is_refreshed(self):
        self.make().kev()
        self.now[0] += 2 * DAY
        self.make().kev()
        self.assertEqual(self.net.asked.count(intel.KEV_URL), 2)

    def test_without_network_the_recent_cache_is_used(self):
        self.make().kev()
        self.now[0] += 3 * DAY
        self.assertEqual(self.make(Net()).kev(), {'CVE-2024-0001', 'CVE-2023-9999'})

    def test_without_network_and_with_an_old_cache_there_is_no_data(self):
        self.make().kev()
        self.now[0] += 8 * DAY
        self.assertIsNone(self.make(Net()).kev())

    def test_without_anything_there_is_no_data_and_no_failure(self):
        self.assertIsNone(self.make(Net()).kev())
        self.assertIsNone(self.make(Net()).epss())

    def test_a_broken_download_is_not_kept(self):
        broken = Net(**{intel.KEV_URL: b'<html>no</html>'})
        self.assertIsNone(self.make(broken).kev())
        self.assertFalse((Path(self.folder.name) / 'kev.json').exists())

    def test_a_broken_download_does_not_replace_a_good_cache(self):
        self.make().kev()
        self.now[0] += 2 * DAY
        broken = Net(**{intel.KEV_URL: b'<html>no</html>'})
        self.assertEqual(self.make(broken).kev(), {'CVE-2024-0001', 'CVE-2023-9999'})

    def test_it_is_read_once_per_instance(self):
        box = self.make()
        box.kev()
        box.kev()
        self.assertEqual(self.net.asked.count(intel.KEV_URL), 1)

    def test_the_real_download_refuses_what_is_too_big(self):
        class Body:
            def __init__(self, size):
                self.size = size

            def read(self, amount):
                return b'x' * min(amount, self.size)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False
        import unittest.mock as mock
        with mock.patch.object(intel.urllib.request, 'urlopen', lambda *a, **k: Body(10**9)):
            with self.assertRaises(ValueError):
                intel.download('https://example.org/x', limit=1000)


class Elsewhere(Base):
    def osv(self, answers):
        asked = []

        def fetch(ident):
            asked.append(ident)
            answer = answers.get(ident)
            if isinstance(answer, Exception):
                raise answer
            return answer
        return fetch, asked

    FIXED = {'affected': [{'ranges': [{'events': [{'introduced': '0'}, {'fixed': '1.2.3'}]}]}]}
    OPEN = {'affected': [{'ranges': [{'events': [{'introduced': '0'}]}]}]}

    def test_only_the_cves_with_a_fix_somewhere_are_returned(self):
        fetch, _ = self.osv({'CVE-2024-1001': self.FIXED, 'CVE-2024-1002': self.OPEN})
        self.assertEqual(self.make().other_source(['CVE-2024-1001', 'CVE-2024-1002'], fetch), {'CVE-2024-1001'})

    def test_an_unknown_cve_or_a_failure_counts_as_no_fix(self):
        fetch, _ = self.osv({'CVE-2024-1001': urllib.error.HTTPError('u', 404, 'x', {}, None),
                             'CVE-2024-1002': OSError('sin red')})
        self.assertEqual(self.make().other_source(['CVE-2024-1001', 'CVE-2024-1002'], fetch), set())

    def test_only_public_identifiers_are_sent(self):
        fetch, asked = self.osv({})
        self.make().other_source(['CVE-2024-1001', 'no es un cve', '../etc/passwd'], fetch)
        self.assertEqual(asked, ['CVE-2024-1001'])

    def test_answers_are_cached_for_a_week(self):
        fetch, asked = self.osv({'CVE-2024-1001': self.FIXED})
        self.make().other_source(['CVE-2024-1001'], fetch)
        self.now[0] += 3 * DAY
        self.assertEqual(self.make().other_source(['CVE-2024-1001'], fetch), {'CVE-2024-1001'})
        self.assertEqual(asked, ['CVE-2024-1001'])
        self.now[0] += 5 * DAY
        self.make().other_source(['CVE-2024-1001'], fetch)
        self.assertEqual(asked, ['CVE-2024-1001', 'CVE-2024-1001'])

    def test_a_failed_lookup_is_retried_next_time(self):
        fetch, asked = self.osv({'CVE-2024-1001': OSError('sin red')})
        self.make().other_source(['CVE-2024-1001'], fetch)
        self.make().other_source(['CVE-2024-1001'], fetch)
        self.assertEqual(len(asked), 2)

    def test_it_asks_for_a_limited_number_per_run(self):
        fetch, asked = self.osv({})
        cves = [f'CVE-2024-{n}' for n in range(1000, 1500)]
        self.make(limit=300).other_source(cves, fetch)
        self.assertEqual(len(asked), 300)


class Database(unittest.TestCase):
    META = json.dumps({'Version': 2, 'UpdatedAt': '2026-12-20T13:09:48.089373296Z'})

    def test_age_in_hours_since_the_last_update(self):
        now = intel.parse_time('2026-12-21T13:09:48Z')
        self.assertEqual(intel.db_age(self.META, now), 24)

    def test_an_unreadable_metadata_means_unknown(self):
        for text in (None, '', 'no json', '{}', '{"UpdatedAt": "ayer"}'):
            self.assertIsNone(intel.db_age(text, 1_800_000_000), text)


if __name__ == '__main__':
    unittest.main()
