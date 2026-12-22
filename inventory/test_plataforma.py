"""Las imágenes de Monitoring: elegir versión, probarla en un clon y ponerla, sobre el Proxmox simulado."""
import json
import unittest
from unittest import mock

from test_regresiones import DAY, FOUR, Escenario, central

import historial
from bot import plataforma
from simulador import contenedor

TAGS = {'nginx': ['1.27-alpine', '1.28-alpine', '1.29-alpine', '1.30-alpine', '1.31-alpine', '1.30', 'alpine'],
        'prom/prometheus': ['v2.55.1', 'v3.5.1', 'v3.5.4', 'v3.13.7', 'v3.17.0', 'v3.18.0-rc.1', 'latest', 'v4.0.0'],
        'grafana/grafana': ['13.4.0', '13.4.2', '14.0.1']}
FLAWS = {'nginx@sha256:n28': (7, 30), 'nginx:1.28-alpine': (7, 30), 'nginx:1.30-alpine': (0, 0), 'nginx:1.31-alpine': (0, 0),
         'prom/prometheus@sha256:p351': (3, 40), 'prom/prometheus:v3.5.4': (1, 9), 'prom/prometheus:v3.13.7': (0, 0),
         'prom/prometheus:v3.17.0': (0, 0), 'prom/prometheus:v4.0.0': (0, 0),
         'grafana/grafana@sha256:g1340': (0, 19), 'grafana/grafana:13.4.2': (0, 0), 'grafana/grafana:14.0.1': (0, 0)}


def finding(service, cve='CVE-1', level='critica', fix='2'):
    return dict(fuente=f'Trivy / infra-monitor-{service}-1', cve=cve, paquete='x', version='1', corregida=fix, prioridad=level)


class Plataforma(Escenario):
    allowed = True          # parchear_monitoring

    def setUp(self):
        super().setUp()
        house = self.house
        house.registry.update({ref: 'sha256:' + ref.replace('/', '-').replace(':', '-') for ref in (
            'nginx:1.30-alpine', 'nginx:1.31-alpine', 'prom/prometheus:v3.5.4', 'prom/prometheus:v3.13.7',
            'prom/prometheus:v3.17.0', 'prom/prometheus:v4.0.0', 'grafana/grafana:13.4.2', 'grafana/grafana:14.0.1')})
        house.registry['nginx:1.28-alpine'] = 'sha256:n28'
        house.flaws = dict(FLAWS)
        self.tags = {image: list(tags) for image, tags in TAGS.items()}
        inside = house.cts[110].inside
        inside['files']['/etc/infra/key'] = 'x'
        inside['containers'] = {
            f'infra-monitor-{service}-1': contenedor(image, ref=ref, service=service) for service, ref, image in (
                ('front', 'nginx:1.28-alpine', 'sha256:n28'), ('prometheus', 'prom/prometheus:v3.5.1', 'sha256:p351'),
                ('grafana', 'grafana/grafana:13.4.0', 'sha256:g1340'), ('collector', 'infra-monitor-collector', 'sha256:c'))}
        self.flawed('front', 'prometheus')
        self.analyzed = []
        patcher = mock.patch.object(central, 'analyze', lambda node, ct: self.analyzed.append(ct))
        patcher.start()
        self.addCleanup(patcher.stop)
        for target, value in (('published', lambda image: self.tags[image]),):
            patcher = mock.patch.object(plataforma, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for module in (central, self.bot.policy):
            patcher = mock.patch.dict(getattr(module, 'CFG', None) or module.cfg, parchear_monitoring=self.allowed)
            patcher.start()
            self.addCleanup(patcher.stop)

    def flawed(self, *services):
        self.house.cts[110]['files'][central.FINDINGS] = json.dumps([finding(s) for s in services])

    def refs(self):
        return {c['service']: c['ref'] for c in self.house.cts[110]['containers'].values()}

    def offers(self):
        return {o['target']: o for o in self.state['offers'].values() if o['kind'] == 'plataforma'}

    def results(self):
        return [op.get('resultado') for op in historial.Journal().operations(110) if op['tipo'] == 'plataforma']


class Elegir(Plataforma):
    def pick(self, service, ref):
        return plataforma.choices(service, ref, self.tags[ref.rpartition(':')[0]])

    def test_the_same_series_goes_first_and_test_versions_never(self):
        near, far = self.pick('prometheus', 'prom/prometheus:v3.5.1')
        self.assertEqual(near[0], 'prom/prometheus:v3.5.4')
        self.assertEqual(near[1:], ['prom/prometheus:v3.13.7', 'prom/prometheus:v3.17.0'])   # el «.0» recién salido, al final
        self.assertEqual(far, ['prom/prometheus:v4.0.0'])

    def test_nginx_stays_in_the_stable_branch_and_keeps_its_variant(self):
        self.assertEqual(self.pick('front', 'nginx:1.28-alpine')[0], ['nginx:1.28-alpine', 'nginx:1.30-alpine'])

    def test_it_takes_the_closest_one_that_leaves_no_flaws(self):
        self.look()
        pin = self.offers()['monitoring']['pin']
        self.assertIn('front=nginx:1.30-alpine@', pin)
        self.assertIn('prometheus=prom/prometheus:v3.13.7@', pin)

    def test_nothing_better_nothing_offered(self):
        self.house.flaws.update({'nginx:1.30-alpine': (7, 30), 'nginx:1.28-alpine': (7, 30)})
        self.flawed('front')
        self.look()
        self.assertEqual(self.offers(), {})

    def test_an_image_that_could_not_be_scanned_is_not_taken_for_clean(self):
        real = central.Node.trivy
        with mock.patch.object(central.Node, 'trivy',
                               lambda self, *args: real(self, *args) if '@' in args[-1] else {}):
            self.look()
        self.assertEqual(self.offers(), {})

    def test_without_fixable_flaws_the_registry_is_not_even_asked(self):
        self.house.cts[110]['files'][central.FINDINGS] = json.dumps([finding('front', fix='—'), finding('front', level='media')])
        with mock.patch.object(plataforma, 'published', side_effect=AssertionError):
            self.look()
        self.assertEqual(self.offers(), {})


class Poner(Plataforma):
    def test_it_does_it_alone_at_its_time_and_tells(self):
        self.look()
        text = self.text()
        for part in ('Monitoring: 2 imágenes con arreglos', 'nginx 1.28 → 1.30', 'prometheus 3.5.1 → 3.13.7',
                     'Se aplicará sola el 23/12 a las 04:30', 'Probado en un clon', 'sin paneles ni avisos'):
            self.assertIn(part, text)
        self.assertEqual(self.refs()['front'], 'nginx:1.28-alpine')         # todavía no
        self.night()
        self.assertEqual((self.refs()['front'], self.refs()['prometheus']), ('nginx:1.30-alpine', 'prom/prometheus:v3.13.7'))
        self.assertEqual(self.refs()['grafana'], 'grafana/grafana:13.4.0')
        self.assertEqual(self.results(), ['hecho'])
        self.assertIn(110, self.analyzed)
        self.assertEqual(self.house.faults, [])
        self.assertFalse([ct for ct, m in self.house.cts.items() if m.name.startswith('sandbox-')])

    def test_the_clone_has_the_address_of_monitoring_only_inside_itself(self):
        self.look()
        orders = [' '.join(o) for o in self.house.orders]
        at = next(n for n, o in enumerate(orders) if 'ip addr add 192.168.1.14/32 dev lo' in o)
        self.assertNotIn('pct exec 110 ', orders[at])
        self.assertIn('link_down=1', [o for o in orders[:at] if '--net0' in o][-1])
        self.assertTrue(any('systemctl stop infra-guard.timer' in o for o in orders[:at]))

    def test_what_does_not_answer_in_the_clone_is_never_applied(self):
        self.house.bad['sha256:prom-prometheus-v3.13.7'] = 'mudo'
        self.look()
        self.assertIn('prometheus no responde', self.text())
        self.night()
        self.assertEqual(self.refs()['front'], 'nginx:1.28-alpine')
        self.assertEqual(self.results(), [])

    def test_if_it_fails_for_real_it_goes_back_to_how_it_was(self):
        self.look()
        self.house.bad['sha256:prom-prometheus-v3.13.7'] = 'mudo'            # en el clon iba bien
        self.night()
        self.assertEqual(self.refs()['prometheus'], 'prom/prometheus:v3.5.1')
        self.assertEqual(self.results(), ['deshecho'])
        self.assertIn('Ha vuelto a como estaba', self.text())
        self.assertNotIn('110', self.bot.policy.blocks())

    def test_if_it_cannot_go_back_it_is_blocked_and_told(self):
        self.look()
        self.house.bad['sha256:prom-prometheus-v3.13.7'] = 'mudo'
        self.house.broken_rollback = {110}
        self.night()
        self.assertEqual(self.results(), ['revisar'])
        self.assertIn('110', self.bot.policy.blocks())
        self.assertIn('bloqueado hasta que lo revises', self.text())

    def test_another_image_under_the_same_name_is_not_put(self):
        self.look()
        self.house.registry['nginx:1.30-alpine'] = 'sha256:otra'
        self.night()
        self.assertEqual(self.refs()['front'], 'nginx:1.28-alpine')
        self.assertIn('Se aplicará sola el 24/12 a las 04:30', self.text())      # la nueva se prueba y espera a mañana

    def test_monitoring_goes_after_everyone_else(self):
        self.house.published['adguard'] = '0.108.0'
        self.look()
        self.night()
        when = {ct: next(t for t, who, what in self.house.touched if who == ct and what == kind and t > FOUR)
                for ct, kind in ((100, 'app'), (110, 'plataforma'))}
        self.assertGreater(when[110], when[100])

    def test_a_cut_in_the_middle_goes_back(self):
        self.look()

        def trap(argv):
            return 'corte después' if 'compose up' in ' '.join(argv) and argv[2] == '110' else None
        self.patches()
        self.house.now = FOUR + 1800
        self.house.trap = trap
        try:
            self.bot_until(FOUR + 5400)
        except BaseException as exc:
            self.assertEqual(type(exc).__name__, 'Corte')
        self.house.trap = None
        self.house.reboot()
        self.start()
        self.turn()
        self.assertEqual(self.refs()['front'], 'nginx:1.28-alpine')
        self.assertEqual(self.results(), ['deshecho'])

    def test_with_the_button(self):
        self.look()
        self.house.press('Aplicar ahora', 'Monitoring')
        self.turn()
        self.house.press('Confirmar', 'Monitoring')
        self.turn()
        self.assertEqual(self.refs()['front'], 'nginx:1.30-alpine')

    def test_once_done_it_is_no_longer_pending(self):
        self.look()
        self.assertIn('Monitoring · imágenes', self.bot.awaiting(self.house.now))
        self.night()
        self.flawed()
        self.look()
        self.assertEqual(self.offers(), {})


class ConBoton(Plataforma):
    def test_grafana_always_waits_for_the_button(self):
        self.flawed('grafana')
        self.look()
        self.assertNotIn('at', self.offers()['grafana'])
        self.assertIn('mira los paneles', self.text())
        self.night()
        self.assertEqual(self.refs()['grafana'], 'grafana/grafana:13.4.0')
        self.house.now = FOUR + 4 * 3600
        self.house.press('Actualizar', 'grafana')
        self.turn()
        self.house.press('Confirmar', 'Monitoring')
        self.turn()
        self.assertEqual(self.refs()['grafana'], 'grafana/grafana:13.4.2')

    def test_a_big_jump_waits_for_the_button(self):
        for ref in ('v3.5.4', 'v3.13.7', 'v3.17.0'):
            self.house.flaws['prom/prometheus:' + ref] = (3, 40)
        self.flawed('prometheus')
        self.look()
        self.assertNotIn('monitoring', self.offers())
        offer = self.offers()['prometheus']
        self.assertIn('v4.0.0', offer['pin'])
        self.assertNotIn('at', offer)
        self.assertIn('salto grande de versión', self.text())


class SinPermiso(Plataforma):
    allowed = False

    def test_if_monitoring_is_only_changed_by_hand_it_only_offers(self):
        self.look()
        self.assertNotIn('at', self.offers()['monitoring'])
        self.night()
        self.assertEqual(self.refs()['front'], 'nginx:1.28-alpine')


if __name__ == '__main__':
    unittest.main()
