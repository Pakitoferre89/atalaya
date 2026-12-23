"""Una noche completa de automatizaciones con fallos provocados, sobre el Proxmox simulado.

Tarde: se buscan novedades y se programan. 04:00: parches. 04:30–07:00: lo programado. Y otra vez
al día siguiente. Se repite haciendo fallar cada orden, una por una, y cortando el servicio en
cada una. Pase lo que pase tienen que cumplirse las reglas de «Noche.check».

    python3 inventory/test_noche.py            todo (reparte el barrido entre los procesadores)
"""
import concurrent.futures
import contextlib
import json
import os
import re
import unittest
from unittest import mock

from test_regresiones import DAY, FOUR, Escenario, central
from simulador import Corte, Equipo, contenedor

import historial
import politicas
import test_limpieza
import test_plataforma

STEP = int(os.environ.get('ATALAYA_BARRIDO') or 8)      # una de cada ocho órdenes en cada noche; con 1, todas (antes de publicar)


LEFT = set(test_limpieza.PLAIN) - {'libxml2', 'bind9-libs', 'bind9-dnsutils'}      # lo que queda tras la limpieza


class Noche(Escenario):
    def setUp(self):
        super().setUp()
        house = self.house
        house.waits = 1800                      # menos vueltas vacías: el barrido repite esto miles de veces
        house.cts[112].inside['pending'] = [('openssl', '1', '2')]                       # bien
        house.cts[113] = Equipo('vpn', pending=[('libssl', '1', '2')], containers={
            'vpn-1': contenedor('sha256:vpn')})                                          # se deshace
        house.cts[114] = Equipo('correo', store='data2', pending=[('postfix', '1', '2')])   # ni eso
        house.cts[110].inside['pending'] = [('curl', '1', '2')]                          # solo con botón
        house.bad.update({('libssl', '2'): 'bucle', ('postfix', '2'): 'servicio'})
        house.broken_rollback = {114}
        house.registry['mysql:8'] = 'sha256:nueva'
        house.cts[102]['files'][central.FINDINGS] = json.dumps([dict(
            fuente='Trivy / tienda-app-1', cve='CVE-5', paquete='zlib', version='1', corregida='2', prioridad='critica')])
        for name, value in (('containers', lambda node, ct: [(n, n, 1) for n in house.cts[ct]['containers']]),
                            ('scan_image', lambda node, ct, image, size: dict(Results=[dict(Vulnerabilities=[])]))):
            patcher = mock.patch.object(central.Node, name, value)      # el análisis de lo construido en el clon
            patcher.start()
            self.addCleanup(patcher.stop)
        house.published['adguard'] = '0.108.0'
        house.cts[112].inside['packages'] = {n: dict(p) for n, p in test_limpieza.PLAIN.items()}
        house.cts[112]['files'][central.FINDINGS] = json.dumps([test_limpieza.finding('libxml2')])
        house.cts[102].inside['code'] = 'aaa0001'
        house.github = dict(sha='f00d001', main='aaa0001', state='open')
        self.start()
        self.mine = {ct: dict(machine.conf) for ct, machine in house.cts.items()}

    def act(self, task, *args):
        """Una tarea; si se corta la luz, vuelve y el servicio arranca de cero."""
        try:
            task(*args)
        except Corte:
            self.house.reboot()
            while True:
                try:
                    return self.start()
                except Corte:
                    self.house.reboot()
        except Exception as exc:                # el temporizador falla y se repite mañana
            print('termina con error:', repr(exc))

    def turns(self, until):
        while self.house.now < until:
            self.act(self.turn)
            self.house.now += 60

    def whole(self, days=2):
        """La tarde, la noche y la mañana, tantos días como se pidan."""
        for day in range(days):
            self.state['scanned'] = 0
            self.turns(self.house.now + 1800)
            self.house.now = max(self.house.now, FOUR + day * DAY)
            self.act(central_night)
            self.turns(FOUR + day * DAY + 3 * 3600 + 900)
            self.house.now = FOUR + day * DAY + 12 * 3600

    # --- lo que tiene que cumplirse siempre --------------------------------------
    def monitoring(self):
        return [f'se ha tocado Monitoring sin pedirlo: {self.changes(110)}'] if self.changes(110) else []

    def check(self):
        house, blocks, found = self.house, json.loads(self.read('bloqueos.json') or '{}'), []
        found += house.faults
        for ct, conf in self.mine.items():
            if ct not in house.cts:
                found.append(f'ya no existe el CT {ct}')
        if self.changes(150):
            found.append(f'se ha tocado el CT ajeno: {self.changes(150)}')
        found += self.monitoring()
        for ct, machine in house.cts.items():
            if ct not in self.mine:
                found.append(f'queda el clon {ct}')
                continue
            if any(name.startswith('sandbox_') for name in machine.snaps):
                found.append(f'CT {ct}: queda un snapshot de prueba')
            lock = blocks.get(str(ct))
            if lock:
                late = [what for when, who, what in house.touched if who == ct and when > lock['desde']]
                if late:
                    found.append(f'CT {ct} bloqueado y cambiado después: {late}')
                if not any((machine.name in t or f'CT {ct}' in t) and 'bloqueado' in t for t in house.texts()):
                    found.append(f'CT {ct} bloqueado sin avisar')
                continue
            if not machine.running or machine.lock:
                found.append(f'CT {ct} parado o con candado «{machine.lock}» y sin bloquear')
            sick = [n for n, c in machine['containers'].items() if c['crash'] or c['state'] != 'running' or c['health']]
            if machine['failed'] or sick or not machine.inside['web']:
                found.append(f"CT {ct} mal y sin bloquear: {machine['failed']} {sick}")
            if {k: machine.conf.get(k) for k in ('cores', 'memory', 'swap')} != \
                    {k: self.mine[ct].get(k) for k in ('cores', 'memory', 'swap')}:
                found.append(f"CT {ct}: recursos sin devolver, {machine.conf['cores']} núcleos")
        for ct, word in ((100, 'AdGuard'), (102, 'mysql:8|tienda: reconstruir')):
            changed = [when for when, who, what in house.touched if who == ct and what in ('app', 'imagen')]
            told = [m['at'] for m in house.messages.values() if re.search(word, m['first']) and 'Se aplicará sola' in m['first']]
            if changed and not any(at < changed[0] for at in told):
                found.append(f'CT {ct}: aplicado sin aviso entregado')
        done = [when for when, who, what in house.touched if who == 102 and what == 'codigo']
        told = [m['at'] for m in house.messages.values() if 'Propuesta #7' in m['first'] and 'Se aplicará sola' in m['first']]
        if done and not any(at < done[0] for at in told):
            found.append('CT 102: código nuevo sin aviso entregado')
        if house.github['state'] == 'merged' and house.cts[102]['code'] != 'fff0001' and '102' not in blocks \
                and not any('listo para desplegar' in t for t in house.texts()):
            found.append('CT 102: integrado en GitHub, sin desplegar y sin decirlo')
        done = [when for when, who, what in house.touched if who == 112 and what == 'sobra']
        told = [m['at'] for m in house.messages.values()
                if 'programas que sobran' in m['first'] and 'Se aplicará sola' in m['first']]
        if done and not any(at < done[0] for at in told):
            found.append('CT 112: programas quitados sin aviso entregado')
        if set(house.cts[112]['packages']) not in (set(test_limpieza.PLAIN), LEFT):
            found.append(f"CT 112: limpieza a medias: {sorted(house.cts[112]['packages'])}")
        found += [f"actuación sin cerrar: {op['tipo']} del CT {op['ct']}" for op in historial.Journal().open()]
        if json.loads(self.read('avisos.json') or '[]'):
            found.append('quedan avisos sin entregar')
        return found

    def read(self, name):
        path = self.folder / 'datos' / name
        return path.read_text(encoding='utf-8') if path.exists() else ''

    def fine(self):
        self.assertEqual(self.check(), [])


def central_night():
    central.night(central.Node())


class UnaNoche(Noche):
    def test_a_normal_night(self):
        self.whole()
        self.fine()
        house = self.house
        self.assertEqual(house.cts[112]['pending'], [])                          # parcheado
        self.assertEqual(house.cts[100]['version'], '0.108.0')                   # actualizada sola
        self.assertEqual(set(house.cts[112]['packages']), LEFT)                  # sin lo que sobra
        self.assertEqual(house.cts[102]['containers']['tienda-db-1']['image'], 'sha256:nueva')
        self.assertEqual(house.cts[102]['code'], 'fff0001')                      # la propuesta, integrada
        self.assertGreater(sum(map(sum, self.state['routes']['totals'].values())), 0)      # cada fallo, repartido
        self.assertNotRegex(self.noise.getvalue(), 'discover:|assign:|aplicaciones del CT')
        self.assertIn('Deshecho', central.Node().patch_status(113)['estado'])    # vuelve atrás
        self.assertEqual(list(json.loads(self.read('bloqueos.json'))), ['114'])  # y este, a mano
        done = {(op['ct'], op['tipo'], op['resultado']) for op in historial.Journal().operations()}
        self.assertLessEqual({(112, 'parches', 'hecho'), (113, 'parches', 'deshecho'), (114, 'parches', 'revisar'),
                              (100, 'app', 'hecho'), (102, 'imagen', 'hecho'), (102, 'desplegar', 'hecho'), (112, 'sobra', 'hecho')}, done)

    def test_a_paused_night_changes_nothing_even_with_cuts(self):
        self.house.write('/pausar 24h')
        self.turn()
        for cut in (0, 40, 90):             # se va la luz en tres momentos distintos
            self.house.trap, count = None, [0]

            def trap(argv):
                count[0] += 1
                return 'corte' if count[0] == cut else None
            self.house.trap = trap if cut else None
            self.act(central_night)
        self.house.trap = None
        self.turns(FOUR + 3 * 3600)
        self.assertEqual([t for t in self.house.touched if t[1] in self.mine], [])
        self.house.now = FOUR + DAY         # y al terminar, todo vuelve solo
        self.act(central_night)
        self.assertEqual(self.house.cts[112]['pending'], [])

    def test_a_blocked_ct_gets_nothing_ever_even_after_restarting(self):
        self.whole(1)
        since = self.house.now
        self.house.broken_rollback, self.house.bad = set(), {}
        self.house.cts[114].inside['pending'] = [('postfix', '1', '3'), ('curl', '1', '2')]
        for day in range(1, 5):
            self.start()
            self.state['scanned'] = 0
            self.turns(self.house.now + 1800)
            self.house.now = FOUR + day * DAY
            self.act(central_night)
            self.turns(FOUR + day * DAY + 4 * 3600)
            self.house.now = FOUR + day * DAY + 12 * 3600
        self.assertEqual(self.changes(114, since), [])

    def test_once_reviewed_it_is_looked_after_again(self):
        self.whole(1)
        self.house.broken_rollback, self.house.bad = set(), {}
        self.house.cts[114].inside.update(pending=[('postfix', '1', '3')], failed=set())
        self.house.press('Ya lo he revisado', 'correo')
        self.act(self.turn)
        self.assertIn('114', json.loads(self.read('bloqueos.json')))             # aún falta confirmar
        self.house.press('Confirmar', 'Seguro')
        self.act(self.turn)
        self.house.now = FOUR + DAY
        self.act(central_night)
        self.assertEqual(self.house.cts[114]['pending'], [])

    def test_telegram_down_at_any_time(self):
        for start, end in ((0, FOUR - 7200), (FOUR - 1800, FOUR + 5400), (FOUR + 1500, FOUR + 4 * 3600), (FOUR, FOUR + DAY)):
            with self.subTest(start=start, end=end):
                self.setUp()
                self.house.silent = lambda now: start <= now < end
                self.whole(3)
                self.fine()

    def test_without_internet_nothing_is_applied_blindly(self):
        self.house.clone_net = False
        self.house.published = {}
        self.house.silent = lambda now: now < FOUR
        self.whole()
        self.fine()
        self.assertEqual([c for c in self.changes(102) if c == 'imagen'], [])

    def test_the_number_of_the_clone_is_taken_by_another(self):
        self.house.next_id = 150
        self.whole()
        self.fine()

    def test_storage_fills_up_in_the_middle(self):
        self.house.trap = lambda argv: self.fill() if 'snapshot' in argv and '113' in argv else None
        self.whole()
        self.assertEqual(self.check(), [])
        self.assertTrue(any('Almacén' in text for text in self.house.texts()))

    def fill(self):
        self.house.storage['local-lvm'][1] = 95.0

    def test_the_disk_of_the_node_is_full_and_nothing_can_be_written(self):
        real, now = historial.write_atomic, self.house

        def full(path, text):
            if FOUR + 600 < now.now < FOUR + 7200:
                raise OSError(28, 'No space left on device')
            return real(path, text)
        with mock.patch.object(historial, 'write_atomic', full):
            self.whole(3)
        self.fine()

    def test_several_restarts_in_a_row(self):
        """El servicio se cae una y otra vez: cada 40 órdenes."""
        count = [0]

        def trap(argv):
            count[0] += 1
            return 'corte después' if count[0] % 40 == 0 and count[0] < 1200 else None
        self.house.trap = trap
        self.whole(3)
        self.house.trap = None
        self.turns(self.house.now + 3600)
        self.fine()


class NocheMonitoring(test_plataforma.Plataforma, Noche):
    """La misma noche, y además con permiso para cambiar las imágenes de Monitoring."""

    def monitoring(self):
        house, found = self.house, []
        done = [when for when, who, what in house.touched if who == 110 and what == 'plataforma']
        told = [m['at'] for m in house.messages.values() if 'Monitoring: 2 im' in m['first'] and 'Se aplicará sola' in m['first']]
        if done and not any(at < done[0] for at in told):
            found.append('imágenes de Monitoring cambiadas sin aviso entregado')
        if any(not 4.5 <= (when - FOUR) % DAY / 3600 + 4 <= 7.5 for when in done):
            found.append('imágenes de Monitoring cambiadas fuera de hora')
        refs = self.refs()
        if refs['grafana'] != 'grafana/grafana:13.4.0':
            found.append('Grafana cambiado sin botón')
        alone = any('Monitoring: una imagen con' in m['first'] for m in house.messages.values())    # la otra no se pudo mirar
        if (refs['front'] == 'nginx:1.28-alpine') != (refs['prometheus'] == 'prom/prometheus:v3.5.1') and not alone \
                and '110' not in json.loads(self.read('bloqueos.json') or '{}'):
            found.append(f'Monitoring a medio cambiar: {refs}')
        return found

    def test_a_good_night(self):
        self.whole()
        self.fine()
        self.assertEqual(self.refs()['prometheus'], 'prom/prometheus:v3.13.7')


def one(how, at, kind=Noche):
    """La noche entera haciendo fallar solo la orden número «at». Devuelve lo que se incumple."""
    test = kind('fine')
    test.setUp()
    # El historial, en memoria: el antivirus de Windows tarda más en abrirlo que la noche entera.
    disk = []
    for patcher in (
            mock.patch.object(historial.Journal, '_append', lambda self, event: disk.append(json.dumps(event).encode())),
            mock.patch.object(historial.Journal, 'raw', lambda self: b'\n'.join(disk))):
        patcher.start()
        test.addCleanup(patcher.stop)
    count, broken = [0], []

    def trap(argv):
        count[0] += 1
        if count[0] == at:
            broken.append(' '.join(argv)[:110])
            return how
        return None
    try:
        test.house.trap = trap
        test.whole()
        return count[0], [f'{how} en la orden {at} ({broken[0] if broken else "?"}): {p}' for p in test.check()]
    except Exception as exc:
        return count[0], [f'{how} en la orden {at} ({broken}): {type(exc).__name__}: {exc}']
    finally:
        test.doCleanups()


class Barrido(unittest.TestCase):
    """Cada orden de la noche, una por una: falla, tarda demasiado o se corta justo antes o después."""

    def test_every_order_failing_or_being_cut(self):
        self.sweep(Noche)

    def test_the_same_changing_monitoring_too(self):
        self.sweep(NocheMonitoring)

    def sweep(self, kind):
        total, _ = one('nada', 0, kind)
        cases = [(how, at, kind) for how in ('falla', 'tarda', 'corte', 'corte después')
                 for at in range(1, total + 1, STEP)]
        with concurrent.futures.ProcessPoolExecutor() as pool:
            results = list(pool.map(one, *zip(*cases), chunksize=8))
        wrong = [line for _, lines in results for line in lines]
        print(f'{len(cases)} noches con un fallo; {total} órdenes por noche')
        self.assertEqual(wrong[:25], [], f'{len(wrong)} incumplimientos')


if __name__ == '__main__':
    unittest.main()
