#!/usr/bin/env python3
"""Un CT clon para probar un cambio antes de tocar el CT de verdad. Ejecutar en el nodo Proxmox.

    python3 sandbox.py probar 103     # clona, arranca sin red, comprueba la salud y lo borra

Cada prueba crea su propio clon y lo destruye al acabar, salga como salga. El clon nace sin red:
tiene los secretos del CT original (bots, claves) y no debe hablar con nadie. Solo se le da red
mientras descarga, con todo lo que corre parado, y siempre con una dirección propia por DHCP
(nunca la del CT real, que se pisaría).
"""
import argparse
import re
import secrets
import subprocess
import sys
import time
import urllib.parse

import politicas
import recuperacion
from bot import impacto

MARK = 'atalaya-sandbox'        # va en la descripción del clon; solo se borra lo que la lleva
PREFIX = 'sandbox-'
RESERVE_MB = 2048               # sitio que queda libre aparte del clon
SLOW = 6144                     # KiB/s al copiar un disco entero: que no lo noten los demás equipos
BOOT = 60                       # segundos para que el clon arranque y sus servicios se asienten
UNITS = {'M': 1, 'G': 1024, 'T': 1024 * 1024}


def enabled(cfg):
    return bool((cfg.get('sandbox') or {}).get('activo'))


def size_mb(config):
    found = re.search(r'^rootfs:.*?\bsize=(\d+)([MGT])', config, re.M)
    return int(found.group(1)) * UNITS[found.group(2)] if found else None


def storage(config):
    found = re.search(r'^rootfs: *([^:,\s]+):', config, re.M)
    return found.group(1) if found else None


def network(config, up):
    """La tarjeta de red del clon: sin la dirección ni la puerta del CT real, ni su MAC.

    Desconectada lleva una dirección de ejemplo que no va a ninguna parte: hay servicios (nmbd, de Samba)
    que esperan a tener una y, sin ella, parecería que los ha roto el cambio que se prueba.
    """
    found = re.search(r'^net0: *(\S+)', config, re.M)
    if not found:
        raise RuntimeError('el CT no tiene net0')
    keep = [part for part in found.group(1).split(',')
            if part.split('=')[0] not in ('ip', 'ip6', 'gw', 'gw6', 'hwaddr', 'link_down')]
    return ','.join(keep + (['ip=dhcp'] if up else ['ip=192.0.2.2/24', 'link_down=1']))


def owned(config, token=''):
    """¿Es un clon nuestro? Nombre y marca; con «token», además, el de esa prueba concreta.

    Proxmox devuelve la descripción codificada y con un salto de línea al final («%0A»)."""
    note = re.search(r'^description: *(.*)$', config, re.M)
    words = urllib.parse.unquote(note[1]).split() if note else []
    return (bool(re.search(rf'^hostname: *{PREFIX}', config, re.M))
            and words[:1] == [MARK] and (not token or token in words))


class Unproven(RuntimeError):
    """La prueba no ha podido hacerse: no dice nada, ni bueno ni malo, del cambio."""


# Lo que imprime una descarga que falla por la red, no por el cambio que se prueba.
# Sin su clave, el agente se salta el turno en vez de fallar cada minuto: un fallo que va y viene parecería del cambio.
SILENT = ('command -v systemctl >/dev/null || exit 0; D=/etc/systemd/system/infra-report.service.d; mkdir -p $D '
          '&& printf "[Unit]\\nConditionPathExists=/etc/infra/key\\n" > $D/clon.conf && systemctl daemon-reload '
          '&& { systemctl reset-failed infra-report.service 2>/dev/null || true; }')
OFFLINE = re.compile(r'could not resolve|temporary failure|name resolution|network is unreachable|'
                     r'no route to host|connection (?:refused|reset|timed out)|i/o timeout|'
                     r'tls handshake timeout|failed to fetch|no such host', re.I)


class Sandbox:
    watch = staticmethod(impacto.Vigia)

    def __init__(self, node, judge, sleep=time.sleep, clock=time.time):
        self.node, self.judge, self.sleep, self.clock = node, judge, sleep, clock

    # --- limpieza -----------------------------------------------------------
    def sweep(self):
        """Borra los clones que quedaron de un corte. Solo los que llevan nombre Y marca."""
        gone = []
        for line in self.node.pct('list').splitlines()[1:]:
            fields = line.split()
            if len(fields) < 2 or not fields[0].isdigit() or not fields[-1].startswith(PREFIX):
                continue
            ct = int(fields[0])
            try:
                config = self.node.pct('config', str(ct))
            except RuntimeError:
                continue
            if owned(config):
                try:
                    self.destroy(ct)
                except (RuntimeError, OSError, subprocess.TimeoutExpired):
                    continue        # se volverá a intentar en la próxima prueba
                gone.append(ct)
        return gone

    def destroy(self, clone, token=''):
        """Solo borra lo que la propia configuración del CT dice que es un clon nuestro."""
        config = self.node.pct('config', str(clone))
        if not owned(config, token):
            raise RuntimeError(f'el CT {clone} no es el clon de esta prueba; no se ha tocado')
        if re.search(r'^lock: *create', config, re.M):      # la copia se cortó
            if recuperacion.copying(self.node):
                raise RuntimeError(f'el clon {clone} todavía se está copiando')
            with politicas.grant(clone):
                self.node.pct('unlock', str(clone))
        with politicas.grant(clone):
            try:
                self.node.pct('stop', str(clone))
            except RuntimeError:
                pass                    # ya estaba parado
            # Lo copiado a medias no llega a constar en su configuración.
            self.node.pct('destroy', str(clone), '--purge', '--destroy-unreferenced-disks', '1')

    # --- sitio --------------------------------------------------------------
    def room(self, config):
        """Por qué no cabe un clon, o None si cabe."""
        size, name = size_mb(config), storage(config)
        if not size or not name:
            return 'no sé cuánto ocupa el CT, así que no se clona'
        rows = self.node.host('pvesm', 'status', '--storage', name).splitlines()[1:]
        try:
            free = int(rows[0].split()[5]) // 1024
        except (IndexError, ValueError):
            return f'no puedo leer el espacio libre de {name}'
        need = int(size * 1.2) + RESERVE_MB
        if free < need:
            return f'poco espacio en {name}: hacen falta {need} MB y hay {free} MB'
        return None

    # --- la prueba ----------------------------------------------------------
    def probe(self, ct, plan, note=lambda step, **data: None):
        """Clona, aplica el plan sin red y dice si todo sigue en pie. Siempre borra el clon.

        plan: online (órdenes que descargan, con red), start (órdenes ya sin red), services (los
        que se paran antes de abrir la red), resources (pct set del clon), check (comprobación
        propia: recibe el CT clon y devuelve problemas). note: apunta cada paso en el historial.
        """
        began = self.clock()
        try:
            self.sweep()
            config = self.node.pct('config', str(ct))
            why = self.room(config)
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
            why = str(exc)[-200:]
        if why:
            return self.report(False, False, [f'No se ha probado: {why}.'], began)
        snapshot, clone, notes, log, watch = f'sandbox_{int(began)}', None, [], '', None
        token, tested = secrets.token_hex(8), False     # hasta aplicar el cambio no se prueba nada
        try:
            note('snapshot', snapshot=snapshot)
            self.node.snapshot(ct, snapshot)
            clone = int(self.node.host('pvesh', 'get', '/cluster/nextid').strip())
            note('clon', clon=clone)
            watch = self.guarded(ct, clone)
            with watch, politicas.grant(clone):
                self.copy(ct, clone, ['--snapname', snapshot, '--hostname', f'{PREFIX}{ct}',
                                      '--description', f'{MARK} {token}'])
                self.node.pct('set', str(clone), '--net0', network(config, up=False))
                if plan.get('resources'):
                    self.node.pct('set', str(clone), *plan['resources'])
                self.node.pct('start', str(clone))
                self.sleep(BOOT)
                self.node.run(clone, 'rm', '-f', '/etc/infra/key')     # que no se anuncie al monitor
                self.node.run(clone, 'sh', '-c', SILENT)
                before = self.node.health(clone)
                tested = True
                self.settle(clone, config, plan)
                self.sleep(plan.get('settle', BOOT))
                notes += self.judge(before, self.node.health(clone))
                if plan.get('check'):
                    notes += plan['check'](clone)
            ok = not notes
        except subprocess.TimeoutExpired as exc:   # no dice nada del cambio: queda sin probar
            step = ' '.join(map(str, exc.cmd))[:120]
            ok, tested = False, False
            notes = [f'No se ha probado: una orden tardó más de {round(exc.timeout)} s ({step}).']
        except (RuntimeError, OSError, ValueError, KeyError, IndexError) as exc:
            if isinstance(exc, Unproven) or OFFLINE.search(str(exc)):
                tested = False
            ok, notes = False, [('' if tested else 'No se ha probado: ') + str(exc)[-300:]]
            log = getattr(exc, 'detail', '')
        finally:
            left = self.cleanup(ct, snapshot, clone, token)
        if watch and watch.stopped:         # lo que fallara después de pararlo no dice nada del cambio
            ok, tested, log = False, False, ''
            notes = ['No se ha probado: Se ha parado porque otros equipos lo estaban notando. Se repetirá en otro momento.']
        # «left»: hay algo que borrar todavía; el bot lo reintenta en cada vuelta
        # «log»: el final del registro de la orden que falló, para quien tenga que corregirla
        # «parada»: no la ha fallado; se paró para no molestar y hay que repetirla
        return dict(self.report(ok, tested, notes + left, began), left=bool(left), log=log, parada=bool(watch and watch.stopped))

    def guarded(self, ct, clone):
        """Quien mira si la prueba molesta a los demás: frena el clon y, si no basta, lo para."""
        def stop():
            with politicas.grant(clone):
                try:
                    self.node.pct('stop', str(clone))
                except RuntimeError:                # todavía se está copiando
                    self.node.host('pkill', '-f', f'pct clone {ct} {clone} ')
        return self.watch(ct, 'Prueba en un clon', own=(ct, clone), brake=lambda: impacto.slow_down(clone), stop=stop,
                          loosen=lambda: impacto.slow_down(clone, off=True), health=self.node.health, judge=self.judge)

    def copy(self, ct, clone, options):
        """El clon comparte el disco de la instantánea y solo guarda lo que cambia: segundos, sin copiar nada.

        Copiarlo entero tenía el disco ocupado una hora. Donde no se puede compartir, se copia despacio.
        """
        try:
            self.node.pct('clone', str(ct), str(clone), '--full', '0', *options)
        except RuntimeError as exc:
            if not re.search(r'linked clone', str(exc), re.I):
                raise
            self.node.pct('clone', str(ct), str(clone), '--full', '1', '--bwlimit', str(SLOW), *options)

    def settle(self, clone, config, plan):
        quiet = ['docker stop $(docker ps -q) 2>/dev/null || true']
        quiet += [f'systemctl stop {name}' for name in plan.get('services', [])]
        if plan.get('online'):
            for command in quiet:
                self.node.run(clone, 'sh', '-c', command, timeout=300)
            self.connect(clone, config)
            try:
                for command in plan['online']:
                    self.node.run(clone, 'sh', '-c', command, timeout=3 * 3600)
            finally:
                self.node.pct('set', str(clone), '--net0', network(config, up=False))
        for command in plan.get('start', []):
            self.node.run(clone, 'sh', '-c', command, timeout=1800)

    def connect(self, clone, config):
        self.node.pct('set', str(clone), '--net0', network(config, up=True))
        self.sleep(5)
        self.node.run(clone, 'sh', '-c',
                      'dhclient -1 eth0 2>/dev/null || udhcpc -q -i eth0 2>/dev/null || '
                      'networkctl reload 2>/dev/null || true', timeout=60)
        for _ in range(6):
            if self.node.run(clone, 'sh', '-c', 'ip -4 route show default').strip():
                return
            self.sleep(5)
        raise Unproven('el clon no consigue red para descargar')

    def cleanup(self, ct, snapshot, clone, token):
        left, errors = [], (RuntimeError, OSError, subprocess.TimeoutExpired)
        if clone is not None:
            try:
                self.destroy(clone, token)
            except errors as exc:
                left.append(f'No se ha podido borrar el clon {clone}: {str(exc)[-100:]}')
        try:
            self.node.pct('delsnapshot', str(ct), snapshot)
        except errors as exc:
            left.append(f'No se ha podido borrar el snapshot {snapshot}: {str(exc)[-100:]}')
        return left

    def report(self, ok, tested, notes, began):
        minutes = max(1, round((self.clock() - began) / 60))
        return dict(ok=ok, tested=tested, notes=notes, minutes=minutes)


def main():
    import importlib.util
    from pathlib import Path
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('accion', choices=('probar',))
    parser.add_argument('ct', type=int)
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    path = next((p for p in (here / 'analisis-central.py', here / 'inventory/analisis-central.py')
                 if p.is_file()), None)
    if not path:
        raise SystemExit('Falta analisis-central.py junto a este script.')
    spec = importlib.util.spec_from_file_location('central', path)
    central = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(central)
    import fcntl
    with open('/run/analisis-cve.lock', 'w') as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        node = central.Node()
        with central.rules(node).permit(args.ct, 'prueba', 'consola', 'prueba a mano') as op:
            result = Sandbox(node, central.worse).probe(args.ct, dict(online=[], start=[]), op.step)
            op.finish('probado' if result['ok'] else 'sin pasar', '; '.join(result['notes']))
    print('Probado' if result['tested'] else 'Sin probar', '·', 'bien' if result['ok'] else 'MAL',
          '·', f"{result['minutes']} min")
    for note in result['notes']:
        print(' -', note)
    sys.exit(0 if result['ok'] else 1)


if __name__ == '__main__':
    main()
