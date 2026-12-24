#!/usr/bin/env python3
"""Avisa de parches y versiones nuevas y los aplica cuando lo confirmas desde Telegram.

En el nodo Proxmox, junto a analisis-central.py:
    python3 /root/aprobaciones.py instalar | github | estado | revertir
    python3 /root/aprobaciones.py historial [CT] | desbloquear CT | ocupado
    python3 /root/aprobaciones.py pausar [24h] | reanudar | verificar-copias

Puede ser el mismo bot de los avisos (es el único que escucha pulsaciones) o uno propio.
"""
import argparse
import contextlib
import getpass
import hashlib
import html
import importlib.util
import json
import re
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ajustes
import historial
import politicas
import recuperacion
from bot import impacto
from bot.comprobacion import Comprobacion
from bot.comun import AGENTS, APPS, CARRY_EVERY, CFG, DEPLOY, RELAY_EVERY, SCAN_EVERY, github, now_or_never, shared_lock
from bot.actividad import Actividad
from bot.autocorreccion import Autocorreccion, console, self_check
from bot.ciclo import Ciclo
from bot.copias import Copias
from bot.dependencias import Dependencias
from bot.despliegues import Despliegues
from bot.diagnostico import Diagnostico
from bot.cuaderno import Cuaderno
from bot.cobertura import Cobertura
from bot.cuota import Cuotas
from bot.ejecutor import Ejecutor
from bot.guardia import Guardia
from bot.investigador import Investigador
from bot.mandos import HOW, Mandos, duration, moment
from bot.limpieza import Limpieza
from bot.propias import Propias
from bot.sistema import Sistema
from bot.plataforma import Plataforma
from bot.programacion import Programacion
from bot.propuestas import Propuestas
from bot.retroportes import Retroportes
from bot.reversion import Reversion
from bot.rutas import Rutas
from bot.sincronia import Sincronia
from bot.telegram import Telegram, bot, illustrated, render_in_monitoring
from bot.textos import reason
from bot.tandas import Tandas
from bot.vigencia import Vigencia

CONFIG = Path('/root/.aprobaciones.json')
STATE = Path('/var/lib/aprobaciones/estado.json')
UNIT = Path('/etc/systemd/system/aprobaciones.service')


class Service(Telegram, Despliegues, Plataforma, Propias, Limpieza, Sistema, Retroportes, Programacion, Tandas, Propuestas, Ciclo, Rutas, Diagnostico, Mandos, Copias, Sincronia, Actividad, Investigador, Comprobacion, Dependencias, Reversion, Ejecutor, Vigencia, Cuotas, Cobertura, Cuaderno, Guardia, Autocorreccion):
    """El bot: sus piezas están en bot/ y aquí queda lo que las une."""
    order = dict(who='boton')         # quién ha pedido lo que se está haciendo
    giving = None                     # la tarjeta que se está aplicando

    def __init__(self, central, node, post, user, state, latest=github, lock=shared_lock,
                 sleep=time.sleep, save=lambda: None, hub=None, token='', box=None, quiet=None,
                 trylock=None, clock=time.time):
        self.central, self.node, self.post, self.user = central, node, post, user
        self.state, self.latest, self.lock, self.sleep, self.save = state, latest, lock, sleep, save
        self.hub, self.token, self.box = hub, token, box
        # con el nodo cargado, lo que necesita un clon espera al siguiente turno
        self.quiet = quiet or (lambda: ajustes.calm(CFG['carga']['maxima'], 0) and not impacto.pressed())
        self.said = []
        self.pushed = 0
        self.policy, self.outbox = central.rules(node), historial.Outbox()
        self.trylock, self.clock = trylock or (now_or_never if lock is shared_lock else lock), clock
        self.policy.journal.written = lambda: self.still_alive(self.clock())        # una cadena de cambios dura horas sin volver a la cola
        self.carried = self.relayed = 0
        self.swept = False
        self.remember()
        self.asking, self.claiming, self.claimed = threading.Lock(), threading.Lock(), []

    def machines(self):
        """Los CT con agente y, al final, el de Monitoring."""
        return self.node.eligible() + self.node.monitoring()

    def permit(self, ct, kind, reason='', **data):
        return self.policy.permit(ct, kind, reason=reason, **self.facts(), **data)

    def facts(self):
        """Quién lo pide y, si estaba programado, la hora de ahora: puede haber esperado mucho."""
        order = dict(self.order)
        if 'base' in order:
            order['now'] = order.pop('base') + self.clock()
        return order

    def locked(self, ct):
        found = self.policy.blocks()
        return politicas.ALL in found or str(ct) in found

    def recover(self, now):
        """Lo que un corte dejó a medias, si nadie está trabajando ahora mismo en el nodo."""
        self.pick_up(now)
        self.finish_merged(now)

    def pick_up(self, now):
        card = self.state.pop('running', None)
        if card:
            offer = card['offer']
            self.state['cortada'] = card        # cuando esté todo cerrado, finish_merged() mira si se puede seguir
            if 'pin' in offer:          # la misma no se repite sola: se ofrece con botón
                self.state.setdefault('vetoed', {})[f"{offer['kind']}:{offer['target']}"] = offer['pin']
            self.forget('', offer)
            if card.get('message'):
                self.edit(card['message'], offer['text'] + '\n\n⚠️ Se cortó a medias: mira el aviso.',
                          sure=True)
        if self.swept and not self.policy.journal.open():
            return
        with contextlib.suppress(BlockingIOError), self.trylock():
            recuperacion.recover(self.node, self.policy, self.sleep, now)
            if self.box and not self.swept:
                self.box.sweep()        # un clon que quedó de un corte no se queda para siempre
            self.swept = recuperacion.tidy(self.node, self.policy)

    def attempt(self, task, now):
        """Que falle una tarea no deja sin botones ni sin avisos al resto."""
        try:
            self.still_alive(self.clock())
            task(now)
            return True
        except Exception as exc:
            print(f'{task.__name__}:', type(exc).__name__, getattr(exc, 'code', ''), str(exc)[-200:],
                  file=sys.stderr, flush=True)
            return False

    def turn(self, now):
        self.attempt(self.recover, now)
        self.attempt(self.deliver, now)
        self.attempt(self.tell_guardian, now)
        self.attempt(self.pause_watch, now)
        self.attempt(self.tidy, now)
        if now - self.carried >= CARRY_EVERY:
            self.carried = now
            self.attempt(self.relay, now)
        if now - self.relayed >= RELAY_EVERY:
            self.relayed = now
            if self.attempt(self.drain, now):       # quizá hayas pedido pausa: probar en un clon también espera
                self.attempt(self.projects, now)
            self.attempt(self.closing, now)
        # Sin Telegram no se buscan novedades: probarlas en un clon para no poder contarlas sobra.
        if now - self.state.get('scanned', 0) >= SCAN_EVERY and self.attempt(self.drain, now):
            done = [self.attempt(task, now) for task in (
                self.discover, self.scan, self.new_images, self.new_rebuilds, self.new_fixes, self.new_exploited,
                self.new_copy_failures, self.new_spares, self.new_releases, self.new_platform, self.new_homegrown, self.assign)]
            self.state['scanned'] = now if all(done) else now - SCAN_EVERY + 3600     # otra vez en una hora
        self.attempt(self.diagnose, now)
        self.attempt(self.carry_out, self.clock())
        self.attempt(self.look_after_fixes, self.clock())
        self.attempt(self.weekly_copies, self.clock())
        self.attempt(self.run_due, self.clock())
        self.attempt(self.sync, self.clock())
        if not self.attempt(self.poll, self.clock()):
            self.sleep(20)


def load_central():
    here = Path(__file__).resolve().parent
    path = next((p for p in (here / 'analisis-central.py', here / 'inventory/analisis-central.py')
                 if p.is_file()), None)
    if not path:
        raise SystemExit('Falta analisis-central.py junto a este script.')
    spec = importlib.util.spec_from_file_location('central', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_private(path, data):
    historial.write_atomic(path, json.dumps(data, ensure_ascii=False))


def version():
    """La huella del programa y de los ajustes."""
    here, text = Path(__file__).resolve().parent, json.dumps(CFG, sort_keys=True, default=str)
    files = [Path(__file__).resolve(), *sorted((here / 'bot').glob('*.py'))]
    return hashlib.sha256(b''.join(f.read_bytes() for f in files) + text.encode()).hexdigest()[:16]


def renewed(state, current):
    """Con otro programa u otros ajustes puede haber algo nuevo que ofrecer: se busca ya."""
    if state.get('version') != current:
        state.update(version=current, version_desde=int(time.time()), scanned=0)


def read_state(path):
    """Lo que el bot recordaba. Si el fichero está dañado se aparta y se empieza de cero: lo
    pendiente se vuelve a ofrecer, y los bloqueos van en otro sitio."""
    try:
        state = json.loads(path.read_text(encoding='utf-8'))
        if isinstance(state, dict):
            return state
    except FileNotFoundError:
        return {}
    except (ValueError, OSError):
        pass
    path.replace(path.with_name('estado.roto.json'))
    historial.Outbox().put('🟠 <b>El bot ha perdido su memoria</b>\nSu fichero de estado estaba dañado y se '
                           'ha apartado. Volverán a llegar los avisos de lo pendiente.')
    return {}


def unit(script):
    return ('[Unit]\nDescription=Actualizar desde Telegram\nAfter=network-online.target\n'
            f'Wants=network-online.target\n\n[Service]\nExecStart=/usr/bin/python3 {script} servicio\n'
            'Restart=always\nRestartSec=30\n\n[Install]\nWantedBy=multi-user.target\n')


def github_api(token):
    def call(method, path, body=None):
        request = urllib.request.Request(
            'https://api.github.com' + path, None if body is None else json.dumps(body).encode(),
            {'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json',
             'User-Agent': 'monitoring'}, method=method)
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    return call


def share_token(node, token):
    """El CT de agentes usa el mismo: por la entrada, sin pasar por la línea de órdenes."""
    ct = next((ct for ct, name in node.eligible() if name == AGENTS), None)
    if ct is None:
        return False
    node.run(ct, 'sh', '-c', 'cat > /etc/agente/token && cat /etc/agente/token '
                             '> /etc/agente/escritura', input=token)
    return True


def add_github():
    if not CONFIG.exists():
        raise SystemExit('Primero: aprobaciones.py instalar')
    print('Token de GitHub de tus repositorios, con «Contents» y «Pull requests» de escritura.\n'
          'Sirve el mismo que usa el agente.')
    token = getpass.getpass('Token (no se muestra) > ').strip()
    call = github_api(token)
    for name, spec in DEPLOY.items():
        try:
            call('GET', f"/repos/{spec['repo']}/pulls?per_page=1")
            print(f'{name}: acceso correcto')
        except OSError as exc:
            raise SystemExit(f'{name}: GitHub responde {exc}. No se modifica nada.') from None
    write_private(CONFIG, dict(json.loads(CONFIG.read_text(encoding='utf-8')), github=token))
    shared = share_token(load_central().Node(), token)
    print('El agente usa ahora el mismo token.' if shared
          else 'AVISO: no encuentro el CT de agentes; su token no se ha cambiado.')
    subprocess.run(['systemctl', 'restart', 'aprobaciones.service'], check=True)
    print('Guardado. Las propuestas llegarán con el botón «Integrar y desplegar».')


def install():
    print('Vale el bot de los avisos: su token está en @BotFather, /mybots, API Token.\n'
          'Antes de seguir, abre su chat y escribe /start.')
    token = getpass.getpass('Token del bot (no se muestra) > ').strip()
    if not re.fullmatch(r'\d+:[\w-]+', token):
        raise SystemExit('Token con formato incorrecto. No se modifica nada.')
    post = bot(token)
    try:
        print('Bot verificado: @' + post('getMe', {})['username'])
        for row in post('getUpdates', {'limit': 30}):
            sender = row.get('message', {}).get('from', {})
            if sender:
                print('  Usuario encontrado:', sender['id'], sender.get('first_name', ''))
    except OSError:
        raise SystemExit('Telegram no respondió. Comprueba el token y la conexión.') from None
    user = input('Tu ID numérico (el único que podrá pulsar) > ').strip()
    if not user.isdigit():
        raise SystemExit('ID incorrecto. No se modifica nada.')
    load_central()
    kept = json.loads(CONFIG.read_text(encoding='utf-8')) if CONFIG.exists() else {}
    write_private(CONFIG, dict(kept, token=token, user=int(user)))
    UNIT.write_text(unit(Path(__file__).resolve().as_posix()), encoding='utf-8')
    subprocess.run(['systemctl', 'daemon-reload'], check=True)
    subprocess.run(['systemctl', 'enable', 'aprobaciones.service'], check=True)
    # «restart» y no «--now»: al reinstalar hay que leer la configuración nueva.
    subprocess.run(['systemctl', 'restart', 'aprobaciones.service'], check=True)
    import guardian
    guardian.install()
    print('Instalado. En unos minutos llegará lo pendiente, con sus botones.')


def revert():
    subprocess.run(['systemctl', 'disable', '--now', 'atalaya-guardian.timer', 'aprobaciones.service'], check=False)
    for path in (UNIT, CONFIG, STATE):
        path.unlink(missing_ok=True)
    subprocess.run(['systemctl', 'daemon-reload'], check=True)
    print('Desinstalado.')


def report():
    """Solo lee: ni instala, ni refresca listas, ni envía nada."""
    central = load_central()
    node = central.Node()
    service = Service(central, node, None, 0, {})
    cts = dict(node.eligible())
    for ct, machine in cts.items():
        try:
            count = len(central.security_updates(node.simulation(ct)))
            print(f'CT {ct} · {machine}: {count} parches de seguridad pendientes')
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            print(f'CT {ct} · {machine}: ERROR {exc}')
    for name, spec in APPS.items():
        have = published = None
        with contextlib.suppress(RuntimeError, subprocess.TimeoutExpired):
            have = service.installed(name) if spec['ct'] in cts else None
        with contextlib.suppress(OSError, ValueError, KeyError):
            published = github(name)
        print(f"{spec['title']}: instalada {have or 'NO SE PUEDE LEER'}, "
              f"publicada {published or 'sin respuesta de GitHub'}")


def serve():
    config = json.loads(CONFIG.read_text(encoding='utf-8'))
    central = load_central()
    STATE.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    state = read_state(STATE)
    renewed(state, version())
    import sandbox
    node, writing = central.Node(), threading.Lock()

    def save():         # también lo pide el hilo que contesta a los mandos
        with writing:
            write_private(STATE, state)

    post = illustrated(bot(config['token']), render_in_monitoring, state, save, CFG.get('telegram_modo', 'grafico'))
    service = Service(central, node, post, config['user'], state,
                      box=sandbox.Sandbox(node, central.worse) if sandbox.enabled(CFG) else None,
                      save=save,
                      hub=github_api(config['github']) if config.get('github') else None,
                      token=config.get('github', ''))
    with contextlib.suppress(OSError):
        service.menu()
    threading.Thread(target=service.attend, daemon=True).start()
    threading.Thread(target=service.broadcast, daemon=True).start()
    threading.Thread(target=service.ponder, daemon=True).start()
    while True:
        service.turn(time.time())


def rules():
    central = load_central()
    return central.rules(central.Node())


def history(ct):
    print('\n'.join(rules().journal.lines(int(ct) if ct else None)) or 'No hay nada apuntado.')


def unblock(ct):
    """Lo mismo que el botón «Ya lo he revisado»."""
    policy = rules()
    found = policy.stored()
    wanted = list(found) if ct == 'todo' else [ct] if ct in found else []
    if not wanted:
        raise SystemExit('Bloqueados: ' + (', '.join(found) or 'ninguno')
                         + '. Uso: aprobaciones.py desbloquear CT | todo')
    for one in wanted:
        lock = policy.unblock(one, 'consola')
        print(f"CT {one}: desbloqueado ({lock.get('motivo', '')})")


def pause_from_console(text):
    """Lo mismo que escribir /pausar o /reanudar."""
    seconds = duration(text)
    if not seconds:
        raise SystemExit(re.sub('<[^>]+>', '', HOW))
    until = time.time() + seconds
    rules().pause(until, 'consola')
    print(f'En pausa hasta el {moment(until)}. Para quitarla antes: aprobaciones.py reanudar')


def resume_from_console():
    print('Pausa quitada.' if rules().resume('consola') else 'No había ninguna pausa.')


def verify_copies():
    """Restaura ahora las últimas copias en un clon. El resultado también llega por Telegram."""
    import sandbox
    central = load_central()
    node = central.Node()
    service = Service(central, node, None, 0, {}, box=sandbox.Sandbox(node, central.worse))
    card = service.verify('consola')
    service.outbox.put(card)            # lo entrega el servicio, que es quien habla con Telegram
    print(re.sub('<[^>]+>', '', html.unescape(card)))


def busy():
    """¿Se está cambiando algo ahora? Termina con 3 si es así: no es momento de reiniciar."""
    try:
        with now_or_never():
            print('Libre.')
    except BlockingIOError:
        journal = rules().journal
        pending = journal.open()
        for op in pending:
            print(f"En marcha: CT {op.get('ct')} · {op.get('tipo')}")
        if not journal.path.exists():       # lo lleva una versión anterior, que no apuntaba nada
            print('El nodo está trabajando.')
        if pending or not journal.path.exists():
            raise SystemExit(3) from None
        print('Solo se está analizando: se puede reiniciar.')


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    actions = {'instalar': install, 'github': add_github, 'estado': report, 'revertir': revert,
               'servicio': serve, 'historial': history, 'desbloquear': unblock, 'ocupado': busy,
               'pausar': pause_from_console, 'reanudar': resume_from_console, 'verificar-copias': verify_copies,
               'correcciones': console, 'cerebro': self_check}
    parser.add_argument('accion', choices=actions)
    parser.add_argument('ct', nargs='?', default='')
    args = parser.parse_args()
    actions[args.accion](*([args.ct] if args.accion in ('historial', 'desbloquear', 'pausar', 'correcciones') else []))


if __name__ == '__main__':
    main()
