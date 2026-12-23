"""Lo que se sabe de cada equipo, siempre al día.

Cada cambio deja una anotación en una cola guardada en disco. De ahí salen el análisis del equipo,
la comprobación de que los datos han llegado a Prometheus y el resultado que se cuenta en Telegram.
Lo que falle se repite, cada vez más espaciado. El cambio no se repite nunca: solo ponerse al día.
"""
import contextlib
import html
import json
import os
import sys
import time

import historial
import politicas

from . import afectados, comprobacion, fallos
from .comun import MONITOR

WAITS = (60, 300, 900, 3600)    # entre intentos; después, cada hora
TELL = 4                        # intentos fallidos antes de avisar
SETTLE = 90                     # lo que tarda un dato en llegar: informe y lectura de Prometheus
HOUR = 3600
GIVE_UP = 7 * 86400             # de un equipo que ya no está
CHECKING = '🔎 Comprobando sus fallos y poniendo al día los paneles…'
# Cuándo se escribió la lista de fallos que tiene Prometheus de cada equipo.
ASK = ("import json,urllib.request as u;print(json.dumps([float(r['value'][1]) for r in json.load(u.urlopen("
       "'http://prometheus:9090/api/v1/query?query=infra_aviso_ts',timeout=10))['data']['result']]))")


class Cola:
    """La cola en disco. La comparten el bot y los parches de la noche."""

    def __init__(self):
        self.path = historial.folder() / 'cola.json'

    def _load(self):
        found = fallos.load(self.path) or {}
        return dict(numero=found.get('numero', 0), pendientes=found.get('pendientes', {}), equipos=found.get('equipos', {}))

    @contextlib.contextmanager
    def _change(self):
        with historial.alone('cola'):
            data = self._load()
            yield data
            historial.write_atomic(self.path, json.dumps(data, ensure_ascii=False))

    def pending(self):
        return self._load()['pendientes']

    def machines(self):
        """Por equipo: cuándo fue el último análisis, el último cambio y la última sincronización."""
        return self._load()['equipos']

    def get(self, ct):
        return self.pending().get(str(ct))

    def put(self, ct, why, now, since=None, op='', changed=True, expected=()):
        """Ese equipo ha cambiado, o hay algo nuevo que saber de él. Varios seguidos se atienden con un solo análisis."""
        with self._change() as data:
            old = data['pendientes'].get(str(ct), {})
            data['numero'] += 1
            data['pendientes'][str(ct)] = dict(
                numero=data['numero'], ct=int(ct), motivo=why, op=op, hecho=now, fase='analizar', intentos=0,
                siguiente=now, desde=min(old.get('desde', now), now if since is None else since),
                esperado=list(dict.fromkeys([*old.get('esperado', []), *expected])),
                **{k: old[k] for k in ('mensaje', 'texto', 'avisado') if k in old})
            if changed:
                data['equipos'].setdefault(str(ct), {})['cambio'] = int(now)

    def analyzed(self, ct, started, mark=''):
        """Hay un análisis que empezó en «started». Con «mark» falta comprobar que llega al panel."""
        with self._change() as data:
            item = data['pendientes'].get(str(ct))
            seen = data['equipos'].setdefault(str(ct), {})
            seen['analisis'] = max(int(started), seen.get('analisis', 0))
            if item and item['fase'] == 'analizar' and item['hecho'] > started:
                return                          # es de antes del cambio: no dice nada de él
            if mark:
                data['numero'] += 1
                data['pendientes'][str(ct)] = dict(
                    item or dict(ct=int(ct), motivo='análisis', op='', hecho=started, desde=started),
                    numero=data['numero'], fase='confirmar', marca=mark, analizado=started, intentos=0, siguiente=started)
            elif item and item['fase'] == 'analizar':
                data['pendientes'].pop(str(ct))

    def later(self, ct, now, why='', count=True):
        """No ha podido ser: se deja para más tarde. Devuelve cuántas veces van."""
        with self._change() as data:
            item = data['pendientes'].get(str(ct))
            if not item:
                return 0
            if count:
                item['intentos'] += 1
                item['error'] = historial.redact(str(why), names=True)[-200:]
            item['siguiente'] = now + (WAITS[min(item['intentos'], len(WAITS)) - 1] if count else HOUR)
            return item['intentos']

    def update(self, ct, **more):
        with self._change() as data:
            if str(ct) in data['pendientes']:
                data['pendientes'][str(ct)].update(more)

    def finish(self, ct, now, synced=True, only=None):
        """Ya está. Con «only», si entretanto no ha entrado otra cosa de ese equipo."""
        with self._change() as data:
            if only is not None and data['pendientes'].get(str(ct), {}).get('numero', only) != only:
                return
            item = data['pendientes'].pop(str(ct), None) or {}
            if synced:
                seen = data['equipos'].setdefault(str(ct), {})
                seen['sincronizado'] = int(now)
                if item.get('op'):
                    seen['ultima'] = dict(op=item['op'], resultado=item.get('resultado', ''))


def landed(item):
    """Sus datos ya están en el panel; puede faltar contarlo."""
    return bool(item.get('llegado')) and item['llegado'] == item.get('marca')


def note(ct, why, now, since=None, op='', changed=True, expected=()):
    """Como put(), pero sin estropear nunca el cambio que se está cerrando."""
    try:
        Cola().put(ct, why, now, since, op, changed, expected)
    except OSError as exc:
        print(f'cola del CT {ct}: {type(exc).__name__}', file=sys.stderr, flush=True)


@contextlib.contextmanager
def analysing(ct):
    """Deja dicho por dónde va el análisis. Si no se puede escribir, el análisis sigue igual."""
    path, since = historial.folder() / 'analizando.json', int(time.time())

    def say(done, total, what):
        with contextlib.suppress(OSError):
            historial.write_atomic(path, json.dumps(dict(ct=int(ct), hecho=done, total=total, que=str(what)[:80],
                                                         pid=os.getpid(), desde=since), ensure_ascii=False))
    try:
        yield say
    finally:
        with contextlib.suppress(OSError):
            path.unlink(missing_ok=True)


def under_analysis(now):
    """El análisis en marcha, o None. El que se cortó a medias no cuenta."""
    found = fallos.load(historial.folder() / 'analizando.json')
    if not found:
        return None
    if found['pid'] != os.getpid() and not os.path.exists(f"/proc/{found['pid']}"):
        return None
    return found


def levels(rows):
    """«2 críticos y 5 altos» de unas fichas."""
    count = {level: sum(r['prioridad'] == level for r in rows) for level in ('critica', 'alta')}
    names = dict(critica=('crítico', 'críticos'), alta=('alto', 'altos'))
    return ' y '.join(f"{n} {names[level][n != 1]}" for level, n in count.items() if n)


def verdict(ct, since, expected=()):
    """Lo que ha cambiado de verdad, comprobado fallo a fallo con el último análisis."""
    if not fallos.read(ct):
        return '✅ Paneles al día.'
    found, left = fallos.outcome(ct, since), levels(fallos.once(fallos.read(ct)['fallos']))       # lo mismo que cuenta el panel
    gone, more = found['resueltos'], levels(found['resueltos'])
    lines = [f"✅ Comprobado con un análisis nuevo: {len(gone)} {'fallo eliminado' if len(gone) == 1 else 'fallos eliminados'}"
             + (f' ({more})' if more else '') + '.' if gone else
             '✅ Comprobado con un análisis nuevo: no se ha eliminado ningún fallo.']
    lines.append(f'Quedan {left}.' if left else 'No queda ninguno crítico ni alto.')
    lines += filter(None, [afectados.told(afectados.tally(afectados.census(fallos.records(ct))))])
    for name, one, many in (('nuevos', 'Ha entrado 1 fallo nuevo', 'Han entrado {} fallos nuevos'),
                            ('reaparecidos', 'Ha vuelto 1 fallo ya corregido', 'Han vuelto {} fallos ya corregidos')):
        rows = found[name]
        if rows:
            more = levels(rows)
            lines.append('⚠️ ' + (one if len(rows) == 1 else many.format(len(rows))) + (f' ({more})' if more else '') + '.')
    left = comprobacion.unkept(ct, expected)
    if left:
        lines.append(f'⚠️ Tenía que quitar {comprobacion.named(left)} y sigue ahí: queda abierto.')
    blind = {r['componente'] for r in found['sin_analizar']}
    if blind:
        lines.append(f"⚠️ Sin analizar, y no se da por limpio: {', '.join(sorted(blind))[:200]}.")
    return '\n'.join(lines)


class Sincronia:
    ask_after = 0

    def listed(self, ct, old=False):
        """Todos los fallos de un equipo, de su último análisis completo. None si nunca se ha analizado.

        «old» admite uno viejo: vale para avisar de algo malo, nunca para decir que está limpio."""
        rows = fallos.listed(ct, self.clock(), old)
        if rows is None:            # de antes de guardarlos enteros: el resumen que tiene el equipo
            text = self.node.read(ct, self.central.FINDINGS)
            rows = [dict(row, equipo=ct) for row in json.loads(text)] if text else None
        return rows

    def show(self, dot, ct):
        """Pone al día lo que se sabe del CT recién cambiado. Siempre después de avisar."""
        for _ in range(SETTLE // 10):
            item = Cola().get(ct)
            if not item or item['intentos'] or self.catch_up(item, self.clock(), self.lock):
                return
            self.sleep(10)

    def sync(self, now):
        """Lo que quede pendiente de poner al día, sin esperar a nadie."""
        for item in list(Cola().pending().values()):
            if item['siguiente'] <= now:
                self.catch_up(item, now, self.trylock)

    def catch_up(self, item, now, lock):
        """Un paso de un equipo: analizarlo o comprobar que sus datos han llegado. True si ya está."""
        ct, cola = item['ct'], Cola()
        if ct not in dict(self.machines()):             # apagado o borrado: no es un fallo
            if now - item['hecho'] > GIVE_UP:
                cola.finish(ct, now, synced=False)
            cola.later(ct, now, count=False)
            return False
        if ct == MONITOR and not self.node.has_agent(ct):
            cola.finish(ct, now, synced=False)
            return True
        try:
            if item['fase'] == 'analizar':
                with lock():
                    started = self.clock()
                    self.central.analyze(self.node, ct)
                    cola.analyzed(ct, started)          # si no ha dejado nada que comprobar, ya está
                item = cola.get(ct) or dict(item, fase='')
                self.settle_promise(item)
                gone = len(fallos.outcome(ct, item['desde'])['resueltos'])
                cola.update(ct, resultado='1 vulnerabilidad eliminada' if gone == 1 else
                            f'{gone} vulnerabilidades eliminadas' if gone else 'Análisis de seguridad')
            if item['fase'] == 'confirmar' and not landed(item) and not self.arrived(item['marca']):
                if self.clock() - item['analizado'] < SETTLE:
                    return False
                self.node.send(ct)
                raise RuntimeError('Los datos no han llegado al panel.')
        except BlockingIOError:
            return False                                # hay otro trabajo en marcha
        except politicas.ERRORS as exc:
            print(f'poner al día el CT {ct}: {type(exc).__name__}', file=sys.stderr, flush=True)
            self.delayed(cola.get(ct) or item, cola.later(ct, self.clock(), exc))
            return False
        self.told(item, verdict(ct, item['desde'], item.get('esperado', ())))
        cola.finish(ct, self.clock(), only=item['numero'])
        if item.get('avisado'):
            self.notify(f'🟢 <b>{self.called(ct)}: datos recuperados</b>\nDatos al día en todos los paneles.')
        return True

    def confirm_arrivals(self, now):
        """Lo hace el hilo que lo cuenta, que nunca espera a nadie: ver si los datos ya están en el panel.

        Si no hay nada que decir de ellos, se cierra aquí; si lo hay, lo dice después el hilo principal."""
        waiting = [i for i in Cola().pending().values() if i['fase'] == 'confirmar' and not landed(i)]
        if not waiting or now < self.ask_after:
            return
        try:
            here, self.ask_after = self.received(), now + 10
        except politicas.ERRORS:                # quien reintenta y avisa es el hilo principal
            self.ask_after = now + 60
            return
        for item in waiting:
            if any(abs(float(item['marca']) - when) < 0.01 for when in here):
                if item['op'] or item.get('texto') or item.get('avisado'):
                    Cola().update(item['ct'], llegado=item['marca'])
                else:
                    Cola().finish(item['ct'], now, only=item['numero'])

    def settle_promise(self, item):
        """Deja escrito si el cambio ha quitado de verdad lo que la prueba dijo."""
        wanted = item.get('esperado')
        if not wanted or not any(op['id'] == item.get('op') for op in self.policy.journal.operations(item['ct'])):
            return              # sin su comienzo, un paso suelto parecería un cambio a medias
        left = comprobacion.unkept(item['ct'], wanted)
        if left:
            with self.lock():
                fallos.attempted(item['ct'], [fallos.key(row) for row in left], f"{item['motivo']}: se aplicó y el fallo sigue ahí", self.clock())
        self.policy.journal.write(id=item['op'], ct=item['ct'], suceso='paso', paso='verificado', cumple=not left,
                                  prometidos=len(wanted), faltan=[row['cve'] for row in left][:20])

    def arrived(self, mark):
        return any(abs(float(mark) - when) < 0.01 for when in self.received())

    def received(self):
        """Cuándo se generaron los datos que tiene ahora el panel."""
        text = self.node.run(MONITOR, 'sh', '-c', 'cd /opt/monitor-compose && exec docker compose exec -T collector '
                                                  'python -c "$1"', 'sh', ASK)
        return json.loads(text)

    def called(self, ct):
        return html.escape(dict(self.machines()).get(ct) or f'CT {ct}')

    def delayed(self, item, times):
        """El cambio está hecho; lo que falta es comprobarlo o enseñarlo."""
        ct = item['ct']
        if item['fase'] == 'confirmar':                 # el resultado ya se sabe, llegue o no al panel
            self.told(item, verdict(ct, item['desde'], item.get('esperado', ())))
        elif times == 1:
            self.told(item, '⏳ Aplicado, pendiente de verificar. Se volverá a intentar solo.')
        if times == TELL and not item.get('avisado'):
            Cola().update(ct, avisado=True)
            what = 'analizarlo' if item['fase'] == 'analizar' else 'llevar sus datos al panel'
            self.notify(f"🟠 <b>{self.called(ct)}: panel sin actualizar</b>\nNo se ha podido {what} después de {times} intentos. "
                        'Lo que se haya aplicado sigue aplicado y no se repite: solo falta ponerlo al día. '
                        'Se sigue intentando cada hora.')

    def told(self, item, result):
        """El resultado, en la misma tarjeta que contó el cambio."""
        text = item.get('texto')
        if not text:
            return self.outbox.amend(item['ct'], lambda old: old.replace(CHECKING, html.escape(result)))
        if item.get('mensaje') and item.get('dicho') != result:
            Cola().update(item['ct'], dicho=result)
            self.edit(item['mensaje'], text.replace(CHECKING, html.escape(result)), item.get('botones'), sure=True)
