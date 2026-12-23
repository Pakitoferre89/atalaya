"""Qué se puede cambiar en cada CT y qué no. Parches, aplicaciones, imágenes, despliegues, pruebas
en clon, altas de agentes y borrado de snapshots preguntan aquí antes de tocar nada.

    with policy.permit(112, 'parches', 'noche', 'openssl 1 → 2') as op:
        op.step('snapshot', snapshot=nombre); ...; op.step('cambio'); ...; op.finish('hecho')

Un CT que no quedó bien se bloquea: no recibe nada, ni solo ni con botón, hasta que alguien diga
que lo ha revisado. El bloqueo está en disco (/var/lib/atalaya/bloqueos.json) y si no se puede
leer se dan por bloqueados todos.
"""
import collections
import contextlib
import datetime as dt
import json
import re
import subprocess
import time
from pathlib import Path

import ajustes
import historial
from bot import impacto

WARN, STOP = 85, 92             # % de almacenamiento: se avisa / no se cambia nada
AUTOMATIC = ('noche', 'programada')      # quién lo lanza sin que nadie pulse
PAUSE, LONGEST = 86400, 7 * 86400       # lo que dura una pausa si no se dice, y como mucho
UNREADABLE = float('inf')       # la pausa está en un fichero que no se puede leer
ALL = '*'                       # bloqueados todos: el registro no se podía leer
LEGACY = Path('/var/lib/aprobaciones/estado.json')       # donde el bot apuntaba «revisar» antes
CHANGES = {'set', 'stop', 'start', 'reboot', 'shutdown', 'destroy', 'rollback', 'snapshot',
           'delsnapshot', 'clone', 'unlock', 'resize'}
ERRORS = (RuntimeError, ValueError, KeyError, IndexError, OSError, subprocess.TimeoutExpired)
No = collections.namedtuple('No', 'code text')
_granted = collections.Counter()


class Refused(RuntimeError):
    def __init__(self, no):
        super().__init__(no.text)
        self.code, self.text = no


@contextlib.contextmanager
def grant(ct):
    """Mientras dura, se puede cambiar ese CT."""
    _granted[int(ct)] += 1
    try:
        yield
    finally:
        _granted[int(ct)] -= 1


def check(ct):
    """Lo llama cada orden que cambia un CT: sin permiso no se ejecuta."""
    if _granted[int(ct)] <= 0:
        raise Refused(No('permiso', f'CT {ct}: cambio sin permiso de la política; no se ha hecho.'))


class Policy:
    def __init__(self, cfg, node, excluded=(), old=None):
        self.cfg, self.node, self.excluded, self.old = cfg, node, set(excluded), old
        self.journal = historial.Journal()
        self.path = historial.folder() / 'bloqueos.json'
        self.pause_path = historial.folder() / 'pausa.json'

    # --- la hora de aplicar lo que pasó la prueba -------------------------------
    @property
    def margin(self):
        return ajustes.hour(self.cfg)[2]

    def next_window(self, now):
        """La próxima vez que toca aplicar, en la hora del nodo."""
        hour, minute, _ = ajustes.hour(self.cfg)
        day = dt.datetime.fromtimestamp(now)
        at = day.replace(hour=hour, minute=minute, second=0, microsecond=0)
        if at <= day:
            at += dt.timedelta(days=1)
        return at.timestamp()

    def on_time(self, at):
        """¿Se programó para la hora que hay puesta ahora?"""
        when = dt.datetime.fromtimestamp(at)
        return (when.hour, when.minute) == ajustes.hour(self.cfg)[:2]

    # --- la decisión ------------------------------------------------------------
    def decide(self, ct, kind, who='boton', now=None, at=None, trial=True, delivered=True):
        """None si se puede; si no, por qué no.

        Con botón también manda lo que protege los datos: bloqueo, actuación a medias y sitio.
        Lo automático cumple además las exclusiones y, si estaba programado, su hora, la prueba
        superada, el aviso entregado y el nodo tranquilo."""
        locks = self.blocks()
        lock = locks.get(ALL) or locks.get(str(ct))
        if lock:
            return No('bloqueado', f"Está bloqueado hasta que lo revises: {lock.get('motivo', '')}")
        try:
            pending = [op for op in self.journal.open() if op.get('ct') in (ct, None)]
        except OSError as exc:
            return No('ilegible', f'No se puede leer el historial ({exc}); no se toca nada.')
        if pending:
            return No('abierta', 'Tiene una actuación a medias sin resolver.')
        if kind != 'limpieza':          # borrar un snapshot libera sitio
            full = self.full(ct)
            if full:
                return No('almacen', full)
        if (who in AUTOMATIC or who == 'prueba') and kind != 'limpieza':
            until = self.paused(now)
            if until:
                return No('pausa', 'Atalaya está en pausa' + (
                    ': no se puede leer hasta cuándo.' if until == UNREADABLE else
                    dt.datetime.fromtimestamp(until).strftime(' hasta el %d/%m a las %H:%M.')))
        if who not in AUTOMATIC:
            return None
        if kind != 'alta' and ct == self.cfg.get('monitoring_ct') and not self.cfg.get('parchear_monitoring'):
            return No('monitoring', 'Monitoring solo se cambia con tu botón (parchear_monitoring).')
        if kind not in ('alta', 'limpieza') and ct in self.excluded | set(self.cfg.get('no_parchear') or ()):
            return No('excluido', 'Está excluido de lo automático (no_parchear).')
        if who == 'programada':
            now = time.time() if now is None else now
            if not trial:
                return No('prueba', 'No ha superado la prueba en un clon.')
            if not delivered:
                return No('aviso', 'Su aviso no se llegó a entregar.')
            if at is not None and not 0 <= now - at <= self.margin:
                return No('horario', 'Está fuera de su horario.')
            if ajustes.load5() > (self.cfg.get('carga') or {}).get('maxima', 5.0):
                return No('carga', 'El nodo está cargado.')
            if impacto.pressed():
                return No('carga', 'El disco o la memoria del nodo van muy justos.')
        return None

    def require(self, ct, kind, who='boton', **facts):
        """Lanza Refused si no se puede. Lo que se impide también queda en el historial."""
        no = self.decide(ct, kind, who, **facts)
        if no:
            if no.code not in ('excluido', 'monitoring', 'pausa'):       # eso ya se sabe
                with contextlib.suppress(OSError):
                    self.journal.note(ct, kind, who, 'impedida', no.text)
            raise Refused(no)

    @contextlib.contextmanager
    def permit(self, ct, kind, who='boton', reason='', now=None, at=None, **data):
        """El único camino para cambiar un CT: decide, lo apunta antes de empezar y, si algo se
        tuerce a medias sin que nadie lo resuelva, lo deja bloqueado."""
        self.require(ct, kind, who, now=now, at=at)
        op = self.journal.begin(ct, kind, who, reason, **data)
        # Una prueba la vigila sandbox.py, que sí puede pararla. Aquí solo se mide: un cambio no se corta a medias.
        watching = contextlib.nullcontext() if kind == 'prueba' or not isinstance(ct, int) else impacto.Vigia(ct, kind, own=(ct,))
        with watching, grant(ct):
            try:
                yield op
            except Exception as exc:
                if not op.closed and op.changed:
                    self.review(op, f'Se interrumpió a mitad del cambio: {str(exc)[-200:]}')
                elif not op.closed:
                    op.finish('sin cambios', str(exc)[-300:])
                raise
            if not op.closed:
                op.finish('sin cambios')

    def review(self, op, why, **data):
        """Queda para revisar a mano. El bloqueo se escribe antes de cerrar la actuación: si no se
        pudiera escribir, seguiría abierta, que también impide tocarlo."""
        self.block(op.ct, why, data.get('snapshot'), op.id)
        op.finish('revisar', why, **data)

    # --- pausa ---------------------------------------------------------------------
    def paused(self, now=None):
        """Hasta cuándo está parado lo automático, o None. Si no se puede leer, está parado."""
        now = time.time() if now is None else now
        try:
            until = int(json.loads(self.pause_path.read_text(encoding='utf-8'))['hasta'])
        except FileNotFoundError:
            return None
        except (OSError, ValueError, KeyError, TypeError):
            return UNREADABLE
        if until > now + LONGEST + 86400:       # nadie ha podido pedir eso: siempre tiene final
            return UNREADABLE
        return until if until > now else None

    def pause(self, until, who):
        historial.write_atomic(self.pause_path, json.dumps(dict(hasta=int(until), desde=int(time.time()))))
        with contextlib.suppress(OSError):
            self.journal.note(ALL, 'pausa', who, 'hecho', dt.datetime.fromtimestamp(until).strftime(
                'Nada automático hasta el %d/%m a las %H:%M'))

    def resume(self, who):
        """Quita la pausa; los bloqueos no los toca. Dice si había alguna."""
        try:
            self.pause_path.unlink()
        except FileNotFoundError:
            return False
        with contextlib.suppress(OSError):
            self.journal.note(ALL, 'reanudar', who, 'hecho', 'Lo automático vuelve a su hora')
        return True

    def over(self, now):
        """¿Acaba de terminar una pausa? Solo lo dice una vez."""
        if not self.pause_path.exists() or self.paused(now):
            return False
        self.pause_path.unlink(missing_ok=True)
        return True

    # --- bloqueos ----------------------------------------------------------------
    def blocks(self):
        try:
            found = json.loads(self.path.read_text(encoding='utf-8'))
            if not isinstance(found, dict) or not all(isinstance(v, dict) for v in found.values()):
                raise ValueError('formato desconocido')
            return found
        except FileNotFoundError:
            return self.first()
        except (OSError, ValueError):
            return {ALL: dict(motivo='el registro de bloqueos no se puede leer', desde=0)}

    def first(self):
        """La primera vez se traen las marcas «REVISAR» que hubiera de antes."""
        found, now = {}, int(time.time())
        for path in sorted(Path(self.old).glob('parches-*.json')) if self.old else []:
            ct = re.fullmatch(r'parches-(\d+)\.json', path.name)
            try:
                state = str(json.loads(path.read_text(encoding='utf-8')).get('estado', ''))
            except (OSError, ValueError, AttributeError):
                state = 'REVISAR A MANO: el resultado de sus últimos parches no se puede leer'
            if ct and state.startswith('REVISAR'):
                name = re.search(r'antes_(?:parches|app)_\d{12}', state)
                found[ct[1]] = dict(motivo=state, desde=now, snapshot=name and name[0])
        with contextlib.suppress(OSError, ValueError, AttributeError, TypeError):
            for ct in json.loads(LEGACY.read_text(encoding='utf-8')).get('revisar') or []:
                found.setdefault(str(ct), dict(motivo='quedó para revisar a mano', desde=now))
        with contextlib.suppress(OSError):
            self.save(found)
        return found

    def save(self, found):
        historial.write_atomic(self.path, json.dumps(found, ensure_ascii=False, indent=1))

    def _to_write(self):
        """Los bloqueos, para cambiarlos. El fichero que no se podía leer se guarda aparte."""
        found = self.blocks()
        if ALL in found and not found[ALL]['desde']:
            found[ALL]['desde'] = int(time.time())
            with contextlib.suppress(OSError):
                self.path.replace(self.path.with_name('bloqueos.roto.json'))
        return found

    def block(self, ct, why, snapshot=None, origin=None):
        with historial.alone('bloqueos'):
            found = self._to_write()
            found.setdefault(str(ct), dict(motivo=historial.redact(str(why), names=True)[:300],
                                           desde=int(time.time()), snapshot=snapshot, origen=origin))
            self.save(found)

    def stored(self):
        """Los bloqueos; si no se podían leer, desde ahora sí: todos bloqueados, por escrito."""
        found = self.blocks()
        if ALL in found and not found[ALL]['desde']:
            with historial.alone('bloqueos'):
                found = self._to_write()
                self.save(found)
        return found

    def told(self, ct):
        with historial.alone('bloqueos'):
            found = self._to_write()
            if ct in found:
                found[ct]['avisado'] = True
                self.save(found)

    def unblock(self, ct, who='boton'):
        """Lo ha revisado una persona. Cierra también lo que quedara a medias en ese CT."""
        with historial.alone('bloqueos'):
            found = self._to_write()
            lock = found.pop(str(ct), None)
            self.save(found)
        for op in self.journal.open():
            if str(ct) == str(op.get('ct')):
                self.journal.close(op['id'], op.get('ct'), 'cerrada a mano', 'Revisado a mano.')
        if lock:
            self.journal.note(int(ct) if str(ct).isdigit() else ct, 'desbloqueo', who, 'hecho',
                              'Revisado a mano: ' + str(lock.get('motivo', '')))
        return lock

    # --- sitio en el nodo ----------------------------------------------------------
    def pools(self):
        """Los thin pools de cada almacén: % de datos y de metadatos, que se llenan por separado."""
        named = json.loads(self.node.host('pvesh', 'get', '/storage', '--output-format', 'json'))
        thin = {row['storage']: (row.get('vgname'), row.get('thinpool')) for row in named
                if row.get('type') == 'lvmthin'}
        if not thin:
            return {}
        used = {}
        for line in self.node.host('lvs', '--noheadings', '--separator', '|', '-o',
                                   'vg_name,lv_name,lv_attr,data_percent,metadata_percent').splitlines():
            group, name, kind, data, meta = [part.strip() for part in line.split('|')]
            if kind.startswith('t'):
                used[group, name] = (float(data), float(meta))
        return {store: used.get(pool) for store, pool in thin.items()}

    def usage(self, *only, strict=True):
        """[(almacén, qué se llena, %)]. Con «strict» falla si alguno no se puede leer."""
        rows = []
        for line in self.node.host('pvesm', 'status', *only).splitlines()[1:]:
            fields = line.split()
            if len(fields) < 6:
                continue
            if fields[2] != 'active' or not int(fields[3]):
                if not strict:
                    continue
                raise RuntimeError(f'{fields[0]} no está disponible')
            rows.append((fields[0], 'datos', 100 * int(fields[4]) / int(fields[3])))
        if not rows:
            raise RuntimeError('no hay respuesta')
        pools = self.pools()
        for name in [row[0] for row in rows if row[0] in pools]:
            if not pools[name]:
                raise RuntimeError(f'no se ve el thin pool de {name}')
            rows.append((name, 'metadatos', pools[name][1]))
        return rows

    def full(self, ct):
        """Por qué no hay sitio para cambiar ese CT, o None. Sin poder leerlo, no se arriesga."""
        try:
            config = self.node.pct('config', str(ct)).split('\n[')[0]
            names = sorted(set(re.findall(r'^(?:rootfs|mp\d+): *([^:,/\s]+):', config, re.M)))
            if not names:
                raise RuntimeError('no sé en qué almacén está')
            rows = [row for name in names for row in self.usage('--storage', name)]
        except ERRORS as exc:
            return f'No se puede comprobar el almacenamiento ({str(exc)[-120:]}); no se toca nada.'
        worst = max(rows, key=lambda row: row[2])
        if worst[2] >= STOP:
            return f'El almacén {worst[0]} está al {worst[2]:.0f} % ({worst[1]}); no se cambia nada.'
        return None
