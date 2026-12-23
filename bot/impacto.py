"""Cuánto molesta Atalaya a los demás equipos mientras trabaja, y frenar antes de que lo noten.

Clones, análisis y copias cargan el disco que comparten todos. Mientras dura uno de esos trabajos se lee cada
pocos segundos la presión que publica el núcleo (/proc/pressure y la de cada CT) y se compara con la de justo
antes de empezar. Si un vecino lo nota, primero se baja la velocidad; si sigue, y es una prueba en un clon, se
para para repetirla otro día. Un cambio en un equipo de verdad nunca se corta: solo se apunta.
"""
import contextlib
import json
import threading
import time
from pathlib import Path

import ajustes
import historial

NODE = 'nodo'
EVERY = 5                       # segundos entre lecturas
NOTICED, PATIENCE, CALM = 3, 6, 12      # lecturas seguidas: para frenar, para rendirse y para soltar
WORSE = 20                      # puntos por encima de como estaba antes de empezar
SLOW = 5                        # MB/s de lo que se copia mientras se frena
FILES = dict(disco=('io', 'full'), memoria=('memory', 'full'), procesador=('cpu', 'some'))
LIMITS = dict(disco=40, memoria=15, procesador=70)      # % del tiempo que se pasa esperando
NAMES = dict(disco='el disco', memoria='la memoria', procesador='el procesador')
MONTH, JOBS, INCIDENTS = 30 * 86400, 60, 40
LOCK = threading.RLock()
_braked = set()


def figure(path, row):
    for line in path.read_text(encoding='utf-8').splitlines():
        if line.startswith(row + ' '):
            return float(line.split('avg10=')[1].split()[0])
    raise ValueError(f'{path}: falta {row}')


def pressure(home=Path('/')):
    """{«nodo» o CT: {disco, memoria, procesador}}, en % de los últimos 10 segundos. None si el nodo no lo dice."""
    home, found = Path(home), {}
    try:
        found[NODE] = {name: figure(home / 'proc/pressure' / what, row) for name, (what, row) in FILES.items()}
    except (OSError, ValueError, IndexError):
        return None
    for folder in (home / 'sys/fs/cgroup/lxc').glob('[0-9]*'):
        with contextlib.suppress(OSError, ValueError, IndexError):      # se está apagando
            found[int(folder.name)] = {name: figure(folder / f'{what}.pressure', row) for name, (what, row) in FILES.items()}
    return found


def limits():
    return {**LIMITS, **(ajustes.load().get('impacto') or {})}


def pressed(read=None):
    """¿Va el nodo tan justo que no conviene empezar nada? Sin lectura no se frena."""
    now, limit = (read or pressure)(), limits()
    return bool(now) and any(now[NODE][what] >= limit[what] for what in LIMITS)


def breathe(size, sleep=time.sleep):
    """Lo llama quien va copiando a trozos: si hay que frenar, espera lo que toque."""
    if _braked:
        sleep(size / (SLOW << 20))


def hold(wait=3600, sleep=time.sleep, clock=time.time, read=None):
    """Entre un trabajo pesado y el siguiente: espera a que haya sitio, pero no para siempre."""
    end = clock() + wait
    while pressed(read) and clock() < end:
        sleep(30)


def slow_down(ct, off=False, home=Path('/')):
    """Baja (o repone) la velocidad de disco y la prioridad de un clon. Solo se usa con clones."""
    folder = Path(home) / 'sys/fs/cgroup/lxc' / str(int(ct))
    rate = 'max' if off else str(SLOW << 20)
    for line in (folder / 'io.stat').read_text(encoding='utf-8').splitlines():
        with contextlib.suppress(OSError):          # hay dispositivos que no admiten límite
            (folder / 'io.max').write_text(f'{line.split()[0]} rbps={rate} wbps={rate}\n', encoding='utf-8')
    (folder / 'cpu.weight').write_text('100' if off else '10', encoding='utf-8')


class Libro:
    """Los trabajos medidos y los incidentes propios (impacto.json). Lo escriben el bot y el análisis."""

    def __init__(self):
        self.path = historial.folder() / 'impacto.json'
        self.data = self.read()

    def read(self):
        try:
            found = json.loads(self.path.read_text(encoding='utf-8'))
            return found if isinstance(found, dict) else {}
        except (OSError, ValueError):
            return {}

    def change(self, how):
        with LOCK, historial.alone('impacto'):
            self.data = self.read()
            how(self.data)
            historial.write_atomic(self.path, json.dumps(self.data, ensure_ascii=False))


def write(how):
    """Que no se pueda apuntar no estropea el trabajo."""
    with contextlib.suppress(OSError):
        Libro().change(how)


def postponed(what, now):
    day = time.strftime('%Y-%m-%d', time.localtime(now))
    if what in Libro().data.get('aplazados', {}).get(day, ()):
        return

    def add(data):
        days = data.setdefault('aplazados', {})
        days[day] = sorted({*days.get(day, ()), what})
        for old in sorted(days)[:-31]:
            del days[old]
    write(add)


def measured(now, read=None):
    """Una lectura suelta, para que el panel enseñe cómo va ahora."""
    found = (read or pressure)()
    if found:
        others = [[who, what, value] for who, values in found.items() if who != NODE for what, value in values.items()]
        write(lambda data: data.update(ahora=dict(found[NODE], hora=int(now), peor=max(others, key=lambda row: row[2], default=None))))


def told(now):
    """El resumen de 30 días para el panel."""
    data = Libro().data
    since = time.strftime('%Y-%m-%d', time.localtime(now - MONTH))
    seen = [row for row in data.get('incidentes', []) if now - row['hora'] < MONTH]
    return dict(ahora=data.get('ahora') or {}, incidentes=seen[-8:][::-1], observados=sum(row['hizo'] == 'observado' for row in seen),
                frenados=sum(row['hizo'] == 'frenado' for row in seen), parados=sum(row['hizo'] == 'parado' for row in seen),
                aplazados=sum(len(names) for day, names in data.get('aplazados', {}).items() if day >= since),
                medidos=sum(row['medido'] and now - row['hora'] < MONTH for row in data.get('trabajos', [])))


class Vigia:
    """Acompaña a un trabajo pesado: `with Vigia(ct, 'Análisis', own=(ct, 110)): …`

    own: los equipos donde trabaja, que no son vecinos. brake y loosen: cómo frenar y soltar. stop: cómo pararlo,
    solo si es un clon. health y judge: qué contesta cada vecino y qué ha dejado de contestar."""

    def __init__(self, ct, what, own=(), brake=None, loosen=None, stop=None, health=None, judge=None, read=None, clock=time.time):
        self.ct, self.what, self.own = ct, what, {NODE, *own}
        self.brake, self.loosen, self.stop, self.health, self.judge = brake, loosen, stop, health, judge
        self.read, self.clock = read or pressure, clock
        self.limits = limits()
        self.level = self.bad = self.good = 0
        self.stopped = self.slowed = False
        self.hurt, self.peak, self.down, self.before = set(), {}, [], {}
        self.done, self.thread = threading.Event(), None

    # --- medir --------------------------------------------------------------------------
    def start(self):
        self.begun, self.base = self.clock(), self.read()
        self.ask_neighbours()

    def ask_neighbours(self):
        """Qué contesta cada vecino antes de empezar. Solo hace falta si se puede parar algo."""
        for ct in [who for who in self.base or () if who not in self.own] if self.health and self.stop else []:
            if self.done.is_set():
                return
            with contextlib.suppress(Exception):        # no contesta: no se puede comparar con él
                self.before[ct] = self.health(ct)

    def suffering(self, now):
        """{vecino: [qué]} que van peor que antes de empezar y por encima del límite."""
        out = {}
        for who, values in now.items():
            before = (self.base or {}).get(who, {})
            bad = [what for what, value in values.items() if value >= self.limits[what] and value >= before.get(what, 0) + WORSE]
            if bad and who not in self.own:
                out[who] = bad
        return out

    def look(self):
        now = self.read() if self.base else None
        if not now:
            return
        hurt = self.suffering(now)
        for who in hurt:
            self.peak = {what: max(self.peak.get(what, 0.), value) for what, value in now[who].items()}
        self.bad, self.good = (self.bad + 1, 0) if hurt else (0, self.good + 1)
        if hurt and self.bad >= NOTICED:
            self.hurt.update(hurt)
        if not self.level and self.bad >= NOTICED:
            self.level = 1
            _braked.add(id(self))
            self.slowed = self.attempt(self.brake)
            self.check_services(hurt)
        if self.level == 1 and self.stop and (self.down or self.bad >= NOTICED + PATIENCE):
            self.level, self.stopped = 2, True
            self.attempt(self.stop)
        elif self.level == 1 and self.good >= CALM:
            self.level = 0
            self.release()

    def check_services(self, hurt):
        for who in hurt:
            if who in self.before:
                try:
                    lost = self.judge(self.before[who], self.health(who))
                except Exception as exc:                # antes contestaba y ahora no
                    lost = [f'no contesta ({type(exc).__name__})']
                self.down += [f'CT {who}: {why}' for why in lost]

    @staticmethod
    def attempt(task):
        """¿Se ha hecho? Un freno que falla no estropea el trabajo, pero tampoco se cuenta como puesto."""
        try:
            return bool(task) and (task() or True)
        except Exception as exc:
            print(f'impacto: {type(exc).__name__}: {str(exc)[-120:]}', flush=True)
            return False

    def release(self):
        _braked.discard(id(self))
        self.attempt(self.loosen)

    # --- acompañar ----------------------------------------------------------------------
    def __enter__(self):
        self.begun, self.base = self.clock(), self.read()
        if self.base:
            self.thread = threading.Thread(target=self.follow, daemon=True)
            self.thread.start()
        return self

    def follow(self):
        self.ask_neighbours()
        while not self.done.wait(EVERY):
            self.attempt(self.look)

    def __exit__(self, *_):
        self.done.set()
        if self.thread:
            self.thread.join(150)
        self.finish()

    def finish(self):
        """Lo que se ha visto queda escrito; si alguien lo ha notado, también en el historial."""
        if self.level == 1:
            self.release()
        _braked.discard(id(self))
        now = int(self.clock())
        row = dict(hora=now, ct=self.ct, que=self.what, dura=round(now - self.begun), medido=bool(self.base))

        def add(data):
            data['trabajos'] = (data.get('trabajos', []) + [row])[-JOBS:]
            if self.hurt:
                data['incidentes'] = (data.get('incidentes', []) + [self.incident(row)])[-INCIDENTS:]
        write(add)
        if self.hurt:
            with contextlib.suppress(OSError):
                found = self.incident(row)
                historial.Journal().note(self.ct, 'impacto', 'atalaya', found['hizo'], self.sentence(), trabajo=self.what, vecinos=found['vecinos'], pico=found['pico'])

    def incident(self, row):
        # Lo que se copia a trozos frena solo con la marca; lo demás, si su freno ha funcionado.
        did = 'parado' if self.stopped else 'frenado' if self.slowed else 'observado'
        return dict(row, vecinos=sorted(self.hurt), pico=self.peak, hizo=did, servicios=self.down[:6])

    def sentence(self):
        worst = max(self.peak, key=lambda what: self.peak[what] - self.limits[what])
        return (f"«{self.what}» en el CT {self.ct}: {', '.join(f'CT {who}' for who in sorted(self.hurt))} esperaba por {NAMES[worst]} "
                f"el {self.peak[worst]:.0f} % del tiempo." + (' Han dejado de contestar: ' + '; '.join(self.down[:3]) if self.down else ''))
