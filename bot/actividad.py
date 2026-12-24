"""Lo que Atalaya está haciendo ahora mismo, para verlo en Grafana.

Cada pocos segundos mira el historial y la cola, que ya están en disco, y manda a Loki una línea si
algo ha cambiado, y otra cada minuto aunque no. Si esa línea deja de llegar, el panel dice que los
datos son antiguos: nunca parece actual lo que no lo es.
"""
import html
import json
import re
import sys
import time

import historial
import politicas
import recuperacion

from . import fallos, sincronia
from .mandos import KINDS

EVERY, BEAT = 3, 60             # segundos entre miradas y entre latidos
RECENT = 900                    # lo recién terminado se sigue viendo un rato
STALE = 30 * 3600               # el análisis es diario
OWN = ('prueba', 'verificar', 'limpieza', 'alta')       # no cambian la versión de nada


def count(number, one, many):
    return f'{number} {one if number == 1 else many}'


def title(kind):
    name = KINDS.get(kind, str(kind or 'trabajo'))
    return name[:1].upper() + name[1:]


def doing(op):
    """«Instalando 4 paquetes»: qué es, dicho en una frase corta."""
    if op.get('tipo') == 'parches':
        return f"Instalando {count(len(op.get('versiones') or op.get('pedidos') or [0]), 'paquete', 'paquetes')}"
    return title(op.get('tipo'))


def card(op, item, last, analysing, name):
    """Una intervención con sus pasos. Los pasos salen de lo que consta hecho, no de una estimación."""
    seen, ended, kind = {step for step, _ in op['pasos']}, op.get('resultado'), op.get('tipo')
    result = dict(ct=op['ct'], nombre=name, que=title(kind), desde=op['inicio'])
    if kind in OWN:
        steps = [('Snapshot', 'clon' in seen), ('Clon creado', 'red' in seen or bool(ended)), ('Comprobaciones', bool(ended))] \
            if kind == 'prueba' else [(title(kind), bool(ended))]
        state = 'Fallida' if ended == 'fallo' else 'Completada y verificada' if ended else 'Verificando'
    else:
        packages = len(op.get('versiones') or [])
        mine = item if item and item.get('op') == op['id'] else None
        analysis = (mine or {}).get('resultado')
        if mine and sincronia.landed(mine):
            mine = None
        analysed = ended and not (mine and mine['fase'] == 'analizar')
        found = analysis or (last.get('resultado') if last.get('op') == op['id'] else '')
        steps = [('Copia y snapshot', 'cambio' in seen),
                 (count(packages, 'paquete actualizado', 'paquetes actualizados') if kind == 'parches' and packages
                  else 'Cambio aplicado', 'comprobar' in seen or bool(ended)),
                 ('Servicios operativos', bool(ended)),
                 (found or 'Análisis de seguridad', bool(analysed)),
                 ('Paneles al día', bool(analysed) and not mine)]
        if ended in ('revisar', 'fallo'):
            state = 'Fallida'
        elif 'vuelta atrás' in seen or ended == 'deshecho':
            state = 'Revertida' if ended else 'Revirtiendo'
        elif not ended:
            state = 'Verificando' if 'comprobar' in seen else 'Actualizando'
        elif not mine:
            state = 'Completada y verificada'
        elif mine['intentos']:
            state = 'Pendiente de verificación'
        else:
            state = 'Analizando' if mine['fase'] == 'analizar' else 'Sincronizando'
        if state == 'Analizando' and analysing and analysing['ct'] == op['ct'] and analysing['total']:
            steps[3] = (f"Análisis de seguridad: {analysing['hecho']} de {analysing['total']}", False)
    done = [ok for _, ok in steps]
    now = done.index(False) if False in done and state not in ('Fallida', 'Revertida') else -1
    result.update(estado=state, pct=round(100 * sum(done) / len(done)),
                  pasos=[dict(t=text, e='ok' if ok else 'ya' if n == now else '') for n, (text, ok) in enumerate(steps)])
    if state in ('Fallida', 'Revertida'):               # los pasos dirían que ha ido bien
        result.update(pasos=[dict(t=op.get('texto') or state, e='mal' if state == 'Fallida' else 'atras')], pct=100)
    return result


def summary(operations, queue, machines, analysing, waiting, names, now):
    """Todo lo que enseña el indicador, a partir de lo que consta en disco."""
    live = [op for op in operations if isinstance(op.get('ct'), int) and op.get('tipo')
            and ('fin' not in op or op.get('resultado') not in ('impedida', 'sin cambios') and op['tipo'] not in OWN
                 and (now - op['fin'] < RECENT or (queue.get(str(op['ct'])) or {}).get('op') == op['id']))]
    cards = [card(op, queue.get(str(op['ct'])), machines.get(str(op['ct']), {}).get('ultima') or {}, analysing,
                  names(op['ct'])) for op in reversed(live)]
    if analysing and not any(c['ct'] == analysing['ct'] and c['estado'] == 'Analizando' for c in cards):
        total = analysing['total'] or 1
        cards.insert(0, dict(ct=analysing['ct'], nombre=names(analysing['ct']), que='Análisis de seguridad',
                             desde=analysing['desde'], estado='Analizando', pct=round(100 * analysing['hecho'] / total),
                             pasos=[dict(t=f"{analysing['hecho']} de {total} componentes", e='ya'),
                                    dict(t=analysing['que'], e='')]))
    working = [op for op in live if 'fin' not in op]
    busy = [c for c in cards if c['estado'] in ('Analizando', 'Sincronizando')]
    late = [item for item in queue.values() if item['intentos'] and not sincronia.landed(item)]
    stuck = [item for item in late if item.get('avisado')]
    old = [ct for ct, seen in machines.items() if seen.get('analisis') and now - seen['analisis'] > STALE]
    if working:
        op = working[-1]
        state, text = 'actualizando', f"{doing(op)} en {names(op['ct'])}"
        if op['tipo'] == 'prueba':
            text = f"Probando en un clon de {names(op['ct'])}"
    elif busy:
        state, text = 'analizando', ('Verificando vulnerabilidades en ' if busy[0]['estado'] == 'Analizando' else
                                     'Llevando los datos al panel de ') + busy[0]['nombre']
    elif stuck:
        state, text = 'error', f"No se ha podido actualizar {', '.join(names(item['ct']) for item in stuck)[:80]}"
    elif late:
        state, text = 'pendiente', count(len(late), 'comprobación pendiente', 'comprobaciones pendientes')
    elif old:
        state, text = 'antiguo', f"Sin análisis reciente: {', '.join(names(int(ct)) for ct in old)[:80]}"
    else:
        state, text = 'sincronizado', ''
    newest = lambda field: max((seen.get(field, 0) for seen in machines.values()), default=0)
    return dict(tipo='estado', estado=state, texto=text, operaciones=cards[:6], pendientes=len(queue), espera=waiting,
                analisis=newest('analisis'), cambio=newest('cambio'), sincronizado=newest('sincronizado'))


class Actividad:
    shown, beat, titles, story = None, 0, {}, (None, [])

    def machine(self, ct):
        """El nombre no cambia: se pregunta una vez."""
        if ct not in self.titles:
            self.titles = {**self.titles, ct: recuperacion.machine_name(self.node, ct) or f'CT {ct}'}
        return self.titles[ct]

    def told_operations(self):
        """El historial, leído de nuevo solo si ha crecido."""
        path = self.policy.journal.path
        mark = (path.stat().st_mtime_ns, path.stat().st_size) if path.exists() else None
        if self.story[0] != mark:
            self.story = (mark, [op for op in self.policy.journal.operations() if op.get('tipo') != 'impacto'])     # va en su bloque
        return self.story[1]

    def waiting(self):
        rows = []
        for offer in list(self.state.get('offers', {}).values()):
            text = re.sub(r'<[^>]+>', '', html.unescape(str(offer.get('text', ''))).split('\n')[0])
            target = str(offer.get('target', ''))
            rows.append(dict(que=re.sub(r'^\W+', '', text)[:80], cuando=int(offer.get('at') or 0), tipo=offer.get('kind', ''),
                             equipo=self.machine(int(target)) if re.fullmatch(r'\d{3,9}', target) else target[:60],
                             estado='Programada' if 'at' in offer else 'Esperando aprobación'))
        return sorted(rows, key=lambda row: (not row['cuando'], row['cuando']))

    def publish(self, now):
        """Una línea si algo ha cambiado, y otra cada minuto para que se sepa que sigue aquí."""
        self.attempt(self.confirm_arrivals, now)
        queue, operations = sincronia.Cola(), self.told_operations()
        seen = summary(operations, queue.pending(), queue.machines(), sincronia.under_analysis(now), self.waiting(),
                       self.machine, now)
        if seen != self.shown or now - self.beat >= BEAT:
            self.push([dict(seen, hora=int(now))], int(now * 10 ** 9), job='infra_atalaya', tipo='estado')
            self.shown, self.beat = seen, now
        self.tell_changes(operations, now)
        self.publish_notebook(now)

    def tell_changes(self, operations, now):
        """Cada cambio terminado, una sola vez: con eso se marcan las gráficas."""
        path = historial.folder() / 'actividad.json'
        until = (fallos.load(path) or {}).get('hasta')
        done = [op for op in operations if op.get('fin') and op.get('tipo') and op['tipo'] not in OWN
                and op.get('resultado') not in ('impedida', 'sin cambios')]
        fresh = [op for op in done if until is not None and [op['fin'], op['id']] > until]
        fresh.sort(key=lambda op: (op['fin'], op['id']))
        for op in fresh[:20]:
            self.push([dict(tipo='cambio', ct=op['ct'], equipo=self.machine(op['ct']) if isinstance(op['ct'], int) else 'Todos',
                            que=title(op['tipo']), resultado=op.get('resultado'), quien=op.get('quien', ''),
                            motivo=op.get('motivo', ''), hora=op['fin'])], op['fin'] * 10 ** 9 + int(op['id'], 16) % 10 ** 9,
                      job='infra_atalaya', tipo='cambio')
            historial.write_atomic(path, json.dumps(dict(hasta=[op['fin'], op['id']])))
        if until is None:               # lo de antes de instalarlo no se cuenta
            historial.write_atomic(path, json.dumps(dict(hasta=max(([op['fin'], op['id']] for op in done), default=[0, '']))))

    def broadcast(self):
        """El hilo que lo cuenta: así se ve también mientras el bot está ocupado."""
        while True:
            try:
                self.publish(time.time())
                pause = EVERY
            except (*politicas.ERRORS, TypeError, AttributeError) as exc:
                print(f'actividad: {type(exc).__name__}: {str(exc)[-120:]}', file=sys.stderr, flush=True)
                pause = BEAT
            time.sleep(pause)
