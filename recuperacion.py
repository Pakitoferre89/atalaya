"""Qué hacer con lo que un corte dejó a medias (luz, reinicio del nodo o del servicio).

Lo llaman el bot al arrancar y en cada vuelta, y el análisis antes de tocar nada, siempre con el
cerrojo del nodo cogido: así una actuación abierta no puede ser una que siga en marcha.
"""
import contextlib
import html
import re
import subprocess
import time

import historial
import politicas
from bot import sincronia

RECENT = 3600           # con más, volver al snapshot perdería demasiado
PATIENCE = 300          # lo que se espera a que un CT se asiente tras un cambio
OURS = ('snapshot', 'rollback', 'snapshot-delete')      # bloqueos de Proxmox que deja un corte nuestro
PROJECT = ('desplegar', 'etiqueta', 'base', 'reconstruir')      # lo que vuelve por su versión anterior
COPYING = ('disk', 'create')    # los que deja en el equipo y en su clon una copia a medias


def worse(before, after):
    reasons = [f'falla {unit}' for unit in sorted(after[0] - before[0])]
    reasons += [f'no arranca {name}' for name in sorted(before[1] - after[1])]
    reasons += [f'nadie escucha en el puerto {port}' for port in sorted(before[2] - after[2])]
    return reasons


def settled(node, ct, before, sleep=None, extra=None):
    """Espera a que el CT vuelva a estar como antes. Devuelve lo que falte; [] si no falta nada."""
    began = time.time()
    for look in range(PATIENCE // 30 + 1):
        if look:
            if time.time() - began >= PATIENCE:     # con contenedores, cada mirada dura un minuto
                break
            (sleep or time.sleep)(30)
        try:
            reasons = worse(before, node.health(ct)) + (extra() if extra else [])
        except politicas.ERRORS as exc:         # aún está arrancando
            reasons = [str(exc)[-200:]]
        if not reasons:
            break
    return reasons


def give_back(node, ct, options, sleep=None):
    """Los recursos de siempre, con un segundo intento."""
    try:
        node.pct('set', str(ct), *options)
    except (RuntimeError, subprocess.TimeoutExpired):
        (sleep or time.sleep)(15)
        node.pct('set', str(ct), *options)


def machine_name(node, ct):
    """El nombre del CT, también si está parado; vacío si no se puede saber."""
    try:
        found = re.search(r'^hostname: *(\S+)', node.pct('config', str(ct)), re.M)
    except politicas.ERRORS:
        return ''
    return found[1] if found else ''


def copying(node):
    """¿Sigue Proxmox copiando un equipo por debajo? Entonces sus candados son de verdad."""
    return bool(node.host('sh', '-c', "pgrep -f ':[v]zclone:|/[.]copy-volume-[0-9]' || true").strip())


def tidy(node, policy):
    """Lo que dejó una prueba ya cerrada: su snapshot y el candado de su copia. ¿Ha quedado todo limpio?"""
    kept, clean = {}, True
    for op in policy.journal.operations():
        if 'fin' in op and isinstance(op.get('ct'), int) and str(op.get('snapshot', '')).startswith('sandbox_'):
            kept.setdefault(op['ct'], []).append(op['snapshot'])
    for ct, names in kept.items():
        try:
            left = [name for name in names if name in node.pct('listsnapshot', str(ct))]
            if not left:
                continue
            if copying(node):
                return False                    # se mira otra vez en la próxima vuelta
            lock = re.search(r'^lock: *(\S+)', node.pct('config', str(ct)), re.M)
            with politicas.grant(ct):
                if lock and lock[1] in COPYING:
                    node.pct('unlock', str(ct))
                for name in left:
                    _drop(node, ct, name)
        except politicas.ERRORS:
            clean = False
    return clean


def packed(health):
    """La salud, para guardarla en el historial."""
    return [sorted(map(str, part)) for part in health]


def recover(node, policy, sleep=None, now=None):
    """Resuelve cada actuación sin cerrar. Devuelve los CT que ha mirado."""
    seen, outbox = [], historial.Outbox()
    for op in policy.journal.open():
        ct = op.get('ct')
        seen.append(ct)
        if not isinstance(ct, int):
            policy.journal.close(op['id'], ct, 'fallo', 'No se sabe qué CT era.')
            continue
        with politicas.grant(ct):
            try:
                text = _resolve(node, policy, op, sleep, time.time() if now is None else now)
            except politicas.ERRORS as exc:
                text = _block(policy, op, f'no se ha podido recuperar solo: {str(exc)[-200:]}')
        if text:
            with contextlib.suppress(OSError):
                outbox.put(text)
    return seen


def _title(node, op):
    return f"<b>{html.escape(machine_name(node, op['ct'])) or 'CT ' + str(op['ct'])}: se cortó a medias</b>"


def _block(policy, op, why):
    snapshot = op.get('snapshot')
    policy.block(op['ct'], f"{op.get('tipo')}: {why}", snapshot, op['id'])
    policy.journal.close(op['id'], op['ct'], 'revisar', why, recuperacion='ninguna, para revisar a mano')
    kept = f' Se conserva el snapshot {snapshot}.' if snapshot else ''
    return (f"🔴 {_title(policy.node, op)}\nCT {op['ct']} · {html.escape(str(op.get('tipo')))}\n"
            f'REVISAR A MANO: {html.escape(why)}.{kept}')


def _resolve(node, policy, op, sleep, now):
    ct, snapshot = op['ct'], op.get('snapshot')
    config = node.pct('config', str(ct))
    lock = re.search(r'^lock: *(\S+)', config, re.M)
    if lock and lock[1] in COPYING and op.get('tipo') == 'prueba':
        if copying(node):
            return ''                           # se mira otra vez en la próxima vuelta
        node.pct('unlock', str(ct))
    if lock and lock[1] in OURS:                # solo lo que dejó nuestra propia orden cortada
        node.pct('unlock', str(ct))
    if op.get('tipo') == 'prueba':
        import sandbox
        box = sandbox.Sandbox(node, worse)
        box.sweep()
        _drop(node, ct, snapshot)
        policy.journal.close(op['id'], ct, 'sin cambios', 'La prueba en el clon se cortó.')
        return ''
    if policy.blocks().get(str(ct)):            # se cortó justo después de bloquearlo
        policy.journal.close(op['id'], ct, 'revisar', 'Ya estaba bloqueado.')
        return ''
    if politicas.ALL in policy.blocks():        # sin saber qué está bloqueado no se toca nada
        return ''
    steps = [step for step, _ in op['pasos']]
    changed = [when for step, when in op['pasos'] if step == 'cambio']
    if op.get('tipo') in PROJECT and 'desplegar' not in steps:
        changed = []                            # integrada quizá, pero en el equipo no se había tocado nada
    there = bool(snapshot) and snapshot in node.pct('listsnapshot', str(ct))
    if not changed:
        _resources(node, ct, op)
        if there:
            _drop(node, ct, snapshot)
        policy.journal.close(op['id'], ct, 'sin cambios', 'Se cortó antes de cambiar nada.')
        return (f"🟡 {_title(node, op)}\nCT {ct} · {html.escape(str(op.get('tipo')))}\n"
                'No se había cambiado nada. Se intentará otra vez.')
    if op.get('tipo') in PROJECT and op.get('vuelta') and 'base de datos' not in steps:
        return _project(node, policy, op, sleep, now, steps)
    recent = 0 <= now - changed[0] < RECENT
    whole = op.get('tipo') in ('parches', 'app', 'plataforma', 'propias', 'sobra', 'sistema', 'reversion') \
        or any(step == 'base de datos' for step, _ in op['pasos'])
    if not whole or not recent or not there:
        _resources(node, ct, op)
        why = ('ya no está su snapshot' if not there else
               'el corte fue hace más de una hora y volver atrás perdería datos' if not recent else
               'no se vuelve atrás solo para no perder datos')
        return _block(policy, op, f'el cambio quedó a medias; {why}')
    _resources(node, ct, op)                    # por si la vuelta atrás falla
    node.rollback(ct, snapshot)
    _resources(node, ct, op)
    before = tuple(set(part) for part in op.get('antes') or ([], [], []))
    missing = settled(node, ct, before, sleep)
    if missing:
        return _block(policy, op, 'deshecho tras el corte, pero ' + '; '.join(missing))
    again = 'Se intentará otra vez.'
    if op.get('tipo') == 'parches':
        # Dos cortes con lo mismo dejan de ser casualidad: se espera a otra versión.
        same = [o for o in policy.journal.operations(ct) if o.get('pedidos') == op.get('pedidos')
                and o.get('tipo') == 'parches' and o.get('cortada')]
        node.save_patch(ct, dict(fecha=time.strftime('%Y-%m-%d %H:%M', time.localtime(now)), paquetes=0,
                                 estado='Deshecho: se cortó a medias', detalle=[],
                                 fallidos=op.get('pedidos') if same else None))
        again = 'Es la segunda vez: no se repite hasta que haya otra versión.' if same \
            else 'Se intentará otra vez la próxima noche.'
    sincronia.note(ct, op.get('tipo'), now, op['inicio'], op['id'])
    policy.journal.close(op['id'], ct, 'deshecho', 'Se cortó a medias.', cortada=True,
                         recuperacion='vuelta al snapshot, comprobado')
    with contextlib.suppress(*politicas.ERRORS):
        _drop(node, ct, snapshot)
    return (f"🟠 {_title(node, op)}\nCT {ct} · {html.escape(str(op.get('tipo')))}\n"
            f'Ha vuelto a como estaba antes y funciona. {again}')


def _project(node, policy, op, sleep, now, steps):
    """Un despliegue a medias. Si ya funcionaba y solo faltaba mirarlo, se da por hecho; si no, vuelve la versión anterior,
    sin tocar los datos: por eso aquí da igual cuánto haya durado el corte."""
    from bot.comun import DEPLOY
    from bot.despliegues import Despliegues
    ct, kept = op['ct'], op['vuelta']
    before = tuple(set(part) for part in op.get('antes') or ([], [], []))
    head = f"{_title(node, op)}\nCT {ct} · {html.escape(str(op.get('tipo')))}\n"
    _resources(node, ct, op)
    if steps[-1] == 'comprobar' and 'vuelta atrás' not in steps and not settled(node, ct, before, sleep):
        sincronia.note(ct, op.get('tipo'), now, op['inicio'], op['id'])
        policy.journal.close(op['id'], ct, 'hecho', 'Desplegado. Se cortó mientras se comprobaba; está en marcha.', cortada=True)
        return '🟢 ' + head + 'Ya estaba desplegado y funciona.'
    spec = DEPLOY[kept['proyecto']]
    for command in (f"git reset --hard {kept['codigo']}", *(f'docker tag {image} {tag}' for image, tag in kept['imagenes']),
                    kept['arranque']):
        node.run(ct, 'sh', '-c', Despliegues.inside(None, spec, command), timeout=900)
    missing = settled(node, ct, before, sleep)
    if missing:
        return _block(policy, op, 'deshecho tras el corte, pero ' + '; '.join(missing))
    sincronia.note(ct, op.get('tipo'), now, op['inicio'], op['id'])
    policy.journal.close(op['id'], ct, 'deshecho', 'Se cortó a medias.', cortada=True, recuperacion='versión anterior, comprobada')
    return '🟠 ' + head + 'Ha vuelto la versión anterior y funciona. Los datos no se han tocado. No se repite sola.'


def _resources(node, ct, op):
    """La máquina prestada durante el cambio."""
    if op.get('recursos'):
        give_back(node, ct, op['recursos'])


def _drop(node, ct, snapshot):
    if not snapshot or snapshot not in node.pct('listsnapshot', str(ct)):
        return
    try:
        node.pct('delsnapshot', str(ct), snapshot)
    except RuntimeError:            # el que se cortó mientras se hacía solo sale así
        node.pct('delsnapshot', str(ct), snapshot, '--force', '1')
