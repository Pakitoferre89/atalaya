"""Los textos de las tarjetas: propuestas, informe del agente y resumen de cierre. Aquí no se hace nada."""
import html
import re

from .comun import CFG, DEPLOY, PANEL, market


def totals(events):
    """El repaso, sumado por proyecto."""
    result = {}
    for event in events:
        if event.get('tipo') != 'repaso':
            continue
        row = result.setdefault(str(event.get('repo')), dict(pendientes=0, criticos=0, altos=0,
                                                              revisado=False))
        if event.get('estado') == 'ok':
            row['revisado'] = True
            for key in ('pendientes', 'criticos', 'altos'):
                row[key] += event.get(key, 0)
    return result


STEPS = dict(pr=1, integrado=2, desplegado=3, descartado=4)


def closing_card(done, before, review, left):
    """Todo lo hecho desde el último resumen, en una sola tarjeta."""
    safe = lambda value: html.escape(str(value))
    bad = any(not item['ok'] for item in done)
    title = '⚠️ <b>ACTUALIZACIONES · RESUMEN CON FALLOS</b>' if bad else \
        '🏁 <b>TODO ACTUALIZADO · RESUMEN</b>'
    rows = [f"{'✅' if i['ok'] else '❌'} <b>{safe(i['name'])}:</b> {safe(i['text'][:160])}"
            for i in done]
    text = title + '\n\n<blockquote>' + '\n'.join(rows) + '</blockquote>'
    for repo, row in review.items():
        if not row.get('revisado'):
            continue
        old = before.get(repo, row)
        text += (f"\n🛡 <b>{safe(repo)}</b>: críticas {old['criticos']} → {row['criticos']} · "
                 f"altas {old['altos']} → {row['altos']} · {row['pendientes']} pendientes")
    for repo, names in left.items():
        if names:
            text += f'\n❌ <b>Sin arreglar en {safe(repo)}:</b> {safe(names)}'
    return text[:3900]


RESULTS = dict(pr='Propuesta abierta', pendiente='Propuesta esperándote',
               integrado='Propuesta ya integrada', nada='Al día, sin propuesta',
               fallo='No se pudo preparar la propuesta')


def reason(text):
    """El motivo en una línea legible; el volcado técnico se queda en el registro."""
    line = (str(text or '').strip().splitlines() or [''])[0]
    line = re.sub(r'^\.: ', '', line.split(' · ')[0])
    line = re.split(r'[{}\[\]]|: *,? *$', line)[0]
    return line.strip(' ,:')[:120]


def short(repo):
    name = str(repo)
    for extra in CFG['acortar']:
        name = name.replace(extra, '')
    return name


def digest(review, proposals, impacts=()):
    """El informe del agente: una ficha por proyecto."""
    safe = lambda value: html.escape(str(value or ''))
    done = {event.get('repo'): event for event in proposals}
    cards = []
    for repo in list(review) + [r for r in done if r not in review]:
        row, event = review.get(repo), done.get(repo, {})
        state = event.get('estado')
        lines = []
        if row and row['revisado']:
            dot = '🔴' if row['criticos'] else '🟠' if row['altos'] else '🟢'
            lines.append(f"{row['criticos']} críticas · {row['altos']} altas · "
                         f"{row['pendientes']} pendientes")
        else:
            dot = '⚪'
            if row:
                lines.append('Sin revisar')
        if state:
            lines.append(f"<i>{RESULTS.get(state, safe(state))}</i>")
        if event.get('arreglados'):
            lines.append('🛡 Arregla: ' + safe(event['arreglados'][:150]))
        if event.get('sin_arreglar'):
            lines.append('❌ Sin arreglar: ' + safe(event['sin_arreglar'][:150]))
        if state == 'fallo' and reason(event.get('motivo')):
            lines.append('Motivo: ' + safe(reason(event['motivo'])))
        for item in [i for i in impacts if i.get('repo') == repo][:4]:
            where = f" ({item['donde']})" if item.get('donde') else ''
            lines.append(f"🔎 ¿Te afecta {safe(item.get('nombre'))}? "
                         f"<b>{safe(item.get('resultado'))}</b>{safe(where)}. "
                         f"{safe(str(item.get('razon', ''))[:160])}")
        if state == 'pr' and DEPLOY.get(repo, {}).get('market'):
            lines.append('➜ Intégrala con el mercado cerrado.')
        cards.append(f'{dot} <b>{safe(short(repo))}</b>\n<blockquote>'
                     + '\n'.join(lines) + '</blockquote>')
    return ('🤖 <b>DEPENDENCIAS · INFORME</b>\n\n' + '\n'.join(cards))[:3900]


def links(proposals):
    rows = [[{'text': f"Ver propuesta · {short(e.get('repo'))}", 'url': e['url']}]
            for e in proposals if e.get('url')]
    return {'inline_keyboard': rows + ([[{'text': 'Abrir panel', 'url': PANEL}]] if PANEL else [])}


def undeployed(name, ct, commits, pulls, head=''):
    """La tarjeta de lo ya integrado: qué trae y qué pasa al pulsar. «head»: si va por delante por algo que se deshizo."""
    numbers = {int(n) for c in commits for n in re.findall(r'(?:pull request |\()#(\d+)', c)}
    rows = []
    for pull in pulls:
        if pull['number'] not in numbers or not pull.get('merged_at'):
            continue
        body = pull.get('body') or ''
        rows.append(f"📌 <b>{html.escape(pull.get('title', ''))}</b>")
        for title in ('Fallos de seguridad', 'Cambios'):
            found = re.findall(r'^- (.+)$', (body.split(f'**{title}**', 1) + [''])[1]
                               .split('\n\n', 1)[0], re.M)
            rows += [f'• {html.escape(line[:120])}' for line in found[:5]]
            if len(found) > 5:
                rows.append(f'• y {len(found) - 5} más')
    if not rows:
        rows = [f'• {html.escape(c)}' for c in commits
                if not c.startswith('Merge pull request')][:8]
    return ((head or f'🔵 <b>{html.escape(name)}: listo para desplegar</b>\nCT {ct} · ya está en GitHub, todavía no en marcha')
            + '\n\n<b>Qué trae</b>\n<blockquote>' + '\n'.join(rows)[:1500]
            + '</blockquote>\nAl desplegar: snapshot, reconstrucción y un corte corto. Si algo '
              'falla, vuelve la versión anterior.')


def pinned(body):
    """Los servicios cuya imagen fijada sube de versión, según la propuesta."""
    block = (body.split('**Imagen fijada**', 1) + [''])[1].split('\n\n', 1)[0]
    return re.findall(r'^- ([\w.-]+): ', block, re.M)


MARKET = '\n➜ Intégrala con el mercado cerrado.'


def proposal(name, pull, market):
    """La tarjeta de una propuesta, resumida de su descripción."""
    body = pull.get('body') or ''
    safe = html.escape
    section = lambda title: re.findall(
        r'^- (.+)$', (body.split(f'**{title}**', 1) + [''])[1].split('\n\n', 1)[0], re.M)
    rows = []

    def field(icon, label, value):
        rows.append(f'{icon} <b>{label}:</b> {safe(value)}')

    changes = section('Cambios')
    indirect = re.search(r'y (\d+) dependencias indirectas', body)
    if changes:
        direct = sum(not c.startswith('y ') for c in changes)
        field('📦', 'Cambios', f"{direct} {'directa' if direct == 1 else 'directas'}" + (f' y {indirect[1]} indirectas'
                                                       if indirect else ''))
    for line in section('Fallos de seguridad')[:6]:
        if line.startswith('✅'):
            field('🛡', 'Arregla', line.lstrip('✅ ')[:80])
        else:
            field('❌', 'No arregla', line.lstrip('❌ ')[:80])
    for icon, label, prefix in (('✅', 'Pasa', '✅ Comprobado y pasa: '),
                                ('⚠️', 'Ya fallaba antes', '⚠️ Ya fallaba antes: ')):
        found = re.search('^' + prefix + '(.+)$', body, re.M)
        if found:
            field(icon, label, found[1])
    text = (f'🟣 <b>{safe(name.upper())} · ACTUALIZACIÓN LISTA</b>\n'
            f"Propuesta #{pull['number']} · {safe(pull['title'])}")
    if rows:
        text += '\n\n<blockquote>' + '\n'.join(rows) + '</blockquote>'
    if 'Toca el inicio de sesión' in body:
        text += '\n⚠️ Prueba el inicio de sesión después de desplegar.'
    if '**Imagen**' in body:
        text += '\n🧱 Pone al día la imagen: su base y lo que lleva dentro.'
    if pinned(body):
        text += ('\n📌 Cambia la versión fijada de una imagen (' + ', '.join(pinned(body))
                 + '): se baja y se arranca al desplegar.')
    if '**Cambio de paquete**' in body:
        text += '\n⚠️ Cambia un paquete por otro: prueba lo que lo usa antes de darlo por bueno.'
    if market:
        text += MARKET
    return text
