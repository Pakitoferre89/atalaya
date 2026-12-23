"""Tarjetas de Telegram en PNG con la identidad de Atalaya (las envía telegram-elite.py).

    python tarjetas.py maqueta.png
"""
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

WIDTH, MARGIN = 1080, 48
BG, CARD, LINE = '#0a1026', '#141f3f', '#26355f'
INK, SOFT, ACCENT = '#e8eeff', '#8c9ac2', '#4c8dff'
TONES = {'good': '#2fd08a', 'warn': '#f5a524', 'bad': '#f0555d', 'info': ACCENT}
QR = 640                # el lado del recuadro blanco
HERE = Path(__file__).resolve().parent
FONTS = {False: ('Inter-Regular.otf', 'Inter-Regular.ttf', 'InterVariable.ttf', 'Inter.ttc',
                 'C:/Windows/Fonts/segoeui.ttf'),
         True: ('Inter-SemiBold.otf', 'Inter-SemiBold.ttf', 'InterVariable.ttf', 'Inter.ttc',
                'C:/Windows/Fonts/seguisb.ttf')}


def font(size, bold=False):
    for name in FONTS[bold]:
        path = HERE / name      # una ruta completa se queda como está
        if path.exists():
            face = ImageFont.truetype(str(path), size)
            if bold and name == 'InterVariable.ttf':
                face.set_variation_by_name('SemiBold')
            return face
    return ImageFont.load_default(size)


def fit(draw, text, face, width):
    """Recorta con «…» lo que no cabe en una línea."""
    if draw.textlength(text, font=face) <= width:
        return text
    while text and draw.textlength(text + '…', font=face) > width:
        text = text[:-1]
    return text + '…'


def wrap(draw, text, face, width):
    """Parte en líneas que caben; una palabra sola demasiado larga se recorta."""
    lines, line = [], ''
    for word in text.split():
        longer = f'{line} {word}'.strip()
        if line and draw.textlength(longer, font=face) > width:
            lines.append(line)
            line = word
        else:
            line = longer
    return [fit(draw, piece, face, width) for piece in lines + [line]]


def headline(draw, text, width):
    """Tamaño y líneas del titular: una grande o, si no cabe, dos algo menores."""
    if draw.textlength(text, font=font(46, True)) <= width:
        return 46, [text]
    lines = wrap(draw, text, font(38, True), width)
    return 38, lines[:1] + [fit(draw, ' '.join(lines[1:]), font(38, True), width)] if len(lines) > 1 else lines


def lighthouse(draw, x, y, s):
    u = s / 40
    box = lambda *p: [(x + a * u, y + b * u) for a, b in p]
    draw.rounded_rectangle([x, y, x + s, y + s], radius=11 * u, fill='#16244a')
    draw.polygon(box((22, 12), (39, 6), (39, 21)), fill='#6b5233')
    draw.polygon(box((14, 35), (16.5, 16), (23.5, 16), (26, 35)), fill='#dbe6ff')
    draw.rectangle([x + 16.5 * u, y + 10 * u, x + 23.5 * u, y + 16 * u], fill='#ffb454')
    draw.polygon(box((15, 10), (20, 5.5), (25, 10)), fill='#dbe6ff')


def card(data):
    """data: tone, title, subtitle, stamp, metrics[(etiqueta, valor, tono)], series, series_label,
    bars[(nombre, fracción, texto, tono)], bars_label, rows[(tono, título, detalle)],
    body[(tono, negrita, texto)] para texto libre.
    Devuelve la imagen; el alto se ajusta al contenido."""
    metrics, rows, series = data.get('metrics', []), data.get('rows', []), data.get('series', [])
    bars = data.get('bars', [])
    ruler = ImageDraw.Draw(Image.new('RGB', (1, 1)))
    body = []       # (tono del punto, negrita, línea ya partida); None deja un hueco
    for state, bold, text in data.get('body', []):
        if not text:
            body.append(None)
            continue
        pieces = wrap(ruler, text, font(28, bold), WIDTH - 2 * MARGIN - (100 if state else 60))
        body += [(state, bold, piece, not index) for index, piece in enumerate(pieces)]
    if len(body) > 60:
        raise ValueError('demasiado texto para una tarjeta')
    body_height = sum(18 if line is None else 42 for line in body)
    height = (370 + (190 if metrics else 0) + (270 if series else 0) + (104 + 58 * len(bars) if bars else 0)
              + (44 + 108 * len(rows) if rows else 0) + (body_height + 72 if body else 0) + (QR + 24 if data.get('qr') else 0) + 80)
    image = Image.new('RGB', (WIDTH, height), BG)
    draw = ImageDraw.Draw(image)
    inner = WIDTH - 2 * MARGIN
    tone = TONES[data.get('tone', 'good')]

    lighthouse(draw, MARGIN, 44, 76)
    draw.text((MARGIN + 96, 46), 'Atalaya', font=font(40, True), fill=INK)
    draw.text((MARGIN + 96, 94), 'Vigilancia de la infraestructura', font=font(23), fill=SOFT)
    stamp = data.get('stamp', '')
    draw.text((WIDTH - MARGIN - draw.textlength(stamp, font=font(24)), 68), stamp, font=font(24), fill=SOFT)

    top = 160
    draw.rounded_rectangle([MARGIN, top, WIDTH - MARGIN, top + 180], radius=28, fill=CARD, outline=tone, width=2)
    draw.ellipse([MARGIN + 36, top + 62, MARGIN + 92, top + 118], outline=tone, width=6)
    draw.ellipse([MARGIN + 52, top + 78, MARGIN + 76, top + 102], fill=tone)
    size, heading = headline(draw, data['title'], inner - 160)
    subtitle = data.get('subtitle', '')
    step = size + 12
    line = top + (180 - step * len(heading) - (44 if subtitle else 0)) // 2
    for text in heading:
        draw.text((MARGIN + 128, line), text, font=font(size, True), fill=INK)
        line += step
    if subtitle:
        draw.text((MARGIN + 128, line + 8), fit(draw, subtitle, font(28), inner - 160), font=font(28), fill=SOFT)
    y = top + 204

    if data.get('qr'):
        import segno        # solo hace falta para vincular la app
        matrix = [list(row) for row in segno.make(data['qr'], error='m', micro=False).matrix]
        each = (QR - 60) // (len(matrix) + 4)          # cuadros enteros: así se lee también en una pantalla pequeña
        edge = each * len(matrix)
        left, high = (WIDTH - edge) // 2, y + (QR - edge) // 2
        draw.rounded_rectangle([(WIDTH - QR) // 2, y, (WIDTH + QR) // 2, y + QR], radius=28, fill='#ffffff')
        for n, row in enumerate(matrix):
            for m, dark in enumerate(row):
                if dark:
                    draw.rectangle([left + m * each, high + n * each, left + (m + 1) * each - 1, high + (n + 1) * each - 1], fill='#080e1c')
        y += QR + 24

    if metrics:
        gap = 18
        each = (inner - gap * (len(metrics) - 1)) / len(metrics)
        for index, (label, value, state) in enumerate(metrics):
            x = MARGIN + index * (each + gap)
            draw.rounded_rectangle([x, y, x + each, y + 166], radius=24, fill=CARD)
            draw.text((x + 26, y + 24), fit(draw, label, font(24), each - 44), font=font(24), fill=SOFT)
            draw.text((x + 26, y + 66), value, font=font(56, True), fill=TONES.get(state, INK))
        y += 190

    if series:
        draw.rounded_rectangle([MARGIN, y, WIDTH - MARGIN, y + 246], radius=24, fill=CARD)
        draw.text((MARGIN + 30, y + 24), data.get('series_label', ''), font=font(26), fill=SOFT)
        top_value = f'máx. {max(series):,.0f}'.replace(',', '.')
        draw.text((WIDTH - MARGIN - 30 - draw.textlength(top_value, font=font(24)), y + 26), top_value,
                  font=font(24), fill=SOFT)
        low, span = min(series), (max(series) - min(series)) or 1
        points = [(MARGIN + 30 + i * (inner - 60) / max(1, len(series) - 1), y + 216 - (v - low) / span * 130)
                  for i, v in enumerate(series)]
        draw.polygon([(points[0][0], y + 222)] + points + [(points[-1][0], y + 222)], fill='#1b2f5e')
        draw.line(points, fill=ACCENT, width=5, joint='curve')
        end = points[-1]
        draw.ellipse([end[0] - 9, end[1] - 9, end[0] + 9, end[1] + 9], fill=tone, outline=CARD, width=3)
        y += 270

    if bars:
        draw.rounded_rectangle([MARGIN, y, WIDTH - MARGIN, y + 80 + 58 * len(bars)], radius=24, fill=CARD)
        draw.text((MARGIN + 30, y + 24), data.get('bars_label', ''), font=font(26), fill=SOFT)
        for index, (name, share, text, state) in enumerate(bars):
            line = y + 72 + 58 * index
            draw.text((MARGIN + 30, line), fit(draw, name, font(27), 380), font=font(27), fill=INK)
            left, right = MARGIN + 430, WIDTH - MARGIN - 170
            draw.rounded_rectangle([left, line + 11, right, line + 25], radius=7, fill=LINE)
            draw.rounded_rectangle([left, line + 11, left + max(14, (right - left) * min(1, share)), line + 25],
                                   radius=7, fill=TONES.get(state, ACCENT))
            draw.text((WIDTH - MARGIN - 30 - draw.textlength(text, font=font(27, True)), line), text,
                      font=font(27, True), fill=INK)
        y += 104 + 58 * len(bars)

    if rows:
        draw.rounded_rectangle([MARGIN, y, WIDTH - MARGIN, y + 20 + 108 * len(rows)], radius=24, fill=CARD)
        for index, (state, title, detail) in enumerate(rows):
            line = y + 20 + 108 * index
            if index:
                draw.line([MARGIN + 30, line - 6, WIDTH - MARGIN - 30, line - 6], fill=LINE, width=2)
            draw.ellipse([MARGIN + 34, line + 20, MARGIN + 52, line + 38], fill=TONES.get(state, ACCENT))
            draw.text((MARGIN + 76, line + 8), fit(draw, title, font(30, True), inner - 110), font=font(30, True), fill=INK)
            draw.text((MARGIN + 76, line + 50), fit(draw, detail, font(25), inner - 110), font=font(25), fill=SOFT)

    if body:
        draw.rounded_rectangle([MARGIN, y, WIDTH - MARGIN, y + body_height + 48], radius=24, fill=CARD)
        line = y + 24
        for entry in body:
            if entry is None:
                line += 18
                continue
            state, bold, text, first = entry
            left = MARGIN + (70 if state else 30)
            if state and first:
                draw.ellipse([MARGIN + 32, line + 12, MARGIN + 48, line + 28], fill=TONES.get(state, ACCENT))
            draw.text((left, line), text, font=font(28, bold), fill=INK if bold else '#c3cdec')
            line += 42

    foot = data.get('foot', 'Atalaya · el detalle está en el panel')
    draw.text((MARGIN, height - 62), foot, font=font(22), fill=SOFT)
    return image


DEMO = {
    'tone': 'bad', 'title': 'reservas.example.com no responde',
    'subtitle': 'Caída desde las 10:42 · el proxy no alcanza la aplicación', 'stamp': '22 dic · 10:48',
    'metrics': [('Disponibilidad 24 h', '92,2 %', 'bad'), ('Latencia', '400 ms', 'warn'), ('Webs en pie', '3 / 4', 'warn')],
    'series': [42, 45, 41, 48, 44, 43, 50, 47, 45, 52, 49, 46, 58, 71, 120, 260, 400, 400, 400],
    'series_label': 'Latencia de la última hora (ms)',
    'rows': [('bad', 'reservas · contenedor db no saludable', 'El agente lo está investigando'),
             ('warn', 'archivos · memoria al 91 %', 'Sin acción automática'),
             ('good', 'tienda, blog y cofre', 'Funcionando con normalidad')],
    'foot': 'MAQUETA · datos inventados · los botones van debajo del mensaje, como hasta ahora',
}

if __name__ == '__main__':
    card(DEMO).save(sys.argv[1] if len(sys.argv) > 1 else 'tarjeta.png')
