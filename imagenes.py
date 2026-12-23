"""Recetas de imagen: las reglas fijas con las que el agente quita fallos de un Dockerfile.

Nada de esto lo decide una IA: cada regla cambia una cosa conocida y, si no está segura, no toca.
Aquí no hay Docker. Atalaya construye el resultado desde cero en un clon antes de aplicarlo.
"""
import datetime as dt
import json
import re
import subprocess
from pathlib import PurePosixPath

ERRORS = (RuntimeError, OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired)
SUPPORT = 365               # días de soporte que le tienen que quedar a la versión elegida
YOUNG = 3                   # días que espera algo recién publicado
PRODUCTS = {'node': 'nodejs', 'python': 'python'}
DEBIAN = {'node': 'bookworm'}       # la de siempre en las etiquetas que no la dicen
NO_NPM = re.compile(r'\brm\s+-\w*r\w*\b[^\n]*node_modules/npm\b')
NPM = re.compile(r'\b(?:npm|npx|yarn|pnpm|corepack)\b')
CALLS_NPM = re.compile(r'\b(?:spawn|exec|execFile)(?:Sync)?\(\s*[\'"`](?:npm|npx|yarn|pnpm)\b')
CODE = ('.js', '.mjs', '.cjs', '.ts', '.tsx')


def read(path):
    if path.is_symlink():
        raise RuntimeError(f'{path.name} es un enlace')
    return path.read_text(encoding='utf-8')


# --- Versiones con soporte ------------------------------------------------------

def day(value):
    return dt.date.fromisoformat(value) if isinstance(value, str) else None


def successor(cycles, current, today):
    """La versión posterior más cercana a la que le queda soporte de sobra; None si la de ahora lo tiene."""
    known = {str(c['cycle']): c for c in cycles}
    end = day(known.get(current, {}).get('eol'))
    if not end or end > today:
        return None
    order = lambda cycle: tuple(int(x) for x in re.findall(r'\d+', cycle))
    long_term = any(c.get('lts') for c in cycles)
    good = []
    for cycle, data in known.items():
        until, since = day(data.get('eol')), day(data.get('lts'))
        if until and (until - today).days >= SUPPORT and order(cycle) > order(current) \
                and (not long_term or data.get('lts') and (since is None or since <= today)):
            good.append(cycle)
    return min(good, key=order) if good else None


def moved_base(reference, io, today):
    """(referencia nueva, «node 20 → 24») si su versión ya no tiene soporte y la otra está publicada."""
    found = re.fullmatch(r'(node|python):(\d+(?:\.\d+)?)(?:\.\d+)*((?:-[a-z0-9.]+)*)', reference)
    if not found:
        return None
    name, version, variant = found.groups()
    version = version.split('.')[0] if name == 'node' else version
    new = successor(io.cycles(PRODUCTS[name]), version, today)
    if not new:
        return None
    if name in DEBIAN and variant in ('', '-slim'):     # que solo cambie el lenguaje, no el sistema
        variant = f'-{DEBIAN[name]}{variant}'
    tag = re.sub(r'(alpine)[\d.]+', r'\1', new + variant)
    return (f'{name}:{tag}', f'{name} {version} → {new}') if tag in io.tags(name) else None


def raise_bases(text, io, today, pattern):
    """Las líneas FROM o image: con la versión nueva. Devuelve (texto, cambios)."""
    changes = []

    def change(found):
        try:
            moved = moved_base(found[2], io, today)
        except ERRORS:              # quien publica las fechas o las etiquetas no contesta
            return found[0]
        if not moved:
            return found[0]
        changes.append(moved[1])
        return found[1] + moved[0] + found[3]
    return pattern.sub(change, text), changes


FROM = re.compile(r'^(FROM[ \t]+(?:--\S+[ \t]+)*)([^\s@$]+)([ \t]*$|[ \t]+AS\b.*$)', re.M | re.I)
IMAGE = re.compile(r'^([ \t]*image:[ \t]*["\']?)([^\s"\'#@$]+)(["\']?[ \t]*(?:#.*)?)$', re.M)


def raise_database(clean, io, today):
    """MySQL sin soporte a la siguiente con soporte largo. Va aparte: volver atrás exige el snapshot."""
    files, lines = {}, []
    for path in compose_files(clean):
        old = read(path)
        if 'default-authentication-plugin' in old or 'default_authentication_plugin' in old:
            continue                # la 8.4 no arranca con esa opción

        def change(found):
            image = re.fullmatch(r'mysql:(\d+\.\d+)(?:\.\d+)?', found[2])
            try:
                new = image and successor(io.cycles('mysql'), image[1], today)
                if not new or new not in io.tags('mysql'):
                    return found[0]
            except ERRORS:
                return found[0]
            lines.append(f'- mysql {image[1]} → {new}')
            return f'{found[1]}mysql:{new}{found[3]}'
        new = IMAGE.sub(change, old)
        if new != old:
            files[path.relative_to(clean).as_posix()] = new
    text = ('**Base de datos**\n' + '\n'.join(lines) + '\n\nLa versión de ahora ya no recibe arreglos. MySQL '
            'convierte los datos al arrancar y no sabe volver: para deshacerlo hay que restaurar el snapshot.') \
        if files else ''
    return dict(files=files, text=text)


# --- Dockerfile -----------------------------------------------------------------

def orders(text):
    """[(dónde empieza, dónde acaba, orden, texto)], con las líneas partidas ya unidas."""
    found, start, joined, at = [], None, '', 0
    for line in text.splitlines(keepends=True):
        bare = line.strip()
        if start is None and (not bare or bare.startswith('#')):
            at += len(line)
            continue
        start = at if start is None else start
        at += len(line)
        if bare.startswith('#'):            # comentario en medio de una orden partida
            continue
        joined += ' ' + bare.rstrip('\\').strip()
        if not bare.endswith('\\'):
            word = joined.split()[0].upper()
            found.append((start, at, word, joined.strip()))
            start, joined = None, ''
    return found


def inside(path, copied):
    """¿Puede acabar ese fichero en la imagen? Un guion auxiliar, solo si lo copia; lo demás se da por hecho."""
    helpers = [n for n, part in enumerate(path.parts[:-1]) if part in ('scripts', 'tools', 'test', 'tests', 'e2e')]
    if not helpers:
        return True
    own = path.parts[helpers[0]:]
    return any(not part or part.split('/')[-1] in own for part in copied)


def starts_with_npm(steps, sources, composes):
    """¿Hace falta npm para arrancar? También sí cuando no se puede saber."""
    launch = [text for _, _, word, text in steps if word in ('CMD', 'ENTRYPOINT', 'HEALTHCHECK')]
    if not any(re.match(r'(?i)CMD|ENTRYPOINT', text) for text in launch) or any(NPM.search(text) for text in launch):
        return True
    if any(NPM.search(line) for text in composes
           for line in re.findall(r'(?m)^\s*(?:command|entrypoint|test):.*(?:\n\s+-.*)*', text)):
        return True
    for name in {PurePosixPath(x).name for text in launch for x in re.findall(r'[\w./-]+\.sh\b', text)}:
        scripts = [text for path, text in sources.items() if path.name == name]
        if not scripts or any(NPM.search(line) for text in scripts for line in text.splitlines()
                              if not line.lstrip().startswith('#')):
            return True
    copied = [part.removeprefix('/app/').strip('./') for _, _, word, text in steps if word in ('COPY', 'ADD')
              for part in [w for w in text.split()[1:] if not w.startswith('--')][:-1]]
    return any(CALLS_NPM.search(text) and inside(path, copied) for path, text in sources.items() if path.suffix in CODE)


def without_npm(text, sources, composes):
    """La última fase, sin npm cuando solo servía para construir: trae sus propios fallos."""
    steps, bases = orders(text), {}
    begins = [n for n, step in enumerate(steps) if step[2] == 'FROM']
    for n in begins:
        words = [w for w in steps[n][3].split()[1:] if not w.startswith('--')]
        base = bases.get(words[0].lower(), words[0])
        bases[words[2].lower() if len(words) > 2 else ''] = base
    if not begins or not re.match(r'node:\d', base) or NO_NPM.search(text, steps[begins[-1]][0]) or '<<' in text:
        return text
    final = steps[begins[-1]:]
    if starts_with_npm(final, sources, composes):
        return text
    last = max(n for n, step in enumerate(final) if n == 0 or step[2] == 'RUN' and NPM.search(step[3]))
    if any(step[2] == 'USER' for step in final[:last]):
        return text
    at = next(step[0] for step in final[last + 1:] if step[2] in ('USER', 'CMD', 'ENTRYPOINT'))
    return (text[:at] + '# npm solo hacía falta para construir, y trae fallos propios.\n'
            'RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx\n' + text[at:])


CLONE = re.compile(r'git clone((?:[ \t]+--?[\w-]+(?:=\S+)?)*)[ \t]+(https://github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?)'
                   r'[ \t]+(/[\w./-]+)(?![^\n]*checkout)')


def pin_sources(text, io, today):
    """Lo que se baja de GitHub al construir, siempre el mismo commit. Devuelve (texto, cambios)."""
    changes = []

    def change(found):
        try:
            commit = io.commit(found[3], today - dt.timedelta(days=YOUNG))
        except ERRORS:
            return found[0]
        if not re.fullmatch(r'[0-9a-f]{40}', str(commit)):
            return found[0]
        changes.append(f'{found[3]} fijado al commit {commit[:10]}')
        return f'git clone -q {found[2]} {found[4]} && git -C {found[4]} checkout -q {commit}'
    return CLONE.sub(change, text), changes


def loosen_locks(clean):
    """Los paquetes que se empaquetan al construir no llevan huella: la garantía es el commit."""
    kept = {path.name for path in clean.rglob('*.tgz')}
    for path in sorted(clean.rglob('package-lock.json')):
        if 'node_modules' in path.parts or path.is_symlink():
            continue
        lock, changed = json.loads(read(path)), False
        for package in lock.get('packages', {}).values():
            source = str(package.get('resolved', ''))
            if source.startswith('file:') and source.endswith('.tgz') and source.rsplit('/', 1)[-1] not in kept:
                changed |= package.pop('integrity', None) is not None
        if changed:
            yield path, json.dumps(lock, indent=2, ensure_ascii=False) + '\n'


def system_of(image):
    """Qué gestor de paquetes trae la base, si es de las conocidas."""
    name, _, tag = image.split('@')[0].rpartition('/')[2].partition(':')
    if name not in ('node', 'python', 'nginx', 'debian', 'ubuntu', 'alpine'):
        return None
    return 'apk' if name == 'alpine' or 'alpine' in tag else 'apt'


def refresh_image(text):
    """Que la última fase actualice el sistema de su base al construirse."""
    if re.search(r'^ARG\s+PARCHES\b', text, re.M):
        return text
    stages, final = {}, None
    for found in re.finditer(r'^FROM[ \t]+(?:--\S+[ \t]+)*(\S+)(?:[ \t]+AS[ \t]+(\S+))?[^\n]*$',
                             text, re.M | re.I):
        image = stages.get(found[1].lower(), found[1])
        stages[(found[2] or '').lower()] = image
        final = (image, found.end())
    system = final and system_of(final[0])
    if not system:
        return text
    command = ('apk upgrade --no-cache' if system == 'apk' else
               'apt-get update && apt-get upgrade -y --no-install-recommends && '
               'rm -rf /var/lib/apt/lists/*')
    node = re.match(r'(?:.*/)?node:(\d+)', final[0])
    if node and not NO_NPM.search(text, final[1]) and (int(node[1]) in (20, 22) or int(node[1]) >= 24):     # las que admiten npm 11
        command += ' && npm install -g npm@11 --no-audit --no-fund'
    block = ('\n# El sistema de la base, al día en cada despliegue (PARCHES cambia cada día).\n'
             f'ARG PARCHES=\nRUN {command}')
    return text[:final[1]] + block + text[final[1]:]


def recipes(clean):
    for path in sorted(clean.rglob('*')):
        name = path.name.lower()
        if (name == 'dockerfile' or name.startswith('dockerfile.') or name.endswith('.dockerfile')) \
                and 'dev' not in name.replace('dockerfile', '') and 'node_modules' not in path.parts \
                and path.is_file() and not path.is_symlink():
            yield path


def renew(clean, io, today=None):
    """Todas las reglas sobre las recetas del repositorio: {ficheros nuevos} y su explicación."""
    today, files, lines = today or dt.date.today(), {}, []
    sources = {path: read(path) for path in clean.rglob('*')
               if path.suffix in CODE + ('.sh',) and 'node_modules' not in path.parts and path.is_file()
               and not path.is_symlink() and path.stat().st_size < 1_000_000}
    composes = [read(path) for path in compose_files(clean)]
    pinned = False
    for path in recipes(clean):
        old, done = read(path), []
        new, changes = raise_bases(old, io, today, FROM)
        done += [f'{x} (la de antes ya no recibe arreglos)' for x in dict.fromkeys(changes)]
        new, changes = pin_sources(new, io, today)
        done, pinned = done + changes, pinned or bool(changes)
        lean = without_npm(new, sources, composes)
        done += ['sin npm en la imagen final: solo servía para construir'] if lean != new else []
        new = refresh_image(lean)
        done += ['el sistema de la base, al día en cada despliegue'] if new != lean else []
        if new != old:
            relative = path.relative_to(clean).as_posix()
            files[relative] = new
            lines += [f'- {relative}: {x}' for x in done]
    for path in compose_files(clean):
        old = read(path)
        new, changes = raise_bases(old, io, today, IMAGE)
        if new != old:
            relative = path.relative_to(clean).as_posix()
            files[relative] = new
            lines += [f'- {relative}: {x}' for x in dict.fromkeys(changes)]
    for path, text in loosen_locks(clean) if pinned else ():
        relative = path.relative_to(clean).as_posix()
        files[relative] = text
        lines.append(f'- {relative}: sin la huella de lo que se empaqueta al construir; ahora la garantía es el commit')
    text = ('**Imagen**\n' + '\n'.join(lines) + '\n\nAquí no hay Docker: Atalaya la construye desde cero en un '
            'clon y, si falla, no se despliega.') if files else ''
    return dict(files=files, text=text)


PIN = re.compile(r'^(\d+)\.(\d+)\.(\d+)([a-z]?)$')
IMAGE_LINE = re.compile(r'^(\s*)image:\s*(["\']?)([^\s"\'#]+)\2[ \t]*(#.*)?$')


def tag_key(match):
    return (int(match[1]), int(match[2]), int(match[3]), match[4])


def newer_tag(current, tags):
    """La versión más nueva de la misma serie (mayor.menor) y con la misma forma, si la hay."""
    mine = PIN.match(current)
    if not mine:
        return None
    best = None
    for tag in tags:
        found = PIN.match(tag)
        if found and bool(found[4]) == bool(mine[4]) and found.groups()[:2] == mine.groups()[:2] \
                and tag_key(found) > tag_key(best or mine):
            best = found
    return best[0] if best else None


def other_series(current, tags):
    """La versión más nueva de una serie posterior, solo para contarla: no se propone."""
    mine = PIN.match(current)
    found = [PIN.match(t) for t in tags if PIN.match(t)]
    later = [f for f in found if mine and bool(f[4]) == bool(mine[4])
             and tag_key(f)[:2] > tag_key(mine)[:2]]
    return max(later, key=tag_key)[0] if later else None


def compose_files(clean):
    for path in sorted(clean.rglob('*')):
        name = path.name.lower()
        if re.fullmatch(r'(docker-)?compose.*\.ya?ml', name) and 'dev' not in name \
                and 'node_modules' not in path.parts and path.is_file() and not path.is_symlink():
            yield path


def settled(io, name, tag, tags, today):
    """(versión, huella) más nueva de la serie que ya lleva unos días publicada, o None."""
    tags = list(tags)
    while latest := newer_tag(tag, tags):
        digest, created = io.image(name, latest)
        if day(created[:10]) <= today - dt.timedelta(days=YOUNG):
            return latest, digest
        tags = [t for t in tags if t != latest]
    return None


def pin_images(clean, io, today=None):
    """Imágenes fijadas a una versión exacta con otra más nueva en su serie."""
    files, lines, notes, today = {}, [], [], today or dt.date.today()
    for path in compose_files(clean):
        old = read(path).split('\n')
        new = list(old)
        for number, line in enumerate(old):
            found = IMAGE_LINE.match(line)
            if not found or '$' in found[3]:
                continue
            reference, _, pinned = found[3].partition('@')
            name, _, tag = reference.rpartition(':')
            if not name or '/' in tag or not PIN.match(tag):
                continue
            try:
                tags = io.tags(name)
                latest, digest = settled(io, name, tag, tags, today) or ('', '')
            except ERRORS:
                continue                # un registro que no contesta no es un fallo
            if latest and pinned and not re.fullmatch(r'sha256:[0-9a-f]{64}', digest):
                continue
            service = next((m[2] for back in range(number - 1, -1, -1)
                            if (m := re.match(r'^(\s*)([\w.-]+):\s*$', old[back]))
                            and len(m[1]) < len(found[1])), '?')
            other = other_series(latest or tag, tags)
            if other:
                notes.append(f'- {service}: {name} {other} (otra serie; no se propone)')
            if latest:
                new[number] = line.replace(found[3], f'{name}:{latest}' + (f'@{digest}' if pinned else ''))
                lines.append(f'- {service}: {name} {tag} → {latest}')
        if new != old:
            files[path.relative_to(clean).as_posix()] = '\n'.join(new)
    text = ''
    if files:
        text = '**Imagen fijada**\n' + '\n'.join(lines) + '\n\nLa versión nueva de la misma serie.'
        if notes:
            text += '\nHay series más nuevas:\n' + '\n'.join(notes)
        text += '\nNo se puede probar aquí: se comprueba al desplegar y, si no arranca, vuelve la anterior.'
    return dict(files=files, text=text)
