"""Las dos imágenes que Monitoring construye en su equipo: el recolector y la IA.

Nadie las publica, así que se rehacen aquí cuando tienen fallos con corrección: base recién publicada,
la biblioteca de cifrado al día y sin «pip», que solo sirve para construir. Las bibliotecas se bajan
antes y se instalan sin red, como en la instalación. Se prueba en un clon y se pone como las demás.
"""
import datetime as dt
import json
import re
import shlex
import sys
import urllib.request

import politicas
from . import comprobacion
from .comun import MONITOR, Untouched, WAIT, parts
from .plataforma import CFG, HOME, REF, TIMERS, WHERE

OWN = ('collector', 'ai')
LIBRARY = 'cryptography'
CALM = 3 * 86400            # una versión recién salida espera unos días
WORKS = 'from cryptography.fernet import Fernet as F; f = F(F.generate_key()); assert f.decrypt(f.encrypt(b"x")) == b"x"'


def newest(now):
    """La última versión estable de la biblioteca que lleve unos días publicada."""
    request = urllib.request.Request(f'https://pypi.org/pypi/{LIBRARY}/json', headers={'User-Agent': 'monitoring'})
    with urllib.request.urlopen(request, timeout=30) as response:
        releases = json.load(response)['releases']
    ready = [version for version, files in releases.items() if re.fullmatch(r'[\d.]+', version) and files
             and not any(f.get('yanked') for f in files)
             and dt.datetime.fromisoformat(files[0]['upload_time_iso_8601'].replace('Z', '+00:00')).timestamp() < now - CALM]
    return max(ready, key=parts)


def recipe(version, base, digest, images):
    """Construye en una carpeta aparte: si algo falla, lo que hay no ha cambiado."""
    tags = ' '.join(f'-t {shlex.quote(image)}' for image in sorted(images))
    return (f'set -e; rm -rf app.new; cp -a app app.new; rm -rf app.new/wheels; mkdir app.new/wheels; '
            f'docker run --rm -v "$PWD/app.new/wheels:/w" {base}@{digest} pip download -q --no-cache-dir '
            f'--disable-pip-version-check --only-binary=:all: -d /w {LIBRARY}=={version}; '
            f"sed -i -E 's/{LIBRARY}==[0-9.]+/{LIBRARY}=={version}/' app.new/Dockerfile; "
            "grep -q 'pip uninstall' app.new/Dockerfile || "
            "sed -i -E '/pip install/s/$/ \\&\\& pip uninstall -y pip/' app.new/Dockerfile; "
            f"sed 's|^FROM .*|FROM {base}@{digest}|' app.new/Dockerfile > app.new/Dockerfile.exacto; "
            f'docker build -q --no-cache -f app.new/Dockerfile.exacto {tags} app.new')


PLACE = ('set -e; cp app.new/Dockerfile app/Dockerfile; rm -rf app/wheels; mv app.new/wheels app/wheels; rm -rf app.new; '
         'docker compose up -d ' + ' '.join(OWN))


class Propias:
    def homegrown(self):
        """{contenedor: imagen} de las que se construyen aquí."""
        return {name: ref for name, ref, service in self.standing(WHERE) if service in OWN and not REF.fullmatch(ref)}

    def ciphering(self, ct):
        """Las dos usan la biblioteca: que cifre y descifre dentro de cada una."""
        reasons = []
        for service in OWN:
            try:
                self.git(dict(WHERE, ct=ct), f"docker compose exec -T {service} python -c '{WORKS}'")
            except politicas.ERRORS:
                reasons.append(f'{service} no puede cifrar')
        return reasons

    def new_homegrown(self, now):
        if MONITOR not in dict(self.machines()) or self.locked(MONITOR):
            return
        rows = self.listed(MONITOR) or []
        if not any(row.get('fuente') in [f'Trivy / infra-monitor-{service}-1' for service in OWN] for row in rows):
            return
        images = self.homegrown()
        flaws = self.fixable(rows, set(images))
        if not flaws:
            return self.due('propias-monitoring', None, now)
        base = self.git(WHERE, "sed -n 's/^FROM //p' app/Dockerfile").strip()
        if not re.fullmatch(r'python:[\w.-]+', base):       # la receta no es la nuestra
            return
        version = newest(now)
        pin = f'{version} {base} {self.remote_digest(WHERE, base)}'
        if not self.due('propias-monitoring', pin, now):
            return
        left = []
        trial = self.rehearse_homegrown(pin, images, flaws, left)
        if trial is WAIT:
            return
        result = left[0] if left else None
        gone = len(flaws & {row['cve'] for row in result['fuera']}) if result else len(flaws)
        card = (f'🔵 <b>Monitoring: imágenes propias</b>\nCT {MONITOR}\n\n<blockquote>El recolector y la IA, reconstruidos\n'
                f'{LIBRARY} {version}</blockquote>\nQuita {gone} fallo{"s" * (gone != 1)} grave{"s" * (gone != 1)}. Mientras se cambia, '
                'un par de minutos sin medidas nuevas.')
        if self.failed(trial):
            self.refuse('propias', 'monitoring', card, trial)
        else:
            self.propose('propias', 'monitoring', card, trial, now, 'Reconstruir', pin, hand=self.why_not(result),
                         esperado=comprobacion.promised(result))
        self.mark('propias-monitoring', pin, now)
        self.save()

    def rehearse_homegrown(self, pin, images, flaws, left):
        if not self.box:
            return None
        wanted = self.answering(MONITOR)

        def check(clone):
            reasons = self.silent(clone, wanted) + self.ciphering(clone)
            if not reasons:
                left.append(self.examine(MONITOR, clone, set(images)))
                if left[0] and not flaws & {row['cve'] for row in left[0]['fuera']}:
                    reasons.append('la imagen nueva no quita fallos')
            return reasons

        return self.rehearse(MONITOR, dict(
            objetivo='imágenes propias de Monitoring', services=TIMERS, online=[self.inside(WHERE, recipe(*pin.split(), images.values()))],
            start=[f"ip addr add {CFG['monitoring_ip']}/32 dev lo 2>/dev/null || true",
                   self.inside(WHERE, PLACE + ' && docker compose up -d')], check=check))

    def renew(self, offer, now):
        dot, text = self.change(MONITOR, 'propias', 'reconstruir el recolector y la IA',
                                lambda op: self.renewing(op, offer['pin'], now), offer.get('esperado', ()))
        self.tell(dot, 'Monitoring: imágenes propias' + (' reconstruidas' if dot == '🟢' else ''), text,
                  'Monitoring · imágenes propias', now, MONITOR)
        self.show(dot, MONITOR)

    def renewing(self, op, pin, now):
        copies, _ = self.copied(WHERE, projects=False)
        saved, images = self.copy_line(copies, now), self.homegrown()
        wanted = self.answering(MONITOR)
        if not wanted or not images:
            raise Untouched('Monitoring ya no respondía antes de empezar.')
        before, snapshot = self.secured(op, MONITOR, now, copies)
        try:
            self.git(WHERE, recipe(*pin.split(), images.values()), timeout=1800)
        except politicas.ERRORS as exc:
            return '🟠', f'No se han podido construir; Monitoring sigue como estaba. {str(exc)[-200:]}', {}
        try:
            self.git(WHERE, PLACE, timeout=900)
            reasons = self.silent(MONITOR, wanted) + self.ciphering(MONITOR) or self.settled(MONITOR, before)
        except politicas.ERRORS as exc:
            reasons = [str(exc)[-200:]]
        if not reasons:
            base = pin.split()[1]           # lo que solo servía para construir, y las dos de antes, ya sin nombre
            self.central.tidy(self.git, WHERE, f'docker image rm {base} 2>/dev/null; docker image prune -f || true')
            return '🟢', f'En marcha y comprobadas.{saved}{self.undo_line(now)}', {}
        return self.restored(op, MONITOR, snapshot, before, reasons, saved)
