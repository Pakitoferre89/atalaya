"""Lo que se investiga: errores 5xx, avisos de CVE y copias que fallan."""
import contextlib
import datetime as dt
import html
import json
import re
import subprocess
import sys
import urllib.parse
from pathlib import Path

from historial import redact
from . import sincronia
from .comun import (
    AGENTS, ARREGLO_AUTO, CFG, DEPLOY, DIAGNOSE, DIAGNOSES_PER_DAY, FIXABLE, FIXES_PER_DAY, MONITOR,
    STALE_HOURS, SUSPECTS, WEBS, parts)


class Diagnostico:
    def fixed_by(self, ct, details):
        """Línea por paquete: versiones y, si el análisis lo sabe, qué fallos arregla."""
        fixes = {}
        try:
            for row in self.listed(ct, old=True) or []:
                if str(row.get('fuente', '')).startswith('Trivy / '):
                    named = fixes.setdefault((row.get('paquete'), row.get('corregida')), [])
                    named += {f"{row.get('cve')} ({row.get('prioridad')})"} - set(named)
        except (ValueError, KeyError, OSError, RuntimeError, subprocess.TimeoutExpired):
            fixes = {}
        lines = []
        for name, old, new in details[:8]:
            line = f'{name} {old} → {new}'.replace('  ', ' ')
            if fixes.get((name, new)):
                line += ' · ' + ', '.join(fixes[(name, new)][:3])
            lines.append(line)
        if len(details) > 8:
            lines.append(f'… y {len(details) - 8} más')
        return lines

    def by_hand(self, ct):
        """¿Sus parches esperan al botón?"""
        return ct in self.central.NEVER_PATCH or ct == MONITOR and not CFG['parchear_monitoring']

    def new_fixes(self, now):
        """Fallos críticos sin corrección: avisa el día que se publica una."""
        errors = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)
        first = 'waiting' not in self.state
        waiting = self.state.setdefault('waiting', {})
        out = []
        for ct, name in self.machines():
            try:
                found = self.listed(ct)
                if found is None:
                    continue        # sin datos no se olvida lo que se esperaba
                rows = [r for r in found if r.get('prioridad') == 'critica'
                        and str(r.get('fuente', '')).startswith('Trivy / ')]
            except errors:
                continue
            before, pending = waiting.get(str(ct), []), []
            for row in rows:
                source = row['fuente'].removeprefix('Trivy / ')
                ident = f"{source}|{row['cve']}"
                if row.get('corregida', '—') == '—':
                    pending.append(ident)
                elif ident in before:
                    if source == self.central.SYSTEM:
                        how = ('usa el botón de parches' if self.by_hand(ct)
                               else 'entra con los parches de las 04:00')
                    else:
                        how = 'vuelve a desplegar o actualiza la imagen'
                    line = f"• {name} · {row['paquete']} → {row['corregida']} ({row['cve']}): {how}"
                    out += [line] if line not in out else []
            waiting[str(ct)] = sorted(set(pending))
        total = sum(map(len, waiting.values()))
        if first and total:
            many = 'fallo crítico' if total == 1 else 'fallos críticos'
            self.say(f'⏳ Hay {total} {many} sin corrección publicada. Te avisaré cuando salga.')
        if out:
            more = f'\n… y {len(out) - 15} más en el panel 06.' if len(out) > 15 else ''
            self.say('🩹 <b>Ya hay corrección</b>\n' + html.escape('\n'.join(out[:15])) + more)
        self.save()

    @staticmethod
    def kev_advice(found):
        """En una línea, si hay que hacer algo con lo que se está avisando."""
        hows = {how for entry in found.values() for how in entry['how']}
        if len(hows) > 1:
            return 'mira el arreglo de cada uno.'
        how = hows.pop()
        if how.startswith('sin corrección'):
            none = 'ninguno tiene' if len(found) > 1 else 'no tiene'
            return f'nada todavía, {none} corrección. Te aviso cuando salga.'
        if how.startswith('entra'):
            return 'nada, entra solo con los parches de las 04:00.'
        if how.startswith('usa'):
            return 'usa el botón de parches.'
        return 'espera la tarjeta con botón de la imagen nueva.'

    @staticmethod
    def kev_entry(cve, entry):
        """Un CVE: dónde está, cómo se arregla y dónde consultarlo."""
        text = (f"<b>{html.escape(str(cve))}</b>\n{html.escape(str(entry['package']))}\n\n"
                f"📍 <b>Dónde ({len(entry['where'])}):</b> {html.escape(', '.join(entry['where']))}\n"
                f"🔧 <b>Arreglo:</b> {html.escape('; '.join(entry['how']))}")
        if re.fullmatch(r'CVE-\d{4}-\d{4,7}', str(cve)):
            text += (f'\n<a href="https://osv.dev/vulnerability/{cve}">OSV</a> · '
                     f'<a href="https://nvd.nist.gov/vuln/detail/{cve}">NVD</a> · '
                     '<a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog'
                     f'?search_api_fulltext={cve}">CISA</a> de {cve}')
        return text

    def evidence(self, web, project, spec):
        """Pruebas de solo lectura del CT del proyecto: estado, errores recientes y rutas con 5xx."""
        ct = spec['ct']
        listing = self.node.run(ct, 'sh', '-c', "docker ps -a --format '{{.Names}} {{.Status}}'")
        parts = [f'Web: {web} (proyecto {project})', '== Contenedores', listing.strip()]
        names = [line.split()[0] for line in listing.splitlines()
                 if line.strip() and re.fullmatch(r'[\w.-]+', line.split()[0])]
        for name in names:
            errors = self.node.run(
                ct, 'sh', '-c', f'docker logs --since 15m --tail 300 {name} 2>&1 | '
                                'grep -iE "error|fail|fatal|exception|denied|refused|timeout" | tail -15')
            if errors.strip():
                parts += [f'== Errores recientes · {name}', errors.strip()]
            routes = self.node.run(
                ct, 'sh', '-c', f'docker logs --since 10m {name} 2>&1 | grep -E "\\" 5[0-9][0-9] " | '
                                "sed -E 's/^.*\"([A-Z]+) ([^ ?\"]*)[^\"]*\" (5[0-9][0-9]) .*$/\\1 \\2 \\3/' | "
                                'sort | uniq -c | sort -rn | head -10')
            if routes.strip():
                parts += [f'== Rutas con 5xx · {name}', routes.strip()]
        return redact('\n'.join(parts))

    def owner(self, web):
        """(nombre, CT) de lo que hay detrás de una web: lo que diga `webs` o, si no, a dónde apunta."""
        if WEBS.get(web) in DEPLOY:
            return WEBS[web], DEPLOY[WEBS[web]]['ct']
        if not re.fullmatch(r'[\w.-]+', str(web)):
            return None
        query = urllib.parse.quote(f'infra_web{{web="{web}"}}', safe='')
        try:
            target = json.loads(self.node.run(
                MONITOR, 'docker', 'exec', 'infra-monitor-prometheus-1', 'wget', '-qO-',
                f'http://localhost:9090/api/v1/query?query={query}', timeout=30)
            )['data']['result'][0]['metric']['destino']
        except (ValueError, KeyError, IndexError):
            return None
        address = target.rsplit(':', 1)[0]
        for ct, name in self.node.eligible():
            if ct == MONITOR:
                continue
            with contextlib.suppress(RuntimeError, OSError, subprocess.TimeoutExpired):
                if address in self.node.run(ct, 'hostname', '-I').split():
                    return name, ct
        return None

    def diagnose(self, now):
        """Un 5xx nuevo en una web publicada: la IA del CT de agentes mira el porqué y lo cuenta."""
        if not DIAGNOSE:
            return
        errors = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)
        try:
            text = self.node.read(MONITOR, SUSPECTS)
            items = json.loads(text).get('investigar', []) if text else []
        except errors:
            return
        agents = next((ct for ct, name in self.node.eligible() if name == AGENTS), None)
        day = dt.datetime.fromtimestamp(now).strftime('%Y-%m-%d')
        spent = self.state.setdefault('diagnoses', {})
        if spent.get('day') != day:
            spent.update(day=day, n=0)
        for item in sorted(items, key=lambda i: i.get('hora', 0)):
            when = item.get('hora', 0)
            if when <= self.state.get('diagnosed', 0) or now - when > 3600:
                continue
            self.state['diagnosed'] = when          # de una vez: si falla no se repite
            self.save()
            try:
                found = self.owner(item.get('web')) if agents is not None \
                    and spent['n'] < DIAGNOSES_PER_DAY else None
                if not found:
                    print(f"Sin diagnóstico para {item.get('web')}", file=sys.stderr, flush=True)
                    continue
                spent['n'] += 1
                project, ct = found
                answer = self.node.run(agents, 'python3', '/opt/agente/propuesta.py', 'diagnosticar',
                                       input=self.evidence(item['web'], project, {'ct': ct}),
                                       timeout=180).strip()
            except errors as exc:
                print(f'Diagnóstico de {item.get("web")}: {str(exc)[-200:]}', file=sys.stderr,
                      flush=True)
                continue
            if answer:
                text = (f'🤖 <b>Diagnóstico · {html.escape(item["web"])}</b>\n'
                        f'{html.escape(answer[:1200])}\n\n<i>Hipótesis de la IA con los errores '
                        'de la app, sin IP ni correos. Puede equivocarse.</i>')
                if not (FIXABLE.search(answer) and DEPLOY.get(project, {}).get('repo')):
                    self.say(text)
                elif ARREGLO_AUTO and spent.get('fixes', 0) < FIXES_PER_DAY:
                    spent['fixes'] = spent.get('fixes', 0) + 1
                    self.save()
                    message = self.say(text)        # el diagnóstico sale ya; el PR tarda minutos
                    try:
                        block, markup = self.remedy_result(project, answer)
                    except errors as exc:
                        block, markup = ('🔴 <b>Sin arreglo</b>\n' + html.escape(str(exc)[-200:]),
                                         None)
                    if message:
                        self.edit(message, text + '\n\n' + block, markup)
                    else:
                        self.say(block, markup)
                else:
                    self.offer('arreglo', project, text, now, button='Proponer arreglo',
                               diagnostico=answer[:1500])

    def new_copy_failures(self, now):
        """La copia de las 04:00 apunta lo que no ha podido copiar; aquí se cuenta, una vez."""
        try:
            left = json.loads(Path(self.central.COPIES, 'fallos.json').read_text(encoding='utf-8'))
        except (OSError, ValueError):
            return
        if left.get('fallos') and self.state.get('copias') != left.get('fecha'):
            self.say('🔴 <b>Copia de base de datos fallida</b>\n'
                     + html.escape('\n'.join(left['fallos'][:8])))
            self.state['copias'] = left.get('fecha')
            self.save()

    def new_exploited(self, now):
        """Avisa de la base de datos vieja y de los CVE de tus equipos que se están explotando."""
        errors = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)
        try:
            intel, age = self.node.intelligence()
            kev = intel.kev()
        except (AttributeError,) + errors:
            return
        if self.due('bd-vieja', 'si' if age is not None and age > STALE_HOURS else None, now):
            self.say(f'🟠 <b>La base de vulnerabilidades está vieja</b>\nLleva {age} h sin '
                     'actualizarse: lo que el análisis da por limpio puede no serlo. Revisa que el CT de '
                     'Monitoring tenga salida a Internet.')
            self.mark('bd-vieja', 'si', now)
        if kev is None:
            return
        before = set(self.state.setdefault('kev2', []))    # «CVE|CT»: un equipo nuevo con el mismo CVE avisa
        told = set(before)
        found = {}
        for ct, name in self.machines():
            try:
                rows = self.listed(ct, old=True) or []         # aunque sea viejo: aquí se busca lo malo
            except errors:
                continue
            for row in rows:
                cve, source = row.get('cve'), str(row.get('fuente', '')).removeprefix('Trivy / ')
                if cve not in kev or f'{cve}|{ct}' in before:
                    continue
                told.add(f'{cve}|{ct}')
                if row.get('corregida', '—') == '—':
                    how = 'sin corrección publicada todavía; te aviso cuando salga'
                elif source == self.central.SYSTEM:
                    how = ('usa el botón de parches' if self.by_hand(ct)
                           else 'entra con los parches de las 04:00')
                else:
                    how = 'se arregla con una imagen nueva; te llegará una tarjeta con botón'
                entry = found.setdefault(cve, dict(package=row.get('paquete'), where=[], how=[]))
                place = name if source == self.central.SYSTEM else f'{name} · {source}'
                if place not in entry['where']:
                    entry['where'].append(place)
                if how not in entry['how']:
                    entry['how'].append(how)
        if found:
            out = [self.kev_entry(cve, entry) for cve, entry in found.items()]
            more = f'\n\n… y {len(out) - 6} más.' if len(out) > 6 else ''
            count = '1 fallo que ya se explota' if len(out) == 1 else f'{len(out)} fallos que ya se explotan'
            self.say(f'🟠 <b>{count}</b>\n'
                     f'<b>Qué hacer:</b> {self.kev_advice(found)}\n'
                     '<i>Otros atacantes ya los usan (catálogo KEV de CISA); no significa que te estén '
                     'atacando.</i>\n\n' + '\n\n'.join(out[:6]) + more)
            self.state['kev2'] = sorted(told)
            self.save()
            for ct in sorted({int(name.split('|')[1]) for name in told - before}):
                sincronia.note(ct, 'explotado', now, changed=False)     # que los paneles lo digan ya, sin esperar a mañana

    def remedy(self, project, diagnosis):
        self.notify(*self.remedy_result(project, diagnosis))

    def ask_fix(self, project, text, *how):
        """El agente prepara el cambio y abre un PR: no se integra ni se despliega nada."""
        agents = next((ct for ct, name in self.node.eligible() if name == AGENTS), None)
        if agents is None:
            raise RuntimeError('No encuentro el equipo de agentes.')
        out = self.node.run(agents, 'python3', '/opt/agente/propuesta.py', 'arreglar',
                            DEPLOY[project]['repo'], *how, input=text, timeout=900)
        try:
            return json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError) as exc:
            raise RuntimeError('El agente no contestó bien: ' + out.strip()[-200:]) from exc

    def remedy_result(self, project, diagnosis):
        event = self.ask_fix(project, diagnosis)
        link = event.get('url', '')
        button = {'inline_keyboard': [[{'text': 'Ver el PR', 'url': link}]]}
        if event.get('estado') == 'pr' and event.get('borrador'):
            return (f'🟡 <b>Arreglo en borrador, sin comprobar · {html.escape(project)}</b>\n'
                    'No había herramientas para probarlo: revísalo con cuidado. No se integra solo.',
                    button)
        if event.get('estado') == 'pr':
            return (f'🟢 <b>Arreglo propuesto · {html.escape(project)}</b>\n'
                    'Revisa el PR; no se integra solo.', button)
        if event.get('estado') == 'pendiente':
            return (f'🟡 <b>Ya hay una propuesta esperándote · {html.escape(project)}</b>\n'
                    'Revísala antes de pedir otra.', button)
        return (f'🔴 <b>Sin arreglo · {html.escape(project)}</b>\n'
                + html.escape(event.get('motivo') or 'La IA no ha propuesto ningún cambio.'), None)
