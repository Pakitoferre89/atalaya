"""Qué hay pendiente, cuándo se aplica y qué se cuenta al acabar."""
import contextlib
import datetime as dt
import html
import json
import re
import secrets
import subprocess
import sys

import politicas
from . import comprobacion, impacto, tandas
from .comun import (
    AGENTS, APPS, DEPLOY, KEEP, MONITOR, PLANNED, PUSH, REMIND, VALID, WAIT, automatic, keyboard, market, newer)
from .telegram import DONE, REPLACED, seen
from .textos import MARKET, STEPS, closing_card, digest, links, short, totals

PROJECT = ('desplegar', 'reconstruir', 'etiqueta', 'base', 'imagen')      # lo que se hace en un proyecto propio


STOPPED = 'Ya lo deshiciste o lo frenaste: no se repite sin ti.'


def same(kind, pin, kept):
    """¿Es lo mismo que se deshizo o se frenó, aunque hoy se pida de otra manera o con algo más?"""
    if not pin or not kept or pin == kept:
        return bool(pin) and pin == kept
    if kind == 'sobra':             # lo que se pide y la huella de todo lo que se va
        (asked, _, mark), (before, _, old) = pin.partition('#'), kept.partition('#')
        return mark == old or bool(set(asked.split()) & set(before.split()))
    return kind == 'plataforma' and bool(set(pin.split()) & set(kept.split()))


class Programacion:
    def slot(self, offer, now):
        """Cuándo le toca: la próxima hora de aplicar, o la de su día de la semana si tiene uno."""
        at = self.policy.next_window(now)
        while offer.get('day', dt.datetime.fromtimestamp(at).weekday()) != dt.datetime.fromtimestamp(at).weekday():
            at = self.policy.next_window(at)
        return at

    def propose(self, kind, target, card, trial, now, button, pin, hand='', link='', **facts):
        """La tarjeta de algo que se puede actualizar. Si pasó la prueba del clon y lo
        automático está puesto, queda programado; si no, o si «hand» da un motivo, espera al botón."""
        key, offers = f'{kind}:{target}', self.state.setdefault('offers', {})
        passed = bool(trial) and trial['tested'] and trial['ok']
        hand = hand or STOPPED * same(kind, pin, self.state.get('vetoed', {}).get(key))
        self.state.get('refused', {}).pop(str(self.offer_ct(dict(kind=kind, target=target))), None)
        no = self.policy.decide(self.offer_ct(dict(kind=kind, target=target)), kind, 'programada',
                                now=now, trial=passed)
        if not automatic() or not passed or hand or no and no.code in ('excluido', 'monitoring'):
            more = dict(pin=pin) if kind in ('plataforma', 'sobra', 'propias') else {}        # hay que saber cuáles son
            more.update({k: v for k, v in facts.items() if k in ('pull', 'sha', 'esperado', 'caso') or k == 'main' and passed})
            wait = f'\n\n👤 <b>Espera tu botón.</b> {html.escape(hand)}' if hand and passed and automatic() else ''
            wait += '\n\nSi no pulsas nada, no se hará.' if facts.get('pull') else ''
            return self.offer(kind, target, card + self.tested(trial) + wait, now, button, link, **more)
        at = self.slot(facts, now)
        when = dt.datetime.fromtimestamp(at).strftime('%d/%m a las %H:%M')
        text = (card.replace('No se actualiza sola.\n', '').replace(MARKET, '') + self.tested(trial)
                + f'\n\n⏰ <b>Se aplicará sola el {when}.</b> No tienes que hacer nada; pulsa '
                  '«No aplicar» para frenarla.')
        ident = secrets.token_urlsafe(9)
        # Se programa después de entregar el aviso: si no llega, nadie podría frenarla.
        markup = keyboard(('Aplicar ahora', 'a:' + ident), ('No aplicar', 'x:' + ident))
        if link:
            markup['inline_keyboard'].append([{'text': seen(link), 'url': link}])
        message = self.say(text, markup)
        if not message:
            raise OSError('Telegram no ha confirmado el aviso')
        self.withdraw(kind, target, REPLACED)
        offers[ident] = dict(kind=kind, target=target, text=text, made=now, confirm=False, at=at,
                             pin=pin, message=message, **facts)
        self.save()

    def refuse(self, kind, target, card, trial):
        """No ha superado la prueba: se cuenta, y lo que se hubiera ofrecido antes se retira."""
        self.say(self.refusal(card, trial))
        self.withdraw(kind, target, REPLACED)
        ct = self.offer_ct(dict(kind=kind, target=target))
        self.state.setdefault('refused', {})[str(ct)] = ' '.join(trial['notes'])[:200]

    def finished(self, offer):
        """¿Ya está hecho lo que ofrece la tarjeta? Si no se puede saber, no."""
        name, _, image = str(offer['target']).partition('|')
        try:
            if offer['kind'] == 'parches':      # los de la noche los pone otro programa: consta en el historial
                return any(op.get('tipo') == 'parches' and str(op.get('ct')) == name
                           and op.get('resultado') == 'hecho' and op['inicio'] > offer['made']
                           for op in self.policy.journal.operations())
            if offer['kind'] == 'app':
                have = self.installed(name)
                return bool(have) and not newer(self.latest(name), have)
            if offer['kind'] == 'imagen':
                return self.newest(DEPLOY[name], image)[1]
            if offer['kind'] == 'plataforma':
                return self.in_place(offer['pin'])
            if offer['kind'] == 'sobra':
                return self.stripped(int(name), offer['pin'])
            if offer['kind'] == 'retroporte':
                return self.backport_in(int(name), offer['pin'])
            if offer['kind'] == 'sistema':
                return self.release(int(name)) == offer['pin'].split()[1]
        except (RuntimeError, ValueError, KeyError, OSError, IndexError, TypeError,
                subprocess.TimeoutExpired):
            pass
        return False

    def tidy(self, now):
        """Las tarjetas de parches que ya entraron de noche, sin esperar al repaso de cada seis horas."""
        for offer in list(self.state.get('offers', {}).values()):
            if offer['kind'] == 'parches' and self.finished(offer):
                self.withdraw('parches', offer['target'])

    def newest(self, spec, image):
        """(la publicada, si es la que ya se usa). (None, True): construida aquí, no hay otra."""
        local = self.git(spec, "docker image inspect --format "
                               f"'{{{{json .RepoDigests}}}}' '{image}'")
        digests = [d.split('@')[1] for d in json.loads(local) or []]
        if not digests:
            return None, True
        digest = self.remote_digest(spec, image)
        return digest, digest in digests

    def offer_ct(self, offer):
        if offer['kind'] == 'parches':
            return offer['target']
        if offer['kind'] in ('sobra', 'sistema', 'retroporte'):
            return int(str(offer['target']).split('|')[0])
        if offer['kind'] in ('plataforma', 'propias'):
            return MONITOR
        if offer['kind'] == 'reversion':
            return offer['ct']
        known = DEPLOY if offer['kind'] in PROJECT else APPS
        return known.get(str(offer['target']).split('|')[0], {}).get('ct')

    def changed(self, offer):
        """¿Ha salido algo distinto de lo que se probó? None si no se puede saber."""
        name, _, image = str(offer['target']).partition('|')
        try:
            if offer['kind'] == 'app':
                return self.latest(name) != offer['pin']
            if offer['kind'] == 'imagen':
                return self.remote_digest(DEPLOY[name], image) != offer['pin']
            if offer['kind'] == 'plataforma':
                return self.replaced(offer['pin'])
            if offer['kind'] == 'sobra':
                return not self.still_the_same(int(name), offer['pin'])
            if offer.get('pull'):
                return self.moved_on(offer)
        except (RuntimeError, ValueError, KeyError, OSError, IndexError, TypeError,
                subprocess.TimeoutExpired):
            return None
        return False

    LASTING = ('bloqueado', 'excluido', 'prueba', 'monitoring')       # esperar unas horas no lo arregla

    def in_order(self, offers):
        """Primero lo que depende del mercado, para acabar antes de que abra. Monitoring, lo último:
        mientras cambia no hay paneles ni tarjetas con imagen. La imagen fijada, antes que el código de
        su proyecto: solo tiene un día a la semana, y el código la obligaría a probarse otra vez."""
        return sorted(offers.items(), key=lambda item: (3 if item[1]['kind'] in ('plataforma', 'propias') else
                      (0 if market(self.offer_ct(item[1])) else 2) - (item[1]['kind'] == 'etiqueta'),
                      self.weight(self.offer_ct(item[1])) if item[1]['kind'] in tandas.ALIKE else 0))

    def run_due(self, now):
        """Aplica una de las programadas a las que les ha llegado la hora (una por vuelta,
        para que entre medias se atiendan los botones)."""
        offers = self.state.get('offers', {})
        for ident, offer in self.in_order(offers):
            if 'at' not in offer:
                continue
            if not automatic():
                del offer['at']
                self.save()
                continue
            if same(offer['kind'], offer.get('pin'), self.state.get('vetoed', {}).get(f"{offer['kind']}:{offer['target']}")):
                del offer['at']                 # se programó antes de que lo deshicieras
                offer['text'] = offer['text'].split('\n\n⏰')[0] + f'\n\n👤 <b>Espera tu botón.</b> {STOPPED}'
                self.save()
                self.edit(offer.get('message'), offer['text'], keyboard(('Aplicar ahora', 'a:' + ident), ('No aplicar', 'x:' + ident)))
                continue
            if not self.policy.on_time(offer['at']):        # se ha cambiado la hora en los ajustes
                offer['at'] = self.slot(offer, now)
                self.save()
            if now < offer['at']:
                continue
            title = html.escape(self.titled(offer, self.named()) if offer['kind'] == 'sobra' else
                                short(str(offer['target']).split('|')[0]))
            if now - offer['at'] > self.policy.margin:
                self.postpone(offer, title, now, offer.pop('waits', 'El bot no estaba disponible a su hora.'))
                continue
            if not offer.get('message'):        # de antes de exigir el aviso entregado
                self.forget(ident, offer)
                continue
            offer['waits'] = 'No había conexión con Telegram.'
            if self.drain(now):                 # quizá habías pulsado «No aplicar»: se empieza de nuevo
                return
            no = self.policy.decide(self.offer_ct(offer), offer['kind'], 'programada', now=now,
                                    at=offer['at'])
            if no and no.code in self.LASTING:
                del offer['at']
                self.save()
                why = 'Su equipo quedó para revisar a mano.' if no.code == 'bloqueado' else no.text
                self.notify(f'🟠 <b>{title}: no se aplica sola</b>\n{html.escape(why)}')
                continue
            if no:                              # se vuelve a mirar en la próxima vuelta
                if no.code == 'carga':
                    impacto.postponed(f"{offer['kind']} {offer['target']}", now)
                offer['waits'] = no.text
                self.save()
                continue
            failed = self.batch_failed(offer, now)
            if failed:
                self.stop_batch(offer, failed, now)
                return
            waits = self.batch_waits(offer, now)
            if waits:                           # mientras, puede ir otra cosa
                offer['waits'] = waits
                self.save()
                continue
            changed = self.changed(offer)
            if changed is None:
                offer['waits'] = 'No he podido comprobar que sea la que probé.'
                self.save()
            elif changed:
                self.forget(ident, offer)
                self.notify(f'🔵 <b>{title}: ha salido otra versión</b>\nNo aplico la que probé; '
                            'la pruebo de nuevo antes.')
            else:
                offer.pop('waits', None)
                del offers[ident]               # de un solo uso, antes de ejecutar
                for other in offers.values():
                    if other.get('at', now + 1) <= now:
                        other.setdefault('waits', 'No ha dado tiempo: había otros cambios delante.')
                self.save()
                self.run_offer(offer, offer['message'], now, ident)
                return

    SEEN = dict(app='app-', imagen='imagen-', reconstruir='reconstruir-', parches='parches-',
                desplegar='codigo-', etiqueta='etiqueta-', base='base-', plataforma='plataforma-', sobra='sobra-',
                propias='propias-', sistema='sistema-')

    def forget(self, ident, offer):
        """Como si no se hubiera ofrecido: se vuelve a probar y a avisar."""
        self.state.get('offers', {}).pop(ident, None)
        seen = self.state.get('seen', {})
        seen.pop(self.SEEN.get(offer['kind'], '') + str(offer['target']), None)
        if offer.get('pull') and offer['kind'] == 'desplegar':
            seen.pop('pr-' + offer['target'], None)
        self.state['scanned'] = 0
        self.save()

    def postpone(self, offer, title, now, why):
        until = self.policy.paused(now)
        offer['at'] = self.slot(offer, until if until and until != politicas.UNREADABLE else now)
        self.save()
        when = dt.datetime.fromtimestamp(offer['at']).strftime('%d/%m a las %H:%M')
        self.notify(f'🟡 <b>{title}: no se ha aplicado hoy</b>\n{html.escape(why)} '
                    f'Lo intento el {when}.')

    def run_offer(self, offer, where, now, scheduled=None):
        """Con «scheduled» (su identificador) nadie ha pulsado: le había llegado la hora."""
        if self.finished(offer):
            self.withdraw(offer['kind'], offer['target'])       # si hubiera otra tarjeta igual
            return self.edit(where, offer['text'].split('\n\n⏰')[0] + '\n\n' + DONE) if where else None
        self.state.get('vetoed', {}).pop(f"{offer['kind']}:{offer['target']}", None)
        self.state['running'] = dict(message=where, offer=offer)       # si se corta, se sabrá
        self.save()
        if where:
            self.edit(where, offer['text'] + '\n\n⏳ En marcha…')
        self.said = []
        self.order = dict(who='programada', at=offer['at'], base=now - self.clock()) if scheduled \
            else dict(who='boton')
        self.giving = offer
        try:
            self.execute(offer, now)
        except politicas.Refused as no:         # ha dejado de poderse mientras esperaba su turno
            self.state.setdefault('offers', {})[scheduled] = dict(offer, waits=no.text)
            self.said = []
        finally:
            self.order, self.giving = dict(who='boton'), None
        self.state.pop('running', None)
        self.save()
        if where and scheduled in self.state.get('offers', {}):
            self.edit(where, offer['text'], keyboard(('Aplicar ahora', 'a:' + scheduled),
                                                     ('No aplicar', 'x:' + scheduled)), sure=True)
        elif where:     # el primer mensaje es el resultado; la tarjeta deja de decir «En marcha»
            good = bool(self.said) and self.said[0].startswith('🟢')
            end = '✅ Terminado.' if good else '⚠️ Terminado con problemas: mira el resultado.'
            self.edit(where, offer['text'] + '\n\n' + end, sure=True)

    def due(self, key, value, now):
        """Cada cosa se avisa una vez; vuelve si cambia o pasa una semana.

        Solo se apunta con mark(), cuando la tarjeta ha salido de verdad.
        """
        seen = self.state.setdefault('seen', {})
        if value is None:
            seen.pop(key, None)
            for kind, prefix in self.SEEN.items():
                if key.startswith(prefix):
                    self.withdraw(kind, key[len(prefix):])
            return False
        return key not in seen or seen[key][0] != value or now - seen[key][1] >= REMIND

    def mark(self, key, value, now):
        tried = {'pr-', *self.SEEN.values()} - {'parches-', 'codigo-'}      # lo que pasa por un clon
        if key.startswith(tuple(tried)) and self.policy.paused(now):
            self.state.setdefault('untried', []).append(key)    # se probará al acabar la pausa
        self.state['seen'][key] = [value, now]
        self.save()     # si no, un reinicio repite la tarjeta

    def scan(self, now):
        errors = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)
        offers = self.state.setdefault('offers', {})
        for ident in [i for i, o in offers.items()
                      if now - o['made'] > (PLANNED if 'at' in o else VALID)]:
            del offers[ident]
        self.new_storage(now)
        cts = {ct: name for ct, name in self.machines() if not self.locked(ct)}
        for ct, machine in cts.items():
            try:
                with self.lock():
                    details = self.pending(ct)
                    packages = [name for name, _, _ in details]
                    with politicas.grant(ct):
                        self.expire(ct, now)
            except errors as exc:
                print(f'CT {ct}: {exc}', file=sys.stderr, flush=True)
                continue
            value = ' '.join(sorted(packages)) or None
            if self.due(f'parches-{ct}', value, now):
                names = '\n'.join(self.fixed_by(ct, details))
                count = '1 parche' if len(packages) == 1 else f'{len(packages)} parches'
                self.offer('parches', ct, f'🟠 <b>{count} de seguridad</b>\n{html.escape(machine)}'
                                          f' (CT {ct})\n\n<blockquote>{html.escape(names)}'
                                          '</blockquote>', now)
                self.mark(f'parches-{ct}', value, now)
        for name, spec in APPS.items():
            if spec['ct'] not in cts:
                continue
            try:
                have = self.installed(name)
            except errors:
                have = None
            if not have:
                if self.due('ciega-' + name, 'si', now):
                    self.say(f"⚪ <b>{spec['title']}</b>\nNo puedo leer la versión instalada "
                             f"en el CT {spec['ct']}; no sé si está al día.")
                    self.mark('ciega-' + name, 'si', now)
                continue
            try:
                published = self.latest(name)
            except errors as exc:
                print(f'{name}: GitHub no contesta: {exc}', file=sys.stderr, flush=True)
                continue
            if self.due('app-' + name, published if newer(published, have) else None, now):
                card = (f"🔵 <b>Versión nueva · {spec['title']}</b>\nCT {spec['ct']}\n\n"
                        f'<blockquote>{have} → {published}</blockquote>')
                trial = self.rehearse_app(name, have)
                if trial is WAIT:
                    continue
                if self.failed(trial):
                    self.refuse('app', name, card, trial)
                else:
                    self.propose('app', name, card, trial, now, 'Actualizar', published)
                self.mark('app-' + name, published, now)
        self.state['scanned'] = now
        self.save()

    def new_storage(self, now):
        """Un almacén lleno puede dañar todos los CT a la vez: se avisa con tiempo."""
        try:
            rows = self.policy.usage('--content', 'rootdir', strict=False)
            root = self.node.host('df', '-P', '/').splitlines()[-1].split()[4]
            rows.append(('/', 'disco del nodo', float(root.rstrip('%'))))
        except politicas.ERRORS as exc:
            if self.due('almacen-ilegible', 'si', now):
                self.say('🟠 <b>No puedo leer el almacenamiento del nodo</b>\nMientras siga así no se '
                         f'cambia nada por si estuviera lleno.\n{html.escape(str(exc)[-150:])}')
                self.mark('almacen-ilegible', 'si', now)
            return
        self.due('almacen-ilegible', None, now)
        for name in dict.fromkeys(row[0] for row in rows):
            _, what, used = max((row for row in rows if row[0] == name), key=lambda row: row[2])
            level = 'lleno' if used >= politicas.STOP else 'poco' if used >= politicas.WARN else None
            if not self.due('almacen-' + name, level, now):
                continue
            effect = ('No se hacen snapshots, pruebas ni cambios hasta que baje.' if level == 'lleno' else
                      f'Al {politicas.STOP} % dejo de hacer snapshots, pruebas y cambios.')
            self.say(f"{'🔴' if level == 'lleno' else '🟠'} <b>Almacén {html.escape(name)} al {used:.0f} %</b>\n"
                     f'Se está llenando ({what}). {effect}\nLibera sitio: snapshots viejos, imágenes de '
                     'Docker sin usar o CT que ya no necesites.')
            self.mark('almacen-' + name, level, now)

    def expire(self, ct, now):
        limit = dt.datetime.fromtimestamp(now - KEEP).strftime('%Y%m%d%H%M')
        for name, made in re.findall(r'(antes_app_(\d{12}))', self.node.pct('listsnapshot', str(ct))):
            if made < limit and name not in self.state.get('keep', []):
                self.node.pct('delsnapshot', str(ct), name)
        for name in re.findall(r'\bsandbox_\d{9,}\b', self.node.pct('listsnapshot', str(ct))):
            self.node.pct('delsnapshot', str(ct), name)     # con el cerrojo cogido no hay prueba en marcha

    def record(self, name, ok, text, now):
        if not self.state.get('done'):
            self.state['before'] = dict(self.state.get('review', {}))
        self.state.setdefault('done', []).append(dict(name=name, ok=ok, text=text, at=now))
        self.save()

    def review_again(self, now):
        """Tras desplegar, las cifras del repaso ya no valen: se pide otro."""
        ct = next((ct for ct, name in self.node.eligible() if name == AGENTS), None)
        if ct is None:
            return
        with contextlib.suppress(RuntimeError, OSError, subprocess.TimeoutExpired):
            self.node.run(ct, 'systemctl', 'start', '--no-block', 'agente.service')
            self.state['awaiting'] = now

    def closing(self, now):
        done = self.state.get('done')
        if not done or now - done[-1]['at'] < 600:
            return
        if any(now - o['made'] <= VALID and 'at' not in o
               for o in self.state.get('offers', {}).values()):
            return
        since = self.state.get('awaiting')
        if since and self.state.get('reviewed', 0) <= since and now - since < 1800:
            return
        self.say(closing_card(done, self.state.get('before', {}), self.state.get('review', {}),
                              self.state.get('left', {})))
        for key in ('done', 'before', 'awaiting'):
            self.state.pop(key, None)
        self.save()

    def relay(self, now):
        """Recoge lo que ha hecho el CT de agentes y lo guarda en Loki, una sola vez."""
        ct = next((ct for ct, name in self.node.eligible() if name == AGENTS), None)
        if ct is None:
            return
        reviewed = self.forward(ct, now, 'ultimo.json', 'relayed')
        if reviewed:
            self.state['review'] = totals(reviewed)
            self.state['reviewed'] = max(e.get('hora', 0) for e in reviewed)
            self.save()
        done = self.forward(ct, now, 'propuestas.json', 'proposed')
        impacts = [e for e in done if e.get('tipo') == 'afecta']
        done = [e for e in done if e.get('tipo') == 'propuesta']
        if done:
            self.state.setdefault('left', {}).update(
                {e.get('repo'): e.get('sin_arreglar', '') for e in done})
            self.save()
            done = [self.current(e) for e in done]
            self.say(digest(self.state.get('review', {}), done, impacts), links(done))

    def current(self, event):
        """Si la propuesta ya se integró a mano, que no pida revisarla."""
        spec = DEPLOY.get(event.get('repo'))
        found = re.search(r'/pull/(\d+)$', str(event.get('url')))
        if spec and found and self.hub:
            with contextlib.suppress(OSError, ValueError, KeyError):
                if self.hub('GET', f"/repos/{spec['repo']}/pulls/{found[1]}").get('merged'):
                    return dict(event, estado='integrado')
        return event

    def push(self, events, start, **labels):
        values = [[str(start + i), json.dumps(event, ensure_ascii=False)]
                  for i, event in enumerate(events)]
        self.node.run(MONITOR, 'sh', '-c',
                      'cd /opt/monitor-compose && exec docker compose exec -T collector '
                      'python -c "$1"', 'sh', PUSH,
                      input=json.dumps({'streams': [{'stream': labels or {'job': 'infra_agente'},
                                                     'values': values}]}))

    def new_images(self, now):
        """Imágenes de terceros (bases de datos y demás) con versión nueva. Solo avisa."""
        errors = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)
        self.state.pop('images', None)      # antes se avisaba una sola vez
        for name, spec in DEPLOY.items():
            if self.locked(spec['ct']):
                continue
            try:
                running = self.git(spec, "docker inspect --format '{{.Config.Image}}' "
                                         '$(docker compose ps -q)').split()
            except errors as exc:
                print(f'imágenes de {name}: {type(exc).__name__}', file=sys.stderr, flush=True)
                continue
            for image in sorted(set(running)):
                if '@' in image or not re.fullmatch(r'[\w./:-]+', image):
                    continue            # fijada a propósito
                try:
                    digest, current = self.newest(spec, image)
                except errors + (IndexError, TypeError):
                    continue
                if not digest:          # construida aquí: la renueva el despliegue
                    continue
                key = f'{name}|{image}'
                if self.due('imagen-' + key, None if current else digest, now):
                    card = (f'🔵 <b>{html.escape(short(name))}: imagen nueva</b>\n'
                            f'<code>{html.escape(image)}</code>\nNo se actualiza sola.\n'
                            f'{html.escape(self.database_note(spec["ct"]))}')
                    trial = self.rehearse_image(name, spec)
                    if trial is WAIT:
                        continue
                    if self.failed(trial):
                        self.refuse('imagen', key, card, trial)
                    elif trial:
                        self.propose('imagen', f'{name}|{image}', card, trial, now,
                                     'Actualizar la imagen', digest)
                    else:
                        self.say(card)
                        self.withdraw('imagen', key, REPLACED)
                    self.mark('imagen-' + key, digest, now)
        self.save()

    def new_rebuilds(self, now):
        """Imágenes propias viejas con fallos ya corregidos: se ofrece construirlas de nuevo."""
        errors = (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired)
        cts = dict(self.node.eligible())
        for name, spec in DEPLOY.items():
            if spec['ct'] not in cts or self.locked(spec['ct']) or not spec.get('repo'):
                continue
            try:
                found = self.stale(name, spec, now)
            except errors + (IndexError, TypeError) as exc:
                print(f'reconstruir {name}: {type(exc).__name__}', file=sys.stderr, flush=True)
                continue
            if found is None or not self.due('reconstruir-' + name, 'si' if found[1] else None, now):
                continue
            (own, flaws), left = found, []
            trial = self.rehearse_rebuild(name, spec, now, own, left)
            if trial is WAIT:
                continue
            result = left[0] if left else None
            gone = len(flaws & {row['cve'] for row in result['fuera']}) if result else None
            if gone == 0:                   # reconstruir no los quita: no se molesta con eso
                self.tried(name, flaws, now)
                self.due('reconstruir-' + name, None, now)
                continue
            effect = (f'Quita todos los fallos críticos o altos con corrección publicada ({gone}).'
                      if gone == len(flaws) else f'Quita {gone} de los {len(flaws)} fallos críticos o altos con corrección publicada.'
                      if gone else f'Su imagen tiene {len(flaws)} fallos críticos o altos con corrección '
                      'publicada. Los que vengan dentro de la propia base pueden seguir.')
            card = (f'🔵 <b>{html.escape(short(name))}: reconstruir</b>\n\n{effect} '
                    'El código no cambia: se trae la base y el sistema al día.')
            if self.failed(trial):
                self.refuse('reconstruir', name, card, trial)
            else:
                self.propose('reconstruir', name, card, trial, now, 'Reconstruir', 'si', hand=self.why_not(result),
                             esperado=comprobacion.promised(result))
            self.mark('reconstruir-' + name, 'si', now)
        self.save()

    def track(self, name, pull, current, now):
        url = pull['html_url']
        state = 'pr' if pull['state'] == 'open' else \
            'integrado' if pull.get('merged_at') else 'descartado'
        before = self.state.get('tracked', {}).get(url, [None])[0]
        if state == 'integrado' and (current or before == STEPS['desplegado']):
            state = 'desplegado'
        step = STEPS[state]
        self.note(url, step, now, dict(tipo='ciclo', repo=name, url=url, paso=step,
                                       titulo=pull.get('title', ''),
                                       abierta=int(state == 'pr')))

    def note(self, key, value, now, event):
        """Se anota al cambiar y una vez al día, para que el panel no lo pierda."""
        tracked = self.state.setdefault('tracked', {})
        old = tracked.get(key)
        if old and old[0] == value and now - old[2] < 86400:
            return
        since = old[1] if old and old[0] == value else int(now)
        self.pushed += 1
        self.push([dict(event, desde=since, hora=int(now))],
                  int(now) * 10 ** 9 + 3000 + self.pushed)
        tracked[key] = [value, since, int(now)]
        self.save()

    def execute(self, offer, now):
        try:
            cts = dict(self.machines())
            if offer['kind'] in PROJECT[:-1] and offer['target'] in DEPLOY \
                    and DEPLOY[offer['target']]['ct'] in cts:
                self.deploy(offer, now)
            elif offer['kind'] == 'parches' and offer['target'] in cts:
                self.patch(offer['target'], cts[offer['target']])
            elif offer['kind'] == 'app' and offer['target'] in APPS \
                    and APPS[offer['target']]['ct'] in cts:
                self.update(offer['target'], now)
            elif offer['kind'] == 'arreglo' and DEPLOY.get(offer['target'], {}).get('repo'):
                self.remedy(offer['target'], offer.get('diagnostico', ''))
            elif offer['kind'] == 'imagen' and offer['target'].partition('|')[0] in DEPLOY \
                    and DEPLOY[offer['target'].partition('|')[0]]['ct'] in cts:
                self.refresh(offer['target'].partition('|')[0], now,
                             offer['target'].partition('|')[2])
            elif offer['kind'] == 'plataforma' and MONITOR in cts:
                self.platform(offer, now)
            elif offer['kind'] == 'propias' and MONITOR in cts:
                self.renew(offer, now)
            elif offer['kind'] == 'sobra' and int(offer['target']) in cts:
                self.strip(offer, now)
            elif offer['kind'] == 'sistema' and int(offer['target']) in cts:
                self.raise_release(offer, now)
            elif offer['kind'] == 'retroporte' and self.offer_ct(offer) in cts:
                self.install_backport(offer, now)
            elif offer['kind'] == 'reversion' and offer['ct'] in cts:
                self.go_back(offer, now)
            else:
                self.notify('No se ha hecho nada: ese equipo no está disponible.')
        except politicas.Refused as no:
            if self.order['who'] == 'programada':
                raise                   # se intentará más tarde
            self.notify(f'🟠 <b>No se ha tocado</b>\n{html.escape(no.text)}')
        except politicas.ERRORS as exc:
            self.notify('🔴 <b>Ha fallado</b>\n' + html.escape(str(exc)[-300:])
                        + '\nRevisa el equipo.')
