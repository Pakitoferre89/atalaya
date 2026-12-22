"""Cada domingo por la mañana: restaurar las copias en un clon y contar cómo ha ido."""
import datetime as dt
import html

import politicas
import verificacion
from .comun import CFG

SUNDAY, HOUR = 6, 9             # domingo a las 09:00
DAY = 15 * 3600                 # y hasta las 24:00: si el nodo no ha estado tranquilo, se dice


def last_sunday(now):
    day = dt.datetime.fromtimestamp(now)
    day -= dt.timedelta(days=(day.weekday() - SUNDAY) % 7)
    start = day.replace(hour=HOUR, minute=0, second=0, microsecond=0)
    return (start if start.timestamp() <= now else start - dt.timedelta(days=7)).timestamp()


class Copias:
    def weekly_copies(self, now):
        if not self.box or not verificacion.enabled(CFG) or self.state.get('verified', 0) >= last_sunday(now):
            return
        start, tries = last_sunday(now), self.state.get('verify_tries', 0)
        why = 'Se ha cortado dos veces.' if tries >= 2 else self.not_now(now)
        if now >= start + DAY or tries >= 2:
            if 'verified' in self.state or tries:       # recién instalado no se echa nada en falta
                self.notify('🟠 <b>Copias sin comprobar esta semana</b>\n' + html.escape(
                    self.state.get('verify_waits') or why or 'El bot no estaba en marcha el domingo.')
                    + '\n\nPara hacerlo ahora, en el nodo: python3 /root/aprobaciones.py verificar-copias')
            return self.verified(start)
        if why:
            if self.state.get('verify_waits') != why:
                self.state['verify_waits'] = why
                self.save()
            return
        self.state['verify_tries'] = tries + 1
        self.save()
        self.notify(self.verify('prueba'))
        self.verified(now)

    def not_now(self, now):
        if self.policy.paused(now):
            return 'Atalaya estaba en pausa.'
        return '' if self.quiet() else 'El nodo no ha estado tranquilo en todo el domingo.'

    def verified(self, when):
        self.state['verified'] = when
        for key in ('verify_tries', 'verify_waits'):
            self.state.pop(key, None)
        self.save()

    def verify(self, who):
        """Comprueba todas las copias y devuelve la tarjeta."""
        began = self.clock()
        checker = verificacion.Verifier(self.central, self.node, self.box, self.policy, self.sleep, self.clock)
        try:
            with self.lock():
                results = checker.run(who)
        except politicas.ERRORS as exc:
            return f'🟠 <b>Copias sin comprobar</b>\nLa comprobación ha fallado: {html.escape(str(exc)[-200:])}'
        self.swept = self.swept and not checker.left
        return checker.card(results, max(1, round((self.clock() - began) / 60)))
