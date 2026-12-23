"""La misma solución en varios equipos: primero uno, se comprueba el resultado y después los demás, de uno en uno.

Cada equipo tiene su propio ensayo y su propia tarjeta; aquí solo se decide el orden y si se sigue. Si uno falla
o empeora, los que quedan dejan de aplicarse solos y la causa se investiga. Todo sale del historial.
"""
import html

from . import sincronia
from .comun import APPS, DEPLOY

ALIKE = ('sobra', 'sistema')            # lo que se repite igual en varios equipos
WEEK = 7 * 86400


def packages(pin):
    return set(str(pin or '').partition(' #')[0].split())


class Tandas:
    def weight(self, ct):
        """Lo que se pierde si va mal: antes van los equipos que no llevan nada tuyo."""
        return 2 * any(spec['ct'] == ct for spec in DEPLOY.values()) + any(spec['ct'] == ct for spec in APPS.values())

    def same_batch(self, offer, now):
        """Los cambios recientes de otros equipos con la misma solución."""
        if offer['kind'] not in ALIKE:
            return []
        mine = packages(offer.get('pin'))
        return [op for op in self.told_operations() if op.get('fin') and now - op['fin'] < WEEK and op.get('resultado') in ('hecho', 'deshecho', 'revisar')
                and (op.get('orden') or {}).get('clase') == offer['kind'] and op['ct'] != self.offer_ct(offer)
                and (offer['kind'] == 'sistema' or mine & packages(op['orden'].get('pin')))]

    def batch_failed(self, offer, now):
        """El último que salió mal, si después no ha salido bien ninguno."""
        done = self.same_batch(offer, now)
        last = done[-1] if done else None
        return last if last and (last['resultado'] != 'hecho' or last.get('cumple') is False) else None

    def batch_waits(self, offer, now):
        """Por qué todavía no le toca, o vacío: el anterior tiene que estar comprobado con un análisis.

        Que ese resultado haya llegado ya a Grafana da igual."""
        pending = {item.get('op') for item in sincronia.Cola().pending().values() if item.get('fase') != 'confirmar'}
        waiting = next((op for op in self.same_batch(offer, now) if op['id'] in pending), None)
        return f"Espera a que esté comprobado en {self.machine(waiting['ct'])}." if waiting else ''

    def stop_batch(self, offer, failed, now):
        """Los que quedan se quedan con su botón. Se cuenta una vez."""
        left = [one for one in self.state['offers'].values() if 'at' in one and one['kind'] == offer['kind'] and self.batch_failed(one, now)]
        for one in left:
            del one['at']
        self.save()
        names = ', '.join(self.machine(self.offer_ct(one)) for one in left)
        self.notify(f"🟠 <b>Se para el resto de la tanda</b>\nLo mismo ha salido mal en {html.escape(self.machine(failed['ct']))}. "
                    f'No se toca: {html.escape(names)}. Se investiga la causa; su tarjeta conserva el botón.')
