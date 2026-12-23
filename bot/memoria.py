"""Lo que Atalaya ha aprendido de otras investigaciones.

Una entrada nace como hipótesis y solo pasa a verificada cuando se demuestra con la prueba que se fijó
al empezar. Cada una guarda las circunstancias en las que vale: si cambian, se da por invalidada. La
memoria solo da pistas a quien investiga: no autoriza nada ni ahorra ninguna comprobación.
"""
import json

import historial

from . import cerebro, fallos

KEEP = 400
STATES = {'hipotesis': 'Hipótesis', 'verificada': 'Solución verificada', 'fallida': 'No funcionó', 'invalidada': 'Ya no vale'}


def changed(before, now):
    """Qué circunstancia ya no es la misma. Lo que hoy no se puede saber no invalida nada."""
    return [name for name, value in (before or {}).items() if now.get(name) is not None and now[name] != value]


def told_by(entry):
    """Qué fuentes sirvieron. Otra vez hay que leerlas: aquí no se guarda lo que decían."""
    return 'Lo decía: ' + ', '.join(url for _, url in entry['fuentes']) if entry.get('fuentes') else ''


class Memoria:
    def __init__(self):
        self.path = historial.folder() / 'memoria.json'
        self.entries = (fallos.load(self.path) or {}).get('entradas', {})

    def save(self):
        old = sorted(self.entries, key=lambda k: self.entries[k]['hora'])[:-KEEP]
        for name in old:
            del self.entries[name]
        historial.write_atomic(self.path, json.dumps(dict(entradas=self.entries), ensure_ascii=False))

    def learn(self, case, now):
        """Guarda lo averiguado, sin darlo por bueno."""
        found, before = case['decision'], self.entries.get(case['firma'], {})
        self.entries[case['firma']] = dict(
            hora=int(now), clase=case['clase'], problema=case['que'], contexto=case.get('datos', '')[:600], evidencias=found['pruebas'],
            causa=found['causa'], confianza=found['confianza'], alternativas=[
                dict(via=v['via'], estado=v['estado'], motivo=v['motivo']) for v in found['vias'] if v['estado'] in ('sirve', 'no sirve')],
            accion=found['accion'], objetivo=found['objetivo'], solucion=found['explicacion'], condiciones=case.get('circunstancias', {}),
            fuentes=[[d['quien'], d['url']] for d in found.get('fuentes', []) if d.get('citada')][:6],
            intentos=before.get('intentos', []), usos=before.get('usos', 0), estado='hipotesis', verificada=0, resultado='')
        self.save()

    def result(self, name, good, how, now):
        """Lo que ha demostrado la prueba que se fijó al empezar."""
        entry = self.entries.get(name)
        if not entry:
            return
        entry['intentos'] = (entry['intentos'] + [[int(now), bool(good), how[:300]]])[-10:]
        entry.update(estado='verificada' if good else 'fallida', resultado=how[:300], **({'verificada': int(now)} if good else {}))
        self.save()

    def review(self, name, now_is):
        """La invalida si han cambiado las circunstancias en las que valía."""
        entry = self.entries.get(name)
        gone = changed(entry['condiciones'], now_is) if entry and entry['estado'] != 'invalidada' else []
        if gone:
            entry.update(estado='invalidada', resultado='Ha cambiado: ' + ', '.join(gone)[:250])
            self.save()
        return gone

    def similar(self, case):
        """Lo más parecido que se ha visto. Lo elige el cerebro."""
        return cerebro.think('recordar', dict(
            caso=dict(firma=case['firma'], clase=case['clase'], que=case['que'], datos=case.get('datos', '')[:2000]),
            entradas=[dict(firma=name, **{field: entry[field] for field in ('clase', 'problema', 'contexto', 'estado')})
                      for name, entry in self.entries.items()])) if self.entries else []

    def hints(self, case):
        out = []
        for name in self.similar(case):
            entry = self.entries[name]
            entry['usos'] += 1
            tried = '; '.join(f"{v['via']}: {v['estado']} ({v['motivo']})" for v in entry['alternativas'])
            out.append(f"- [{STATES[entry['estado']]}] {entry['problema']}. Causa: {entry['causa']} Se eligió: {entry['accion']} "
                       f"{entry['objetivo']}. {entry['resultado']} {tried} {told_by(entry)}"[:900])
        if out:
            self.save()
        return out
