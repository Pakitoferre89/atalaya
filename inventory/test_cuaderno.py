"""El cuaderno: lo que enseña el panel 08 sale de lo demostrado, y la revisión diaria no se deja nada."""
import json
import time
import unittest
from unittest import mock

from test_ejecutor import Manos
from test_sincronia import WEB, GOOD
from test_regresiones import central

import historial
from bot import autonomia, cuaderno, fallos, impacto, investigador, sincronia
from bot.autocorreccion import Correcciones
from bot.investigador import Casos

TODAY = time.mktime((2026, 12, 20, 12, 0, 0, 0, 0, -1))


def record(state='corregido', cve='CVE-1', at=TODAY - 60, **more):
    return dict(dict(componente='web', paquete='zlib', cve=cve, estado=state, prioridad='critica', desde=int(at - 3600), verificado=int(at),
                     duracion=3600, antes=['1'], despues=['2'], operacion='op1', quien='noche'), **more)


def operation(ident='op1', result='hecho', steps=(), **more):
    return dict(dict(id=ident, ct=112, tipo='parches', inicio=int(TODAY - 600), fin=int(TODAY - 300), resultado=result, quien='noche',
                     pasos=[list(s) for s in steps]), **more)


def repairs(ops, book, pending=None):
    return cuaderno.repairs(ops, {112: {str(n): r for n, r in enumerate(book)}}, pending or {}, lambda ct: 'archivos', TODAY)


class Arreglado(unittest.TestCase):
    def test_only_what_an_analysis_proved_counts_as_removed(self):
        found = repairs([operation()], [record(), record('pendiente', 'CVE-2'), record('retirado', 'CVE-3'), record('eliminado', 'CVE-4')])
        self.assertEqual((found['eliminadas'], found['filas'][0]['quitados'], found['filas'][0]['comprobado']), (2, 2, 'si'))
        self.assertEqual(found['dias'][-1][1:], [2, 0, 0])

    def test_one_flaw_in_three_packages_counts_once(self):
        self.assertEqual(repairs([operation()], [record(), record(paquete='zlib-dev')])['eliminadas'], 1)

    def test_what_has_no_fix_is_counted_like_in_the_security_panel(self):
        rows = [record('sin_correccion', paquete=p) for p in ('zlib', 'zlib-dev')] + [record('sin_correccion', cve='CVE-2', prioridad='baja')]
        self.assertEqual(repairs([], rows)['sin_correccion'], 1)

    def test_what_came_back_and_what_was_undone_are_told_apart(self):
        found = repairs([operation(steps=[('cambio', 1), ('revertida', 2)]), operation('op2', 'deshecho')],
                        [record('reaparecido', reapariciones=[int(TODAY - 60)])])
        self.assertEqual((found['eliminadas'], found['reaparecidas'], found['revertidas'], found['bien'], found['mal']), (0, 1, 2, 0, 2))
        self.assertEqual(found['filas'][0]['resultado'], 'revertida')

    def test_a_broken_promise_and_a_pending_check_are_visible(self):
        found = repairs([operation(cumple=False, faltan=['CVE-9'])], [])
        self.assertEqual((found['filas'][0]['comprobado'], found['filas'][0]['faltan']), ('no', ['CVE-9']))
        found = repairs([operation()], [], {'112': dict(op='op1')})
        self.assertEqual((found['filas'][0]['comprobado'], found['verificar']), ('pendiente', 1))

    def test_the_time_to_fix_does_not_invent_when_it_began(self):
        self.assertEqual(repairs([], [record(desde_antes=True, duracion=5)])['tiempo'], 0)
        self.assertEqual(repairs([], [record(), record(cve='CVE-2', desde_antes=True, duracion=5)])['tiempo'], 3600)

    def test_trials_and_what_was_not_allowed_are_not_repairs(self):
        self.assertEqual(repairs([operation(tipo='prueba'), operation(result='impedida')], [])['filas'], [])


def closed(state='resuelta', at=TODAY - 3600, action='actualizar', **more):
    return dict(dict(que='zlib', estado=state, fin=int(at), desde=int(at - 9000), cts=[112], decision=dict(accion=action)), **more)


class SinAyuda(unittest.TestCase):
    """Cuánto resuelve por sí misma, sin inflarlo: con pistas, con ayuda, mal, a medias y por culpa del proveedor van aparte."""
    def rate(self, cases, operations=(), lessons=(), memory=None, actions=None):
        found = autonomia.measure(cases, operations, lessons, memory or {}, actions or {}, TODAY)
        return {name: found[name] for name in autonomia.KINDS if found[name]}

    def test_a_right_answer_needs_a_check_that_is_not_the_ai(self):
        self.assertEqual(self.rate(dict(a=closed(), b=closed('decidida'))), dict(sola=1, sin_contrastar=1))

    def test_a_hint_from_before_is_told_apart(self):
        self.assertEqual(self.rate(dict(a=closed(ayuda=dict(pistas=2)), b=closed(ayuda=dict(pistas=0, vio=['b2c3'])), c=closed(ayuda=dict(pistas=0, vio=[])))), dict(sola=1, pistas=2))

    def test_a_button_or_a_person_is_help(self):
        pressed = operation(quien='boton', inicio=int(TODAY - 5000), fin=int(TODAY - 4000))
        self.assertEqual(self.rate(dict(a=closed()), [pressed]), dict(persona=1))
        self.assertEqual(self.rate(dict(a=closed()), [dict(pressed, quien='consola')]), dict(persona=1))
        self.assertEqual(self.rate(dict(a=closed()), [dict(pressed, ct=103)]), dict(sola=1))
        self.assertEqual(self.rate(dict(a=closed()), [operation(inicio=int(TODAY - 5000), fin=int(TODAY - 4000))]), dict(sola=1))
        self.assertEqual(self.rate(dict(a=closed()), lessons=[dict(casos=['a'])]), dict(persona=1))

    def test_what_did_not_work_is_wrong(self):
        self.assertEqual(self.rate(dict(a=closed('decidida')), memory=dict(a=dict(estado='fallida'))), dict(incorrecta=1))
        self.assertEqual(self.rate(dict(a=closed('decidida')), actions=dict(a=dict(estado='fallo'))), dict(incorrecta=1))

    def test_what_is_left_halfway_and_what_the_provider_broke(self):
        half = closed('decidida')
        half['decision']['quedan'] = 3
        self.assertEqual(self.rate(dict(a=closed('estancada'), b=half, c=dict(closed('aplazada'), fallos_ia=2), d=closed('aplazada'))), dict(incompleta=2, error=1))

    def test_not_being_affected_is_told_apart_and_trivy_withdrawing_it_is_nobodys_merit(self):
        found = autonomia.measure(dict(a=closed(), b=closed('decidida', action='documentar'), c=closed('sin objeto')), [], [], {}, {}, TODAY)
        self.assertEqual((found['sola'], found['no_afectan'], found['contrastadas'], found['sin_contrastar']), (1, 1, 1, 0))

    def test_the_share_leaves_out_what_nobody_has_checked_and_what_the_provider_broke(self):
        cases = dict(a=closed(), b=closed(ayuda=dict(pistas=1)), c=closed('decidida'), d=dict(closed('aplazada'), fallos_ia=1))
        found = autonomia.measure(cases, [], [], {}, {}, TODAY)
        self.assertEqual((found['sola'], found['contrastadas']), (1, 2))

    def test_last_month_only(self):
        self.assertEqual(self.rate(dict(a=closed(at=TODAY - 40 * 86400))), {})


class Evidencias(unittest.TestCase):
    ROW = dict(cve='CVE-1', componente='Paquetes del CT', dictamen='no afecta', nivel='verificado', motivo='Solo con musl', cita='only affects musl', fuente='https://a.org/1',
               condiciones=[dict(que='libc=musl', hallado='glibc', cumple=False), dict(que='x', hallado=None, cumple=None)])

    def test_the_same_answer_in_nine_machines_is_said_once(self):
        found = cuaderno.answers(dict(aplica=[dict(self.ROW, ct=n) for n in range(100, 109)] + [dict(self.ROW, ct=112, nivel='documentado')]), lambda ct: f'e{ct}')
        self.assertEqual([(r[2], r[4].count(',')) for r in found], [('verificado', 8), ('documentado', 0)])
        self.assertEqual(found[0][5], 'libc=musl: hay glibc')

    def test_each_source_keeps_its_link_its_date_and_its_words(self):
        docs = [dict(quien='A', url='https://a.org/1', hora=5, citada=True)] + [dict(quien='B', url=f'https://b.org/{n}', hora=6, citada=False) for n in range(30)]
        found = cuaderno.evidence(dict(aplica=[dict(self.ROW, ct=1)], fuentes=docs, falto=['prueba', 'Una de red'], confianza='verificado', quedan=2), str)
        self.assertEqual(found['fuentes'][0], ['A', 'https://a.org/1', 5, True, 'only affects musl'])
        self.assertEqual((len(found['fuentes']), found['leidas'], found['nivel'], found['quedan']), (31, 31, 'verificado', 2))
        self.assertEqual(found['falto'], 'Una prueba de funcionamiento. Una de red')

    def test_what_was_decided_before_all_this_still_opens(self):
        self.assertEqual(cuaderno.evidence(dict(confianza='confirmada'), str)['fuentes'], [])

    def test_the_same_missing_source_asked_twice_is_one_proposal(self):
        asked = dict(sitio='docs.example.org', informacion='x', insuficiente='x', mantiene='x', beneficio='x', validar='x')
        found = cuaderno.missing(dict(a=closed('decidida', faltan=[asked], decision=dict(accion='esperar', falto=['consulta', 'c'])), b=closed('decidida', faltan=[asked], que='curl')))
        self.assertEqual([(p['sitio'], p['casos']) for p in found['propuestas']], [('docs.example.org', ['zlib', 'curl'])])
        self.assertEqual(found['huecos'], [['Una consulta que no existe', 1, ['zlib']]])


class Panel(Manos):
    def setUp(self):
        super().setUp()
        self.told = []
        self.swap(type(self.bot), 'push', lambda bot, events, start, **labels: self.told.extend(dict(e, etiqueta=labels.get('tipo')) for e in events))

    def last(self, kind):
        found = next(e for e in reversed(self.told) if e['etiqueta'] == kind)
        if kind != 'investigaciones':
            return found
        pieces = {e['trozo']: e['filas'] for e in self.told if e['etiqueta'] == 'investigaciones_filas' and e['lote'] == found['lote']}
        return dict(found, filas=[row for n in sorted(pieces) for row in pieces[n]])

    def publish(self, later=60):
        self.house.now += later
        with mock.patch.object(impacto, 'pressure', lambda *_: {'nodo': dict(disco=3., memoria=0., procesador=1.), 112: dict(disco=9., memoria=0., procesador=1.)}):
            self.bot.publish_notebook(self.house.now)
        weight = self.bot.sheets['reparacion']['impacto']
        self.assertRegex(weight['version'], r'^\d+\.\d+\.\d+$')
        self.assertEqual((weight['ahora']['disco'], weight['ahora']['peor'], weight['peor'][1:]), (3., [112, 'disco', 9.], ['disco', 9.]))

    def test_it_says_what_since_when_why_what_it_waits_for_and_what_comes_next(self):
        self.decide('esperar')
        self.act()
        self.publish()
        row = self.last('investigaciones')['filas'][0]
        self.assertEqual(row['estado'], 'Sin solución segura')
        for field in ('que', 'desde', 'por', 'causa', 'decision', 'espera', 'siguiente'):
            self.assertTrue(row[field], field)

    def test_observing_never_looks_like_acting(self):
        with mock.patch.dict(investigador.CFG, investigacion=dict(activa=True)):
            self.decide('repetir')
            self.publish()
        row = self.last('investigaciones')['filas'][0]
        self.assertEqual((row['estado'], row['espera']), ('Decidida', 'Solo observa: todavía no actúa'))

    def test_its_own_corrections_are_seen_with_the_rest(self):
        book, now = Correcciones(), int(self.house.now)
        for name, state in (('a', 'puesta'), ('b', 'revertida'), ('c', 'descartada'), ('d', 'probando')):
            book.rows[name] = dict(hora=now - 600, fin=now - 60, que='Ordenaba mal', causa='Un signo al revés', explicacion='Ahora va bien', estado=state,
                                   alcance='cerebro', motivo='', pruebas=1700)
        book.save()
        rows = self.bot.write_reparacion(self.house.now)['filas']
        self.assertEqual([(r['equipo'], r['resultado']) for r in rows], [('Atalaya', 'hecho'), ('Atalaya', 'deshecho'), ('Atalaya', 'descartada')])
        self.assertEqual({r['quitados'] for r in rows}, {0})

    def test_the_four_parts_agree_with_each_other(self):
        self.trivy = dict(GOOD)
        self.bot.patch(112, 'archivos')
        self.decide('persona')
        self.act()
        self.publish()
        today, fixed, cases = self.last('hoy'), self.last('reparacion'), self.last('investigaciones')
        self.assertEqual((today['eliminadas'], today['bloqueados']), (fixed['eliminadas'], cases['bloqueados']))
        self.assertEqual(today['eliminadas'], 1)

    def test_what_affects_us_adds_up_to_what_the_ledger_has(self):
        self.publish()
        found, open_ones = self.last('aplicables'), [r for r in fallos.records(112).values() if r['estado'] not in fallos.CLOSED]
        self.assertTrue(open_ones)
        self.assertEqual(found['totales']['total'], len(fallos.once(open_ones)))
        self.assertEqual((found['totales']['pendientes'], found['trozos']), (found['totales']['total'], 1))
        self.assertEqual(self.last('hoy')['aplicables'], found['totales'])

    def test_a_proven_label_reaches_the_panel_at_once(self):
        self.publish()
        name = next(k for k, r in fallos.records(112).items() if r['estado'] not in fallos.CLOSED)
        fallos.labelled(112, {name: dict(dictamen='no afecta', nivel='verificado', motivo='x', cita='x', fuente='https://a.org', quien='A', consultado=1, condiciones=[])}, self.house.now)
        before = self.last('aplicables')['totales']
        self.publish()
        after = self.last('aplicables')['totales']
        self.assertEqual((after['total'], after['no'], after['pendientes']), (before['total'], 1, before['pendientes'] - 1))

    def test_a_part_that_is_rejected_does_not_keep_the_others_back(self):
        def push(bot, events, start, **labels):
            if labels.get('tipo') == 'investigaciones':
                raise RuntimeError('error_default')
            self.told.extend(dict(e, etiqueta=labels.get('tipo')) for e in events)
        self.swap(type(self.bot), 'push', push)
        self.house.now += 60
        with mock.patch.object(impacto, 'pressure', lambda *_: {}):
            self.assertRaises(RuntimeError, self.bot.publish_notebook, self.house.now)
        self.assertLessEqual({'aprendizaje', 'reparacion', 'aplicables', 'hoy'}, {e['etiqueta'] for e in self.told})

    def test_nothing_is_sent_again_if_nothing_changes(self):
        self.publish()
        before = len(self.told)
        self.publish()
        self.assertEqual(len(self.told), before)
        self.decide('persona')
        self.publish()
        self.assertEqual({e['etiqueta'] for e in self.told[before:]}, {'investigaciones_filas', 'investigaciones', 'aprendizaje', 'hoy'})

    def test_the_study_reaches_the_panel_whole(self):
        self.decide('persona', name='base')
        cases = Casos()
        cases.rows['base']['decision'].update(causa='c' * 600, explicacion='e' * 900)
        cases.rows['base']['vias'] = [dict(via='a', que='Otra base', estado='no sirve', motivo='m' * 180, pruebas=[])]
        cases.save()
        self.publish()
        row = self.last('investigaciones')['filas'][0]
        self.assertEqual((len(row['causa']), len(row['decision']), len(row['vias'][0][2])), (600, 900, 180))


class Revision(Manos):
    def at(self, hour, minute=0):
        day = time.localtime(self.house.now)
        self.house.now = time.mktime((day.tm_year, day.tm_mon, day.tm_mday + 1, hour, minute, 0, 0, 0, -1))

    def review(self):
        return fallos.load(historial.folder() / 'revision.json')

    def test_once_a_day_from_half_past_eight(self):
        self.at(8, 10)
        self.think()
        self.assertIsNone(self.review())
        self.house.now += 1800
        self.think()
        first = self.review()['hora']
        self.think(3600)
        self.assertEqual(self.review()['hora'], first)
        self.think(86400)
        self.assertGreater(self.review()['hora'], first)

    def test_what_is_not_solved_carries_its_reason_and_what_would_change_it(self):
        self.decide('esperar')
        self.at(9)
        with mock.patch.object(type(self.bot), 'problems', lambda *_: {}):
            self.think()
        left, = self.review()['pendientes']
        self.assertEqual(left['motivo'], 'La versión es vieja.')
        self.assertTrue(left['cambio'])

    def test_it_can_look_at_a_few_more_even_if_the_day_is_spent(self):
        self.at(9)
        with mock.patch.dict(investigador.CFG, investigacion=dict(activa=True, al_dia=0, repaso=1)):
            self.assertTrue(self.think())
            self.assertFalse(self.think(60))

    def tasks(self, last):
        inner = central.Node.host
        self.swap(central.Node, 'host', lambda node, *argv: json.dumps([dict(unit='analisis-cve.timer', last=int(last * 1e6))])
                  if 'list-timers' in argv else inner(node, *argv))

    def test_a_task_that_did_not_run_is_a_case_and_closes_when_it_runs_again(self):
        self.tasks(self.house.now - 3 * 86400)
        self.think()
        name = 'tarea|analisis-cve.timer'
        self.assertIn('no se ejecuta desde', self.cases()[name]['datos'])
        self.tasks(self.house.now)
        self.think(60)
        self.assertEqual(self.cases()[name]['estado'], 'resuelta')

    def test_not_being_able_to_look_does_not_close_it(self):
        self.tasks(self.house.now - 3 * 86400)
        self.think()

        def broken(*_):
            raise RuntimeError('systemd no contesta')
        self.swap(central.Node, 'host', broken)
        self.think(60)
        self.assertNotEqual(self.cases()['tarea|analisis-cve.timer']['estado'], 'resuelta')


if __name__ == '__main__':
    unittest.main()
