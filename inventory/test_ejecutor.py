"""Lo que decide la IA se hace por los caminos de siempre, con sus pruebas, sus reglas y su botón."""
import json
import unittest
from unittest import mock

from test_fallos import scan
from test_investigador import Vigia
from test_mecanico import call, done
from test_regresiones import central
from test_sincronia import WEB

from bot import ejecutor, fallos, investigador
from bot.ejecutor import Acciones
from bot.investigador import Casos
from bot.mecanico import METHOD


class Manos(Vigia):
    """El caso ya está investigado: se mira qué se hace con lo decidido."""
    def setUp(self):
        super().setUp()
        self.settings = dict(activa=True, actua=True)
        self.enterContext(mock.patch.dict(investigador.CFG, investigacion=self.settings))
        self.asked_agent = []

    def decide(self, action, target='zlib', name='cve|x', kind='cve', cts=(112,), sure='verificado', state='decidida', hechos_=(), via='', **more):
        cases = Casos()
        keys = [[112, f'{WEB}|zlib|CVE-1']]
        cases.rows[name] = dict(
            firma=name, clase=kind, cts=list(cts), equipo='112 (archivos)', que='1 fallo grave de zlib', datos='CVE-1', prueba='x', claves=keys,
            urgencia=10, desde=1, visto=int(self.house.now), veces=1, estado=state, fin=int(self.house.now), hechos=dict(hechos_), vias=[],
            decision=dict(accion=action, objetivo=target, causa='La versión es vieja.', confianza=sure, explicacion='Hay que cambiarla.',
                          condicion='Que salga la versión 3.', opinion='convencida', metodo=METHOD, pruebas=['fallos 112'], vias=[], via=via, consultas=3), **more)
        cases.save()

    def act(self, times=1):
        for _ in range(times):
            self.bot.carry_out(self.house.now)
            self.house.now += 60

    def did(self, name='cve|x'):
        return Acciones().rows.get(name, {})

    def agent(self, **answer):
        inner = central.Node.run

        def run(node, ct, *argv, **more):
            if 'arreglar' in argv:
                self.asked_agent.append((ct, argv, more.get('input')))
                return json.dumps(answer)
            return inner(node, ct, *argv, **more)
        self.swap(central.Node, 'run', run)
        self.swap(central.Node, 'eligible', lambda node: [(102, 'tienda'), (111, ejecutor.AGENTS), (112, 'archivos')])


class Obedecer(Manos):
    def test_switched_off_nothing_is_done(self):
        for settings in (dict(activa=True), dict(actua=True), {}):
            with mock.patch.dict(investigador.CFG, investigacion=settings):
                self.decide('persona')
                self.act()
        self.assertEqual((self.did(), self.house.texts()[-1:] == ['x']), ({}, False))

    def test_paused_nothing_is_done(self):
        self.decide('persona')
        self.swap(type(self.bot.policy), 'paused', lambda *_: self.house.now + 9)
        self.act()
        self.assertEqual(self.did(), {})

    def test_repeating_makes_the_next_round_try_it_again_and_says_nothing(self):
        self.state['seen'] = {'sobra-112': ['x', 1], 'parches-112': ['x', 1], 'imagen-tienda|mysql:8': ['x', 1]}
        self.state['scanned'] = self.house.now
        before = len(self.house.messages)
        self.decide('repetir')
        self.act()
        self.assertEqual(sorted(self.state['seen']), ['imagen-tienda|mysql:8', 'parches-112'])
        self.assertEqual((self.state['scanned'], self.did()['estado']), (0, 'hecho'))
        self.assertEqual(len(self.house.messages), before)

    def test_it_does_not_ask_again_for_what_is_already_on_a_card(self):
        self.state['seen'] = {'sobra-112': ['x', 1]}
        self.state.setdefault('offers', {})['a'] = dict(kind='sobra', target='112', made=self.house.now, text='x')
        self.decide('repetir')
        self.act()
        self.assertIn('sobra-112', self.state['seen'])

    def test_each_decision_is_carried_out_once(self):
        self.decide('persona')
        before = len(self.house.messages)
        self.act(4)
        self.assertEqual(len(self.house.messages), before + 1)

    def test_a_locked_machine_waits_for_you(self):
        self.decide('repetir')
        self.swap(type(self.bot), 'locked', lambda *_: True)
        self.act()
        self.assertEqual(self.did(), {})

    def test_with_the_node_busy_it_waits(self):
        self.bot.quiet = lambda: False
        self.decide('repetir')
        self.act()
        self.assertEqual(self.did(), {})

    def test_the_same_remedy_is_not_tried_for_ever(self):
        for n in range(3):
            self.state['seen'] = {'sobra-112': ['x', 1]}
            self.decide('repetir')
            self.act()
            self.house.now += 86400
        self.assertEqual(self.did()['estado'], 'persona')
        self.assertIn('Ya se ha intentado 2 veces', self.house.texts()[-1])


class Sinceridad(Manos):
    """No se dice «hecho» sin que haya cambiado nada."""
    def flaw(self, action, target, facts, **found):
        self.decide(action, target)
        cases = Casos()
        cases.rows['cve|x']['hechos'] = facts
        cases.rows['cve|x']['decision'].update(found)
        cases.save()
        self.act()

    def test_repeating_an_update_that_does_not_exist_is_not_done(self):
        self.flaw('actualizar', 'openssh', dict(sistema=True, corregida=False), via='paquete')
        self.assertEqual(self.did()['estado'], 'persona')
        self.assertIn('no cambiaría nada', self.did()['que'])
        self.flaw('actualizar', 'openssh', dict(sistema=True, corregida=True), via='paquete')
        self.assertEqual(self.did()['estado'], 'espera')            # lo pone el trabajo de las 04:00: aquí no se ha hecho nada
        self.assertIn('esta noche', self.did()['que'])

    def test_what_a_card_already_removes_is_not_offered_twice(self):
        self.state.setdefault('offers', {})['a'] = dict(kind='sobra', target='112', pin='zlib #abc', at=self.house.now + 9, made=self.house.now, text='x')
        self.swap(type(self.bot), 'installed_packages', lambda *_: {'zlib'})
        self.swap(type(self.bot), 'listed', lambda *_: [dict(fuente='x', componente=WEB, paquete='zlib')])
        self.swap(type(self.bot), 'removal', lambda *_, **__: {'zlib'})
        self.flaw('quitar', 'zlib', {})
        self.assertEqual(self.did()['estado'], 'espera')
        self.assertIn('Ya hay una limpieza preparada', self.did()['que'])

    def test_what_does_not_affect_is_noted_and_says_nothing(self):
        before = len(self.house.messages)
        self.flaw('documentar', 'openssh', {})
        self.assertEqual((self.did()['estado'], len(self.house.messages)), ('documentado', before))

    def test_asking_you_says_why_and_what_was_ruled_out(self):
        self.flaw('persona', 'x', {}, motivo='riesgo', vias=[dict(via='base', que='Otra imagen base', estado='no sirve', motivo='No existe', pruebas=[]),
                                                             dict(via='mitigar', que='Mitigar', estado='sin estudiar', motivo='', pruebas=[])])
        text = self.house.texts()[-1]
        self.assertIn('Por qué hace falta:</b> Hay un riesgo que solo puedes asumir tú', text)
        self.assertIn('Qué se ha descartado:</b> Otra imagen base: No existe', text)


class Codigo(Manos):
    def test_a_change_in_your_code_is_a_proposal_and_never_an_integration(self):
        self.agent(estado='pr', url='https://github.com/usuario/tienda/pull/9')
        self.decide('cambiar_codigo', cts=(102,))
        self.act()
        ct, argv, text = self.asked_agent[0]
        self.assertEqual((ct, argv[-3:]), (111, ('arreglar', 'usuario/tienda', 'investigacion')))
        self.assertIn('La versión es vieja.', text)
        self.assertEqual((self.did()['estado'], self.did()['url']), ('hecho', 'https://github.com/usuario/tienda/pull/9'))
        self.assertIn('La versión es vieja.', self.house.texts()[-1])

    def test_without_a_repository_of_yours_it_needs_a_person(self):
        self.decide('cambiar_codigo')
        self.act()
        self.assertEqual(self.did()['estado'], 'persona')

    def test_with_another_proposal_open_it_waits(self):
        self.agent(estado='pendiente', url='https://github.com/usuario/tienda/pull/8')
        self.decide('cambiar_codigo', cts=(102,))
        self.act()
        self.assertEqual((self.did()['estado'], self.did()['url']), ('espera', 'https://github.com/usuario/tienda/pull/8'))

    def test_an_agent_that_fails_is_not_a_success(self):
        self.agent(estado='fallo', motivo='rompe las pruebas')
        self.decide('cambiar_codigo', cts=(102,))
        self.act()
        self.assertEqual(self.did()['estado'], 'fallo')
        self.assertIn('rompe las pruebas', self.did()['que'])


class Quitar(Manos):
    def packages(self, gone, manual=('zlib',), trial=None):
        self.swap(type(self.bot), 'installed_packages', lambda *_: {'zlib', 'samba', 'otro', 'zlib-extra'})
        self.swap(type(self.bot), 'removal', lambda bot, ct, asked, orphans=False: set(gone))
        self.swap(type(self.bot), 'manual_packages', lambda *_: set(manual))
        self.swap(type(self.bot), 'rehearse_spare', lambda bot, ct, pin, left: trial or dict(tested=True, ok=True, minutes=3, notes=['bien']))

    def offers(self):
        return [o for o in self.state.get('offers', {}).values() if o['kind'] == 'sobra']

    def test_it_is_tried_in_a_clone_and_waits_for_your_button(self):
        self.packages({'zlib', 'zlib-extra'})
        self.decide('quitar', 'zlib')
        self.act()
        offer, = self.offers()
        self.assertNotIn('at', offer)
        self.assertIn('Espera tu botón', self.house.texts()[-1])
        self.assertEqual(self.did()['estado'], 'hecho')

    def test_the_next_round_does_not_withdraw_it(self):
        self.test_it_is_tried_in_a_clone_and_waits_for_your_button()
        self.swap(type(self.bot), 'spare', lambda *_: None)
        self.bot.new_spares(self.house.now)
        self.assertEqual(len(self.offers()), 1)

    def test_what_the_machine_needs_is_never_removed(self):
        for gone, manual in (({'zlib', 'samba'}, ('zlib',)), ({'zlib', 'otro'}, ('zlib', 'otro'))):
            with self.subTest(gone=gone):
                self.packages(gone, manual)
                self.decide('quitar', 'zlib')
                self.act()
                self.assertEqual((self.offers(), self.did()['estado']), ([], 'persona'))
                self.house.now += 60

    def test_only_what_has_the_flaw_can_be_asked_for(self):
        self.packages({'samba'})
        self.decide('quitar', 'samba otro')
        self.act()
        self.assertEqual((self.offers(), self.did()['estado']), ([], 'persona'))

    def test_a_failed_trial_is_not_offered_and_is_written_down(self):
        self.packages({'zlib'}, trial=dict(tested=True, ok=False, notes=['se para el servicio']))
        self.decide('quitar', 'zlib')
        self.act()
        self.assertEqual((self.offers(), self.did()['estado']), ([], 'fallo'))
        self.assertIn('se para el servicio', self.did()['que'])
        tried = fallos.records(112)[f'{WEB}|zlib|CVE-1']['intentos']
        self.assertIn('se para el servicio', tried[-1][1])


class Contar(Manos):
    def test_what_needs_you_says_what_why_and_what_is_left(self):
        self.decide('mitigar')
        self.act()
        text = self.house.texts()[-1]
        for piece in ('1 fallo grave de zlib', 'La versión es vieja.', 'Hay que cambiarla.', 'archivos'):
            self.assertIn(piece, text)

    def test_with_no_alternative_left_it_is_said_once_with_what_would_change_it(self):
        self.decide('esperar')
        self.act()
        self.assertIn('Que salga la versión 3.', self.house.texts()[-1])
        before = len(self.house.messages)
        self.house.now += 15 * 86400
        self.decide('esperar')                      # se ha vuelto a mirar y sigue igual
        self.act()
        self.assertEqual(len(self.house.messages), before)

    def test_waiting_for_another_proposal_is_silent(self):
        before = len(self.house.messages)
        self.decide('esperar_propuesta')
        self.act()
        self.assertEqual((len(self.house.messages), self.did()['estado']), (before, 'espera'))

    def test_solved_and_proven_is_told_once_only_if_atalaya_did_something(self):
        self.state['seen'] = {'sobra-112': ['x', 1]}
        self.decide('repetir')
        self.act()
        cases = Casos()
        cases.rows['cve|x'].update(estado='resuelta', resultado='Un análisis completo ya no encuentra ninguno (1).')
        cases.save()
        before = len(self.house.messages)
        self.act(3)
        self.assertEqual(len(self.house.messages), before + 1)
        self.assertIn('Investigado y solucionado', self.house.texts()[-1])
        cases.rows['cve|y'] = dict(cases.rows['cve|x'], firma='cve|y')         # se arregló sin su ayuda
        cases.save()
        self.act()
        self.assertEqual(len(self.house.messages), before + 1)

    def test_what_a_change_did_not_fix_is_written_on_the_flaw_and_told_to_the_ai(self):
        fallos.attempted(112, [f'{WEB}|zlib|CVE-1'], 'Se reconstruyó y sigue ahí', self.house.now)
        self.think()
        case = next(c for c in self.cases().values() if c['clase'] == 'cve')
        self.assertIn('Se reconstruyó y sigue ahí', case['datos'])

    def test_a_new_analysis_keeps_what_was_tried(self):
        fallos.attempted(112, [f'{WEB}|zlib|CVE-1'], 'Se reconstruyó y sigue ahí', self.house.now)
        central.analyze(central.Node(), 112)
        self.assertEqual(len(fallos.records(112)[f'{WEB}|zlib|CVE-1']['intentos']), 1)


if __name__ == '__main__':
    unittest.main()
