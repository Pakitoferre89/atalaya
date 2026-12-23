"""Una decisión solo se lleva a cabo si lo que la motivó sigue siendo verdad, y simularla no cambia nada."""
import copy
import json
import unittest
from unittest import mock

from test_ejecutor import Manos
from test_regresiones import central
from test_sincronia import WEB

from bot import aplicabilidad, fallos, sincronia
from bot.ejecutor import Acciones
from bot.investigador import Casos

DAY = 86400


def label(said='afecta', level='verificado', **more):
    return dict(dict(dictamen=said, nivel=level, motivo='Lo dice Debian.', cita='only affects musl', fuente='https://security-tracker.debian.org/x',
                     quien='Debian', huella='h', consultado=5, porque='', kev=False, hora=0,
                     condiciones=[dict(que='instalado:zlib=si', hallado='si', cumple=True)]), **more)


class Base(Manos):
    """«repetir» sirve de acción cualquiera: lo que se mira es si llega a hacerse."""
    def setUp(self):
        super().setUp()
        self.seen = {'instalado': 'si'}
        self.swap(aplicabilidad.Comprobador, 'observe', lambda _, site, name, about: self.seen.get(name))
        self.page = 'h'
        self.swap(aplicabilidad, 'digest', lambda doc: doc['texto'])
        self.swap(__import__('bot.fuentes', fromlist=['Fuentes']).Fuentes, 'again', lambda *_: self.page and dict(texto=self.page))
        self.state['seen'] = {'sobra-112': ['x', 1]}

    def ready(self, action='repetir', **more):
        self.decide(action, **more)
        cases, name = Casos(), more.get('name', 'cve|x')
        cases.rows[name]['circunstancias'] = self.bot.circumstances(cases.rows[name])
        cases.save()

    def tag(self, **more):
        fallos.labelled(112, {f'{WEB}|zlib|CVE-1': label(**dict(dict(hora=self.house.now), **more))}, self.house.now)

    def done(self):
        return 'sobra-112' not in self.state['seen']

    def obsolete(self, what):
        self.act()
        self.assertFalse(self.done())
        self.assertEqual(self.did()['estado'], 'obsoleta')
        self.assertIn(what, self.did()['que'])


class Sigue(Base):
    def test_with_nothing_changed_it_goes_ahead(self):
        self.tag()
        self.ready()
        self.act()
        self.assertTrue(self.done())

    def test_a_version_that_changed_makes_it_obsolete(self):
        self.ready()
        book = fallos.records(112)
        book[f'{WEB}|zlib|CVE-1']['versiones'] = ['9']
        with mock.patch.object(fallos, 'records', lambda ct: copy.deepcopy(book) if ct == 112 else {}):
            self.obsolete('zlib en 112')

    def test_a_flaw_that_is_now_exploited_is_looked_at_again(self):
        self.ready()
        self.state['kev2'] = ['CVE-1|112']
        self.obsolete('CISA KEV')

    def test_a_fix_that_came_out_is_a_change(self):
        self.ready()
        book = fallos.records(112)
        book[f'{WEB}|zlib|CVE-1']['corregida'] = '99'
        with mock.patch.object(fallos, 'records', lambda ct: copy.deepcopy(book) if ct == 112 else {}):
            self.obsolete('zlib en 112')

    def test_a_flaw_already_gone_is_not_worked_on(self):
        self.ready()
        with mock.patch.object(fallos, 'records', lambda ct: {}):
            self.obsolete('Ya no queda')

    def test_the_setting_that_proved_it_is_looked_at_again(self):
        self.tag()
        self.ready()
        self.seen['instalado'] = 'no'
        self.obsolete('Ha cambiado en el equipo')

    def test_the_official_page_is_read_again(self):
        self.tag()
        self.ready()
        self.page = 'otra cosa'
        self.obsolete('Ha cambiado lo que dice Debian')

    def test_what_cannot_be_read_is_never_carried_out_and_does_not_hold_the_others(self):
        for blind in (lambda: self.seen.clear(), lambda: setattr(self, 'page', None)):
            self.seen, self.page = {'instalado': 'si'}, 'h'
            self.tag()
            self.ready()
            blind()
            self.act()
            self.assertFalse(self.done())
            self.assertEqual(self.did()['estado'], 'ilegible')
        self.decide('persona', name='cve|y')
        self.act()
        self.assertEqual(self.did('cve|y')['estado'], 'persona')
        self.seen, self.page = {'instalado': 'si'}, 'h'
        self.house.now += 3600
        self.act()
        self.assertTrue(self.done())

    def test_a_machine_still_to_be_analysed_waits(self):
        self.ready()
        sincronia.Cola().put(112, 'parches', self.house.now, op='a')
        self.act()
        self.assertEqual((self.done(), self.did()['estado']), (False, 'ilegible'))

    def test_a_full_disk_or_an_unfinished_change_waits(self):
        self.ready()
        self.swap(type(self.bot.policy), 'full', lambda *_: 'El almacén está al 95 %.')
        self.act()
        self.assertEqual((self.done(), self.did()['estado']), (False, 'ilegible'))
        self.assertIn('95 %', self.did()['que'])

    def test_an_obsolete_decision_is_investigated_again(self):
        self.ready()
        self.state['kev2'] = ['CVE-1|112']
        self.act()
        self.state['kev2'] = []
        self.bot.review(self.house.now)
        self.assertEqual(Casos().rows['cve|x']['estado'], 'pendiente')
        self.assertIn('Ha cambiado', Casos().rows['cve|x']['historia'][-1][2])


class Encender(Base):
    def test_switching_it_on_writes_down_when(self):
        self.act()
        self.assertEqual(self.state['actua_desde'], self.house.now - 60)
        self.settings['actua'] = False
        self.act()
        self.assertNotIn('actua_desde', self.state)

    def test_what_was_decided_before_needs_a_whole_new_check(self):
        """Una decisión de antes sin nada con lo que compararla no se ejecuta: se investiga otra vez."""
        self.decide('repetir')
        cases = Casos()
        cases.rows['cve|x']['circunstancias'] = {}
        cases.save()
        self.house.now += DAY
        self.act()
        self.assertEqual((self.done(), self.did()['estado']), (False, 'obsoleta'))

    def test_one_at_a_time(self):
        self.ready()
        self.house.now += DAY
        self.state['running'] = dict(offer={})
        self.act(3)
        self.assertEqual(self.did(), {})
        del self.state['running']
        self.act()
        self.assertTrue(self.did()['historica'])


class Simular(Base):
    def test_it_says_what_it_would_do_and_changes_nothing(self):
        self.settings['actua'] = False
        self.tag()
        for action in ('repetir', 'quitar', 'actualizar', 'cambiar_codigo', 'documentar', 'esperar', 'persona', 'corregir_atalaya', 'esperar_propuesta'):
            self.ready(action, name='cve|' + action)
        self.agent(estado='pr', url='x')
        self.bot.policy.blocks()                    # la primera vez crea su fichero
        state, files = copy.deepcopy(self.state), {p: p.read_bytes() for p in Casos().path.parent.rglob('*') if p.is_file()}
        messages = len(self.house.messages)
        rows = self.bot.simulate(self.house.now)
        self.assertEqual(len(rows), 9)
        self.assertEqual(self.state, state)
        self.assertEqual({p: p.read_bytes() for p in Casos().path.parent.rglob('*') if p.is_file()}, files)
        self.assertEqual((len(self.house.messages), self.asked_agent), (messages, []))
        for row in rows:
            for field in ('equipo', 'problema', 'accion', 'motivo', 'evidencias', 'cambios', 'pruebas', 'riesgo', 'vuelta', 'aprobacion', 'falla', 'recupera', 'otros', 'grupo'):
                self.assertTrue(str(row[field]), f'{row["accion"]}: {field}')

    def test_it_decides_with_the_same_code_that_would_do_it(self):
        self.ready()
        with mock.patch.object(type(self.bot), 'plan', side_effect=type(self.bot).plan, autospec=True) as plan:
            row, = self.bot.simulate(self.house.now)
            self.act()
        self.assertEqual(plan.call_count, 2)
        self.assertEqual(row['grupo'], 'clon')

    def test_what_changed_shows_as_obsolete(self):
        self.ready()
        self.state['kev2'] = ['CVE-1|112']
        self.assertEqual(self.bot.simulate(self.house.now)[0]['grupo'], 'obsoleta')


class Tres(Base):
    """Las decisiones que la simulación del 23/12 encontró mal."""
    def test_a_proposal_that_already_exists_follows_its_own_way(self):
        pull = dict(number=8, state='open', title='Imagen nueva', body='', html_url='https://github.com/usuario/tienda/pull/8',
                    head=dict(ref='agente/etiqueta-x', sha='b' * 40, repo=dict(full_name='usuario/tienda')))
        asked = []
        self.bot.hub = lambda method, path, *body: (asked.append((method, path)), [pull] if 'pulls?' in path else pull)[1]
        self.ready('actualizar', target='Propuesta 8 de tienda: imagen 1 → 2', cts=(102,), hechos_=dict(imagen=True, repo=True, sistema=True, corregida=True), via='propuestas')
        self.act()
        self.assertEqual(self.did()['estado'], 'espera')
        self.assertIn('propuesta 8', self.did()['que'])
        self.assertEqual({method for method, _ in asked}, {'GET'})

    def test_a_proposal_that_was_closed_makes_it_obsolete(self):
        self.bot.hub = lambda method, path, *body: [] if 'pulls?' in path else dict(number=8, state='closed', merged=False)
        self.ready('actualizar', target='Propuesta 8 de tienda', cts=(102,), hechos_=dict(imagen=True, repo=True, sistema=True), via='propuestas')
        self.act()
        self.assertEqual(self.did()['estado'], 'obsoleta')

    def test_repeating_with_nothing_to_repeat_is_not_done(self):
        self.state['seen'] = {}
        self.ready('repetir')
        self.act()
        self.assertEqual(self.did()['estado'], 'espera')
        self.assertIn('No hay ninguna prueba que repetir', self.did()['que'])

    def test_what_a_clean_up_carries_away_is_not_asked_for_again(self):
        """La tarjeta pide «nodejs» y se lleva detrás «zlib», que no sale en lo pedido."""
        self.state.setdefault('offers', {})['a'] = dict(kind='sobra', target='112', pin='nodejs #abc', at=self.house.now + 9, made=self.house.now, text='x')
        self.state['spares'] = {'112': ['nodejs', 'zlib']}
        self.swap(type(self.bot), 'installed_packages', lambda *_: {'zlib', 'nodejs'})
        self.swap(type(self.bot), 'listed', lambda *_: [dict(fuente='x', componente=WEB, paquete='zlib')])
        self.swap(type(self.bot), 'removal', lambda *_, **__: {'zlib'})
        self.ready('quitar', target='zlib')
        self.act()
        self.assertEqual(self.did()['estado'], 'espera')
        self.assertIn('Ya hay una limpieza', self.did()['que'])


if __name__ == '__main__':
    unittest.main()
