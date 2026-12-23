"""La autocorrección: qué se deja escribir, cómo se prueba, cuándo entra sola y qué pasa si se deshace."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_ejecutor import Manos
from test_mecanico import call

import historial
from bot import autocorreccion as auto
from bot import cerebro, investigador
from bot.autocorreccion import BRAIN, Correcciones, Refused, fitting, verdict
from bot.ejecutor import Acciones

ROOT = Path(__file__).resolve().parent.parent
FEWER = dict(fichero=BRAIN, antes="c['urgencia'] - 25 * c['veces']", despues="c['urgencia'] - 40 * c['veces']")
CASE = dict(nombre='lo muy mirado espera más', funcion='ordenar', espera=[['', 'igual', ['b', 'a']]], entrada=dict(casos=[
    dict(firma='a', urgencia=60, veces=1, desde=1), dict(firma='b', urgencia=30, veces=0, desde=1)]))
CORE = dict(fichero='bot/limpieza.py', antes='import html\n', despues='import html  # nada\n')
TEST = 'import unittest\n\nclass T(unittest.TestCase):\n    def test_x(self):\n        self.fail()\n'
GOOD = {'test_a.py': [0, 5, 0, ''], 'test_noche.py': [0, 9, 2, '']}


class Aceptar(unittest.TestCase):
    def refused(self, why, *changes, test=CASE, private=()):
        with self.assertRaisesRegex(Refused, why):
            fitting(list(changes), json.dumps(test) if isinstance(test, dict) else test, private)

    def test_only_the_brain_enters_alone(self):
        self.assertEqual(fitting([FEWER], json.dumps(CASE))[2], 'cerebro')
        self.assertEqual(fitting([CORE], TEST)[2], 'nucleo')
        self.assertEqual(fitting([FEWER, CORE], TEST)[2], 'nucleo')

    def test_the_limits_are_never_touched(self):
        for name in sorted(auto.UNTOUCHABLE):
            with self.subTest(name=name):
                self.refused('solo lo cambia una persona', dict(fichero=name, antes='import', despues=''))

    def test_every_untouchable_file_exists(self):
        self.assertLessEqual(auto.UNTOUCHABLE, set(auto.code_files()))

    def test_nothing_outside_the_code(self):
        for name in ('inventory/test_noche.py', '../../etc/passwd', '/etc/passwd', 'cerebro/casos.json', 'instalar.sh', '', 'mi-nodo/config.json', 'inventory/simulador.py'):
            with self.subTest(name=name):
                self.refused('no es código de Atalaya', dict(fichero=name, antes='x', despues='y'))

    def test_the_change_has_to_fit_exactly(self):
        self.refused('una sola vez', dict(FEWER, antes='esto no está'))
        self.refused('una sola vez', dict(FEWER, antes='data'))
        self.refused('una sola vez', dict(FEWER, antes=''))
        self.refused('No cambia nada', dict(FEWER, despues=FEWER['antes']))
        self.refused('no compila', dict(FEWER, despues='((('))
        self.refused('de 1 a 8')
        self.refused('busca un arreglo más pequeño', dict(FEWER, antes='import json\n', despues='import json\n' + 'x = 1\n' * 130))

    def test_the_brain_cannot_reach_out(self):
        for line in ('import os', 'from subprocess import run', "open('/etc/passwd')", "__import__('os')", "eval('1')", "().__class__", "getattr(json, 'x')"):
            with self.subTest(line=line):
                self.refused('solo lee y escribe JSON', dict(FEWER, antes='import json\n', despues=f'import json\n{line}\n'))

    def test_its_proof_is_data_and_not_code(self):
        for bad in ('import unittest', '[]', '{}', json.dumps(dict(CASE, espera=[])), json.dumps(dict(CASE, espera=[['', 'exec', 1]])), None):
            with self.subTest(bad=bad):
                self.refused('es un JSON', FEWER, test=bad)
        self.refused('Ya hay un caso', FEWER, test=dict(CASE, nombre='lo más urgente va primero'))

    def test_the_core_needs_a_real_test(self):
        self.refused('no compila', CORE, test='((')
        self.refused('fichero de unittest', CORE, test='print(1)')

    def test_nothing_of_your_home_leaves(self):
        self.refused('la casa', dict(CORE, despues='import html  # en la tienda de Ana\n'), test=TEST, private=['Tienda'])
        self.refused('la casa', dict(CORE, despues='import html  # 10.0.0.9\n'), test=TEST)
        self.refused('la casa', FEWER, test=dict(CASE, nombre='caso de tienda'), private=['tienda'])
        fitting([dict(CORE, despues='import html  # 192.0.2.7\n')], TEST, ['tienda'])


class Juzgar(unittest.TestCase):
    def test_all_the_same_is_good(self):
        self.assertEqual(verdict(GOOD, GOOD), [])

    def test_what_is_missing_counts_as_bad(self):
        self.assertTrue(verdict(GOOD, {'test_a.py': [0, 5, 0, '']}))
        self.assertTrue(verdict(GOOD, dict(GOOD, **{'test_a.py': [0, 4, 0, '']})))          # una prueba menos
        self.assertTrue(verdict(GOOD, dict(GOOD, **{'test_a.py': [0, 5, 1, '']})))          # o que ahora se salta
        self.assertTrue(verdict(GOOD, dict(GOOD, **{'test_a.py': [1, 5, 0, 'x\nFAILED']})))
        self.assertTrue(verdict(GOOD, dict(GOOD, **{'test_a.py': [0, 0, 0, '']})))
        self.assertTrue(verdict(GOOD, GOOD, 'test_nueva.py'))


class Taller(Manos):
    """Un Atalaya de mentira que se puede corregir: su carpeta, su guardián y su banco de pruebas."""
    def setUp(self):
        super().setUp()
        self.settings['corrige'] = True
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in (*auto.code_files(), 'cerebro/casos.json', 'inventory/test_noche.py'):
            (self.home / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, self.home / name)
        self.swap(auto, 'HOME', self.home)
        self.swap(auto, 'BANKS', (self.home,))
        self.swap(cerebro, 'HOME', self.home / 'cerebro')
        self.swap(cerebro, 'escapes', lambda *_: self.loose)
        self.swap(type(self.bot), 'bench', staticmethod(self.bench))
        self.swap(type(self.bot), 'private_words', lambda _: ['archivos'])
        self.loose, self.jobs, self.results, self.hosted = [], [], {}, []
        inner = type(self.bot.node).host

        def host(node, *argv, **more):
            if argv[0] == 'systemd-run' or 'guardian' in ' '.join(argv) or 'atalaya-banco' in ' '.join(argv):
                self.hosted.append(' '.join(argv))
                return 'abc123\n'
            return inner(node, *argv, **more)
        self.swap(type(self.bot.node), 'host', host)
        self.guardian('tranquilo')
        cage = cerebro.cage
        self.swap(cerebro, 'cage', lambda command, *a, **k: 'Sin datos personales.\n' if 'publicar.py' in command else cage(command, *a, **k))

    def guardian(self, state, notes=(), watching=None):
        historial.write_atomic(historial.folder() / 'guardian.json', json.dumps(dict(estado=state, avisos=list(notes), vigila=watching)))

    def bench(self, place, *jobs, env=()):
        self.jobs.append((place.name, jobs, tuple(env)))
        if 'test_autocorreccion_nueva.py' in jobs:
            return {jobs[0]: [1, 1, 0, 'FAILED']}
        if jobs:
            return self.results.get('noches', {jobs[0]: [0, 2, 0, '']})
        new = (place / 'inventory/test_autocorreccion_nueva.py').exists()
        return self.results.get(place.name, dict(GOOD, **({'test_autocorreccion_nueva.py': [0, 1, 0, '']} if new else {})))

    def wrong_code(self, change=FEWER, test=CASE):
        """La IA ha encontrado un error de Atalaya y entrega esta corrección."""
        self.decide('corregir_atalaya', name='atalaya|x', kind='atalaya', cts=())
        self.answers = [[call('entregar', causa='Cede poco el paso.', explicacion='Ahora cede más.', cambios=json.dumps([change]),
                              prueba=json.dumps(test) if isinstance(test, dict) else test)]]
        self.act()

    def go(self, **more):
        self.wrong_code(**more)
        self.assertTrue(self.bot.mend(self.house.now))
        return self.look()

    def look(self, later=60):
        self.house.now += later
        self.bot.look_after_fixes(self.house.now)
        return self.row()

    def row(self):
        return next(iter(Correcciones().rows.values()), {})

    def code(self, name=BRAIN):
        return (self.home / name).read_text(encoding='utf-8')


class Sola(Taller):
    def test_switched_off_it_only_tells(self):
        self.settings['corrige'] = False
        self.wrong_code()
        self.assertEqual(self.row(), {})
        self.assertIn('Necesito que intervengas', self.bot.said[-1])

    def test_the_brain_corrects_itself_and_is_watched(self):
        row = self.go()
        self.assertEqual((row['estado'], row['alcance'], row['pruebas']), ('puesta', 'cerebro', 15))
        self.assertIn('- 40 *', self.code())
        self.assertIn(CASE['nombre'], self.code('cerebro/casos.json'))
        self.assertEqual([line.split()[2] for line in self.hosted], ['guardar', 'vigilar'])
        self.assertIn('Atalaya se ha corregido', self.bot.said[-1])
        self.assertIn('Cede poco el paso', self.bot.said[-1])

    def test_it_is_tested_whole_with_the_nights(self):
        self.go()
        self.assertEqual(self.jobs, [('antes', (), ()), ('despues', (), ()), ('despues', ('test_noche.py Barrido',), ('ATALAYA_BARRIDO=1',))])

    def test_a_proof_that_already_passed_proves_nothing(self):
        row = self.go(test=dict(CASE, espera=[['', 'igual', ['a', 'b']]]))
        self.assertEqual(row['estado'], 'descartada')
        self.assertIn('ya pasaba', row['motivo'])
        self.assertIn('no pasa las pruebas', Acciones().rows['atalaya|x']['que'])

    def test_breaking_an_old_case_is_not_accepted(self):
        worse = dict(FEWER, despues="c['veces'] * 100 - c['urgencia'] * 0 - 40 * 0 * c['veces']")
        self.assertEqual(self.go(change=worse)['estado'], 'descartada')
        self.assertNotIn('* 100', self.code())

    def test_one_test_less_is_not_accepted(self):
        for where, results in (('despues', {'test_a.py': [0, 5, 0, '']}), ('noches', {'test_noche.py Barrido': [1, 2, 0, 'FAILED']})):
            with self.subTest(where=where):
                self.results = {where: results}
                self.assertEqual(self.go()['estado'], 'descartada')
                Correcciones().path.unlink()
                Acciones().path.unlink()

    def test_a_loose_cage_stops_everything(self):
        self.loose = ['lee /root/bot']
        row = self.go()
        self.assertEqual(row['estado'], 'descartada')
        self.assertIn('aislamiento', row['motivo'])

    def test_the_cage_is_checked_again_when_putting_it(self):
        self.wrong_code()
        self.bot.mend(self.house.now)
        before, self.loose = self.code(), ['abre conexiones']
        self.assertEqual(self.look()['estado'], 'descartada')
        self.assertEqual(self.code(), before)
        self.assertEqual(self.hosted[-1].split()[2], 'vigilar')

    def test_a_cut_is_not_its_fault(self):
        self.wrong_code()
        with mock.patch.object(type(self.bot), 'try_fix', side_effect=RuntimeError('sin sitio')):
            for state in ('pendiente', 'pendiente', 'descartada'):
                self.assertTrue(self.bot.mend(self.house.now))
                self.assertFalse(state == 'pendiente' and self.bot.mend(self.house.now))         # espera antes de repetir
                self.assertEqual(self.row()['estado'], state)
                self.house.now += 7 * 3600

    def test_what_changes_during_the_hours_of_testing_is_kept(self):
        self.wrong_code()
        inner = type(self.bot).try_fix

        def slow(bot, row):
            book = Correcciones()                       # mientras, pulsas un botón de otra
            book.rows['otra'] = dict(hora=1, estado='revertida', que='x')
            book.save()
            return inner(bot, row)
        self.swap(type(self.bot), 'try_fix', slow)
        self.bot.mend(self.house.now)
        self.assertEqual(sorted(r['estado'] for r in Correcciones().rows.values()), ['probada', 'revertida'])

    def test_a_restart_in_the_middle_starts_again_and_not_forever(self):
        self.wrong_code()
        name = next(iter(Correcciones().rows))
        with mock.patch.object(type(self.bot), 'try_fix', side_effect=KeyboardInterrupt):       # se va la luz
            for _ in range(3):
                with self.assertRaises(KeyboardInterrupt):
                    self.bot.mend(self.house.now)
                self.assertEqual(self.row()['estado'], 'probando')
        self.assertTrue(any('stop atalaya-banco' in line for line in self.hosted))              # lo que quedara en marcha
        self.bot.mend(self.house.now)
        self.assertEqual(Correcciones().rows[name]['estado'], 'descartada')

    def test_the_ai_may_look_and_be_corrected(self):
        self.wrong_code()
        self.answers = [[call('leer', fichero='bot/limpieza.py', desde='1')], [call('leer', fichero='/etc/shadow', desde='1')],
                        [call('entregar', causa='c', explicacion='e', cambios='no', prueba='')], self.answers[0]]
        self.bot.mend(self.house.now)
        self.assertEqual(self.row()['estado'], 'probada')
        self.assertIn('Ese fichero no existe', json.dumps(self.asked[-1], ensure_ascii=False))
        self.assertIn('no es un JSON', json.dumps(self.asked[-1], ensure_ascii=False))

    def test_an_ai_that_insists_is_cut(self):
        self.wrong_code()
        self.answers = [[call('entregar', causa='c', explicacion='e', cambios='[]', prueba='')]]
        self.bot.mend(self.house.now)
        self.assertEqual(self.row()['estado'], 'descartada')


class Cuando(Taller):
    def ready(self):
        self.wrong_code()
        self.bot.mend(self.house.now)

    def test_not_while_the_guardian_watches_another(self):
        self.ready()
        self.guardian('vigilando', watching=dict(id='x'))
        self.assertEqual(self.look()['estado'], 'probada')
        self.guardian('tranquilo')
        self.assertEqual(self.look()['estado'], 'puesta')

    def test_not_without_a_guardian(self):
        self.ready()
        (historial.folder() / 'guardian.json').unlink()
        self.assertEqual(self.look()['estado'], 'probada')

    def test_one_a_day(self):
        self.ready()
        book = Correcciones()
        book.data['dia'] = auto.time.strftime('%Y-%m-%d', auto.time.localtime(self.house.now + 60))
        book.save()
        self.assertEqual(self.look()['estado'], 'probada')
        self.assertEqual(self.look(86400)['estado'], 'puesta')

    def test_if_the_code_changed_meanwhile_it_is_tried_again(self):
        self.ready()
        path = self.home / BRAIN
        path.write_text(path.read_text(encoding='utf-8') + '# otra cosa\n', encoding='utf-8')
        self.assertEqual(self.look()['estado'], 'pendiente')

    def test_two_reversals_switch_it_off(self):
        self.go()
        for n in (1, 2):
            book = Correcciones()
            name = next(iter(book.rows))
            book.rows[name]['estado'] = 'puesta'
            book.save()
            self.guardian('recuperado', [dict(id=f'{n}', tipo='recuperado', origen='autocorreccion', cambio=name, motivo='no arranca')])
            self.look()
            self.assertEqual(bool(Correcciones().data.get('apagada')), n == 2)
        self.assertIn('deja de corregirse sola', self.bot.said[-1])
        book = Correcciones()
        book.rows[name]['estado'] = 'pendiente'
        book.save()
        self.assertFalse(self.bot.mend(self.house.now + 9e6))


class ConBoton(Taller):
    def offered(self):
        return self.go(change=CORE, test=TEST)

    def name(self):
        return next(iter(Correcciones().rows))

    def tap(self, action):
        who = {'id': self.bot.user}
        self.bot.pressed({'id': '1', 'from': who, 'data': f'{action}:{self.name()}',
                          'message': {'message_id': max(self.house.messages), 'chat': who}}, self.house.now)

    def test_the_core_never_enters_alone(self):
        before = self.code('bot/limpieza.py')
        self.assertEqual(self.offered()['estado'], 'ofrecida')
        self.look(90000)
        self.assertEqual((self.code('bot/limpieza.py'), self.hosted), (before, []))
        self.assertIn('con tu botón', self.bot.said[-1])
        self.assertIn('# nada', self.bot.said[-1])                  # se ve lo que cambia

    def test_with_your_button_it_is_put_and_restarts(self):
        self.offered()
        self.tap('i')
        self.assertEqual(self.row()['estado'], 'ofrecida')
        self.tap('I')
        self.assertEqual(self.row()['estado'], 'puesta')
        self.assertIn('# nada', self.code('bot/limpieza.py'))
        self.assertIn('restart aprobaciones', self.hosted[-1])
        self.tap('I')                                               # de un solo uso
        self.assertEqual(len(self.hosted), 3)

    def test_undo_goes_through_the_guardian_and_from_outside(self):
        self.go()
        self.tap('z')
        self.assertEqual(self.row()['estado'], 'puesta')
        self.tap('Z')
        self.assertEqual(self.row()['estado'], 'revertida')
        self.assertTrue(self.hosted[-1].startswith('systemd-run') and self.hosted[-1].endswith('volver abc123'))

    def test_undo_does_not_drag_a_later_update(self):
        self.go()
        path = self.home / 'bot/limpieza.py'
        path.write_text(path.read_text(encoding='utf-8') + '# versión nueva\n', encoding='utf-8')
        self.tap('Z')
        self.assertEqual(self.row()['estado'], 'puesta')

    def test_publishing_is_only_written_down(self):
        self.go()
        count = len(self.hosted)
        self.tap('p')
        self.assertTrue(self.row()['publicar'])
        self.assertEqual(len(self.hosted), count)


class Fabrica(unittest.TestCase):
    def test_it_comes_switched_off(self):
        self.assertFalse(investigador.DEFAULTS['corrige'])


if __name__ == '__main__':
    unittest.main()
