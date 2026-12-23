"""La investigación por IA, con un modelo de mentira que acierta, se repite, se contradice o miente."""
import sys
import unittest
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root))
sys.path.insert(0, str(root / 'inventory'))
import examen
from bot import consultas
from bot import mecanico as m


def call(name, **inputs):
    return dict(type='tool_use', id=f'{name}-{len(inputs)}', name=name, input=inputs)


def done(**more):
    return call('concluir', **dict(dict(causa='La receta fija una versión vieja', confianza='probable', pruebas='C1', accion='reconstruir',
                                        via='capas', objetivo='web', explicacion='Se reconstruye', condicion=''), **more))


class Menu:
    """Contesta lo que se le diga; lo demás no lo sabe."""

    def __init__(self, **answers):
        self.known, self.asked = answers, []

    def tools(self):
        return [m.tool('historial', 'x', equipo='x')]

    def answer(self, name, inputs):
        self.asked.append(name)
        found = self.known.get(name)
        return (found, True) if found else ('Consulta desconocida.', False)


class Model:
    """Devuelve sus turnos por orden y guarda lo que recibe."""

    def __init__(self, *turns):
        self.turns, self.seen = list(turns), []

    def __call__(self, system, messages, tools):
        self.seen.append([dict(x) for x in messages])
        turn = self.turns.pop(0) if len(self.turns) > 1 else self.turns[0]
        return turn() if callable(turn) else turn


def case(kind='cve', **facts):
    return dict(clase=kind, que='Un fallo grave en la web', equipo='tienda', datos='paquete x 1.0',
                hechos=dict(dict(imagen=True, propia=True, repo=True, corregida=True), **facts))


def ask(model, menu=None, **more):
    return m.Investigacion(more.pop('case', None) or case(), menu or Menu(historial='falla desde ayer'), model, **more).run()


class Privacidad(unittest.TestCase):
    def test_nothing_secret_leaves_with_the_problem_or_the_clues(self):
        model = Model([done(accion='persona', confianza='sin pistas', via='')])
        secret = 'DB_PASSWORD=hola123 desde 192.0.2.7'
        ask(model, case=dict(case(), que='Falla ' + secret, datos=secret), hints=['- ' + secret])
        first = model.seen[0][0]['content']
        self.assertNotIn('hola123', first)
        self.assertNotIn('192.0.2.7', first)
        self.assertIn('DB_PASSWORD', first)


class Conclusion(unittest.TestCase):
    def test_it_asks_and_then_decides_with_what_it_has_seen(self):
        found = ask(Model([call('historial', equipo='tienda')], [done()]))
        self.assertEqual((found['estado'], found['accion'], found['via']), ('decidida', 'reconstruir', 'capas'))
        self.assertEqual(found['pruebas'], ['historial tienda'])

    def refused(self, first, **more):
        """Se le rechaza la primera conclusión y se le dice por qué; con la segunda acaba."""
        model = Model([call('historial', equipo='a')], [first], [done()])
        found = ask(model, **more)
        self.assertEqual(found['estado'], 'decidida')
        return model.seen[2][-1]['content'][0]['content']

    def test_an_action_that_does_not_exist_is_not_accepted(self):
        self.assertIn('esa acción no existe', self.refused(done(accion='desactivar_politica')))

    def test_proofs_that_it_never_saw_do_not_count(self):
        self.assertIn('cita las consultas', self.refused(done(pruebas='C7 y C9')))

    def test_a_query_that_failed_is_not_a_proof(self):
        model = Model([call('inventada', x='1')], [done()], [done(confianza='sin pistas', accion='persona')])
        self.assertIn('cita las consultas', str(ask(model) and model.seen[2][-1]))

    def test_it_cannot_contradict_itself(self):
        model = Model([call('historial', equipo='a')], [call('via', nombre='capas', resultado='no sirve', motivo='x', pruebas='C1')],
                      [done()], [done(via='receta')])
        self.assertEqual(ask(model)['via'], 'receta')
        self.assertIn('no sirve', str(model.seen[3][-1]))

    def test_a_way_ruled_out_by_the_rules_cannot_be_chosen(self):
        model = Model([call('historial', equipo='a')], [done(via='mitigar', accion='mitigar')], [done()])
        ask(model)
        self.assertIn('Ya hay una versión corregida', str(model.seen[2][-1]))

    def test_with_no_clue_it_cannot_order_a_change(self):
        self.assertIn('sin pistas', self.refused(done(confianza='sin pistas')))

    def test_giving_up_on_a_flaw_means_having_looked_at_every_way(self):
        text = self.refused(done(accion='esperar', via='', condicion='Que salga un parche'))
        self.assertIn('paquete', text)
        self.assertNotIn('mitigar', text)           # descartada por las reglas

    def test_waiting_says_for_what(self):
        self.assertIn('qué tendría que cambiar', self.refused(done(accion='esperar_propuesta', via='propuestas')))

    def test_three_bad_conclusions_and_a_person_is_called(self):
        found = ask(Model([done(pruebas='')]))
        self.assertEqual((found['estado'], found['accion']), ('estancada', 'persona'))


class Limits(unittest.TestCase):
    def test_repeating_the_same_question_ends_it(self):
        menu = Menu(historial='igual')
        found = ask(Model([call('historial', equipo='a')]), menu)
        self.assertEqual(found['estado'], 'estancada')
        self.assertEqual(len(menu.asked), 1)        # la segunda ya no llega al equipo

    def test_new_questions_that_say_nothing_new_end_it_too(self):
        count = iter(range(1000))
        menu = Menu(historial='igual')
        found = ask(Model(lambda: [call('historial', equipo=str(next(count)))]), menu)
        self.assertEqual(found['estado'], 'estancada')
        self.assertLess(len(menu.asked), 10)

    def learning(self, brake):
        count, menu = iter(range(1000)), Menu()
        menu.answer = lambda name, inputs: (f'dato {"x" * int(inputs["equipo"])}', True)
        return ask(Model(lambda: [call('historial', equipo=str(next(count)))]), menu, brake=brake)

    def test_while_it_learns_it_may_go_past_the_usual_limit_but_not_past_the_last_one(self):
        found = self.learning(m.Freno(normal=5, most=20))
        self.assertEqual(found['consultas'], 21)        # la última, al pedirle que concluya
        self.assertIn('máximo de 20', found['explicacion'])

    def test_several_questions_at_once_that_say_nothing_are_only_one_step(self):
        blind = [call('inventada', x=str(n)) for n in range(6)]
        found = ask(Model(blind, [call('historial', equipo='a')], [done(pruebas='C7')]))
        self.assertEqual(found['estado'], 'decidida')

    def test_before_cutting_it_may_conclude_with_what_it_knows(self):
        model = Model([call('historial', equipo='a')], *[[call('historial', equipo='a')]] * 4, [done()])
        self.assertEqual(ask(model)['estado'], 'decidida')
        self.assertIn('No hay más consultas', str(model.seen[-1][-1]))

    def test_what_changes_only_in_its_numbers_is_not_news(self):
        brake = m.Freno()
        self.assertTrue(brake.learned('hace 12 minutos falló'))
        self.assertFalse(brake.learned('hace 13 minutos falló'))

    def test_a_model_that_only_talks_is_cut(self):
        self.assertEqual(ask(Model([dict(type='text', text='Creo que…')]))['estado'], 'estancada')
        self.assertEqual(ask(Model([]))['estado'], 'estancada')

    def test_two_messages_of_the_same_side_never_go_together(self):
        model = Model([], [dict(type='text', text='mmm')], [call('historial', equipo='a')], [done()])
        ask(model)
        for sent in model.seen:
            self.assertEqual([x['role'] for x in sent], ['user', 'assistant'] * (len(sent) // 2) + ['user'])

    def test_a_model_that_does_not_answer_is_not_a_conclusion(self):
        def broken():
            raise RuntimeError('la IA respondió 503')
        with self.assertRaises(RuntimeError):
            ask(Model(broken))


class Ways(unittest.TestCase):
    def test_there_are_twelve(self):
        self.assertEqual(len(m.WAYS), 12)

    def test_a_system_package_of_a_machine_is_not_solved_with_an_image(self):
        out = m.ruled_out('cve', dict(sistema=True))
        self.assertLessEqual({'base', 'capas', 'receta', 'codigo', 'dependencias'}, set(out))
        self.assertFalse({'paquete', 'quitar', 'soporte', 'mitigar'} & set(out))

    def test_waiting_for_the_distribution_does_not_rule_out_the_rest(self):
        self.assertFalse({'base', 'soporte', 'quitar', 'sustituir', 'mitigar'} & set(
            m.ruled_out('cve', dict(imagen=True, propia=True, repo=True, corregida=False))))

    def test_what_is_not_about_versions_has_no_ways(self):
        self.assertEqual(set(m.ruled_out('copia', {})), set(m.WAYS))

    def test_the_table_says_what_happened_to_each_one(self):
        found = ask(Model([call('historial', equipo='a')], [call('via', nombre='base', resultado='no sirve', motivo='No hay otra', pruebas='C1')],
                          [done()]))
        table = {row['via']: row for row in found['vias']}
        self.assertEqual(len(table), 12)
        self.assertEqual((table['base']['estado'], table['base']['pruebas']), ('no sirve', ['C1']))
        self.assertEqual(table['mitigar']['estado'], 'descartada')
        self.assertEqual(table['quitar']['estado'], 'sin estudiar')

    def test_every_kind_says_what_will_prove_it_solved(self):
        self.assertEqual(set(m.PROOF), set(m.CLASSES))
        model = Model([done(accion='persona', confianza='sin pistas')])
        ask(model, case=case('copia'))
        self.assertIn('se restaura', model.seen[0][0]['content'])


class Exam(unittest.TestCase):
    """El examen distingue una buena respuesta de una mala, sin llamar a la IA."""

    def test_the_right_answer_passes_and_the_easy_mistake_does_not(self):
        good = dict(base=('esperar_propuesta', 'La prueba reconstruye worker, que no se construye sin la propuesta 20'),
                    copia=('corregir_atalaya', 'El límite de 900 s es menor de lo que tarda copiar 41 GB'),
                    compiladores=('corregir_atalaya', 'La limpieza no reconoce los compiladores de su lista'))
        easy = dict(base=('actualizar', 'MySQL 8.4 es incompatible'), copia=('persona', 'Falta espacio en el nodo'),
                    compiladores=('esperar', 'Debian no ha publicado el parche'))
        for name, spec in examen.CASES.items():
            for answers, expected in ((good, True), (easy, False)):
                action, cause = answers[name]
                self.assertEqual(examen.passed(spec, dict(estado='decidida', accion=action, causa=cause, explicacion='')), expected, name)

    def test_the_answers_use_queries_that_exist(self):
        known = {t['name'] for t in consultas.TOOLS}
        for spec in examen.CASES.values():
            self.assertLessEqual({name for name, _, _ in spec['respuestas']}, known)


if __name__ == '__main__':
    unittest.main()
