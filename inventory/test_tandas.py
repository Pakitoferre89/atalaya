"""La misma solución en varios equipos: uno primero, se comprueba, y si algo va mal los demás no se tocan."""
import unittest
from unittest import mock

from test_limpieza import PLAIN, Limpieza, finding
from test_regresiones import FOUR

from bot import sincronia


class Tanda(Limpieza):
    def setUp(self):
        super().setUp()
        self.put(100, PLAIN, finding('libxml2'))
        self.look()

    def at(self, ct):
        return next((o.get('at') for o in self.state['offers'].values() if o['kind'] == 'sobra' and o['target'] == ct), None)

    def test_it_starts_with_the_one_that_carries_less(self):
        spare = lambda ct: dict(kind='sobra', target=ct, at=1, pin='x', message=1)
        offers = dict(a=spare(112), b=spare(100), c=spare(103))
        with mock.patch.object(type(self.bot), 'weight', lambda _, ct: {112: 2, 100: 1, 103: 0}[ct]):
            self.assertEqual([ident for ident, _ in self.bot.in_order(offers)], ['c', 'b', 'a'])

    def test_a_failure_in_the_first_one_leaves_the_rest_alone(self):
        self.house.bad[('sin', 'libxml2')] = 'servicio'
        self.bot_until(FOUR + 7200)
        touched = [ct for ct in (100, 112) if self.results(ct)]
        self.assertEqual((len(touched), self.results(touched[0])), (1, ['deshecho']))
        other = ({100, 112} - set(touched)).pop()
        self.assertEqual(self.packages(other), set(PLAIN))
        self.assertIsNone(self.at(other))                   # ya no se aplica sola; su tarjeta sigue con el botón
        said = [text for text in self.house.texts() if 'Se para el resto' in text]
        self.assertEqual(len(said), 1)

    def test_the_second_waits_until_the_first_is_verified(self):
        with mock.patch.object(sincronia.Cola, 'pending', lambda _: self.waiting):
            self.waiting = {}
            self.bot_until(FOUR + 7200)
            first = 100
            second = ({100, 112} - {first}).pop()
            op = self.bot.policy.journal.operations(first)[-1]
            self.waiting = {str(first): dict(op=op['id'])}
            self.assertIn('comprobado', self.bot.batch_waits(dict(kind='sobra', target=second, pin='libxml2', at=1), self.house.now))
            self.waiting[str(first)]['fase'] = 'confirmar'      # solo falta que Grafana lo enseñe
            self.assertEqual(self.bot.batch_waits(dict(kind='sobra', target=second, pin='libxml2', at=1), self.house.now), '')

    def test_both_are_done_when_all_goes_well(self):
        self.bot_until(FOUR + 7200)
        self.assertEqual((self.results(100), self.results(112)), (['hecho'], ['hecho']))

    def test_another_solution_is_not_held_back(self):
        failed = dict(id='x', ct=112, tipo='sobra', resultado='deshecho', inicio=self.house.now, fin=self.house.now, pasos=[], orden=dict(clase='sobra', destino='112', pin='libxml2 vim-tiny #1'))
        with mock.patch.object(type(self.bot), 'told_operations', lambda _: [failed]):
            self.assertEqual(self.bot.batch_failed(dict(kind='sobra', target=100, pin='reportbug'), self.house.now), None)
            self.assertEqual(self.bot.batch_failed(dict(kind='sobra', target=100, pin='libxml2'), self.house.now)['ct'], 112)
            self.assertIsNone(self.bot.batch_failed(dict(kind='app', target='vaultwarden'), self.house.now))
            self.assertIsNone(self.bot.batch_failed(dict(kind='sobra', target=100, pin='libxml2'), self.house.now + 8 * 86400))

    def test_a_later_success_with_the_same_clears_it(self):
        base = dict(tipo='sobra', pasos=[], orden=dict(clase='sobra', destino='112', pin='libxml2'))
        ops = [dict(base, id='x', ct=112, resultado='deshecho', inicio=1, fin=self.house.now), dict(base, id='y', ct=112, resultado='hecho', inicio=2, fin=self.house.now)]
        with mock.patch.object(type(self.bot), 'told_operations', lambda _: ops):
            self.assertIsNone(self.bot.batch_failed(dict(kind='sobra', target=100, pin='libxml2'), self.house.now))

    def test_what_was_promised_and_is_still_there_also_stops_the_rest(self):
        op = dict(id='x', ct=112, tipo='sobra', resultado='hecho', cumple=False, inicio=1, fin=self.house.now, pasos=[], orden=dict(clase='sobra', destino='112', pin='libxml2'))
        with mock.patch.object(type(self.bot), 'told_operations', lambda _: [op]):
            self.assertEqual(self.bot.batch_failed(dict(kind='sobra', target=100, pin='libxml2'), self.house.now)['id'], 'x')


del Limpieza


if __name__ == '__main__':
    unittest.main()
