"""Propuestas que necesitan a otra: esperan, se prueban de nuevo solas y nunca se cierran por eso."""
import unittest

import test_integracion as base
from test_aprobaciones import NOW, app

SHAS = {20: 'aaa0020', 21: 'aaa0021', 22: 'aaa0022'}


class Hub:
    """Varias propuestas a la vez. «kinds»: número -> carril."""
    def __init__(self, node, **kinds):
        self.node, self.merged, self.closed, self.said = node, [], [], {}
        self.kinds = {int(n[1:]): kind for n, kind in kinds.items()}

    def pull(self, number):
        done = number in self.merged
        return dict(number=number, state='closed' if done or number in self.closed else 'open', merged=done,
                    merged_at='2026-12-20T10:00:00Z' if done else None, title=f'Cambio {number}', body='',
                    html_url=f'https://github.com/x/tienda/pull/{number}',
                    head=dict(ref=f'agente/{self.kinds[number]}-{number}', sha=SHAS[number], repo={'full_name': 'usuario/tienda'}))

    def __call__(self, method, path, body=None):
        number = next((n for n in self.kinds if f'/{n}' in path), None)
        if '?state=all' in path:
            return [self.pull(n) for n in sorted(self.kinds, reverse=True)]
        if method == 'PUT':
            self.merged.append(number)
            self.node.remote = f'bbb{len(self.merged)}222'
            return {'merged': True}
        if method == 'PATCH':
            self.closed.append(number)
            return {}
        if method == 'POST':
            self.said[number] = body['body']
            return {}
        return list(base.MANIFEST) if '/files' in path else self.pull(number)


class Box(base.Box):
    """Falla si entra la 21 sin que esté antes la 20, y al revés si «both»."""
    needs = {21: 20}

    def __init__(self, hub):
        super().__init__()
        self.hub = hub

    def probe(self, ct, plan, note=None):
        text = ' '.join(plan['online'])
        inside = {n for n, sha in SHAS.items() if sha in text} | set(self.hub.merged)
        bad = [n for n in inside if self.needs.get(n) and self.needs[n] not in inside]
        self.result = dict(ok=not bad, tested=True, notes=[f'no arranca sin {self.needs[n]}' for n in bad], minutes=5)
        return super().probe(ct, plan, note)


class Esperas(base.Integration):
    def setUp(self):
        super().setUp()
        self.use(p20='arreglo', p21='base')

    def use(self, **kinds):
        self.hub = self.service.hub = Hub(self.node, **kinds)
        self.box = self.service.box = Box(self.hub)
        self.fit, self.compared = '', []
        self.service.rows = lambda spec: {}
        self.service.changed_rows = lambda *_: self.compared.append(1) or ([], 3, 10)
        self.service.fits = lambda spec, main, sha: self.fit if sha == SHAS[21] else ''

    def asked(self):
        return [[n for n, sha in SHAS.items() if sha in ' '.join(plan['online'])] for _, plan in self.box.asked]

    def test_it_is_not_closed_it_waits_and_says_why(self):
        self.service.projects(NOW)
        self.assertEqual(self.hub.closed, [])
        item = self.state['esperas']['tienda#21']
        self.assertEqual((item['espera'], item['motivo']), ([20], 'no arranca sin 20'))
        self.assertIn('vuelvo a probar sola', ' '.join(self.bot.texts()))

    def test_while_the_other_is_open_it_is_not_tried_again(self):
        self.service.projects(NOW)
        before = len(self.box.asked)
        self.service.projects(NOW + 600)
        self.assertEqual(len(self.box.asked), before)

    def test_the_needed_one_goes_first_and_says_who_waits(self):
        self.service.projects(NOW)
        self.state['seen'].clear()
        self.box.asked.clear()
        self.bot.calls.clear()
        self.service.projects(NOW + 60)
        self.assertEqual(self.asked()[0], [20])
        self.assertIn('La 21 espera a esta', ' '.join(self.bot.texts()))

    def test_when_the_other_goes_in_it_is_tried_again_alone_and_passes(self):
        self.service.projects(NOW)
        self.hub.merged.append(20)
        self.node.remote = self.node.local = 'ccc3333'
        self.box.asked.clear()
        self.service.projects(NOW + 600)
        self.assertEqual(self.asked(), [[21]])
        self.assertNotIn('tienda#21', self.state['esperas'])
        self.assertTrue([o for o in self.offers() if o.get('pull') == 21])

    def test_if_it_still_fails_with_nobody_to_wait_for_it_is_closed_as_always(self):
        self.box.needs = {21: 99}
        self.service.projects(NOW)
        self.assertEqual(self.hub.closed, [])
        self.hub.merged.append(20)
        self.service.projects(NOW + 600)
        self.assertEqual(self.hub.closed, [21])
        self.assertEqual(self.state['esperas'], {})

    def test_it_does_not_wait_for_ever(self):
        self.box.needs = {21: 99}
        self.service.projects(NOW)
        for turn in range(1, 5):            # siempre aparece otra
            self.hub.merged.append(20)
            self.service.projects(NOW + turn * 600)
            self.hub.merged.clear()
            self.state['seen'].pop('base-tienda', None)
        self.assertIn(21, self.hub.closed)

    def test_two_that_need_each_other_are_tried_together_and_need_your_button(self):
        self.box.needs = {20: 21, 21: 20}
        self.service.projects(NOW)
        self.assertEqual(self.asked()[-1], [20, 21])
        self.assertEqual(self.compared, [1])            # las tablas, también cuando la base es la segunda
        (offer,) = [o for o in self.offers() if o.get('con')]
        self.assertNotIn('at', offer)
        self.assertEqual({offer['pull'], offer['con'][0][0]}, {20, 21})
        self.assertEqual(self.hub.closed, [])
        self.assertIn('se necesitan', ' '.join(self.bot.texts()))

    def test_together_both_are_merged(self):
        self.box.needs = {20: 21, 21: 20}
        self.service.projects(NOW)
        button = next('a:' + ident for ident, o in self.state['offers'].items() if o.get('con'))
        self.accept(button)
        self.assertEqual(sorted(self.hub.merged), [20, 21])

    def test_incompatible_even_together_nothing_is_left_waiting(self):
        self.box.needs = {20: 99, 21: 98}
        self.service.projects(NOW)
        self.assertEqual(self.state['esperas'], {})

    def test_an_outdated_one_is_closed_without_a_trial_nor_an_alarm(self):
        self.fit = 'Lo que propone ya está en lo publicado.'
        self.service.projects(NOW)
        self.assertEqual((self.hub.closed, self.hub.said), ([21], {21: self.fit}))
        self.assertEqual(self.asked(), [[20]])
        self.assertNotIn('🔴', ' '.join(self.bot.texts()))


class Encaje(base.Integration):
    def fits(self, answer):
        self.service.git = lambda spec, command, **more: answer
        return self.service.fits(app.DEPLOY['tienda'], 'abc', 'def')

    def test_what_git_says(self):
        self.assertIn('ya está', self.fits('0 t1 t1\n'))
        self.assertEqual(self.fits('0 t1 t2\n'), '')
        self.assertIn('Choca', self.fits('1 t1 t2\n'))

    def test_an_old_git_that_cannot_tell_does_not_close_anything(self):
        self.assertEqual(self.fits('129 t2\n'), '')
        self.assertEqual(self.fits('fatal'), '')


if __name__ == '__main__':
    unittest.main()
