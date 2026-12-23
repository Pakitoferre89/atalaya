"""Quién decide si un fallo afecta: criterios fijos, no lo convencida que esté la IA."""
import types
import unittest
from unittest import mock

import simulador  # noqa: F401
from test_fuentes import ID, page, reader
from bot import aplicabilidad as a
from bot import fallos, fuentes

NOTE = 'Only affects OpenSSH when used with the musl libc library and without PAM, Debian built binary packages are not affected'
SITE = dict(ct=104, componente='Paquetes del CT', tipo='debian', cves={ID: 'baja'}, paquetes=['openssh-server'])
MUSL = 'libc=musl; opcion:sshd/usepam=no'


class Table:
    """Un equipo de mentira: {comprobación: lo que hay}"""

    def __init__(self, **seen):
        self.seen = {k.replace('__', ':').replace('_', '/', 1) if '__' in k else k: v for k, v in seen.items()}

    def observe(self, site, name, about):
        return self.seen.get(name)

    def compare(self, site):
        return a.by_numbers


class Condiciones(unittest.TestCase):
    def test_they_are_a_closed_list(self):
        self.assertEqual(a.conditions('libc=musl; opcion:sshd/UsePAM=No ;version:openssl=< 3.5'),
                         [('libc', '', 'musl'), ('opcion', 'sshd/usepam', 'no'), ('version', 'openssl', '<3.5')])
        for bad in ('', 'hola', 'orden:rm=si', 'libc', 'fichero:/etc/shadow=si', 'fichero:/usr/../etc/shadow=si', 'opcion:mysql/password=x', 'opcion:sshd/$(id)=x',
                    'enlaza:$(id)=x', 'instalado:a b=si', 'version:x=1; rm', 'en_uso:--help=si', 'version:x=$(id)'):
            with self.subTest(bad=bad), self.assertRaises(a.Mal):
                a.conditions(bad)

    def test_every_check_exists(self):
        for name in a.HELP:
            self.assertTrue(hasattr(a.Comprobador, 'c_' + name))

    def test_what_cannot_be_known_is_not_a_no(self):
        self.assertIsNone(a.meets('libc', 'musl', None))
        self.assertIsNone(a.by_numbers('1.2a', '<', '1.2b'))
        self.assertTrue(a.meets('version', '<1.10', '1.9'))
        self.assertFalse(a.meets('version', '<1.9', '1.10'))
        self.assertIs(a.meets('libc', 'musl', 'glibc'), False)

    def test_a_check_that_fails_is_unknown(self):
        node = types.SimpleNamespace(run=mock.Mock(side_effect=RuntimeError('caído')), host=mock.Mock(side_effect=OSError()))
        checks = a.Comprobador(types.SimpleNamespace(node=node))
        for name, about in (('opcion', 'sshd/usepam'), ('en_uso', 'x'), ('escucha', 'sshd'), ('enlaza', 'sshd'), ('modulo', 'x'), ('fichero', '/usr/bin/x')):
            self.assertIsNone(checks.observe(SITE, name, about), name)

    def test_every_order_can_be_launched(self):
        """Una llevaba un byte nulo: el sistema la rechazaba antes de empezar y parecía que «no se sabe»."""
        orders = []
        node = types.SimpleNamespace(run=lambda ct, *args, **_: orders.append(args) or 'si', host=lambda *args: orders.append(args) or 'si')
        checks = a.Comprobador(types.SimpleNamespace(node=node))
        for name in a.HELP:
            checks.observe(SITE, name, 'sshd/usepam' if name == 'opcion' else 'x')
        self.assertGreater(len(orders), 5)
        self.assertNotIn('\0', ''.join(''.join(args) for args in orders))

    def test_what_the_model_writes_is_an_argument_not_an_order(self):
        orders = []
        node = types.SimpleNamespace(run=lambda ct, *args, **_: orders.append(args) or 'si')
        checks = a.Comprobador(types.SimpleNamespace(node=node))
        for name, about in (('en_uso', 'paquetito'), ('enlaza', 'programita'), ('fichero', '/usr/bin/fichero1'), ('opcion', 'sshd/opcioncita')):
            checks.observe(SITE, name, about)
            word = about.rsplit('/', 1)[-1]
            self.assertNotIn(word, orders[-1][2])
            self.assertTrue(any(word in arg for arg in orders[-1][3:]))

    def test_a_match_block_makes_an_option_unknown(self):
        answers = iter(['usepam yes', '1'])
        checks = a.Comprobador(types.SimpleNamespace(node=types.SimpleNamespace(run=lambda *_, **__: next(answers))))
        self.assertIsNone(checks.observe(SITE, 'opcion', 'sshd/usepam'))


class Nivel(unittest.TestCase):
    def setUp(self):
        self.sources = fuentes.Fuentes(reader())
        self.sources.about(ID, ('Debian',))
        self.by = {d['quien']: ident for ident, d in self.sources.docs.items()}

    def judge(self, said='no afecta', conditions=MUSL, quote=NOTE, source='Debian', site=SITE, **seen):
        claim = dict(cve=ID, dictamen=said, condiciones=a.conditions(conditions), cita=quote, fuente=self.by.get(source, source), porque='x')
        return a.judge(claim, site, self.sources, Table(**(seen or dict(libc='glibc', opcion='yes'))))

    def test_verified_when_the_owner_says_it_and_the_machine_shows_it(self):
        row = self.judge()
        self.assertEqual(row['nivel'], 'verificado')
        self.assertEqual((row['quien'], row['fuente']), ('Debian', f'https://security-tracker.debian.org/tracker/{ID}'))
        self.assertEqual([c['cumple'] for c in row['condiciones']], [False, False])
        self.assertTrue(row['cita'] and row['consultado'] and row['huella'])

    def test_the_same_flaw_does_affect_another_machine(self):
        row = self.judge(libc='musl', opcion='no')
        self.assertEqual(row['nivel'], 'contradictorio')
        alpine = dict(SITE, tipo='alpine')
        quote = 'An example of a platform using musl libc without PAM is Alpine Linux'
        row = self.judge('afecta', MUSL, quote, 'Alpine', alpine, libc='musl', opcion='no')
        self.assertEqual(row['nivel'], 'verificado')

    def test_being_convinced_is_not_enough(self):
        for case, wanted in ((dict(quote='Debian packages are absolutely safe, trust me on this'), 'indeterminado'), (dict(quote=''), 'indeterminado'), (dict(source='F99'), 'indeterminado'),
                             (dict(source='Red Hat', quote='Red Hat products are not affected by this vulnerability'), 'probable')):
            with self.subTest(case=case):
                self.assertEqual(self.judge(**case)['nivel'], wanted)

    def test_a_condition_the_source_does_not_mention_proves_nothing(self):
        row = self.judge(conditions='escucha:sshd=red', escucha='no')
        self.assertEqual(row['nivel'], 'documentado')
        self.assertIn('no dice', row['motivo'])

    def test_not_being_loaded_right_now_proves_nothing(self):
        self.assertNotEqual(self.judge(conditions='en_uso:openssh=si', en_uso='no')['nivel'], 'verificado')

    def test_what_could_not_be_checked_lowers_it(self):
        self.assertEqual(self.judge(libc=None, opcion=None)['nivel'], 'documentado')
        self.assertEqual(self.judge(libc='glibc', opcion=None)['nivel'], 'verificado')      # basta con que falte una de las necesarias

    def test_unimportant_is_not_a_proof(self):
        row = self.judge(quote='openssh | source | (unstable) | 1:10.6p2-1 | unimportant', conditions='en_uso:openssh=si', en_uso='no')
        self.assertNotEqual(row['nivel'], 'verificado')

    def test_having_the_version_is_what_the_scanner_already_said(self):
        quote = 'sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM'
        self.assertEqual(self.judge('afecta', 'version:openssh-server=<10.6', quote, version='10.0')['nivel'], 'documentado')

    def test_affects_and_the_machine_says_no(self):
        self.assertEqual(self.judge('afecta')['nivel'], 'contradictorio')

    def test_unknown_stays_unknown(self):
        self.assertEqual(self.judge('no se sabe')['nivel'], 'indeterminado')

    def test_a_page_anyone_writes_never_verifies(self):
        url = 'https://github.com/a/b/issues/1'
        self.sources.keep(page(url, f'{ID}: this is not affected when musl libc is missing, says someone')[url], about=ID)
        ident = next(k for k, d in self.sources.docs.items() if d['url'] == url)
        for tipo in ('debian', 'node-pkg'):
            row = self.judge(quote='this is not affected when musl libc is missing', source=ident, site=dict(SITE, tipo=tipo), conditions='libc=musl')
            self.assertEqual(row['nivel'], 'probable')

    def test_the_whole_is_as_good_as_its_worst_part(self):
        rows = [dict(nivel=x) for x in ('verificado', 'documentado', 'probable')]
        self.assertEqual(a.overall(rows), 'probable')
        self.assertEqual(a.overall(rows[:1]), 'verificado')
        self.assertEqual(a.overall([]), 'indeterminado')
        self.assertEqual(a.overall([*rows, dict(nivel='contradictorio')]), 'contradictorio')


class Sitios(unittest.TestCase):
    def test_every_flaw_has_its_place(self):
        row = lambda cve, part='Paquetes del CT', state='pendiente', level='alta', package='x': dict(cve=cve, componente=part, tipo='debian', estado=state, prioridad=level, paquete=package)
        books = {104: {'1': row('CVE-1'), '2': row('CVE-1', level='critica', package='y'), '3': row('CVE-2', 'web-1'), '4': row('CVE-3', state='corregido')}, 105: {'1': row('CVE-1')}}
        with mock.patch.object(fallos, 'records', books.get):
            found = a.sites(dict(claves=[[104, '1'], [104, '2'], [104, '3'], [104, '4'], [105, '1'], [105, 'ya no está']]))
        self.assertEqual([(s['ct'], s['componente'], s['cves'], s['paquetes']) for s in found],
                         [(104, 'Paquetes del CT', {'CVE-1': 'critica'}, ['x', 'y']), (104, 'web-1', {'CVE-2': 'alta'}, ['x']), (105, 'Paquetes del CT', {'CVE-1': 'alta'}, ['x'])])


if __name__ == '__main__':
    unittest.main()
