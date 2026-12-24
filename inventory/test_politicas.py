"""La política común, el historial y la compatibilidad con lo que hubiera de antes."""
import json
import re
import time
import unittest
from pathlib import Path
from unittest import mock

from test_regresiones import DAY, FOUR, Escenario, app, box, central, root

import ajustes
import historial
import politicas
import recuperacion

NIGHT = dict(now=FOUR + 1800, at=FOUR + 1800)


class Decidir(Escenario):
    def why(self, ct=112, kind='parches', who='boton', **facts):
        no = self.bot.policy.decide(ct, kind, who, **facts)
        return no and no.code

    def test_normally_yes(self):
        self.assertIsNone(self.why())
        self.assertIsNone(self.why(who='noche'))
        self.assertIsNone(self.why(kind='app', who='programada', **NIGHT))

    def test_a_blocked_ct_says_no_to_everything_and_everyone(self):
        self.bot.policy.block(112, 'no quedó bien')
        for kind in ('parches', 'app', 'imagen', 'desplegar', 'reconstruir', 'prueba', 'alta', 'limpieza'):
            for who in ('noche', 'programada', 'boton'):
                self.assertEqual(self.why(kind=kind, who=who), 'bloqueado', (kind, who))
        self.assertIsNone(self.why(102))

    def test_an_excluded_ct_only_with_the_button(self):
        with mock.patch.dict(central.CFG, no_parchear=[112]):
            for kind in ('parches', 'app', 'imagen', 'desplegar', 'reconstruir'):
                self.assertEqual(self.why(kind=kind, who='programada', **NIGHT), 'excluido', kind)
            self.assertEqual(self.why(who='noche'), 'excluido')
            self.assertIsNone(self.why())
            self.assertIsNone(self.why(kind='alta', who='noche'))      # vigilarlo no lo cambia

    def test_what_is_scheduled_needs_its_hour_its_trial_its_notice_and_a_calm_node(self):
        def why(**facts):
            return self.why(kind='app', who='programada', **dict(NIGHT, **facts))
        self.assertEqual(why(now=FOUR), 'horario')
        self.assertEqual(why(now=FOUR + 5 * 3600), 'horario')
        self.assertEqual(why(trial=False), 'prueba')
        self.assertEqual(why(delivered=False), 'aviso')
        with mock.patch.object(ajustes, 'load5', return_value=50.0):
            self.assertEqual(why(), 'carga')
            self.assertIsNone(self.why(kind='app'))                    # con tu botón, sí

    def test_without_knowing_the_storage_nothing_is_changed(self):
        self.house.trap = lambda argv: 'falla' if argv[0] in ('pvesm', 'lvs') else None
        self.assertEqual(self.why(), 'almacen')
        self.assertIsNone(self.why(kind='limpieza'))                   # borrar snapshots libera sitio

    def test_only_the_storage_of_that_ct_matters(self):
        self.house.storage['data2'][2] = 95.0                          # metadatos del otro
        self.assertIsNone(self.why())
        self.house.storage['local-lvm'][2] = 95.0
        self.assertEqual(self.why(), 'almacen')

    def test_an_unfinished_change_stops_the_next_one(self):
        self.bot.policy.journal.begin(112, 'parches', 'noche').step('cambio')
        self.assertEqual(self.why(), 'abierta')


class Cortes(Escenario):
    def cut(self, *steps):
        """Un despliegue que se corta después de esos pasos, y el arranque siguiente."""
        policy, node = self.bot.policy, central.Node()
        op = policy.journal.begin(102, 'desplegar', 'boton')
        with politicas.grant(102):
            op.step('snapshot', snapshot='antes_app_1')
            node.snapshot(102, 'antes_app_1')
        for step in steps:
            op.step(step)
        recuperacion.recover(node, policy, self.house.sleep, self.house.now)
        return [what for what in self.changes(102) if what.startswith('rollback')], policy.blocks().get('102')

    def test_new_code_is_not_undone_alone_but_a_new_database_version_is(self):
        """Con los datos ya convertidos, la versión de antes no arranca: solo vale el snapshot."""
        self.assertEqual(self.cut('cambio'), ([], None))            # aún no había tocado nada
        self.setUp()
        back, block = self.cut('cambio', 'desplegar')               # y sin saber a qué versión volver
        self.assertEqual((back, bool(block)), ([], True))
        self.setUp()
        back, block = self.cut('cambio', 'desplegar', 'base de datos')
        self.assertEqual((len(back), block), (1, None))


class Copias(Escenario):
    def cut(self):
        self.house.trap = lambda argv: 'corte' if argv[:2] == ['pct', 'clone'] else None
        self.house.cts[112].inside['pending'] = []
        node, policy = central.Node(), self.bot.policy
        with self.assertRaises(BaseException), policy.permit(112, 'prueba') as op:
            box.Sandbox(node, central.worse, sleep=self.house.sleep, clock=self.house.time).probe(112, {}, op.step)
        self.house.trap = None
        self.house.reboot()
        self.assertEqual(self.house.cts[112].lock, 'disk')

    def test_a_copy_cut_halfway_leaves_no_clone_nor_locks(self):
        self.cut()
        recuperacion.recover(central.Node(), self.bot.policy, self.house.sleep, self.house.now)
        self.assertEqual((self.house.cts[112].lock, sorted(self.house.cts), dict(self.house.cts[112].snaps)),
                         ('', [100, 102, 110, 112, 150], {}))
        self.assertEqual(self.bot.policy.journal.open(), [])

    def failed(self):
        """La copia falla, sin que se caiga nada: la prueba se cierra, pero el equipo se queda con su candado."""
        def broken(argv):
            if argv[:2] == ['pct', 'clone']:
                self.house.cts[112].lock = 'disk'
                return 'falla'
            if argv[:2] == ['pct', 'delsnapshot'] and self.house.cts[112].lock:
                return 'falla'
        self.house.trap = broken
        node, policy = central.Node(), self.bot.policy
        with policy.permit(112, 'prueba') as op:
            trial = box.Sandbox(node, central.worse, sleep=self.house.sleep, clock=self.house.time).probe(112, {}, op.step)
            op.finish('sin probar', 'no se pudo copiar')
        self.assertTrue(trial['left'])
        self.house.trap = None
        self.assertEqual((policy.journal.open(), len(self.house.cts[112].snaps)), ([], 1))

    def test_what_a_failed_copy_left_is_removed_even_though_its_trial_is_closed(self):
        self.failed()
        self.assertTrue(recuperacion.tidy(central.Node(), self.bot.policy))
        self.assertEqual((self.house.cts[112].lock, dict(self.house.cts[112].snaps)), ('', {}))

    def test_what_it_cannot_remove_yet_is_not_forgotten(self):
        self.failed()
        self.house.copying = '3122307\n'
        self.assertFalse(recuperacion.tidy(central.Node(), self.bot.policy))
        self.assertEqual(self.house.cts[112].lock, 'disk')
        self.house.copying = ''
        self.bot.swept = False
        self.bot.recover(self.house.now)
        self.assertEqual((self.house.cts[112].lock, dict(self.house.cts[112].snaps), self.bot.swept), ('', {}, True))

    def test_another_trial_that_ends_well_does_not_make_it_forget(self):
        self.failed()
        self.bot.swept, self.bot.box = False, mock.Mock(probe=lambda *a: dict(tested=True, ok=True, minutes=1, notes=[], left=False))
        with mock.patch.object(self.bot, 'quiet', lambda: True):
            self.assertTrue(self.bot.rehearse(110, {})['ok'])
        self.assertFalse(self.bot.swept)

    def test_a_snapshot_or_a_lock_that_is_not_from_a_trial_stays(self):
        self.house.cts[112].snaps['mio'] = ({}, {})
        self.house.cts[112].lock = 'backup'
        self.assertTrue(recuperacion.tidy(central.Node(), self.bot.policy))
        self.assertEqual((self.house.cts[112].lock, list(self.house.cts[112].snaps)), ('backup', ['mio']))

    def test_while_it_is_still_copying_underneath_nothing_is_unlocked(self):
        self.cut()
        self.house.copying = '3122307\n'
        for _ in range(2):
            recuperacion.recover(central.Node(), self.bot.policy, self.house.sleep, self.house.now)
        self.assertEqual(self.house.cts[112].lock, 'disk')
        self.assertEqual(self.bot.policy.blocks(), {})
        self.house.copying = ''
        recuperacion.recover(central.Node(), self.bot.policy, self.house.sleep, self.house.now)
        self.assertEqual(self.house.cts[112].lock, '')


class Permiso(Escenario):
    def test_no_order_that_changes_a_ct_runs_without_permission(self):
        for verb in sorted(politicas.CHANGES):
            with self.assertRaises(politicas.Refused, msg=verb):
                central.Node().pct(verb, '112')
        with self.assertRaises(politicas.Refused):
            central.Node().upgrade(112, ['curl'])
        self.assertEqual(self.house.touched, [])

    def test_nobody_goes_around_the_only_way_in(self):
        """Fuera de Node.pct no hay ninguna orden de Proxmox que cambie un CT."""
        verbs = '|'.join(politicas.CHANGES)
        pieces = [path.relative_to(root).as_posix() for path in (root / 'bot').glob('*.py')]
        self.assertGreater(len(pieces), 5)
        for name in ('aprobaciones.py', 'sandbox.py', 'recuperacion.py', 'politicas.py', 'historial.py',
                     'inventory/analisis-central.py', *pieces):
            text = (root / name).read_text(encoding='utf-8')
            self.assertEqual(re.findall(rf"""['"](?:pct|qm)['"], *['"](?:{verbs})['"]""", text), [], name)

    def test_the_permission_ends_with_the_change(self):
        policy = self.bot.policy
        with policy.permit(112, 'parches') as op:
            central.Node().pct('snapshot', '112', 'antes_parches_202612230400')
            op.finish('hecho')
        with self.assertRaises(politicas.Refused):
            central.Node().pct('reboot', '112')

    def test_something_unexpected_in_the_middle_leaves_it_blocked(self):
        with self.assertRaises(ZeroDivisionError), self.bot.policy.permit(112, 'app') as op:
            op.step('cambio')
            1 / 0
        self.assertIn('112', self.bot.policy.blocks())
        self.assertEqual(historial.Journal().open(), [])

    def test_the_same_before_changing_anything_does_not_block(self):
        with self.assertRaises(ZeroDivisionError), self.bot.policy.permit(112, 'app'):
            1 / 0
        self.assertEqual(self.bot.policy.blocks(), {})


class Bloqueos(Escenario):
    def file(self):
        return historial.folder() / 'bloqueos.json'

    def test_an_unreadable_file_blocks_everything_until_it_is_reviewed(self):
        self.bot.policy.block(112, 'no quedó bien')
        self.file().write_text('{"112": {"mot', encoding='utf-8')
        self.start()
        self.patches()
        self.assertEqual(self.house.touched, [])
        self.turn()
        self.assertIn('Todos los equipos', self.text())
        self.assertTrue(self.file().with_name('bloqueos.roto.json').exists())
        self.house.press('Ya lo he revisado', 'Todos')
        self.turn()
        self.house.press('Confirmar', 'Seguro')
        self.turn()
        self.assertEqual(self.bot.policy.blocks(), {})

    def test_the_button_of_an_old_block_does_not_lift_a_new_one(self):
        self.bot.policy.block(112, 'primera vez')
        self.turn()
        self.house.press('Ya lo he revisado', 'archivos')
        self.bot.unlock('112')
        self.house.now += 60
        self.bot.policy.block(112, 'segunda vez')
        self.turn()
        self.assertEqual(self.bot.policy.blocks()['112']['motivo'], 'segunda vez')

    def test_it_is_told_once(self):
        self.bot.policy.block(112, 'no quedó bien')
        self.turn()
        self.start()
        self.turn()
        self.assertEqual(sum('bloqueado' in text for text in self.house.texts()), 1)

    def test_the_console_lifts_it_too(self):
        self.bot.policy.block(112, 'no quedó bien')
        with mock.patch.object(app, 'rules', return_value=self.bot.policy):
            with self.assertRaises(SystemExit):
                app.unblock('105')
            app.unblock('112')
        self.assertEqual(self.bot.policy.blocks(), {})
        self.assertIn('desbloqueo', '\n'.join(historial.Journal().lines(112)))


class DeAntes(Escenario):
    """Una instalación que ya funcionaba no pierde sus marcas ni aplica nada por sorpresa."""

    def test_the_old_marks_become_blocks(self):
        folder = self.folder / 'cve'
        folder.mkdir(parents=True, exist_ok=True)
        (folder / 'parches-112.json').write_text(json.dumps(dict(
            estado='REVISAR A MANO, no se pudo volver al snapshot antes_parches_202612200400: x')), encoding='utf-8')
        (folder / 'parches-100.json').write_text(json.dumps(dict(estado='Actualizado')), encoding='utf-8')
        old = self.folder / 'viejo.json'
        old.write_text(json.dumps(dict(revisar=[102])), encoding='utf-8')
        with mock.patch.object(politicas, 'LEGACY', old):
            found = self.bot.policy.blocks()
        self.assertEqual(sorted(found), ['102', '112'])
        self.assertEqual(found['112']['snapshot'], 'antes_parches_202612200400')

    def test_what_was_scheduled_without_a_known_notice_is_offered_again(self):
        self.house.registry['mysql:8'] = 'sha256:nueva'
        self.state['offers'] = {'viejo': dict(kind='imagen', target='tienda|mysql:8', text='x', made=self.house.now,
                                              confirm=False, at=FOUR + 1800, pin='sha256:nueva', message=None)}
        self.house.now = FOUR + 1860
        self.bot.run_due(self.house.now)
        self.assertEqual(self.changes(102), [])
        self.assertNotIn('viejo', self.state['offers'])

    def test_failed_ones_saved_only_by_name_are_tried_once_more(self):
        central.Node().save_patch(112, dict(estado='Deshecho: x', fallidos=['openssl']))
        self.house.cts[112].inside['pending'] = [('openssl', '1', '2')]
        self.patches()
        self.assertEqual(self.house.cts[112]['pending'], [])

    def test_a_damaged_memory_does_not_stop_the_bot(self):
        path = self.folder / 'memoria.json'
        path.write_text('{"offers": {', encoding='utf-8')
        self.assertEqual(app.read_state(path), {})
        self.assertTrue(path.with_name('estado.roto.json').exists())
        self.turn()
        self.assertIn('ha perdido su memoria', self.text())
        self.assertEqual(app.read_state(self.folder / 'no-existe.json'), {})

    def test_after_an_update_it_searches_at_once(self):
        """Con otro programa u otros ajustes puede haber algo nuevo que ofrecer: no espera seis horas."""
        state = dict(scanned=1000)
        app.renewed(state, 'v1')
        self.assertAlmostEqual(state.pop('version_desde'), time.time(), delta=5)
        self.assertEqual(state, dict(scanned=0, version='v1'))
        state.update(scanned=2000, version_desde=5)
        app.renewed(state, 'v1')
        self.assertEqual((state['scanned'], state['version_desde']), (2000, 5))
        self.assertEqual(app.version(), app.version())


class Historial(Escenario):
    def test_every_change_says_why_how_long_how_it_ended_and_how_it_was_recovered(self):
        self.house.cts[112].inside['pending'] = [('openssl', '1', '2')]
        self.house.bad[('openssl', '2')] = 'servicio'
        self.patches()
        (op,) = [o for o in historial.Journal().operations(112) if o['tipo'] == 'parches']
        self.assertEqual((op['quien'], op['resultado'], op['motivo']), ('noche', 'deshecho', '1 parche de seguridad'))
        self.assertEqual(op['versiones'], ['openssl 1 → 2'])
        self.assertIn('snapshot', op['recuperacion'])
        self.assertGreater(op['fin'], op['inicio'])
        self.assertTrue(op['snapshot'].startswith('antes_parches_'))
        line = '\n'.join(historial.Journal().lines(112))
        for word in ('parches', 'noche', 'deshecho', 'min', 'openssl 1 → 2', 'recuperación'):
            self.assertIn(word, line)

    def test_what_was_not_allowed_is_written_too(self):
        self.bot.policy.block(112, 'no quedó bien')
        self.patches()
        self.assertEqual([o['resultado'] for o in historial.Journal().operations(112)], ['impedida'])

    def test_a_line_cut_by_a_power_failure_loses_only_itself(self):
        journal = historial.Journal()
        journal.note(112, 'app', 'boton', 'hecho', 'uno')
        with open(journal.path, 'ab') as out:
            out.write(b'{"id": "medio", "ct": 1')
        journal.note(112, 'app', 'boton', 'hecho', 'dos')
        self.assertEqual([o['texto'] for o in journal.operations(112)], ['uno', 'dos'])

    def test_old_pages_are_put_aside_but_what_is_open_stays(self):
        journal = historial.Journal()
        journal.begin(112, 'app', 'boton').step('cambio')
        with mock.patch.object(historial, 'LIMIT', 1000):
            for n in range(20):
                journal.note(100, 'app', 'boton', 'hecho', f'vuelta {n} ' + 'x' * 80)
        self.assertEqual([o['ct'] for o in journal.open()], [112])
        self.assertTrue(journal.path.with_name('historial.1.jsonl').exists())
        self.assertLess(journal.path.stat().st_size, 2000)

    def test_an_end_that_could_not_be_written_is_kept_for_later(self):
        journal = historial.Journal()
        op = journal.begin(112, 'app', 'boton')
        with mock.patch.object(historial.Journal, '_append', side_effect=OSError(28, 'lleno')):
            op.finish('hecho')
        self.assertEqual(journal.open(), [])
        journal.note(100, 'app', 'boton', 'hecho')
        self.assertEqual(historial._unsaved, [])
        self.assertIn('"fin"', journal.path.read_text(encoding='utf-8'))

    def test_no_secret_gets_in_but_names_stay_readable(self):
        journal = historial.Journal()
        journal.note(112, 'app', 'boton', 'hecho', 'token=abc123 de ana@example.com en 192.168.1.30, '
                                                   'snapshot antes_parches_202612230400')
        text = journal.path.read_text(encoding='utf-8')
        for secret in ('abc123', 'ana@example.com', '192.168.1.30'):
            self.assertNotIn(secret, text)
        self.assertIn('antes_parches_202612230400', text)


class Avisos(Escenario):
    def test_a_text_telegram_does_not_like_goes_plain_and_does_not_block_the_rest(self):
        real, seen = self.house.post, []

        def picky(method, body, files=None):
            if method == 'sendMessage' and body.get('parse_mode') and '<malo' in body['text']:
                raise app.urllib.error.HTTPError('u', 400, 'Bad Request', None, None)
            seen.append(body.get('text'))
            return real(method, body)
        self.bot.post = picky
        self.bot.notify('uno <malo')
        self.bot.notify('dos')
        self.assertEqual(seen, ['uno <malo', 'dos'])
        self.assertEqual(self.bot.outbox.read(), [])

    def test_a_failing_search_does_not_leave_you_without_buttons(self):
        self.look()
        self.house.cts[110].inside['pending'] = [('curl', '1', '2')]
        self.look()
        self.house.press('Actualizar', 'Monitoring')
        with mock.patch.object(self.bot, 'scan', side_effect=TypeError('dato raro'), __name__='scan'):
            self.look()
        self.assertIn('Confirma', self.text())


class Reiniciar(Escenario):
    def busy(self, free):
        @app.contextlib.contextmanager
        def lock():
            if not free:
                raise BlockingIOError
            yield
        with mock.patch.object(app, 'now_or_never', lock), \
                mock.patch.object(app, 'rules', return_value=self.bot.policy):
            try:
                app.busy()
            except SystemExit as exc:
                return exc.code

    def test_only_a_change_in_progress_says_no(self):
        self.assertIsNone(self.busy(free=True))
        self.assertEqual(self.busy(free=False), 3)          # versión anterior: no se sabe
        self.bot.policy.journal.note(112, 'app', 'boton', 'hecho')
        self.assertIsNone(self.busy(free=False))            # solo analiza
        op = self.bot.policy.journal.begin(112, 'app', 'boton')
        self.assertEqual(self.busy(free=False), 3)
        self.assertIsNone(self.busy(free=True))             # quedó de un corte: al arrancar se resuelve
        op.finish('hecho')


class Guia(unittest.TestCase):
    def test_every_setting_is_explained(self):
        guide = (root / 'GUIA.md').read_text(encoding='utf-8')
        missing = [name for name in ajustes.DEFAULTS if f'`{name}`' not in guide]
        self.assertEqual(missing, [])


if __name__ == '__main__':
    unittest.main()
