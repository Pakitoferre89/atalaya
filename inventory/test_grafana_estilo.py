"""Estilo «Centro de control» y pestañas: qué se conserva y cómo queda repartido."""
import io
import json
import unittest
from unittest import mock

from test_grafana_elite import elite, installed


def leaves(panels):
    for panel in panels:
        if panel['type'] == 'row':
            yield from leaves(panel.get('panels', []))
        else:
            yield panel


def built():
    """Los siete paneles en formato clásico, como los deja el rediseño."""
    before = installed()
    cloudflare = elite.cloudflare_dashboard(json.loads(json.dumps(before['infra-npm'])))
    docs = {uid: elite.redesign(doc) for uid, doc in before.items()}
    docs['infra-cloudflare'] = cloudflare
    docs['infra-agentes'] = elite.agents_dashboard()
    return docs


def tabs(doc):
    return {t['spec']['title']: t['spec']['layout']['spec']['items']
            for t in doc['spec']['layout']['spec']['tabs']}


def element(doc, title):
    return next(e['spec'] for e in doc['spec']['elements'].values() if e['spec']['title'] == title)


class Tabs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old = built()
        cls.new = {uid: elite.tabbed(elite.styled(json.loads(json.dumps(doc))))
                   for uid, doc in cls.old.items()}

    def test_format_and_identity(self):
        for uid, doc in self.new.items():
            self.assertEqual(doc['apiVersion'], 'dashboard.grafana.app/v2', uid)
            self.assertEqual(doc['metadata']['name'], uid)
            self.assertEqual(doc['spec']['title'], self.old[uid]['title'])
            self.assertEqual(doc['spec']['layout']['kind'], 'TabsLayout')

    def test_applied_changes_are_marked_on_the_time_charts(self):
        for uid in ('infra-pve', 'infra-seguridad', 'infra-servicios'):
            note, = self.new[uid]['spec']['annotations']
            self.assertEqual((note['kind'], note['spec']['query']['group']), ('AnnotationQuery', 'loki'))
            self.assertIn('tipo="cambio"', note['spec']['legacyOptions']['expr'])
        self.assertEqual(self.new['infra-inicio']['spec']['annotations'], [])

    def test_no_panel_or_query_is_lost(self):
        for uid, doc in self.new.items():
            before = sorted((p['title'], tuple(t['expr'] for t in p.get('targets', [])))
                            for p in leaves(self.old[uid]['panels']))
            after = sorted(
                (e['spec']['title'], tuple(q['spec']['query']['spec']['expr']
                                           for q in e['spec']['data']['spec']['queries']))
                for e in doc['spec']['elements'].values())
            self.assertEqual(before, after, uid)

    def test_each_panel_is_in_exactly_one_tab_and_nothing_overlaps(self):
        for uid, doc in self.new.items():
            used = []
            for title, items in tabs(doc).items():
                self.assertTrue(items, f'{uid}: pestaña vacía {title}')
                cells = set()
                for item in items:
                    g = item['spec']
                    used.append(g['element']['name'])
                    own = {(x, y) for x in range(g['x'], g['x'] + g['width'])
                           for y in range(g['y'], g['y'] + g['height'])}
                    self.assertFalse(cells & own, f'{uid}/{title}')
                    cells |= own
                    self.assertLessEqual(g['x'] + g['width'], 24)
                self.assertEqual(min(i['spec']['y'] for i in items), 0, f'{uid}/{title}')
            self.assertEqual(sorted(used), sorted(doc['spec']['elements']), uid)

    def test_tabs_of_each_dashboard(self):
        expected = {
            'infra-inicio': ['Ahora', 'Detalle'],
            'infra-servicios': ['Inventario', 'Recursos', 'Docker', 'Diagnóstico'],
            'infra-pve': ['Nodo', 'Máquinas', 'Red y disco'],
            'infra-npm': ['Tráfico', 'Seguridad web', 'Tiempos y agentes', 'Conexiones', 'Incidencias'],
            'infra-seguridad': ['Resumen', 'Prioridad', 'Por equipo', 'Detalle'],
            'infra-cloudflare': ['Resumen', 'Origen', 'Detalle', 'Lo que pasa'],
            'infra-agentes': ['Hoy', 'Proyectos', 'Propuestas', 'Dependencias'],
        }
        for uid, names in expected.items():
            found = list(tabs(self.new[uid]))
            self.assertEqual(found, [n for n in names if n in found], uid)
            self.assertGreaterEqual(len(found), 2, uid)

    def test_open_rows_give_their_title_to_what_follows(self):
        self.assertEqual(list(tabs(self.new['infra-agentes'])),
                         ['Hoy', 'Proyectos', 'Propuestas', 'Dependencias'])
        self.assertEqual(list(tabs(self.new['infra-cloudflare']))[-1], 'Lo que pasa')

    def test_today_shows_what_to_do(self):
        doc = self.new['infra-agentes']
        today = [doc['spec']['elements'][i['spec']['element']['name']]['spec']['title']
                 for i in tabs(doc)['Hoy']]
        for start in ('Qué hacer primero', '¿Te afecta?'):
            self.assertTrue([t for t in today if t.startswith(start)], start)

    def test_menu_time_and_variables_survive(self):
        for uid, doc in self.new.items():
            old = self.old[uid]
            self.assertEqual([l['url'] for l in doc['spec']['links']], [l['url'] for l in old['links']])
            self.assertEqual(doc['spec']['timeSettings']['from'], old['time']['from'])
            self.assertEqual([v['spec']['name'] for v in doc['spec']['variables']],
                             [v['name'] for v in old.get('templating', {}).get('list', [])], uid)

    def test_each_variable_keeps_its_kind_and_query(self):
        kinds = {v['spec']['name']: (v['kind'], v['spec']) for v in
                 self.new['infra-cloudflare']['spec']['variables']}
        self.assertEqual(kinds['dominio'][0], 'QueryVariable')
        self.assertEqual(kinds['dominio'][1]['query']['spec']['query'],
                         'label_values(probe_success, web)')
        self.assertEqual(kinds['pais'][0], 'CustomVariable')

    def test_transformations_and_ids_travel(self):
        doc = self.new['infra-inicio']
        todo = element(doc, 'Qué atender ahora')
        self.assertEqual(todo['data']['spec']['transformations'][0]['group'], 'organize')
        self.assertEqual(doc['spec']['elements'][f"panel-{todo['id']}"]['spec']['title'],
                         'Qué atender ahora')


class Style(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = {uid: elite.styled(doc) for uid, doc in built().items()}

    def panel(self, uid, title):
        return next(p for p in leaves(self.docs[uid]['panels']) if p['title'] == title)

    def test_no_named_colors_are_left(self):
        named = {'red', 'green', 'orange', 'yellow', 'blue', 'purple', 'dark-red', 'dark-blue'}
        for uid, doc in self.docs.items():
            text = json.dumps(doc)
            for color in named:
                self.assertNotIn(f'"{color}"', text, f'{uid}: {color}')

    def test_only_the_verdict_and_the_gateways_keep_a_colored_background(self):
        solid = {p['title'] for doc in self.docs.values() for p in leaves(doc['panels'])
                 if p['type'] == 'stat' and p['options'].get('colorMode') == 'background'}
        self.assertEqual(solid, {'Estado general', 'Salidas a Internet'})

    def test_decorative_cards_are_neutral(self):
        card = self.panel('infra-cloudflare', 'Dominio más atacado')
        self.assertEqual(card['fieldConfig']['defaults']['thresholds']['steps'],
                         [{'value': None, 'color': 'text'}])

    def test_cards_with_history_get_a_day_long_sparkline(self):
        card = self.panel('infra-inicio', 'CVE críticos')
        self.assertEqual(card['options']['graphMode'], 'area')
        self.assertEqual((card['timeFrom'], card['hideTimeOverride']), ('24h', True))
        self.assertTrue(card['targets'][0]['range'])
        self.assertFalse(card['targets'][0]['instant'])

    def test_log_and_whole_range_queries_stay_instant(self):
        card = self.panel('infra-cloudflare', 'Bloqueos')
        self.assertNotEqual(card['options'].get('graphMode'), 'area')

    def test_lines_are_smooth_and_filled_and_bars_stay_bars(self):
        line = self.panel('infra-pve', 'Nodo  /  Uso de recursos')['fieldConfig']['defaults']['custom']
        self.assertEqual((line['lineInterpolation'], line['gradientMode'], line['showPoints']),
                         ('smooth', 'opacity', 'never'))
        bars = self.panel('infra-cloudflare', 'Cuándo  /  Bloqueos por hora')
        self.assertEqual(bars['fieldConfig']['defaults']['custom']['drawStyle'], 'bars')
        self.assertNotIn('lineInterpolation', bars['fieldConfig']['defaults']['custom'])

    def cells(self):
        for doc in self.docs.values():
            for panel in leaves(doc['panels']):
                if panel['type'] != 'table':
                    continue
                for o in panel['fieldConfig'].get('overrides', []):
                    for prop in o['properties']:
                        if prop['id'] == 'custom.cellOptions':
                            yield prop['value']

    def test_bars_are_flat_and_no_cell_is_painted_whole(self):
        cells = list(self.cells())
        self.assertFalse([c for c in cells if c.get('mode') == 'gradient'])
        self.assertFalse([c for c in cells if c['type'] == 'color-background'])

    def table(self, *overrides):
        doc = {'uid': 'x', 'panels': [{'type': 'table', 'title': 't', 'fieldConfig': {
            'defaults': {}, 'overrides': [
                {'matcher': {'id': 'byName', 'options': name},
                 'properties': [{'id': k, 'value': v} for k, v in props.items()]}
                for name, props in overrides]}}]}
        return elite.styled(doc)['panels'][0]['fieldConfig']

    def test_the_figures_by_equipment_are_coloured_badges(self):
        panel = self.panel('infra-seguridad', 'Por contenedor · CVE distintos')
        cells = {o['matcher']['options']: p['value']['type']
                 for o in panel['fieldConfig']['overrides'] for p in o['properties']
                 if p['id'] == 'custom.cellOptions'}
        for column in ('Críticos', 'Altos', 'Medios', 'Bajos', 'Arreglables', 'Estado'):
            self.assertEqual(cells[column], 'pill', column)
        # Grafana solo pinta etiquetas sobre texto, y solo con un modo de color declarado.
        converted = [c['targetField'] for t in panel['transformations']
                     if t['id'] == 'convertFieldType' for c in t['options']['conversions']]
        colour = {o['matcher']['options'] for o in panel['fieldConfig']['overrides']
                  for p in o['properties'] if p['id'] == 'color' and p['value']['mode'] == 'thresholds'}
        for column in ('Críticos', 'Altos', 'Medios', 'Bajos', 'Arreglables'):
            self.assertIn(column, converted)
            self.assertIn(column, colour)

    def test_state_words_become_badges_and_numbers_do_not(self):
        words = [{'type': 'value', 'options': {'0': {'text': 'Vigilar'}, '3': {'text': 'Urgente'}}}]
        zero = [{'type': 'value', 'options': {'0': {'text': 'sin cambios'}}}]
        free = [{'type': 'regex', 'options': {'pattern': '^a', 'result': {'text': '$0'}}},
                {'type': 'regex', 'options': {'pattern': '^b', 'result': {'text': '$0'}}}]
        config = self.table(
            ('Estado', {'custom.cellOptions': {'type': 'color-text'}, 'mappings': words}),
            ('Resueltos', {'custom.cellOptions': {'type': 'color-text'}, 'mappings': zero}),
            ('Resultado', {'custom.cellOptions': {'type': 'color-text'}, 'mappings': free}),
            ('Altos', {'custom.cellOptions': {'type': 'color-text'}}))
        kinds = [next(p['value']['type'] for p in o['properties'] if p['id'] == 'custom.cellOptions')
                 for o in config['overrides']]
        self.assertEqual(kinds, ['pill', 'color-text', 'color-text', 'color-text'])

    def test_numeric_states_are_read_as_text_so_the_badge_takes_its_colour(self):
        words = [{'type': 'value', 'options': {'0': {'text': 'No'}, '1': {'text': 'Sí'}}}]
        cell = ('Estado', {'custom.cellOptions': {'type': 'color-text'}, 'mappings': words})
        doc = {'uid': 'x', 'panels': [{'type': 'table', 'title': 't', 'fieldConfig': {'defaults': {}, 'overrides': [
            {'matcher': {'id': 'byName', 'options': cell[0]},
             'properties': [{'id': k, 'value': v} for k, v in cell[1].items()]}]}}]}
        steps = elite.styled(doc)['panels'][0]['transformations']
        self.assertEqual(steps[-1]['id'], 'convertFieldType')
        self.assertEqual(steps[-1]['options']['conversions'],
                         [{'targetField': 'Estado', 'destinationType': 'string'}])

    def styled_table(self, defaults, *overrides):
        doc = {'uid': 'x', 'panels': [{'type': 'table', 'title': 't', 'fieldConfig': {'defaults': defaults, 'overrides': [
            {'matcher': {'id': 'byName', 'options': name},
             'properties': [{'id': k, 'value': v} for k, v in props.items()]} for name, props in overrides]}}]}
        return elite.styled(doc)['panels'][0]

    def test_text_states_are_not_converted_because_that_wraps_them_in_quotes(self):
        words = [{'type': 'value', 'options': {'Sin señal': {'text': 'Sin señal'}, 'En línea': {'text': 'En línea'}}}]
        panel = self.styled_table({}, ('Estado', {'custom.cellOptions': {'type': 'color-text'}, 'mappings': words}))
        self.assertFalse(panel.get('transformations'))

    def test_states_translated_for_the_whole_table_are_badges_too(self):
        words = [{'type': 'value', 'options': {'0': {'text': 'No'}, '1': {'text': 'Sí'}}}]
        panel = self.styled_table({'mappings': words}, ('Inventariado', {'custom.cellOptions': {'type': 'color-text'}}),
                                  ('Cuántos', {'custom.cellOptions': {'type': 'color-text'}, 'thresholds': {}}))
        kinds = [p['value']['type'] for o in panel['fieldConfig']['overrides'] for p in o['properties']
                 if p['id'] == 'custom.cellOptions']
        self.assertEqual(kinds, ['pill', 'color-text'])
        self.assertEqual(panel['transformations'][-1]['options']['conversions'],
                         [{'targetField': 'Inventariado', 'destinationType': 'string'}])

    def test_every_table_can_be_filtered_by_any_column(self):
        config = self.table(('Barra', {'custom.filterable': False}))
        self.assertTrue(config['defaults']['custom']['filterable'])
        self.assertFalse([p for o in config['overrides'] for p in o['properties']
                          if p['id'] == 'custom.filterable' and not p['value']])
        for doc in self.docs.values():
            for panel in leaves(doc['panels']):
                if panel['type'] == 'table':
                    self.assertTrue(panel['fieldConfig']['defaults']['custom']['filterable'],
                                    panel['title'])

    def test_gauges_warn_by_colour_when_they_fill_up(self):
        for title in ('CPU del nodo', 'RAM del nodo', 'RAM reservada'):
            steps = self.panel('infra-pve', title)['fieldConfig']['defaults']['thresholds']['steps']
            self.assertGreater(len(steps), 1, title)

    def test_node_percentages_are_glowing_gauges(self):
        card = self.panel('infra-pve', 'CPU del nodo')
        self.assertEqual(card['type'], 'gauge')
        self.assertTrue(card['options']['effects']['barGlow'])
        self.assertEqual((card['fieldConfig']['defaults']['min'],
                          card['fieldConfig']['defaults']['max']), (0, 100))


class InsideTheContainer(unittest.TestCase):
    def test_the_glued_program_starts_without_its_sibling_file(self):
        # En el CT se ejecuta con «python3 -»: sin __file__ y con todo pegado.
        for action in (['--help'], ['instalar', '--help']):
            with mock.patch('sys.argv', ['-'] + action), mock.patch('sys.stdout', io.StringIO()):
                with self.assertRaises(SystemExit) as ended:
                    exec(compile(elite.program(), '<stdin>', 'exec'), {'__name__': '__main__', '__doc__': None})
            self.assertEqual(ended.exception.code, 0)


if __name__ == '__main__':
    unittest.main()
