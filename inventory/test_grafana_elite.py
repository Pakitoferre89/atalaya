import importlib.util
import json
import io
from unittest import mock
import tempfile
import re
from pathlib import Path
import unittest

root = Path(__file__).parent.parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


elite = load('elite', root / 'grafana-elite.py')
security = load('security', root / 'grafana-seguridad.py')


def installed():
    """Plantillas V7 reales; el 02 como queda tras grafana-seguridad.py."""
    def read(name):
        path = root / f'v7/root/opt/monitor-compose/dashboards/{name}.json'
        return json.loads(path.read_text(encoding='utf-8'))
    docs = {name: read(name) for name in ('inicio', 'pve', 'npm', 'servicios')}
    bottom = max(p['gridPos']['y'] + p['gridPos']['h'] for p in docs['npm']['panels'])
    for offset, (title, kind) in enumerate((('Conexiones por estado', 'timeseries'),
                                            ('Streams · registros TCP y UDP si hay tráfico', 'logs'))):
        docs['npm']['panels'].append({  # añadidos después de la plantilla V7
            'id': 900 + offset, 'type': kind, 'title': title, 'targets': [], 'options': {},
            'fieldConfig': {'defaults': {}, 'overrides': []},
            'gridPos': {'x': 0, 'y': bottom + offset * 8, 'w': 12, 'h': 8}})
    return {'infra-seguridad': security.dashboard(), 'infra-inicio': docs['inicio'], 'infra-servicios': teams(docs['servicios']),
            'infra-pve': docs['pve'], 'infra-npm': docs['npm']}


def teams(base):
    """El 02 fusionado, con los títulos vistos en el Grafana real."""
    def panel(title, x, y, w, h, kind='bargauge'):
        return {'id': 0, 'type': kind, 'title': title, 'gridPos': dict(x=x, y=y, w=w, h=h),
                'fieldConfig': {'defaults': {}, 'overrides': []}, 'options': {}, 'targets': []}

    cards = ('En línea', 'Con retraso', 'Sin señal', 'Sin primer envío', 'Servicios activos',
             'Servicios fallidos', 'Contenedores', 'Reinicios acumulados')
    panels = [panel(t, i % 4 * 6, i // 4 * 4, 6, 4, 'stat') for i, t in enumerate(cards)]
    panels.append(panel('Directorio  /  Estado y siguiente acción', 0, 8, 24, 11, 'table'))
    pairs = ('RAM utilizada', 'Disco raíz', 'Swap utilizada', 'Tiempo desde el arranque',
             'Docker · CPU por contenedor', 'Docker · RAM por contenedor')
    panels += [panel(t, i % 2 * 12, 19 + i // 2 * 7, 12, 7) for i, t in enumerate(pairs)]
    panels.append(panel('Continuidad de los informes  /  Últimas muestras', 0, 40, 24, 7))
    panels += [panel(t, i * 8, 47, 8, 7) for i, t in enumerate(
        ('Mayor retraso  /  Desde el último informe',
         'Menor continuidad  /  Informes recientes en las últimas 24 h',
         'Cambios de estado · 24 horas'))]
    for i, title in enumerate(('Servicios del sistema', 'Contenedores Docker',
                               'Publicaciones de NPM')):
        row = panel(title, 0, 54 + i, 24, 1, 'row')
        row.update(collapsed=True, panels=[panel(title, 0, 55 + i, 24, 8, 'table')])
        panels.append(row)
    return dict(base, uid='infra-servicios', panels=panels)


def every(doc):
    for p in doc['panels']:
        yield p
        yield from p.get('panels', [])


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before = installed()
        cls.after = {uid: elite.redesign(json.loads(json.dumps(doc)))
                     for uid, doc in cls.before.items()}

    def titles(self, uid, top=False):
        source = self.after[uid]['panels'] if top else every(self.after[uid])
        return [p['title'] for p in source]

    def panel(self, uid, title):
        return next(p for p in every(self.after[uid]) if p['title'] == title)


class Common(Base):
    def test_same_menu_everywhere(self):
        for uid, doc in self.after.items():
            self.assertEqual([l['url'] for l in doc['links']],
                             ['/d/' + u for u, _ in elite.MENU], uid)

    def test_nothing_overlaps_and_ids_are_unique(self):
        for uid, doc in self.after.items():
            for group in [doc['panels']] + [p.get('panels', []) for p in doc['panels']]:
                cells = set()
                for p in group:
                    g = p['gridPos']
                    own = {(x, y) for x in range(g['x'], g['x'] + g['w'])
                           for y in range(g['y'], g['y'] + g['h'])}
                    self.assertFalse(cells & own, (uid, p['title']))
                    self.assertLessEqual(g['x'] + g['w'], 24)
                    cells |= own
            ids = [p['id'] for p in every(doc)]
            self.assertEqual(len(ids), len(set(ids)), uid)

    def test_applying_twice_is_rejected(self):
        with self.assertRaises(ValueError):
            elite.redesign(json.loads(json.dumps(self.after['infra-pve'])))


def styles(panel):
    return {o['matcher']['options']: {p['id']: p['value'] for p in o['properties']}
            for o in panel['fieldConfig']['overrides']}


class Sizes(Base):
    def documents(self):
        docs = dict(self.after)
        docs['infra-cloudflare'] = elite.cloudflare_dashboard(self.before['infra-npm'])
        docs['infra-agentes'] = elite.agents_dashboard()
        return docs

    def test_no_bar_gauge_is_left_because_they_cut_the_names(self):
        for uid, doc in self.documents().items():
            self.assertEqual([p['title'] for p in every(doc) if p['type'] == 'bargauge'], [], uid)

    def test_every_ranking_is_a_table_with_the_name_and_a_bar(self):
        seen = 0
        for uid, doc in self.documents().items():
            for panel in every(doc):
                if panel['type'] != 'table' or panel['options'].get('showHeader') is not False:
                    continue
                seen += 1
                ids = [t['id'] for t in panel['transformations']]
                source = panel.get('datasource') or (panel.get('targets') or [{}])[0].get('datasource') or {}
                loki = source.get('type') == 'loki'
                value = 'Value #A' if loki else 'Value'
                self.assertEqual(ids[-1], 'sortBy', (uid, panel['title']))
                self.assertEqual(panel['transformations'][-1]['options']['sort'][0]['field'], value)
                self.assertEqual(styles(panel)[value]['custom.cellOptions']['type'], 'gauge',
                                 (uid, panel['title']))
        self.assertGreater(seen, 20)


class Security(Base):
    def cell(self, title, column):
        panel = self.panel('infra-seguridad', title)
        for override in panel['fieldConfig']['overrides']:
            if override['matcher']['options'] == column:
                return {p['id']: p['value'] for p in override['properties']}
        self.fail(f'{title}: sin estilo para {column}')

    def test_severity_and_results_are_badges(self):
        for title, column in (('Qué hacer primero · críticos y altos con corrección', 'Severidad'),
                              ('Parches automáticos', 'Resultado'),
                              ('Resultado de actualizar · máximo de 7 días frente a hoy', 'Resueltos')):
            self.assertEqual(self.cell(title, column)['custom.cellOptions']['type'], 'color-background')

    def test_changes_split_old_and_new_version(self):
        panel = self.panel('infra-seguridad', 'Qué se ha actualizado')
        expr = panel['targets'][0]['expr']
        self.assertIn('"antes"', expr)
        self.assertIn('"ahora"', expr)

    def versions(self):
        panel = {'targets': [{'expr': 'infra_aplicacion{equipo=~"$equipo"}', 'refId': 'A'}],
                 'options': {}, 'transformations': [], 'fieldConfig': {}}
        elite.versions_table(panel)
        return panel

    def test_the_version_list_has_no_internal_rows(self):
        for query in self.versions()['targets']:
            self.assertIn('nombre!~"Cambio|Parches|Sin vigilar"', query['expr'])

    def test_each_package_shows_its_risk_and_the_worst_come_first(self):
        panel = self.versions()
        self.assertEqual([q['refId'] for q in panel['targets']], ['A', 'B', 'C'])
        self.assertIn('infra_aviso', panel['targets'][1]['expr'])
        self.assertEqual(panel['options']['sortBy'][0], {'displayName': 'Críticos', 'desc': True})
        styled = {o['matcher']['options']: {p['id']: p['value'] for p in o['properties']}
                  for o in panel['fieldConfig']['overrides']}
        self.assertEqual(styled['Estado']['custom.cellOptions']['type'], 'color-background')

    def test_findings_drop_the_scanner_prefix(self):
        panel = self.panel('infra-seguridad', 'Qué hacer primero · críticos y altos con corrección')
        self.assertIn('"fuente", "$1", "fuente", "Trivy / (.*)"', panel['targets'][0]['expr'])

    def test_missing_figures_say_so(self):
        title = 'Resultado de actualizar · máximo de 7 días frente a hoy'
        self.assertEqual(self.cell(title, 'Altos hoy')['noValue'], 'sin analizar')


class Cloud(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.doc = elite.cloudflare_dashboard(cls.before['infra-npm'])
        cls.panels = list(every(cls.doc))

    def starting(self, text):
        return next(p for p in self.panels if p['title'].startswith(text))

    def test_it_is_in_the_menu_with_its_own_uid(self):
        self.assertEqual(self.doc['uid'], 'infra-cloudflare')
        self.assertIn('infra-cloudflare', [uid for uid, _ in elite.MENU])
        self.assertEqual([l['url'] for l in self.doc['links']], ['/d/' + u for u, _ in elite.MENU])
        self.assertIn('elite', self.doc['tags'])

    def test_the_header_has_six_useful_figures(self):
        header = [p for p in self.doc['panels'] if p['gridPos']['y'] == 0]
        self.assertEqual([p['title'] for p in header],
                         ['Bloqueos', 'Última hora', 'IP distintas', 'Países',
                          'Dominios atacados', 'Recogida de Cloudflare'])
        self.assertEqual(sum(p['gridPos']['w'] for p in header), 24)
        collecting = header[-1]['fieldConfig']['defaults']['mappings']
        self.assertIn('Sin recogida', json.dumps(collecting, ensure_ascii=False))

    def test_when_what_and_who(self):
        for title, label in (('Dominios  /', 'web'), ('Rutas  /', 'ruta'), ('IP  /', 'ip'),
                             ('Navegadores  /', 'navegador'), ('Motivos  /', 'fuente')):
            panel = self.starting(title)
            self.assertIn(f'sum by ({label})', panel['targets'][0]['expr'])
            self.assertIn(label, styles(panel))
        self.assertIn('label_format navegador', self.starting('Navegadores')['targets'][0]['expr'])
        self.assertIn('Regla propia',
                      json.dumps(styles(self.starting('Motivos'))['fuente'], ensure_ascii=False))
        self.assertEqual(self.starting('Cuándo')['fieldConfig']['defaults']['custom']['drawStyle'],
                         'bars')
        self.assertEqual(self.starting('Desde dónde')['type'], 'geomap')

    def test_empty_cells_are_a_dash_and_the_browser_is_summarised(self):
        table = self.starting('Detalle')
        self.assertEqual(table['fieldConfig']['defaults']['noValue'], '—')
        texts = [m['options']['result']['text']
                 for m in styles(table)['Navegador']['mappings']]
        self.assertIn('Chrome · Windows', texts)
        self.assertLess(sum(v.get('custom.minWidth', 0) for v in styles(table).values()), 1500)

    def test_traffic_through_cloudflare_has_its_own_section(self):
        for title in ('Visitas por Cloudflare', 'Parte del tráfico', 'Visitantes por país'):
            expr = self.starting(title)['targets'][0]['expr']
            self.assertIn('job="npm"', expr, title)
            self.assertNotIn('$sonda', expr, title)
            self.assertGreater(self.starting(title)['gridPos']['y'],
                               self.starting('Detalle')['gridPos']['y'], title)
        diagnosis = next(p for p in self.doc['panels'] if p['type'] == 'row'
                         and p['title'].startswith('Diagnóstico'))
        self.assertTrue(diagnosis['collapsed'])

    def test_the_detail_table_shows_ip_path_and_country_name(self):
        table = self.starting('Detalle')
        names = table['transformations'][-1]['options']['renameByName']
        for field, shown in (('ip', 'IP'), ('ruta', 'Ruta'), ('metodo', 'Método'),
                             ('agente', 'Navegador'), ('pais', 'País')):
            self.assertEqual(names[field], shown)
        styled = {o['matcher']['options']: {p['id']: p['value'] for p in o['properties']}
                  for o in table['fieldConfig']['overrides']}
        self.assertEqual(styled['País']['mappings'][0]['options']['NL']['text'], 'Países Bajos')
        self.assertIn('browserleaks.com/ip/${__value.raw}', styled['IP']['links'][0]['url'])

    def test_domain_and_country_filters_reach_every_blocked_event_query(self):
        self.assertEqual([v['name'] for v in self.doc['templating']['list']], ['dominio', 'pais'])
        for panel in self.panels:
            for query in panel['targets']:
                if 'infra_waf' in query['expr']:
                    self.assertIn('${dominio:raw}', query['expr'], panel['title'])
                    self.assertIn('${pais:raw}', query['expr'], panel['title'])

    def test_nothing_overlaps(self):
        cells = set()
        for panel in self.panels:
            box = panel['gridPos']
            for cell in ((x, y) for x in range(box['x'], box['x'] + box['w'])
                         for y in range(box['y'], box['y'] + box['h'])):
                self.assertNotIn(cell, cells, panel['title'])
                cells.add(cell)


class Agents(Base):
    def setUp(self):
        super().setUp()
        self.doc = elite.agents_dashboard()
        self.panels = list(every(self.doc))

    def test_it_is_in_the_menu(self):
        self.assertEqual(self.doc['uid'], 'infra-agentes')
        self.assertIn('infra-agentes', [uid for uid, _ in elite.MENU])

    def test_every_figure_comes_from_the_agent_log(self):
        for panel in self.panels:
            if panel['title'] == 'Fuera de tu código':    # las imágenes no las revisa el agente
                continue
            for query in panel.get('targets', []):
                self.assertIn('job="infra_agente"', query['expr'], panel['title'])

    def test_it_says_what_the_agents_do_not_cover(self):
        found = [p for p in self.panels if p['title'] == 'Fuera de tu código']
        self.assertEqual(len(found), 1)
        legends = [t['legendFormat'] for t in found[0]['targets']]
        self.assertIn('Sin corrección publicada', legends)
        self.assertIn('Imagen de terceros', legends)
        self.assertIn('/d/infra-seguridad', json.dumps(found[0]))
        spots = [(p['gridPos']['y'], p['gridPos']['y'] + p['gridPos']['h'])
                 for p in self.doc['panels']]
        mine = found[0]['gridPos']
        for panel in self.doc['panels']:
            if panel is not found[0] and panel['type'] != 'row':
                top, bottom = panel['gridPos']['y'], panel['gridPos']['y'] + panel['gridPos']['h']
                self.assertFalse(top < mine['y'] + mine['h'] and mine['y'] < bottom, panel['title'])

    def test_a_silent_agent_is_not_shown_as_all_well(self):
        first = self.panels[0]
        self.assertIn('Último repaso', first['title'])
        texts = str(first['fieldConfig']['defaults']['mappings'])
        self.assertIn('Sin repaso', texts)

    def panel_named(self, start):
        return next(p for p in self.panels if p['title'].startswith(start))

    def test_tables_show_only_the_last_review(self):
        for panel in self.panels:
            if panel['type'] in ('table', 'piechart'):
                for query in panel['targets']:
                    if 'last_over_time' not in query['expr']:
                        self.assertRegex(query['expr'], r'== on\((repo|agente)?\) group_left\(\)',
                                         panel['title'])

    def test_empty_cells_are_a_dash_and_not_a_sentence(self):
        for panel in self.panels:
            if panel['type'] == 'table':
                self.assertEqual(panel['fieldConfig']['defaults']['noValue'], '—', panel['title'])

    def test_the_worst_is_listed_first_and_says_what_to_do(self):
        panel = self.panel_named('Qué hacer primero')
        self.assertIn('orden=', panel['targets'][0]['expr'])
        order = [t['id'] for t in panel['transformations']]
        self.assertLess(order.index('sortBy'), order.index('organize'))
        # La columna que ordena no se enseña.
        self.assertTrue(panel['transformations'][order.index('organize')]['options']['excludeByName']['orden'])
        texts = str(panel['fieldConfig']['overrides'])
        self.assertIn('Actualizar', texts)
        self.assertIn('Revisar antes', texts)

    def test_cards_are_coloured_blocks(self):
        for panel in self.panels:
            if panel['type'] == 'stat':
                self.assertIn(panel['options']['colorMode'], ('background', 'background_solid'),
                              panel['title'])

    def test_no_problem_is_painted_green(self):
        for title in ('Sin terminar', 'Críticas', 'Altas', 'Agentes con fallos'):
            panel = next(p for p in self.panels if p['title'] == title)
            first = panel['fieldConfig']['defaults']['thresholds']['steps'][0]
            self.assertEqual(first['color'], 'green', title)

    def test_the_serious_figures_carry_their_history(self):
        for title in ('Críticas', 'Altas'):
            panel = next(p for p in self.panels if p['title'] == title)
            self.assertEqual((panel['options']['graphMode'], panel['timeFrom']), ('area', '14d'))
            self.assertFalse(panel['targets'][0]['instant'])

    def test_each_slice_of_the_ring_has_its_name_and_colour(self):
        ring = self.panel_named('Gravedad')
        refs = [q['refId'] for q in ring['targets']]
        self.assertEqual(refs, [o['matcher']['options'] for o in ring['fieldConfig']['overrides']])
        self.assertTrue(all(o['matcher']['id'] == 'byFrameRefID'
                            for o in ring['fieldConfig']['overrides']))

    def test_the_projects_are_compared_by_severity(self):
        panel = self.panel_named('Fallos por proyecto')
        self.assertEqual((panel['type'], len(panel['targets'])), ('barchart', 4))
        self.assertEqual(panel['options']['stacking'], 'normal')

    def test_it_says_how_much_is_fixed_by_just_updating(self):
        panel = self.panel_named('Se arreglan solas')
        self.assertEqual(panel['type'], 'gauge')
        self.assertIn('sin salto mayor', panel['targets'][0]['expr'])

    def test_the_proposals_are_counted_by_stage(self):
        for title, step in (('Abiertas', 1), ('Integradas', 2), ('Desplegadas', 3),
                            ('Descartadas', 4)):
            panel = next(p for p in self.panels if p['title'] == title)
            self.assertIn(f'== {step})', panel['targets'][0]['expr'])

    def test_the_board_is_split_into_named_blocks(self):
        headers = [p['title'] for p in self.panels
                   if p['type'] == 'row' and not p['collapsed']]
        self.assertEqual(headers, ['Proyectos', 'Cambios propuestos', 'Evolución y agentes', 'Detalle',
                                   'Imágenes y sistemas'])

    def test_a_project_without_subfolder_has_no_trailing_slash(self):
        expr = self.panel_named('No revisado')['targets'][0]['expr']
        self.assertNotIn('%s/%s', expr)      # ya no se pegan repositorio y carpeta

    def test_the_project_table_fits_without_scrolling(self):
        panel = self.panel_named('Estado por proyecto')
        widths = [p['value'] for o in panel['fieldConfig']['overrides'] for p in o['properties']
                  if p['id'] == 'custom.minWidth']
        self.assertEqual(len(widths), 5)
        self.assertLessEqual(sum(widths), 700)

    def test_card_titles_are_short_enough_to_be_read_whole(self):
        for panel in self.panels:
            if panel['type'] == 'stat':
                self.assertLessEqual(len(panel['title']), 20, panel['title'])

    def test_it_shows_what_was_proposed_and_why_not(self):
        panel = self.panel_named('Propuestas')
        self.assertIn('tipo="propuesta"', panel['targets'][0]['expr'])
        texts = str(panel['fieldConfig']['overrides'])
        for text in ('PR abierto', 'No se pudo', 'Esperándote'):
            self.assertIn(text, texts)

    def test_the_parts_of_a_project_are_one_row(self):
        for query in self.panel_named('Estado por proyecto')['targets']:
            self.assertTrue(query['expr'].startswith('sum by (proyecto) ('), query['expr'])

    def test_the_project_and_its_part_go_in_separate_columns(self):
        for start in ('Qué hacer primero', 'No revisado'):
            names = self.panel_named(start)['transformations'][-1]['options']['renameByName']
            self.assertEqual((names['proyecto'], names['parte']), ('Proyecto', 'Parte'), start)

    def test_each_repository_shows_its_own_last_result(self):
        query = self.panel_named('Propuestas del agente')['targets'][0]['expr']
        self.assertIn('== on(repo) group_left() max by (repo) (', query)
        self.assertIn('Desplegado', json.dumps(self.panel_named('Propuestas del agente')))

    def test_the_tables_show_several_rows_without_scrolling(self):
        for start, height in (('Sin terminar  /  ', 8), ('Ciclo de cada', 10), ('Propuestas del', 9),
                              ('Salud de los agentes', 7)):
            self.assertGreaterEqual(self.panel_named(start)['gridPos']['h'], height, start)

    def test_there_is_a_table_that_says_whether_a_flaw_affects_you(self):
        panel = self.panel_named('¿Te afecta?')
        self.assertIn('tipo="afecta"', panel['targets'][0]['expr'])
        self.assertIn('donde', panel['targets'][0]['expr'])

    def test_what_waits_can_also_be_approved_in_telegram(self):
        with mock.patch.object(elite, 'BOT', 'mi_bot'):
            panel = elite.waiting_for_you()
        self.assertIn('https://t.me/mi_bot', json.dumps(panel['fieldConfig']))
        self.assertEqual(panel['transformations'][-1]['options']['renameByName']['telegram'],
                         'Telegram')
        self.assertIn('telegram=`Abrir el bot`', panel['targets'][0]['expr'])

    def test_without_a_bot_there_is_no_empty_telegram_column(self):
        self.assertNotIn('t.me', json.dumps(elite.waiting_for_you()))

    def test_the_bot_name_is_asked_to_telegram_and_failures_are_silent(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / 'bot.json'
            self.assertEqual(elite.bot_name(config), '')
            config.write_text('{"token": "1:abc"}', encoding='utf-8')
            answer = io.BytesIO(b'{"result": {"username": "mi_bot"}}')
            with mock.patch('urllib.request.urlopen', return_value=answer):
                self.assertEqual(elite.bot_name(config), 'mi_bot')
            with mock.patch('urllib.request.urlopen', side_effect=OSError):
                self.assertEqual(elite.bot_name(config), '')

    def test_github_links_are_short_text_and_still_go_to_the_address(self):
        for start in ('Sin terminar  /  ', 'Ciclo de cada', 'Propuestas del'):
            config = json.dumps(self.panel_named(start)['fieldConfig'])
            self.assertIn('Ver en GitHub', config, start)
            self.assertIn('${__value.raw}', config, start)

    def test_the_table_says_which_package_to_move_to(self):
        config = json.dumps(self.panel_named('Qué hacer primero')['fieldConfig'],
                            ensure_ascii=False)
        self.assertIn('Cambiar a pypdf', config)
        self.assertIn('Sin versión corregida', config)

    def test_what_waits_for_you_comes_first(self):
        tables = [p for p in self.panels if p['type'] == 'table']
        self.assertTrue(tables[0]['title'].startswith('Sin terminar'))
        for part, query in zip(('abierta', 'sin_desplegar'), tables[0]['targets']):
            self.assertIn('unwrap ' + part, query['expr'])
            self.assertTrue(query['expr'].endswith('> 0'), query['expr'])
        self.assertIn('Sin terminar', [p['title'] for p in self.panels if p['type'] == 'stat'])

    def test_each_proposal_shows_where_it_is(self):
        panel = self.panel_named('Ciclo de cada propuesta')
        for part in ('Abierta', 'Integrada', 'Desplegada', 'Descartada'):
            self.assertIn(part, json.dumps(panel))
        self.assertIn('[14d]', panel['targets'][0]['expr'])

    def test_the_trend_covers_what_the_log_keeps(self):
        for start in ('Evolución  /  Críticas', 'Evolución  /  Pendientes'):
            panel = self.panel_named(start)
            self.assertEqual((panel['type'], panel['timeFrom']), ('timeseries', '14d'))
            self.assertFalse(panel['targets'][0]['instant'])
            self.assertEqual(panel['interval'], '1h')       # con paso de un día, hoy no se vería

    def test_the_change_against_last_week_is_shown(self):
        self.assertIn('offset 7d', str(self.panel_named('Estado por proyecto')['targets']))

    def test_the_health_of_the_agents_is_shown(self):
        queries = str(self.panel_named('Salud de los agentes')['targets'])
        for field in ('hora', 'duracion', 'llamadas_ia', 'fallos', 'motivo'):
            self.assertIn(field, queries)

    def test_no_column_keeps_grafanas_internal_name(self):
        waiting = self.panel_named('Sin terminar  /  ')['transformations'][-1]['options']
        self.assertEqual(waiting['renameByName'].get('Value #B'), 'Commits')
        health = self.panel_named('Salud de los agentes')
        options = health['transformations'][-1]['options']
        self.assertEqual(options['renameByName'].get('Value #A'), 'Última ejecución')
        self.assertTrue(health['targets'][0]['expr'].endswith('* 1000'))

    def test_each_repository_card_is_named_after_its_repository(self):
        panel = self.panel_named('Críticas por repo')
        self.assertEqual([t['id'] for t in panel['transformations']], ['labelsToFields', 'merge'])
        self.assertIn('__data.fields.proyecto', panel['fieldConfig']['defaults']['displayName'])

    def test_the_full_list_is_folded(self):
        row = self.panel_named('Todas las dependencias')
        self.assertEqual((row['type'], row['collapsed']), ('row', True))

    def test_it_says_what_was_not_done_and_why(self):
        missed = next(p for p in self.panels if p['title'].startswith('No revisado'))
        self.assertIn('estado="fallo"', missed['targets'][0]['expr'])

    def test_nothing_overlaps(self):
        cells = set()
        for panel in self.panels:
            box = panel['gridPos']
            for cell in ((x, y) for x in range(box['x'], box['x'] + box['w'])
                         for y in range(box['y'], box['y'] + box['h'])):
                self.assertNotIn(cell, cells, panel['title'])
                cells.add(cell)


class Install(Base):
    def test_install_creates_the_seventh_panel_and_revert_removes_it(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            (base / 'dashboards').mkdir()
            for uid, doc in self.before.items():
                name = 'seguridad' if uid == 'infra-seguridad' else uid
                (base / 'dashboards' / f'{name}.json').write_text(json.dumps(doc), encoding='utf-8')
            original = (base / 'dashboards/infra-npm.json').read_text(encoding='utf-8')
            (base / 'runtime/collector/keys').mkdir(parents=True)
            (base / 'runtime/collector/keys/npm.key').write_text('x')
            (base / 'runtime/collector/guard.json').write_text('{"cf": {}, "cf": {"zones": []}}')
            with mock.patch.object(elite, 'BASE', base), mock.patch.object(elite, 'restart'), \
                    mock.patch('builtins.print'):
                elite.install()
                created = json.loads((base / 'dashboards/cloudflare.json').read_text(encoding='utf-8'))
                self.assertEqual(created['metadata']['name'], 'infra-cloudflare')
                self.assertTrue(any(e['spec']['vizConfig']['group'] == 'geomap'
                                    for e in created['spec']['elements'].values()))
                with self.assertRaises(SystemExit):     # no se rediseña dos veces
                    elite.install()
                self.assertTrue((base / 'dashboards/agentes.json').exists())
                pages = {}
                for path in (base / 'dashboards').glob('*.json'):
                    doc = json.loads(path.read_text(encoding='utf-8'))
                    pages[doc['metadata']['name']] = doc
                desktop = {name for name in pages if not name.startswith('infra-movil')}
                self.assertEqual({name for name in pages if name.startswith('infra-movil')},
                                 {name.replace('infra-inicio', 'infra').replace('infra', 'infra-movil', 1) for name in desktop})
                self.assertEqual(len(desktop), 7)
                titles = lambda doc: [t['spec']['title'] for t in doc['spec']['layout']['spec']['tabs']]
                for name in desktop:                    # ninguna subpestaña del PC se queda sin la suya
                    mobile = pages[name.replace('infra-inicio', 'infra').replace('infra', 'infra-movil', 1)]
                    self.assertEqual(titles(mobile), titles(pages[name]))
                    # una variable sin rellenar daría siempre cero: lleva las mismas que el PC
                    names = lambda doc: [v['spec']['name'] for v in doc['spec']['variables']]
                    self.assertEqual(names(mobile), names(pages[name]))
                elite.revert()
            self.assertFalse((base / 'dashboards/agentes.json').exists())
            self.assertFalse(list((base / 'dashboards').glob('movil*.json')))
            self.assertFalse((base / 'dashboards/cloudflare.json').exists())
            self.assertEqual((base / 'dashboards/infra-npm.json').read_text(encoding='utf-8'), original)


class Seen(Base):
    """Lo que se vio al dibujarlo en Grafana."""

    def setUp(self):
        super().setUp()
        self.cloud = elite.cloudflare_dashboard(self.before['infra-npm'])

    def starting(self, doc, title):
        return next(p for p in every(doc) if p['title'].startswith(title))

    def test_the_visitor_map_shows_europe_although_it_is_wide(self):
        view = self.starting(self.cloud, 'Visitantes por país')['options']['view']
        self.assertEqual(view['id'], 'coords')
        self.assertGreater(view['lat'], 25)

    def test_the_timeline_legend_is_in_spanish(self):
        names = styles(self.starting(self.cloud, 'Cuándo'))
        self.assertEqual(names['block']['displayName'], 'Bloqueado')

    def test_the_domain_column_does_not_push_the_table_sideways(self):
        self.assertEqual(styles(self.starting(self.cloud, 'Detalle'))['Dominio']['custom.width'], 260)

    def test_eight_row_rankings_fit_without_scrolling(self):
        for title in ('Dominios  /', 'Rutas  /', 'IP  /'):
            self.assertGreaterEqual(self.starting(self.cloud, title)['gridPos']['h'], 10)
        for title in ('Mayor latencia por web', 'RAM utilizada', 'Disco raíz'):
            self.assertGreaterEqual(self.panel('infra-inicio', title)['gridPos']['h'], 8)


class PerMachine(unittest.TestCase):
    def doc(self):
        def bar(title, x, y, h):
            return {'type': 'bargauge', 'title': title, 'gridPos': {'x': x, 'y': y, 'w': 12, 'h': h},
                    'targets': [{'expr': 'up', 'legendFormat': '{{maquina}}'}]}
        below = {'type': 'table', 'title': 'Debajo', 'gridPos': {'x': 0, 'y': 7, 'w': 24, 'h': 8}}
        return {'uid': 'infra-servicios', 'panels': [bar('Uno', 0, 0, 7), bar('Dos', 12, 0, 7), below]}

    def test_long_rankings_grow_to_their_number_of_rows(self):
        doc = self.doc()
        doc['panels'][0]['targets'] = [{'expr': 'topk(12, up)', 'legendFormat': '{{destino}}'}]
        elite.tune(doc)
        one, two, below = doc['panels']
        self.assertEqual(one['gridPos']['h'], 14)
        self.assertEqual(two['gridPos']['h'], 14)   # la fila queda pareja
        self.assertEqual(below['gridPos']['y'], 14)

    def test_container_names_get_room(self):
        panel = self.doc()['panels'][0]
        panel['targets'][0]['legendFormat'] = '{{destino}}'
        elite.ranking(panel)
        self.assertEqual(styles(panel)['Metric']['custom.width'], 420)

    def test_the_wider_column_does_not_push_others_out(self):
        table = {'type': 'table', 'title': 'Por contenedor · CVE', 'fieldConfig': {'overrides': []},
                 'gridPos': {'x': 0, 'y': 0, 'w': 24, 'h': 19}}
        elite.tune({'uid': 'infra-seguridad', 'panels': [table]})
        self.assertEqual(styles(table)['Contenedor o sistema'], {'custom.width': 300})

    def test_eight_machines_fit_and_nothing_overlaps(self):
        doc = self.doc()
        elite.tune(doc)
        one, two, below = doc['panels']
        self.assertEqual((one['gridPos']['h'], two['gridPos']['h']), (10, 10))
        self.assertEqual(below['gridPos']['y'], 10)

    def test_counts_have_no_decimals(self):
        panel = self.doc()['panels'][0]
        elite.ranking(panel)
        self.assertEqual(styles(panel)['Value']['decimals'], 0)


class Highlights(Base):
    """Segunda fila de tarjetas del 07."""

    TITLES = ('País que más ataca', 'IP más insistente', 'Dominio más atacado',
              'Ruta más buscada', 'Buscando secretos', 'Frente al día anterior')

    def setUp(self):
        super().setUp()
        doc = elite.cloudflare_dashboard(self.before['infra-npm'])
        self.cards = {p['title']: p for p in doc['panels'] if p['title'] in self.TITLES}
        self.doc = doc

    def test_six_cards_sit_under_the_figures(self):
        self.assertEqual(list(self.cards), list(self.TITLES))
        self.assertEqual({c['gridPos']['y'] for c in self.cards.values()}, {4})
        self.assertEqual(sum(c['gridPos']['w'] for c in self.cards.values()), 24)

    def test_the_leaders_show_name_and_count(self):
        for title, label in (('País que más ataca', 'pais'), ('IP más insistente', 'ip'),
                             ('Dominio más atacado', 'web'), ('Ruta más buscada', 'ruta')):
            card = self.cards[title]
            self.assertIn(f'topk(1,sum by ({label})', card['targets'][0]['expr'])
            # Sin esto Grafana escribe «Value #A» en lugar del nombre.
            self.assertEqual(card['fieldConfig']['defaults']['displayName'],
                             '${__data.fields.%s}' % label)
            self.assertTrue(card['options']['reduceOptions']['values'])
            self.assertEqual([t['id'] for t in card['transformations']], ['labelsToFields', 'merge'])
            self.assertEqual(card['options']['textMode'], 'value_and_name')

    def test_the_country_is_written_in_full_and_attributed(self):
        card = self.cards['País que más ataca']
        self.assertIn('{{ else if eq .pais "PL" }}Polonia', card['targets'][0]['expr'])
        self.assertIn('según DB-IP', card['description'])

    def test_secret_hunting_counts_sensitive_paths(self):
        expr = self.cards['Buscando secretos']['targets'][0]['expr']
        pattern = re.compile(expr.split('ruta=~`')[1].split('`')[0])
        for path in ('/.env', '/api/.env', '/.git/config', '/wp-login.php', '/phpmyadmin/'):
            self.assertTrue(pattern.fullmatch(path), path)
        for path in ('/', '/todos', '/manifest.webmanifest'):
            self.assertIsNone(pattern.fullmatch(path), path)

    def test_without_an_earlier_day_it_says_so(self):
        card = self.cards['Frente al día anterior']
        self.assertIn('offset 24h', card['targets'][0]['expr'])
        self.assertEqual(card['fieldConfig']['defaults']['noValue'], 'sin datos de ayer')


class ContainerClick(Base):
    def test_a_container_name_opens_its_notices(self):
        doc = self.after['infra-seguridad']
        notices = next(p for p in every(doc) if p['title'].startswith('Todos los avisos'))
        for title, level in (('Críticos por contenedor', 'critica'), ('Altos por contenedor', 'alta')):
            panel = self.panel('infra-seguridad', title)
            self.assertIn('sum by(destino,equipo,objetivo)', panel['targets'][0]['expr'])
            self.assertEqual(panel['targets'][0]['format'], 'table')
            self.assertNotIn('seriesToRows', [t['id'] for t in panel['transformations']])
            link = styles(panel)['destino']['links'][0]['url']
            for part in (f'viewPanel={notices["id"]}', 'var-equipo=${__data.fields.equipo}',
                         'var-objetivo=${__data.fields.objetivo:percentencode}',
                         f'var-severidad={level}', 'var-correccion=.*'):
                self.assertIn(part, link)
            for hidden in ('equipo', 'objetivo'):
                self.assertTrue(styles(panel)[hidden]['custom.hidden'])


class PriorityClick(Base):
    def test_the_cards_still_open_the_detail_after_the_ids_are_renumbered(self):
        doc = self.after['infra-seguridad']
        detail = next(p for p in every(doc) if p['title'].startswith('Detalle de qué importa primero'))
        cards = next(p for p in every(doc) if p['title'] == 'Qué importa primero')
        urls = [prop['value'][0]['url'] for o in cards['fieldConfig']['overrides']
                for prop in o['properties'] if prop['id'] == 'links']
        self.assertEqual(len(urls), 3)
        for url in urls:
            self.assertIn(f'viewPanel={detail["id"]}&', url)


    def test_the_link_follows_the_table_whatever_its_number(self):
        doc = {'panels': [
            {'id': 1, 'type': 'stat', 'title': 'Qué importa primero', 'gridPos': {},
             'fieldConfig': {'overrides': [{'properties': [{'id': 'links', 'value': [
                 {'url': '/d/infra-seguridad?viewPanel=7&var-tipo=explotado&x'}]}]}]}},
            {'id': 42, 'type': 'table', 'title': 'Detalle de qué importa primero · x', 'gridPos': {}}]}
        elite.link_detail(doc)
        self.assertIn('viewPanel=42&var-tipo=explotado', json.dumps(doc))


class LetThrough(Base):
    """Lo que Cloudflare no bloquea y llega a las webs."""

    def setUp(self):
        super().setUp()
        self.doc = elite.cloudflare_dashboard(self.before['infra-npm'])

    def one(self, title):
        return next(p for p in every(self.doc) if p['title'].startswith(title))

    def test_four_cards_say_what_got_in(self):
        for title in ('Sondeos que han pasado', 'Sondeos que respondieron', 'Rechazadas por tus webs',
                      'IP que han sondeado'):
            expr = self.one(title)['targets'][0]['expr']
            self.assertIn('job="npm"', expr, title)
            self.assertIn('cf="1"', expr, title)
            self.assertIn('192', expr, title)     # sin las comprobaciones de Monitoring
        self.assertIn('estado=~"2.."', self.one('Sondeos que respondieron')['targets'][0]['expr'])
        self.assertIn('ruta=~`', self.one('IP que han sondeado')['targets'][0]['expr'])

    def test_rankings_and_detail_of_what_got_in(self):
        for title, label in (('Rutas rechazadas o sondeadas', 'ruta'), ('IP con más rechazos', 'ip')):
            panel = self.one(title)
            self.assertEqual(panel['type'], 'table')
            self.assertIn(label, styles(panel))
        table = self.one('Rechazos y sondeos que han pasado')
        expr = table['targets'][0]['expr']
        self.assertIn('401|403|404|429', expr)
        self.assertIn(' or ', expr)
        self.assertIn('cf="1"', expr)
        self.assertIn('browserleaks', json.dumps(styles(table)['IP']))
        # Los registros de NPM no traen «fecha»: la hora es la de la propia línea.
        organized = table['transformations'][-1]['options']
        self.assertEqual(organized['renameByName']['Time'], 'Hora')
        self.assertTrue(organized['includeByName']['Time'])
        self.assertNotIn('Time', organized['excludeByName'])
        self.assertNotIn('convertFieldType', [t['id'] for t in table['transformations']])
        self.assertFalse(table['transformations'][0]['options']['replace'])


class AfterInstall(Base):
    """Lo que se vio con datos reales."""

    def setUp(self):
        super().setUp()
        self.doc = elite.cloudflare_dashboard(self.before['infra-npm'])

    def one(self, title):
        return next(p for p in every(self.doc) if p['title'].startswith(title))

    def test_the_internal_cloudflare_country_is_not_a_column(self):
        organized = self.one('Detalle')['transformations'][-1]['options']
        self.assertTrue(organized['excludeByName']['pais_cf'])

    def test_eight_browsers_fit_and_the_map_keeps_level(self):
        browsers, origin = self.one('Navegadores'), self.one('Desde dónde')
        self.assertGreaterEqual(browsers['gridPos']['h'], 10)
        self.assertEqual(origin['gridPos']['y'] + origin['gridPos']['h'],
                         browsers['gridPos']['y'] + browsers['gridPos']['h'])
    def test_a_long_ipv6_address_is_not_cut(self):
        for title in ('Detalle', 'Rechazos y sondeos que han pasado'):
            self.assertGreaterEqual(styles(self.one(title))['IP']['custom.minWidth'], 270, title)

    def test_short_columns_are_fixed_so_the_detail_fits(self):
        columns = styles(self.one('Detalle'))
        for name in ('Hora', 'Acción', 'IP', 'País', 'Dominio', 'Método', 'Motivo', 'Ray ID'):
            self.assertIn('custom.width', columns[name], name)
        used = sum(v.get('custom.width', v.get('custom.minWidth', 0)) for v in columns.values())
        self.assertLessEqual(used, 1650)


class TrafficPanel(Base):
    def test_nothing_about_cloudflare_blocks_is_left_here(self):
        doc = self.after['infra-npm']
        self.assertEqual(doc['title'], '05 · NPM | Tráfico y seguridad web')
        titles = [p['title'] for p in every(doc)]
        self.assertEqual([t for t in titles if 'Cloudflare' in t], [])
        self.assertNotIn('Más contadores', titles)
        self.assertEqual([p['title'] for p in doc['panels'] if p['gridPos']['y'] == 0],
                         ['Peticiones', 'IP únicas', 'Respuestas 4xx', 'Respuestas 5xx',
                          'Activas ahora', 'Conexiones · global'])

    def test_monitoring_itself_does_not_count_as_a_visit(self):
        probes = next(v for v in self.after['infra-npm']['templating']['list']
                      if v['name'] == 'sonda')
        self.assertIn('192\\.168\\.0\\.14', probes['query'])
        self.assertIn('192\\.168\\.0\\.14', probes['current']['value'])


class OtherPanels(Base):
    def test_the_to_do_list_is_short_and_says_so_when_empty(self):
        panel = self.panel('infra-inicio', 'Qué atender ahora')
        self.assertLessEqual(panel['gridPos']['h'], 7)
        self.assertEqual(panel['fieldConfig']['defaults']['noValue'], 'Nada que atender')

    def test_retired_webs_leave_the_availability_figures(self):
        for title in ('Disponibilidad · 24 h', 'Disponibilidad por web'):
            self.assertIn('and on(web)', self.panel('infra-inicio', title)['targets'][0]['expr'])

    def test_virtual_machine_memory_is_not_shown_as_an_alarm(self):
        table = self.panel('infra-pve', 'Contenedores y máquinas virtuales')
        percent = [t['expr'] for t in table['targets'] if 'infra_pve_maxmem' in t['expr']]
        self.assertEqual(len(percent), 1)
        self.assertNotIn('qemu', percent[0])

    def test_the_own_alerts_history_stays_short(self):
        history = next(p for p in every(self.after['infra-npm']) if p['title'].startswith('Historial'))
        self.assertEqual((history['type'], history['gridPos']['w'], history['gridPos']['h']),
                         ('table', 24, 5))


class DomainFilter(Base):
    def test_there_is_a_domain_selector_that_also_takes_typed_names(self):
        variable = self.after['infra-npm']['templating']['list'][0]
        self.assertEqual((variable['name'], variable['type'], variable['allValue']),
                         ('dominio', 'query', '.*'))
        self.assertTrue(variable['includeAll'] and variable['allowCustomValue'])

    def test_every_log_query_of_the_panel_obeys_it(self):
        exprs = [(p['title'], t['expr']) for p in every(self.after['infra-npm'])
                 for t in p.get('targets', [])
                 if re.search('job="(npm|infra_waf|infra_incident)"', t.get('expr', ''))]
        self.assertGreater(len(exprs), 20)
        for title, expr in exprs:
            self.assertEqual(expr.count('${dominio:raw}'), expr.count('job="'), title)

    def test_clicking_a_domain_filters_by_it(self):
        ranking = self.panel('infra-npm', 'Dominios  /  Más peticiones')
        self.assertIn('var-dominio=${__value.raw}', styles(ranking)['web']['links'][0]['url'])
        recent = next(p for p in every(self.after['infra-npm'])
                      if p['title'].startswith('Peticiones recientes'))
        self.assertEqual(len([p for o in recent['fieldConfig']['overrides']
                              if o['matcher']['options'] == 'Dominio'
                              for p in o['properties'] if p['id'] == 'links']), 1)


class Readability(Base):
    def test_traffic_uses_five_minute_bars_that_can_be_seen(self):
        traffic = next(p for p in self.after['infra-npm']['panels']
                       if p['title'].startswith('Tráfico'))
        self.assertEqual(traffic['interval'], '5m')
        self.assertIn('[5m]', traffic['targets'][0]['expr'])
        self.assertNotIn('[1m]', traffic['targets'][0]['expr'])

    def test_errors_are_never_painted_green(self):
        chart = next(p for p in every(self.after['infra-npm'])
                     if p['title'].startswith('Respuestas 4xx y 5xx  /'))
        colours = [o['properties'][0]['value']['fixedColor']
                   for o in chart['fieldConfig']['overrides']]
        self.assertEqual(len(colours), 5)
        self.assertNotIn('green', colours)


class Trends(Base):
    def trends(self):
        section = next(p for p in self.after['infra-npm']['panels']
                       if p['title'].startswith('Tendencias'))
        return section['panels']

    def test_they_are_stacked_five_minute_bars(self):
        self.assertEqual(len(self.trends()), 3)
        for panel in self.trends():
            custom = panel['fieldConfig']['defaults']['custom']
            self.assertEqual((custom['drawStyle'], custom['stacking']['mode']), ('bars', 'normal'))
            self.assertEqual((panel['interval'], panel['gridPos']['h']), ('5m', 8), panel['title'])
            self.assertIn('[5m]', panel['targets'][0]['expr'])

    def test_bytes_are_volume_not_a_rate(self):
        panel = next(p for p in self.trends() if p['title'].startswith('Datos enviados'))
        self.assertIn('sum_over_time', panel['targets'][0]['expr'])
        self.assertNotIn('rate(', panel['targets'][0]['expr'])
        self.assertEqual(panel['fieldConfig']['defaults']['unit'], 'decbytes')

    def test_responses_are_coloured_by_how_bad_they_are(self):
        panel = next(p for p in self.trends() if p['title'].startswith('Respuestas por código'))
        colours = {o['matcher']['options']: o['properties'][0]['value']['fixedColor']
                   for o in panel['fieldConfig']['overrides']}
        self.assertEqual((colours['/^2/'], colours['/^4/'], colours['/^5/']),
                         ('green', 'orange', 'red'))


class Summary(Base):
    def test_internet_links_sit_right_under_the_cards(self):
        panel = self.panel('infra-inicio', 'Salidas a Internet')
        self.assertIn('infra_gateway', panel['targets'][0]['expr'])
        self.assertEqual((panel['gridPos']['y'], panel['gridPos']['h'], panel['gridPos']['w']), (4, 3, 24))
        self.assertEqual(panel['fieldConfig']['defaults']['noValue'], 'Sin datos')
        todo = self.panel('infra-inicio', 'Qué atender ahora')
        self.assertEqual(todo['gridPos']['y'], 7)

    def test_it_opens_with_the_verdict_and_what_to_do(self):
        top = self.titles('infra-inicio', top=True)
        self.assertEqual(top[0], 'Estado general')
        self.assertIn('Qué atender ahora', top[:8])  # tarjetas y salidas a Internet antes

    def test_cve_notices_do_not_hide_outages(self):
        query = self.panel('infra-inicio', 'Qué atender ahora')['targets'][0]['expr']
        self.assertNotIn('AvisoCritico', query)
        for wanted in ('ServicioInaccesible', 'ServicioFallido', 'infra_reinicio', 'infra_disk',
                       'nombre="Parches"'):
            self.assertIn(wanted, query)

    def test_empty_details_do_not_say_there_is_nothing_to_do(self):
        table = self.panel('infra-inicio', 'Qué atender ahora')
        cells = next(o for o in table['fieldConfig']['overrides']
                     if o['matcher'] == {'id': 'byRegexp', 'options': '/.*/'})
        self.assertIn({'id': 'noValue', 'value': '—'}, cells['properties'])

    def test_the_lists_fit_without_scrolling(self):
        self.assertGreaterEqual(self.panel('infra-inicio', 'Qué atender ahora')['gridPos']['h'], 7)
        self.assertGreaterEqual(self.panel('infra-servicios', 'Recursos por equipo')['gridPos']['h'], 11)

    def test_top_cards_have_room_for_their_titles(self):
        for card in self.after['infra-inicio']['panels'][:6]:
            self.assertGreaterEqual(card['gridPos']['w'] * 7, len(card['title']), card['title'])

    def test_certificates_do_not_depend_on_a_missing_variable(self):
        query = self.panel('infra-inicio', 'Certificados TLS · días restantes')['targets'][0]['expr']
        self.assertNotIn('$', query)


class Hosts(Base):
    def test_one_table_replaces_the_repeated_bars(self):
        titles = self.titles('infra-servicios')
        self.assertIn('Recursos por equipo', titles)
        for gone in ('RAM utilizada', 'Disco raíz', 'Swap utilizada', 'Tiempo desde el arranque',
                     'Sin primer envío'):
            self.assertNotIn(gone, titles)

    def test_cpu_comes_from_proxmox_and_there_is_no_empty_swap_column(self):
        table = self.panel('infra-servicios', 'Recursos por equipo')
        self.assertIn('infra_pve_cpu', table['targets'][0]['expr'])
        self.assertNotIn('infra_swap', json.dumps(table))

    def test_report_diagnostics_are_folded_away(self):
        self.assertIn('Diagnóstico de los informes', self.titles('infra-servicios', top=True))


class Node(Base):
    def test_stopped_guests_are_not_alarming(self):
        table = self.panel('infra-pve', 'Contenedores y máquinas virtuales')
        self.assertNotIn('"color": "red", "index": 0, "text": "Detenido"',
                         json.dumps(table, sort_keys=True))
        self.assertIn('RAM reservada', self.titles('infra-pve'))


class Proxy(Base):
    def test_recent_requests_come_right_after_the_traffic(self):
        panels = self.after['infra-npm']['panels']
        table = next(p for p in panels if p['title'].startswith('Peticiones recientes'))
        traffic = next(p for p in panels if p['title'].startswith('Tráfico'))
        self.assertEqual(table['gridPos']['y'], traffic['gridPos']['y'] + traffic['gridPos']['h'])
        self.assertEqual(table['gridPos']['w'], 24)
        self.assertNotIn('Peticiones · detalle por IP y dominio', self.titles('infra-npm'))

    def test_it_also_moves_when_its_section_is_open(self):
        doc = json.loads(json.dumps(self.before['infra-npm']))
        index, section = next((i, p) for i, p in enumerate(doc['panels'])
                              if p['title'].startswith('Peticiones · detalle'))
        doc['panels'][index + 1:index + 1] = section.pop('panels', [])
        section.update(collapsed=False, panels=[])
        panels = elite.redesign(doc)['panels']
        table = next(p for p in panels if p['title'].startswith('Peticiones recientes'))
        self.assertEqual(table['gridPos']['y'], 13)
        self.assertNotIn(section['title'], [p['title'] for p in panels])

    def test_fewer_counters_on_top_and_nothing_lost(self):
        top = [p for p in self.after['infra-npm']['panels']
               if p['type'] == 'stat' and p['gridPos']['y'] == 0]
        self.assertEqual(len(top), 6)
        def kept(doc):
            return sorted(p['title'] for p in every(doc) if p['type'] != 'row'
                          and not p['title'].startswith('Respuestas 4xx y 5xx  /'))

        expected = kept(self.before['infra-npm'])
        expected.remove('Peticiones')  # estaba repetido dentro de «Seguridad web»
        renamed = {
            'Historial  /': 'Historial de incidencias  /  Alertas propias: picos, errores 5xx y accesos denegados',
            'Respuestas': 'Respuestas por código  /  Cada 5 min',
            'Tráfico  /  Peticiones por minuto': 'Tráfico  /  Peticiones cada 5 min',
            'IP únicas cada 5 min': 'Visitantes distintos  /  Cada 5 min',
            'Bytes/s': 'Datos enviados  /  Cada 5 min'}
        for before, after in renamed.items():
            old = next(t for t in expected
                       if t == before or (before.endswith('/') and t.startswith(before)))
            expected[expected.index(old)] = after
        for gone in ('Peticiones cada 5 min',  # ya es la gráfica principal
                     'En cola · Telegram', 'Nuevas', 'Resueltas', 'Nuevas · varios dominios',
                     'Incidencias nuevas por motivo',  # la señal ya sale en el historial
                     'Cloudflare  /  Acciones observadas'):  # los bloqueos se ven en el 07
            expected.remove(gone)
        expected.remove(next(t for t in expected if t.startswith('Cloudflare  /  Hora')))
        for moved in ('Eventos Cloudflare', 'Vía Cloudflare', 'Diagnóstico  /  Últimos ciclos'):
            expected.remove(moved)  # pasan al 07
        expected.remove(next(t for t in expected if t.startswith('Origen Cloudflare')))
        self.assertEqual(kept(self.after['infra-npm']), sorted(expected))

    def test_empty_rankings_explain_themselves(self):
        panel = self.panel('infra-npm', 'Rutas  /  Respuestas 404')
        self.assertEqual(panel['fieldConfig']['defaults']['noValue'], 'Sin rutas con 404')

    def test_open_websockets_do_not_count_as_response_time(self):
        panel = self.panel('infra-npm', 'Tiempo medio de respuesta  /  Por dominio')
        self.assertIn('estado!="101"', panel['targets'][0]['expr'])

    def test_errors_over_time_are_visible_bars(self):
        panel = self.panel('infra-npm', 'Respuestas 4xx y 5xx  /  Cada 5 min')
        self.assertIn('[5m]', panel['targets'][0]['expr'])
        self.assertEqual(panel['fieldConfig']['defaults']['custom']['drawStyle'], 'bars')

    def test_connections_have_readable_names_and_streams_are_folded(self):
        shown = json.dumps(self.panel('infra-npm', 'Conexiones por estado'), ensure_ascii=False)
        self.assertIn('Esperando', shown)
        self.assertNotIn('Streams · registros TCP y UDP si hay tráfico',
                         self.titles('infra-npm', top=True))


class OtherDashboards(unittest.TestCase):
    def test_a_v2_dashboard_of_your_own_does_not_block_the_install(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            (base / 'dashboards').mkdir()
            (base / 'dashboards/mio.json').write_text(json.dumps(
                {'apiVersion': 'dashboard.grafana.app/v2', 'metadata': {'name': 'mio'}}), encoding='utf-8')
            with mock.patch.object(elite, 'BASE', base), self.assertRaises(SystemExit) as stopped:
                elite.install()
        self.assertIn('Faltan paneles', str(stopped.exception))


if __name__ == '__main__':
    unittest.main()
