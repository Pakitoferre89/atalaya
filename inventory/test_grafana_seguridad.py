import importlib.util
import json
from pathlib import Path
import unittest

root = Path(__file__).parent.parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


panel = load('panel', root / 'grafana-seguridad.py')


class Collector(unittest.TestCase):
    """Se ejecuta el colector real 7.1 ya parcheado."""
    def metrics(self):
        source = (root / 'upgrade' / 'collector.py').read_text(encoding='utf-8')
        scope = {'__name__': 'colector'}
        exec(compile(panel.patch_collector(source), 'collector.py', 'exec'), scope)
        report = {'apps': [
            dict(nombre='Resumen CVE', resumen=True, objetivo='web', prioridad='alta',
                 corregible='si', total=1234),
            dict(nombre='web', dependencia='openssl', version='1'),
            dict(nombre='Inteligencia CVE', inteligencia=True, objetivo='web', tipo='explotado',
                 total=3, origen='analisis-central'),
            dict(nombre='Inteligencia CVE', inteligencia=True, objetivo='Trivy', tipo='bd_horas',
                 total=30, origen='analisis-central'),
            dict(nombre='Inteligencia CVE', inteligencia_cve=True, objetivo='web',
                 tipo='explotado', cve='CVE-2024-0001', paquete='openssl', version='1.0',
                 corregida='—', epss=23, origen='analisis-central'),
        ]}
        import time
        return scope['metrics']({'ct-102': (time.time(), report)}, time.time())

    def test_totals_become_a_numeric_metric(self):
        self.assertIn('infra_cve_total{equipo="ct-102",objetivo="web",prioridad="alta",'
                      'corregible="si"} 1234.0', self.metrics())

    def test_what_matters_first_becomes_metrics(self):
        metrics = self.metrics()
        self.assertIn('infra_cve_inteligencia{equipo="ct-102",objetivo="web",tipo="explotado"} 3.0', metrics)
        self.assertIn('infra_cve_db_edad_horas{equipo="ct-102"} 30.0', metrics)

    def test_each_cve_of_what_matters_first_becomes_a_metric(self):
        line = next(l for l in self.metrics().splitlines() if l.startswith('infra_cve_detalle{'))
        for part in ('equipo="ct-102"', 'objetivo="web"', 'tipo="explotado"', 'cve="CVE-2024-0001"',
                     'paquete="openssl"', 'version="1.0"'):
            self.assertIn(part, line)
        self.assertTrue(line.endswith(' 23.0'))

    def test_the_list_is_not_counted_as_components(self):
        self.assertFalse([l for l in self.metrics().splitlines()
                          if l.startswith('infra_aplicacion{') and 'CVE-2024-0001' in l])

    def test_a_collector_with_the_old_patches_gets_the_list(self):
        source = (root / 'upgrade' / 'collector.py').read_text(encoding='utf-8')
        old = source.replace(panel.ANCHOR, panel.ANCHOR + panel.PATCH + panel.INTEL)
        self.assertIn("'cve_detalle'", panel.patch_collector(old))
        self.assertEqual(panel.patch_collector(old).count("'cve_inteligencia'"), 1)

    def test_totals_are_not_listed_as_components(self):
        listed = [l for l in self.metrics().splitlines() if l.startswith('infra_aplicacion{')]
        self.assertEqual(len(listed), 1)

    def test_a_collector_with_only_the_first_patch_gets_the_second(self):
        source = (root / 'upgrade' / 'collector.py').read_text(encoding='utf-8')
        first = source.replace(panel.ANCHOR, panel.ANCHOR + panel.PATCH)
        both = panel.patch_collector(first)
        self.assertIn("'cve_inteligencia'", both)
        self.assertEqual(both.count("'cve_total'"), 1)

    def test_patch_is_applied_only_once(self):
        source = (root / 'upgrade' / 'collector.py').read_text(encoding='utf-8')
        once = panel.patch_collector(source)
        self.assertEqual(panel.patch_collector(once), once)

    def test_unknown_collector_is_left_alone(self):
        with self.assertRaises(ValueError):
            panel.patch_collector('def metrics(): pass\n')


class Priorities(unittest.TestCase):
    def setUp(self):
        self.doc = panel.dashboard()
        self.item = next(p for p in self.doc['panels'] if p['title'] == 'Qué importa primero')

    def test_it_sits_right_under_what_fixes_them(self):
        causes = next(p for p in self.doc['panels'] if p['title'] == 'Qué los arregla')
        self.assertEqual(self.item['gridPos']['y'], causes['gridPos']['y'] + causes['gridPos']['h'])
        self.assertEqual(self.item['gridPos']['w'], 24)

    def test_it_has_the_four_numbers(self):
        names = [t['legendFormat'] for t in self.item['targets']]
        self.assertEqual(names, ['Explotados activamente', 'Probables (EPSS ≥ 10 %)',
                                 'Otra fuente sí tiene arreglo', 'Base de datos (horas)'])

    def test_no_data_is_shown_as_no_data_and_never_as_zero(self):
        for target in self.item['targets'][:2]:
            self.assertNotIn('vector(0)', target['expr'])
        self.assertEqual(self.item['fieldConfig']['defaults']['noValue'], 'sin datos')

    def test_an_old_database_turns_red(self):
        override = next(o for o in self.item['fieldConfig']['overrides']
                        if o['matcher']['options'] == 'Base de datos (horas)')
        steps = next(p['value'] for p in override['properties'] if p['id'] == 'thresholds')['steps']
        self.assertEqual([s['value'] for s in steps], [None, 72])
        self.assertEqual(steps[-1]['color'], 'red')


class DetailOfPriorities(unittest.TestCase):
    def setUp(self):
        self.doc = panel.dashboard()
        self.cards = next(p for p in self.doc['panels'] if p['title'] == 'Qué importa primero')
        self.table = next(p for p in self.doc['panels']
                          if p['title'].startswith('Detalle de qué importa primero'))

    def test_the_detail_table_asks_for_the_chosen_kind(self):
        expr = self.table['targets'][0]['expr']
        self.assertIn('infra_cve_detalle', expr)
        self.assertIn('tipo="$tipo"', expr)
        self.assertTrue(self.table['targets'][0]['instant'])

    def test_the_kind_is_a_dashboard_variable_with_the_three_kinds(self):
        var = next(v for v in self.doc['templating']['list'] if v['name'] == 'tipo')
        self.assertEqual([o['value'] for o in var['options']], ['explotado', 'epss_alto', 'otra_fuente'])

    def test_each_cve_opens_its_record(self):
        override = next(o for o in self.table['fieldConfig']['overrides']
                        if o['matcher']['options'] == 'CVE')
        self.assertIn('osv.dev', json.dumps(override))

    def test_the_three_first_cards_open_the_table_for_their_kind(self):
        for name, kind in (('Explotados activamente', 'explotado'),
                           ('Probables (EPSS ≥ 10 %)', 'epss_alto'),
                           ('Otra fuente sí tiene arreglo', 'otra_fuente')):
            props = [p for o in self.cards['fieldConfig']['overrides']
                     if o['matcher']['options'] == name for p in o['properties']]
            links = next(p['value'] for p in props if p['id'] == 'links')
            self.assertIn(f'var-tipo={kind}', links[0]['url'])
            self.assertIn(f'viewPanel={self.table["id"]}&', links[0]['url'])

    def test_the_age_card_has_no_link(self):
        props = [p['id'] for o in self.cards['fieldConfig']['overrides']
                 if o['matcher']['options'] == 'Base de datos (horas)' for p in o['properties']]
        self.assertNotIn('links', props)

    def test_no_placeholder_is_left(self):
        self.assertNotIn('__DETALLE__', json.dumps(self.doc))

    def test_the_table_is_not_inside_a_row(self):
        self.assertIn(self.table, self.doc['panels'])


class Rankings(unittest.TestCase):
    """Un ranking pide un valor por equipo (instantáneo): con una consulta de rango, el rediseño
    lo convierte en una fila por cada muestra del periodo y cada equipo sale decenas de veces."""

    def test_every_bar_panel_asks_for_the_current_value(self):
        bars = [p for p in panel.dashboard()['panels'] if p['type'] == 'bargauge']
        self.assertTrue(bars)
        for item in bars:
            for target in item['targets']:
                self.assertTrue(target.get('instant'), item['title'])
                self.assertFalse(target.get('range'), item['title'])

    def test_the_apt_and_age_panels_are_among_them(self):
        titles = {p['title'] for p in panel.dashboard()['panels'] if p['type'] == 'bargauge'}
        self.assertIn('Actualizaciones APT pendientes', titles)
        self.assertIn('Antigüedad del último análisis', titles)


class Dashboard(unittest.TestCase):
    def setUp(self):
        self.doc = panel.dashboard()

    def test_it_is_serialisable_with_its_own_uid(self):
        self.assertEqual(json.loads(json.dumps(self.doc))['uid'], 'infra-seguridad')

    def test_panels_do_not_overlap(self):
        cells = set()
        for p in self.doc['panels']:
            g = p['gridPos']
            own = {(x, y) for x in range(g['x'], g['x'] + g['w']) for y in range(g['y'], g['y'] + g['h'])}
            self.assertFalse(cells & own, p['title'])
            self.assertLessEqual(g['x'] + g['w'], 24)
            cells |= own
        self.assertEqual(len({p['id'] for p in self.doc['panels']}), len(self.doc['panels']))


class Seen(unittest.TestCase):
    """Fallos vistos con el panel ya instalado."""
    def panels(self):
        return {p['title']: p for p in panel.dashboard()['panels']}

    def test_trend_query_filters_severity_inside_the_braces(self):
        self.assertIn(',prioridad=~"critica|alta"})',
                      self.panels()['Evolución de críticos y altos']['targets'][0]['expr'])

    def test_totals_show_the_current_value_on_long_ranges(self):
        for title in ('Críticos', 'Altos', 'Con corrección'):
            self.assertTrue(self.panels()[title]['targets'][0].get('instant'), title)

    def test_tables_stretch_to_the_whole_screen(self):
        for p in panel.dashboard()['panels']:
            if p['type'] != 'table':
                continue
            ids = [prop['id'] for o in p['fieldConfig']['overrides'] for prop in o['properties']]
            self.assertNotIn('custom.width', ids, p['title'])

    def test_container_table_shows_every_target_without_scrolling(self):
        self.assertGreaterEqual(self.panels()['Por contenedor · CVE distintos']['gridPos']['h'], 18)

    def test_security_links_back_to_teams(self):
        self.assertIn('/d/infra-servicios', [l['url'] for l in panel.dashboard()['links']])


class Visual(unittest.TestCase):
    def all(self):
        return list(every(panel.dashboard()))

    def test_it_shows_charts_not_only_tables(self):
        kinds = {p['type'] for p in self.all()}
        self.assertTrue({'piechart', 'stat', 'bargauge', 'table', 'timeseries'} <= kinds)

    def test_risk_is_ranked_per_container_without_the_broken_barchart(self):
        panels = {p['title']: p for p in self.all()}
        self.assertNotIn('barchart', {p['type'] for p in panels.values()})
        for title in ('Críticos por contenedor', 'Altos por contenedor'):
            self.assertEqual(panels[title]['type'], 'bargauge')

    def test_card_titles_fit(self):
        cards = [p for p in self.all() if p['type'] == 'stat' and not p['title'].startswith(('Sem', 'Qué los', 'Qué importa', 'Cuántos avisos'))]
        self.assertEqual({p['gridPos']['w'] for p in cards}, {8})

    def test_trend_is_visible_with_little_history(self):
        trend = [p for p in self.all() if p['type'] == 'timeseries'][0]
        self.assertEqual((trend['timeFrom'], trend['interval']), ('7d', '5m'))
        self.assertEqual(trend['fieldConfig']['defaults']['custom']['showPoints'], 'always')

    def test_tables_have_no_solid_colour_blocks(self):
        self.assertNotIn('color-background', json.dumps([p for p in self.all() if p['type'] == 'table']))

    def test_each_severity_has_its_colour_in_the_container_table(self):
        table = [p for p in self.all() if p['title'].startswith('Por contenedor')][0]
        colours = {o['matcher']['options']: prop['value']['steps'][-1]['color']
                   for o in table['fieldConfig']['overrides'] for prop in o['properties']
                   if prop['id'] == 'thresholds'}
        self.assertEqual(colours, {'Críticos': 'red', 'Altos': 'orange', 'Medios': 'yellow',
                                   'Bajos': 'blue', 'Arreglables': 'green'})

    def test_rankings_sit_right_under_the_traffic_light(self):
        grid = {p['title']: p['gridPos'] for p in self.all()}
        light = grid['Semáforo por equipo · CVE críticos']
        for title in ('Paquetes con más críticos y altos', 'CVE críticos presentes en más equipos'):
            self.assertEqual(grid[title]['y'], light['y'] + light['h'], title)

    def test_what_nobody_watches_is_visible(self):
        panels = {p['title']: p for p in self.all()}
        machines = panels['Sin vigilar · máquinas']['targets'][0]['expr']
        self.assertIn('infra_pve_status', machines)
        self.assertIn('unless on(maquina)', machines)
        self.assertIn('nombre="Sin vigilar"',
                      panels['Sin vigilar · programas y contenedores']['targets'][0]['expr'])

    def test_updates_and_their_effect_are_shown(self):
        panels = {p['title']: p for p in self.all()}
        self.assertIn('nombre="Cambio"', panels['Qué se ha actualizado']['targets'][0]['expr'])
        result = panels['Resultado de actualizar · máximo de 7 días frente a hoy']
        self.assertIn('[7d:5m]', result['targets'][0]['expr'])

    def test_update_tables_use_the_whole_width(self):
        panels = {p['title']: p for p in self.all()}
        for title in ('Qué se ha actualizado', 'Resultado de actualizar · máximo de 7 días frente a hoy'):
            self.assertEqual(panels[title]['gridPos']['w'], 24, title)

    def test_automatic_patches_are_visible(self):
        panels = {p['title']: p for p in self.all()}
        self.assertIn('nombre="Parches"', panels['Parches automáticos']['targets'][0]['expr'])

    def test_no_panels_overlap(self):
        cells = set()
        for p in panel.dashboard()['panels']:
            g = p['gridPos']
            own = {(x, y) for x in range(g['x'], g['x'] + g['w']) for y in range(g['y'], g['y'] + g['h'])}
            self.assertFalse(cells & own, p['title'])
            cells |= own

    def test_there_is_a_traffic_light_per_machine(self):
        lights = [p for p in self.all() if p['title'].startswith('Semáforo')]
        self.assertEqual(lights[0]['options']['textMode'], 'value_and_name')

    def test_kernel_headers_do_not_hide_the_real_packages(self):
        ranking = [p for p in self.all() if p['title'].startswith('Paquetes con')][0]
        self.assertIn('paquete!~"linux-libc-dev.*"', ranking['targets'][0]['expr'])

    def test_the_full_list_says_how_many_it_leaves_out(self):
        shown, found = next(p for p in self.all() if p['title'].startswith('Cuántos avisos se ven'))['targets']
        self.assertIn('count(count by(equipo,fuente,cve) (infra_aviso{', shown['expr'])          # la lista se corta en 300 por equipo
        self.assertIn('sum(infra_cve_total{', found['expr'])        # el total, no
        self.assertEqual([shown['legendFormat'], found['legendFormat']], ['En esta lista', 'Encontrados'])

    def test_severity_selector_still_filters_the_full_list(self):
        full = [p for p in self.all() if p['title'].startswith('Todos los avisos')][0]
        self.assertIn('prioridad=~"$severidad"', full['targets'][0]['expr'])

    def test_queries_are_balanced_and_filters_stay_inside_braces(self):
        for p in self.all():
            for t in p.get('targets', []):
                e = t['expr']
                self.assertEqual((e.count('('), e.count('{')), (e.count(')'), e.count('}')), p['title'])
                self.assertNotIn('=~}', e)
                self.assertNotIn('%s', e)


AGENTS = ['En línea', 'Con retraso', 'Sin señal', 'Sin primer envío', 'Registrados',
          'Directorio  /  Estado y siguiente acción', 'Continuidad de los informes',
          'Mayor retraso', 'Menor continuidad', 'Cambios de estado · 24 horas', 'RAM utilizada',
          'Disco raíz', 'Tiempo desde el arranque', 'Swap utilizada', 'Docker · CPU por contenedor',
          'Docker · RAM por contenedor', 'Aplicaciones y dependencias declaradas',
          'Reinicio del sistema', 'Avisos aportados por agentes']
SERVICES = ['Agentes', 'Servicios activos', 'Servicios fallidos', 'Contenedores',
            'Reinicios acumulados', 'Servicios activos por equipo', 'Publicaciones de NPM',
            'Servicios del sistema', 'Docker · imagen y salud']


def fixture(titles, variable):
    return {'uid': 'x', 'panels': [
        {'id': i, 'type': 'stat', 'title': t, 'gridPos': {'x': 0, 'y': i, 'w': 24, 'h': 1},
         'targets': [{'expr': 'infra_x{equipo=~"$%s"}' % variable}],
         'links': [{'url': '/d/infra-agentes?var-equipo=1'}]} for i, t in enumerate(titles)]}


def every(doc):
    for p in doc['panels']:
        yield p
        yield from p.get('panels', [])


class Fusion(unittest.TestCase):
    def setUp(self):
        self.teams, self.security = panel.merge(
            fixture(SERVICES, 'host'), fixture(AGENTS, 'host'), panel.dashboard())
        self.titles = [p['title'] for p in every(self.teams)]

    def test_teams_keeps_health_and_inventory(self):
        self.assertEqual(self.teams['uid'], 'infra-servicios')
        for title in ('En línea', 'Servicios fallidos', 'Reinicios acumulados',
                      'Docker · imagen y salud', 'Publicaciones de NPM'):
            self.assertIn(title, self.titles)

    def test_summary_cards_are_wide_enough_for_their_titles(self):
        cards = [p for p in self.teams['panels'] if p['gridPos']['y'] < 8 and p['type'] == 'stat']
        self.assertEqual({p['gridPos']['w'] for p in cards}, {6})

    def test_duplicates_are_dropped(self):
        for title in ('Agentes', 'Registrados', 'Avisos aportados por agentes'):
            self.assertNotIn(title, self.titles)

    def test_security_receives_versions_and_reboots(self):
        titles = [p['title'] for p in every(self.security)]
        self.assertIn('Reinicio del sistema', titles)
        self.assertIn('Aplicaciones y dependencias declaradas', titles)

    def test_one_selector_and_no_links_to_the_retired_panel(self):
        text = json.dumps([self.teams, self.security])
        self.assertNotIn('$host', text)
        self.assertNotIn('infra-agentes', text)

    def test_ids_stay_unique(self):
        for doc in (self.teams, self.security):
            ids = [p['id'] for p in every(doc)]
            self.assertEqual(len(ids), len(set(ids)))

    def test_a_missing_panel_stops_the_merge(self):
        with self.assertRaises(ValueError):
            panel.merge(fixture(SERVICES[:-1], 'host'), fixture(AGENTS, 'equipo'), panel.dashboard())

    def test_menu_links_are_not_duplicated(self):
        doc = {'links': [{'title': 'Inventario', 'url': '/d/infra-servicios'},
                         {'title': 'Agentes', 'url': '/d/infra-agentes'},
                         {'title': 'NPM', 'url': '/d/infra-npm'}], 'panels': []}
        self.assertEqual([(l['title'], l['url']) for l in panel.relink(doc)['links']],
                         [('Equipos', '/d/infra-servicios'), ('NPM', '/d/infra-npm'),
                          ('Seguridad', '/d/infra-seguridad')])


class Causes(unittest.TestCase):
    def setUp(self):
        self.panel = panel.causes_panel('tienda-app-[0-9]+')
        self.queries = {t['legendFormat']: t['expr'] for t in self.panel['targets']}

    def test_five_causes_in_one_chart(self):
        self.assertEqual(self.panel['title'], 'Qué los arregla')
        self.assertEqual(list(self.queries), [
            'Sin corrección publicada', 'Parche del sistema', 'Imagen propia',
            'Imagen de terceros', 'Programas a mano'])

    def test_what_has_no_fix_is_told_apart_from_what_has_one(self):
        self.assertIn('corregible="no"', self.queries['Sin corrección publicada'])
        for name in list(self.queries)[1:]:
            self.assertIn('corregible="si"', self.queries[name], name)

    def test_each_fixable_one_goes_to_exactly_one_cause(self):
        self.assertIn('objetivo="Paquetes del CT"', self.queries['Parche del sistema'])
        self.assertIn('objetivo=~"tienda-app-[0-9]+"', self.queries['Imagen propia'])
        third = self.queries['Imagen de terceros']
        for text in ('Paquetes del CT', 'Programas a mano', 'tienda-app-[0-9]+'):
            self.assertIn(text, third)
        self.assertIn('objetivo!~', third)
        self.assertIn('objetivo="Programas a mano"', self.queries['Programas a mano'])

    def test_only_serious_ones_are_counted_and_zero_shows_as_zero(self):
        for expr in self.queries.values():
            self.assertIn('prioridad=~"critica|alta"', expr)
            self.assertTrue(expr.endswith('or vector(0)'))

    def test_without_own_projects_nothing_is_called_own(self):
        none = panel.causes_panel('')
        own = [t for t in none['targets'] if t['legendFormat'] == 'Imagen propia'][0]['expr']
        self.assertIn('^$', own)

    def test_it_is_in_the_security_dashboard_right_under_the_cards(self):
        doc = panel.dashboard()
        found = [p for p in doc['panels'] if p['title'] == 'Qué los arregla']
        self.assertEqual(len(found), 1)
        grid = found[0]['gridPos']
        self.assertEqual((grid['x'], grid['y']), (0, 8))
        below = [p for p in doc['panels'] if p is not found[0] and p['gridPos']['y'] < 8 + grid['h']
                 and p['gridPos']['y'] >= 8]
        self.assertEqual(below, [])


if __name__ == '__main__':
    unittest.main()
