"""Lo que cambia de una casa a otra. Sin claves: esas las guarda cada servicio.

Se lee de /etc/atalaya/config.json en el nodo (o de ATALAYA_CONFIG).
"""
import copy
import json
import os
import re
import time
from pathlib import Path

DEFAULTS = dict(
    monitoring_ct=110,
    monitoring_ip='',
    agentes_ct=0,                 # CT de agentes, si se creó desde aquí
    agentes_nombre='agentes',     # nombre del CT donde corre agente.py
    apps={},                      # aplicación conocida -> CT: {"adguard": 100}
    despliegues={},               # proyectos propios con docker compose
    no_parchear=[],               # CT que no se tocan solos: ni parches ni versiones, solo con botón
    parchear_monitoring=False,    # los parches del CT de Monitoring, también de noche (el último)
    ips_propias=[],               # tus IP públicas: sus accesos fallidos no avisan
    telegram_modo='grafico',      # avisos en grafico, auto (solo lo crítico) o texto
    webs={},                      # dominio -> proyecto de «despliegues» (opcional: si no, se busca)
    ia_diagnostico=True,          # la IA investiga los errores 5xx de las webs publicadas
    ia_arreglo_automatico=True,   # y, si la causa está en el código, abre el PR sin botón
    apps_recursos={'vaultwarden': {                # más máquina solo mientras se actualiza
        'actualizar': {'cores': 4, 'memory': 8192, 'swap': 2048},
        'normal': {'cores': 2, 'memory': 2048, 'swap': 1024}}},
    sandbox={'activo': False, 'automatico': False},   # CT clon para probar antes de tocar
    recursos_actualizar={'cores': 4, 'memory': 6144, 'swap': 2048},   # para toda app o despliegue
    verificar_copias=None,        # restaurarlas cada domingo en un clon; sin decirlo, como «sandbox»
    copias_segundo_disco='',    # otro disco montado en el nodo para repetir las copias de las bases
    carga={'maxima': 5.0},        # el trabajo pesado espera si el load de 5 min pasa de esto
    acortar=[],                   # trozos que sobran en los nombres de los paneles
    piezas=[],                    # lo que se marcó al instalar
)


def load5(path='/proc/loadavg'):
    try:
        return float(Path(path).read_text(encoding='utf-8').split()[1])
    except (OSError, ValueError, IndexError):
        return 0.0        # sin lectura no se frena nada


def calm(limit, wait, sleep=time.sleep, clock=time.time, load=load5, step=300):
    """Espera a que el nodo esté tranquilo. Falso si sigue cargado pasado el tiempo."""
    end = clock() + wait
    while load() > limit:
        if clock() >= end:
            return False
        sleep(step)
    return True


def location():
    return Path(os.environ.get('ATALAYA_CONFIG') or '/etc/atalaya/config.json')


def load(path=None):
    path = Path(path or location())
    result = copy.deepcopy(DEFAULTS)
    if path.is_file():
        try:
            result.update(json.loads(path.read_text(encoding='utf-8')))
        except ValueError as exc:
            raise SystemExit(f'{path} está mal escrito ({exc}). No se sigue a ciegas.') from exc
    return result


def save(values, path=None):
    path = Path(path or location())
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.nuevo')
    temporary.write_text(json.dumps(values, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    os.replace(temporary, path)


def own_pattern(cfg):
    """Expresión que reconoce los contenedores de tus proyectos (carpeta-servicio-N)."""
    names = []
    for spec in (cfg.get('despliegues') or {}).values():
        folder = Path(str(spec.get('folder', ''))).name.lower()
        for service in str(spec.get('service', '')).split():
            parts = (folder, service.lower())
            if all(re.fullmatch(r'[\w.-]+', part) for part in parts):
                names.append('-'.join(p.replace('.', '[.]') for p in parts) + '-[0-9]+')
    return '|'.join(names)


def grafana(cfg):
    return f"https://{cfg['monitoring_ip']}" if cfg.get('monitoring_ip') else ''


def localize(source, **values):
    """Reescribe constantes de una línea antes de copiar un script a un contenedor."""
    for name, value in values.items():
        source, found = re.subn(rf'^{name} = .*$', lambda _: f'{name} = {value!r}', source,
                                count=1, flags=re.M)
        if not found:
            raise ValueError(f'No está la constante {name}')
    return source
