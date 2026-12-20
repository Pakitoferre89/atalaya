"""Lo que cambia de una casa a otra. Sin claves: esas las guarda cada servicio.

Se lee de /etc/atalaya/config.json en el nodo (o de ATALAYA_CONFIG).
"""
import copy
import json
import os
import re
from pathlib import Path

DEFAULTS = dict(
    monitoring_ct=110,
    monitoring_ip='',
    agentes_ct=0,                 # CT de agentes, si se creó desde aquí
    agentes_nombre='agentes',     # nombre del CT donde corre agente.py
    apps={},                      # aplicación conocida -> CT: {"adguard": 100}
    despliegues={},               # proyectos propios con docker compose
    no_parchear=[],               # CT que nunca se parchean solos
    apps_recursos={'vaultwarden': {'cores': 4, 'memory': 6144, 'swap': 2048}},  # solo al actualizar
    acortar=[],                   # trozos que sobran en los nombres de los paneles
    piezas=[],                    # lo que se marcó al instalar
)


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
