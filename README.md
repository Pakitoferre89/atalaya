# Atalaya

Vigilancia de un homelab con Proxmox: paneles de Grafana, avisos por Telegram, bloqueos de
Cloudflare, análisis de CVE con parches automáticos, actualización de aplicaciones con un botón y
agentes que revisan las dependencias de tus proyectos y proponen cambios.

**Guía completa paso a paso (GitHub, Cloudflare, Telegram, OPNsense…): [GUIA.md](GUIA.md)**

## Qué necesitas

Siempre:

- Un nodo **Proxmox VE** con acceso como `root` a su Shell e Internet.
- Almacenamiento de contenedores **con snapshots** (LVM-Thin, ZFS o Btrfs) y un almacenamiento
  `local` para plantillas.
- Libre para Monitoring: **32 GB de disco, 4 GB de memoria y 4 núcleos**.

Según las piezas que marques:

| Pieza | Necesitas |
|---|---|
| Avisos por Telegram | un bot de @BotFather y tu ID numérico |
| Detalle de Cloudflare | un dominio en Cloudflare, su Zone ID y un token de solo lectura |
| Análisis de CVE y parches | nada: Atalaya instala Trivy en Monitoring |
| Botones de actualizar y desplegar | el bot, un token de GitHub de escritura y proyectos con git y docker compose |
| Agentes de dependencias | otro contenedor (16 GB, 4 GB, 2 núcleos), dos tokens de GitHub y un servidor de IA |

**Cloudflare, OPNsense y Nginx Proxy Manager no son obligatorios.** Sin ellos todo lo demás funciona
igual; sus paneles quedan sin datos. Se pueden conectar más adelante.

## Instalación

En la Shell del nodo Proxmox, como root:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Pakitoferre89/atalaya/main/instalar.sh)"
```

Se abre un menú. Después se vuelve a él con `atalaya`.

La instalación **rápida** coge el siguiente número libre y red por DHCP, y solo pide confirmar. La
**avanzada** pregunta cada dato. Los valores se pueden fijar delante del comando:

```bash
var_ctid=210 var_ram=8192 var_disk=64 bash -c "$(curl -fsSL https://raw.githubusercontent.com/Pakitoferre89/atalaya/main/instalar.sh)"
```

| Variable | Qué fija |
|---|---|
| `var_ctid`, `var_hostname` | número y nombre del CT de Monitoring |
| `var_cpu`, `var_ram`, `var_disk` | núcleos, MB de memoria y GB de disco |
| `var_storage`, `var_bridge` | almacenamiento y puente de red |
| `var_ip`, `var_gateway` | dirección fija (`10.0.0.5/24`) y puerta de enlace |

Para el CT de agentes, las mismas con `var_agentes_`: `var_agentes_ram=8192`. La salida larga se
guarda en `/var/log/atalaya.log`.

> **Aviso:** la instalación de cero todavía no se ha ensayado en un nodo real. Pruébala primero
> con contenedores que puedas borrar.

- **Instalar de cero** crea un contenedor Debian 13 para Monitoring y, si marcas los agentes, otro.
  No reutiliza números en uso y enseña lo que va a crear antes de empezar.
- **Adoptar** lee una instalación ya hecha y escribe su configuración. No reinstala nada.

## Piezas

Monitoring y los paneles van siempre. Se marcan aparte: avisos por Telegram, detalle de
Cloudflare, análisis de CVE y parches, botones de actualizar y desplegar, y agentes de
dependencias.

## Claves

Las pide cada instalador, sin mostrarlas, y se guardan en el equipo que las usa. La configuración
(`/etc/atalaya/config.json`) no contiene ninguna.

Los agentes usan un servidor de IA compatible con la API de Anthropic (por ejemplo, OmniRoute) y un
token de GitHub limitado a tus repositorios. Ningún cambio se integra sin que tú lo apruebes.

## Licencia

[MIT](LICENSE). Las bibliotecas incluidas en `v7/root/opt/monitor-compose/app/wheels` conservan su
propia licencia.

## Pruebas

```bash
for t in inventory/test_*.py; do python3 -B "$t"; done
```
