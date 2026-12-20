# Atalaya

Vigilancia de un homelab con Proxmox: paneles de Grafana, avisos por Telegram, bloqueos de
Cloudflare, análisis de CVE con parches automáticos, actualización de aplicaciones con un botón y
agentes que revisan las dependencias de tus proyectos y proponen cambios.

## Instalación

En la Shell del nodo Proxmox, como root:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Pakitoferre89/atalaya/main/instalar.sh)"
```

Se abre un menú. Después se vuelve a él con `atalaya`.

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

## Pruebas

```bash
for t in inventory/test_*.py; do python3 -B "$t"; done
```
