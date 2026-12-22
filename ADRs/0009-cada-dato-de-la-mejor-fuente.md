# ADR 0009 · Cada dato, de la mejor fuente que haya

- **Estado:** aceptada
- **Fecha:** 2026-12-22

## Contexto

Atalaya nació en una casa con OPNsense, Cloudflare y Nginx Proxy Manager. Quien no los tiene veía paneles
vacíos, un cortafuegos que no existe y ningún aviso si se quedaba sin Internet.

## Decisión

**Cada dato sale de la mejor fuente disponible, y lo que no se usa no aparece.**

| Dato | Primero | Si no |
|---|---|---|
| Conexión | gateways de OPNsense | router que dice Proxmox, Internet y DNS, probados cada minuto por separado |
| Tráfico | la máquina del cortafuegos | la red del nodo, con otro nombre porque incluye la red local |
| Ataques | Cloudflare | registro de Nginx Proxy Manager |
| IP pública | Cloudflare | ipify |

- Todas las fuentes escriben las mismas métricas (`infra_gateway`, `infra_waf`), así que paneles y avisos no
  necesitan saber cuál es.
- **«No lo tienes» y «ha dejado de funcionar» son cosas distintas.** Lo primero se decide por la configuración,
  nunca por la falta de datos: una clave caducada no puede esconder un panel.
- Los paneles apuntan con qué se generaron. Cada hora se compara y, si ha cambiado, se rehacen.
- **Con Nginx no se habla de bloqueos.** Son intentos que han llegado y nadie ha parado. Decir lo contrario
  daría una seguridad que no existe.
- De Nginx no se cuentan las respuestas 401: en una casa real son miles al día y las dan las aplicaciones en
  su uso normal.
- Un router que nunca contesta no se da por caído. Muchos no responden a nadie.

## Fuera de esta decisión

Bloquear sin Cloudflare (CrowdSec) y otros proxys (Traefik, Caddy).
