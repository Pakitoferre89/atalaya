<p align="center">
  <img src="docs/banner.svg" alt="Atalaya: vigila tu homelab Proxmox" width="100%">
</p>

<p align="center">
  <img alt="Proxmox VE" src="https://img.shields.io/badge/Proxmox-VE-E57000?logo=proxmox&logoColor=white">
  <img alt="Grafana" src="https://img.shields.io/badge/Grafana-paneles-F46800?logo=grafana&logoColor=white">
  <img alt="Telegram" src="https://img.shields.io/badge/Telegram-botones-26A5E4?logo=telegram&logoColor=white">
  <img alt="Python" src="https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white">
  <a href="LICENSE"><img alt="Licencia MIT" src="https://img.shields.io/badge/licencia-MIT-3DA639"></a>
</p>

<p align="center">
  <a href="#-instalación">Instalar</a> ·
  <a href="#-qué-hace">Qué hace</a> ·
  <a href="#-cómo-funciona">Cómo funciona</a> ·
  <a href="GUIA.md">Guía paso a paso</a> ·
  <a href="ADRs">Decisiones</a>
</p>

<p align="center">
  <img src="docs/portada.png" alt="Panel principal de Atalaya, con datos inventados" width="100%">
  <br><sub>Demostración con datos inventados.</sub>
</p>

---

**Atalaya** reúne en un solo sitio lo que suele estar repartido: qué corre en tu Proxmox, qué
falla, quién llama a la puerta, qué está sin parchear y qué dependencias de tus proyectos se han
quedado viejas. Arregla sola lo que es seguro arreglar y **para lo demás te manda un botón**.

## ⚡ Instalación

En la Shell del nodo Proxmox, como `root`:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Pakitoferre89/atalaya/main/instalar.sh)"
```

Se abre un menú. Después se vuelve a él con `atalaya`.

> [!NOTE]
> La instalación de cero se ha ensayado entera en un contenedor de Debian 13 vacío, con las
> órdenes de Proxmox simuladas. En un nodo Proxmox recién instalado todavía no.

## 🔭 Qué hace

| | Pieza | Qué te da |
|---|---|---|
| 📊 | **Paneles** (siempre) | resumen, equipos, Proxmox, tráfico web, seguridad, Cloudflare y agentes en Grafana |
| 🔔 | **Telegram** | avisos de caídas, picos y bloqueos, y un resumen diario; llegan como tarjeta gráfica |
| 📱 | **App de Android** | los paneles en el móvil. Se vincula con tu servidor leyendo un QR y no pasa por nadie más ([descargar](https://github.com/Pakitoferre89/atalaya/releases/latest/download/Atalaya.apk) · [cómo se usa](GUIA.md#la-app-de-android)) |
| 🎛️ | **Mandos** | `/estado`, `/pendientes`, `/pausar 24h`, `/reanudar`, `/volver` y `/app` desde el mismo chat |
| 💾 | **Copias verificadas** (opcional) | cada domingo restaura la última copia de cada base en un clon sin red y te dice si vale |
| 🛡️ | **CVE y parches** | analiza cada contenedor e imagen con Trivy, destaca lo que se explota de verdad (CISA KEV, EPSS) y parchea de madrugada |
| 🚀 | **Botones** | actualiza aplicaciones y despliega tus proyectos, con snapshot, marcha atrás sola y un botón «Volver atrás» |
| 🟢 | **Todo al momento** | cada cambio se analiza al terminar y llega solo a los paneles y a Telegram; la cabecera dice qué está haciendo y de cuándo son los datos |
| 🧭 | **Reparto de fallos** | cada fallo grave de cada equipo tiene quien lo quite; lo que no avanza se dice, con el motivo |
| 🤖 | **Agentes** | revisan tus dependencias, arreglan el código si hace falta y abren la propuesta |
| 🔎 | **Investiga y aprende** | si algo no se arregla, la IA busca por qué en las fuentes oficiales, prueba otra vía y guarda lo que funcionó; un fallo solo cuenta como resuelto cuando un análisis posterior lo demuestra |
| 🎯 | **Lo que de verdad te afecta** | de cada CVE, si aquí se dan las condiciones: con la frase de quien mantiene el paquete, su enlace y lo comprobado en cada equipo. Sin prueba, queda por determinar |
| ↩️ | **Volver atrás** | cada cambio lleva su botón, y antes de confirmar dice qué vuelve y qué datos se perderían |
| 🛟 | **Guardián** | un programa aparte vigila a Atalaya y, si una versión falla, vuelve a la anterior sin Internet ni Telegram |
| 🩺 | **Diagnóstico con IA** | si una web da errores 5xx, la IA investiga el porqué y te lo cuenta; si la causa está en el código, abre un PR con el arreglo |
| ☁️ | **Cloudflare** (opcional) | detalle de ataques bloqueados; sin él, los intentos que ve Nginx Proxy Manager |

**Cloudflare, OPNsense y Nginx Proxy Manager no son obligatorios.** Cada dato sale de la mejor
fuente que tengas, y lo que no usas no aparece. Se pueden conectar más adelante y los paneles se
rehacen solos ([qué cambia sin cada uno](GUIA.md#qué-se-ve-sin-opnsense-cloudflare-o-nginx)).

<p align="center">
  <img src="docs/telegram-resumen.png" alt="Resumen diario en Telegram, con datos inventados" width="360">
  <br><sub>Resumen diario en Telegram (datos inventados).</sub>
</p>

## 🧭 Cómo funciona

```mermaid
flowchart TD
    C["📦 Tus contenedores e imágenes"] -->|métricas, registros e inventario| M["📊 Monitoring<br/>Grafana · Trivy"]
    G["🐙 Tus repositorios"] --> A["🤖 Agentes"]
    M -->|parches de madrugada| C
    M -->|avisos| T["📱 Telegram"]
    A -->|propuesta| T
    T -->|tú pulsas| D["🚀 Snapshot y despliegue"]
    D --> C
```

### 🕓 Un día cualquiera

| Hora | Qué pasa |
|---|---|
| 01:00 | propuestas: rama, cambios comprobados y botón en Telegram (de noche: son lo más pesado) |
| 04:00 | parches de seguridad y revisiones estables de Debian, con marcha atrás si algo deja de funcionar |
| 06:00 | análisis de vulnerabilidades de todo |
| 07:00 | repaso de las dependencias de tus proyectos |
| 09:00 | resumen del día en Telegram |
| 04:30 | lo que pasó la prueba en un clon, si lo has activado (la hora se elige con `horario`) |
| domingo, desde las 09:00 | se restauran y comparan las copias, si tienes activado el clon de pruebas |
| cada hora | se analiza lo nuevo o cambiado |
| cada 6 horas | se buscan parches, versiones nuevas, aplicaciones nuevas y correcciones que antes no existían |

Los horarios del análisis, los parches y los agentes se cambian en el menú. Lo pesado va con
prioridad baja, con tope de CPU y espera a que el nodo esté tranquilo
([ADR 0004](ADRs/0004-el-trabajo-pesado-cede.md)).

### 🩺 Cuando una web falla

1. Telegram te avisa de que una web de las que vigila Monitoring da errores 5xx.
2. La IA lee el estado de los contenedores, las líneas de error recientes y las rutas que fallan
   (sin IP, correos, contraseñas ni tokens) y manda en el mismo chat la causa probable, qué hacer
   y con cuánta confianza.
3. Si dice que la causa está en el código de tu proyecto, el agente prepara un arreglo, comprueba
   que las pruebas y la compilación no empeoran y abre un **PR**. Nunca lo integra ni lo
   despliega: eso es cosa tuya.

Sabe arreglar npm, Python, Go, Java, PHP, Ruby y Rust. Si no puede comprobar el cambio, el PR sale
en borrador y lo dice. Es una hipótesis de una IA: puede equivocarse. Detalles y cómo apagarlo en
la [guía](GUIA.md#diagnóstico-de-errores-5xx-opcional).

### 🚦 Qué hace solo y qué te pregunta

| ✅ Solo | ✋ Con tu botón | 📣 Solo avisa |
|---|---|---|
| parches del sistema, con snapshot | desplegar tu código | imágenes de bases de datos con versión nueva (sin clon de pruebas) |
| análisis e inventario | actualizar una aplicación o una imagen | fallos críticos sin corrección, y cuándo sale |
| vigilar caídas y picos de tráfico | integrar lo que haya escrito la IA | si un fallo sin arreglo te afecta |
| diagnosticar errores 5xx y abrir un PR con el arreglo (máx. 2 al día) | integrar ese PR y desplegarlo | |
| 🧪 probar en un clon sin red lo que más riesgo tiene (opcional) | parches del propio Monitoring | el almacenamiento del nodo se está llenando |
| 🌙 a las 04:30 o a la hora que elijas, aplicaciones e imágenes que pasaron esa prueba, también las de Monitoring (opcional, apagado) | Grafana y los saltos grandes de versión de Monitoring | |
| 🧹 quitar programas que nadie usa y tienen fallos sin corregir (opcional) | cambiar la versión de una base de datos o de Debian | lo que lleva una semana sin avanzar, y por qué |
| 🔁 integrar y desplegar las propuestas que solo cambian versiones y pasaron la prueba (opcional) | | el balance de fallos de cada semana |
| 💾 comprobar que las copias se pueden restaurar (opcional) | | una copia que no vale |
| deshacer lo que no queda bien o se cortó a medias | desbloquear lo que no se pudo deshacer | |

**Si algo no queda bien y no se puede deshacer, ese contenedor se bloquea**: no recibe ningún cambio
más, ni solo ni con botón, hasta que digas que lo has revisado. Un reinicio no lo desbloquea. Todo lo
que se hace queda apuntado con su motivo, su duración y su resultado
([ADR 0006](ADRs/0006-una-sola-politica.md), [ADR 0007](ADRs/0007-historial-y-recuperacion.md)).

Con `/pausar 24h` nada cambia solo durante ese tiempo; tus botones, los avisos y las copias siguen. También
puedes dejar contenedores fuera de todo lo automático (**Contenedores que no se cambian solos**).

## 🧰 Qué necesitas

- Un nodo **Proxmox VE** con acceso como `root` a su Shell e Internet.
- Almacenamiento de contenedores **con snapshots** (LVM-Thin, ZFS o Btrfs) y un almacenamiento
  `local` para plantillas.
- Libre para Monitoring: **32 GB de disco, 4 GB de memoria y 4 núcleos**.

| Si marcas | Además necesitas |
|---|---|
| Avisos por Telegram | un bot de @BotFather y tu ID numérico |
| Detalle de Cloudflare | un dominio, su Zone ID y un token de solo lectura |
| Análisis de CVE y parches | nada: Atalaya instala Trivy |
| Botones | el bot, un token de GitHub de escritura y proyectos con git y docker compose |
| Agentes | otro contenedor (16 GB, 4 GB, 2 núcleos), dos tokens de GitHub y un servidor de IA |

<details>
<summary><b>Opciones de instalación</b></summary>

<br>

La instalación **rápida** coge el siguiente número libre y red por DHCP, y solo pide confirmar.
La **avanzada** pregunta cada dato. Los valores se pueden fijar delante del comando:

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

- **Instalar de cero** crea un contenedor Debian 13 para Monitoring y, si marcas los agentes,
  otro. No reutiliza números en uso y enseña lo que va a crear antes de empezar.
- **Adoptar** lee una instalación ya hecha y escribe su configuración. No reinstala nada.

</details>

## 🔐 Claves y seguridad

- Cada instalador pide sus claves sin mostrarlas y las guarda en el equipo que las usa. La
  configuración (`/etc/atalaya/config.json`) no contiene ninguna.
- Los agentes usan un servidor de IA compatible con la API de Anthropic (por ejemplo, OmniRoute)
  y un token de GitHub limitado a tus repositorios. Lo que escriba la IA **no se
  integra sin tu botón**; lo que solo cambia versiones, solo si lo activas.
- No publiques en Internet Grafana ni el puerto 9443.

## 🧱 Limitaciones conocidas

- **Investigar todos los fallos lleva tiempo.** La primera pasada depende de la cuota de tu IA y puede
  durar semanas. El panel enseña cuántos quedan sin mirar.
- **La IA todavía se queda a menudo sin decidir.** En el examen de la 1.0, con 12 problemas al azar que
  nadie había mirado, acertó 4 y en 5 no llegó a una conclusión. En los otros 3 dijo que el paquete ya no
  estaba, y era cierto, pero cuentan como fallo porque la clave era anterior. No dio por verificado nada
  falso. Lo que no decide queda pendiente y a la vista; por eso `actua` viene apagado.
- **Las cifras de autonomía son prudentes:** dicen «sin contrastar» hasta que un análisis posterior
  confirma lo que decidió la IA.
- **Un ensayo no lo ve todo.** El clon no tiene red: lo que dependa de un servicio de fuera se comprueba
  después, en el equipo real, con vuelta atrás.
- **Si se deshace el cambio de una base de datos**, se pierde lo que se guardó desde la copia. El botón
  lo dice antes de hacerlo.
- La app solo funciona donde llegue tu servidor: en casa o con tu VPN.
- Lo que todavía no se ha podido comprobar está en [ROADMAP.md](ROADMAP.md).

## 📚 Más

- [GUIA.md](GUIA.md): paso a paso, con GitHub, Cloudflare, Telegram y OPNsense.
- [ADRs](ADRs): por qué las cosas son como son.
- Pruebas:

  ```bash
  for t in inventory/test_*.py; do python3 -B "$t"; done
  ```

## 📄 Licencia

[MIT](LICENSE). Las bibliotecas incluidas en `v7/root/opt/monitor-compose/app/wheels` conservan
su propia licencia. La app lleva Inter (OFL) y ZXing (Apache 2.0), con sus textos en
`android/licencias`.
