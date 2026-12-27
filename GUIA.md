# Guía de Atalaya, paso a paso

Sigue los apartados en orden. Los marcados como **opcional** solo hacen falta si vas a marcar esa
pieza en el instalador.

En los comandos, cambia lo que va entre `< >` por tu valor, sin los signos.

- [1. Antes de empezar](#1-antes-de-empezar)
- [2. Instalar](#2-instalar)
- [3. Primer acceso y consola de Monitoring](#3-primer-acceso-y-consola-de-monitoring)
- [4. Telegram](#4-telegram-opcional) (opcional)
- [5. Cloudflare](#5-cloudflare-opcional) (opcional)
- [6. OPNsense](#6-opnsense-opcional) (opcional)
- [7. Análisis de CVE y parches](#7-análisis-de-cve-y-parches-opcional) (opcional)
- [8. GitHub](#8-github-opcional) (opcional)
- [9. Servidor de IA](#9-servidor-de-ia-opcional) (opcional)
- [10. Botones de desplegar](#10-botones-de-desplegar-opcional) (opcional)
- [11. Bloqueos, historial y ajustes](#11-bloqueos-historial-y-ajustes)
- [12. Si algo falla](#12-si-algo-falla)

**No necesitas Cloudflare ni OPNsense.** Si no los usas, sáltate los apartados 5 y 6, no marques
**Detalle de Cloudflare** y omite con **o** los pasos 08 y 09 de la consola (y el 05 si no tienes
Nginx Proxy Manager). Atalaya usa otra fuente o no enseña esa parte:
[qué se ve sin cada uno](#qué-se-ve-sin-opnsense-cloudflare-o-nginx).

## 1. Antes de empezar

### En el nodo Proxmox

1. Acceso como `root` a la Shell: en la web de Proxmox, clic en el nodo y **>_ Shell**.
2. Internet. Compruébalo:

   ```bash
   curl -sI https://github.com | head -1
   ```

3. Almacenamiento para contenedores **que admita snapshots** (LVM-Thin, ZFS o Btrfs). Sin
   snapshots no se aplican parches ni despliegues. Míralo en **Datacenter → Storage**.
4. Un almacenamiento llamado `local` con **CT templates** activado. El instalador descarga ahí
   Debian 13.
5. Recursos libres:

   | Contenedor | Disco | Memoria | Núcleos |
   |---|---|---|---|
   | Monitoring (siempre) | 32 GB | 4 GB | 4 |
   | Agentes (opcional) | 16 GB | 4 GB | 2 |

### En tu red

- Los contenedores reciben IP por DHCP (o fíjala con `var_ip`, ver el README). **Reserva la IP de
  Monitoring en tu router** para que no cambie.
- Desde tu red local hay que llegar a Monitoring por el puerto **443**.
- Los equipos vigilados llegan a Monitoring por el **9443**, y Monitoring al nodo por el **8006**.
- **No abras ninguno de esos puertos a Internet.**

## 2. Instalar

En la Shell del nodo:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Pakitoferre89/atalaya/main/instalar.sh)"
```

1. Elige **Instalar de cero** (o **Ya lo tengo montado** si ya usas estos paneles).
2. Marca las piezas con la barra espaciadora. Antes de marcar una, completa su apartado de esta
   guía. Puedes no marcar ninguna y añadirlas después desde el menú.
3. Elige **rápida** o **avanzada**.
4. Revisa el resumen y confirma.

Al terminar salen la dirección de los paneles y cómo ver la clave inicial. Para volver al menú:

```bash
atalaya
```

En los menús: flechas para moverte, **espacio** para marcar, **Tabulador** para ir a los botones,
**Enter** para aceptar.

## 3. Primer acceso y consola de Monitoring

1. Ve la clave inicial (cambia `<CT>` por el número de Monitoring):

   ```bash
   pct exec <CT> -- cat /opt/monitor-compose/runtime/admin
   ```

2. Abre `https://<IP de Monitoring>`. El certificado es propio: el navegador avisará.
3. Entra con usuario `admin` y esa clave, y **cámbiala**.

Cada panel está repartido en **pestañas** (por ejemplo, 01 Resumen tiene «Ahora» y «Detalle»):
lo que hay que atender está en la primera y el resto a un clic. Los enlaces de arriba saltan de un
panel a otro, y en las tablas y tarjetas el texto azul o la cifra abren su detalle. Todas las
tablas se filtran por cualquier columna (el embudo de la cabecera), y el aviso de incidencias de
arriba a la derecha se puede pulsar: lleva al equipo afectado o a la lista.

**Desde el móvil**, al abrir el resumen se salta solo a la vista de teléfono, que tiene las mismas
secciones y subpestañas que el PC. El menú de abajo lleva a Resumen, Equipos, Proxmox y Seguridad;
en **Más** están Tráfico, Cloudflare, Agentes IA y la versión de escritorio. En Equipos, el
desplegable de la lista la ordena por estado, CPU, RAM o disco, y tocar un equipo abre su detalle.
Junto al título, un punto de color dice cómo va Atalaya; tócalo para ver qué está haciendo.

En Android hay una app: mira [La app de Android](#la-app-de-android).

Para tenerla como una app en el iPhone, abre `https://<IP de Monitoring>/d/infra-movil?kiosk` en
Safari y pulsa **Compartir** y **Añadir a pantalla de inicio**. La primera vez puede pedir la clave
otra vez. Si se queda en blanco es por el certificado propio: instálalo en el iPhone y márcalo como
de confianza, o usa una dirección con certificado reconocido.

**Cada cuánto se actualiza cada cosa:**

| Dato | Cuándo cambia en el panel |
|---|---|
| CPU, memoria, estado, webs y conexión | cada minuto |
| Lo que Atalaya está haciendo | en 30 segundos |
| Versiones, parches y CVE de un equipo, si lo ha cambiado Atalaya | al terminar su análisis, que empieza justo después del cambio |
| Un fallo de tus equipos que entra en la lista de explotados de CISA | en la siguiente búsqueda, cada 6 horas |
| Lo mismo, si lo has cambiado tú | en la siguiente revisión, cada hora |
| Todo | en el análisis de las 06:00 |

Los paneles abiertos se refrescan solos cada 30 segundos.

**El indicador de la cabecera** dice si lo que ves está al día:

| Color | Significa |
|---|---|
| 🟢 Sincronizado | no hay nada pendiente |
| 🔵 Actualizando | se está cambiando un equipo |
| 🟣 Analizando | se está comprobando el resultado o llevándolo a los paneles |
| 🟡 Pendiente | una comprobación no ha podido ser y se repetirá sola |
| 🟠 Datos antiguos | Atalaya lleva más de tres minutos sin informar, o un equipo más de 30 horas sin análisis |
| 🔴 Error | varios intentos fallidos; también llega a Telegram |

Al pulsarlo se abre lo que hay en marcha, paso a paso, lo que espera y cuatro fechas distintas: último
análisis, último cambio aplicado, última sincronización y cuándo se refrescó la página. Refrescar
la página nunca hace pasar por actual un dato viejo. En el móvil lo que espera sale junto por hora y por
tipo de trabajo, y aparte lo que espera tu botón. En las gráficas de carga y de fallos, cada cambio
aplicado lleva su marca. Hace falta tener instalados los botones de Telegram (apartado 10).

El CT de Monitoring sale como un equipo más. Sus imágenes también cuentan en los CVE.

Si borras un contenedor en Proxmox, deja de salir en los paneles en cuanto su agente lleva tres
minutos callado. No se borran su clave ni sus informes.

### La app de Android

Es una ventana a **tu** Grafana, para Android 8 o posterior. La app es la misma para todos y no trae ninguna dirección
dentro: la primera vez la vinculas con tu servidor. Sin cuentas, sin servidores intermedios y sin telemetría.

1. **Descárgala** en el móvil: [Atalaya.apk](https://github.com/Pakitoferre89/atalaya/releases/latest/download/Atalaya.apk).
   Android pedirá permiso para instalar una app que no viene de su tienda. Al lado está su suma SHA-256.
2. **Saca el QR**: escribe `atalaya app` en la Shell del nodo, o `/app` en el chat del bot. También sale al terminar la
   instalación.
3. En la app, **Escanear código QR**. Si el QR lo tienes en ese mismo móvil (por ejemplo, en Telegram), guarda la imagen y
   usa **Elegir una imagen con el QR**. Con **Configuración manual** basta la dirección.
4. **Compara el código** que enseña la app con el que sale en la Shell del nodo al escribir `atalaya app`. Si es el mismo,
   acepta y entra con tu usuario de Grafana.

El QR lleva la dirección, un nombre y la huella de la clave pública de tu servidor. Nada de eso es secreto ni deja entrar, y por
eso no caduca. El código, en cambio, compáralo siempre con el de la Shell y no con el que venga junto al QR: quien pudiera
cambiar el QR cambiaría también ese.

| Qué pasa | Qué hace la app |
|---|---|
| Renuevas el certificado propio con la misma clave (Atalaya lo hace así) | nada: sigue funcionando |
| Contesta un servidor con otra clave | no entra ni envía nada, y te lo dice. Si la has cambiado tú, vuelve a vincularlo |
| Tienes un certificado reconocido (Let's Encrypt o similar) | lo comprueba como un navegador y no pide comparar el código. Sus renovaciones no se notan |
| El certificado pasa de propio a reconocido, o al revés | no lo acepta hasta que vuelvas a vincular |
| Estás fuera de casa | necesita tu VPN o tu propia dirección HTTPS. Atalaya no abre ningún puerto |

En **Más › Servidor vinculado** puedes cambiar de servidor o desvincular: se cierra la sesión en Grafana y se borran las
cookies, la caché y la configuración. Las versiones nuevas se instalan encima y conservan la vinculación.

«Abrir panel», en Telegram, abre el navegador, no la app. Para compilarla tú: `python android/hacer_apk.py CARPETA`, en
Windows. La primera vez crea en esa carpeta la clave que la firma; guárdala, porque sin ella no podrás actualizarla.

### Tu IP pública

Atalaya pregunta a un servicio de fuera desde qué dirección le llegas. Como todo sale por tu router, esa es la suya, aunque
Proxmox sea un equipo más de la red. Se ve en el resumen y, en el móvil, en la línea «Conexión». Si cambia, llega una tarjeta con
la anterior y la nueva.

- Si tu operador comparte una dirección entre varios clientes (CG-NAT), la que se ve es la del operador.
- Si Proxmox recibe su red por DHCP, puede que no salga la dirección local del router. La pública, sí.

### Qué se ve sin OPNsense, Cloudflare o Nginx

| No tienes | Qué hace Atalaya |
|---|---|
| OPNsense conectado | pregunta a Proxmox cuál es el router y prueba cada minuto, por separado, **router, Internet y DNS**. Salen en el mapa y en la tarjeta de la IP, y avisan por Telegram si fallan |
| OPNsense o pfSense como máquina de Proxmox | el tráfico es el del nodo entero y se llama «Tráfico del nodo»: incluye tu red local, no solo Internet |
| Cloudflare | los intentos de ataque se leen del registro de Nginx Proxy Manager, con IP y país. La sección se llama «Ataques» |
| Nginx Proxy Manager | no salen las webs, su disponibilidad ni el tráfico |
| Ni Cloudflare ni Nginx | tampoco sale la sección de ataques |

- **Nginx avisa, no bloquea.** Son intentos que han llegado a tu casa y nadie los está parando; los paneles
  y la tarjeta lo dicen. Si una web tuya respondió con éxito a uno, sale en rojo.
- Se cuentan las rutas que buscan los atacantes y las respuestas 403, 429 y 444. Una respuesta 401 no:
  muchas aplicaciones la dan en uso normal.
- Si algo que sí tienes deja de funcionar no desaparece: sale en rojo.
- Al añadir o quitar Cloudflare o Nginx, los paneles se rehacen solos en menos de una hora.

Los paneles se llenan al conectar tus equipos. Abre la consola:

```bash
pct exec <CT> -- monitoring
```

**Enter** ejecuta el paso marcado, un número salta a ese paso, **o** lo omite y **q** guarda y sale.

| Paso | Qué hace | Qué necesitas |
|---|---|---|
| 01 Red, DNS y recursos | comprueba la red | nada |
| 02 Docker y servicios | espera a que arranque todo | nada |
| 03 Acceso, VLAN y sondas | muestra la dirección y pide tus redes privadas | tus redes, p. ej. `192.168.1.0/24` |
| 04 Proxmox | crea un usuario de solo lectura y conecta el nodo | ver abajo |
| 05 Nginx Proxy Manager | estado y visitas web | solo si usas NPM |
| 06 Agentes LXC | vigila cada contenedor | se instalan desde el nodo |
| 07 Servidores externos | equipos fuera de Proxmox (Debian o Ubuntu) | acceso SSH |
| 08 Cloudflare | bloqueos del WAF | [apartado 5](#5-cloudflare-opcional) |
| 09 OPNsense | estado de las líneas | [apartado 6](#6-opnsense-opcional) |
| 10 Telegram | avisos propios de Monitoring | **omítelo** si usas la pieza de Telegram de Atalaya |
| 11 Verificación general | comprueba todo | nada |

### Pasos 04 a 06: en otra Shell del nodo

```bash
python3 /opt/atalaya/v7/root/opt/monitor-compose/nodo.py
```

- **1**: conecta la API de Proxmox. Crea un usuario con el rol `PVEAuditor` (solo lee).
- **2**: instala el agente en los contenedores que elijas, incluido NPM.
- **0**: salir. Después vuelve a la consola y pulsa Enter.

## 4. Telegram (opcional)

### Crear el bot

1. En Telegram, busca **@BotFather** (con la marca azul) y abre el chat.
2. Envía `/newbot`.
3. Escribe un nombre y después un usuario que termine en `bot`.
4. BotFather te da un **token** (`números:letras`). Es una clave: no la compartas ni la pegues en
   chats o capturas.
5. Abre el chat de tu bot nuevo y envía `/start`.

### Averiguar tu ID numérico

Después del `/start`, en la Shell del nodo. El token no se muestra ni queda en el historial:

```bash
read -rsp 'Token: ' T; echo; curl -s "https://api.telegram.org/bot$T/getUpdates" | grep -o '"chat":{"id":-\?[0-9]*' | head -1; unset T
```

El número que sale tras `"id":` es tu ID. Si no sale nada, envía otro mensaje al bot y repite.

### Instalar

Marca **Avisos por Telegram** y pega el token y el ID cuando los pida.

**Texto o imagen.** En `/etc/atalaya/config.json`, `"telegram_modo"` admite `"grafico"` (por defecto:
todos los avisos y el resumen llegan como tarjeta gráfica), `"auto"` (imagen solo en lo crítico y en
el resumen) o `"texto"`. Se aplica con la opción de actualizar. La imagen lleva un pie breve con lo
que se suele copiar (web, IP, ruta) y los mismos botones; si no se puede dibujar o subir, el aviso
sale en texto. Las tarjetas con botones, las de CVE, los agentes y el diagnóstico también van como
imagen (se dibujan en Monitoring y se redibujan al pulsar). Al instalar se añaden `fonts-inter` (Debian) en el CT de Monitoring y Pillow en la
carpeta de datos del `collector`; su imagen de Docker no cambia.

**Que tus propios fallos no avisen.** Si te equivocas de contraseña desde casa, saltaría «Contraseñas
probadas» con tu propia IP pública. La IP con la que sale Monitoring se aprende sola (las tres
últimas cuentan como tuyas). Para otras (la oficina, el móvil), añádelas en
`/etc/atalaya/config.json`, por ejemplo `"ips_propias": ["203.0.113.7"]`, y ejecuta de nuevo la
instalación de Telegram con la opción de actualizar. Se sigue registrando en los paneles; solo se
deja de avisar.

**Si cambia tu IP pública** llega una tarjeta con la anterior y la nueva, para que revises lo que
apunte a la anterior (DNS, WireGuard). Se comprueba cada 10 minutos, preguntando a Cloudflare o, si no
contesta, a ipify; no cambia nada por sí solo.

## 5. Cloudflare (opcional)

Necesitas un dominio que ya pase por Cloudflare. Los bloqueos que verás son los que hagan tus
reglas de seguridad.

### Zone ID

1. Entra en <https://dash.cloudflare.com> y abre tu dominio.
2. En **Overview**, columna derecha, apartado **API**: copia **Zone ID** (32 caracteres).

### Token de solo lectura

1. Arriba a la derecha, **My Profile → API Tokens → Create Token**.
2. Abajo, **Create Custom Token → Get started**.
3. Nombre: `atalaya`.
4. **Permissions**: `Zone` · `Analytics` · `Read`. Ninguno más.
5. **Zone Resources**: `Include` · `Specific zone` · tu dominio.
6. **Continue to summary → Create Token** y copia el token (solo se muestra una vez).

### Instalar

1. En la consola de Monitoring, paso **08**: pega el Zone ID y el token.
2. En el menú de Atalaya, añade **Detalle de Cloudflare**. Suma IP, ruta y país de cada bloqueo
   (el país se consulta en DB-IP).

## 6. OPNsense (opcional)

1. En OPNsense, **System → Access → Users**: crea un usuario, por ejemplo `atalaya`.
2. Dale solo el privilegio **System: Gateways**.
3. En ese usuario, apartado **API keys**, pulsa **+**. Se descarga un fichero con `key` y `secret`.
4. En la consola de Monitoring, paso **09**: dirección `https://<nombre de tu OPNsense>`, la `key`
   y el `secret`. Si el certificado es de tu propia CA, copia su certificado público a
   `/opt/monitor-compose/runtime/collector/` dentro de Monitoring y responde
   `/etc/infra/<archivo>.pem` cuando pida la CA.
5. Guarda el fichero descargado en tu gestor de claves y bórralo del equipo.

## 7. Análisis de CVE y parches (opcional)

### Instalar

Marca **Análisis de CVE y parches**. Si Monitoring no tiene
[Trivy](https://trivy.dev), el programa que busca las vulnerabilidades, Atalaya lo instala desde su
repositorio oficial.

### Qué hace

| Cuándo | Qué |
|---|---|
| 04:00 | aplica parches de seguridad y revisiones estables de Debian (no de terceros), con snapshot previo y marcha atrás si algo deja de funcionar |
| 06:00 | analiza todos los contenedores |
| cada hora | analiza lo nuevo o cambiado |

Lo que Debian publica entre las 04:00 de un día y las del siguiente no espera: con el botón de
Telegram (que se ofrece tras cada escaneo de 6 horas) se aplica al momento. La tarjeta dice, por
paquete, la versión de la que se parte y a la que se llega y, si el análisis lo sabe, qué fallos
arregla (hasta tres por paquete). Al terminar, el resultado repite qué se instaló. En el panel 06,
«Qué se ha actualizado» y «Parches automáticos» llevan fecha y hora.

**Antes de dejarlo solo**, marca en el menú (**Contenedores que no se cambian solos**) los que no
deben tocarse sin ti: bases de datos, gestores de claves, todo lo crítico. Vale para todo lo
automático: parches, aplicaciones, imágenes y reconstrucciones. Con un botón sí se actualizan. Los
horarios se cambian en **Horarios**.

Cada equipo se comprueba antes y después: servicios caídos, puertos y contenedores. Los contenedores
se miran dos veces, con un minuto de diferencia: uno que se reinicia en bucle o está `unhealthy`
cuenta como caído, y entonces se vuelve atrás. Un parche que falló no se repite hasta que salga otra versión.

**El contenedor de Monitoring** no entra en la noche: sus parches llegan con un botón, con el mismo
snapshot y la misma marcha atrás. Si prefieres que entre, el último de todos:
`"parchear_monitoring": true`.

Con los botones de Telegram instalados, también avisa el día que sale la corrección de un fallo
crítico que no la tenía.

### Cómo sabe que un fallo se ha corregido

- **Se guardan todos.** El resultado completo de cada análisis se queda en el nodo, en
  `/var/lib/atalaya/analisis/`. Los paneles enseñan como mucho 300 avisos por equipo, primero lo más grave,
  y al lado dicen cuántos hay en total. Las decisiones se toman siempre con la lista entera.
- **Cada fallo tiene su ficha:** cuándo se vio, con qué versión, qué lo quitó, cuándo se comprobó y si
  ha vuelto. Reconstruir un contenedor o cambiar de imagen no la borra.
- **Solo está resuelto si un análisis posterior ya no lo encuentra**, porque la versión ha cambiado o porque
  el componente ya no está. Un análisis viejo, incompleto o que ha fallado nunca cuenta como «sin fallos».
- **Si desaparece porque ha cambiado la base de Trivy**, no se apunta como corregido. Para saberlo, se
  vuelve a analizar con la base nueva lo que había antes.
- **Un fallo es un CVE en un componente.** Si está en tres paquetes de la misma imagen cuenta uno; si está
  en dos contenedores, cuenta dos. Paneles y Telegram cuentan igual.

- **Antes de aplicar, se comprueba uno a uno.** En el clon se analiza lo que quedaría y se compara con lo que
  hay: no basta con que baje el total. Si el fallo que se quería quitar sigue, si entra uno igual de grave o
  uno que ya se está explotando, o si algo no se ha podido analizar, espera tu botón.
- **Y otra vez en el equipo de verdad.** Lo que la prueba dijo que desaparecería se exige en el análisis
  de después. Si sigue ahí, la tarjeta lo dice y el fallo queda abierto.

Tras cada cambio, Telegram dice cuántos fallos se han eliminado, cuántos quedan y si ha entrado alguno. Si el
análisis o los paneles fallan en ese momento, el cambio **no se repite**: queda apuntado y se vuelve a
intentar al minuto, a los 5, a los 15 y después cada hora, también tras reiniciar el nodo.

### Investigar por qué algo no se arregla

Con `investigacion` activa, Atalaya junta lo que sigue mal y se lo pregunta a tu IA: pruebas que no pasan,
cambios deshechos, errores que se repiten y fallos de seguridad que siguen ahí, también los que esperan a que
Debian publique una corrección. Empieza por lo que se está explotando, aunque Debian lo llame «bajo»; sigue
por lo que puede tener arreglo y, a igualdad, por lo que afecta a más equipos.

- **Se miran todas las gravedades.** Lo medio, bajo y sin gravedad conocida se junta por paquete de origen y
  distribución. Una de cada cuatro investigaciones es para lo menos grave que más lleva esperando, aunque sigan
  llegando críticos.
- **Primero, sin gastar IA.** Se lee poco a poco la ficha de cada CVE en la página de quien mantiene el paquete. Solo se
  cierra algo así si la cita está en su página y la condición se ha comprobado en ese equipo. Hoy lo cumple
  `linux-libc-dev`: son ficheros de cabecera del núcleo, no el núcleo que se ejecuta, que es el del nodo.
- **Cuánto falta se ve** en Investigaciones y en `/estado`: determinados por reglas y por la IA, investigados sin poder
  determinarlo y por qué, sin investigar por gravedad y desde cuándo, paquetes y cola de cada día. La fecha de la
  primera pasada solo sale con siete días de datos y si la cola baja.

- **Mientras investiga, solo mira.** La IA elige entre una lista cerrada de consultas de lectura y las
  respuestas salen sin claves, IP ni correos.
- **Lo que decide, según `actua`.** Apagado, se guarda y se enseña, pero no se hace nada. Encendido, Atalaya
  lo lleva por los caminos de siempre: vuelve a probar en un clon, reconstruye la imagen, pide el cambio en un
  PR u ofrece quitar un paquete que sobra. Pasa por las mismas pruebas, horas y botones que lo demás; la IA no
  puede saltarse ninguno. Un mismo remedio se intenta dos veces como mucho.
- **«actua» se abre por pasos, en `etapas`.** Sin decir nada solo vale `documentar`: apunta lo que no se puede
  hacer solo y lo que espera, y te avisa. `ensayos` añade probar en un clon y reconstruir imágenes; `propuestas`,
  pedir cambios en un PR; `tarjetas`, ofrecer quitar lo que sobra. Ejemplo: `"etapas": ["documentar", "ensayos"]`.
  El panel 08 las enseña todas, abiertas o no, con lo que falta de cada una.
- **Antes de hacer algo, vuelve a mirarlo.** Versiones instaladas, configuración, estado del fallo, página oficial,
  propuestas abiertas, bloqueos y sitio en disco. Si algo ha cambiado, la decisión queda obsoleta y se investiga otra
  vez. Si algo no se deja leer, no se ejecuta y se mira más tarde.
- **Encender `actua` no suelta lo acumulado.** Lo decidido antes pasa entero por esa comprobación y va de uno en uno.
- **Lee las fuentes oficiales.** Qué dice de cada CVE quien mantiene el paquete (Debian, Ubuntu, Alpine, Red
  Hat…), NVD, CISA, OSV, avisos de GitHub, notas de versión y documentación. Es una lista cerrada, se lee desde un
  proceso que no llega a tu red y fuera solo salen nombres públicos: CVE, paquete, versión y repositorio.
- **Tiene que demostrarlo.** Una conclusión sin pruebas vistas en la investigación, o que se contradice, se
  rechaza. Si deja de averiguar cosas nuevas, se corta sola.
- **La confianza la pone Atalaya, no la IA.** «Verificado» exige la frase de quien mantiene el paquete y la condición
  comprobada en cada equipo. Los otros niveles son documentado, probable, contradictorio e indeterminado.
- **Para pedirte ayuda** tiene que haber estudiado todas las salidas y decir qué le ha faltado. Si es una fuente, la
  propone; añadirla es cosa tuya.
- **No lo da por resuelto ella.** Cada caso fija al empezar qué lo demostrará: que un análisis posterior ya
  no encuentre el fallo, o que la misma prueba salga bien después.
- **Aprende.** Lo averiguado se guarda como hipótesis y pasa a verificado cuando se demuestra. Si cambia la
  versión o el equipo, deja de valer y se vuelve a mirar.
- **No gasta en lo que ya ha pasado.** Un error de la propia Atalaya solo se investiga mientras se repite con la versión
  en uso; si deja de salir, espera sin consultar y se cierra a los dos días. Cada caso concluido solo se vuelve a mirar
  si cambia algo o al cumplirse su plazo.
- Si la IA no contesta, el caso espera 15 minutos, 1 hora y 6 horas. Si ha llegado a su límite de uso, espera hasta la
  hora que ella diga y **sigue la conversación donde estaba**, salvo que mientras tanto se haya resuelto o haya cambiado.
- **Lo urgente va antes.** Averías y cambios programados; después lo explotado, crítico y alto; después lo menos grave,
  y al final los exámenes. Se guarda una parte de la cuota (`reserva`, 25 %) para lo primero, y de madrugada la IA se
  deja libre para los cambios de las 07:00.

**Cada día a las 08:30** repasa la noche: qué cambió, qué falló, qué sigue pendiente y qué tarea no se ha
ejecutado, y puede investigar tres casos más de su límite diario. El informe de las 09:00 en Telegram lo resume.

En el panel **08 · Agentes** se ve todo:

| Pestaña | Qué enseña |
|---|---|
| Hoy | fallos eliminados y verificados, investigaciones abiertas, las que se resolvieron sin intervención, lo que espera tu botón y lo bloqueado |
| Investigaciones | qué mira, desde cuándo, por qué, fuentes con su enlace y su fecha, qué se ha comprobado en cada equipo, alternativas, qué ha decidido y qué falta |
| Autorreparación | cada corrección y si un análisis posterior la confirma; lo que ha vuelto y lo deshecho |
| Aprendizaje | soluciones verificadas, reutilizadas y las que ya no valen; qué le falta para resolver más, fuentes que propone y lo que tuvo que arreglar una persona |

**Cuánto resuelve sola.** Cada investigación de los últimos 30 días cae en un solo grupo: correcta por sí misma, con
pistas del historial, con tu ayuda, incorrecta, incompleta, error del proveedor o sin contrastar. «Correcta» exige que lo
confirme algo que no sea la IA, como un análisis posterior. Lo que no nos afecta va aparte.

### Que Atalaya no moleste a los demás

Los clones, los análisis y las copias comparten disco con todo lo demás. Mientras duran:

- **Se mide** cada 5 segundos cuánto esperan los otros equipos por disco, memoria y procesador, comparado con justo antes
  de empezar.
- **Primero, más despacio.** Si alguien lo nota, baja la velocidad y no empieza nada nuevo.
- **Después, parar la prueba.** Si sigue igual o un servicio deja de contestar, el clon se para y se borra. Se repite
  otro día y no cuenta como prueba fallida.
- **Un cambio en un equipo de verdad no se corta nunca a medias.** Se mide y se apunta.
- Cada incidente dice qué se hacía, quién lo notó y qué se hizo. Está en **Autorreparación**, en «Impacto de Atalaya en el nodo».

**Uno primero.** Cuando la misma limpieza toca en varios equipos, empieza por el que menos lleva, espera a que un análisis lo
confirme y sigue de uno en uno. Si uno sale mal, los demás no se tocan: su tarjeta conserva el botón y se investiga la
causa. Los parches de la madrugada hacen lo mismo: el que se deshace en un equipo no se instala esa noche en los demás.

Si los datos tienen más de siete horas, la pestaña lo dice en vez de parecer al día. Los casos están en
`/var/lib/atalaya/investigaciones.json` y lo aprendido en `memoria.json`.

### Lo que de verdad nos afecta

Trivy avisa por la versión: no sabe si en tu equipo se dan las condiciones del fallo. En **06 · Seguridad**, la
pestaña **Nos afecta** reparte los mismos fallos en tres, que siempre suman el total:

| Grupo | Qué hace falta |
|---|---|
| Nos afectan | lo dice quien mantiene el paquete **y** se ha comprobado en ese equipo |
| No nos afectan | lo dice quien mantiene el paquete **y** se ha comprobado en ese equipo |
| Por determinar | todo lo demás: lo que solo está documentado, lo que se contradice y lo que nadie ha mirado |

- Se filtra por equipo, contenedor, imagen, proyecto, paquete y CVE. En el móvil, con el buscador.
- «Con documentación, falta comprobar en el equipo» son los que ya tienen fuente oficial y solo esperan esa comprobación.
- Las demás pestañas siguen contando todo. «No nos afecta» no quita el fallo ni baja su gravedad.
- La etiqueta se retira sola si cambia la versión, lo que dice la fuente, la configuración o el catálogo de CISA.
- Al principio casi todo está por determinar. Va bajando según se investiga.

### De dónde salen los CVE

| Qué se analiza | Fuente |
|---|---|
| Sistema, imágenes Docker y programas a mano | [Trivy](https://trivy.dev), instalado solo en Monitoring. Su base (`trivy-db`, de Aqua Security) reúne el rastreador de seguridad de Debian, el de Alpine, la GitHub Advisory Database y NVD, y se renueva sola cada día al analizar |
| Dependencias de tus proyectos | `npm audit` (GitHub Advisory) y, para Python, PyPI y OSV.dev |

Que un fallo tenga o no corrección lo dice la versión corregida que publica cada fuente: si
Debian aún no ha corregido un fallo, sale «sin corrección publicada» aunque otros sí lo hayan hecho.

Encima de eso, el panel **06** tiene una fila **Qué importa primero**:

- **Explotados activamente:** CVE de tus equipos que están en el catálogo
  [KEV de CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Si entra uno, llega un
  aviso a Telegram que empieza por **qué hacer** (nada todavía, parches nocturnos, botón o imagen
  nueva) y sigue, por cada CVE, con dónde está, cómo se arregla y sus enlaces a OSV, NVD y al
  catálogo de CISA, donde está la descripción. El aviso recuerda que KEV significa «usado en ataques
  en el mundo», no que te estén atacando a ti.
- **Probables:** CVE con EPSS (la estimación de [FIRST](https://www.first.org/epss)) de 10 % o más.
- **Otra fuente sí tiene arreglo:** críticos y altos que Trivy da sin corrección y para los que
  [OSV.dev](https://osv.dev) conoce una versión corregida. Es una pista para mirar: la versión puede
  no existir todavía para tu distribución.
- **Base de datos:** horas desde la última actualización de Trivy. Con más de 72 h se pone en rojo y
  avisa Telegram, porque con datos viejos un «limpio» no vale.

Pincha en cualquiera de las tres primeras tarjetas y se abre la tabla **Detalle de qué importa
primero** con los CVE que hay detrás: equipo, contenedor, paquete, versión instalada y su EPSS, cada
CVE con enlace a su ficha. El selector **Detalle** de arriba cambia de tipo. La tabla muestra los 30
más probables de cada tipo en cada equipo; el número de la tarjeta es siempre el total exacto.

Solo se descargan listas públicas y a OSV.dev solo se envía el identificador del CVE. Si no hay
red se usa la última copia; si tiene más de 7 días el panel dice **sin datos**, que no significa
«ninguno».

### Por qué siguen apareciendo fallos

Los paneles **06 · Seguridad** y **08 · Agentes** reparten los fallos críticos y altos según quién
los puede arreglar:

| Causa | Quién lo cierra |
|---|---|
| Sin corrección publicada | si el programa sobra, se quita; si no, nadie todavía. Atalaya avisa cuando salga |
| Parche del sistema | el parche de las 04:00 |
| Imagen propia | el agente propone la versión nueva, o se reconstruye |
| Imagen de terceros | la imagen nueva de su creador |
| Programas a mano | la versión nueva del programa, si Atalaya lo conoce |

Con los botones instalados, `/pendientes` dice cuántos hay de cada tipo y quién los quita, y los lunes llega
el balance de la semana. Lo que tiene corrección y lleva siete días sin moverse se avisa, con el motivo
([ADR 0011](ADRs/0011-cada-fallo-tiene-quien-lo-quite.md)). No llegará a cero: OpenSSH, Python o SQLite hacen
falta y esperan a Debian.

### Quitar lo que sobra

Las plantillas de Proxmox traen utilidades que casi nadie usa dentro de un contenedor (`dig`, `host`, `vim`,
`telnet`, `reportbug`) y acumulan fallos que Debian no corrige. Atalaya las desinstala cuando tienen
alguno:

- solo las de una lista corta, y solo si `apt` confirma que no arrastran nada más;
- con prueba en un clon, snapshot, comprobación y marcha atrás. Con `automatico`, solas; si no, con botón;
- en el contenedor de los agentes, también los lenguajes que ningún repositorio usa. Si un día hacen falta,
  el agente los instala;
- en un contenedor que pasó de una versión de Debian a otra, los paquetes que quedaron de la anterior. Figuran
  con corrección, pero es la de la versión nueva: ningún parche se la pondría. Solo si nada actual los usa;
- en Nginx Proxy Manager y Vaultwarden de Community Scripts, los compiladores, que solo se usan al actualizar.
  Vuelven solos antes de cada versión nueva.

Si echas alguna en falta: `apt install vim`. Para que un contenedor no se toque, ponlo en `no_parchear`.

Un contenedor en una versión anterior de Debian, sin aplicaciones ni Docker, recibe además una tarjeta para
pasar a la siguiente, ya probada en un clon. Esa siempre espera tu botón.

### Aplicaciones nuevas

No hace falta apuntarlas. Cada seis horas se buscan proyectos de Docker Compose y programas de Community
Scripts que Atalaya sepa actualizar, y se dice qué se ha encontrado. Los de terceros se vigilan desde ese
momento. Si es un proyecto tuyo de GitHub, hay que [añadirlo](#instalar-3): el agente necesita permiso para
escribir en ese repositorio.

El 08 solo revisa las dependencias de tus proyectos; su fila **Fuera de tu código** muestra lo
demás y enlaza al 06, para que un cero ahí no parezca que no queda nada.

## 8. GitHub (opcional)

Lo usan los agentes de dependencias y los botones de desplegar. Tus repositorios necesitan
`package.json` con `package-lock.json`, o `requirements.txt` con versiones fijadas (`==`).

Crea **dos** tokens. En GitHub: tu foto → **Settings → Developer settings → Personal access
tokens → Fine-grained tokens → Generate new token**.

| Campo | Token de lectura | Token de escritura |
|---|---|---|
| Token name | `atalaya-lectura` | `atalaya-escritura` |
| Expiration | la que quieras; apunta la fecha | igual |
| Repository access | **Only select repositories** | los mismos |
| Contents | **Read-only** | **Read and write** |
| Pull requests | sin acceso | **Read and write** |

`Metadata: Read-only` se marca sola. No des más permisos. Cada token se muestra una sola vez:
guárdalo en tu gestor de claves. Si se te escapa uno, bórralo en esa misma pantalla y crea otro.

Cuando caduquen, en el menú: **Cambiar claves de una pieza**.

## 9. Servidor de IA (opcional)

Los agentes necesitan un servidor compatible con la API de Anthropic (`/v1/messages`)
que use su propio modelo si la petición no nombra ninguno, como [OmniRoute](https://github.com/diegosouzapw/OmniRoute). Atalaya **no lo
instala**. Ten a mano:

- la dirección, p. ej. `http://<IP>:20128`
- una clave de ese servidor

Solo se piden la dirección y la clave: el modelo se configura en el servidor. El contenedor
de agentes debe poder llegar a esa dirección.

**Que diga cuánta cuota queda (opcional).** Sin esto, Atalaya lo estima con los límites a los que ya ha llegado; uno que después se supera deja de contar. En OmniRoute:

1. Activa `QUOTA_SELF_PANEL` en su configuración y reinícialo.
2. Añade el proveedor a sus cuotas compartidas.
3. Da a la clave de Atalaya los permisos `self:usage` y `self:account-quota`. Solo dejan leer su propio uso.

Atalaya lo nota solo en unas horas y el panel pasa de «estimación» a «dato».

### Instalar los agentes

Marca **Agentes de dependencias**. Pedirá, en este orden:

1. repositorios a revisar (`usuario/repositorio`, separados por espacios) y el token de **lectura**
2. repositorios para proponer cambios, el token de **escritura**, la dirección y la clave de la IA

Los agentes proponen cambios en una rama. De fábrica, **nada se integra sin que tú lo apruebes**. Si activas
[que se actualice solo](#que-se-actualice-solo-opcional), entran solas las propuestas que únicamente cambian
versiones y han pasado la prueba en un clon.

### Diagnóstico de errores 5xx (opcional)

Si una web empieza a dar errores del servidor, Telegram ya avisa. Con esto, la IA además investiga
el porqué y lo manda en un segundo mensaje: causa probable, la línea que la apoya, qué hacer,
urgencia y confianza. Es una **hipótesis**, no ejecuta nada ni toca ningún contenedor.

Funciona con cualquier web publicada que Monitoring vigile: se mira a qué dirección apunta
(la que Nginx Proxy Manager tiene como destino) y se investiga el contenedor del nodo que tenga
esa IP. Si la web apunta a algo que no es un contenedor de este nodo, no se investiga. Se apaga con
`"ia_diagnostico": false` en `/etc/atalaya/config.json`. Si quieres fijar a mano qué hay detrás de
un dominio, con el nombre que tiene en `despliegues`:

```json
"webs": {"mi-web.example.com": "mi_proyecto"}
```

Qué ve la IA: el estado de los contenedores de ese proyecto, las líneas de error recientes de sus
logs y las rutas que dieron 5xx (método, ruta y número de veces). Antes de salir del nodo se quitan
las direcciones IP, los correos, las contraseñas, los tokens y cualquier cadena larga que se les
parezca. No ve el tráfico (IP ni navegador de quien visita). Como mucho 6 diagnósticos al día, y
solo de errores de menos de una hora. La clave del servidor de IA no sale del contenedor de agentes.

**Arreglo propuesto.** Si la IA concluye que la causa está en el código del proyecto (lo dice en
la última línea: «Arreglo en código: sí») y el proyecto tiene `repo` en `despliegues`, el agente
abre solo un PR con el arreglo: primero llega el diagnóstico y, cuando el PR está listo (unos
minutos), ese mismo mensaje se completa con el enlace. Máximo 2 PR automáticos al día; pasado el
tope, o con `"ia_arreglo_automatico": false` en `/etc/atalaya/config.json`, el mensaje trae en su
lugar un botón **Proponer arreglo** que lo hace al confirmarlo. En ambos casos, el agente clona el
repositorio, deja que la IA
prepare el cambio mínimo, comprueba que las pruebas y la compilación del proyecto no empeoran y
abre un PR en una rama `agente/arreglo-…`, con el diagnóstico en la descripción. **No integra ni
despliega nada**: eso sigue siendo cosa tuya, con los botones de siempre. Si no hay cambio, si las
comprobaciones empeoran o si ya hay una propuesta del agente abierta, no abre otro PR y te lo
cuenta. Si la causa no está en el código (disco, red, datos), no sale el botón.

Tecnologías que sabe arreglar y cómo comprueba cada una (siempre con un usuario sin privilegios,
sin acceso al token de GitHub ni a la clave de la IA):

| Tecnología | Se reconoce por | Comprobaciones |
|---|---|---|
| npm | `package.json` + `package-lock.json` | `npm ci` y los scripts de prueba y compilación |
| Python | `requirements.txt` | entorno nuevo, `pip check`, compilar e importar la app |
| Go | `go.mod` | `go build`, `go vet`, `go test` |
| Java (Maven) | `pom.xml` | `mvn test` |
| Java (Gradle) | `gradlew` | `./gradlew test` |
| PHP | `composer.json` | `composer install`, `php -l` de cada fichero y `composer test` si existe |
| Ruby | `Gemfile` | `bundle install`, `ruby -c` de cada fichero y `rake test` si hay Rakefile |
| Rust | `Cargo.toml` | `cargo build` y `cargo test` |

Para comprobar Go, Java, PHP, Ruby y Rust, el equipo de agentes necesita sus compiladores. El
instalador te pregunta si los instalas (unos 3 GB); a mano:
`python3 /root/propuesta.py lenguajes` dentro del equipo de agentes. Si falta la herramienta, o la
tecnología no se conoce (por ejemplo .NET, que no está en Debian), el cambio sale como **PR en
borrador, marcado como sin comprobar**, y el mensaje de Telegram lo dice.

## 10. Botones de desplegar (opcional)

Hace falta el bot del [apartado 4](#4-telegram-opcional) y el token de escritura del
[apartado 8](#8-github-opcional).

### Requisitos de cada proyecto

- Está en un contenedor como **clon de git**, desplegado con **docker compose**.
- `git fetch` funciona ahí como `root` **sin pedir contraseña**.
- No tiene cambios hechos a mano sin guardar.

Para un repositorio privado, usa una clave de solo lectura (*deploy key*):

1. Dentro del contenedor del proyecto:

   ```bash
   ssh-keygen -t ed25519 -f /root/.ssh/id_ed25519 -N ''
   ```

   Si ya existe, responde `n` y usa la que hay.

2. Muestra la parte **pública** y cópiala:

   ```bash
   cat /root/.ssh/id_ed25519.pub
   ```

3. En GitHub, repositorio → **Settings → Deploy keys → Add deploy key**. Pégala y **no** marques
   *Allow write access*. Cada repositorio necesita su propia clave.
4. Comprueba, en la carpeta del proyecto, que la dirección es SSH
   (`git@github.com:usuario/repositorio.git`) y que funciona:

   ```bash
   git remote -v
   ```

   ```bash
   git fetch
   ```

### Instalar

1. Añade la pieza **Botones** y pega el token del bot, tu ID y el token de escritura.
2. En el menú, **Añadir un proyecto que se despliega**: repositorio, contenedor, carpeta, servicios
   de compose y espacio libre necesario.

**Comprobar también la web (opcional).** Después de desplegar se mira que el contenedor esté sano. Si
al proyecto le pones `"url"` en su entrada de `despliegues` de `/etc/atalaya/config.json`, además
se pide esa página y los primeros ficheros `.js` y `.css` que enlaza, **desde dentro del
contenedor**: sirve `http://localhost:PUERTO/ruta`, no hace falta la dirección pública. Elige una
página que responda **sin iniciar sesión** (una que dé 401 contaría como caída) y que cargue sus
propios ficheros, por ejemplo `http://localhost:3000/login`. Solo se exige lo que ya respondía antes
de desplegar: si esa dirección no respondía, se omite y la tarjeta final lo dice. Si falla después,
vuelven el código y las imágenes de antes.

Antes de desplegar se hace un snapshot. Al reconstruir se descarga la imagen base más reciente
(`--pull`); si algo no arranca, vuelven el código y las imágenes de antes. Las imágenes de bases
de datos no se tocan.

Cuando no hay dependencias que subir, propone una vez que cada `Dockerfile` actualice el sistema
de su base (y `npm`) al construirse. Desde entonces cada despliegue recoge las correcciones.

Mientras una aplicación se actualiza o un proyecto se construye, su contenedor recibe más núcleos,
memoria y swap (`recursos_actualizar`: 4 núcleos, 6 GB de RAM y 2 GB de swap por defecto) y, pase
lo que pase, vuelve a lo que tenía. Como se hace de uno en uno, nunca hay dos subidos a la vez.

- Nunca baja algo que ya fuera mayor.
- No pide más núcleos de los que tiene el nodo, ni la RAM que no sobra (deja 1 GB de margen). Si
  no puede saberlo, no sube la memoria.
- Una aplicación concreta puede tener sus propias cifras en `apps_recursos`, con un juego
  `actualizar` y otro `normal` al que vuelve siempre.
- Si no consigue devolverlos, lo avisa por Telegram con las cifras para ponerlas a mano.
- Los parches de las 04:00 no suben nada.

Si un fallo grave no se arregla subiendo la versión, la IA lee el código y dice si te afecta, no
lo parece o no se puede saber. Es una opinión: el fallo sigue contando. Si el paquete está
abandonado y conocemos su sucesor, propone el cambio y te dice qué probar.

Las imágenes de terceros (bases de datos y demás) no se actualizan solas: llega un aviso cuando
hay una nueva, y se repite cada semana mientras sigas con la anterior.

Las imágenes que se construyen en el propio CT envejecen si el código no cambia, y un despliegue de
hoy puede reutilizar la capa del sistema de hace meses. Cuando el análisis les ve fallos críticos o
altos con corrección, sea cual sea su fecha, llega una tarjeta **Reconstruir** (como mucho una por
semana y proyecto): se construyen sin caché, con la misma red de seguridad que un despliegue y sin
tocar el código. Con el clon de pruebas, la imagen nueva se analiza antes: la tarjeta dice cuántos
fallos quita, y si no quita ninguno no llega. No quita lo que venga dentro de la propia
imagen base mientras su autor no la publique corregida. Los programas instalados a mano tampoco
tienen arreglo automático: dependen de que el fabricante saque versión.

**Las imágenes del propio Monitoring** (nginx, Prometheus, Loki, Alertmanager y Blackbox) también se
vigilan. Si una versión nueva quita fallos críticos o altos, se prueba en un clon y llega una sola
tarjeta para todas. Con `"automatico": true` y `"parchear_monitoring": true` se aplica a la hora
de [`horario`](#todos-los-ajustes) (04:30 de fábrica), la última; si no, con botón. Son unos minutos sin paneles ni avisos, y si algo no
responde, Monitoring vuelve entero a como estaba. Grafana y los saltos de versión mayor esperan
siempre tu botón: después conviene mirar los paneles
([ADR 0010](ADRs/0010-las-imagenes-de-monitoring.md)). El recolector y la IA, que se construyen en tu propio
contenedor, se rehacen con la misma prueba cuando tienen fallos con corrección.

Las que están fijadas a una versión exacta (por ejemplo `ghcr.io/ejemplo/gateway:10.50.1f`) no
tienen «una nueva» con la misma etiqueta. Para esas, cuando no hay otra propuesta, el agente mira
las etiquetas publicadas de la propia imagen y abre una propuesta que cambia la etiqueta en el
`docker-compose.yml` por la más nueva **de la misma serie**. Las series posteriores solo se
cuentan en la descripción. La integras y despliegas con un botón, o entra sola si pasó la prueba: el despliegue baja
esa imagen y arranca su servicio junto al del proyecto, y si no arranca vuelve la anterior. Con el clon de pruebas activado (ver abajo) el aviso llega ya probado y con un
botón.

Al añadir un proyecto puedes dar una dirección vista desde su contenedor, por ejemplo
`http://127.0.0.1:8080/`. Después de desplegar se piden esa página y sus ficheros; si no
responden y antes sí lo hacían, se vuelve a la versión anterior. No detecta una pantalla que
falle al usarla.

### Copia de las bases de datos

Todo lo que sea una base de datos en un CT se copia al nodo, en `/var/lib/aprobaciones/copias`
(comprimido, solo para root, las siete últimas de cada base):

- **cada noche a las 04:00**, en todos los CT encendidos, también Monitoring y los que no se
  parchean;
- **antes de tocar un CT**: parches, actualización de una aplicación, despliegue, reconstrucción o
  imagen nueva. Si una copia falla, no se toca nada.

Se encuentran solas, mirando dentro de cada CT:

| Qué | Cómo se copia |
|---|---|
| PostgreSQL, MySQL y MariaDB en Docker | volcado completo desde su contenedor |
| PostgreSQL, MariaDB o MySQL instalados en el CT | volcado completo como root |
| Ficheros SQLite (`.db`, `.db3`, `.sqlite`, `.sqlite3`) | con la API de copia de SQLite, íntegra aunque se esté escribiendo |
| Ficheros BoltDB (los de AdGuard) | se copia el fichero; si se escribía en ese instante puede no valer |

No se cuentan las carpetas de copias (`backup`, `copia`), las cachés ni los ficheros del sistema. No
se detectan otros motores (MongoDB, Redis…) ni ficheros SQLite con otra extensión, y los CT
apagados no se copian. La tarjeta dice qué bases ha visto. Si la copia de la noche falla en algún
CT, llega un aviso a Telegram.

Con `"copias_segundo_disco": "/mnt/copias-sata"` en la configuración, cada copia se repite en otro
disco del nodo montado en esa carpeta (solo para root, fuera de cualquier carpeta compartida). Si no
está montado o la segunda copia falla, la actualización sigue (la primera ya está) y lo de la noche
se avisa por Telegram. El volumen se crea a mano una vez, por ejemplo en un grupo thin:

```bash
lvcreate -V 20G --thinpool data2 -n copias pve2 && mkfs.ext4 /dev/pve2/copias
mkdir -p /mnt/copias-sata
echo "/dev/pve2/copias /mnt/copias-sata ext4 defaults,nofail 0 2" >> /etc/fstab
mount /mnt/copias-sata && chmod 700 /mnt/copias-sata
```

### Comprobar que las copias valen (opcional)

Que una copia termine sin error no demuestra que se pueda restaurar. Si tienes activado el
[clon de pruebas](#clon-de-pruebas-opcional), los domingos desde las 09:00, con el nodo tranquilo, se
prueba la última copia de cada base:

| Base | Qué se exige |
|---|---|
| PostgreSQL, MySQL y MariaDB en Docker | que se restaure sin un solo error en un motor vacío de la misma versión y tenga todas las tablas y filas de la copia |
| SQLite | `integrity_check` correcto y tablas legibles |
| BoltDB | cabeceras, sumas de control y páginas correctas |

Además, que tenga menos de 2 días, que la del segundo disco sea idéntica y que no haya perdido más de la
mitad de las filas desde la semana anterior. Llega una tarjeta con el resultado de cada base.

- Se clona **un solo CT**, el más pequeño con base de datos en Docker, sin red, y se borra al acabar. A ese
  clon se le pasan las imágenes de los demás motores. Nunca se restaura sobre una base real.
- Una copia que no vale es un aviso rojo, pero no frena los parches: antes de cada cambio se hace otra.
- Si no se pudo probar (sin sitio, en pausa, o el clon no arrancó), dice «sin probar», nunca «bien».
- Las bases instaladas en el CT sin Docker salen como no comprobadas.

A mano, y para apagarlo `"verificar_copias": false`:

```bash
python3 /opt/atalaya/aprobaciones.py verificar-copias
```

Las copias siguen **en la misma máquina**: no protegen de perder el equipo entero. No se restauran solas. En
el clon de pruebas y en el CT real se mira además que cada servidor de base de datos conteste y no
tenga menos tablas que antes.

### Que se actualice solo (opcional)

Con `"sandbox": {"activo": true, "automatico": true}`, las aplicaciones, las imágenes de terceros y
las reconstrucciones **que pasan la prueba del clon** quedan programadas para la hora de `horario`, las 04:30
de fábrica. La tarjeta llega con **No aplicar** y **Aplicar ahora**; si no pulsas nada, se aplica, con la misma copia de la
base, snapshot y marcha atrás que con botón.

- Lo que no se pudo probar sigue esperando tu botón; lo que falla la prueba no se ofrece.
- Las propuestas del agente que **solo cambian versiones** se unen y se despliegan solas. Antes se construyen
  desde cero en el clon, y tienen que arrancar, responder y no añadir fallos. Si no se construyen, el agente
  corrige la receta dos veces como mucho. Si una propuesta se cierra porque falló la prueba y el código cambia
  después, la vuelve a proponer él.
- **Si una propuesta necesita a otra**, no se cierra: queda en espera, con el motivo, y se prueba de nuevo sola
  cuando la otra entre o se retire. La que hace falta va primero. Si dos se necesitan entre sí, se prueban
  juntas y te las ofrece con un solo botón. La que ya no aporta nada, o choca con lo integrado, se cierra
  y dice por qué.
- Espera siempre tu botón lo que haya escrito la IA, el arreglo de un error 5xx, el cambio de versión de una base de
  datos o de Debian, Grafana y cualquier propuesta si tienes código en GitHub sin desplegar.
- Para que un proyecto vaya siempre con botón, ponle `"boton": true` en su entrada de `despliegues`.
- Si a esa hora hay una versión distinta de la probada, no se aplica: se prueba de nuevo.
- Solo dentro de su margen: 150 minutos de fábrica, de 04:30 a 07:00. Si no se puede, avisa y queda para
  el día siguiente. Al cambiar `horario`, lo que ya estaba programado pasa a la hora nueva.
- Primero lo que depende de la bolsa, para terminar antes de que abra; Monitoring, lo último.
- Un equipo [bloqueado para revisar](#cuando-un-equipo-queda-bloqueado) o excluido no recibe nada.
- Solo se programa lo que Telegram confirma que te ha llegado. Justo antes de aplicarlo se miran tus
  botones; si no hay conexión con Telegram, se deja para la noche siguiente.
- «No aplicar» vale para esa versión: no vuelve a programarse sola.

**El camino de una propuesta.** Se prueba en un clon, se copia la base de datos, se hace el snapshot, se mira otra vez que
nada haya cambiado, se integra en GitHub y se despliega. Así, si falla la copia, no queda nada integrado a medias.

| La tarjeta | Botones | Si no pulsas nada |
|---|---|---|
| Solo cambia versiones | **Aplicar ahora** · **No aplicar** · **Ver PR** | entra sola a su hora |
| Necesita tu permiso | **Integrar y desplegar** · **Rechazar** · **Ver PR** | no se hace nunca |

«Rechazar» cierra la propuesta en GitHub y lo apunta. Una prueba de hace más de siete días se repite antes de integrar.

**Si GitHub lleva algo que tu equipo no.** Pasa cuando un despliegue falla o lo deshaces: el equipo vuelve a la versión
anterior, pero en GitHub sigue integrado. La tarjeta y el panel de agentes dicen qué versión, cuándo y por qué. **Ese código no
se vuelve a desplegar solo**, ni dentro de otra propuesta. Si no hay nada encima, Atalaya te deja preparada otra que lo
deshace también en GitHub, con botón. La rama principal no se fuerza nunca.

Lo que la comprobación no ve (una pantalla que falle al usarla, por ejemplo) entraría sin que lo
mires. Para volver a los botones: `"automatico": false`.

### Clon de pruebas (opcional)

Con `"sandbox": {"activo": true}` en la configuración, lo que más riesgo tiene se prueba antes en
un clon del CT: actualizar una aplicación, una imagen de terceros nueva (bases de datos), un
salto de versión mayor o el cambio de un paquete por otro. El resultado llega en la misma
tarjeta, y el botón sigue siendo tuyo. Si la prueba falla, no hay botón y se explica por qué; el
CT de verdad no se ha tocado.

- Cada prueba crea su clon y lo borra al acabar, salga como salga. Al arrancar el servicio se
  borra el que hubiera quedado de un corte, y solo los que llevan su nombre y su marca. Si no puede
  demostrar que un clon es suyo, no lo toca y avisa.
- El clon **no tiene red** mientras corre lo que se prueba: lleva los secretos del CT original y no
  debe hablar con nadie. Solo se le abre la red para descargar, con todo parado y con una
  dirección propia por DHCP, nunca la del CT real. Desconectado lleva una de ejemplo que no va a ninguna
  parte, para que arranquen los servicios que la esperan (Samba, por ejemplo).
- El clon **comparte el disco** de la instantánea y solo guarda lo que cambia: tarda segundos y no
  castiga el disco. Si el almacenamiento no sabe hacerlo, se copia entero a 6 MB/s como mucho.
- Hace falta sitio en el almacenamiento (el disco del CT más un 20 % y 2 GB). Si no cabe, no se
  clona y el botón sale marcado «sin probar».
- Un clon a la vez, bajo el mismo cerrojo que el análisis y los parches. Mientras prueba, el bot
  no atiende botones: una prueba larga (Vaultwarden compila) los hace esperar.
- Los parches de las 04:00 no pasan por el clon: ya tienen snapshot y marcha atrás.

Ensayo antes de activarlo, sin cambiar nada:

```bash
python3 /opt/atalaya/sandbox.py probar 100
```

### Que el nodo no se resienta

Compilar y pasar las pruebas de tus proyectos es lo que más CPU gasta. Para que no se note en el resto:

- **Prioridad baja y tope de CPU.** Los servicios del agente de dependencias y de propuestas llevan
  `Nice=15`, `IOSchedulingClass=idle` y `CPUQuota=400%` (4 núcleos como mucho). El análisis y los
  parches del nodo llevan prioridad baja también.
- **Pocos núcleos para las pruebas.** Cada orden que lanza sobre tus repositorios (instalar,
  pruebas, compilar) usa 2 núcleos y prioridad baja, sin tocar los scripts de cada proyecto.
  Tardan más, pero no importa: nadie espera.
- **Espera si el nodo va cargado.** Antes de cada tarea pesada el agente mira la carga de 5
  minutos. Si pasa de 5 (con 12 núcleos), espera hasta 90 minutos y, si sigue igual, lo deja para el
  siguiente turno. Las pruebas en el clon y las comprobaciones de imágenes se aplazan al siguiente
  escaneo. Lo que tú pulsas con un botón no espera nunca. El límite se cambia con
  `"carga": {"maxima": 5.0}` en `/etc/atalaya/config.json`.
- **Horarios sin solaparse.** Las propuestas van a la 01:00, los parches a las 04:00, el análisis
  a las 06:00 y el repaso a las 07:00.
- **Menos prioridad del CT en Proxmox.** Para que reparta la CPU a favor del resto de CTs:
  `pct set <CT de agentes> --cpuunits 256` (los demás tienen 1024).

Si ya tienes instalado el agente, aplica los límites en las unidades existentes sin volver a
instalar, desde el CT de agentes:

```bash
python3 /opt/agente/agente.py unidades
python3 /opt/agente/propuesta.py unidades
```

## 11. Bloqueos, historial y ajustes

### Mandos de Telegram

En el chat del bot, tú y nadie más:

| Escribe | Qué hace |
|---|---|
| `/estado` | equipos en marcha, bloqueados, pausa, almacenamiento, lo que se está haciendo y los últimos cambios |
| `/pendientes` | lo programado con su hora, lo que espera tu botón y lo bloqueado, con su motivo |
| `/pausar 24h` | nada cambia solo durante ese tiempo. Admite horas (`3h`) y días (`2d`); sin número, 24 horas; como mucho 7 días |
| `/reanudar` | quita la pausa |
| `/volver` | lo que se puede deshacer, con un botón para cada cambio |
| `/app` | la app de Android: descarga, QR para vincularla, instrucciones y versión |

- La pausa frena los parches de las 04:00, lo programado, las altas de equipos nuevos y las
  pruebas en un clon. **Siguen** los botones, los avisos, los análisis y las copias de cada noche.
- Siempre tiene final, avisa al terminar y sobrevive a un reinicio. No corta lo que ya esté a medias.
- `/reanudar` **no desbloquea** un equipo que espera tu revisión.
- Contesta aunque haya una actualización larga en marcha. Los botones sí esperan su turno.
- No frena los PR del agente en GitHub: no cambian ningún equipo.

Sin Telegram, desde el nodo: `python3 /opt/atalaya/aprobaciones.py pausar 24h` y `reanudar`.

### Backports, con tu botón

Si un fallo grave afecta de verdad, Debian estable no lo corrige y *backports* sí, llega una tarjeta con la versión
ya ensayada en un clon. Dice por qué hace falta, qué se ha descartado y qué fallos no corrige.

- Se añade el repositorio oficial, limitado a ese paquete. Si la versión nueva trae alguna pieza más, la tarjeta lo
  dice. Si hubiera que quitar algo, no se propone.
- Nunca para el núcleo, la librería de C, systemd ni las bases de datos.
- Los backports no tienen la misma cobertura de seguridad que Debian estable.
- Trivy puede seguir avisando después: no mira la versión de los paquetes que Debian aún no ha corregido.
- «Volver atrás» devuelve la versión y los repositorios de antes, y quita solo las piezas que trajo el backport.

### Volver atrás

La tarjeta de cada cambio que ha salido bien lleva el botón **Volver atrás**. También con `/volver`, que
enseña lo que se puede deshacer de las últimas 48 horas. Antes de confirmar dice qué se cambió, qué vuelve,
hasta cuándo se puede, si se corta el servicio y **qué datos se perderían**.

| Qué se deshace | Cómo | Datos |
|---|---|---|
| Un despliegue, si sus imágenes de antes siguen ahí | vuelve la versión anterior | no se tocan |
| Paquetes que se quitaron | se instalan otra vez, con su versión y su configuración | no se tocan |
| Lo demás: parches, aplicaciones, bases de datos, Debian, Monitoring | el equipo entero vuelve al snapshot | se pierde lo guardado desde el cambio |

- Volver al snapshot deshace también lo que vino después en ese equipo; la tarjeta lo enumera. Antes se
  copian sus bases de datos y se hace otro snapshot: volver atrás también se puede deshacer.
- Si la versión anterior ya no funciona con los datos de ahora, se queda la que había.
- Lo que deshaces, o frenas con «No aplicar», no vuelve a aplicarse solo. Si sigue haciendo falta, llega una
  tarjeta que lo dice y espera tu botón, aunque ahora se pida de otra manera o ya estuviera programado. Con
  otra versión sí vuelve a su camino de siempre.
- Unos parches nuevos borran el snapshot de los anteriores: desde ese momento, los de antes ya no se deshacen.

### El guardián: si falla la propia Atalaya

Un programa aparte, `atalaya-guardian`, mira cada minuto que Atalaya esté viva. Se instala solo con los
botones y no necesita que funcionen Atalaya, Monitoring, Telegram ni Internet.

- Antes de cada actualización de Atalaya guarda la versión que hay. Después la vigila a los 15 minutos, 1, 6,
  24 y 72 horas: que arranque, que no se cuelgue, que sus tareas acaben y que se pueda cargar todo.
- Si se cuelga, primero la reinicia. Si sigue sin funcionar, vuelve a la versión anterior y, si tampoco,
  a la última **de confianza**: la que pasó las 72 horas.
- Solo vuelve el código. **Tus datos, tus ajustes, el historial y los bloqueos no se tocan.**
- No cuenta como fallo que se corte Internet ni que haya un cambio largo en marcha.
- Cada recuperación llega a Telegram con lo que pasaba y desde qué cambio. Si Atalaya no puede decirlo, lo dice él.
- Guarda las versiones 7 días como mínimo, y siempre la de confianza.

```bash
python3 /usr/local/lib/atalaya-guardian/guardian.py estado     # qué vigila y qué versiones tiene
python3 /usr/local/lib/atalaya-guardian/guardian.py volver     # a la versión anterior, ahora mismo
```

### Cuando Atalaya se corrige a sí misma

Si una investigación concluye que el error es de Atalaya, con `corrige` encendido la IA escribe la corrección.
De fábrica está apagado, y necesita también `activa` y `actua`.

| Qué cambia | Permisos de esa parte | Cómo entra |
|---|---|---|
| El **cerebro** (`cerebro/`): cómo se plantea, ordena, recuerda y cuenta una investigación | ninguno: sin red, sin tus claves, sin Proxmox | sola, si pasa todo |
| El resto del programa | los de Atalaya | con tu botón |
| Las reglas, el guardián, las comprobaciones y esta misma función | los de Atalaya | **nunca**: solo a mano |

- El cerebro se ejecuta siempre en una jaula de systemd. Antes de cada corrección se intenta salir de ella de
  verdad; si algo lo consigue, no se instala nada.
- La IA entrega también una prueba. Tiene que fallar sin el cambio y pasar con él.
- Se pasan todas las pruebas y los barridos de noches simuladas dentro de la jaula. Las pruebas son las de la
  versión instalada, no las que escriba la IA. Puede tardar horas; va con la prioridad más baja.
- Entra una al día como mucho, y solo si el guardián no vigila otro cambio. Así se sabe cuál causa un fallo.
- Si el guardián la deshace, no se repite. A la segunda vez se apaga sola y te lo dice.
- **Nada sale a GitHub sin ti.** La tarjeta lleva *Volver atrás* y *Publicarla*, que solo la deja apuntada.

```bash
python3 aprobaciones.py cerebro                  # comprueba el aislamiento ahora mismo
python3 aprobaciones.py correcciones             # las que ha hecho y cómo acabaron
python3 aprobaciones.py correcciones encender    # si se apagó por deshacerse dos
```

### Cuando un equipo queda bloqueado

Si un cambio sale mal y la marcha atrás tampoco lo deja bien, llega una tarjeta 🔴 y ese equipo queda
**bloqueado**. No recibe nada más, ni de noche ni con botón, aunque reinicies el nodo o actualices
Atalaya. Se conservan sus snapshots y sus bases de datos se siguen copiando.

1. Mira qué pasó: la tarjeta dice el motivo y el snapshot que queda.
2. Arréglalo en el equipo, o vuelve al snapshot desde Proxmox.
3. Pulsa **Ya lo he revisado** y confirma. Sin Telegram, desde el nodo:

   ```bash
   python3 /opt/atalaya/aprobaciones.py desbloquear 105
   ```

Si llega «Todos los equipos», el registro de bloqueos no se podía leer. Se guarda una copia y no se
cambia nada en ninguno hasta que lo confirmes; `desbloquear todo` hace lo mismo.

### Si se corta a medias

Cada cambio se apunta antes de empezar. Si se va la luz o se reinicia el servicio, al volver:

| Cómo se quedó | Qué pasa |
|---|---|
| No se había cambiado nada | se limpia y se intentará otra vez |
| Parches o una aplicación, hace menos de una hora | vuelve al snapshot, lo comprueba y te avisa |
| Una propuesta integrada en GitHub y sin desplegar | se mira qué hay de verdad en los dos sitios y se retoma una sola vez; si no se puede asegurar, espera tu botón |
| Un despliegue a medias | vuelve la versión anterior, sin tocar los datos; si ya funcionaba y solo faltaba comprobarlo, se da por hecho |
| Una imagen o una base de datos, o hace más de una hora | se bloquea y te avisa: volver solo perdería lo que se guardó desde entonces |

Los avisos que Telegram no acepta en ese momento se guardan y se mandan cuando vuelva.

### Ver qué se ha hecho

```bash
python3 /opt/atalaya/aprobaciones.py historial
```

Con un número detrás, solo ese equipo. Cada línea dice cuándo, qué, quién lo lanzó, cuánto tardó, cómo
acabó y, si hubo que recuperar, cómo. También sale lo que no se permitió y por qué. No contiene
claves, correos ni direcciones IP.

### El informe completo

```bash
python3 /opt/atalaya/inventory/informe.py informe.md
```

Vulnerabilidades por gravedad, aplicabilidad y equipo, cobertura, autonomía, investigaciones terminadas,
propuestas abiertas y **qué haría la IA con cada decisión si activaras `actua` ahora**. Solo lee: usa el mismo
código que decidiría de verdad, con todo lo que escribe desactivado. Contiene nombres de tus equipos, así que
no lo publiques.

### Examinar a la IA

- `inventory/examen.py` repite fallos conocidos con nombres inventados. Sirve para saber si un cambio ha
  empeorado algo.
- `inventory/generalizacion.py` elige al azar problemas de tus equipos que nadie ha mirado. Escribes la
  respuesta correcta a partir de las fuentes oficiales, la IA contesta sin verla y se comparan. No guarda
  nada: esos problemas siguen en la cola.

Los dos gastan cuota de la IA y van siempre los últimos.

### El almacenamiento del nodo

Un thin pool lleno puede dañar todos los equipos a la vez. Al **85 %** de datos o de metadatos llega
una tarjeta. Al **92 %** no se hacen snapshots, clones ni cambios en los equipos que lo usan; borrar
snapshots sí. Si no se puede leer, tampoco se cambia nada.

### Todos los ajustes

Están en `/etc/atalaya/config.json`. Lo que falte usa el valor por defecto; tras cambiarlo:

```bash
systemctl restart aprobaciones
```

Hazlo sin ninguna tarjeta en «En marcha…». `python3 /opt/atalaya/aprobaciones.py ocupado` dice si hay
algo a medias.

| Ajuste | Por defecto | Qué hace |
|---|---|---|
| `monitoring_ct`, `monitoring_ip` | `110`, vacío | contenedor y dirección de Monitoring; los pone el instalador |
| `agentes_ct`, `agentes_nombre` | `0`, `agentes` | contenedor de los agentes |
| `piezas` | vacío | lo que marcaste al instalar |
| `apps` | vacío | aplicaciones que se actualizan y su contenedor: `{"adguard": 100}` |
| `despliegues` | vacío | tus proyectos con docker compose; se añaden desde el menú. `"boton": true` en uno: nada entra solo en él |
| `webs` | vacío | dominio y proyecto que hay detrás, si no se encuentra solo |
| `no_parchear` | vacío | contenedores que no se cambian solos; con botón sí |
| `parchear_monitoring` | `false` | los parches de Monitoring entran también de noche |
| `sandbox` | apagado | `activo`: probar en un clon; `automatico`: aplicar solo lo que pase la prueba |
| `horario` | `{"hora": "04:30", "minutos": 150}` | a qué hora se aplica solo y cuántos minutos puede esperar |
| `carga` | `{"maxima": 5.0}` | carga del nodo a partir de la cual lo pesado espera |
| `impacto` | `{"disco": 40, "memoria": 15, "procesador": 70}` | % del tiempo que otro equipo pasa esperando a partir del cual Atalaya frena |
| `recursos_actualizar` | 4 núcleos, 6 GB, 2 GB | máquina prestada mientras algo se actualiza o se construye |
| `apps_recursos` | Vaultwarden | lo mismo, para una aplicación concreta |
| `copias_segundo_disco` | vacío | carpeta de otro disco donde repetir las copias |
| `verificar_copias` | igual que `sandbox` | comprobar cada domingo que las copias se restauran: `true` o `false` |
| `telegram_modo` | `grafico` | `grafico`, `auto` (tarjeta solo en lo crítico) o `texto` |
| `ips_propias` | vacío | tus IP públicas: sus accesos fallidos no avisan |
| `ia_diagnostico` | `true` | la IA investiga los errores 5xx |
| `ia_arreglo_automatico` | `true` | y abre el PR sin preguntar si la causa está en el código |
| `investigacion` | apagada | `activa`: la IA busca [por qué algo no se arregla](#investigar-por-qué-algo-no-se-arregla). Límites: `al_dia` (60 problemas, un tope de seguridad), `reserva` (25: parte de la cuota de la IA, en %, que se guarda para averías y cambios programados), `a_ciegas` (40; los ya concluidos se repiten una vez si cambia la manera de investigar), `turnos` (30 preguntas, y hasta `maximo` 120 si sigue averiguando cosas), `repaso` (3 de más tras la revisión de las 08:30). `actua`: además, [lleva a cabo lo que decide](#investigar-por-qué-algo-no-se-arregla). `corrige`: además, [se corrige a sí misma](#cuando-atalaya-se-corrige-a-sí-misma) |
| `acortar` | vacío | trozos que sobran en los nombres de los paneles |

## 12. Si algo falla

| Qué ves | Qué hacer |
|---|---|
| Un paso con ✖ | salen las últimas líneas; el detalle está en `/var/log/atalaya.log` |
| «ya está en uso» | ese número de contenedor existe: usa otro |
| Paneles vacíos | haz los pasos 04 y 06 de la consola |
| No llegan avisos | `atalaya` → **Ver el estado**; comprueba que enviaste `/start` al bot |
| El análisis de CVE falla | comprueba Trivy: `pct exec <CT de Monitoring> -- trivy --version` |
| Atalaya no arranca tras actualizarla | espera unos minutos: el [guardián](#el-guardián-si-falla-la-propia-atalaya) vuelve a la anterior. A mano: `guardian.py volver` |
| Una pieza no se instaló | `atalaya` → **Añadir piezas** |
| «En marcha: CT …» al actualizar Atalaya | hay un cambio a medias: espera a que acabe y repite |
| El indicador dice «Datos antiguos» | mira el servicio: `systemctl status aprobaciones`; si está en marcha, comprueba que Loki responde |
| No se actualiza nada solo | escribe `/estado` al bot: puede haber una pausa |
| Un equipo no se actualiza | mira si está bloqueado: `python3 /opt/atalaya/aprobaciones.py historial <CT>` |

Al pedir ayuda, **no pegues tokens, claves ni cabeceras de autorización**, ni capturas donde salgan.
