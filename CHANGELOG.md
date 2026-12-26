# Cambios

Las versiones siguen [versionado semántico](https://semver.org/lang/es/). El número está en
[`VERSION`](VERSION) y se ve en el panel de Autorreparación, bloque «Impacto de Atalaya».

## 1.0.1 · 26/12/2026

Corrección de rendimiento: Atalaya usa bastante menos procesador en el nodo.

- El bot recuerda qué equipos hay y cuáles llevan agente en vez de preguntárselo a Proxmox cada
  vez. Vuelve a preguntar al encender o apagar un contenedor, o pasados diez minutos.
- El repaso de los casos de vulnerabilidades lee cada fichero de fallos una sola vez.
- No hay ajustes nuevos. La app de Android es la misma que en la 1.0.0.

## 1.0.0 · 24/12/2026

Primera versión estable.

### Paneles
- Ocho paneles de Grafana con el mismo diseño, en escritorio y con una vista propia para el
  móvil de siete secciones.
- Todo se analiza al terminar cada cambio y llega solo a los paneles, que dicen de cuándo es cada
  dato.
- Funciona sin OPNsense, Cloudflare o Nginx: lo que no se usa no se muestra.

### App de Android
- Una sola APK para todo el mundo, sin direcciones, certificados ni datos de nadie.
- Se vincula escaneando un QR (`/app` en Telegram o `atalaya app` en el nodo) y comprueba la
  identidad del servidor con un código que calcula el propio servidor.
- Certificados privados y públicos, con su renovación.

### Telegram
- Avisos como tarjeta gráfica y mandos: `/estado`, `/pendientes`, `/pausar`, `/reanudar`,
  `/volver` y `/app`.
- Aviso de cambio de IP pública. Las direcciones privadas y las compartidas por el operador no
  cuentan como cambio.

### Vulnerabilidades
- Análisis de contenedores e imágenes con Trivy, con CISA KEV, EPSS y las fuentes de cada
  distribución. Un fallo solo consta como corregido cuando un análisis posterior lo demuestra.
- Se investigan todas las gravedades. Solo lo verificado en el equipo confirma que un fallo nos
  afecta o que no; lo que solo está documentado queda pendiente de comprobar.
- La cobertura se cuenta en hallazgos y en CVE únicas, por separado.

### Cambios en los equipos
- Todo se prueba antes en un clon sin red. Después, snapshot, copia de las bases, comprobación y
  vuelta atrás sola si algo no queda igual.
- La misma solución en varios equipos se aplica de uno en uno, y un fallo para el resto.
- Las propuestas de GitHub se integran después del snapshot. Un corte a mitad se retoma sin repetir
  nada y una versión deshecha no vuelve a desplegarse sola.
- Botón «Volver atrás», historial, bloqueo tras un fallo y guardián de la propia Atalaya.
- Copias de todas las bases de datos, con restauración de prueba cada domingo (opcional).

### Investigación con IA
- Consulta fuentes oficiales, cita lo que lee y comprueba las condiciones en cada equipo.
- Orden justo entre gravedades, cuota con reserva para lo urgente y conversaciones que se retoman
  tras un límite de uso.
- Lo que decide se puede simular sin cambiar nada. Actuar sola (`actua`) y corregirse
  (`corrige`) vienen apagados.
- Dos exámenes: el de regresión, con casos conocidos, y el de generalización, con problemas que
  nadie ha mirado.

### Instalación
- El instalador elige la plantilla de Debian 13 de la arquitectura correcta; Proxmox lista ahora
  más de una.
- Instalar de cero termina aunque Proxmox y Nginx Proxy Manager no estén conectados todavía, apunta la
  dirección correcta de Monitoring y enseña el QR de la app.

## Antes de la 1.0

El desarrollo entre el 20 y el 23/12/2026 no lleva números de versión. Está en el
[historial de cambios](https://github.com/Pakitoferre89/atalaya/commits/main) y las decisiones,
en [`ADRs`](ADRs).
