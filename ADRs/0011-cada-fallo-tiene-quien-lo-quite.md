# ADR 0011 · Cada fallo tiene quien lo quite

- **Estado:** aceptada e implementada
- **Fecha:** 2026-12-23

## Contexto

Atalaya sabía instalar lo que se publicaba, pero los fallos críticos y altos no bajaban:

- la mayoría está en paquetes de Debian sin corrección publicada, muchos de programas que nadie usa;
- las propuestas del agente iban de una en una y esperaban a una persona, y las de imagen eran las últimas;
- nada saltaba de una versión sin soporte a la siguiente;
- las imágenes que Monitoring construye no las renovaba nadie;
- una aplicación nueva no se vigilaba hasta escribirla en la configuración.

Además nadie decía de quién dependía cada fallo: había que señalarlos a mano.

## Decisión

**Reparto** (`bot/rutas.py`). Tras cada búsqueda, todos los fallos críticos y altos de todos los equipos
quedan asignados a una vía: parches, limpieza, agente, base de datos, imagen de su creador, programa o
imágenes de Monitoring. Todas las vías se intentan cada día, a la vez. Lo que tiene corrección y lleva siete
días sin moverse se cuenta en Telegram con su motivo, y no se repite hasta pasado un mes. `/pendientes` da
el reparto y los lunes llega el balance de la semana.

**Aplicaciones nuevas.** En cada contenedor se buscan proyectos de Docker Compose y programas de Community
Scripts. Los de terceros se vigilan solos. Un proyecto propio de GitHub se dice una vez: hace falta que su
dueño dé permiso de escritura.

**Quitar lo que sobra** (`bot/limpieza.py`). Si un fallo sin corrección está en un programa de una lista corta y
revisada, se desinstala. Antes se pregunta a `apt` qué se llevaría: si hay algo fuera de la lista, no se toca.
Los compiladores que un programa solo usa al actualizarse se quitan también, y su actualizador los repone.

**Propuestas del agente** (`propuesta.py`, `bot/propuestas.py`). Primero la imagen y después las dependencias. Salta
de una versión sin soporte a la siguiente con soporte largo. Con `sandbox.automatico`, una propuesta se une
y se despliega sola si:

- es del agente, y es el mismo commit que se probó;
- solo cambia versiones: nada escrito por la IA;
- se construyó desde cero en un clon (si solo cambia la imagen de otro no hay nada que construir, ni en la prueba
  ni al desplegar), arrancó, respondió y no añadió fallos;
- no hay otro código en GitHub sin desplegar, que entraría con ella.

Si la receta no se construye, el agente la corrige dos veces como mucho; después la propuesta se cierra y se
avisa. Si más tarde cambia el código, el agente la vuelve a proponer él: lo que fallaba puede estar ya corregido.
Con dos fallos descansa treinta días.

**Sin esperar al turno.** Al actualizarse Atalaya o cambiar sus ajustes, busca en el momento.

**Imágenes propias de Monitoring** (`bot/propias.py`) y **versión de Debian** (`bot/sistema.py`). Las primeras se
reconstruyen con la biblioteca al día y sin `pip`. El cambio de Debian solo se ofrece en equipos sin
aplicaciones ni contenedores y sin repositorios de terceros.

**Siguen esperando el botón:** lo escrito por la IA, los arreglos de errores 5xx, los cambios de versión de una
base de datos o de Debian, Grafana y los proyectos con `"boton": true`.

## Alternativas descartadas

- **Pasar a la vía siguiente cuando una no avanza en siete días.** Cada fallo tiene una sola vía posible en la
  práctica, y probarlas todas a diario es más simple y más rápido.
- **Dejar de contar los fallos que Debian considera menores.** Bajaría el número, no el riesgo.
- **Instalar paquetes de la versión de pruebas de Debian.** Mezclar versiones rompe más de lo que arregla.
- **Subir solas las bases de datos.** Volver atrás es restaurar el snapshot y se pierde lo guardado después: eso lo
  decide una persona, con el resultado de la prueba delante.

## Consecuencias

- Nunca se llega a cero: OpenSSH, Python, SQLite o `util-linux` hacen falta y esperan a Debian.
- El clon ve que una aplicación arranca, responde y conserva sus datos, no que haga bien su trabajo. Quien no
  quiera ese riesgo en un proyecto le pone `"boton": true`.
- En los contenedores dejan de estar `dig`, `vim` y otras utilidades. Se recuperan con `apt install`.
- Cada prueba copia el equipo entero: con discos grandes son decenas de minutos, siempre de uno en uno.
