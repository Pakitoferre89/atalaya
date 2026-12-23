# ADR 0002 · Qué se actualiza solo y qué pide permiso

- **Estado:** aceptada; el [ADR 0011](0011-cada-fallo-tiene-quien-lo-quite.md) amplía lo que entra solo
- **Fecha:** 2026-12-20; puesta al día el 2026-12-23

## Contexto

El panel de seguridad mostraba fallos con corrección publicada que nada instalaba:

- correcciones de Debian que llegan con una revisión estable y no por el repositorio de seguridad;
- paquetes del sistema y `npm` que vienen en la imagen base de un proyecto;
- fallos críticos sin corrección que, al publicarse una, nadie avisaba.

## Decisión

**Se hace solo, con snapshot y marcha atrás**

- Parches de las 04:00: seguridad y revisiones estables de Debian. Nada de repositorios de
  terceros (Docker, Node) ni *backports*. En Ubuntu, solo seguridad.
- Con `sandbox.automatico`, también las aplicaciones, las imágenes de terceros y las reconstrucciones
  que han pasado la prueba en un clon ([ADR 0003](0003-probar-en-un-clon.md)). Viene apagado.
- Qué contenedores quedan fuera lo decide cada casa (`no_parchear`), y vale para todo lo automático:
  parches, aplicaciones, imágenes y reconstrucciones. Con botón sí se pueden actualizar.
- El contenedor de Monitoring no entra en la noche salvo que se pida con `parchear_monitoring`: si
  se estropeara, no habría quien avisara. Sus parches llegan con botón. Sus imágenes siguen la misma
  regla, salvo Grafana, que siempre pide botón ([ADR 0010](0010-las-imagenes-de-monitoring.md)).

**Pide permiso**

- El agente propone una vez que la última fase de cada `Dockerfile` actualice el sistema de su
  base, y `npm` si es Node. El despliegue pasa `PARCHES=<fecha>` para que Docker no reutilice la
  capa. Si la propuesta se cierra sin integrar, no se repite.
- Desplegar código escrito por una persona o por la IA y cambiar un paquete por otro: siempre. Las propuestas
  que solo cambian versiones pueden entrar solas ([ADR 0011](0011-cada-fallo-tiene-quien-lo-quite.md)).
- Actualizar aplicaciones e imágenes de terceros, mientras `sandbox.automatico` esté apagado o si no
  se pudieron probar en un clon.
- Subir una imagen fijada a una versión exacta a la más nueva de su serie. El agente propone el
  cambio de etiqueta en el `docker-compose.yml`, con las etiquetas publicadas de la propia imagen;
  las series posteriores no se proponen.

**Avisa**

- Cuántos fallos críticos están sin corrección y, cuando sale una, dónde y cómo se aplica.
- Las imágenes de terceros con versión nueva, cuando no hay clon de pruebas.

**Recursos temporales**

- Toda aplicación que se actualiza y todo proyecto que se construye reciben más núcleos, memoria y
  swap solo mientras dura (`recursos_actualizar`; `apps_recursos` para cifras propias) y vuelven
  siempre a lo que tenían. Sin pasarse de lo que el nodo tiene: ni núcleos de más ni la RAM que
  no sobra.

## Alternativas descartadas

- **Instalar también repositorios de terceros:** un salto de Docker o Node sin avisar puede tirar
  lo que corre encima.
- **Que el agente reciba los hallazgos de cada imagen:** más piezas para el mismo resultado, porque
  actualizar la base al construir no depende de qué fallo sea.
- **Actualizar las bases de datos solas sin probarlas:** solo entran de noche si antes pasaron la
  prueba en un clon, y siempre con copia previa.

## Consecuencias

- Cada noche pueden entrar más paquetes que antes.
- El cambio del `Dockerfile` no se comprueba hasta construir: el agente no tiene Docker. Si no
  compila, no se despliega.
- Nunca se llega a cero vulnerabilidades: muchas no tienen corrección publicada.
