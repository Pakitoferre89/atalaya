# ADR 0001 · Fallos que no se arreglan subiendo la versión

- **Estado:** aceptada, implementada y desplegada; falta revisar las primeras respuestas reales
- **Fecha:** 2026-12-20

## Contexto

El agente solo sube versiones de un mismo paquete. Quedan sin resolver:

- paquetes abandonados cuya corrección se publicó con otro nombre (`PyPDF2` → `pypdf`);
- fallos sin ninguna versión corregida;
- subidas que rompen la aplicación y la IA no consigue adaptar.

Además, todo fallo de Python se informa como «alto», porque PyPI no da la gravedad. Así no se
puede priorizar: el fallo conocido de `PyPDF2` 3.0.1 (CVE-2023-36464) es moderado.

## Decisión

Tres fases, en este orden. Cada una es útil por sí sola.

### 1. Gravedad real

La gravedad de los fallos de Python se consulta en [OSV](https://osv.dev), enviando solo el
identificador del fallo. Si OSV no contesta o no la da, se mantiene «alta».

### 2. «¿Me afecta?»

Para los fallos críticos y altos que no se arreglen subiendo la versión, y para todos los que
obliguen a cambiar de paquete aunque sean menores (hacen falta para decidir la fase 3):

- La IA lee la descripción del fallo y busca dónde se usa el paquete. Solo tiene herramientas de
  lectura: la descripción es texto de terceros y podría contener instrucciones.
- Contesta **te afecta**, **no lo parece** o **no se puede saber**, con fichero y línea.
- El programa comprueba que la línea citada existe y usa el paquete. Si no, el resultado es
  «no se puede saber».
- El resultado se guarda por repositorio, fallo y contenido de los ficheros citados, y no se
  vuelve a preguntar mientras no cambien.
- Se muestra en Telegram y en el panel. Nunca baja la gravedad ni oculta el fallo.

### 3. Cambiar de paquete

- Solo hacia sucesores de una lista mantenida en el código (`SUCCESSORS`, en `agente.py`).
- La IA adapta el código y se comprueba con lo que tenga el proyecto.
- La propuesta se marca como **cambio de paquete**, con los ficheros tocados y lo que hay que
  probar a mano. No se integra sola.

## Alternativas descartadas

- **Que la IA elija el paquete sustituto:** un nombre inventado o malicioso acabaría instalado en
  el servidor.
- **Bajar la gravedad o silenciar un fallo si la IA cree que no afecta:** es una opinión, no una
  prueba.
- **Empezar por el cambio de paquete:** toca código antes de saber cuántos casos lo necesitan.

## Consecuencias

- Más llamadas al modelo; se limitan a críticos y altos y se guardan los resultados.
- «No lo parece» puede ser erróneo. El fallo sigue contando como pendiente.
- En un proyecto sin pruebas, ninguna fase demuestra que siga funcionando igual.
- Siguen sin resolverse las dependencias indirectas que arrastra otro paquete y las imágenes
  Docker de terceros.

## Cómo se sabrá que funciona

- Cada fase entra con sus pruebas primero.
- Fase 2: se revisan a mano las primeras respuestas contra el código antes de fiarse.
- Fase 3: se estrena con un solo proyecto y se compara lo que hace antes y después.
