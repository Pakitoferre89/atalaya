# ADR 0010 · Las imágenes de Monitoring y las reconstrucciones van por fallos, no por fecha

- **Estado:** aceptada
- **Fecha:** 2026-12-23

## Contexto

Atalaya contaba los fallos de las imágenes de su propio contenedor, pero nadie las cambiaba: sus versiones
están fijadas y solo se subían a mano. Y una imagen propia desplegada hoy podía llevar la capa del sistema
de hace meses, porque Docker la reutiliza; como solo se miraba la fecha de la imagen, parecía reciente.

## Decisión

**Imágenes de Monitoring** (`bot/plataforma.py`)

- Solo se mira la que tiene fallos críticos o altos con corrección publicada.
- De las etiquetas publicadas se cuentan las que se escriben igual: ni versiones de prueba ni otras variantes.
  De nginx, solo la rama estable.
- Trivy analiza las candidatas en el registro, sin bajarlas. Se coge la que menos cambia y más fallos quita:
  primero su misma serie, después otra de la misma versión mayor. Si ninguna mejora, no se ofrece nada.
- Se prueban en un clon sin red. Tienen que contestar todas las piezas que contestaban, y Prometheus y Loki
  conservar lo que ya guardaban.
- Con `sandbox.automatico` y `parchear_monitoring` se aplican a las 04:30, **las últimas de la noche**.
- Si algo no responde, el contenedor vuelve entero a su snapshot: se pierden unos minutos de medidas. El bot
  vive en el nodo, así que puede deshacer y avisar aunque Monitoring no arranque.
- **Grafana y los saltos de versión mayor esperan siempre al botón.** Que un panel se descoloque no lo ve una
  prueba automática.

**Reconstruir las imágenes propias**

- Cuenta que haya fallos con corrección, sea cual sea la fecha de la imagen.
- Qué se construye en casa lo dice Compose (`build`). La huella de la imagen no sirve: desde Docker 29 la
  llevan también las propias, y se tomaban por ajenas.
- La imagen construida en el clon se analiza. Si no quita ninguno, no se ofrece ni se repite en 30 días.

**El panel, al momento**

- Tras cualquier cambio que sale bien se vuelve a analizar ese contenedor. Antes solo ocurría con los parches;
  lo demás esperaba al repaso de cada hora o al análisis diario.

## Alternativas descartadas

- **Etiquetas móviles (`latest`):** entrarían versiones sin probar y no habría a qué volver.
- **Volver solo a las imágenes anteriores:** una versión nueva puede cambiar el formato de sus datos. El
  snapshot devuelve las dos cosas a la vez.

## Consecuencias

- Unos minutos sin paneles ni avisos la noche en que se cambian.
- Lo que el autor de una imagen no ha corregido sigue contando: no hay versión a la que subir.
