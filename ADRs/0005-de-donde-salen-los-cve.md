# ADR 0005 · De dónde salen los CVE y qué importa primero

- **Estado:** aceptada e implementada
- **Fecha:** 2026-12-21

## Contexto

Los CVE son el centro del proyecto, y hasta ahora dependían de una sola cadena: la base de Trivy.
Tres huecos: nadie vigilaba su frescura (con la base vieja un «limpio» no vale nada); 1300 fallos
altos pesaban igual aunque unos pocos se exploten de verdad; y lo que Trivy da como «sin corrección»
no se contrastaba con ninguna otra fuente.

## Decisión

1. **Frescura.** Se lee la fecha de `metadata.json` de la base de Trivy en cada análisis. El panel 06
   la muestra en horas (rojo desde 72) y el servicio de botones avisa por Telegram, y de nuevo a la semana.
2. **Qué se explota.** Se descargan dos listas públicas una vez al día: el catálogo KEV de CISA y
   EPSS de FIRST. El panel cuenta los explotados y los probables (EPSS de 10 % o más), y Telegram avisa
   una vez por cada CVE de tus equipos que entra en KEV.
3. **Segunda fuente.** Para los críticos y altos sin corrección se pregunta a OSV.dev, solo con el
   identificador público, si conoce una versión corregida (con caché de 7 días y un tope por pasada).
   Es una pista, no una afirmación: la versión corregida puede no estar aún en tu distribución.

Todo vive en `inteligencia.py`, con red inyectable para probarlo. Los datos van en filas propias
(`inteligencia`), distintas de los totales, para no romper el colector.

## Consecuencias

- Sin red se usa la última copia; con más de 7 días el panel dice «sin datos». **«Sin datos» no es
  «ninguno»**: nunca se pinta un cero si no se ha podido consultar.
- El análisis no falla nunca por esto: sin las listas solo faltan esas filas.
- No sale de la casa nada más que identificadores públicos de CVE.
