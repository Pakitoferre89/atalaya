# 0015 · Se mira todo, y lo urgente primero

Fecha: 23/12/2026 · Estado: aceptada

## Contexto

Solo se investigaban los fallos críticos, altos y explotados: el 84 % no se habría mirado nunca. Y la IA tiene un límite
de uso que se comparte con lo demás. Una conversación cortada por ese límite se perdía entera.

## Decisión

1. **Una sola puerta a la IA.** Toda petición pasa por `bot/cuota.py`, con cuatro prioridades: averías y cambios
   programados; lo explotado, crítico y alto; lo menos grave; los exámenes. Se guarda una parte para la primera, que no se
   frena nunca.
2. **Dato o estimación, y se dice cuál.** Si el servidor de IA enseña su cuota, se usa. Si no, se aprende de los límites a los
   que se ha llegado y se deja libre la madrugada. No hay presupuestos económicos.
3. **Un límite no es un fallo.** La conversación se guarda en cada turno (`bot/conversacion.py`) y sigue donde estaba,
   también tras un reinicio. Antes se vuelve a mirar el problema: si se ha resuelto, se cierra; si ha cambiado, empieza de nuevo.
4. **Primero, reglas.** `bot/cobertura.py` lee la ficha oficial de cada CVE sin usar la IA. Solo cierra con la misma
   exigencia de siempre: cita de quien mantiene el paquete y condición comprobada en cada equipo.
5. **Turnos justos.** Una de cada cuatro investigaciones es para el caso menos grave que más espera. Entran de cuatro en
   cuatro para que el panel no se llene.
6. **La cobertura se cuenta entera**, en hallazgos y en CVE únicas, y no se da una fecha si los datos no la sostienen.

## Consecuencias

- Las cabeceras del núcleo salen de la cola sin gastar IA. Siguen contando en todos los totales: «no nos afecta» no
  quita un fallo.
- La primera pasada completa llevará semanas. Se ve cuánto falta, no se promete cuándo.
- Los dos módulos están protegidos: la IA no puede cambiarlos.
