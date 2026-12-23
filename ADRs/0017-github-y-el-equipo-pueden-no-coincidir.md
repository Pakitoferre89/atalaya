# 0017 · GitHub y el equipo pueden no coincidir

Fecha: 23/12/2026 · Estado: aceptada

## Contexto

Una propuesta se integraba en GitHub antes de tener el snapshot. Si el snapshot fallaba, quedaba integrada y sin desplegar. Si
fallaba el despliegue, el equipo volvía atrás y GitHub no, y la tarjeta solo decía «código sin desplegar», sin el motivo. Un
corte entre integrar y desplegar dejaba el mismo resultado.

## Decisión

1. **Integrar es lo último antes de tocar el equipo:** copia, snapshot, mirar otra vez, integrar, desplegar. Si GitHub se
   niega o algo cambió, se borra el snapshot y no ha pasado nada.
2. **Se apunta antes de integrar** qué propuesta, qué versión y quién lo autorizó. Al volver de un corte se mira el estado real
   en GitHub y en el equipo; lo apuntado solo dice dónde mirar. Se retoma una vez, con las mismas comprobaciones.
3. **Un despliegue a medias vuelve a su versión anterior** en vez de bloquear el equipo. No toca los datos, así que da igual
   cuánto haya durado el corte.
4. **La diferencia se deduce, no se registra aparte.** `bot/ciclo.py` cruza el historial con lo que GitHub lleva por delante. Si
   lo que se deshizo ya no está por delante, la diferencia desaparece sola.
5. **Lo deshecho no vuelve solo,** ni dentro de otra propuesta. La vuelta atrás en GitHub es otra propuesta, con botón. Nunca se
   fuerza la rama principal.
6. **Una propuesta que choca no es una propuesta mala.** Se cierra diciendo que choca y no cuenta como rechazada, así que el
   agente la rehace en la vuelta siguiente.

## Consecuencias

- Un despliegue puede hacer un snapshot que no se use, si GitHub cambia en ese minuto.
- Deshacer en GitHub solo se prepara si no hay otro código encima. Si lo hay, la tarjeta lo dice y decide una persona.
- Las imágenes de terceros sueltas y las bases de datos siguen bloqueándose tras un corte: ahí volver sí podría perder datos.
