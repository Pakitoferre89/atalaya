# 0014 · Decidir no es hacer

Fecha: 23/12/2026 · Estado: aceptada

## Contexto

Antes de dar autonomía a la IA se revisó qué habría hecho con las decisiones ya guardadas. Aparecieron cuatro casos en
los que el ejecutor habría contado como hecho algo que no hacía, o habría actuado con pruebas a medias: una propuesta
que seguía su propio camino, una limpieza que ya estaba en otra tarjeta, un backport apoyado solo en documentación y
una prueba que no había nada que repetir.

## Decisión

1. **Solo lo verificado confirma.** «Nos afecta» y «no nos afecta» exigen lo mismo: la frase de quien mantiene el
   paquete y la condición comprobada en ese equipo. Lo documentado se cuenta aparte, dentro de lo pendiente. Lo dice una
   única función, `aplicabilidad.proven`, que usan el panel, Telegram, los backports y el ejecutor.
2. **Una decisión caduca.** `bot/vigencia.py` comprueba, justo antes de actuar, lo que la motivó: estado del fallo,
   versiones instaladas, condiciones, página oficial, propuestas, bloqueos y recuperación. Si algo ha cambiado queda
   obsoleta y se investiga de nuevo. Si algo no se puede leer, no se ejecuta.
3. **Decidir y hacer van separados.** `Ejecutor.plan` solo lee y devuelve un paso; `Ejecutor.obey` lo ejecuta. La
   simulación llama a la misma función, así que no puede decir una cosa y hacer otra.
4. **Encender `actua` no ejecuta lo acumulado.** Se guarda la hora; lo anterior es histórico, pasa por la comprobación
   completa y va de uno en uno.
5. **«Hecho» solo si se ha hecho.** Lo que ya sigue su camino, o no tiene nada que repetir, queda esperando.
6. **Un clon no es un equipo.** Los de las pruebas se reconocen por su marca y no salen en inventarios, investigaciones
   ni avisos.

## Consecuencias

- El panel baja de 29 «nos afecta» a 0, porque ninguno estaba comprobado en el equipo. No es que haya menos fallos: los
  detectados son los mismos y esos 29 siguen pendientes, con su documentación.
- Cada acción cuesta unas lecturas más, y una fuente caída puede retrasarla. Se prefiere esperar a actuar a ciegas.
- `vigencia.py` está protegido: la IA no puede cambiarlo.
