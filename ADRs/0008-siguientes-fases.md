# ADR 0008 · Mandos en Telegram y copias verificadas

- **Estado:** aceptada e implementada
- **Fecha:** 2026-12-22

## Contexto

La primera fase cerró lo que podía salir mal de madrugada: una sola política ([ADR 0006](0006-una-sola-politica.md)),
un historial del que recuperarse ([ADR 0007](0007-historial-y-recuperacion.md)) y una noche simulada que
lo comprueba. Quedaban dos huecos conocidos:

- Para saber qué estaba pendiente, o para parar lo automático unas horas, había que entrar en el nodo.
- Las copias de las bases de datos se hacían cada noche, pero nadie comprobaba que se pudieran restaurar.

## Fase 2 · Mandos de Telegram

| Orden | Qué hace |
|---|---|
| `/estado` | equipos, bloqueos, lo último que se cambió y si hay algo en marcha |
| `/pendientes` | lo programado, lo que espera botón y lo que está bloqueado, con su motivo |
| `/pausar 24h` | nada automático durante ese tiempo; admite horas (`h`) y días (`d`) |
| `/reanudar` | quita la pausa |

- **La pausa es una regla más de `politicas.py`**, no una comprobación suelta en el bot: así vale también
  para el motor de las 04:00. Impide lo automático; los botones siguen funcionando.
- Se guarda en disco, sobrevive a reinicios y **siempre tiene final** (7 días como mucho). Si el fichero no se
  puede leer, cuenta como pausado y avisa. Una pausa olvidada dejaría los
  equipos sin parches sin que nadie lo note.
- Una pausa no interrumpe lo que esté en marcha: cortar a la mitad es peor que dejar terminar.
- **`/reanudar` nunca quita un «revisar a mano».** Eso solo lo hace quien lo ha revisado.
- Solo contesta al usuario configurado, como los botones. Pausar y reanudar quedan en el historial;
  `/estado` y `/pendientes` no, porque solo leen y lo llenarían de ruido.
- El bot hace las cosas de una en una. Mientras trabaja, un hilo aparte atiende solo estos mandos, sin tocar
  el estado del bot: así `/pausar` responde también en mitad de una actualización larga.

## Fase 3 · Copias verificadas cada semana

Una vez por semana, con el nodo en calma:

1. Se clona **un solo CT**, el más pequeño con base de datos en Docker, **desechable y sin red**, con el mismo aislamiento que las pruebas en un clon
   ([ADR 0003](0003-probar-en-un-clon.md)): marca propia, código único y borrado solo si es suyo.
2. Se le pasa la imagen de los motores que le falten y se restaura la última copia de cada base, de una en
   una, en un motor vacío de la versión que usa la de verdad.
3. Se comparan tablas y filas con las que contiene la propia copia. Los ficheros SQLite y BoltDB se comprueban
   sin restaurar: integridad, tablas legibles y sumas de control.
4. Se borra el clon y llega una tarjeta: qué base, de qué fecha, cuánto ha tardado y si vale.

- Nunca se restaura sobre la base real ni en su contenedor.
- Los datos no salen del nodo, y el aviso solo lleva nombres y cifras.
- Una copia que no se puede restaurar es un aviso rojo, pero **no bloquea** los parches: antes de cada
  cambio ya se hace una copia nueva y un snapshot.
- Pregunta a la política como los demás: sin sitio en el almacén no se crea nada.
- El resultado queda en el historial.

Al planearlo creíamos que haría falta guardar junto a cada copia sus tablas, sus filas y la versión del motor.
No: todo eso se lee de la propia copia, así que vale también para las que ya había.

No se comprueban las bases instaladas en el CT sin Docker. La tarjeta lo dice.

## Alternativas descartadas

- **Un panel web con botones:** otra puerta que proteger. Telegram ya identifica a quien pulsa.
- **Pausa sin límite de tiempo:** se olvida.
- **Clonar cada CT con base de datos:** el más grande tarda más de diez minutos y ocupa decenas de GB para
  probar un fichero de pocos MB.
- **Restaurar en el mismo contenedor con otro nombre:** gasta su disco y su memoria, y un error de nombre
  tocaría la base real.
- **Dar por buena una copia que termina sin error y no está vacía:** es lo que se hacía; no demuestra
  que la base arranque.

## Fuera de estas fases

Instalador que se pueda reanudar, versiones estables, perfiles de instalación y predicción. Se decidirá
después.
