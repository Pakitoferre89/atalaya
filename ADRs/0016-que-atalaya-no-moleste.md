# 0016 · Que Atalaya no moleste a los demás

Fecha: 23/12/2026 · Estado: aceptada

## Contexto

Un ensayo de Atalaya saturó un disco compartido y dejó sin contestar a otros equipos. Solo se miraba la carga del
procesador, y solo antes de empezar. Además, la misma limpieza se aplicaba en todos los equipos seguidos, sin esperar a ver
cómo salía la primera.

## Decisión

1. **Medir a los vecinos, no a uno mismo.** `bot/impacto.py` lee la presión que publica el núcleo para el nodo y cada
   contenedor, y la compara con la de justo antes. Lo que ya estaba así no es culpa de Atalaya.
2. **Por pasos:** frenar, no empezar nada nuevo y, solo si es un clon, pararlo y limpiarlo. Una prueba parada queda sin
   probar, no fallida.
3. **Un cambio real no se corta.** Dejarlo a medias es peor que la molestia. Se mide y se apunta.
4. **Uno primero.** `bot/tandas.py` ordena por lo que se perdería, espera a que un análisis confirme el primero y para el resto
   si algo sale mal. Todo se lee del historial: no hay otro registro que pueda contradecirlo.
5. **La autonomía, por grupos.** Una sola cifra escondía las pistas, la ayuda de una persona y los fallos del proveedor.
   `bot/autonomia.py` los separa, y solo cuenta como correcto lo que confirma algo ajeno a la IA.

## Consecuencias

- Donde el núcleo no publica la presión no se frena nada, y el panel dice que no se ha medido.
- Una tanda puede no caber en la franja de las 07:00. Lo que queda se dice y pasa al día siguiente.
- Copiar un disco entero ya empieza despacio y su velocidad no se puede bajar a mitad: solo se para.
