# ADR 0007 · Un historial en disco del que también se recupera

- **Estado:** aceptada e implementada
- **Fecha:** 2026-12-22

## Contexto

Un corte de luz o un reinicio del servicio a mitad de un cambio no dejaba rastro: el contenedor quedaba
a medias, con más núcleos y memoria de los suyos y un snapshot olvidado. Y si Telegram fallaba justo al
dar el resultado, se perdían a la vez el aviso, el registro y la marca de revisión.

## Decisión

**Un solo registro**, `/var/lib/atalaya/historial.jsonl` (solo root), sirve para saber qué pasó y para
recuperarse. Cada actuación escribe una línea **antes de empezar**, otra en cada paso que importa
(snapshot, cambio) y otra al acabar: contenedor, tipo, quién la lanzó, motivo, versiones, duración,
resultado y qué recuperación hubo. También queda lo que la política impidió.

- Los textos pasan por el mismo filtro que lo que se manda a la IA: sin claves, correos ni IP.
- Una línea cortada por un apagón no impide leer las demás.
- Al llegar a 4 MB se guarda aparte y se empieza otro. Lo que esté abierto pasa al nuevo.

**Una actuación empezada y sin acabar es un corte.** Al volver, antes de hacer nada más:

| Cómo se quedó | Qué se hace |
|---|---|
| Sin haber cambiado nada | se limpia y se sigue |
| Parches o aplicación, hace menos de una hora | vuelve al snapshot, se comprueba y se avisa; si no queda bien, se bloquea |
| Despliegue o imagen, o hace más de una hora | se bloquea, se conserva el snapshot y se avisa: volver solo perdería lo guardado desde entonces |
| Prueba en un clon | se borra el clon |

Si lo mismo se corta dos noches seguidas con los mismos parches, no se repite hasta que haya otra
versión.

**Primero se guarda y después se avisa.** Lo que Telegram no acepta queda en
`/var/lib/atalaya/avisos.json` y se reintenta hasta entregarlo.

**Sano significa que se sostiene.** Un contenedor que se reinicia en bucle parece en marcha casi
siempre que se mira. Se mira dos veces, con un minuto de diferencia, y solo cuenta el que sigue siendo
el mismo, sin reinicios nuevos y sin estar `unhealthy`. Tras volver a un snapshot se espera hasta cinco
minutos a que se asiente antes de darlo por roto.

**Nadie reinicia a mitad.** El actualizador no reinicia el servicio con una actuación en marcha.

## Cómo se comprueba

`inventory/test_noche.py` ejecuta el código real sobre un Proxmox simulado: una tarde, su noche y su
mañana, dos días seguidos. Después repite todo haciendo fallar **cada orden, una por una**, y cortando
el servicio justo antes y justo después. En todos los casos tiene que cumplirse lo mismo: ningún
contenedor bloqueado cambia, nunca se toca uno ajeno, nada programado se aplica sin aviso entregado,
y todos acaban bien, como estaban, o bloqueados y avisados.

Una parte del barrido se pasa siempre. Entero, antes de publicar:

```bash
ATALAYA_BARRIDO=1 python3 inventory/test_noche.py
```

## Alternativas descartadas

- **Una base de datos:** otra pieza que copiar y que se puede romper para guardar unas líneas al día.
- **Terminar solo lo que quedó a medias:** no se sabe en qué punto se cortó; volver a un estado
  conocido sí se puede comprobar.
- **Volver siempre al snapshot:** en un despliegue o una base de datos, pierde lo que la gente guardó
  mientras tanto.

## Consecuencias

- Cada comprobación de salud tarda un minuto más en los contenedores con Docker.
- La simulación no es un Proxmox: prueba las decisiones, no las órdenes de verdad.
