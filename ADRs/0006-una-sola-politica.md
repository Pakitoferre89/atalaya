# ADR 0006 · Una sola política decide qué se puede cambiar

- **Estado:** aceptada e implementada
- **Fecha:** 2026-12-22

## Contexto

Cada camino que cambia un contenedor tenía sus propias reglas. La lista de excluidos solo valía para
los parches; la marca «REVISAR A MANO», solo para el bot de Telegram, así que el motor de las 04:00
volvía a parchear un contenedor que no había quedado bien. Nadie miraba si el almacenamiento del nodo
estaba lleno antes de hacer un snapshot, y un thin pool lleno puede dañar todos los contenedores a la
vez.

## Decisión

`politicas.py` tiene **una función que decide**. Parches, aplicaciones, imágenes, despliegues,
reconstrucciones, clones, altas de agentes y borrado de snapshots preguntan ahí antes de tocar un
contenedor. Contesta que sí, o que no y por qué.

| Regla | Automático | Con botón |
|---|---|---|
| Bloqueado para revisar a mano | no | no; primero se desbloquea |
| Con una actuación a medias | no | no |
| Su almacén al 92 % o más, o ilegible | no | no |
| Excluido (`no_parchear`, `parches-excluir.txt`) | no | sí |
| El de Monitoring, sin `parchear_monitoring` | no | sí |
| Fuera de su horario, nodo cargado, sin prueba superada o con el aviso sin entregar | no | sí |

**No se puede esquivar.** Toda orden de Proxmox que cambia un contenedor pasa por una única función,
que se niega si la política no ha dado permiso en ese momento. Una prueba recorre el código y falla
si aparece otra vía.

**El bloqueo**

- Se escribe en disco (`/var/lib/atalaya/bloqueos.json`) **antes** de avisar, con escritura atómica.
  Sobrevive a reinicios y actualizaciones, y es el mismo para el bot y para el motor de las 04:00.
- Conserva los snapshots del contenedor. Las copias de sus bases de datos siguen, porque solo leen.
- Si el registro no se puede leer, se dan por bloqueados todos: mejor una noche sin parches que
  cambiar uno que estaba mal.
- Solo lo quita una persona: el botón «Ya lo he revisado», que pide confirmación, o la orden
  `desbloquear`.

**El almacenamiento** se mira por almacén, datos y metadatos por separado, porque se llenan por
separado. Al 85 % llega un aviso; al 92 % no se hacen snapshots, clones ni cambios en los
contenedores que lo usan. Borrar snapshots sí se permite: libera sitio.

## Alternativas descartadas

- **Repetir las comprobaciones en cada camino:** es lo que había. Basta olvidar una.
- **Que el bloqueo caduque solo:** nadie habría mirado qué pasó.
- **Que el botón se salte el bloqueo:** pulsar «Actualizar» no significa haber revisado nada.

## Consecuencias

- Un contenedor excluido de los parches ya no recibe solo aplicaciones ni imágenes. Es el único cambio
  de comportamiento para una instalación que ya funcionaba.
- Las marcas «REVISAR» que hubiera de antes se convierten en bloqueos la primera vez.
- Un bloqueo olvidado deja ese contenedor sin parches: por eso su tarjeta lleva el botón.
