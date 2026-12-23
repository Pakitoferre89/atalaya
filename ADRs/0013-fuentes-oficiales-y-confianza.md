# ADR 0013 · Fuentes oficiales, confianza con criterios y backports

- **Estado:** aceptada e implementada
- **Fecha:** 2026-12-23

## Contexto

La IA recibía enlaces oficiales y no podía abrirlos. Un fallo de OpenSSH que se está explotando solo afecta con la
librería *musl* y sin PAM: Debian lo dice en su ficha y nadie la leyó. La investigación concluyó, con confianza
«confirmada», que había que cambiar el paquete en nueve equipos. Faltaban tres cosas: leer, demostrar y un criterio
de confianza que no fuera la opinión de quien concluye.

## Decisión

**Leer fuera desde una jaula propia** (`lector/leer.py`, `bot/lector.py`). Un proceso sin usuario, sin ver los
ficheros de la casa y sin poder llegar a la red local. Solo HTTPS y solo lectura, sobre una lista cerrada de sitios
(`bot/fuentes.py`). Cada redirección se vuelve a comprobar y se conecta a la misma dirección que se ha comprobado.
Hay límites de tamaño y tiempo, también al descomprimir. Al arrancar se prueba que la jaula aguanta; si no, no se
consulta nada.

**Hacia fuera solo salen identificadores públicos**: CVE, paquete, versión y repositorio. La IA no escribe
direcciones: elige entre las que ya han salido en una respuesta.

**Lo leído es un dato, también lo oficial.** No puede autorizar nada ni cambiar una regla. Los comentarios y las
incidencias públicas valen como pista, nunca como única prueba. Que una fuente no conteste no es que no diga nada.

**La confianza la pone Atalaya** (`bot/aplicabilidad.py`): verificado, documentado, probable, contradictorio o
indeterminado. «Verificado» exige que lo diga quien mantiene ese paquete, que la frase citada esté en la página,
que la condición se haya comprobado en cada equipo y que ninguna otra fuente válida diga lo contrario.

**«No nos afecta» no es «resuelto».** Es una etiqueta sobre un fallo que sigue abierto, con su gravedad y dentro del
total. Se retira sola si cambian la versión, la nota, la configuración o el catálogo de CISA, y a los siete días.
La segunda perspectiva (`bot/afectados.py`) siempre suma lo mismo que lo detectado.

**Backports, con botón** (`bot/retroportes.py`). Solo para un fallo que se ha demostrado que afecta, si la versión
normal no lo corrige y la de backports sí. Repositorio oficial, fijado a lo que sale de ese paquete fuente, ensayado en un clon
con reinicio y con vuelta atrás. Fuera quedan el núcleo, la librería de C, systemd y las bases de datos.

**Las lecciones se comprueban** (`inventory/lecciones.json`). Cuando una persona tiene que intervenir se apunta qué
faltaba. Una prueba impide cerrar la lección sin la mejora y sin el caso que la demuestra.

## Alternativas descartadas

- **Dar a la IA un buscador o un navegador.** Podría enviar datos de la casa en una búsqueda y leer cualquier cosa.
- **Que la IA añada fuentes.** Quien elige de dónde se informa no puede abrirse la puerta. Las propone; las añade una
  persona, con su revisión y sus pruebas.
- **Dejar de contar lo que no nos afecta.** Mejoraría la cifra y escondería el fallo el día que cambie la condición.
- **Dar por bueno el backport cuando Trivy deje de avisar.** Trivy marca los paquetes sin corrección de Debian tengan
  la versión que tengan: comprobado con la versión de backports y con la de desarrollo. Se compara la versión
  instalada con la que Debian da por corregida.

## Consecuencias

- Al principio casi todo sale «por determinar». Baja según se investiga, no por decreto.
- Tras instalar un backport, el fallo sigue en la lista de Trivy. La tarjeta lo dice antes.
- Investigar gasta más consultas. Hay un límite diario, y repetir lo que se concluyó con el método anterior tiene el
  suyo y deja libre la madrugada.
