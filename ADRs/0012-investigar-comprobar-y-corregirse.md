# ADR 0012 · Investigar, comprobar cada fallo y corregirse con las manos atadas

- **Estado:** aceptada e implementada
- **Fecha:** 2026-12-23

## Contexto

La IA solo intervenía en cinco casos fijos. Lo que fallaba fuera de ellos lo investigaba una persona. Además:

- la lista de fallos se cortaba en 300 por equipo y se decidía con la lista cortada;
- un cambio se daba por bueno comparando cuentas, no mirando si había desaparecido el fallo que se quería quitar;
- si los paneles fallaban tras un cambio, el dato viejo seguía ahí hasta el repaso de cada hora;
- nada podía recuperar a Atalaya si la que se rompía era ella.

## Decisión

**Una ficha por fallo** (`bot/fallos.py`). La identidad es equipo, componente, paquete y CVE. La versión es un
dato: reconstruir una imagen no hace desaparecer el fallo. El análisis se guarda entero antes de agrupar o cortar.
Solo cuentan como resueltos el corregido y el eliminado **que un análisis posterior confirma**. Si el fallo
desaparece también al repasar el inventario anterior con la base nueva, no se apunta como mérito del cambio.

**Una cola en disco** (`bot/sincronia.py`). Cada cambio deja un evento: analizar lo afectado, actualizar los
paneles, preguntar si el dato ha llegado y contarlo. Si algo falla se reintenta eso, nunca el cambio.

**La IA elige y Atalaya ejecuta** (`bot/investigador.py`, `bot/mecanico.py`, `bot/ejecutor.py`). La IA pregunta con
un menú cerrado de consultas de lectura y elige entre una lista cerrada de acciones. Cada una se valida como si
viniera de fuera y pasa por `politicas.py`: no hay un segundo sistema de reglas. La memoria (`bot/memoria.py`) da
pistas; ni autoriza ni ahorra pruebas.

**Volver atrás** (`bot/reversion.py`) prefiere devolver la versión a devolver el equipo entero, y dice antes qué
datos se perderían.

**Un guardián aparte** (`guardian.py`), con su copia del código y su temporizador. Vuelve el código y nunca los
datos.

**Autocorrección partida en dos.** Atalaya manda sobre Proxmox, así que su código no puede corregirse solo. Se
separa el *cerebro* (`cerebro/pensar.py`): recibe JSON, devuelve JSON y se ejecuta en una jaula de systemd sin
usuario, red ni ficheros de la casa. Esa parte entra sola si pasa todo. El resto necesita un botón, y las reglas,
el guardián y la propia autocorrección no se tocan ni con él. Las pruebas y los criterios salen de la versión
instalada, y la prueba de una corrección del cerebro son datos, no código: quien juzga no ejecuta lo juzgado.

## Alternativas descartadas

- **Dejar que la IA ejecute órdenes.** Una línea de registro con instrucciones escondidas bastaría para usarla.
- **Autocorregir todo con un clon como red de seguridad.** Un código con permisos sobre el nodo puede portarse bien
  en el clon y mal fuera.
- **Un clon de Proxmox para las pruebas.** La jaula no necesita sitio, no tiene red y tarda un minuto en pasar la
  batería completa.
- **Un repositorio local en el nodo.** Añadía git al nodo para guardar lo que ya guarda el guardián.

## Consecuencias

- El primer recuento de fallos **sube**: antes se contaban de menos.
- Una autocorrección tarda horas en entrar, porque pasa los barridos completos.
- Quien despliegue desde un PC tiene que traerse antes lo que el nodo haya cambiado.
