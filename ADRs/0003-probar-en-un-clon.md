# ADR 0003 · Probar en un clon antes de tocar el CT real

- **Estado:** aceptada e implementada; desactivada por defecto hasta ensayarla en cada nodo
- **Fecha:** 2026-12-21

## Contexto

Actualizar una aplicación, una imagen de base de datos o un paquete que cambia de nombre puede
romper lo que corre encima, y deshacerlo con un snapshot pierde lo guardado desde entonces. Hasta
ahora la única red de seguridad era el snapshot y la marcha atrás **después** de pulsar el botón.

## Decisión

Lo que más riesgo tiene se prueba **antes**, en un clon completo del CT, y el resultado llega en la
misma tarjeta del botón.

**Qué pasa por el clon**

- Actualizar una aplicación (AdGuard, NPM, Vaultwarden, OmniRoute).
- Una imagen de terceros nueva (bases de datos). Hasta ahora solo se avisaba; ahora, si la prueba
  pasa, hay botón.
- Las propuestas del agente «Saltos de versión mayor» y «Cambio de paquete».

Los parches de las 04:00 y las propuestas corrientes de dependencias **no** pasan por él: ya tienen
snapshot y marcha atrás, y probarlas todas cada noche costaría más de lo que evita.

**Cómo se hace**

1. Se comprueba que hay sitio (disco del CT + 20 % + 2 GB). Si no, no se clona y la tarjeta dice
   «sin probar».
2. Snapshot del CT real y clon completo desde él, con nombre `sandbox-<CT>` y una marca en la
   descripción.
3. **El clon nace sin red.** Tiene los secretos del CT (bots, claves de bróker) y la misma dirección
   fija: con red, podría operar o pisar al original. Se le borra la clave del agente de Monitoring
   para que no se anuncie como un equipo nuevo.
4. Para descargar, con todo lo que corre parado, se le abre la red con una dirección propia por
   DHCP; al acabar, se cierra y solo entonces se arranca lo probado.
5. Se compara la salud antes y después (servicios caídos, contenedores, puertos) y se hace la
   comprobación propia de cada cambio: versión nueva, contenedor sano, página y sus ficheros.
6. El clon se destruye siempre, también si falla algo. Al arrancar el servicio se borra el que
   hubiera quedado de un corte, y solo si lleva nombre **y** marca.

**Siempre con tu botón.** Un ajuste (`sandbox.automatico`) queda reservado para pasar a automático
cuando haya historial de pruebas fiables; hoy no hace nada.

## Alternativas descartadas

- **Clon con red completa:** más fiel, pero con los secretos del original puede mandar mensajes u
  operar. Se prefirió una prueba menos completa a un clon peligroso.
- **Un clon permanente:** gasta disco y se desvía del original; uno por prueba siempre parte de la
  realidad de hoy.
- **Probar también cada noche los parches:** el snapshot y la marcha atrás ya cubren ese riesgo.

## Consecuencias

- Una prueba larga (Vaultwarden compila) deja al bot sin atender botones mientras dura.
- El clon sin red no prueba lo que depende de Internet (webhooks, APIs externas): una prueba
  verde dice «arranca y responde», no «todo funciona».
- Hace falta espacio libre en el almacenamiento; si no hay, se avisa en lugar de arriesgar.
- La apertura de red del clon depende del contenedor (cliente DHCP): por eso hay un ensayo
  (`sandbox.py probar <CT>`) antes de activarlo.
