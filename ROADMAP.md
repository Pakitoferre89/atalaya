# Lo que queda para después

El alcance de la 1.0 está cerrado. Aquí se apunta lo que se ha dejado fuera a propósito y lo que
todavía no se ha podido comprobar. No hay fechas.

## Mejoras apuntadas

- **Abrir en la app los paneles que llegan por Telegram.** Hoy se abren en el navegador: Telegram
  solo admite enlaces `https` y Android no deja a una app quedarse con una dirección que no conoce
  al compilarse.
- **Leer la cuota real de la IA.** Está preparado, pero depende de que tu servidor de IA la
  enseñe. Mientras tanto se estima.
- **Botón «Volver atrás» para las imágenes de Monitoring.** Hoy se deshacen con su snapshot, desde
  Proxmox.
- **Compilador de Rust en las aplicaciones instaladas a mano**, como Vaultwarden, que se queda en
  el equipo después de actualizar.
- **Que la IA llegue a una conclusión cuando no hay corrección.** En los paquetes básicos con fallos
  leves y sin parche se queda dando vueltas, aunque la respuesta sea esperar. Fue así en 5 de los 12 casos
  del examen de la 1.0.
- **Investigar una sola vez los fallos idénticos.** Cuando varios contenedores salen de la misma
  imagen, sus fallos son los mismos y hoy cada uno tiene su investigación.
- **Mirar la memoria libre antes de clonar.** Hoy se comprueba el disco; si al nodo le falta memoria,
  lo nota la vigilancia con la prueba ya empezada, y entonces la frena o la para.
- **Conservar más de un snapshot de los parches nocturnos.** Cada noche sustituye al de la anterior.
- **Que la regla de las cabeceras valore también el núcleo del propio nodo.** Hoy solo mira los
  contenedores.

- **Que el panel diga en qué etapa está «actua».** Hoy lo que ejecutaría solo se muestra sin mirar
  las etapas abiertas.
- **Aplicar la comprobación de usos también a la limpieza de siempre** (la de la lista fija), no solo
  a lo que pide la investigación.
- **Separar de quién es la culpa cuando falla un ensayo conjunto.** Hoy se apunta al caso que lo
  lanzó y los demás se prueban por separado.

## Sin comprobar todavía

- La instalación de cero en un Proxmox recién instalado. Se ensaya en una máquina de GitHub con las
  órdenes de Proxmox simuladas.
- Una casa real sin OPNsense ni Cloudflare: está probada en simulado.
- El segundo disco de copias después de reiniciar el nodo.
- La app en más modelos de teléfono. Está probada en un móvil real, en el emulador oficial con
  Android 16 y, solo la vinculación, con Android 8.
- La exactitud de la IA a largo plazo. Las cifras de autonomía dicen «sin contrastar» hasta que un
  análisis posterior lo confirma.
- «Volver atrás» de paquetes los deja marcados como instalados a mano; debería devolverles la marca de automático que tenían antes de quitarlos.
- «Lo que recuerda» y «Autorreparación» del panel 08 todavía se envían en una sola línea y recortan las filas que no caben.
- Comprobar si `c_codigo` cuenta como error las rutas que la imagen ha recortado, y corregirlo si es así.
