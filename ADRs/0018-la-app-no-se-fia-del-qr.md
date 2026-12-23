# 0018 · La app no se fía del QR

Fecha: 24/12/2026 · Estado: aceptada

## Contexto

La app de Android llevaba dentro la dirección y el certificado de una casa. Para que sirva a cualquiera tiene que ser la misma
para todos, y eso obliga a decirle con qué servidor hablar sin que otro pueda hacerse pasar por él.

## Decisión

1. **Una sola app, sin datos de nadie,** firmada y publicada con cada versión, con su suma. La clave que la firma no se publica.
2. **El QR no lleva nada secreto:** dirección, nombre y huella de la clave pública. Por eso no caduca y no hacen falta
   credenciales temporales ni un servicio nuevo. Entrar sigue pidiendo el usuario de Grafana.
3. **El código que se compara sale de la clave que presenta el servidor,** no del QR. Se lee en la consola del nodo, que lo
   calcula del certificado instalado. Un QR cambiado puede llevar a otro servidor, pero no hacer que los dos códigos coincidan.
4. **Con certificado propio se fija la clave, no el certificado.** Renovarlo con la misma clave no se nota y el instalador lo hace
   así. Con otra clave no se envía nada, ni la petición.
5. **Con certificado reconocido no se fija nada:** se valida como en un navegador, porque sus renovaciones cambian la clave.
6. **El modo se guarda al vincular** y pasar de uno a otro obliga a vincular otra vez.
7. **«Abrir panel» sigue en el navegador.** Android no deja a una app reclamar una dirección que no conocía al compilarse.
   Alternativas, en `ROADMAP.md`.

## Consecuencias

- La primera vez hay que mirar la consola del nodo. Es un paso más, y es el que da la seguridad.
- El QR enviado por Telegram le enseña a Telegram la dirección local, como ya hacía «Abrir panel».
- Una autoridad reconocida no firma direcciones IP privadas: quien quiera ese modo necesita un nombre de dominio.
- Si se pierde la clave de firma no hay actualizaciones: habría que desinstalar e instalar otra.
