# ADR 0004 · El trabajo pesado cede ante el resto del nodo

- **Estado:** aceptada e implementada
- **Fecha:** 2026-12-21

## Contexto

Las propuestas de dependencias clonan cada proyecto, instalan y pasan sus pruebas y la
compilación. Con las pruebas de extremo a extremo de un proyecto, el CT del agente llegó al 84 %
de sus 8 núcleos y el nodo al 91 % durante unos minutos, con el resto de CTs funcionando. Nada de
esto tiene prisa: si tarda el doble, da igual, y peor sería dejar los fallos sin arreglar.

## Decisión

Cinco medidas, todas pensadas para tardar más antes que estorbar:

1. **Prioridad y tope.** Las unidades del agente llevan `Nice=15`, `IOSchedulingClass=idle`,
   `CPUQuota=400%` y `CPUWeight=20`; las del análisis y los parches del nodo, prioridad baja.
   Además el CT del agente tiene `cpuunits` más bajo que los demás.
2. **Esperar si el nodo va cargado.** Antes de cada tarea pesada se lee la carga de 5 minutos
   (dentro de un CT `/proc/loadavg` es la del nodo entero). Si supera el límite (5 por defecto),
   se espera hasta 90 minutos y, si no baja, se deja para el siguiente turno. El servicio de
   botones, que es de un solo hilo, no espera: aplaza lo que usa un clon al siguiente escaneo. Lo
   que el usuario pulsa nunca se frena.
3. **Pocos núcleos para lo que se ejecuta sobre los proyectos.** Cada orden (instalar, probar,
   compilar) arranca con afinidad a 2 núcleos y `nice 10`, sin modificar los scripts del
   repositorio. El tiempo máximo sube de 30 a 45 minutos.
4. **Horarios sin solaparse.** Las propuestas pasan a la noche (01:00), lejos de los parches
   (04:00), el análisis (06:00) y el repaso (07:00).

5. **Los clones de prueba no copian el disco** (añadida el 2026-12-23). Un ensayo que copiaba 58 GB en
   el mismo disco que una base de datos dejó las escrituras de los demás en casi un segundo. El clon
   comparte ahora el disco de la instantánea; donde no se puede, se copia con un tope de velocidad.

## Consecuencias

- Las propuestas tardan más, pero el nodo no lo nota.
- Una noche con el nodo ocupado puede saltarse un turno: se recupera en el siguiente.
- Los límites se aplican a las unidades ya instaladas con `agente.py unidades` y
  `propuesta.py unidades`, sin volver a pedir claves.
- Si algún día un proyecto necesita más núcleos para sus pruebas, se sube `NUCLEOS` en
  `propuesta.py`.
