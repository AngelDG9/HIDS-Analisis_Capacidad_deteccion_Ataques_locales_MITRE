---
nombre: revision-humana — el autor revisa los 30 juicios de la muestra
version: 1
fecha: 2026-12-10
estado: HECHO el 10-dic-2026 (resultado.md, comprobacion_dudas.md)
depende_de: _fases/repetir-windows (muestra de 30 juicios, `revision_humana.md`), _fases/recuento-wazuh (instrucción B)
---

# Revisión humana de los juicios

**Para qué:** quitar el punto débil de que los dos evaluadores sean una IA.

**Qué:** el autor decide, en los **30** casos de la muestra fijada el 1-dic (misma semilla), si lo que cuenta cada aviso lo causó el ataque, con el mismo criterio que recibieron los evaluadores ([instrucción B](../recuento-wazuh/instrucciones/B_avisos_que_no_son_de_un_programa.md)).

**Cómo:** web local ([`web/`](web/), solo en `127.0.0.1`). Se abre con `abrir.cmd` (doble clic).
- No muestra los veredictos de los evaluadores hasta que están los 30 contestados; después las respuestas quedan fijas.
- Explica cada ataque por pasos (preparación, ataque, comprobación, limpieza) y cada aviso en lenguaje llano.
- Ofrece una **recomendación** a petición, hecha por otra IA **a ciegas** (solo vio los casos, los guiones sin comentarios y la instrucción). Se anota si el autor la abrió **antes** de decidir.
- Los casos van ordenados por ataque, no como en el documento original (cuyo orden delataba los veredictos).

**Salidas:** `respuestas.json` (cada respuesta al momento), `resultado.json` y `resultado.md` (al terminar). El PDF resumen recoge la cifra al regenerarlo.

**A declarar:** la recomendación y las explicaciones son de una IA de la misma familia que los evaluadores; la cifra que mejor vale es la de la **primera respuesta** en los casos en que no se había abierto antes la recomendación (después se podía leer y cambiar, y así ocurrió en 10). La muestra es de avisos que no consisten en «se ha ejecutado un programa».
