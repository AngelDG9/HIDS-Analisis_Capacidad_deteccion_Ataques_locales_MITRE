# Dudas anotadas en la revisión, comprobadas (10-dic-2026)

Después de cerrar la revisión se contrastaron los comentarios del autor con los guiones y el crudo. Los números son los de [`resultado.md`](resultado.md).

| N.º | Duda | Qué se ha comprobado | Conclusión |
|---:|---|---|---|
| 3 (ATA021) | ¿No se sabe qué hacía `cron_job.sh`? | Sí se sabe: está en la carpeta del ataque; envía el fichero con `curl` y deja la marca `fired.ok`. No usa `mktemp` ni `/tmp`. Los evaluadores lo tenían; **al revisor que hizo la recomendación no se le pasó** (por eso puso «no lo sé»). | El borrado en `/tmp` **no** es del ataque: NO, como dijeron los evaluadores. |
| 15 (ATA038) | Si lo causó quien entró por SSH, no contaría. ¿No se puede ver? | Se ve: en el crudo, el aviso (14:50:25, segunda ejecución) coincide al segundo con una entrada por SSH desde `192.168.65.1` (el PC del laboratorio comprobando que la víctima había vuelto), que arranca la sesión del usuario. | **La sospecha era correcta:** NO. Es el criterio del evaluador A. |
| 22 (ATA038) | ¿El arranque forma parte del efecto del ataque? | El criterio cuenta lo que causan las órdenes de la técnica; el arranque lo provoca el reinicio ordenado. No cuenta lo que pasaría igual sin él (tareas periódicas) ni lo que causa el laboratorio (el caso 15). | Sí: SI, como los dos evaluadores. |
| 28 (ATA067) | ¿Por qué abrir sesión no es efecto del ataque? | El servicio «por usuario» se crea en la sesión que Windows abre sola tras reiniciar (inicio automático configurado en el laboratorio). La instrucción dice que abrir sesión no cuenta, pero aquí la sesión se abre porque se reinició. | **Discutible de verdad**: los evaluadores también discreparon (NO / SI). |
| 30 (ATA102) | El atacante querría sacar el disco. | El guion expulsa el disco en su bloque de cierre (`finally`), como limpieza del medio simulado (un fichero VHD hace de USB); la técnica medida es copiar los datos al medio. | Con el criterio fijado, NO (los dos evaluadores). La observación vale como matiz de realismo. |

## ¿Cambia alguna cifra?
**No.** En la lectura principal solo cuenta un aviso si los **dos** evaluadores dicen SI:
- Los avisos de los casos 15 y 28 ya eran de desacuerdo (solo entran en la lectura «alta»).
- ATA021, ATA038 y ATA067 se detectan además por otros avisos (la orden de la técnica u otros).
- El aviso del caso 30 ya no contaba: ATA102 sigue sin detectar.
