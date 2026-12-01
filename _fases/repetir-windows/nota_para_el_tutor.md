# Nota para el tutor (borrador, 1-dic-2026)

Resumen en lenguaje llano de lo que cambió y de lo que conviene consultar. Detalle: [`RESULTADO.md`](RESULTADO.md), [`../recuento-wazuh/RESULTADO.md`](../recuento-wazuh/RESULTADO.md), [`../../Soporte/Metrica/anexo_pertenencia_causal.md`](../../Soporte/Metrica/anexo_pertenencia_causal.md).

## Qué ha pasado
1. **Cambió cómo se decide qué es una detección.** Antes valía cualquier alerta «esperada» o «nueva». Ahora vale solo lo que **causó el ataque** (regla de *pertenencia causal*): se excluye la preparación, el lanzador y el ruido de fondo; los programas deben figurar en la lista de la técnica; el resto lo juzgan dos evaluadores automáticos a ciegas. Es la **misma regla en Linux y Windows**, y se fijó **después** de ver datos (declarado en el anexo; la métrica congelada no se tocó).
2. **Se descubrió que 10 de los 54 ataques de Windows nunca se ejecutaron** (faltaban programas y ficheros) aunque la campaña los dio por buenos. Se **repitieron el 1-dic** con el material copiado y un control de validez. Los otros 98 casos salen idénticos. ATA049 de Linux también se repitió (el receptor de pruebas era el equivocado).
3. Los ataques repetidos son de **otra sesión**. Tres casos de control volvieron a dar exactamente lo mismo que el 20-nov.

## Cifras (Wazuh, versión virgen)
| | Linux (55) | Windows (54) |
|---|---:|---:|
| Alguna alerta causada por el ataque | 53 | 24 |
| Con una regla que no salta en actividad normal | 3 | 12 |
| Nivel 7 o más | 1 (dudoso) | 7 |

**No comparar los totales solos:** en Linux casi todos los ataques abren un programa externo (54 de 55), en Windows solo 9 de 54 (el resto ocurre dentro de PowerShell). Por eso la lectura «no salta en actividad normal» y el nivel 7+ son las comparables.

## Límites que declararé
- Los dos evaluadores automáticos son la **misma IA**; falta una revisión humana de una muestra ([`revision_humana.md`](revision_humana.md)).
- «Ataque válido» = el guion dice que consiguió su efecto o lo prueba el receptor; no hay prueba independiente en la máquina atacada. Parciales: ATA063, 091 y 106.
- ATA098–102 (borrar disco) no se detectan porque su único rastro está en la carpeta del laboratorio, que se excluye.
- En las 72 h normales consta que las acciones **se lanzaron**, no que **funcionaran**.
- Velociraptor virgen mide **visibilidad**, no alertas: no se compara aún con Wazuh.

## Qué le preguntaría
1. ¿Es aceptable la regla de pertenencia causal fijada a posteriori, declarada y con evaluadores a ciegas, o prefiere otra vía?
2. ¿Vale presentar siempre las tres lecturas en lugar de un único total?
3. ¿Confirma la unidad de actividad legítima, los hitos, los umbrales de la poda (T5) y la fecha de entrega (enero)?
4. ¿Cómo quiere que se declare el uso de IA (evaluadores automáticos y asistencia en el trabajo)?
