# Estado del TFG

**Actualizado:** 2026-12-10 · **Entrega:** enero (apuntado el 13-nov; sin reconfirmar). Cifras y qué vale: [`docs/datos.md`](docs/datos.md).

## Dónde estamos
| | Ataques | 72 h de actividad normal |
|---|---|---|
| Wazuh Linux | ✅ | ✅ |
| Wazuh Windows | ✅ (10 casos repetidos el 1-dic) | ✅ |
| Velociraptor Linux | ✅ | ✅ |
| Velociraptor Windows | ✅ | ✅ (7–10 dic, válida) |
| Reglas externas (C3), los dos HIDS | ✅ | ✅ |
| Análisis final (tablas, gráficas y hoja de cálculo) | ✅ | ✅ |

## Qué falta
**La parte técnica está terminada** (10-dic-2026). Solo queda la **memoria** (aún sin texto): [`docs/guia-memoria.md`](docs/guia-memoria.md). Resumen visual para el tutor: [`docs/resumen-tfg.pdf`](docs/resumen-tfg.pdf).

La ventana de 72 h de Velociraptor Windows (lun 7 → jue 10-dic; Wazuh Windows fue de martes a viernes: diferencia declarada) es **válida** (V1–V10 en PASS), con 502 acciones (441 comprobadas, 60 fallos programados, 1 sin prueba del efecto), recogida auditada y segunda copia en el pendrive ([plan §8](_fases/velociraptor-windows-legit/plan.md#8-registro-de-ejecución)). Ya está analizada: tablas, gráficas y hoja de cálculo ([`analisis-final`](_fases/analisis-final/plan.md)).

## Lo que te toca a ti
- [ ] **Revisar 10 de los 30 juicios** de los evaluadores automáticos (media hora): [`revision_humana.md`](_fases/repetir-windows/revision_humana.md). Lo haces tú con ayuda de la IA para entender cada caso: se te presenta **sin** el veredicto de los evaluadores, decides tú y luego se compara. Quita el punto débil de que los evaluadores sean una IA.
- [ ] Al terminar la parte técnica, **correo al tutor** con el resumen de lo hecho y los resultados (lo escribes tú). Temas que conviene que salgan: la regla de detección fijada tras ver datos, los ataques repetidos el 1-dic, que no hay C2 y cómo se hizo C3, que el repositorio es público, y confirmar unidad de actividad normal, hitos, umbrales de la poda y fecha de entrega.
- [ ] **Cambiar la contraseña del laboratorio** (hubo un incidente contenido: [`normas-y-trampas.md`](docs/normas-y-trampas.md#contraseña-y-claves)).
- [ ] Declaración de uso de IA para la memoria ([`Soporte/Normativa_IA.md`](Soporte/Normativa_IA.md)).

## Pendientes menores
- Las tablas de ataques vigentes tienen vacío el número de acciones por caso: rellenarlo o declararlo.
- Opcional: borrar `D:\TFG-VMs\revision-vr-windows\` (22 GB, copia de la VM Windows para mirar dentro).
- Deudas técnicas: finales de línea y huellas; que el filtro de Wazuh trate las reglas `19010/19011`; dos caracteres de control antiguos en ficheros protegidos (una ruta de `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/INVENTARIO_COPIAS.md` y el patrón «ausente» de `_fases/recuento-wazuh/comprobadores/ejecucion_de_los_ataques.py`), **sin efecto en resultados** (comprobado el 4-dic).
- Decidir si se quita del PC la política que bloquea las actualizaciones automáticas.
- Trabajo futuro (¿TFM?): los mismos ataques con evasión; reglas para el ETW/EBPF.
