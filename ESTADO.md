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

La ventana de 72 h de Velociraptor Windows (lun 7 → jue 10-dic; Wazuh Windows fue mar 17 → vie 20 nov: otros días de la semana, declarado) es **válida** (V1–V10 en PASS), con 502 acciones (441 comprobadas, 60 fallos programados, 1 sin prueba del efecto), recogida auditada y segunda copia en el pendrive ([plan §8](_fases/velociraptor-windows-legit/plan.md#8-registro-de-ejecución)). Ya está analizada: tablas, gráficas y hoja de cálculo ([`analisis-final`](_fases/analisis-final/plan.md)).

## Pendientes del autor
- [ ] **Revisar 10 de los 30 juicios** de los evaluadores automáticos (media hora): [`revision_humana.md`](_fases/repetir-windows/revision_humana.md). Se hace con ayuda de la IA para entender cada caso, **sin** ver el veredicto de los evaluadores; decide el autor y luego se compara. Quita el punto débil de que los evaluadores sean una IA.
- [ ] **Correo al tutor** con el resumen de lo hecho y los resultados (lo escribe el autor). Temas: la regla de detección fijada tras ver datos, los ataques repetidos el 1-dic, que no hay C2 y cómo se hizo C3, que el repositorio es público, y confirmar unidad de actividad normal, hitos, umbrales de la poda y fecha de entrega.
- [ ] **Cambiar la contraseña del laboratorio** (hubo un incidente contenido: [`normas-y-trampas.md`](docs/normas-y-trampas.md#contraseña-y-claves)).
- [ ] Declaración de uso de IA para la memoria ([`Soporte/Normativa_IA.md`](Soporte/Normativa_IA.md)).
- [ ] Poner el nombre completo en `LICENSE` y `LICENSE-docs.md` (ahora figura el alias `angel`).

## Pendientes menores
- Opcional: borrar `D:\TFG-VMs\revision-vr-windows\` (22 GB, copia de la VM Windows para mirar dentro).
- Deudas técnicas, sin efecto en los resultados: finales de línea y huellas; el filtro de Wazuh no trata las reglas `19010/19011`; dos ficheros protegidos conservan un carácter de control antiguo (comprobado el 4-dic).
- Decidir si se quita del PC la política que bloquea las actualizaciones automáticas de Windows.
- Trabajo futuro (¿TFM?): los mismos ataques con evasión; reglas para el ETW/EBPF.
