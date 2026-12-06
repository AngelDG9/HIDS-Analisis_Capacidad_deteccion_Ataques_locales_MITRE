# Estado del TFG

**Actualizado:** 2026-12-04 · **Entrega:** enero (apuntado el 13-nov; sin reconfirmar). Cifras y qué vale: [`docs/datos.md`](docs/datos.md).

## Dónde estamos
| | Ataques | 72 h de actividad normal |
|---|---|---|
| Wazuh Linux | ✅ | ✅ |
| Wazuh Windows | ✅ (10 casos repetidos el 1-dic) | ✅ |
| Velociraptor Linux | ✅ | ✅ |
| Velociraptor Windows | ✅ | ⏳ dos ensayos válidos; falta grabar la ventana |
| Reglas externas (C3), los dos HIDS | ✅ | ✅ salvo Velociraptor Windows |
| Análisis final (tablas y gráficas) | ✅ | ✅ salvo Velociraptor Windows; falta la hoja de cálculo |

## Qué falta (no empezar nada sin que se pida)
1. **Ventana de 72 h de Velociraptor Windows** ([plan](_fases/velociraptor-windows-legit/plan.md), [runbook](Soporte/Laboratorio/velociraptor/windows/legit/RUNBOOK.md)). **Fecha decidida (4-dic): lun 7-dic 00:00Z → jue 10-dic 00:00Z** (Wazuh Windows fue de martes a viernes: diferencia declarada). **Armada el dom 6-dic 19:33 local** (cadena desacoplada, servidor de Velociraptor y tarea de rescate en marcha; prep a las 00:15 local del lunes). El PC debe quedar 3 días encendido y sin tocar la VM; la cadena cierra sola el jueves 10-dic a las 01:02 local.
2. Al terminarla: falsas alarmas con reglas externas, tablas y gráficas con las órdenes de [`analisis-final/plan.md` §5](_fases/analisis-final/plan.md#5-al-terminar-la-ventana-de-velociraptor-windows-órdenes).
3. Hoja de cálculo final (A7 de `analisis-final`) y hoja de requisitos.
4. **Memoria** (aún sin texto): [`docs/guia-memoria.md`](docs/guia-memoria.md).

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
