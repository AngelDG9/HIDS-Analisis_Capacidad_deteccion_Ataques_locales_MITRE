# Estado del TFG

**Actualizado:** 2026-12-01 · **Entrega:** enero (apuntado el 13-nov; sin reconfirmar desde entonces).

## Dónde estamos
| Parte | Ataques | 72 h de actividad normal |
|---|---|---|
| Wazuh Linux | ✅ recontados con la regla única | ✅ analizadas |
| Wazuh Windows | ⚠️ recontados, pero **10 de 54 no se ejecutaron: hay que repetirlos** | ✅ analizadas (halladas 501 de 504 acciones) |
| Velociraptor Linux | ✅ 55 casos (mide si queda rastro, no si avisa) | ✅ grabadas y comprobadas · ⬜ falsas alarmas sin medir |
| Velociraptor Windows | ⬜ | ⬜ |

Cifras y qué vale: [`docs/datos.md`](docs/datos.md). Detalle del recuento: [`_fases/recuento-wazuh/RESULTADO.md`](_fases/recuento-wazuh/RESULTADO.md).

## Qué toca (orden recomendado; **no empezar sin que se pida**)
1. **Repetir los 10 ataques de Windows que no se ejecutaron** (ATA058, 078, 080, 091, 098–102 y 106): copiando antes sus programas y ficheros, **comprobando el efecto de cada uno**, y recontando con la misma regla. Necesita máquinas. Decidir a la vez si se repite ATA049 de Linux (el envío fue rechazado).
2. **Velociraptor Windows** (`velociraptor-windows`): plan, montaje, sensores, piloto, ataques y 72 h. La campaña debe **fallar si un guion se para**. Puntuar con la regla única.
3. **Reglas añadidas** (C2 propias, C3 externas), **si se decide**, sobre lo ya grabado; sin ellas no hay falsas alarmas de Velociraptor. No se han elegido (hay una prueba provisional que **no es resultado**). Antes: fijar la unidad y los perfiles P1–P4 de Velociraptor (la métrica los dejó pendientes) y pasar el [control de enmascaramiento](docs/normas-y-trampas.md#antes-de-añadir-reglas-c2c3).
4. **Análisis final:** tablas y comparativa Wazuh ↔ Velociraptor.
5. **Memoria** (en el repositorio no hay todavía ningún texto). Con ella: gráficas, Excel de resultados (faltan Windows y Velociraptor, y el programa que exporta usa tablas antiguas) y completar la hoja de requisitos.

## Pendiente suelto
- [ ] **Copia en disco externo** (aplazada). Las máquinas virtuales no tienen copia: [`docs/datos.md`](docs/datos.md#copias).
- [ ] **Contar al tutor** el cambio de regla para decidir qué es detección ([anexo](Soporte/Metrica/anexo_pertenencia_causal.md)) y los 10 ataques a repetir.
- [ ] Confirmar con el tutor: la unidad de actividad legítima, los hitos (no consta si se presentaron los primeros), los umbrales de la poda (T5) y el tamaño y los tiempos.
- [ ] Las tablas de ataques vigentes tienen **vacío** el número de acciones por caso: rellenarlo o declararlo.
- [ ] Declaración de uso de IA para la memoria ([`Soporte/Normativa_IA.md`](Soporte/Normativa_IA.md)).
- [ ] Recomendado: cambiar la contraseña del laboratorio (hubo un incidente contenido; ver [`docs/normas-y-trampas.md`](docs/normas-y-trampas.md#contraseña-y-claves)).
- [ ] Opcional: borrar la copia de la VM Windows `D:\TFG-VMs\revision-vr-windows\` (21 GB) cuando ya no haga falta.
- [ ] Deudas técnicas: finales de línea y huellas; que el filtro de Wazuh trate las reglas `19010/19011`; 3 acciones de las 72 h de Windows sin explicar.
- [ ] Decidir si se quita del PC la política que bloquea las actualizaciones automáticas.
- [ ] Trabajo futuro: ataques disfrazados (evasión).
