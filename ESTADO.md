# Estado del TFG

**Actualizado:** 2026-12-01 · **Entrega:** enero (apuntado el 13-nov; sin reconfirmar desde entonces).

## Dónde estamos
| Parte | Ataques | 72 h de actividad normal |
|---|---|---|
| Wazuh Linux | ✅ 55 casos (⚠️ la cifra de nivel alto) | ✅ analizadas |
| Wazuh Windows | ❌ 54 casos grabados, **recuento mal hecho** | ✅ analizadas (halladas 501 de 504 acciones) |
| Velociraptor Linux | ✅ 55 casos (mide si queda rastro, no si avisa) | ✅ grabadas y comprobadas · ⬜ falsas alarmas sin medir |
| Velociraptor Windows | ⬜ | ⬜ |

Cifras y qué vale: [`docs/datos.md`](docs/datos.md).

**El problema de Wazuh Windows:** se contaron como detección avisos provocados por nuestra preparación y por el lanzador, y quedaron fuera avisos buenos. Los datos están guardados: se puede recontar **sin repetir ataques**. Explicado en [`_fases/velociraptor-windows/mapa.md`](_fases/velociraptor-windows/mapa.md), (corregido el 1-dic en [dos puntos](_fases/limpieza-documentacion/correcciones.md)).

**Wazuh Linux, nivel alto:** el «2 de 55» tampoco se sostiene (1 como mucho, y dudoso). El «53 de 55» sigue en pie. [Prueba](_fases/limpieza-documentacion/correcciones.md).

## Qué toca (orden recomendado; **no empezar sin que se pida**)
1. **Recontar los ataques de Wazuh:** Windows entero y el nivel alto de Linux, **con la misma regla**. Sin máquinas. La regla («solo cuenta lo que provoca el propio ataque») se escribe y se aprueba **antes** de recontar; las cifras, hojas y tablas antiguas se conservan sin machacarlas; se declara que la regla se fijó después de ver los datos y conviene contárselo al tutor.
2. **Velociraptor Windows** (`velociraptor-windows`): plan, montaje, sensores, piloto, ataques y 72 h. Con las hojas de «qué cuenta» ya corregidas **antes** de ver sus datos.
3. **Reglas añadidas** (C2 propias, C3 externas), **si se decide**, sobre lo ya grabado; sin ellas no hay falsas alarmas de Velociraptor. No se han elegido (hay una prueba provisional que **no es resultado**). Antes: fijar la unidad y los perfiles P1–P4 de Velociraptor (la métrica los dejó pendientes) y pasar el [control de enmascaramiento](docs/normas-y-trampas.md#antes-de-añadir-reglas-c2c3).
4. **Análisis final:** avisos dudosos, tablas y comparativa Wazuh ↔ Velociraptor.
5. **Memoria** (en el repositorio no hay todavía ningún texto). Con ella: gráficas, Excel de resultados (faltan Windows y Velociraptor, y el programa que exporta usa tablas antiguas) y completar la hoja de requisitos.

## Pendiente suelto
- [ ] **Copia en disco externo** (aplazada). Las máquinas virtuales no tienen copia: [`docs/datos.md`](docs/datos.md#copias).
- [ ] Revisar a mano los avisos **dudosos** de Wazuh: 1 708 (Linux) y 2 240 (Windows).
- [ ] Confirmar con el tutor: la unidad de actividad legítima, los hitos (no consta si se presentaron los primeros), los umbrales de la poda (T5) y el tamaño y los tiempos.
- [ ] Las tablas de ataques vigentes tienen **vacío** el número de acciones por caso: rellenarlo o declararlo.
- [ ] Declaración de uso de IA para la memoria ([`Soporte/Normativa_IA.md`](Soporte/Normativa_IA.md)).
- [ ] Recomendado: cambiar la contraseña del laboratorio (hubo un incidente contenido; ver [`docs/normas-y-trampas.md`](docs/normas-y-trampas.md#contraseña-y-claves)).
- [ ] Opcional: borrar la copia de la VM Windows `D:\TFG-VMs\revision-vr-windows\` (21 GB) cuando ya no haga falta.
- [ ] Deudas técnicas: finales de línea y huellas; que el filtro de Wazuh trate las reglas `19010/19011`; 3 acciones de las 72 h de Windows sin explicar.
- [ ] Decidir si se quita del PC la política que bloquea las actualizaciones automáticas.
- [ ] Trabajo futuro: ataques disfrazados (evasión).
