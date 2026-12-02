# Estado del TFG

**Actualizado:** 2026-12-01 · **Entrega:** enero (apuntado el 13-nov; sin reconfirmar desde entonces).

## Dónde estamos
| Parte | Ataques | 72 h de actividad normal |
|---|---|---|
| Wazuh Linux | ✅ recontados con la regla única (ATA049 repetido con el receptor correcto) | ✅ analizadas |
| Wazuh Windows | ✅ 54 casos ejecutados y recontados (los 10 que faltaban se repitieron el 1-dic) | ✅ analizadas (halladas 501 de 504 acciones) |
| Velociraptor Linux | ✅ 55 casos (mide si queda rastro, no si avisa; ATA049 repetido) | ✅ grabadas y comprobadas · ⬜ falsas alarmas sin medir |
| Velociraptor Windows | 🔧 plan, montaje (W0) y sondas de los sensores hechos; falta el piloto y la campaña | ⬜ |

Cifras y qué vale: [`docs/datos.md`](docs/datos.md). Detalle: [`_fases/recuento-wazuh/RESULTADO.md`](_fases/recuento-wazuh/RESULTADO.md) y [`_fases/repetir-windows/RESULTADO.md`](_fases/repetir-windows/RESULTADO.md).

**Ojo al comparar:** los totales de Linux y Windows dependen mucho de cómo están escritos los ataques y no se presentan solos ([autoevaluación](_fases/repetir-windows/autoevaluacion.md)).

## Qué toca (orden recomendado; **no empezar sin que se pida**)
1. **Velociraptor Windows** (`velociraptor-windows`, [plan](_fases/velociraptor-windows/plan.md) y [estado](_fases/velociraptor-windows/RESULTADO_W0_W1.md)): **siguiente:** ventana de ensayo completa del orquestador, piloto de 7 casos × 2, campaña de 108 ventanas (~27 h con el PC encendido y sin tocar) y 72 h. **Antes de empezar:** leer los apartados 6–7 de [`_fases/velociraptor-windows/mapa.md`](_fases/velociraptor-windows/mapa.md) y [`docs/normas-y-trampas.md`](docs/normas-y-trampas.md); la campaña debe **fallar si un guion se para**, con material copiado por caso y control de validez (usar `_artefactos/scripts/validez_ataques.py` y el modelo de `orquestar_repeticion_windows.py`); puntuar con la regla única. Con dos máquinas encendidas el PC queda con unos 2 GB: cerrar todo lo demás. En la ventana de 72 h, **guardar también el resultado de cada acción** del simulador (en las anteriores solo consta que se lanzó).
2. **Reglas añadidas** (C2 propias, C3 externas), **si se decide**, sobre lo ya grabado; sin ellas no hay falsas alarmas de Velociraptor. No se han elegido (hay una prueba provisional que **no es resultado**). Antes: fijar la unidad y los perfiles P1–P4 de Velociraptor (la métrica los dejó pendientes) y pasar el [control de enmascaramiento](docs/normas-y-trampas.md#antes-de-añadir-reglas-c2c3).
3. **Análisis final:** tablas y comparativa Wazuh ↔ Velociraptor.
4. **Memoria** (en el repositorio no hay todavía ningún texto). Con ella: gráficas, Excel de resultados (faltan Windows y Velociraptor, y el programa que exporta usa tablas antiguas) y completar la hoja de requisitos.

## Pendiente suelto
- [ ] Comprobar que las acciones de las 72 h normales **funcionaron** (hoy solo consta que se lanzaron).
- [ ] Comparar Wazuh y Velociraptor en **lo mismo** (visibilidad contra visibilidad, desde el crudo guardado).
- [ ] **Revisar tú una muestra de juicios** de los evaluadores automáticos: [`_fases/repetir-windows/revision_humana.md`](_fases/repetir-windows/revision_humana.md) (30 casos, con casillas).
- [ ] **Copia externa:** hecha para el crudo (pendrive, 32 GB, verificada) pero **sin las máquinas virtuales** (107 GB, no caben); añadir la campaña de Velociraptor Windows al acabar: [`docs/datos.md`](docs/datos.md#copias).
- [ ] **Contar al tutor** (borrador: [`nota_para_el_tutor.md`](_fases/repetir-windows/nota_para_el_tutor.md)): el cambio de regla para decidir qué es detección ([anexo](Soporte/Metrica/anexo_pertenencia_causal.md)) y que 10 ataques de Windows y ATA049 se repitieron el 1-dic (otra sesión; los testigos coinciden).
- [ ] Confirmar con el tutor: la unidad de actividad legítima, los hitos (no consta si se presentaron los primeros), los umbrales de la poda (T5) y el tamaño y los tiempos.
- [ ] Las tablas de ataques vigentes tienen **vacío** el número de acciones por caso: rellenarlo o declararlo.
- [ ] Declaración de uso de IA para la memoria ([`Soporte/Normativa_IA.md`](Soporte/Normativa_IA.md)).
- [ ] Recomendado: cambiar la contraseña del laboratorio (hubo un incidente contenido; ver [`docs/normas-y-trampas.md`](docs/normas-y-trampas.md#contraseña-y-claves)).
- [ ] Opcional: borrar la copia de la VM Windows `D:\TFG-VMs\revision-vr-windows\` (21 GB) cuando ya no haga falta.
- [ ] Deudas técnicas: finales de línea y huellas; que el filtro de Wazuh trate las reglas `19010/19011`; 3 acciones de las 72 h de Windows sin explicar.
- [ ] Decidir si se quita del PC la política que bloquea las actualizaciones automáticas.
- [ ] Trabajo futuro: ataques disfrazados (evasión).
