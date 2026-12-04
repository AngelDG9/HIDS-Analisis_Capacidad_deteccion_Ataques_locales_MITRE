# Estado del TFG

**Actualizado:** 2026-12-04 · **Entrega:** enero (apuntado el 13-nov; sin reconfirmar desde entonces).

## Dónde estamos
| Parte | Ataques | 72 h de actividad normal |
|---|---|---|
| Wazuh Linux | ✅ recontados con la regla única (ATA049 repetido con el receptor correcto) | ✅ analizadas |
| Wazuh Windows | ✅ 54 casos ejecutados y recontados (los 10 que faltaban se repitieron el 1-dic) | ✅ analizadas ([acciones](_fases/velociraptor-windows-legit/plan.md#8-registro-de-ejecución)) |
| Velociraptor Linux | ✅ 55 casos (rastro; y avisos con las reglas externas) | ✅ grabadas, comprobadas y medidas con las reglas externas |
| Velociraptor Windows | ✅ 54 casos × 2 (rastro por ojo; y avisos con las reglas externas) · [resultado](_fases/velociraptor-windows/RESULTADO.md) | ⏳ dos ensayos válidos; la ventana de 72 h, por grabar |

Cifras y qué vale: [`docs/datos.md`](docs/datos.md). Detalle: [`_fases/recuento-wazuh/RESULTADO.md`](_fases/recuento-wazuh/RESULTADO.md) y [`_fases/repetir-windows/RESULTADO.md`](_fases/repetir-windows/RESULTADO.md).

**Ojo al comparar:** los totales de Linux y Windows dependen mucho de cómo están escritos los ataques y no se presentan solos ([`docs/datos.md`](docs/datos.md#ataques), «Nunca dar Linux 53 / Windows 24 solo»).

## Qué toca (orden recomendado; **no empezar sin que se pida**)
1. **Velociraptor Windows, 72 h de actividad normal** (`velociraptor-windows-legit`, [plan](_fases/velociraptor-windows-legit/plan.md), [runbook](Soporte/Laboratorio/velociraptor/windows/legit/RUNBOOK.md)): mini-ensayo de 2 h y **ensayo nocturno de 10 h (3→4 dic) VÁLIDOS** (V1–V10). **Siguiente:** la ventana real con el acuerdo del usuario (PC 3 días encendido). **Por decidir la fecha:** la de Wazuh Windows fue de **martes a viernes** (17→20 nov); para los mismos días, mar 8-dic 00:00Z → vie 11-dic 00:00Z.
2. **Reglas externas (C3)** — hecho para ataques de los cuatro casos (también con el ojo propio de Velociraptor: ETW/EBPF) y para las 72 h normales ya grabadas ([resultado](_fases/reglas-externas/RESULTADO.md)): sin reglas propias (no hay C2, decisión del usuario). Falta añadir las 72 h de Velociraptor Windows cuando se graben: órdenes en [`analisis-final/plan.md` §5](_fases/analisis-final/plan.md#5-al-terminar-la-ventana-de-velociraptor-windows-órdenes) (probadas con el mini-ensayo).
3. **Análisis final** ([plan y avance](_fases/analisis-final/plan.md)): visibilidad, tablas por táctica y por caso, volumen, tabla maestra, origen y cobertura de los ataques y gráficas **hechos**. Faltan las 72 h de Velociraptor Windows (y regenerar tablas y gráficas con las órdenes de §5) y la hoja de cálculo (A7).
4. **Memoria** (en el repositorio no hay todavía ningún texto; guía: [`docs/guia-memoria.md`](docs/guia-memoria.md)). Antes: hoja de cálculo (A7) y completar la hoja de requisitos.

## Pendiente suelto
- [x] Comprobar que las acciones de las 72 h normales **funcionaron**: hecho para las tres ventanas grabadas (ninguna acción registrada sin ejecutar; en Wazuh Windows 2 de 504 no se lanzaron): [registro](_fases/velociraptor-windows-legit/plan.md#8-registro-de-ejecución).
- [x] Comparar Wazuh y Velociraptor en **lo mismo**: visibilidad (Linux y Windows) y mismas reglas externas → [tabla maestra](_fases/analisis-final/datos/tabla_maestra.csv).
- [ ] **Revisar tú una muestra de juicios** de los evaluadores automáticos: [`_fases/repetir-windows/revision_humana.md`](_fases/repetir-windows/revision_humana.md) (30 casos, con casillas).
- [x] **Copia externa** hecha y al día el 4-dic (sin las máquinas virtuales): [`docs/datos.md`](docs/datos.md#copias).
- [ ] **Contar al tutor** (borrador: [`nota_para_el_tutor.md`](_fases/repetir-windows/nota_para_el_tutor.md)): el cambio de regla para decidir qué es detección ([anexo](Soporte/Metrica/anexo_pertenencia_causal.md)); que 10 ataques de Windows y ATA049 se repitieron el 1-dic (otra sesión; los testigos coinciden); la decisión de no hacer C2 y cómo se hizo C3; y que el repositorio es público (con licencia).
- [ ] Confirmar con el tutor: la unidad de actividad legítima, los hitos (no consta si se presentaron los primeros), los umbrales de la poda (T5) y el tamaño y los tiempos.
- [ ] Las tablas de ataques vigentes tienen **vacío** el número de acciones por caso: rellenarlo o declararlo.
- [ ] Declaración de uso de IA para la memoria ([`Soporte/Normativa_IA.md`](Soporte/Normativa_IA.md)).
- [ ] Recomendado: cambiar la contraseña del laboratorio (hubo un incidente contenido; ver [`docs/normas-y-trampas.md`](docs/normas-y-trampas.md#contraseña-y-claves)).
- [ ] Opcional: borrar la copia de la VM Windows `D:\TFG-VMs\revision-vr-windows\` (21 GB) cuando ya no haga falta.
- [ ] Deudas técnicas: finales de línea y huellas; que el filtro de Wazuh trate las reglas `19010/19011`.
- [ ] Dos caracteres de control antiguos en carpetas protegidas (no se tocan): una ruta de `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/INVENTARIO_COPIAS.md` (`C:\TFG-copia\velociraptor-v1l\…` perdió su `\v`) y el patrón `\bausente\b` de `_fases/recuento-wazuh/comprobadores/ejecucion_de_los_ataques.py` (perdió los `\b`). **Sin efecto en resultados:** comprobado el 4-dic, ninguna de las 236 salidas de ataques contiene «ausente».
- [ ] Decidir si se quita del PC la política que bloquea las actualizaciones automáticas.
- [ ] Trabajo futuro: ataques disfrazados (evasión).
