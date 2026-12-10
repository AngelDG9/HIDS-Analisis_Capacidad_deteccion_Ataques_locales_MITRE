# Tablas de Wazuh en CSV: cuál es la buena

**El Excel de resultados del trabajo está en [`../Estudio-Comparativo/`](../Estudio-Comparativo/README.md).** Aquí están las tablas T1–T5 de Wazuh en CSV y los catálogos.

Estado y cifras: [`../docs/datos.md`](../docs/datos.md). No renombrar ni editar: hay huellas y programas que las usan.

## Resultados de Wazuh (vigentes: v4)
| Tabla | Linux | Windows |
|---|---|---|
| T2 ataques | ✅ `T2_ataques_v4.csv` | ✅ `T2_ataques_windows_v4.csv` |
| T3 actividad normal | ✅ `T3_legitimo.csv` | ✅ `T3_legitimo_windows.csv` (no depende de los ataques, salvo la columna `doble_uso`: ignorarla) |
| T4 rendimiento | ✅ `T4_rendimiento_v4.csv` | ✅ `T4_rendimiento_windows_v4.csv` |
| T5 poda y doble uso | ✅ `T5_pruning_v4.csv`, `T5_steps_v4.csv`, `T5_doble_uso_v4.csv` | ✅ `T5_pruning_windows_v4.csv`, `T5_steps_windows_v4.csv`, `T5_doble_uso_windows_v4.csv` |
| Linux ↔ Windows | ✅ `comparacion_linux_windows_v4.csv` (**no comparar los totales solos**: ver `docs/datos.md`) | |

- Las `*_v4_alta` son la variante «alta» (basta un evaluador).
- La v4 es la v3 con los 10 casos de Windows y ATA049 **repetidos el 1-dic** (`_fases/repetir-windows/`).
- La columna `doble_uso` de las dos T3 viene de tablas antiguas: para el doble uso vigente usar `T5_doble_uso*_v4.csv`.
- En `T4_rendimiento_windows_*` la fila del número de casos arrastra un «N = 55» delante de los 54.

Las tablas de Velociraptor no están aquí: ver `_fases/velociraptor-windows/datos/`, `_fases/reglas-externas/datos/` y `_fases/analisis-final/datos/`.

## 🕰️ Versiones antiguas (no usar como resultado)
Los ataques «v1» se lanzaban por conexión remota; los de la repetición («v2», que son los datos vigentes) desde dentro de la máquina. Los sufijos «v3» y «v4» son **recuentos** nuevos (la v4 incluye los casos repetidos el 1-dic).
- **todas las `*_v3*.csv`** (recuento previo a repetir: Windows con 10 casos sin ejecutar contados como no detectados) y **todas las `*_v2.csv`** (recuento anterior). Se conservan para explicar el cambio
- `T2_ataques.csv`, `T4_rendimiento.csv`, `T5_pruning.csv`, `T5_steps.csv`, `T5_doble_uso.csv` (Linux v1)
- todo lo `*_windows.csv` de T2, T4 y T5 sin `_v2` (primera tanda de 32 casos) y todo lo `*_windows_b2*` (v1 de 54 casos, con sus pilotos y variantes). **Excepción: `T3_legitimo_windows.csv` es vigente**
- `T2_ataques_windows_sens_*` (32 casos; aunque uno se llame `catalogo_v2`, es antiguo)
- `T2_sensibilidad*.csv`, `T2_sensibilidades_comparadas.csv` (solo v1), `T2_M1b_vs_M1a.csv`, `comparacion_linux_windows_b2.csv`
- `historico/`, `_repro_*`, `_sens/`

## Catálogos y apoyo
| Fichero | Qué es |
|---|---|
| `corpus_host.csv`, `lista_tecnicas_validas.md` | Técnicas de MITRE y cuáles son aplicables a un equipo |
| `T1_clasificacion.csv` | Tabla 1 |
| `ATA_index.csv` | Casos de Linux. `ATA_index_windows_b2.csv`: casos de Windows (los 54); los demás `ATA_index_windows*` son de tandas anteriores |
| `cobertura_p1_linux.csv`, `cobertura_atomic.csv`, `inventario_p1_windows.csv` | Cobertura |
| `repeticiones.csv` | Qué ventana vale en los casos repetidos |
| `auditoria_origen.csv` | Auditoría del origen de los ataques de Linux; el dato vigente de los 109 casos es `../_fases/analisis-final/datos/origen_ataques.csv` (difiere en ATA001) |
| `requisitos_estudio.csv`, `leyenda.csv` | Hojas «Requisitos» y «Leyenda» |
