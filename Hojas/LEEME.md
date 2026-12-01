# Tablas: cuál es la buena

Estado y cifras: [`../docs/datos.md`](../docs/datos.md). No renombrar ni editar: hay huellas y programas que las usan.

## Resultados de Wazuh
| Tabla | Linux | Windows |
|---|---|---|
| T2 ataques | ✅ `T2_ataques_v2.csv` (⚠️ nivel 7+) | ⚠️ `T2_ataques_windows_v2.csv` |
| T3 actividad normal | ✅ `T3_legitimo.csv` | ✅ `T3_legitimo_windows.csv` (⚠️ solo la columna `doble_uso`) |
| T4 rendimiento | ✅ `T4_rendimiento_v2.csv` (⚠️ nivel 7+) | ⚠️ `T4_rendimiento_windows_v2.csv` |
| T5 poda y doble uso | ✅ `T5_pruning_v2.csv`, `T5_steps_v2.csv`, `T5_doble_uso_v2.csv` (⚠️ nivel 7+) | ⚠️ `T5_pruning_windows_v2.csv`, `T5_steps_windows_v2.csv`, `T5_doble_uso_windows_v2.csv` |
| Linux ↔ Windows | ⚠️ `comparacion_linux_windows_v2.csv` | |

En `T4_rendimiento_windows_v2.csv` la fila del número de casos arrastra un «N = 55» delante de los 54: revisarlo al recontar.

`T3_legitimo.csv` toma su columna `doble_uso` de la tabla antigua `T5_doble_uso.csv` (lo dice su cabecera): revisarlo al recontar.

Velociraptor no tiene tablas aquí todavía: sus resultados están en `Dataset/Ataques/Resultados/Velociraptor/`.

## 🕰️ Versiones antiguas (no usar como resultado)
Los ataques «v1» se lanzaban por conexión remota; los «v2» (vigentes) desde dentro de la máquina.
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
| `repeticiones.csv`, `auditoria_origen.csv` | Qué ventana vale en los casos repetidos y origen de cada ataque |
| `requisitos_estudio.csv`, `leyenda.csv` | Hojas «Requisitos» y «Leyenda» |

`../Estudio-Wazuh/TFG_HIDS_Wazuh_linux.xlsx` es una exportación **antigua** (16-oct). **Ojo:** `exportar_excel.py` tiene fijadas las tablas **v1**; hay que adaptarlo antes de volver a generarla.
