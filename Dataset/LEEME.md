# Dataset: qué carpeta vale

Mapa para no perderse (4-dic-2026). Cifras y estado: [`../docs/datos.md`](../docs/datos.md). Aquí no se borra ni se mueve nada: lo antiguo se conserva para explicar los cambios. El crudo completo (todos los eventos) está fuera de git: [`../docs/datos.md`](../docs/datos.md#datos-crudos-fuera-del-repo-en-dtfg-vms).

## Ataques: guiones y fichas
`Ataques/Comandos/T<técnica>-<nombre>/` (Linux, ATA001–ATA055) y `Ataques/Comandos/windows/T…/` (Windows, ATA056–ATA109): guion, ficha (`README.md`: qué hace, de dónde sale, qué se espera ver) y material. De dónde sale cada uno (Atomic Red Team o propio): [`../_fases/analisis-final/datos/origen_ataques.csv`](../_fases/analisis-final/datos/origen_ataques.csv).

## Ataques: resultados
| Carpeta (`Ataques/Resultados/…`) | Qué es | ¿Vale? |
|---|---|---|
| `Wazuh/linux_v2/`, `Wazuh/windows_v2/` | **Ejecución vigente** de los ataques con Wazuh (20-nov; lanzador local; todo el registro guardado) | ✅ ejecución |
| `Wazuh/linux_v4/`, `Wazuh/windows_v4/` | **Recuento vigente (v4)**: el v3 más lo **repetido el 1-dic** (ATA049 en Linux; 10 casos + 3 testigos en Windows). Tablas: `Hojas/*_v4*.csv` | ✅ recuento |
| `Wazuh/linux_v3/`, `Wazuh/windows_v3/` | Recuento v3 (antes de repetir) | 🕰️ antiguo |
| `Wazuh/linux/`, `Wazuh/windows/` | Versión 1 (lanzada por SSH) | 🕰️ antiguo |
| `Wazuh/Auditado/`, `CSV/`, `Logs/`, `Perf/` | Plantillas vacías o de ejemplo de la estructura de los trabajos hermanos | — |
| `Velociraptor/linux_v1/` | **Velociraptor Linux vigente** (55 casos × 2; visibilidad) | ✅ |
| `Velociraptor/linux_v4/` | ATA049 repetido el 1-dic con Velociraptor | ✅ |
| `Velociraptor/windows_v1/` | **Campaña de Velociraptor Windows vigente** (2–3 dic; 108 ventanas). Resultado: [`../_fases/velociraptor-windows/RESULTADO.md`](../_fases/velociraptor-windows/RESULTADO.md) | ✅ |
| `Velociraptor/linux_piloto/`, `Velociraptor/linux_ojos/` | Piloto y auditoría de los «ojos» previos a V1 | 🕰️ preparación |
| `Velociraptor/linux_prueba_reglas_PROVISIONAL/` | Prueba de reglas Sigma del 29-nov | ⛔ **prohibido usar sus cifras** (la capa de reglas buena es [`../_fases/reglas-externas/`](../_fases/reglas-externas/RESULTADO.md)) |

## Actividad normal (72 h)
| Carpeta (`Legitimo/…`) | Qué es | ¿Vale? |
|---|---|---|
| `legitimo_72h/` | **Wazuh Linux** (2–5 nov) | ✅ |
| `windows/legitimo_72h/` | **Wazuh Windows** (17–20 nov) | ✅ |
| `baseline_*`, `windows/baseline_*`, `ruleids_legitimos_v1/_v2`, `resumen_por_origen_v1/_v2` | Línea base y tablas de pruebas anteriores | 🕰️ antiguo |
| Velociraptor (Linux 25–28 nov; Windows, 7–10 dic) | Sus ventanas están en `Soporte/Laboratorio/` y su análisis en `_fases/` (ver [`../docs/datos.md`](../docs/datos.md#actividad-normal-72-h)) | — |
