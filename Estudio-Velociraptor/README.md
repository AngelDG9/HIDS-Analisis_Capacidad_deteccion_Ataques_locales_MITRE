# Estudio-Velociraptor

Carpeta de presentación por herramienta (misma estructura que los trabajos hermanos). **Los resultados que valen están en [`../Estudio-Comparativo/`](../Estudio-Comparativo/LEEME.md)**; aquí queda una hoja comparativa anterior; los resultados de Velociraptor, bloque a bloque, están en:

| Qué | Dónde |
|---|---|
| Ataques Linux (55 casos × 2; visibilidad) | `Dataset/Ataques/Resultados/Velociraptor/linux_v1/RESULTADO_V1.md` |
| Ataques Windows (108 ventanas; visibilidad) | [`../_fases/velociraptor-windows/RESULTADO.md`](../_fases/velociraptor-windows/RESULTADO.md) |
| Detección con reglas externas y falsas alarmas (los dos HIDS) | [`../_fases/reglas-externas/RESULTADO.md`](../_fases/reglas-externas/RESULTADO.md) |
| Tabla comparativa con Wazuh y gráficas | [`../_fases/analisis-final/`](../_fases/analisis-final/plan.md) |
| Qué vale y cifras | [`../docs/datos.md`](../docs/datos.md) |

La hoja de cálculo final está aquí: [`TFG_HIDS_Wazuh_vs_Velociraptor.xlsx`](TFG_HIDS_Wazuh_vs_Velociraptor.xlsx) (Wazuh y Velociraptor, Linux y Windows; se regenera con `_artefactos/scripts/exportar_hoja_final.py`). La unidad común con Wazuh sigue siendo la del texto original: acción de GHOSTS u hora en lo normal y caso (técnica) en los ataques; nunca el número bruto de eventos (`Soporte/Metrica/metrica_hids.md` §10).
