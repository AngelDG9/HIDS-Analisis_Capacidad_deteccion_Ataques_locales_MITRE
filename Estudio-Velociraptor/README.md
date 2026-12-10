# Estudio-Velociraptor

Carpeta por herramienta (misma estructura que los trabajos hermanos). **Los resultados que valen están en [`../Estudio-Comparativo/`](../Estudio-Comparativo/README.md).** El detalle de Velociraptor, bloque a bloque:

| Qué | Dónde |
|---|---|
| Ataques Linux (55 casos × 2; visibilidad) | [`RESULTADO_V1.md`](../Dataset/Ataques/Resultados/Velociraptor/linux_v1/RESULTADO_V1.md) |
| Ataques Windows (108 ventanas; visibilidad) | [`../_fases/velociraptor-windows/RESULTADO.md`](../_fases/velociraptor-windows/RESULTADO.md) |
| Detección con reglas externas y falsas alarmas (los dos HIDS) | [`../_fases/reglas-externas/RESULTADO.md`](../_fases/reglas-externas/RESULTADO.md) |
| Tabla comparativa con Wazuh y gráficas | [`../_fases/analisis-final/`](../_fases/analisis-final/plan.md) |
| Qué vale y cifras | [`../docs/datos.md`](../docs/datos.md) |

Los dos HIDS se comparan por acción de GHOSTS u hora en lo normal y por caso (técnica) en los ataques; nunca por número bruto de eventos (`Soporte/Metrica/metrica_hids.md` §10).
