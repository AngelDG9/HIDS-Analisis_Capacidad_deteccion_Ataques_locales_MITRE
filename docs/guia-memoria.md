# Guía para redactar la memoria

Qué contar en cada capítulo y **de dónde sale cada cosa**. Aquí no hay cifras: se enlazan (cada dato vive en un solo sitio, normalmente [`datos.md`](datos.md) o el `RESULTADO.md` de su bloque). Esqueleto fijado en [`proyecto.md`](proyecto.md#memoria).

## 1. Introducción y estado del arte
- Problema, objetivo y alcance (P1: Impact, Exfiltration, Collection; equipo, no red): [`proyecto.md`](proyecto.md) (objetivo, alcance, decisiones).
- Trabajos hermanos y TFM de referencia (red, umbral, control benigno, Velociraptor): [`proyecto.md`](proyecto.md#material-de-referencia).
- Por qué dos HIDS tan distintos: Wazuh avisa con reglas; Velociraptor recoge datos y no trae reglas de aviso en este montaje.

## 2. Base teórica
- MITRE ATT&CK (v19.1 frente a la Tabla 1 del profesor en v17), técnicas aplicables a un equipo: `Hojas/corpus_host.csv`, `Hojas/T1_clasificacion.csv`.
- Fuentes de datos del equipo: auditd y Sysmon (registros) frente a EBPF y ETW (sensores propios de Velociraptor). Glosario: [`proyecto.md`](proyecto.md#glosario).
- Métrica congelada (TPR, FPR, precisión, F1, GM, usabilidad; unidades por plano): `Soporte/Metrica/metrica_hids.md`. Qué cuenta como detección (regla de pertenencia causal): `Soporte/Metrica/anexo_pertenencia_causal.md`.
- Reglas Sigma y por qué se usan como «reglas externas» (formato común, independiente del HIDS): [`../_fases/reglas-externas/plan.md`](../_fases/reglas-externas/plan.md).

## 3. Laboratorio y ataques
- Montaje (versiones: [`datos.md`](datos.md#máquinas-virtuales); víctimas Linux y Windows, red aislada): `Soporte/Laboratorio/README.md`, `Soporte/Laboratorio/velociraptor/MONTAJE_V0.md`, `Soporte/Laboratorio/velociraptor/windows/`.
- Los 109 casos (`ATA001`–`ATA109`), cada uno con contexto, guion y telemetría («paquete equivalente a pcap»): `Dataset/Ataques/Comandos/`, `Hojas/ATA_index*.csv`, cobertura: `Hojas/cobertura_p1_linux.csv` y `_fases/analisis-final/datos/cobertura_p1_windows.csv`; origen de cada ataque (Atomic Red Team o propio): `_fases/analisis-final/datos/origen_ataques.csv`.
- Cómo se ejecuta cada caso (foto limpia, marcas de inicio y fin, dos repeticiones) y cómo se comprueba que el ataque funcionó: `_fases/repetir-windows/validez.md`, [`../_fases/velociraptor-windows/RESULTADO.md`](../_fases/velociraptor-windows/RESULTADO.md).
- Actividad normal: GHOSTS, 72 h, la misma receta en las dos ventanas de cada sistema (Linux d1–d3, Windows w1–w3; mismo reparto de 504 acciones), y la comprobación de que las acciones se ejecutaron: [`../_fases/velociraptor-windows-legit/plan.md`](../_fases/velociraptor-windows-legit/plan.md#8-registro-de-ejecución).

## 4. Análisis (método)
- Tres preguntas distintas: **visibilidad** (¿queda rastro?), **detección** (¿avisa?, con reglas de fábrica C1 y con reglas externas C3) y **falsas alarmas** (72 h normales).
- Comparación justa entre HIDS: las mismas huellas buscadas en el crudo de los dos; las mismas reglas, el mismo motor y la misma regla de pertenencia aplicados a lo que guardó cada uno ([`../_fases/reglas-externas/RESULTADO.md`](../_fases/reglas-externas/RESULTADO.md), «Qué se hizo»).
- Dos evaluadores de IA por separado para lo que la regla no decide sola (no fueron del todo ciegos: declararlo); comprobaciones independientes (evaluador de Sigma aparte, repetición 2).
- Lo que se tuvo que corregir en los datos de Wazuh antes de comparar (registros de Windows alterados; sucesos de auditd partidos): mismo `RESULTADO.md`.

## 5. Resultados
Tabla única: [`../_fases/analisis-final/datos/tabla_maestra.csv`](../_fases/analisis-final/datos/tabla_maestra.csv) · por táctica y por caso: `por_tactica.csv`, `por_caso.csv` · gráficas: [`../_fases/analisis-final/graficas/`](../_fases/analisis-final/graficas/).

| Apartado | Fuente | Gráfica |
|---|---|---|
| Detección de Wazuh de fábrica (T2–T5) | [`datos.md`](datos.md#ataques), `Hojas/LEEME.md` | — |
| Visibilidad Wazuh ↔ Velociraptor | Windows: [`velociraptor-windows/RESULTADO.md`](../_fases/velociraptor-windows/RESULTADO.md); Linux: `_fases/analisis-final/datos/resumen_visibilidad_linux.txt` | `g2_visibilidad.png` |
| Detección con reglas externas (los dos HIDS y el ojo propio) | [`reglas-externas/RESULTADO.md`](../_fases/reglas-externas/RESULTADO.md) | `g1_deteccion_c3.png` |
| Falsas alarmas (72 h) | [`datos.md`](datos.md#actividad-normal-72-h) (C1) y `reglas-externas/RESULTADO.md` (C3) | `g3_falsas_alarmas.png` |
| Coste (volumen guardado por hora) | `_fases/analisis-final/datos/coste.csv` | `g4_volumen.png` |
| Por táctica y técnica | `por_tactica.csv`, `por_caso.csv` | `g5_por_tactica.png` |

**Ideas que sostienen los datos** (comprobadas; cada una con su fuente arriba):
1. Con las **mismas reglas** aplicadas a lo que guardó cada uno (con un mismo motor, el de Velociraptor, fuera de línea), salen **los mismos casos**: en los registros que leen los dos, la información es equivalente; la diferencia está en lo que Velociraptor recoge además. (Velociraptor no avisó en vivo y el motor de Wazuh no intervino en esta capa.)
2. Cada fuente tiene su fuerte: líneas de órdenes y texto de PowerShell en los registros del sistema; ficheros y red en los sensores propios de Velociraptor (en Windows, Wazuh también ve casi todos los ficheros).
3. Ver más **cuesta**: el sensor propio de Velociraptor en Linux guarda casi diez veces más datos por hora que Wazuh (unas 55 en Windows, contando solo lo que Wazuh recibe del equipo).
4. Las reglas externas **suben la gravedad** de lo detectado; a nivel bajo, la detección de fábrica de Wazuh se apoya en avisos genéricos.
5. Los totales Linux ↔ Windows dependen de **cómo están escritos los ataques**: dar siempre las tres lecturas ([`datos.md`](datos.md#cómo-leer-las-cifras)).

## 6. Conclusiones
Las cinco ideas anteriores, respondiendo a los objetivos O1–O8 de [`proyecto.md`](proyecto.md#objetivo). Trabajo futuro: ataques disfrazados (evasión), reglas para el ETW/EBPF (no hay un formato estándar), reglas propias (C2, fuera de alcance por decisión).

## 7. Límites (obligatorio declararlos)
Lista corta: [`datos.md`](datos.md#límites-que-hay-que-declarar). Detalle: [`limites-detalle.md`](limites-detalle.md) y los «Límites» de [`reglas-externas/RESULTADO.md`](../_fases/reglas-externas/RESULTADO.md). Los que más pesan: evaluadores = la misma IA (el autor revisó 30 juicios: [`revision-humana/resultado.md`](../_fases/revision-humana/resultado.md)); regla de detección fijada después de ver datos; escalas de nivel distintas (Sigma ↔ Wazuh).

## Anexos y obligaciones
- **Declaración de uso de IA:** redactada en [`declaracion-uso-ia.md`](declaracion-uso-ia.md) (normativa: [`../Soporte/Normativa_IA.md`](../Soporte/Normativa_IA.md)).
- Hoja de cálculo final (con Requisitos y Leyenda): [`Estudio-Velociraptor/TFG_HIDS_Wazuh_vs_Velociraptor.xlsx`](../Estudio-Velociraptor/TFG_HIDS_Wazuh_vs_Velociraptor.xlsx) (se regenera con `exportar_hoja_final.py`). Las tablas T1–T5 de Wazuh están en `Hojas/`.
- Reproducibilidad: programas en `_artefactos/scripts/` (con pruebas) y crudo fuera de git ([`datos.md`](datos.md#datos-crudos)).
