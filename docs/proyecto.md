# El proyecto

Qué es el TFG y las decisiones que no cambian de un día para otro. El estado va en [`../ESTADO.md`](../ESTADO.md).

## Ficha
- **Título:** *Análisis de la capacidad de detección de ataques locales de la matriz MITRE ATT&CK Enterprise mediante HIDS.*
- **Autor:** Angel Donet Granado.
- **Tutor:** D. F. Javier Muñoz Calle (Universidad de Sevilla, Dpto. Ingeniería Telemática).
- **Línea:** el tutor ha dirigido TFG de detección de ataques de **red**; este lo lleva al **equipo** (HIDS).

## Objetivo
Analizar la capacidad de detección de ataques locales del subconjunto **P1** (Impact, Exfiltration, Collection; en la guía del profesor: ransomware, exfiltración y sabotaje) con **Wazuh** y **Velociraptor** **«vírgenes»** (de fábrica), en **Linux** y **Windows**. Se mide la detección (**TPR**) y el error sobre la actividad legítima (**FP**). Para comparar los dos HIDS en lo mismo se añaden la **visibilidad** (qué huellas de cada ataque guarda cada uno) y la detección con las **mismas reglas externas publicadas** (C3). Las tablas son homogéneas con las de los TFG hermanos.

| # | Objetivo | Se ve en |
|---|---|---|
| O1 | Clasificar las técnicas P1 aplicables a un equipo | T1 |
| O2 | Ejecutar los ataques y guardarlos como «paquete equivalente a pcap» | T2 |
| O3 | Medir el error con actividad legítima simulada (GHOSTS) | T3 |
| O4 | Calcular las métricas por nivel y configuración | T4 |
| O5 | Medir el efecto de podar reglas (*pruning*) | T5 |
| O6 | Evaluar Velociraptor con los mismos ataques y compararlo con Wazuh | visibilidad (`_fases/velociraptor-windows/RESULTADO.md`, `_fases/analisis-final/datos/visibilidad_linux.csv`), C3 (`_fases/reglas-externas/RESULTADO.md`) y tabla maestra (`_fases/analisis-final/`) |
| O7 | Homogeneidad con los trabajos hermanos | Hojas «Requisitos de estudios» y «Leyenda» |
| O8 | Redactar la memoria | Memoria |

**Entregable:** tablas **T1–T5 + Requisitos + Leyenda** (estructura del Excel del profesor) y la **memoria**. El Excel que se entrega, con los dos HIDS lado a lado, está en `Estudio-Comparativo/`; las de Wazuh en CSV, en `Hojas/`; la comparativa (rastro, coste), en `Estudio-Velociraptor/`.

## Alcance
- **Técnicas:** solo P1. Aplicables a un equipo: **89** (72 de Linux y 17 que no son de Linux). Catálogo: `Hojas/corpus_host.csv` (697 técnicas, 625 aplicables a un equipo).
- **Criterio de selección:** se excluyen las técnicas cuya **única** fuente de datos es de red pura. Se compara con la Tabla 1 del profesor (MITRE **v17**) contra nuestro catálogo (**v19.1**), declarando las discrepancias (`T1029`, `T1602.001/.002`, `T1567.003`).
- **Fuera:** un tercer HIDS, Snort y análisis de red pura, coste computacional (solo experimento opcional), InfoStealer (a decidir), técnicas P2/P3, modo bloqueo (**solo detección**), comparación con cifras de los TFG hermanos (solo cualitativa).

## Método
1. **Clasificar** las técnicas.
2. **Implementar los ataques** (criterio Atomic Red Team): cada caso `ATA<NNN>` tiene contexto, guion y telemetría. Una técnica en otro sistema es otro caso. Cada ataque representativo se ejecuta **dos veces**; si difiere, se revisa. Criterio: `Soporte/Ataques/criterio_ataques.md`.
3. **Detectar** con cada HIDS en configuración virgen.
4. **Analizar** con T1–T5.

## Métrica
**Fuente única: [`../Soporte/Metrica/metrica_hids.md`](../Soporte/Metrica/metrica_hids.md), congelada (versión 1).** Cambiarla invalida medidas y exige versión nueva. Resumen:

| Plano | Unidad | Para |
|---|---|---|
| Ataque | caso = una ventana `ATA<NNN>` | TPR |
| Legítimo | evento o registro | FPR, TNR |
| Alerta | una regla de Wazuh / una fila de artifact de Velociraptor (en C3: el aviso de una regla Sigma, igual en los dos HIDS) | Precisión, F1, Usabilidad |

- `GM = √(TPR·(1−FPR))` · `Usabilidad = alertas FP / alertas TP`.
- **Entre HIDS** se compara por unidad común (**acción de GHOSTS** u **hora**) y **por técnica**. Nunca por número bruto de eventos.
- En Velociraptor se distinguen tres cosas: **visibilidad** (queda rastro), **detección** (avisa) y **falsas alarmas**. Virgen no trae reglas de comportamiento aplicables: las dos últimas necesitan reglas externas.

## Configuraciones
- **Virgen:** de fábrica, sin reglas propias ni de terceros. La telemetría estándar (auditd en Linux; Sysmon y registros en Windows) **sí** se activa: es la fuente, no una regla.
- **Wazuh:** `C0` = RS1 (de fábrica) · `C1` = RS1+RS2 (auditd) = **virgen** · `C2` = +RS3 · `C3` = +RS4. En Windows C0 = C1. Umbral: nivel de regla ≥ N.
- **Reglas añadidas** (decidido el 3-dic): **sin C2** (sin reglas propias, decisión del autor). **C3** = reglas publicadas (SigmaHQ core y threat hunting, Hayabusa) aplicadas **fuera de línea** a lo que guardó cada HIDS, con el mismo motor y la misma regla de pertenencia: [`../_fases/reglas-externas/RESULTADO.md`](../_fases/reglas-externas/RESULTADO.md). No se despliega nada en Wazuh.

## Decisiones fijadas
| Tema | Decisión |
|---|---|
| HIDS y orden | Wazuh Linux → Wazuh Windows → Velociraptor Linux y Windows |
| No mezclar | Un HIDS cada vez, sin el otro instalado. Nunca Linux y Windows a la vez |
| Actividad legítima | No es «línea base»: sirve para contar el error. **GHOSTS, 72 h** (ampliable, no reducible) |
| Internet | Laboratorio aislado con una «internet local» simulada y declarada |
| Identificadores | `ATA<NNN>`: Linux ATA001–ATA055, Windows ATA056–ATA109 |
| Ojo principal de Velociraptor Linux | auditd (mismo origen que Wazuh), guardando también su sensor propio (EBPF) |

## Requisitos del proyecto (RF/RNF)
No son los «Requisitos de estudios» de la hoja de cálculo. Los informes antiguos los citan por su código.

| Código | Requisito |
|---|---|
| RF-01 | Clasificación P1 y Tabla 1 con equivalencias |
| RF-02 | Cada ataque como «paquete equivalente a pcap» |
| RF-03 | Detección de Wazuh virgen: TPR por caso y FPR por unidad legítima |
| RF-04 | Actividad legítima simulada: GHOSTS, 72 h, denominador medido |
| RF-05 | TPR, FPR, TNR, Precisión, F1, GM y Usabilidad por HIDS × configuración × umbral |
| RF-06 | *Pruning* (T5): 500/1000, Conservative, Generalized, Aggressive |
| RF-07 | Velociraptor sobre el mismo corpus y comparación por técnica |
| RF-08 | Windows como segunda plataforma |
| RF-09 | T1–T5 + Requisitos + Leyenda |
| RF-10 | Doble iteración |
| RF-11 | Memoria con el esqueleto de los hermanos |
| RNF-01 | Reproducible, con huella `sha256` por cifra |
| RNF-02 | Métrica congelada antes de medir |
| RNF-03 | «Virgen» definido y congelado (versiones, reglas, telemetría, umbrales) |
| RNF-04 | Laboratorio aislado; sin secretos en el repositorio |
| RNF-05 | No mezclar HIDS ni plataformas |
| RNF-06 | Nada se descarta en silencio (`dudosa`); cada desviación se declara |
| RNF-07 | Sencillez, homogeneidad y reutilización |
| RNF-08 | Todo en git (commit y push por hito); `_recursos/` solo lectura. |

## Tutor
**Guía del profesor** (`guia_profesor.txt`): rige en lo esencial (filtro de técnicas y prioridad ransomware/exfiltración/sabotaje). **Desfasada** en: tercer HIDS, Snort o convertir registros en pcap, actividad sintética de pocas horas (ahora GHOSTS 72 h). FortiEDR y `ait-aecid`/`kyoushi` solo como cita.

**Hitos planteados:** H0 planificación · H1 clasificación · H2 laboratorio · H3 Wazuh Linux · H4 Wazuh Windows, Velociraptor y comparativa (**hechos**) · H5 memoria (fechas por confirmar con el tutor).

**Prioridad del tutor:** si algo no se reaprovecha, dejar ficheros equivalentes en la misma línea que los trabajos hermanos.

## Memoria
- **Esqueleto:** Introducción y estado del arte → Base teórica → Ataques → Análisis → Resultados → Conclusiones → Anexos.
- **Uso de IA:** hay que declararlo ([`declaracion-uso-ia.md`](declaracion-uso-ia.md); normativa: [`../Soporte/Normativa_IA.md`](../Soporte/Normativa_IA.md)). Dato para la declaración: primero se trabajó con agentes de **opencode** (guardados en `../_archivo/opencode/`) y desde mediados de noviembre de 2026 con **Claude Code**.
- **Qué declarar sobre las medidas:** [`datos.md`](datos.md#límites-que-hay-que-declarar).

## Material de referencia
`_recursos/` (no está en git, solo lectura):
- `reuniones/02/` guía del profesor (`guia_profesor.txt`) y notas · `reuniones/03/` notas, Excel de las Tablas 1 y 2–5, y TFM/PDF de referencia.
- `recursos_profesor/` documentación y programas del profesor, repositorio hermano **Snort-FG-PA** (modelo de carpetas) y TFG similares.

**Trabajos hermanos:** repositorio de red [ignmercam/mitre-attack-ids-detection-optimization](https://github.com/ignmercam/mitre-attack-ids-detection-optimization) (métricas y *pruning*; `TOTAL_LEG_FLOWS = 78.694.206`), [javgarbor10/Snort-FG-PA](https://github.com/javgarbor10/Snort-FG-PA-Analisis_Capacidad_deteccion_Ataques_red); TFM de Linares (umbral y falsos positivos), Peña (control benigno y doble conteo) y de Velociraptor como HIDS (perfiles P1–P4, correspondencia con Wazuh).

**Enlaces:** [ATT&CK](https://attack.mitre.org/matrices/enterprise/) · [versiones](https://attack.mitre.org/resources/versions/) · [STIX](https://github.com/mitre/cti) · [Wazuh](https://documentation.wazuh.com/) · [Velociraptor](https://docs.velociraptor.app/) · [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) · [GHOSTS](https://github.com/cmu-sei/GHOSTS/) · VMs del profesor: http://ait08.us.es/MVs/Alumnos/

## Glosario
- **HIDS / NIDS:** detector en el equipo / en la red.
- **Wazuh:** HIDS libre con servidor y agentes; avisa con reglas (`rule.id`, nivel).
- **Velociraptor (VR):** recoge información con *artifacts*. De fábrica no trae reglas de aviso aplicables, pero tiene un motor Sigma (`sigma()`), que es el que se usó en C3 para los dos HIDS.
- **P1–P4:** grupos de tácticas (P1 es nuestro alcance). (La idea inicial de «perfiles» de Velociraptor equivalentes a niveles no se usó: en C3 se usan los niveles de Sigma.)
- **ATA<NNN>:** un ataque = un caso = una ventana de tiempo.
- **Paquete equivalente a pcap:** carpeta del ataque con contexto, acciones y telemetría.
- **TPR / FPR:** parte de ataques detectados / parte de la actividad normal que genera alarma.
- **RS1..RS4:** capas de reglas de Wazuh (fábrica, auditd, propias, externas).
- **auditd / Sysmon:** registradores de actividad de Linux / Windows.
- **EBPF / ETW:** sensores propios que usa Velociraptor en Linux / Windows.
- **GHOSTS:** programa que simula actividad de una persona.
- **Dudosa:** aviso que no se ha podido clasificar; no cuenta como detección.
- **Lanzador:** lo que usamos para arrancar cada ataque; no es parte del ataque.
- **Árbol de procesos del ataque:** el guion del ataque y los programas que él mismo lanza.
- **Doble uso:** regla que salta tanto en un ataque como en la actividad normal.
- **Poda (*pruning*):** quitar reglas ruidosas y ver qué se gana y qué se pierde (T5).
- **TNR / GM:** parte de la actividad normal sin alarma / nota que combina TPR y TNR.
- **M, denominador:** número de eventos legítimos con el que se calcula el FPR.
- **`Auditado`, M1b:** avisos ya clasificados uno a uno / su recuento usando el ruido de las 72 h.
- **FIM:** vigilancia de cambios en ficheros (y registro) de Wazuh.
- **Ojos:** los sensores de los que lee Velociraptor.
- **V1 / V1-L:** ataques / 72 h con Velociraptor. En las 72 h, **V1–V9** (Linux) y **V1–V10** (Windows) son además los criterios de validez. **E0:** ensayo previo.
- **Snapshot:** foto de una máquina virtual a la que se puede volver.
- **C3 / S1–S3:** capa de reglas externas: SigmaHQ «core» (S1), SigmaHQ «threat hunting» (S2) y Hayabusa (S3).
- **Visibilidad / huella:** si el rastro de un ataque (un fichero, una orden, una conexión…) está en lo que guardó el HIDS, avise o no.
- **Ojo propio:** el sensor de Velociraptor (ETW en Windows, EBPF en Linux), frente a los registros del sistema que leen los dos HIDS.
- **R1–R5:** los pasos de la regla de pertenencia causal (origen, hora, programa de la técnica, fichero del laboratorio, fondo).
- **Repetición 1 / 2:** las dos ejecuciones de cada ataque; la 1 es la que cuenta y la 2 comprueba que sale lo mismo.
