# Reglas externas (capa C3) — resultado (3-dic-2026)

Plan: [`plan.md`](plan.md). Programas: `_artefactos/scripts/c3_*.py` (con pruebas). Datos: [`datos/`](datos/). Intermedios (regenerables, fuera de git): `D:\TFG-VMs\c3\`.

## Qué se hizo
- **Sin reglas propias (no hay C2)**, por decisión del usuario. **C3 = conjuntos de reglas publicados**, aplicados **fuera de línea al crudo ya guardado**, con **un solo motor** (`sigma()` de Velociraptor 0.77.3) para los dos HIDS:
  - **S1** SigmaHQ «core» y **S2** SigmaHQ «threat hunting» (commit `ddf1d4f`, 28-nov) · **S3** reglas propias de Hayabusa (commit `c12b721`, 2-dic). En Windows se usan las versiones de SigmaHQ **traducidas por Hayabusa** a los registros reales (canal y evento): es lo que usa Velociraptor y evita escribir esa traducción a mano. 3 814 + 190 + 197 reglas en Windows; 188 en Linux (S1+S2 de creación de procesos, auditd y ficheros).
  - Fuera (declarado): reglas obsoletas, de campañas concretas y de plantilla; las de nivel **informativo** (según la especificación de Sigma, sirven para etiquetar eventos y «no deben generar alertas»); en Linux, las de red y las de palabras sueltas de syslog (no salen de auditd).
- **Datos de cada HIDS al mismo formato de evento.** Windows: Velociraptor = `.evtx` subidos; Wazuh = `archives`. Linux: los dos = auditd (Wazuh `archives`, Velociraptor `audit.log`).
- **Wazuh altera los registros de Windows** (medido): duplica las barras invertidas, escapa comillas y `<>&`, y **no guarda los campos cuyo valor es `-` o vacío** (0 en Wazuh frente a miles en los mismos eventos del `.evtx`). Se deshace todo eso; los campos borrados se devuelven con `-` según el esquema de cada evento en los `.evtx` de la misma máquina ([`datos/esquema_campos_evtx.json`](datos/esquema_campos_evtx.json)). Sin devolverlos, una regla de Hayabusa saltaba con **todos** los procesos de Wazuh (variante «tal cual» guardada en `D:\TFG-VMs\c3\windows_tal_cual\`: Wazuh 23/22/10 casos en Windows).
- **Qué cuenta como detección:** la **misma regla de pertenencia causal (R1–R5)** que el recuento de Wazuh, con **sus mismos programas sin cambios** (`recuento_procedencia`, `recuento_regla`, `recuento_contar.decidir`) y sus mismas listas de programas; los 465 avisos candidatos los juzgaron **dos evaluadores a ciegas** (acuerdo 98,9 %; los 132 «sí» coinciden). Ventana canónica = repetición 1.
- **Comprobaciones:** controles positivo y negativo exactos en los dos formatos; **evaluador de Sigma escrito aparte** sobre 12 ventanas por fuente: **0 avisos de más y 0 que falten** en las 4 fuentes (58, 70, 24 y 26 reglas que avisaron) y 0 en las ~150 reglas mudas muestreadas ([`datos/verificacion/`](datos/verificacion/)). La repetición 2 da **exactamente los mismos casos**. No se pudo ejecutar el programa Hayabusa como segundo motor (el sistema bloqueó un ejecutable descargado; no se esquivó).

## Resultado: ataques (casos detectados, cifra principal)
| | Wazuh C3 (bajo+ / medio+ / alto+) | Velociraptor C3 | Wazuh C1 (de fábrica; cualquiera / 7+ / 10+) |
|---|---:|---:|---:|
| **Windows** (54) | **20 / 18 / 5** | **20 / 18 / 5** | 24 / 7 / 6 |
| **Linux** (55) | **22 / 10 / 0** | **22 / 10 / 0** | 53 / 1 / 0 |

- **Con las mismas reglas, los dos HIDS detectan exactamente los mismos casos** en los dos sistemas: con estas reglas los dos leen los mismos registros (Windows) y el mismo auditd (Linux). Única diferencia por conjunto: ATA067 (reinicio) en Hayabusa; Velociraptor guarda el aviso «servicio caído» porque lee el `.evtx` entero al final, y a Wazuh no le llega (su agente muere con el apagado).
- **Las reglas externas suben la gravedad:** a nivel medio o más, Wazuh de fábrica detecta 7 casos en Windows y 1 en Linux; con C3, 18 y 10 (unión con C1 en Windows: 20). A cualquier nivel, Wazuh de fábrica sigue viendo más (sobre todo en Linux, con avisos genéricos de nivel 3).
- **Lo que C3 no aprovecha:** el ojo propio de Velociraptor (ETW: ficheros y red, donde ve más que Wazuh) no lo usa ningún conjunto de reglas estándar. Trabajo futuro.
- Detalle: [`datos/deteccion_c3.csv`](datos/deteccion_c3.csv) (por conjunto y umbral, con la alta y la repetición 2) y [`datos/por_caso_c3.csv`](datos/por_caso_c3.csv) (caso, técnica, C1 y C3).

## Resultado: actividad normal (72 h; falsas alarmas)
| | avisos bajo+ (por hora) | medio+ | alto+ | de la receta (por acción, bajo+) | del laboratorio / del propio HIDS |
|---|---:|---:|---:|---:|---:|
| Wazuh Windows | 3 248 (45) | 1 005 (14) | 32 (0,4) | 2 291 (4,5) | 30 / 426 |
| Wazuh Linux | 13 299 (185) | 97 (1,3) | 0 | 164 (0,3) | 9 336 / ≥ 353 |
| Velociraptor Linux | 9 722 (135) | 91 (1,3) | 0 | 111 (0,2) | 9 493 / 0 |
| Velociraptor Windows | pendiente: la ventana de 72 h se graba del 7 al 10-dic | | | | |
- En Linux casi todo el ruido es del **vigilante del laboratorio** (`pgrep` cada 30 s → «Process Discovery», S2). A nivel medio o más, los dos HIDS dan ~90 avisos en 72 h, casi todos de la receta (curl con agente de usuario propio).
- El **propio agente de Wazuh** provoca avisos (inventario con `ps`, `secedit`, `auditpol`): en los ataques de Linux, 33 397 «Process Discovery» del sistema (que la regla R1 descarta) y en lo normal cientos. Velociraptor no genera ese ruido en sus datos.
- **Atribución por origen = aproximada:** se sigue el árbol de procesos (con las 6 h anteriores a t0 en Linux y el Sysmon completo de la víctima en Windows); en Wazuh Linux ~3 200 avisos quedan «sin árbol» (procesos arrancados antes, sobre todo del vigilante y del agente). Las cifras firmes son los **totales por hora y por acción**.
- Lectura «solo reglas que **no** saltan en lo normal»: Windows Wazuh 19 / 18 / 5; Linux Wazuh 11 / 4 / 0; Linux Velociraptor 12 / 4 / 0 (Velociraptor Windows, pendiente).

## Límites (a declarar)
1. Los dos evaluadores son la misma IA (acuerdo muy alto); revisada a mano una muestra de 12 juicios: coherentes y con la línea citada.
2. Niveles de Sigma ≠ niveles de Wazuh: «medio+» y «7+» no son la misma escala; se comparan como lecturas paralelas.
3. Linux: Velociraptor ejecutó el guion original en 9 casos que en Wazuh C1 tienen una versión revisada como ventana oficial; C3 usa en los dos HIDS las ventanas del guion original (comparables entre sí).
4. Pendiente: Velociraptor Windows normal → `python _artefactos/scripts/c3_legitimo.py --dir D:\TFG-VMs\c3\legitimo --fuentes vr_windows --vr-windows <crudo_vr\evtx_vr> --t0 ... --t1 ...` y volver a generar las tablas.
