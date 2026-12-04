# Reglas externas (capa C3) — resultado (3-dic-2026; ampliado el mismo día con el ojo propio de Velociraptor)

Plan: [`plan.md`](plan.md). Programas: `_artefactos/scripts/c3_*.py` (con pruebas). Datos: [`datos/`](datos/). Intermedios (regenerables, fuera de git): `D:\TFG-VMs\c3\`.

## Qué se hizo
- **Sin reglas propias (no hay C2)**, por decisión del usuario. **C3 = conjuntos de reglas publicados**, aplicados **fuera de línea al crudo ya guardado**, con **un solo motor** (`sigma()` de Velociraptor 0.77.3) para los dos HIDS:
  - **S1** SigmaHQ «core» y **S2** SigmaHQ «threat hunting» (commit `ddf1d4f`, 28-nov) · **S3** reglas propias de Hayabusa (commit `c12b721`, 2-dic). En Windows se usan las versiones de SigmaHQ **traducidas por Hayabusa** a los registros reales (canal y evento): es lo que usa Velociraptor y evita escribir esa traducción a mano. 3 814 + 190 + 197 reglas en Windows; 188 en Linux (S1+S2 de creación de procesos, auditd y ficheros).
  - Fuera (declarado): reglas obsoletas, de campañas concretas y de plantilla; las de nivel **informativo** (según la especificación de Sigma, sirven para etiquetar eventos y «no deben generar alertas»); en Linux, las de red y las de palabras sueltas de syslog (no salen de auditd).
- **Datos de cada HIDS al mismo formato de evento.** Windows: Velociraptor = `.evtx` subidos; Wazuh = `archives`. Linux: los dos = auditd (Wazuh `archives`, Velociraptor `audit.log`).
- **Tercera fuente: Velociraptor con su ojo propio** (`velociraptor_etw` en Windows, `velociraptor_ebpf` en Linux) = lo anterior **más** sus sensores, traducidos al formato que esperan las reglas con una traducción declarada y probada (`c3_eventos.etw_a_sysmon`, `c3_linux.ebpf_a_eventos`): ficheros creados/borrados, conexiones y DNS (Windows); ejecuciones, ficheros creados y conexiones (Linux). En Linux se añaden además las reglas de conexiones de red. Velociraptor **no anota el programa** en el 61 % de los ficheros y el 28 % de las conexiones de ETW de la campaña (medido); el número de proceso sí viene en el evento y el programa se completa con el Sysmon de la misma ventana.
- **Wazuh parte en dos líneas el 1,7 % de los sucesos de auditd** (2 975 de 179 565 en los ataques; medido): se vuelven a juntar por su número de serie antes de evaluar (`c3_linux.juntar_por_serie`).
- **Wazuh altera los registros de Windows** (medido): duplica las barras invertidas, escapa comillas y `<>&`, y **no guarda los campos cuyo valor es `-` o vacío** (0 en Wazuh frente a miles en los mismos eventos del `.evtx`). Se deshace todo eso; los campos borrados se devuelven con `-` según el esquema de cada evento en los `.evtx` de la misma máquina ([`datos/esquema_campos_evtx.json`](datos/esquema_campos_evtx.json)). Sin devolverlos, una regla de Hayabusa saltaba con **todos** los procesos de Wazuh (variante «tal cual» guardada en `D:\TFG-VMs\c3\windows_tal_cual\`: Wazuh 23/22/10 casos en Windows).
- **Qué cuenta como detección:** la **misma regla de pertenencia causal (R1–R5)** que el recuento de Wazuh, con **sus mismos programas sin cambios** (`recuento_procedencia`, `recuento_regla`, `recuento_contar.decidir`) y sus mismas listas de programas; los 473 avisos candidatos (tres rondas) los juzgaron **dos evaluadores a ciegas** (acuerdo 98,9 %; todos los «sí» coinciden). Ventana canónica = repetición 1.
- **Comprobaciones:** controles positivo y negativo exactos en los dos formatos; **evaluador de Sigma escrito aparte** sobre 12 ventanas por fuente: **0 avisos de más y 0 que falten** en las 4 fuentes (58, 70, 24 y 26 reglas que avisaron) y 0 en las ~150 reglas mudas muestreadas; lo mismo en las dos fuentes con ojo propio (61 y 26 reglas que avisaron; 4 y 5 reglas «no verificables» por usar rangos de IP o palabras sueltas, entre ellas «conexión iniciada por PowerShell») ([`datos/verificacion/`](datos/verificacion/)). La repetición 2 da **exactamente los mismos casos**. No se pudo ejecutar el programa Hayabusa como segundo motor (el sistema bloqueó un ejecutable descargado; no se esquivó).

## Resultado: ataques (casos detectados, cifra principal)
| | Wazuh C3 (bajo+ / medio+ / alto+) | Velociraptor C3 (registros) | Velociraptor C3 + ojo propio | Wazuh C1 (de fábrica; cualquiera / 7+ / 10+) |
|---|---:|---:|---:|---:|
| **Windows** (54) | **20 / 18 / 5** | **20 / 18 / 5** | **20 / 18 / 5** | 24 / 7 / 6 |
| **Linux** (55) | **22 / 10 / 0** | **22 / 10 / 0** | **25 / 11 / 1** | 53 / 1 / 0 |

- **Con las mismas reglas, los dos HIDS detectan exactamente los mismos casos** en los dos sistemas: con estas reglas los dos leen los mismos registros (Windows) y el mismo auditd (Linux). Única diferencia por conjunto: ATA067 (reinicio) en Hayabusa; Velociraptor guarda el aviso «servicio caído» porque lee el `.evtx` entero al final, y a Wazuh no le llega (su agente muere con el apagado).
- **Las reglas externas suben la gravedad:** a nivel medio o más, Wazuh de fábrica detecta 7 casos en Windows y 1 en Linux; con C3, 18 y 10 (unión con C1 en Windows: 20). A cualquier nivel, Wazuh de fábrica sigue viendo más (sobre todo en Linux, con avisos genéricos de nivel 3).
- **El ojo propio de Velociraptor:** en **Linux** añade 3 casos: ATA019 (exfiltración por `/dev/tcp`: «Linux Reverse Shell Indicator», nivel crítico, la conexión solo la ve EBPF) y ATA026/ATA048 (`nc`: EBPF guarda la ruta con la que se llamó, `/usr/bin/nc`; auditd, la real `nc.openbsd`, que la regla no reconoce). En **Windows** no añade ninguno: los ficheros y conexiones que ve el ETW solo los miran reglas genéricas («conexión iniciada por PowerShell») que saltan en muchos casos y la regla de pertenencia (R5) las trata como fondo. Antes de completar el programa que Velociraptor no anota, esa regla saltaba en pocas ventanas y daba ATA087: era un efecto de los datos incompletos, no una detección.
- Detalle: [`datos/deteccion_c3.csv`](datos/deteccion_c3.csv) (por conjunto y umbral, con la alta y la repetición 2) y [`datos/por_caso_c3.csv`](datos/por_caso_c3.csv) (caso, técnica, C1 y C3).

## Resultado: actividad normal (72 h; falsas alarmas)
| | avisos bajo+ (por hora) | medio+ | alto+ | de la receta (por acción, bajo+) | del laboratorio / del propio HIDS |
|---|---:|---:|---:|---:|---:|
| Wazuh Windows | 3 248 (45) | 1 005 (14) | 32 (0,4) | 2 291 (4,5) | 30 / 426 |
| Wazuh Linux | 13 595 (189) | 97 (1,3) | 0 | 164 (0,3) | 9 496 / ≥ 353 |
| Velociraptor Linux | 9 722 (135) | 91 (1,3) | 0 | 111 (0,2) | 9 493 / 0 |
| Velociraptor Linux + EBPF | 9 722 (135) | 91 (1,3) | 0 | 164 (0,3) | 9 493 / 0 |
| Velociraptor Windows | pendiente: la ventana de 72 h se graba del 7 al 10-dic | | | | |
- **El ojo propio no añade falsas alarmas** en Linux (mismos totales). La misma ejecución vista por auditd y por EBPF se cuenta una vez (misma regla, mismo proceso, < 2 s). Con EBPF el árbol de procesos es más completo: la parte atribuida a la receta sube de 111 a 164, la misma cifra que en Wazuh. Windows con ETW: el cálculo está probado en las 2 h del mini-ensayo (0 avisos añadidos) y queda para la ventana de 72 h.
- En Linux casi todo el ruido es del **vigilante del laboratorio** (`pgrep` cada 30 s → «Process Discovery», S2). A nivel medio o más, los dos HIDS dan ~90 avisos en 72 h, casi todos de la receta (curl con agente de usuario propio).
- El **propio agente de Wazuh** provoca avisos (inventario con `ps`, `secedit`, `auditpol`): en los ataques de Linux, 33 397 «Process Discovery» del sistema (que la regla R1 descarta) y en lo normal cientos. Velociraptor no genera ese ruido en sus datos.
- **Atribución por origen = aproximada:** se sigue el árbol de procesos (con las 6 h anteriores a t0 en Linux y el Sysmon completo de la víctima en Windows); en Wazuh Linux ~3 500 avisos quedan «sin árbol» (procesos arrancados antes, sobre todo del vigilante y del agente). Las cifras firmes son los **totales por hora y por acción**.
- Lectura «solo reglas que **no** saltan en lo normal»: Windows Wazuh 19 / 18 / 5; Linux Wazuh 11 / 4 / 0; Linux Velociraptor 12 / 4 / 0, con EBPF 15 / 5 / 1 (Velociraptor Windows, pendiente).

## Límites (a declarar)
1. Los dos evaluadores son la misma IA (acuerdo muy alto). Una muestra de 12 juicios la revisó el asistente que dirige el trabajo (también una IA, **no una persona**): coherentes y con la línea citada. Falta la revisión humana (`_fases/repetir-windows/revision_humana.md`).
2. Niveles de Sigma ≠ niveles de Wazuh: «medio+» y «7+» no son la misma escala; se comparan como lecturas paralelas.
3. Linux: Velociraptor ejecutó el guion original en 9 casos que en Wazuh C1 tienen una versión revisada como ventana oficial; C3 usa en los dos HIDS las ventanas del guion original (comparables entre sí).
4. Las traducciones del ojo propio son nuestras (declaradas y con pruebas): no hay un formato estándar de Sigma para ETW ni EBPF de Velociraptor. Cubren ficheros, red y DNS; no el registro de Windows (su sensor no se activó en la campaña).
5. Pendiente: Velociraptor Windows normal. Órdenes, en su orden, en [`../analisis-final/plan.md` §5](../analisis-final/plan.md#5-al-terminar-la-ventana-de-velociraptor-windows-órdenes) (el resumen se rehace con **todas** las fuentes: si se pasan solo las de Velociraptor Windows, la tabla de falsas alarmas pierde las demás filas).
6. «Receta por acción» divide siempre entre 504; en Wazuh Windows se lanzaron 502 (efecto 0,4 %).
