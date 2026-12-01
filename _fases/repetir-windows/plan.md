---
nombre: Control de validez de todos los ataques y repeticion de los que no se ejecutaron (Windows)
fecha: 2026-12-01
estado: PASOS 0-4 HECHOS (validez.md). CAMPANA PARADA el 2026-12-01 18:50 UTC en la primera ventana (ATA061_iter1): el sistema cerro el proceso por falta de memoria (PC de 16 GB con las dos VMs encendidas: quedaban ~2 GB libres). Ninguna ventana completada. Pendiente de relanzar solo cuando el usuario lo pida y haya memoria.
depende_de: _fases/recuento-wazuh/RESULTADO.md · _fases/repetir-windows/autoevaluacion.md
---

# Plan: `repetir-windows`

## Decisiones del 1-dic (el usuario delega: «hazlo tú todo»)
- **Lista a repetir** (validez.md): los 10 de Windows y **ATA049** (Linux, en Wazuh; en Velociraptor Linux solo si el servidor se puede levantar sin tocar su configuracion). ATA063 queda parcial y declarado.
- **Por que ATA049 se repite y otros parciales no:** su fallo es del laboratorio (receptor equivocado), no de la tecnica. Se repite con el MISMO guion; solo cambia el receptor a `sink_webdav.py` en el puerto 9090.
- **Orden:** primero los 3 testigos (ATA070, 061, 069) en Windows; si reproducen el 20-nov, los 10. Despues ATA049 en Linux.
- **Programas:** `orquestar_repeticion_windows.py` y `orquestar_repeticion_linux.py` (envuelven los originales sin tocarlos; copia de material por caso, control de validez, registros de los receptores, comprobaciones de misma maquina).

## Para qué
Tener la medida de Windows **completa y válida**, y que **ningún ataque, de ningún sistema, cuente sin prueba de que funcionó**.

## Revisado antes de diseñar
| Lo comprobado | Dato |
|---|---|
| Casos parados en v2 (las dos repeticiones) | ATA058, 078, 080, 091, 098, 099, 100, 101, 102, 106 |
| En v1 | Ninguno se paró; sus materiales se copiaban antes de cada ataque (091 y 106, efecto parcial) |
| Material en el PC | `rclone`, PortableGit y `sqlite3` en `D:\TFG-VMs\material-windows\ataques\`; `Inveigh.ps1`, DLL y VHD en `...\b2\`. VHD, Inveigh y DLL con la huella anotada en `prestaging_b2.md` |
| Dónde los espera cada guion | Rutas escritas en el propio guion (`C:\lab-attack\_tools\`, `C:\tfg-tools\`, `C:\lab-attack\ATAnnn\labdisk100.vhd`, junto al guion). **Los guiones no se tocan** |
| Por qué no saltó | La campaña daba la ventana por buena si había datos |

## Decisiones
| # | Decisión | Por qué |
|---|---|---|
| 1 | **Primero el control de validez, sin máquinas, a los 109 casos de los dos sistemas** con las salidas ya guardadas | No repetir 10 y descubrir después que fallaba otro. Mismo control en Linux y Windows |
| 2 | El criterio de «el ataque funcionó» se escribe **por caso** a partir **solo del código del guion**: dos evaluadores que no ven salidas ni resultados dicen qué debe aparecer en su salida. Tres resultados: **válido**, **parcial** (la técnica se ejecutó pero no logró todo; se declara) y **no ejecutado** | Fijado antes de mirar. *(Yo ya he leído salidas: por eso no escribo los criterios.)* |
| 3 | Se repiten **todos** los «no ejecutado» (al menos los 10). Los «parcial» se declaran, no se repiten, salvo que la causa sea del laboratorio (como el envío rechazado de ATA049): esos se **listan y se decide contigo** | No elegir según convenga |
| 4 | Copia del material **antes de cada ataque** y solo el de ese caso; se vuelve a la foto limpia después | Igual que la v1 de Windows y que la preparación de Linux. La foto no se modifica |
| 5 | Todo lo demás **idéntico** al 20-nov: foto `lab-listo-windows-ataques-gui`, mismo lanzador, 2 repeticiones, mismo cierre con vigilancia de ficheros forzada, todos los eventos guardados | Comparabilidad con los otros 44 |
| 6 | **3 casos testigo** ya válidos se repiten en la misma sesión, elegidos ahora: **ATA070** (se detecta por un programa), **ATA061** (por el texto del guion), **ATA069** (no se detecta) | Demuestra que la sesión nueva reproduce la del 20-nov. Si un testigo cambia, **se para** y se averigua por qué |
| 7 | La campaña **falla** si el guion se para o no cumple su criterio | Que no vuelva a pasar |
| 8 | Se puntúa con la **misma regla y el mismo programa**. Las listas ya valen; los avisos nuevos que no sean de un programa los juzgan dos evaluadores con la misma instrucción | Comparabilidad |
| 9 | Hasta que juzguen, **sin cifras** en títulos de commits ni en la memoria del agente | Mejorar la ceguera |
| 10 | Resultado en ficheros nuevos (`windows_v4/`, `Hojas/*_v4`): 44 casos del 20-nov + los repetidos. Se informa de qué casos vienen de cada sesión. Linux no cambia | Nada se machaca |

## Comprobaciones de «misma máquina y mismo detector» (antes de atacar)
Reglas del servidor de Wazuh (contra la copia guardada el 20-nov) · versión y configuración del agente (huella de `ossec.conf` `d360dfc5…`) · configuración de Sysmon (`055FEBC6…`) · políticas de registro · sin antivirus, actualizaciones bloqueadas, sin internet · sesión iniciada. **Cualquier diferencia detiene la campaña.**

## Pasos
| Paso | Qué | Criterio para seguir |
|---|---|---|
| 0 | Marca en git y foto de huellas (repositorio y crudo) | Anotado |
| 1 | Criterios de validez por caso (instrucción escrita y subida antes) | Los dos evaluadores responden los 118 guiones; discrepancias: gana el más exigente |
| 2 | Aplicarlos a las ejecuciones guardadas (Linux y Windows) | Lista de válidos, parciales y no ejecutados, con su prueba |
| 3 | **Parada: enseñarte la lista** de lo que hay que repetir | Tu visto bueno |
| 4 | Programa de copia de material y control en el lanzador; pruebas sin máquinas | Pruebas en verde |
| 5 | Encender; comprobaciones de «misma máquina» | Todas iguales |
| 6 | Piloto: 1 testigo + 1 caso a repetir, sin que cuente | Ejecuta, cumple su criterio y el testigo coincide |
| 7 | Campaña: casos a repetir + 3 testigos, 2 repeticiones, por tandas, revisando cada una | Cada ventana válida y con datos completos |
| 8 | Recuento, juicios de lo nuevo, tablas `_v4` | Mismas comprobaciones que en `recuento-wazuh` |
| 9 | Apagar máquinas; verificación y resultado; documentos | |

## Verificación (fijada ahora)
1. Cada ventana contada tiene su **prueba de validez** guardada.
2. Los 3 testigos: **mismos casos detectados y mismas reglas contadas** que el 20-nov (las cifras de avisos pueden variar dentro del margen de la métrica).
3. Dos repeticiones coincidentes en cada caso repetido; si no, «review».
4. Completitud del crudo (eventos y alertas) con huellas y copia en el segundo disco.
5. Invariantes del recuento y segunda implementación sobre los casos nuevos.
6. Una **muestra de juicios para que la revises tú** (unos 30, en lenguaje llano). Recomendado; no bloquea.
7. Nada anterior modificado.

## Qué hace falta
Encender el servidor de Wazuh y la VM Windows (PC sin otras aplicaciones), la contraseña de las VMs solo en la variable del proceso, y unas 3 horas de campaña (unos 5 minutos por ventana, según la del 20-nov) más la preparación.

## Riesgos
| Riesgo | Trato |
|---|---|
| El servidor o el agente se comportan distinto 11 días después | Comprobaciones y testigos; si no coinciden, parar |
| Algún ataque siga sin lograr su efecto | Se declara como parcial o no factible; no se maquilla |
| `logall_json` no escribe tras reiniciar (ya pasó) | Evento de prueba antes de cada ventana |
| Inveigh y la DLL, bloqueados o inestables | Antivirus parado como en v1; si falla, se declara |

## Lo que NO es
No cambia guiones, hojas, regla ni métrica; **no reescribe ataques de Windows** para que se parezcan a los de Linux; no repite los 44 válidos; no recalcula las 72 h; no empieza Velociraptor Windows; no comprueba el éxito de las acciones de las 72 h (pendiente aparte).
