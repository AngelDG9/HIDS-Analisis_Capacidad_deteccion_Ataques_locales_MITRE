---
nombre: Recuento de los ataques de Wazuh con una sola regla - resultado
fecha: 2026-12-01
estado: EJECUTADO y VERIFICADO. Linux cerrado. Windows PROVISIONAL: 10 de sus 54 ataques no llegaron a ejecutarse.
depende_de: plan.md
---

# Resultado de `recuento-wazuh`

> Estado a 1-dic, antes de repetir 10 ataques. Cifras de Windows superadas por `_fases/repetir-windows/RESULTADO.md` (24 de 54).

## 1. Hallazgo más importante: 10 ataques de Windows no se ejecutaron
En la repetición de Windows del 20-nov (v2, la vigente), el guion de **10 casos se paró nada más empezar, en las dos repeticiones**: ATA058, 078, 080, 091, 098, 099, 100, 101, 102 y 106.

- **Prueba:** la salida que dejó cada guion: «falta rclone.exe», «git.exe no pre-staged», «sqlite3.exe no pre-staged», «Inveigh.ps1 no pre-staged», «VHD ausente», «DLL ausente».
- **Causa:** en la primera versión (9-nov) esos programas y ficheros **se copiaban antes de cada ataque** (lo anotan sus registros); la repetición partió de otra foto de la máquina y ese paso no se hizo. Comprobado en los 10 y sus dos repeticiones: en la primera versión **ningún guion se paró** (091 y 106, con efecto parcial).
- **Por qué no se vio:** el programa de la campaña daba la ventana por buena si se recogían los datos; la comprobación de completitud miraba los datos, no el efecto; ni la contrarrevisión, ni la auditoría del 24-nov, ni el mapa del 29-nov leyeron la salida de los guiones. La cifra publicada **54 de 54 incluía ataques que no ocurrieron**.
- **Corrige lo dicho antes:** «se puede recontar sin repetir ningún ataque» valía para el recuento, **no** para tener la medida completa de Windows: **hay que repetir esos 10.**
- **Linux:** ningún guion se paró (128 ventanas). En ATA049 el ataque se ejecutó pero el envío fue **rechazado** por el servidor de pruebas (error 501); pasó igual en Velociraptor Linux. En Velociraptor Linux (110 ventanas) ningún guion se paró.
- En ATA105 (Windows), en una repetición hubo además un error de conexión, aunque la captura se produjo.
- **No comprobado:** que cada uno de los 44 restantes logre todo su efecto. Se leyó el resultado de cada uno en su ventana canónica; algunos envíos por red no dejan confirmación del receptor.

Repetible: `comprobadores/ejecucion_de_los_ataques.py` · tabla `datos/ejecucion_ventanas.csv`.

## 2. Cifras nuevas
Casos detectados, ventana canónica, Wazuh virgen (C1).

| | Antes (v2) | **Principal** | Alta |
|---|---:|---:|---:|
| **Linux** (55), cualquier nivel | 53 | **53** | 53 |
| Linux, nivel 7+ | 2 | **1** | 2 |
| Linux, nivel 10+ y 12+ | 0 | **0** | 0 |
| **Windows**, cualquier nivel | 54 de 54 | **19** | 19 |
| Windows, nivel 7+ | 0 | **6** | 7 |
| Windows, nivel 10+ | 0 | **5** | 5 |
| Windows, nivel 12+ | 0 | **4** | 4 |

**Windows:** la columna nueva sale **sobre 54** en las tablas, contando los 10 no ejecutados como no detectados, lo que **no es una medida válida**. Sobre los **44 ejecutados**: **19 de 44** (7+: 6; 10+: 5; 12+: 4). La cifra definitiva necesita repetir los 10.

- Principal = lo aprueban **los dos** evaluadores. Alta = basta uno.
- Sin detectar en Linux: ATA013 y ATA034. Único caso de nivel 7+: ATA024.
- Windows nivel 7+: ATA065, 071, 073, 093, 097 y 104.
- Las dos repeticiones coinciden en **todos** los casos (0 en «review»).
- Ya no quedan avisos «dudosos» pendientes en el plano de ataque (decide la regla; no es revisión humana).
- Falsas alarmas de las 72 h: **sin cambios**.

### Variantes (fijadas antes de contar)
| Variante | Linux (cualquier nivel / 7+) | Windows sobre 54 (cualquier nivel / 7+) |
|---|---|---|
| principal | 53 / 1 | 19 / 6 |
| alta | 53 / 2 | 19 / 7 |
| con intérpretes (cota) | 53 / 1 | 25 / 6 |
| con ficheros del laboratorio (cota) | 53 / 1 | 54 / 47. **No sirve de cota:** «detecta» también los 10 no ejecutados |
| sin avisos del texto de guiones | 53 / 1 | 8 / 3 |
| Linux con las listas escritas antes de atacar | 53 / 1, **mismos casos** | — |

## 3. Qué significan (para la memoria)
1. **A cualquier nivel no miden lo mismo en los dos sistemas.** En Linux, 47 de los 53 se apoyan solo en el aviso genérico «se ha ejecutado un programa» (80792). En Windows muchas técnicas se hacen dentro de PowerShell: 11 de los 19 dependen de los avisos sobre el **texto del guion**, que Linux no tiene. **El nivel 7+ es la comparación más limpia.**
2. **Linux, nivel 7+: 1, y dudoso** (ATA024, cambio de `/etc/shadow`). La preparación crea la cuenta justo antes y toca el mismo fichero: el aviso probablemente habría saltado sin el ataque. Léase **0 o 1**.
3. **Windows, ATA073 y ATA097 se detectan solo por un efecto secundario** (regla 92213: el fichero temporal que aparece al compilar código desde PowerShell). Sin esa regla: **17** a cualquier nivel, **4** a 7+, **3** a 10+, **2** a 12+. No es el aviso de arranque de PowerShell, que sale en todos y queda fuera.
4. **El número de avisos es menos sólido que el número de casos** (afecta a precisión y usabilidad): en los reinicios (ATA038, ATA067) cuentan muchas consecuencias indirectas, incluida actividad del propio Wazuh; en Linux se cuentan intentos fallidos de arrancar un programa; y se cuenta toda ejecución de un programa de la lista, también si es de comprobación (`schtasks /query`).
5. **Ficheros del laboratorio fuera** (R4): en algunos casos de Windows deja fuera avisos sobre objetivos del ataque (por ejemplo, borrados o la página desfigurada). Se hace igual en los dos; contarlos todos no es alternativa porque saltan también sin ataque.
6. **ATA013** sigue sin detectar: `python3` se ejecuta pero no genera alerta (regla de fábrica `92600`, ya conocido).

## 4. Fiabilidad del juicio
| Control | Resultado |
|---|---|
| Listas de programas, acuerdo | Linux: 92 % de los programas en común (58 de 64 listas idénticas). Windows: 86 % (52 de 54) |
| **Calibración** | A ciegas se recuperó el 77 % de los programas de las listas de Linux escritas antes de atacar, con 30 añadidos; **los casos detectados son exactamente los mismos** |
| Juicios, acuerdo «sí o no» | Linux 87 % (kappa 0,73) · Windows 81 % (kappa 0,52, moderado). Aun así principal y alta solo difieren en **un caso por sistema**, a nivel 7+ |
| Ceguera | **No fue total:** a los evaluadores les llegó cargado el índice de la memoria del agente, el estado de git y títulos de commits, alguno con resultados anteriores (en la 1.ª ronda, uno ponía en duda el nivel 7+ de Linux). Dicen no haberlos usado |

## 5. Cambios sobre el plan (todos declarados)
**Antes de ver cualquier cifra:** se añadió la lectura de las partes aleatorias de los nombres en el filtro de fondo; los sucesos de procesos del sistema no se descartan solo por el proceso (un servicio puede actuar por encargo del ataque): pasan por hora, fondo y evaluadores; en los avisos de texto se muestra a los evaluadores la línea que dispara la regla; lo ejecutado por otro servicio cuenta si nombra la carpeta del ataque; y el mismo segundo del arranque se mantiene.

**Después de ver los primeros totales: tres fallos del programa de recuento**, detectados porque ATA097 daba distinto en sus dos repeticiones:
1. La agrupación para juzgar juntaba avisos con **causas distintas** (ficheros de la víctima de juguete y del ataque; `useradd` y `userdel`): un juicio se aplicaba a avisos que nadie había visto.
2. Los nombres al azar sin cifras no se limpiaban.
3. En parte de los sucesos de Linux faltaba la carpeta de trabajo, aunque venía en la línea original.

Después se afinó la agrupación una vez más (número de suceso de Windows y ejecuciones distintas). Todo lo que cambió de composición se **volvió a juzgar por los mismos dos evaluadores** (153 y 23 grupos), sin que vieran cifras. La regla no cambió.

| Principal | Antes de corregir | Final |
|---|---|---|
| Linux (cualquier nivel / 7+) | 53 / 1 | 53 / 1 |
| Windows (cualquier nivel / 7+ / 10+ / 12+) | 18 / 5 / 4 / 3 | 19 / 6 / 5 / 4 |

(Resultados intermedios en `datos/antes_de_corregir*/`.)

## 6. Verificación (criterios del plan)
| # | Control | Resultado |
|---|---|---|
| 1 | Invariantes | **0 fallos** en 168 913 alertas; las mismas que en v2, una a una |
| 2 | **Segunda implementación independiente**, sin ver el programa principal | **1 090 de 1 090 celdas iguales** (casos × niveles × principal y alta). Alerta a alerta: Windows idéntico (91 y 169); Linux 4 419 en común, 10 solo del programa principal y 14 solo de la segunda (rutas relativas e intentos de arranque), sin efecto en ningún caso. Es quien descubrió los 10 ataques no ejecutados |
| 3 | Muestra al azar contra el crudo | 20 contados y 20 descartados por sistema: sin incumplimientos de la regla (`datos/muestra_a_mano.txt`; el verificador revisó además 18 y 18) |
| 4 | Lista de fondo | Actividad del sistema; no se vieron cuentas, servicios ni objetivos propios de un ataque. Con umbral 4 no cambia ningún caso; con umbral 2 se perderían ATA073 y ATA097 |
| 5 | Casos delicados | Revisados (reinicios, `cron`/tarea programada, cuentas). Reservas: punto 3.4 |
| 6 | Repeticiones | Coinciden todos los casos |
| 7 | Nada original cambia | Ver el final de este documento |
| 8 | Pruebas y repetibilidad | Dos pasadas completas dan ficheros idénticos. Pruebas automáticas: ver el final |

Las **10 tablas v2** se rehicieron **idénticas** con las mismas órdenes (y la de comparación), así que las diferencias de las v3 vienen solo de la regla.

## 7. Qué queda
1. **Repetir los 10 ataques de Windows** copiando antes su material, **comprobando el efecto de cada uno**, y recontar con esta misma regla (los juicios y listas ya valen; solo habrá candidatos nuevos que juzgar). Necesita máquinas: bloque aparte.
2. Decidir si se repite ATA049 (Linux) con un servidor que acepte el envío.
3. Antes de Velociraptor Windows: **que la campaña falle si el guion se para**, no solo si faltan datos.
4. Declarar el cambio de la regla de pertenencia (`Soporte/Metrica/anexo_pertenencia_causal.md`).

## 8. Dónde está todo
- Programas (solo leen el crudo): `_artefactos/scripts/recuento_{preparar_ciego,procedencia,regla,extraer,contar,informe,tablas,comparacion}.py` y `tests/test_recuento.py`.
- Datos: `datos/` (listas y juicios de los dos evaluadores por ronda, candidatos, fondo, resumen por caso, alertas contadas).
- Auditados: `Dataset/Ataques/Resultados/Wazuh/{linux,windows}_v3/`. Tablas: `Hojas/*_v3*.csv`.
- Comprobadores: `comprobadores/`.
- Fuera del repositorio, en `D:\TFG-VMs\recuento-wazuh\`: rastro de cada alerta (`extraccion/rastro.jsonl.gz`, huella en `datos/rastro.sha256`), carpetas ciegas y la implementación del verificador (`verif_indep/`).
- Punto de partida en git: marca `antes-recuento`.

## 9. Verificación final (tras escribir los documentos)
- **613 pruebas** en verde (las 575 de antes y 38 nuevas).
- Cadena de huellas del proyecto: coherente. Métrica congelada: huella igual a la anotada.
- Foto de huellas antes/después: **472 ficheros de datos crudos sin cambios**; **0 ficheros borrados**; solo cambian 7 documentos (`CLAUDE.md`, `ESTADO.md`, `Hojas/LEEME.md`, `_fases/INDICE.md`, el mapa del 29-nov con su corrección marcada, `docs/datos.md` y `docs/normas-y-trampas.md`). Auditados, tablas y hojas anteriores, idénticos; todo lo demás son ficheros nuevos.
