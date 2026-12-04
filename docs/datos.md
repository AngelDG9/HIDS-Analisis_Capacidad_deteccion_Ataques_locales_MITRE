# Datos y resultados: qué vale y dónde está

Cifras comprobadas el **2026-12-01** (Velociraptor y reglas externas, el 3-dic; revisión completa del documento, el 4-dic). Cada una dice de dónde sale.

**Marcas:** ✅ vale · ⚠️ **en revisión** (no usar) · 🕰️ versión antigua, solo como referencia · 🧪 prueba, no es resultado.

## Ataques
Wazuh virgen (C1), recuento **v4** con la regla única: el v3 (`_fases/recuento-wazuh/`) más los 10 casos de Windows y ATA049 repetidos el 1-dic (`_fases/repetir-windows/`). «Principal» = lo aprueban los dos evaluadores. Entre paréntesis, la variante «alta» (basta uno) cuando difiere.

| Qué | Estado | Cualquier nivel | Nivel 7+ | Nivel 10+ / 12+ | Tabla |
|---|---|---:|---:|---:|---|
| **Wazuh Linux** (55 casos) | ✅ | **53** | **1** (2), y ese 1 es dudoso | 0 / 0 | `Hojas/T2_ataques_v4.csv` |
| **Wazuh Windows** (54 casos; parciales declarados: ATA063, 091, 106) | ✅ | **24 de 54** | **7** (8) | 6 / 4 | `Hojas/T2_ataques_windows_v4.csv` |
| **Velociraptor Linux** (55 casos × 2) | ✅ como **visibilidad** | 110 de 110 ventanas. Huellas vistas (misma verdad común que Windows): Wazuh 374, Velociraptor 557 de 574 ([resumen](../_fases/analisis-final/datos/resumen_visibilidad_linux.txt)). Medida antigua de V1: de 310 señales, EBPF 310 y auditd 302 | | | `Dataset/Ataques/Resultados/Velociraptor/linux_v1/RESULTADO_V1.md` |
| **Velociraptor Windows** (54 casos × 2) | ✅ como **visibilidad** | 108 de 108 ventanas (90 válidas, 10 sin prueba posible, 8 parciales). Huellas vistas: Wazuh 404, Velociraptor 439 de 467 | | | [`_fases/velociraptor-windows/RESULTADO.md`](../_fases/velociraptor-windows/RESULTADO.md) |

### Ojo: nunca dar «Linux 53 / Windows 24» solo
Dar siempre las tres lecturas juntas (fuente: [`../_fases/repetir-windows/RESULTADO.md`](../_fases/repetir-windows/RESULTADO.md) y [`autoevaluacion.md`](../_fases/repetir-windows/autoevaluacion.md)):

| Casos detectados | Linux (de 55) | Windows (de 54) |
|---|---:|---:|
| Alguna alerta causada por el ataque | 53 | 24 |
| Con una regla que **no** salta en actividad normal (T5 *Generalized Conservative*) | **3** | **12** |
| Nivel 7 o más | 1 (dudoso) | 7 |

- La primera fila sigue casi exactamente a **cómo están escritos los ataques**: abren otro programa 54 de 55 en Linux y 9 de 54 en Windows. **No permite decir que Wazuh detecte mejor en Linux.**
- Wazuh y Velociraptor se comparan en **lo mismo** de dos formas: **visibilidad** (las mismas huellas buscadas en el crudo de los dos) y **detección con las mismas reglas externas** (C3). Tabla única: [`_fases/analisis-final/datos/tabla_maestra.csv`](../_fases/analisis-final/datos/tabla_maestra.csv) (la genera `_artefactos/scripts/analisis_final.py`).
- **Los 10 casos de Windows que el 20-nov no se ejecutaron** (ATA058, 078, 080, 091, 098–102 y 106) se **repitieron el 1-dic** con el material copiado y control de validez; los otros 98 casos salen idénticos. Son de otra sesión: 3 casos testigo la reproducen (12 de 12 comparaciones iguales).
- ATA098–102 (borrar disco) **no se detectan**: su único rastro es un fichero VHD dentro de la carpeta del laboratorio, que la regla excluye. ATA091 se detecta por el texto del código de Inveigh, no por lo que hace.
- **Linux sin detectar:** ATA013 y ATA034. **ATA049** se repitió el 1-dic con el receptor correcto (Wazuh y Velociraptor): ahora el envío funciona.
- **Windows:** ATA073 y ATA097 se detectan solo por un efecto secundario de compilar; sin él serían 22, 5, 4 y 2.
- **Cifras antiguas, no usar** (sirven para explicar el cambio): v2 = Linux 53 (2 a nivel 7+), Windows 54 de 54 (0 a nivel 7+); v3 = Windows 19 de 44 ejecutados (10 sin ejecutar). Explicación: [`../_fases/velociraptor-windows/mapa.md`](../_fases/velociraptor-windows/mapa.md) (con [dos correcciones](../_fases/limpieza-documentacion/correcciones.md)).
- **Velociraptor Linux:** el 29-nov se comprobó además que 54 de 54 casos se ven mirando **solo** los procesos del propio ataque (solo con EBPF). Velociraptor virgen **no avisa**: esto mide si queda rastro.
- La regla está declarada en [`../Soporte/Metrica/anexo_pertenencia_causal.md`](../Soporte/Metrica/anexo_pertenencia_causal.md). Se fijó **después** de ver datos.

## Actividad normal (72 h)
| Qué | Estado | Cifra | De dónde |
|---|---|---|---|
| **Wazuh Linux** (2–5 nov) | ✅ | 342 966 eventos. Nivel 3+: 294 252 con alarma (**85,80 %**, 4 087/h). Nivel 7+: **2** (0,03/h) | `Hojas/T3_legitimo.csv` (su columna `doble_uso` sale de una tabla v1; el doble uso vigente está en `T5_doble_uso_v4.csv`) |
| **Wazuh Windows** (17–20 nov) | ✅ | 21 589 eventos. Nivel 3+: 6 344 (**29,39 %**, 88/h). Nivel 7+: **143** (1,99/h) | `Hojas/T3_legitimo_windows.csv` · informe `Dataset/Legitimo/windows/legitimo_72h/` |
| **Velociraptor Linux** (25–28 nov) | ✅ grabada y válida (V1–V9); falsas alarmas solo con reglas externas (C3, abajo) | 504 acciones; EBPF 10 657 709 filas; auditd 247 309 eventos | `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/` |
| **Velociraptor Windows** | ⏳ por grabar; mini-ensayo (2 h) y ensayo nocturno (10 h) válidos | — | [plan §8](../_fases/velociraptor-windows-legit/plan.md#8-registro-de-ejecución) |
| Prueba de reglas Sigma | 🧪 | **Prohibido** usar sus cifras | `Dataset/Ataques/Resultados/Velociraptor/linux_prueba_reglas_PROVISIONAL/` |

- Acciones comprobadas una a una en lo grabado: Wazuh Linux **504**, Velociraptor Linux **504**, Wazuh Windows **502** (2 no se lanzaron: no cabían en su tramo). Detalle y regla de comprobación: [registro](../_fases/velociraptor-windows-legit/plan.md#8-registro-de-ejecución).
- **No comparar el número bruto de eventos** entre sistemas: usar falsas alarmas por hora o por acción.
- Si se promedia todo a nivel 3, casi cualquier evento de Linux da alarma: lo más comparable es **nivel 7+ y por hora**.

## Reglas externas (C3)
Casos detectados y falsas alarmas con conjuntos de reglas publicados (SigmaHQ, Hayabusa), iguales para los dos HIDS, y con el ojo propio de Velociraptor (ETW/EBPF) como tercera fuente: [`_fases/reglas-externas/RESULTADO.md`](../_fases/reglas-externas/RESULTADO.md) y sus `datos/`. Intermedios regenerables en `D:\TFG-VMs\c3\`.

## Tablas
- Wazuh (T1–T5): cuál es la buena de cada una en [`../Hojas/LEEME.md`](../Hojas/LEEME.md). **Ojo:** ese fichero (protegido) dice que Velociraptor no tiene tablas; las suyas, las de C3 y las comparativas están en `_fases/velociraptor-windows/datos/`, `_fases/reglas-externas/datos/` y `_fases/analisis-final/datos/` (tabla maestra).
- Origen de cada ataque (Atomic Red Team o propio): [`origen_ataques.csv`](../_fases/analisis-final/datos/origen_ataques.csv). En Linux copia la auditoría de la fase 3 (`Hojas/auditoria_origen.csv`); en Windows lee la ficha de cada ataque.
- Programas: qué hace cada uno y si está vigente, [`../_artefactos/scripts/LEEME.md`](../_artefactos/scripts/LEEME.md). Qué carpeta de `Dataset/` vale: [`../Dataset/LEEME.md`](../Dataset/LEEME.md).

## Qué cuenta como detección
Desde la v3 lo decide la regla única: listas de **programas de la técnica** y **juicios** de dos evaluadores a ciegas (`_fases/recuento-wazuh/datos/`), no las hojas `ATA<NNN>_esperado.csv`. Esas hojas se conservan como registro previo a los ataques; las de Windows eran demasiado amplias.

## Datos crudos (fuera del repo, en `D:\TFG-VMs\`)
| Carpeta | Contenido |
|---|---|
| `ataques-linux-v2-2026-11-20\` · `ataques-windows-v2-2026-11-20\` | **Ataques Wazuh vigentes** (20-nov; todos los eventos) |
| `repetir-windows-2026-12\` | **Repetición del 1-dic**: 10 casos de Windows + 3 testigos, ATA049 en Wazuh Linux y en Velociraptor Linux (todos los eventos, con huellas `MANIFEST_*`; segunda copia comprobada) |
| `vr-windows-campana\` | **Campaña de Velociraptor en Windows (2–3 dic)**: `raw\` (huellas `MANIFEST_raw_sha256.txt`: `.evtx` y recortes ETW de cada ventana), `crudo\` (copia íntegra de lo que entregó el cliente al servidor, 19 GB, con `MANIFEST.tsv`), `fallos\` (intentos fallidos conservados), registros y validez. Resultados y huellas en el repositorio: `Dataset/Ataques/Resultados/Velociraptor/windows_v1/` y `_fases/velociraptor-windows/datos/` |
| `recuento-v4\` | Base de recuento (enlaces al crudo), rastro v4 y comprobaciones |
| `crudo-ataques\` · `crudo-linux\` | Ataques antiguos (de los de entonces no hay todos los eventos) |
| `legitimo-2026-11-02\` · `legitimo-windows-2026-11-17\` | **72 h de Wazuh** |
| `ataques-velociraptor-linux-{v1,ojos,piloto}\` | **Ataques de Velociraptor** |
| `recuento-wazuh\` | Rastro alerta a alerta del recuento y verificación independiente |
| `legitimo-vr-2026-11-25\` · `legitimo-vr-ensayo-E0\` | **72 h de Velociraptor** y su ensayo |
| `legitimo-2026-10-26-piloto\` y demás `legitimo-windows-*\` | Ventanas descartadas, pruebas y ensayos |
| `analisis-v1l-comprobacion\` · `mapa-velociraptor-windows\` | Ficheros de las revisiones del 29-nov |
| `legitimo-vr-windows-2026-12-03\` · `legitimo-vr-windows-2026-12-03-mini-ensayo\` | Ensayos de las 72 h de Velociraptor Windows (3–4 dic) |
| `ghosts-bd-export-2026-12-03\` | Exportación completa de la base de datos de GHOSTS (todas las ventanas) e historial de git; **no se puede regenerar** |
| `c3\` · `vr-windows\` · `resultado-acciones-windows\` | Intermedios de las reglas externas (regenerables), montaje y sondas de Velociraptor Windows, comprobación de acciones |
| `velociraptor-server\` | Servidor de Velociraptor (**tiene claves**) |
| `material-*\` · `ISO\` · `lab-logs\` | Programas, imágenes y registros del laboratorio |

## Máquinas virtuales
| Máquina (`D:\TFG-VMs\`) | Fotos (*snapshots*) que importan |
|---|---|
| `wazuh-server` | `lab-listo` |
| `victima-linux` | `lab-listo`, `lab-listo-legit-v3` (72 h Wazuh), `lab-listo-vr` (ataques VR), `lab-listo-legit-vr` y `post-legit-vr-2026-11-28` (72 h VR) |
| `victima-windows` | `lab-listo-windows-ataques-gui` (ataques), `lab-listo-windows-legit-v2` (72 h), `lab-listo-windows-legit-post72h`, `lab-listo-vr-windows` (ataques VR), `lab-listo-vr-windows-legit` (72 h VR) |

Hay más fotos; `fallo-2026-10-19-disco-lleno-NO-USAR` no se usa. `revision-vr-windows\` es una copia de la VM Windows para mirar dentro (se puede borrar).

Cómo se montó y se accede: `Soporte/Laboratorio/README.md`, `Soporte/Laboratorio/windows/`, `Soporte/Laboratorio/velociraptor/MONTAJE_V0.md`, `Soporte/Laboratorio/velociraptor/windows/` (montaje, `montaje_legit/` y `legit/RUNBOOK.md`) (Wazuh 4.14.7 · Velociraptor 0.77.3).

## Copias
- **Segunda copia** de los datos en `C:\TFG-copia\` (otro disco del mismo PC). Detalle y huellas: `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/INVENTARIO_COPIAS.md` y `C:\TFG-copia\SHA256_*.txt`. Revisada fichero a fichero el 29-nov.
- `C:\TFG-copia\repetir-windows-2026-12\` (1-dic): copia de todo el crudo de la repetición, comprobada con huellas.
- **Cuidado al restaurar:** la tabla inicial del inventario nombra copias que estaban **incompletas** (lo corrige su último apartado). `crudo_v1_completo.zip` **no** está completo: la buena es `ataques-velociraptor-linux-v1_COMPLETO.zip`. Igual con el ensayo (`E0_COMPLETO.zip`), el servidor (`VR_servidor_ENTERO.zip`) y GHOSTS (`..._VERIF.zip`).
- **Sin copia comprobada** (fuera de esa revisión o posteriores): `analisis-v1l-comprobacion\` (ficheros intermedios regenerables), `material-sigma\` (reglas descargadas), `mapa-velociraptor-windows\`, `limpieza-documentacion-2026-12-01\`, `recuento-wazuh\`, `recuento-v4\`, `resultado-acciones-windows\` y `c3\` (intermedios regenerables).
- El código y los documentos están además en GitHub (rama `main`).
- **Copia fuera del PC (pendrive de 58 GB, FAT32), hecha el 2-dic:** `E:\TFG-copia-externa\` con todo el crudo que no está en GitHub (ataques de Wazuh y Velociraptor, 72 h, rastro del recuento, material de ataques): **21 212 ficheros, 32,1 GB, verificados uno a uno (0 distintos)**; inventario en su `LEEME.md` (copia en `D:\TFG-VMs\LEEME_copia_externa.md`). Los ficheros previos del pendrive están en `E:\Mis archivos\`. **No incluye:** las máquinas virtuales (unos 107 GB), `ISO\`, `velociraptor-server\` (claves), `material-ghosts` (7,8 GB) ni 2 ficheros que el antivirus bloquea (Inveigh y un módulo de PortableGit; se pueden descargar de nuevo).
- **Campaña de Velociraptor Windows (3-dic):** copiada también al pendrive en `E:\TFG-copia-externa\vr-windows-campana\` (el fichero de más de 4 GB, que FAT32 no admite, va partido en trozos de 3 GB: `FICHEROS_PARTIDOS.txt` da su huella para volver a unirlo). Verificación: `E:\TFG-copia-externa\VERIFICACION_vr-windows-campana.txt`.
- **4-dic:** también al pendrive la exportación de la base de GHOSTS (`ghosts-bd-export-2026-12-03\`, no se puede regenerar) y los dos ensayos de Velociraptor Windows (`legitimo-vr-windows-2026-12-03*\`): 348 ficheros, 0 distintos (`E:\TFG-copia-externa\VERIFICACION_*.txt`). Corregido el `LEEME.md` del pendrive (decía tener `recuento-v4`, que no está, y una ruta tenía un carácter de control).
- **Sin ninguna copia:** las tres máquinas virtuales, `ISO\` y `material-ghosts`.

## Hallazgos que conviene contar en la memoria
Vienen de cuando se construyeron los casos; las fichas de cada ataque tienen el detalle.
- **La forma de hacerlo decide:** archivar con una utilidad se detecta (ATA030); con `python3`, la regla de fábrica `92600` lo deja sin detección (ATA013); solo con funciones internas de `bash` no se ejecuta ningún programa que ver (ATA034).
- Se anotó que ninguna regla de fábrica de red o de consumo de recursos avisó: esos casos se apoyan en la ejecución de programas.

## Límites que hay que declarar
Lista de partida para la memoria. La fuente tiene el detalle.

| Límite | Fuente |
|---|---|
| A nivel bajo, la detección se apoya en avisos genéricos: en Linux 47 de 53 casos solo en «se ha ejecutado un programa». Mirar nivel 7+ y «doble uso» | `_fases/recuento-wazuh/RESULTADO.md` §3 |
| En las 72 h, cada acción se comprobó con una regla fija (su proceso visto en ±120 s y, si es web, respuesta anotada); quedan 1–2 por ventana sin prueba del efecto, y en Wazuh Windows 2 no se lanzaron. (La autoevaluación del 1-dic, protegida, aún lo da por pendiente: quedó resuelto el 3-dic) | [registro](../_fases/velociraptor-windows-legit/plan.md#8-registro-de-ejecución) |
| Los dos evaluadores son la misma IA: falta que una persona revise una muestra de juicios | `_fases/repetir-windows/autoevaluacion.md` §3 |
| Los 10 casos de Windows y ATA049 repetidos son de **otra sesión** (1-dic); los testigos la dan por equivalente a la del 20-nov | `_fases/repetir-windows/RESULTADO.md` |
| «Válido» = el guion dice que consiguió su efecto o lo prueba un receptor; no hay prueba independiente en la máquina atacada. Parciales: ATA063, 091, 106 | `_fases/repetir-windows/validez.md` |
| Qué es detección lo decide la regla única (no queda ningún aviso dudoso en ataques). Se fijó después de ver datos, con evaluadores automáticos a ciegas (ceguera no total) y sin revisión de una persona | `_fases/recuento-wazuh/RESULTADO.md` §4 y anexo de la métrica |
| El número de avisos (precisión, usabilidad) es menos sólido que el de casos: consecuencias indirectas de reinicios, intentos fallidos de arrancar programas y comprobaciones con programas de la técnica | `_fases/recuento-wazuh/RESULTADO.md` §3 |
| Windows: Defender parado, sesión automática, tarea programada; agente por defecto (descarta 13 tipos de evento de Security); registros ampliados en las 72 h | `_fases/windows-legit/plan.md` (M-1 a M-23). **Ojo:** es un plan previo a la ventana; M-7, M-9, M-20 y M-23 están superados o en revisión |
| Vigilancia de ficheros **forzada** al cerrar las ventanas de ataque, en Linux y en Windows | `_artefactos/scripts/orquestar_ataques_linux.py` y `orquestar_ataques_windows.py` |
| Particularidades de los ataques vigentes (ventanas repetidas, contenido recreado en ATA039/040, hora de inicio corregida, regla `752`) | `Dataset/Ataques/Resultados/Wazuh/linux_v2/RESULTADO_F3_linux.md` y `windows_v2/RESULTADO_F3_windows.md` |
| Ataques acotados a propósito (denegación de servicio limitada, redes aisladas, servicios de sustitución) | fichas en `Dataset/Ataques/Comandos/` |
| Cobertura P1: cuáles se midieron, cuáles quedan cubiertas por otra y cuáles no eran factibles. Asimetría: T1491.002 cuenta como cubierta en Linux y no se hizo en Windows | Linux `Hojas/cobertura_p1_linux.csv`; Windows [`cobertura_p1_windows.csv`](../_fases/analisis-final/datos/cobertura_p1_windows.csv) (`analisis-final/plan.md` §4) |
| Un clon del repositorio no reproduce todas las huellas (excepción aceptada; afecta a la reproducibilidad) | `_fases/fase-03-auditoria-metodologica/change-doc.md` |
| Velociraptor: ventana de miércoles a viernes (Wazuh Linux, de lunes a miércoles), más retención de auditd, ruido del propio cliente y de las comprobaciones | `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/ventana_meta.md` |
| Velociraptor: EBPF pierde eventos (0,026 % de ejecuciones en 72 h; más en ráfagas); auditd con 5 reglas no ve red | `Dataset/Ataques/Resultados/Velociraptor/linux_v1/RESULTADO_V1.md`, `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/comprobacion/RESULTADO_COMPROBACION.md` |
| El simulador y su vigilante generan ruido propio (GHOSTS se cierra al cambiar de jornada; el vigilante usa `curl`) | `RESULTADO_COMPROBACION.md` (arriba), prueba provisional |
| Reglas externas: niveles de Sigma ≠ niveles de Wazuh; traducciones propias del ETW/EBPF; «receta por acción» divide entre 504 aunque en Wazuh Windows se lanzaron 502 (efecto 0,4 %) | límites de [`reglas-externas/RESULTADO.md`](../_fases/reglas-externas/RESULTADO.md) |
