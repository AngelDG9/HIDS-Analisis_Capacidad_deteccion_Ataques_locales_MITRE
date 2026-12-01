# Datos y resultados: qué vale y dónde está

Cifras comprobadas el **2026-12-01**. Cada una dice de dónde sale.

**Marcas:** ✅ vale · ⚠️ **en revisión** (no usar) · 🕰️ versión antigua, solo como referencia · 🧪 prueba, no es resultado.

## Ataques
Wazuh virgen (C1), recuento **v3** con la regla única (`_fases/recuento-wazuh/`). «Principal» = lo aprueban los dos evaluadores. Entre paréntesis, la variante «alta» (basta uno) cuando difiere.

| Qué | Estado | Cualquier nivel | Nivel 7+ | Nivel 10+ / 12+ | Tabla |
|---|---|---:|---:|---:|---|
| **Wazuh Linux** (55 casos) | ✅ | **53** | **1** (2), y ese 1 es dudoso | 0 / 0 | `Hojas/T2_ataques_v3.csv` |
| **Wazuh Windows** (44 casos ejecutados) | ⚠️ **provisional** | **19 de 44** | **6** (7) | 5 / 4 | `Hojas/T2_ataques_windows_v3.csv` (calcula sobre 54) |
| **Velociraptor Linux** (55 casos × 2) | ✅ como **visibilidad** | 110 de 110 ventanas. De 310 señales: EBPF **310**, auditd **302** (las 8 son por nombre). ATA034 no tiene señales por diseño | | | informe `.../Velociraptor/linux_v1/RESULTADO_V1.md` |
| Velociraptor Windows | ⬜ | Sin hacer | | | |

### ⚠️ Nunca dar «Linux 53 / Windows 19» solo
Dar siempre las tres lecturas juntas (fuente: [`../_fases/repetir-windows/autoevaluacion.md`](../_fases/repetir-windows/autoevaluacion.md)):

| Casos detectados | Linux (de 55) | Windows (de 44 ejecutados) |
|---|---:|---:|
| Alguna alerta causada por el ataque | 53 | 19 |
| Con una regla que **no** salta en actividad normal (T5 *Generalized Conservative*) | **3** | **11** |
| Nivel 7 o más | 1 (dudoso) | 6 |

- La primera fila sigue casi exactamente a **cómo están escritos los ataques**: abren otro programa 54 de 55 en Linux y 5 de 44 en Windows. **No permite decir que Wazuh detecte mejor en Linux.**
- Velociraptor (visibilidad) y Wazuh (alertas) **no se comparan entre sí** todavía.

- **⚠️ Windows: 10 casos no se ejecutaron** (ATA058, 078, 080, 091, 098, 099, 100, 101, 102 y 106): su guion se paró porque faltaban programas o ficheros. Las tablas v3 de Windows los cuentan en N=54 como no detectados, **lo que no es válido**. Hasta repetirlos, citar **19 de 44** y decir que es provisional.
- **Linux sin detectar:** ATA013 y ATA034. En ATA049 el ataque se ejecutó pero el envío fue rechazado (igual en Velociraptor).
- **Windows:** ATA073 y ATA097 se detectan solo por un efecto secundario de compilar; sin él serían 17, 4, 3 y 2.
- **Cifras antiguas** (v2): Linux 53 y 2; Windows 54 de 54 y 0. **No usar** (sirven para explicar el cambio): [`../_fases/velociraptor-windows/mapa.md`](../_fases/velociraptor-windows/mapa.md) (con [dos correcciones](../_fases/limpieza-documentacion/correcciones.md)).
- **Velociraptor Linux:** el 29-nov se comprobó además que 54 de 54 casos se ven mirando **solo** los procesos del propio ataque (solo con EBPF). Velociraptor virgen **no avisa**: esto mide si queda rastro.
- La regla está declarada en [`../Soporte/Metrica/anexo_pertenencia_causal.md`](../Soporte/Metrica/anexo_pertenencia_causal.md). Se fijó **después** de ver datos.

## Actividad normal (72 h)
| Qué | Estado | Cifra | De dónde |
|---|---|---|---|
| **Wazuh Linux** (2–5 nov) | ✅ | 342 966 eventos. Nivel 3+: 294 252 con alarma (**85,80 %**, 4 087/h). Nivel 7+: **2** (0,03/h) | `Hojas/T3_legitimo.csv` (su columna `doble_uso` sale de una tabla v1; el doble uso vigente está en `T5_doble_uso_v3.csv`) |
| **Wazuh Windows** (17–20 nov) | ✅ | 21 589 eventos. Nivel 3+: 6 344 (**29,39 %**, 88/h). Nivel 7+: **143** (1,99/h) | `Hojas/T3_legitimo_windows.csv` · informe `Dataset/Legitimo/windows/legitimo_72h/` |
| **Velociraptor Linux** (25–28 nov) | ✅ grabada y válida (V1–V9) · ⬜ sin falsas alarmas | 504 acciones; EBPF 10 657 709 filas; auditd 247 309 eventos | `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/` |
| Prueba de reglas Sigma | 🧪 | **Prohibido** usar sus cifras | `.../Velociraptor/linux_prueba_reglas_PROVISIONAL/` |

- Las 504 acciones se han buscado una a una en lo grabado: Wazuh Linux **504**, Wazuh Windows **501** (faltan 3, sin explicación), Velociraptor Linux **504**.
- **No comparar el número bruto de eventos** entre sistemas: usar falsas alarmas por hora o por acción.
- Si se promedia todo a nivel 3, casi cualquier evento de Linux da alarma: lo más comparable es **nivel 7+ y por hora**.

## Tablas
Cuál es la buena de cada una: [`../Hojas/LEEME.md`](../Hojas/LEEME.md).

## Qué cuenta como detección
Desde la v3 lo decide la regla única: listas de **programas de la técnica** y **juicios** de dos evaluadores a ciegas (`_fases/recuento-wazuh/datos/`), no las hojas `ATA<NNN>_esperado.csv`. Esas hojas se conservan como registro previo a los ataques; las de Windows eran demasiado amplias.

## Datos crudos (fuera del repo, en `D:\TFG-VMs\`)
| Carpeta | Contenido |
|---|---|
| `ataques-linux-v2-2026-11-20\` · `ataques-windows-v2-2026-11-20\` | **Ataques Wazuh vigentes** (todos los eventos) |
| `crudo-ataques\` · `crudo-linux\` | Ataques antiguos (de los de entonces no hay todos los eventos) |
| `legitimo-2026-11-02\` · `legitimo-windows-2026-11-17\` | **72 h de Wazuh** |
| `ataques-velociraptor-linux-{v1,ojos,piloto}\` | **Ataques de Velociraptor** |
| `recuento-wazuh\` | Rastro alerta a alerta del recuento y verificación independiente |
| `legitimo-vr-2026-11-25\` · `legitimo-vr-ensayo-E0\` | **72 h de Velociraptor** y su ensayo |
| `legitimo-2026-10-26-piloto\` y demás `legitimo-windows-*\` | Ventanas descartadas, pruebas y ensayos |
| `analisis-v1l-comprobacion\` · `mapa-velociraptor-windows\` | Ficheros de las revisiones del 29-nov |
| `velociraptor-server\` | Servidor de Velociraptor (**tiene claves**) |
| `material-*\` · `ISO\` · `lab-logs\` | Programas, imágenes y registros del laboratorio |

## Máquinas virtuales
| Máquina (`D:\TFG-VMs\`) | Fotos (*snapshots*) que importan |
|---|---|
| `wazuh-server` | `lab-listo` |
| `victima-linux` | `lab-listo`, `lab-listo-legit-v3` (72 h Wazuh), `lab-listo-vr` (ataques VR), `lab-listo-legit-vr` y `post-legit-vr-2026-11-28` (72 h VR) |
| `victima-windows` | `lab-listo-windows-ataques-gui` (ataques), `lab-listo-windows-legit-v2` (72 h), `lab-listo-windows-legit-post72h` |

Hay más fotos; `fallo-2026-10-19-disco-lleno-NO-USAR` no se usa. `revision-vr-windows\` es una copia de la VM Windows para mirar dentro (se puede borrar).

Cómo se montó y se accede: `Soporte/Laboratorio/README.md`, `Soporte/Laboratorio/windows/`, `Soporte/Laboratorio/velociraptor/MONTAJE_V0.md` (Wazuh 4.14.7 · Velociraptor 0.77.3).

## Copias
- **Segunda copia** de los datos en `C:\TFG-copia\` (otro disco del mismo PC). Detalle y huellas: `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/INVENTARIO_COPIAS.md` y `C:\TFG-copia\SHA256_*.txt`. Revisada fichero a fichero el 29-nov.
- **Cuidado al restaurar:** la tabla inicial del inventario nombra copias que estaban **incompletas** (lo corrige su último apartado). `crudo_v1_completo.zip` **no** está completo: la buena es `ataques-velociraptor-linux-v1_COMPLETO.zip`. Igual con el ensayo (`E0_COMPLETO.zip`), el servidor (`VR_servidor_ENTERO.zip`) y GHOSTS (`..._VERIF.zip`).
- **Sin copia comprobada** (fuera de esa revisión o posteriores): `analisis-v1l-comprobacion\` (ficheros intermedios regenerables), `material-sigma\` (reglas descargadas), `mapa-velociraptor-windows\`, `limpieza-documentacion-2026-12-01\`, `recuento-wazuh\`.
- El código y los documentos están además en GitHub (rama `main`).
- **Falta la copia fuera del PC (disco externo).** Sin ninguna copia: las tres máquinas virtuales (unos 107 GB), `ISO\` y casi todo `material-*\`.

## Hallazgos que conviene contar en la memoria
Vienen de cuando se construyeron los casos; las fichas de cada ataque tienen el detalle.
- **La forma de hacerlo decide:** archivar con una utilidad se detecta (ATA030); con `python3`, la regla de fábrica `92600` lo deja sin detección (ATA013); solo con funciones internas de `bash` no se ejecuta ningún programa que ver (ATA034).
- Se anotó que ninguna regla de fábrica de red o de consumo de recursos avisó: esos casos se apoyan en la ejecución de programas.

## Límites que hay que declarar
Lista de partida para la memoria. La fuente tiene el detalle.

| Límite | Fuente |
|---|---|
| A nivel bajo, la detección se apoya en avisos genéricos: en Linux 47 de 53 casos solo en «se ha ejecutado un programa». Mirar nivel 7+ y «doble uso» | `_fases/recuento-wazuh/RESULTADO.md` §3 |
| En las 72 h normales se comprobó que las acciones se **lanzaron**, no que **funcionaran** (el simulador no guardó el resultado) | `_fases/repetir-windows/autoevaluacion.md` §3 |
| Los dos evaluadores son la misma IA: falta que una persona revise una muestra de juicios | ídem |
| Qué es detección lo decide la regla única (no queda ningún aviso dudoso en ataques). Se fijó después de ver datos, con evaluadores automáticos a ciegas (ceguera no total) y sin revisión de una persona | `_fases/recuento-wazuh/RESULTADO.md` §4 y anexo de la métrica |
| El número de avisos (precisión, usabilidad) es menos sólido que el de casos: consecuencias indirectas de reinicios, intentos fallidos de arrancar programas y comprobaciones con programas de la técnica | `_fases/recuento-wazuh/RESULTADO.md` §3 |
| Windows: Defender parado, sesión automática, tarea programada; agente por defecto (descarta 13 tipos de evento de Security); registros ampliados en las 72 h | `_fases/windows-legit/plan.md` (M-1 a M-23). **Ojo:** es un plan previo a la ventana; M-7, M-9, M-20 y M-23 están superados o en revisión |
| Vigilancia de ficheros **forzada** al cerrar las ventanas de ataque, en Linux y en Windows | `_artefactos/scripts/orquestar_ataques_linux.py` y `orquestar_ataques_windows.py` |
| Particularidades de los ataques vigentes (ventanas repetidas, contenido recreado en ATA039/040, hora de inicio corregida, regla `752`) | `Dataset/Ataques/Resultados/Wazuh/linux_v2/RESULTADO_F3_linux.md` y `windows_v2/RESULTADO_F3_windows.md` |
| Ataques acotados a propósito (denegación de servicio limitada, redes aisladas, servicios de sustitución) | fichas en `Dataset/Ataques/Comandos/` |
| Cobertura de las 72 técnicas P1 de Linux: cuáles se midieron, cuáles quedan cubiertas por otra y cuáles no eran factibles | `Hojas/cobertura_p1_linux.csv` |
| Un clon del repositorio no reproduce todas las huellas (excepción aceptada; afecta a la reproducibilidad) | `_fases/fase-03-auditoria-metodologica/change-doc.md` |
| Velociraptor: ventana de miércoles a viernes (Wazuh Linux, de lunes a miércoles), más retención de auditd, ruido del propio cliente y de las comprobaciones | `ventana_real/ventana_meta.md` |
| Velociraptor: EBPF pierde eventos (0,026 % de ejecuciones en 72 h; más en ráfagas); auditd con 5 reglas no ve red | `RESULTADO_V1.md`, `RESULTADO_COMPROBACION.md` |
| El simulador y su vigilante generan ruido propio (GHOSTS se cierra al cambiar de jornada; el vigilante usa `curl`) | `RESULTADO_COMPROBACION.md`, prueba provisional |
