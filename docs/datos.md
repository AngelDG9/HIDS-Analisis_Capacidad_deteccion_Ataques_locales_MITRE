# Datos y resultados: qué vale y dónde está

Cifras comprobadas el **2026-12-01**. Cada una dice de dónde sale.

**Marcas:** ✅ vale · ⚠️ **en revisión** (no usar) · 🕰️ versión antigua, solo como referencia · 🧪 prueba, no es resultado.

## Ataques
| Qué | Estado | Cifra | De dónde |
|---|---|---|---|
| **Wazuh Linux** (55 casos), niveles 0 y 3 | ✅ | Virgen (C1): **53 de 55** (sin detectar ATA013 y ATA034) | `Hojas/T2_ataques_v2.csv` · base `Dataset/Ataques/Resultados/Wazuh/linux_v2/M1b/Auditado` |
| **Wazuh Linux, nivel 7+** | ⚠️ | La tabla dice 2 de 55 (ATA024, ATA038). **No se sostiene**: con lo contado hoy quedaría 1 como mucho, y dudoso | misma tabla · [prueba](../_fases/limpieza-documentacion/correcciones.md) |
| **Wazuh Windows** (54 casos) | ⚠️ | La tabla dice 54 de 54 y 0 de 54 a nivel 7+. **No se sostiene** | `Hojas/T2_ataques_windows_v2.csv` · base `.../windows_v2/M1b/Auditado` |
| **Velociraptor Linux** (55 casos × 2) | ✅ como **visibilidad** | 110 de 110 ventanas. De 310 señales: EBPF **310**, auditd **302** (las 8 son por nombre del programa). ATA034 no tiene señales por diseño | informe `Dataset/Ataques/Resultados/Velociraptor/linux_v1/RESULTADO_V1.md` |
| Velociraptor Windows | ⬜ | Sin hacer | |

**Wazuh Windows, por qué está en revisión:** de los 849 avisos contados, la mitad los provocaron nuestras órdenes de preparación y casi todo el resto salta al arrancar el ataque. Solo en **12** casos queda algo posterior al arranque (7 si se exige el comportamiento propio del ataque), y a la vez hay avisos buenos sin contar. **Ni 12 ni 7 son el resultado.** Detalle: [`../_fases/velociraptor-windows/mapa.md`](../_fases/velociraptor-windows/mapa.md) (corregido el 1-dic en [dos puntos](../_fases/limpieza-documentacion/correcciones.md)).

**Wazuh Linux a nivel 7+:** el único aviso contado de ATA038 es de una revisión de seguridad que Wazuh repite al arrancar, no del reinicio; de los 14 de ATA024, 13 son de la preparación o de cambios antiguos. Arrastra las cifras de nivel 7+ de `T4_rendimiento_v2.csv` y `T5_*_v2.csv`.

**También en revisión por arrastre:** `T4`, `T5_*` `_windows_v2`, `comparacion_linux_windows_v2.csv`, las columnas de «primer aviso» y «tiempo hasta detectar», y la columna **`doble_uso`** de `T3_legitimo_windows.csv` (cruza con las detecciones; sus **cifras de falsas alarmas no cambian**).

**Velociraptor Linux:** el 29-nov se comprobó además que 54 de 54 casos se ven mirando **solo** los procesos del propio ataque (solo con EBPF). Velociraptor virgen **no avisa**: esto mide si queda rastro.

## Actividad normal (72 h)
| Qué | Estado | Cifra | De dónde |
|---|---|---|---|
| **Wazuh Linux** (2–5 nov) | ✅ | 342 966 eventos. Nivel 3+: 294 252 con alarma (**85,80 %**, 4 087/h). Nivel 7+: **2** (0,03/h) | `Hojas/T3_legitimo.csv` (su columna `doble_uso` sale de una tabla v1: revisar al recontar) |
| **Wazuh Windows** (17–20 nov) | ✅ | 21 589 eventos. Nivel 3+: 6 344 (**29,39 %**, 88/h). Nivel 7+: **143** (1,99/h) | `Hojas/T3_legitimo_windows.csv` · informe `Dataset/Legitimo/windows/legitimo_72h/` |
| **Velociraptor Linux** (25–28 nov) | ✅ grabada y válida (V1–V9) · ⬜ sin falsas alarmas | 504 acciones; EBPF 10 657 709 filas; auditd 247 309 eventos | `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/` |
| Prueba de reglas Sigma | 🧪 | **Prohibido** usar sus cifras | `.../Velociraptor/linux_prueba_reglas_PROVISIONAL/` |

- Las 504 acciones se han buscado una a una en lo grabado: Wazuh Linux **504**, Wazuh Windows **501** (faltan 3, sin explicación), Velociraptor Linux **504**.
- **No comparar el número bruto de eventos** entre sistemas: usar falsas alarmas por hora o por acción.
- Si se promedia todo a nivel 3, casi cualquier evento de Linux da alarma: lo más comparable es **nivel 7+ y por hora**.

## Tablas
Cuál es la buena de cada una: [`../Hojas/LEEME.md`](../Hojas/LEEME.md).

## Hojas de «qué cuenta como detección»
`Dataset/Ataques/Comandos/<técnica>/ATA<NNN>_esperado.csv` (Windows en `Comandos/windows/`). Las de Linux nombran la herramienta del ataque; las de Windows aceptan cualquier consola o PowerShell que mencione la carpeta del ataque: es el origen del problema.

## Datos crudos (fuera del repo, en `D:\TFG-VMs\`)
| Carpeta | Contenido |
|---|---|
| `ataques-linux-v2-2026-11-20\` · `ataques-windows-v2-2026-11-20\` | **Ataques Wazuh vigentes** (todos los eventos) |
| `crudo-ataques\` · `crudo-linux\` | Ataques antiguos (de los de entonces no hay todos los eventos) |
| `legitimo-2026-11-02\` · `legitimo-windows-2026-11-17\` | **72 h de Wazuh** |
| `ataques-velociraptor-linux-{v1,ojos,piloto}\` | **Ataques de Velociraptor** |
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
- **Sin copia comprobada** (fuera de esa revisión o posteriores): `analisis-v1l-comprobacion\` (ficheros intermedios regenerables), `material-sigma\` (reglas descargadas), `mapa-velociraptor-windows\`, `limpieza-documentacion-2026-12-01\`.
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
| A nivel bajo, la detección se apoya en avisos genéricos: en Linux 49 de 53 casos solo en «se ha ejecutado un programa». Mirar nivel 7+ y «doble uso» | `_fases/windows-legit/plan.md` (M-22), mapa del 29-nov |
| **Siguen como dudosos** 1 708 avisos (Linux) y 2 240 (Windows). Otros se resolvieron copiando el veredicto de la v1, de forma automática, no con revisión de una persona | `_fases/cierre-wazuh/RESULTADO_CIERRE_WAZUH.md` §2 |
| Windows: Defender parado, sesión automática, tarea programada; agente por defecto (descarta 13 tipos de evento de Security); registros ampliados en las 72 h | `_fases/windows-legit/plan.md` (M-1 a M-23). **Ojo:** es un plan previo a la ventana; M-7, M-9, M-20 y M-23 están superados o en revisión |
| Vigilancia de ficheros **forzada** al cerrar las ventanas de ataque, en Linux y en Windows | `_artefactos/scripts/orquestar_ataques_linux.py` y `orquestar_ataques_windows.py` |
| Particularidades de los ataques vigentes (ventanas repetidas, contenido recreado en ATA039/040, hora de inicio corregida, regla `752`) | `Dataset/Ataques/Resultados/Wazuh/linux_v2/RESULTADO_F3_linux.md` y `windows_v2/RESULTADO_F3_windows.md` |
| Ataques acotados a propósito (denegación de servicio limitada, redes aisladas, servicios de sustitución) | fichas en `Dataset/Ataques/Comandos/` |
| Cobertura de las 72 técnicas P1 de Linux: cuáles se midieron, cuáles quedan cubiertas por otra y cuáles no eran factibles | `Hojas/cobertura_p1_linux.csv` |
| «Pertenece al ataque» se decide **después**, con las hojas de «qué cuenta» | `Soporte/Metrica/metrica_hids.md` y `*_esperado.csv` |
| Un clon del repositorio no reproduce todas las huellas (excepción aceptada; afecta a la reproducibilidad) | `_fases/fase-03-auditoria-metodologica/change-doc.md` |
| Velociraptor: ventana de miércoles a viernes (Wazuh Linux, de lunes a miércoles), más retención de auditd, ruido del propio cliente y de las comprobaciones | `ventana_real/ventana_meta.md` |
| Velociraptor: EBPF pierde eventos (0,026 % de ejecuciones en 72 h; más en ráfagas); auditd con 5 reglas no ve red | `RESULTADO_V1.md`, `RESULTADO_COMPROBACION.md` |
| El simulador y su vigilante generan ruido propio (GHOSTS se cierra al cambiar de jornada; el vigilante usa `curl`) | `RESULTADO_COMPROBACION.md`, prueba provisional |
