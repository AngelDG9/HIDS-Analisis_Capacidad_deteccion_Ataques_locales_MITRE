# Datos y resultados: qué vale y dónde está

Cada cifra dice de dónde sale (comprobadas contra los CSV el 10 dic 2026). Siglas (C1, C3, R1–R5, ojo propio…): [`proyecto.md`](proyecto.md#glosario). **Marcas:** ✅ vale · 🕰️ antigua, solo para explicar cambios · 🧪 prueba, no es resultado.

## Resultados
**Tabla única con todo:** [`tabla_maestra.csv`](../_fases/analisis-final/datos/tabla_maestra.csv) (por táctica y por caso, al lado; gráficas en [`graficas/`](../_fases/analisis-final/graficas/)).

### Ataques
Linux 55 casos (ATA001–055) · Windows 54 (ATA056–109).
| Qué se mide | Linux | Windows | Fuente |
|---|---|---|---|
| **Wazuh de fábrica** (C1, recuento v4): casos con alguna alerta del ataque · nivel 7+ · 10+ | **53** · 1 (dudoso: ATA024; léase 0 o 1) · 0 | **24** · 7 · 6 | `Hojas/T2_ataques_v4.csv`, `Hojas/T2_ataques_windows_v4.csv` |
| Lo mismo, solo con reglas que **no** saltan en lo normal (T5 *Generalized Conservative*) | 3 | 12 | `Hojas/T5_pruning*_v4.csv` |
| **Visibilidad** (huellas del ataque que guarda cada HIDS; misma «verdad común») | Wazuh 374 · Velociraptor 557 de 574 (solo con registros, 374) | Wazuh 404 · Velociraptor 439 de 467 (solo con registros, 291) | [Linux](../_fases/analisis-final/datos/resumen_visibilidad_linux.txt) · [Windows](../_fases/velociraptor-windows/RESULTADO.md) |
| **Reglas externas** (C3, las mismas para los dos HIDS): bajo+ · medio+ · alto+ | Wazuh 22·10·0 · Velociraptor 22·10·0 (con su ojo propio 25·11·1) | Wazuh 20·18·5 · Velociraptor 20·18·5 (con su ojo propio igual) | [`reglas-externas/RESULTADO.md`](../_fases/reglas-externas/RESULTADO.md) |

Validez de los ataques: Windows 54 de 54 ejecutados (parciales declarados: ATA063, 091, 106; en Velociraptor también ATA087); 10 de ellos y ATA049 se **repitieron el 1-dic** (otra sesión; 3 testigos dan lo mismo): [`repetir-windows/RESULTADO.md`](../_fases/repetir-windows/RESULTADO.md), [`velociraptor-windows/RESULTADO.md`](../_fases/velociraptor-windows/RESULTADO.md).

### Actividad normal (72 h)
| Ventana | Estado | Cifras | Fuente |
|---|---|---|---|
| Wazuh Linux (lun 2 → jue 5 nov) | ✅ | 342 966 eventos; nivel 3+: 85,80 % con alarma (4 087/h); nivel 7+: 2 (0,03/h) | `Hojas/T3_legitimo.csv` |
| Wazuh Windows (mar 17 → vie 20 nov) | ✅ | 21 589 eventos; nivel 3+: 29,39 % (88/h); nivel 7+: 143 (1,99/h) | `Hojas/T3_legitimo_windows.csv` |
| Velociraptor Linux (mié 25 → sáb 28 nov) | ✅ válida (V1–V9) | 504 acciones; EBPF 10,7 M filas; auditd 247 309 eventos. Falsas alarmas: solo con C3 | `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/` |
| Velociraptor Windows (lun 7 → jue 10-dic) | ✅ válida (V1–V10) | 502 acciones; ETW 3,5 M eventos (70 MB/h, frente a 1,25 MB/h de Wazuh Windows; en Linux, 99 frente a 10). Falsas alarmas: solo con C3 | [plan §8](../_fases/velociraptor-windows-legit/plan.md#8-registro-de-ejecución) |
| Falsas alarmas con reglas externas (C3) | ✅ las cuatro ventanas | por hora, por acción y por origen: bajo+ 45 · medio+ 14 por hora en Wazuh Windows y 37 · 10 en Velociraptor Windows; buena parte de la diferencia es el propio agente de Wazuh (en Windows, el 74 % a nivel bajo y la mitad a nivel medio) | [`reglas-externas/RESULTADO.md`](../_fases/reglas-externas/RESULTADO.md) |

Acciones lanzadas en cada ventana: 504 (Wazuh Linux), 502 (Wazuh Windows), 504 (Velociraptor Linux) y 502 (Velociraptor Windows); en las dos de Windows 2 no llegaron a lanzarse (no cabían en su tramo). Todas las lanzadas se comprobaron una a una en lo grabado — [registro](../_fases/velociraptor-windows-legit/plan.md#8-registro-de-ejecución).

## Cómo leer las cifras
- **Nunca dar «Linux 53 / Windows 24» solo.** La primera fila sigue a cómo están escritos los ataques (abren otro programa 54 de 55 en Linux y 9 de 54 en Windows): dar siempre las tres lecturas (cualquier alerta · regla que no salta en lo normal · nivel 7+) y comparar por técnica.
- **Wazuh y Velociraptor se comparan en lo mismo:** visibilidad y mismas reglas (C3). Con las mismas reglas detectan los mismos casos.
- **Las columnas `n_acciones_k` y `n_acciones_m` de las T2 están vacías**: no se contó el número de acciones por caso; la unidad de los ataques es el caso.
- **Lectura «alta» (basta un evaluador), Linux a nivel 7+:** da 2, pero el segundo (ATA038) sale de una comprobación de configuración que Wazuh repite al arrancar: léase 1, como en la principal ([comprobación](../_fases/revision-humana/comprobacion_dudas.md)).
- **Visibilidad en Windows:** el agente de Wazuh tenía añadida vigilancia en tiempo real de la carpeta de los ataques. Sin ella ve 285 de 467 huellas (61 %), no 404 (87 %); en ficheros, 5 de 138. Ninguna detección depende de ella ([comprobación](../_fases/analisis-final/comprobadores/visibilidad_windows_sin_fim.py), [datos](../_fases/analisis-final/datos/visibilidad_windows_wazuh_sin_fim.csv)).
- **Métricas de las reglas externas** (como T4, sin FPR ni GM): [`t4_reglas_externas.csv`](../_fases/analisis-final/datos/t4_reglas_externas.csv).
- **Lo normal se compara por hora o por acción**, nunca por número bruto de eventos. A nivel bajo casi todo evento de Linux da alarma: lo comparable es nivel 7+ (o medio+ en C3).
- **Qué es detección** lo decide la regla de pertenencia causal (R1–R5; [anexo](../Soporte/Metrica/anexo_pertenencia_causal.md)), no las hojas `ATA<NNN>_esperado.csv`. Se fijó después de ver datos.
- Casos a recordar: sin detectar en Linux ATA013 y ATA034; ATA098–100 (borrar disco) y ATA101–102 (copia desde y hacia un USB) no se detectan porque su rastro cae en la carpeta del laboratorio; ATA091 se detecta por el texto de Inveigh; ATA073 y ATA097 solo por un efecto de compilar. La forma de hacerlo decide (archivar con una utilidad se ve, con `python3` no, solo con `bash` interno no hay nada que ver).
- 🕰️ Cifras antiguas (v2: Windows 54 de 54; v3: 19 de 44): no usar; explicación en [`velociraptor-windows/mapa.md`](../_fases/velociraptor-windows/mapa.md) y sus [correcciones](../_fases/limpieza-documentacion/correcciones.md).

## Dónde está cada cosa
| Busco… | Está en |
|---|---|
| Tablas de Wazuh T1–T5 (cuál vale) | [`Hojas/LEEME.md`](../Hojas/LEEME.md) (protegido; dice que Velociraptor no tiene tablas: las suyas están en `_fases/velociraptor-windows/datos/`, `_fases/reglas-externas/datos/` y `_fases/analisis-final/datos/`) |
| Qué carpeta de resultados de ataques vale | [`Dataset/LEEME.md`](../Dataset/LEEME.md) |
| De dónde sale cada ataque (Atomic Red Team o propio) · cobertura de técnicas | [`origen_ataques.csv`](../_fases/analisis-final/datos/origen_ataques.csv) · `Hojas/cobertura_p1_linux.csv` y [`cobertura_p1_windows.csv`](../_fases/analisis-final/datos/cobertura_p1_windows.csv) |
| Qué programa sirve para qué | [`_artefactos/scripts/LEEME.md`](../_artefactos/scripts/LEEME.md) |
| Montaje del laboratorio (Wazuh 4.14.7 · Velociraptor 0.77.3) | `Soporte/Laboratorio/README.md`, `Soporte/Laboratorio/windows/`, `Soporte/Laboratorio/velociraptor/` |

### Datos crudos
Fuera de git, en `D:\TFG-VMs\`:
| Carpeta | Qué es |
|---|---|
| `ataques-linux-v2-2026-11-20\` · `ataques-windows-v2-2026-11-20\` · `repetir-windows-2026-12\` | Ataques de Wazuh vigentes (20-nov) y su repetición (1-dic) |
| `ataques-velociraptor-linux-v1\` · `vr-windows-campana\` | Ataques de Velociraptor (Linux; Windows 2–3 dic, 19 GB) |
| `legitimo-2026-11-02\` · `legitimo-windows-2026-11-17\` · `legitimo-vr-2026-11-25\` | 72 h normales: Wazuh Linux, Wazuh Windows, Velociraptor Linux |
| `legitimo-vr-windows-2026-12-07\` | **72 h de Velociraptor Windows (ventana real)**: `crudo_vr\` (7,5 GB; incluye días de antes y después: filtrar por fechas), `cosecha\`, `complemento_servidor\` y `productos\` |
| `legitimo-vr-windows-2026-12-03*\` | Ensayos de las 72 h de Velociraptor Windows |
| `ghosts-bd-export-2026-12-03\` | Base de datos completa de GHOSTS e historial de git (**no se puede regenerar**) |
| `recuento-wazuh\` · `recuento-v4\` · `c3\` · `resultado-acciones-windows\` | Rastro del recuento e intermedios (regenerables) |
| `velociraptor-server\` | Servidor de Velociraptor (**tiene claves: nunca a git ni a soportes externos**) |
| resto (`crudo-*`, `ataques-velociraptor-linux-{ojos,piloto}`, `legitimo-*` antiguos, `material-*`, `ISO\`, `lab-logs\`) | Versiones antiguas, pruebas, programas y registros |

### Máquinas virtuales
En `D:\TFG-VMs\`; fotos que importan:
- `wazuh-server`: `lab-listo`.
- `victima-linux`: `lab-listo`, `lab-listo-legit-v3` (72 h Wazuh), `lab-listo-vr` (ataques VR), `lab-listo-legit-vr` y `post-legit-vr-2026-11-28` (72 h VR).
- `victima-windows`: `lab-listo-windows-ataques-gui` (ataques), `lab-listo-windows-legit-v2` y `-post72h` (72 h), `lab-listo-vr-windows` (ataques VR), `lab-listo-vr-windows-legit` y `post-vr-windows-legit-2026-12-07` (72 h VR).
- No usar `fallo-2026-10-19-disco-lleno-NO-USAR`. `revision-vr-windows\` es una copia para mirar dentro (se puede borrar).

## Copias
- **Pendrive** `E:\TFG-copia-externa\` (FAT32): todo el crudo que no está en GitHub, verificado fichero a fichero (2-dic: 32 GB; 3-dic: campaña de VR Windows, con el fichero de más de 4 GB partido; 4-dic: base de GHOSTS y ensayos; 10-dic: ventana de Velociraptor Windows, con los ficheros grandes **comprimidos en `.gz`** porque no cabía entera: hay que descomprimirlos para usarlos). Inventario: su `LEEME.md` (copia en `D:\TFG-VMs\LEEME_copia_externa.md`). Los ficheros personales del pendrive están en `E:\Mis archivos\`.
- **Segundo disco** `C:\TFG-copia\` (revisado el 29-nov; **no incluye** la ventana de Velociraptor Windows del 7–10 dic; inventario `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/INVENTARIO_COPIAS.md`). Al restaurar, usar los `*_COMPLETO.zip` / `*_ENTERO.zip` / `*_VERIF.zip`, no los primeros zips del inventario (estaban incompletos).
- **Sin copia:** las tres máquinas virtuales (unos 107 GB), `ISO\`, `material-ghosts` y los intermedios regenerables (`c3\`, `recuento-v4\`…). El código y los documentos, en GitHub.

## Límites que hay que declarar
| Límite | Fuente |
|---|---|
| Los dos evaluadores son la misma IA y la regla de detección se fijó después de ver datos. El autor revisó 30 juicios (con apoyo de IA para entenderlos): donde los evaluadores opinaban igual, coincidió en 22 de 24 y en ninguno les llevó la contraria (19 de 23 en su primera respuesta, sin haber leído la recomendación) | [`revision-humana/resultado.md`](../_fases/revision-humana/resultado.md), `_fases/recuento-wazuh/RESULTADO.md` §4 |
| Los evaluadores **no fueron del todo ciegos** (les llegó cargado el índice de memoria del agente, el estado de git y títulos de commits) y su acuerdo en Windows es moderado (kappa 0,52); principal y alta solo difieren en un caso por sistema, a nivel 7+. En Windows, 15 de los 24 casos de fábrica (y los 7 de nivel 7+) dependen de avisos que ellos juzgaron; en Linux, ninguno de los 53 | `_fases/recuento-wazuh/RESULTADO.md` §4 |
| La muestra revisada por el autor se concentra en tres ataques (21 de 30 juicios son de ATA024, ATA037 y ATA038) y no incluye juicios de las reglas externas | [`revision-humana/resultado.md`](../_fases/revision-humana/resultado.md) |
| «De fábrica» = sin reglas de detección añadidas, pero con la telemetría estándar activada. En Linux son 5 reglas de auditd (`Soporte/Wazuh/Reglas/auditd_tfg.rules`): sin ellas (configuración C0) Wazuh detecta 3 de 55, no 53. En Windows, Sysmon con la configuración de SwiftOnSecurity | `Hojas/T4_rendimiento_v4.csv` (columnas C0) |
| ATA091 (Windows): sus dos ejecuciones no dieron lo mismo («review» en T2); cuenta la primera | `Hojas/T2_ataques_windows_v4.csv` |
| A nivel bajo la detección de fábrica se apoya en avisos genéricos (Linux: 47 de 53 casos solo por «se ha ejecutado un programa») | `_fases/recuento-wazuh/RESULTADO.md` §3 |
| El número de avisos (precisión, usabilidad) es menos sólido que el de casos | ídem |
| «Válido» = el guion dice que consiguió su efecto o lo prueba un receptor; no hay prueba independiente dentro de la máquina | `_fases/repetir-windows/validez.md` |
| Los 10 casos de Windows y ATA049 repetidos son de otra sesión (1-dic) | `_fases/repetir-windows/RESULTADO.md` |
| En las 72 h quedan 1–2 acciones por ventana sin prueba del efecto (la autoevaluación del 1-dic, protegida, aún lo da por pendiente: se resolvió el 3-dic) | [registro](../_fases/velociraptor-windows-legit/plan.md#8-registro-de-ejecución) |
| Días de la semana distintos (la receta de cada día es la misma): Linux, Wazuh lun–mié y Velociraptor mié–vie; Windows, Wazuh mar–jue y Velociraptor lun–mié | `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/ventana_meta.md`; `ESTADO.md` |
| Laboratorio: Windows con Defender parado, sesión automática y registros ampliados; Wazuh descarta 13 tipos de evento de Security; vigilancia de ficheros forzada al cerrar cada ataque; ataques acotados a propósito (sin red real, servicios de sustitución) | `_fases/windows-legit/plan.md` (M-1…M-23; plan previo, algunos puntos superados); `orquestar_ataques_*.py`; fichas de `Dataset/Ataques/Comandos/` |
| Telemetría «de fábrica» desigual: auditd de Linux con 5 reglas (no ve red) frente a Sysmon en Windows; EBPF pierde eventos en ráfagas (0,026 % en 72 h) | `Dataset/Ataques/Resultados/Velociraptor/linux_v1/RESULTADO_V1.md`, `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/comprobacion/RESULTADO_COMPROBACION.md` |
| Ruido propio del laboratorio (vigilante con `curl`, GHOSTS se cierra al cambiar de jornada) y del propio HIDS | ídem; `reglas-externas/RESULTADO.md` |
| Reglas externas: niveles de Sigma ≠ niveles de Wazuh; traducciones propias del ETW/EBPF; «receta por acción» divide entre 504 aunque en las dos ventanas de Windows se lanzaron 502 | límites de [`reglas-externas/RESULTADO.md`](../_fases/reglas-externas/RESULTADO.md) |
| Cobertura de técnicas (y asimetría T1491.002: cubierta en Linux, fuera en Windows) | `Hojas/cobertura_p1_linux.csv`, [`cobertura_p1_windows.csv`](../_fases/analisis-final/datos/cobertura_p1_windows.csv) |
| Un clon del repositorio no reproduce todas las huellas (finales de línea) | `_fases/fase-03-auditoria-metodologica/change-doc.md` |
| Particularidades de los ataques vigentes (ventanas repetidas, contenido recreado en ATA039/040, hora de inicio corregida, regla `752`) | `Dataset/Ataques/Resultados/Wazuh/linux_v2/RESULTADO_F3_linux.md` y `windows_v2/RESULTADO_F3_windows.md` |
