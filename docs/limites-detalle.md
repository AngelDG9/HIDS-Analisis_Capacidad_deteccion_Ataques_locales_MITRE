# Detalle de límites y particularidades

La letra pequeña de [`datos.md`](datos.md): para escribir el apartado de limitaciones de la memoria o responder una pregunta concreta. No hace falta leerlo para entender los resultados.

## Particularidades de las cifras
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

## Límites, uno a uno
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
