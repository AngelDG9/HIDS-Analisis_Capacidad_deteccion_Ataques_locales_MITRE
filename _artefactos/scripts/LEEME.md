# Programas de `_artefactos/scripts/` (índice, 10-dic-2026)

Qué hace cada programa de esta carpeta (los de primer nivel, sin `tests/`) y si sirve para algo que vale hoy (**vigente**), si es de una versión anterior o una prueba (**histórico**) o si no está claro (**dudoso**). Qué datos valen hoy lo dice [`docs/datos.md`](../../docs/datos.md).

Notas para leer las tablas:
- «En la cadena» = el programa hizo un paso intermedio cuyo resultado sigue entrando en un resultado vigente, aunque la tabla que hizo en su día ya no vale. Ejemplo: los auditados v2 son la base, fila a fila, del recuento v4 (`recuento_contar.py` los lee).
- Que ningún documento cite un programa **no** quiere decir que sea antiguo. Se ha comprobado también quién lo importa o lo ejecuta.
- «Biblioteca» = otros programas vigentes lo importan.

## Laboratorio y ejecución de ataques

| Programa | Para qué | Estado | Evidencia |
|---|---|---|---|
| `extraer_tecnicas_host.py` | Saca de MITRE ATT&CK las técnicas que se pueden ver en un equipo (corpus) | vigente | `Hojas/corpus_host.csv`; `_fases/fase-01/plan.md` |
| `cobertura_atomic.py` | Cruza las técnicas con Atomic Red Team (de dónde sacar ataques) | vigente | `Hojas/cobertura_atomic.csv` (catálogo en `Hojas/LEEME.md`) |
| `inventario_p1_windows.py` | Lista de técnicas P1 para Windows y si se pueden hacer | vigente | `Hojas/inventario_p1_windows.csv`; lo leen `tabla1_clasificacion.py` e `inventario_ataques.py` |
| `verificar_cobertura_p1.py` | Comprueba la tabla de cobertura P1 de Linux (qué se midió y qué no) | vigente | `Hojas/cobertura_p1_linux.csv`; `_fases/fase-03-p1-cierre/plan.md` |
| `auditar_origen_ataques.py` | De dónde sale cada ataque (Atomic tal cual, adaptado o propio) | vigente | `Hojas/auditoria_origen.csv`; `_fases/fase-03-auditoria-metodologica/plan.md` |
| `verificar_citas_auditoria.py` | Comprueba que las citas de la tabla de origen existen | vigente | `Hojas/auditoria_origen.csv`; `_fases/fase-03-auditoria-metodologica/change-doc.md` |
| `anadir_fuente_motivo.py` | Copia el origen de cada ataque a su bitácora (`Bitacora/ATA<NNN>.json`). Escribe en carpeta sellada: usar solo `--check` | vigente | `_fases/fase-03-auditoria-metodologica/change-doc.md` |
| `auditar_cadena_huellas.py` | Comprueba que las huellas (sha256) citadas coinciden con los ficheros | vigente | `docs/normas-y-trampas.md` |
| `preflight_enmascaramiento.py` | Avisa si una regla propia de Wazuh tapa una de fábrica | **dudoso** | `_fases/INDICE.md` lo da por bueno «para C2/C3», pero no hay C2 y C3 no usa reglas de Wazuh (`_fases/reglas-externas/RESULTADO.md` no lo usa) |
| `arrancar_servicios_host.py` | Arranca en el PC la «internet local» (web y receptores) | vigente | lo usan `orquestar_ataques_windows.py` y `orquestar_velociraptor_windows.py` |
| `orquestar_ataques_linux.py` | Lanza los ataques de Linux con Wazuh y guarda todo (20-nov); biblioteca de los demás orquestadores | vigente | `Dataset/Ataques/Resultados/Wazuh/linux_v2/RESULTADO_F3_linux.md`; `docs/datos.md` |
| `orquestar_ataques_windows.py` | Lo mismo en Windows (tarea programada, FIM forzado) | vigente | `Dataset/Ataques/Resultados/Wazuh/windows_v2/RESULTADO_F3_windows.md`; `docs/datos.md` |
| `orquestar_repeticion_linux.py` | Repite ATA049 en Wazuh con el receptor correcto (1-dic) | vigente | `_fases/repetir-windows/plan.md`; `Dataset/Ataques/Resultados/Wazuh/linux_v4/` |
| `orquestar_repeticion_windows.py` | Repite los 10 casos de Windows que no se ejecutaron (1-dic), con control de validez | vigente | `_fases/repetir-windows/plan.md`; `Dataset/Ataques/Resultados/Wazuh/windows_v4/LEEME.md` |
| `validez_ataques.py` | Mira en la salida de cada ataque si consiguió su efecto | vigente | `_fases/repetir-windows/validez.md`; lo usa `orquestar_velociraptor_windows.py` |
| `verificar_completitud_ataques_v2.py` | Comprueba que la campaña del 20-nov lo guardó todo | vigente | `Dataset/Ataques/Resultados/Wazuh/linux_v2/VERIFICACION_COMPLETITUD.md` y `windows_v2/VERIFICACION_COMPLETITUD.md` |
| `extraer_alertas.py` | Saca las alertas de Wazuh de una ventana de tiempo (Linux) | vigente | `orquestar_ataques_linux.py` comprueba que la copia del servidor es idéntica a esta |
| `extraer_alertas_windows.py` | Lo mismo para Windows | vigente | lo usan `orquestar_ataques_windows.py`, `reextraer_detalle_windows_v2.py` y `analizar_legitimo_windows.py` |
| `corregir_t0_windows_v2.py` | Corrige la hora de inicio de las ventanas de Windows del 20-nov | vigente (en la cadena) | `Dataset/Ataques/Resultados/Wazuh/windows_v2/RESULTADO_F3_windows.md`; `recuento_extraer.py` usa ese inicio corregido |
| `reextraer_detalle_windows_v2.py` | Vuelve a sacar las alertas de Windows del 20-nov con el origen de regla correcto | vigente (en la cadena) | `Dataset/Ataques/Resultados/Wazuh/windows_v2/RESULTADO_F3_windows.md` |
| `canal_windows.py` | Huella de la conexión SSH del operador en los ataques de Windows v1 | histórico | `Soporte/Laboratorio/windows/ataques/B1.0-SSH.md` (los ataques v1 por SSH se sustituyeron por los del 20-nov) |

## Actividad normal (GHOSTS)

| Programa | Para qué | Estado | Evidencia |
|---|---|---|---|
| `construir_receta_legitima.py` | Genera la receta de 3 días de oficina simulada (Linux) | vigente | `Soporte/Laboratorio/legitimo_72h/recetas/LEEME.md`; la usa `Soporte/Laboratorio/ghosts/deploy_client_vr.ps1` |
| `construir_receta_legitima_windows.py` | Misma receta traducida a Windows | vigente | la ejecuta `Soporte/Laboratorio/velociraptor/windows/legit/windows_legit_host_control_vr.ps1` |
| `campana.py` | Casos de la campaña B6 (acciones legítimas parecidas a ataques), Linux | vigente | biblioteca de las recetas; `Soporte/Laboratorio/legitimo_72h/campana/casos.md` |
| `campana_windows.py` | Lo mismo para Windows | vigente | `Soporte/Laboratorio/velociraptor/windows/legit/deploy_windows_vr.ps1`; `Soporte/Laboratorio/windows/campana/casos_windows.md` |
| `cobertura_exes.py` | Cuántos programas de los ataques usa también la receta (Linux) | vigente | biblioteca de `cobertura_herramientas_windows.py`; `_fases/legitimo-v3/plan.md` |
| `cobertura_herramientas_windows.py` | Lo mismo para Windows | vigente | lo importa `construir_receta_legitima_windows.py` |
| `verificar_espejo.py` | Comprueba que la receta de Windows es espejo exacto de la de Linux | vigente | `Soporte/Laboratorio/velociraptor/windows/legit/windows_legit_host_control_vr.ps1` |
| `verificar_paridad_windows.py` | Comprueba que Linux y Windows aplican las mismas reglas de control | vigente | `Soporte/Laboratorio/velociraptor/windows/legit/windows_legit_host_control_vr.ps1` |
| `verificar_sellos_windows.py` | Comprueba las huellas de los ficheros de Windows antes de tocar nada | vigente | `Soporte/Laboratorio/velociraptor/windows/legit/windows_legit_host_control_vr.ps1` |
| `resellar_windows.py` | Rehace las huellas de Windows tras un cambio aprobado | vigente | `Soporte/Laboratorio/windows/legit/evidencia/INCIDENCIA_crudo_alertas_2026-11-20.md` |
| `contar_denominador.py` | Cuenta los eventos de las 72 h de Wazuh (el total de la tabla T3) | vigente | `Soporte/Laboratorio/legitimo_72h/ventana_2026-11-02/veredicto_validez.md`; lo importa `analizar_legitimo_windows.py` |
| `filtrar_ventana_alertas.py` | Deja solo las alertas de la víctima y de la ventana (72 h Linux) | vigente | `Soporte/Laboratorio/legitimo_72h/ventana_2026-11-02/veredicto_validez.md` |
| `verificar_validez_ventana.py` | Criterios de validez de las 72 h de Wazuh Linux | vigente | `Soporte/Laboratorio/legitimo_72h/ventana_2026-11-02/veredicto_validez.md` |
| `extraer_campana.py` | Tabla por caso de la campaña B6 en las 72 h de Linux | vigente | `Dataset/Legitimo/legitimo_72h/campana_fp.csv` |
| `promover_ventana_legitimo.py` | Copia a `Dataset/` los productos de la ventana válida de Linux | vigente | `Dataset/Legitimo/legitimo_72h/PROMOCION.md` |
| `analizar_legitimo_72h.py` | Analiza las 72 h de Wazuh Linux (alertas, catálogo de ruido) | vigente | `_fases/legitimo-analisis/plan.md`; su catálogo lo usa `recuento_tablas.py` para el doble uso v4 |
| `analizar_ensayo_windows.py` | Informe de validez de un ensayo o ventana normal de Windows (Wazuh) | vigente | `Soporte/Laboratorio/windows/legit/evidencia/ventana_2026-11-17/ventana_chain.sh` |
| `analizar_legitimo_windows.py` | Analiza las 72 h de Wazuh Windows (lo que lee T3) | vigente | `Dataset/Legitimo/windows/legitimo_72h/RESULTADO_F2.md` |
| `etiquetar_operador_legit.py` | Marca lo que hizo el operador (no la simulación) en Windows | vigente | `Dataset/Legitimo/windows/legitimo_72h/RESULTADO_F2.md`; lo importa `analizar_legitimo_windows.py` |
| `resultado_acciones_linux.py` | Comprueba si cada acción normal de Linux se ejecutó | vigente | `_fases/velociraptor-windows-legit/plan.md` §8 |
| `resultado_acciones_windows.py` | Lo mismo en Windows (Wazuh y Velociraptor) | vigente | `_fases/velociraptor-windows-legit/plan.md` §8; `Soporte/Laboratorio/velociraptor/windows/legit/ventana_vr_windows.py` |
| `extraer_campana_windows.py` | Tabla por caso de la campaña B6 en Windows | **dudoso** | solo consta usado en la prueba T4b (`Soporte/Laboratorio/windows/legit/evidencia/t4b/w07_LEEME.md`); no hay tabla de campaña de la ventana válida en `Dataset/Legitimo/windows/legitimo_72h/` |
| `clasificar_w07_windows.py` | Separa con un programa las alertas del caso W-07 en la prueba T4b | histórico | `Soporte/Laboratorio/windows/legit/evidencia/t4b/w07_LEEME.md` (preparación, `windows-legit-prep`) |
| `comprimir_timeline_prueba.py` | Comprime la jornada para la prueba en seco | histórico | `Soporte/Laboratorio/legitimo_72h/prueba_en_seco_v3.md` (prueba) |
| `prueba_b6_comprimida.py` | Prueba en seco de la campaña B6 | histórico | `Soporte/Laboratorio/legitimo_72h/prueba_en_seco_v3.md` (prueba) |
| `unir_catalogo_ruido.py` | Une el ruido de las 2 ventanas de 4 h de Windows | histórico | `_fases/fase-02b-baseline/plan.md` (superado por las 72 h, `_fases/INDICE.md`) |
| `mapa_acciones_wazuh_linux.py` | Revisión del 29-nov: acciones de la receta frente a lo guardado por Wazuh Linux | histórico | `_fases/velociraptor-windows/mapa.md`; sustituido por `resultado_acciones_linux.py` |
| `mapa_acciones_wazuh_windows.py` | Lo mismo en Windows | histórico | `_fases/velociraptor-windows/mapa.md`; `docs/datos.md` dice que aquella búsqueda falló en una acción; sustituido por `resultado_acciones_windows.py` |

## Recuento de Wazuh y tablas T1–T5

| Programa | Para qué | Estado | Evidencia |
|---|---|---|---|
| `filtrar_ruido.py` | Clasifica cada alerta de un ataque (detección, ruido…), Linux | vigente | `_fases/repetir-windows/comprobadores/construir_base_v4.py`; lo importa `analizar_legitimo_72h.py` |
| `filtrar_ruido_windows.py` | Lo mismo para Windows | vigente | `_fases/repetir-windows/comprobadores/construir_base_v4.py`; lo importa `etiquetar_operador_legit.py` |
| `filtrar_ataques_linux_v2.py` | Pasa el filtro a todas las ventanas del 20-nov (Linux) | vigente (en la cadena) | sus auditados v2 son la base del recuento v4 (`recuento_contar.py` lee `linux_v2/M1b/Auditado`) |
| `filtrar_ataques_windows_v2.py` | Lo mismo para Windows | vigente (en la cadena) | ídem con `windows_v2/M1b/Auditado` |
| `resolver_dudosas_por_precedente.py` | Resuelve alertas dudosas del 20-nov copiando el veredicto de la v1 | vigente (en la cadena) | `_fases/cierre-wazuh/RESULTADO_CIERRE_WAZUH.md` (M1b se aplicó sobre `Auditado_precedente`) |
| `recortar_ataques_m1b.py` | Reclasifica las alertas con el catálogo de ruido M1b | vigente (en la cadena) | `Dataset/Ataques/Resultados/Wazuh/linux_v2/M1b/resumen_recorte.csv` (nació para la M1b antigua de Linux; se reutilizó en la v2) |
| `generar_bitacora_v2.py` | Bitácora (horas) de la campaña del 20-nov para la tabla T2 | vigente (en la cadena) | `recuento_contar.py` copia `*_v2/Bitacora` a la v4 |
| `recuento_preparar_ciego.py` | Copia el código de los ataques, sin comentarios, para los evaluadores a ciegas | vigente | `_fases/recuento-wazuh/plan.md` (paso 1) |
| `recuento_procedencia.py` | De dónde viene cada alerta (qué proceso la causó) | vigente | `_fases/recuento-wazuh/plan.md`; biblioteca de `recuento_*` y `c3_*` |
| `recuento_regla.py` | Regla única de pertenencia causal (pasos R1–R5) | vigente | `Soporte/Metrica/anexo_pertenencia_causal.md`; biblioteca de `recuento_*` y `c3_*` |
| `recuento_extraer.py` | Rastro de cada alerta y candidatos para los evaluadores | vigente | `_fases/recuento-wazuh/RESULTADO.md`; `_fases/repetir-windows/comprobadores/preparar_verificacion_v4.py` |
| `recuento_contar.py` | Aplica listas y juicios y escribe los auditados nuevos (v3/v4) | vigente | `_fases/repetir-windows/comprobadores/invariantes_v4.py`; `Dataset/Ataques/Resultados/Wazuh/linux_v4/` y `windows_v4/` |
| `recuento_informe.py` | Acuerdo entre evaluadores y calibración | vigente | `_fases/recuento-wazuh/RESULTADO.md` (tabla «Calibración») |
| `recuento_tablas.py` | Genera las tablas T2, T4 y T5 v4 con los programas de tabla de siempre | vigente | `Hojas/T2_ataques_v4.csv` y demás `Hojas/*_v4*.csv` (modos `v4` y `v4_alta`) |
| `recuento_comparacion.py` | Tabla Linux ↔ Windows del recuento | vigente | `Hojas/comparacion_linux_windows_v4.csv` (sufijo por la variable `TFG_RECUENTO_SUFIJO`) |
| `comparar_linux_windows_v2.py` | Comparación Linux ↔ Windows; hoy se usa como biblioteca | vigente (biblioteca) | lo importa `recuento_comparacion.py`; su tabla propia (`*_v2`) es antigua |
| `tabla1_clasificacion.py` | Tabla 1: técnicas de MITRE clasificadas | vigente | `Hojas/T1_clasificacion.csv` |
| `tabla2_ataques.py` | Tabla 2: ataques detectados | vigente | la ejecuta `recuento_tablas.py` → `Hojas/T2_ataques*_v4.csv` |
| `tabla3_legitimo.py` | Tabla 3: falsas alarmas en las 72 h | vigente | `Hojas/T3_legitimo.csv` y `Hojas/T3_legitimo_windows.csv` |
| `tabla4_rendimiento.py` | Tabla 4: métricas (TPR, FPR…) | vigente | la ejecuta `recuento_tablas.py` → `Hojas/T4_rendimiento*_v4.csv` |
| `tabla5_pruning.py` | Tabla 5: poda de reglas | vigente | la ejecuta `recuento_tablas.py` → `Hojas/T5_pruning*_v4.csv`, `T5_steps*_v4.csv` |
| `cruzar_doble_uso.py` | Reglas que saltan en ataques y en actividad normal (doble uso) | vigente | la ejecuta `recuento_tablas.py` → `Hojas/T5_doble_uso*_v4.csv` |
| `requisitos_leyenda.py` | Hojas «Requisitos» y «Leyenda» | vigente | `Hojas/requisitos_estudio.csv`, `Hojas/leyenda.csv` (en `Hojas/LEEME.md`); la hoja de cálculo final lleva su propia pestaña de requisitos (`exportar_hoja_final.py`) |
| `exportar_excel.py` | Exporta las tablas v1 de Wazuh a un `.xlsx` | histórico | tiene fijadas las tablas v1; lo sustituye `exportar_hoja_final.py` (no se tocó) |
| `sensibilidades_tpr.py` | Variantes del TPR (sin entrega, sin doble uso…) | histórico | `Hojas/T2_sensibilidades_comparadas.csv`, antigua según `Hojas/LEEME.md` |
| `comparar_t2_m1b.py` | Compara la T2 M1b con la M1a | histórico | `Dataset/Ataques/Resultados/Wazuh/linux/M1b/README.md` (`T2_M1b_vs_M1a.csv`, antigua) |
| `mapa_origen_detecciones_linux.py` | Revisión del 29-nov: qué provoca cada detección v2 en Linux | histórico | `_fases/velociraptor-windows/mapa.md` (cifras v2, «no usar» según `docs/datos.md`); sustituido por `recuento_procedencia.py` |
| `mapa_origen_detecciones_windows.py` | Lo mismo en Windows | histórico | ídem |

## Velociraptor

| Programa | Para qué | Estado | Evidencia |
|---|---|---|---|
| `extraer_ventana_velociraptor.py` | Lee lo que guarda el servidor de Velociraptor y recorta una ventana | vigente (biblioteca) | lo importan los orquestadores, `cosecha_vr.py` y `exportar_denominador_vr.py` |
| `inventario_artifacts_velociraptor.py` | Lista real de los sensores (*artifacts*) de Velociraptor para Linux | histórico | `Soporte/Laboratorio/velociraptor/MONTAJE_V0.md` (preparación del montaje, ya aprovechada) |
| `medir_volumen_velociraptor.py` | Mide filas y bytes de una recogida de Velociraptor | histórico | `Soporte/Laboratorio/velociraptor/MONTAJE_V0.md`; el volumen vigente lo mide `analisis_final.py --coste` |
| `orquestar_velociraptor_linux.py` | Piloto de ataques con Velociraptor en Linux; hoy biblioteca de los demás | vigente (biblioteca) | lo importan `orquestar_velociraptor_v1.py`, `orquestar_velociraptor_windows.py`, `legit_vr.py`, `legit_vr_windows.py` |
| `verificar_piloto_velociraptor.py` | Comprobación independiente del piloto | histórico | piloto (`_fases/INDICE.md`, `velociraptor-piloto-procesos` 🔧); datos en `Dataset/Ataques/Resultados/Velociraptor/linux_piloto/` |
| `probar_ojos_velociraptor.py` | Prueba sin ataques de cada sensor posible en Linux | vigente | `Dataset/Ataques/Resultados/Velociraptor/linux_ojos/SONDAS.md`; biblioteca de `legit_vr.py` y `orquestar_velociraptor_v1.py` |
| `orquestar_velociraptor_ojos.py` | Pasada de ataques con todos los sensores a la vez | vigente | `Dataset/Ataques/Resultados/Velociraptor/linux_ojos/RESULTADO_OJOS.md`; base de `orquestar_velociraptor_v1.py` |
| `analizar_ojos_velociraptor.py` | Compara qué ve cada sensor en esa pasada | vigente | `RESULTADO_OJOS.md`; lo importa `analizar_v1_velociraptor.py` |
| `verificar_ojos_velociraptor.py` | Comprobación independiente de la pasada de sensores | vigente | `Dataset/Ataques/Resultados/Velociraptor/linux_ojos/RESULTADO_OJOS.md` |
| `orquestar_velociraptor_v1.py` | Lanza los 55 ataques × 2 en Velociraptor Linux | vigente | `Dataset/Ataques/Resultados/Velociraptor/linux_v1/RESULTADO_V1.md` |
| `comprobar_tanda_v1.py` | Comprueba que no falta nada tras cada tanda | vigente | `RESULTADO_V1.md` |
| `verificar_v1_velociraptor.py` | Comprobación independiente de V1 | vigente | `RESULTADO_V1.md`; `_fases/velociraptor-v1/plan.md` |
| `analizar_v1_velociraptor.py` | Tabla caso × sensor de V1 | vigente | `RESULTADO_V1.md` |
| `orquestar_repeticion_velociraptor_linux.py` | Repite ATA049 en Velociraptor con el receptor correcto | vigente | `Dataset/Ataques/Resultados/Velociraptor/linux_v4/`; `_fases/repetir-windows/RESULTADO.md` |
| `construir_snapshot_legit_vr.py` | Crea la foto de la VM Linux para las 72 h con Velociraptor | vigente | `_fases/velociraptor-v1l/plan.md` |
| `legit_vr.py` | Vigilancia y puertas de la ventana de 72 h (Velociraptor Linux) | vigente | `Soporte/Laboratorio/legitimo_72h_vr/RUNBOOK_V1L.md` |
| `cosecha_vr.py` | Recoge y cierra la ventana de 72 h | vigente | `RUNBOOK_V1L.md` |
| `exportar_denominador_vr.py` | Cuenta los eventos de esas 72 h por sensor | vigente | `RUNBOOK_V1L.md`; `_fases/velociraptor-v1l/plan.md` |
| `sellar_vr.py` | Huellas de los ficheros de esa ventana | vigente | `RUNBOOK_V1L.md` |
| `verificar_validez_ventana_vr.py` | Criterios de validez de esas 72 h | vigente | `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/veredicto_validez.md` |
| `comprobar_v1l_extraer.py` | Comprobación de las 72 h, paso A1 (recontar EBPF con código nuevo) | vigente | `_fases/velociraptor-v1l-comprobacion/plan.md`; `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/comprobacion/RESULTADO_COMPROBACION.md` |
| `comprobar_v1l_acciones.py` | Pasos A2–A4 (acciones, programas, pérdidas) | vigente | ídem |
| `comprobar_v1l_escrituras.py` | Paso A3b (acciones que solo escriben) | vigente | `_fases/velociraptor-v1l-comprobacion/plan.md` (A3b); no lo cita por nombre |
| `prueba_subida_grande_vr.py` | Ensayo: subir un fichero de 300 MB | histórico | `Soporte/Laboratorio/legitimo_72h_vr/ensayo_E0_vr.md` (prueba (d), pasada) |
| `prueba_sigma_preparar.py` | Prueba provisional de reglas Sigma: prepara eventos | histórico | `Dataset/Ataques/Resultados/Velociraptor/linux_prueba_reglas_PROVISIONAL/LEEME_PROVISIONAL.md` (prohibido usar sus cifras; sustituida por C3). Ojo: su salida la usa `mapa_vr_linux_solo_arbol.py` |
| `prueba_sigma_ejecutar.py` | Ídem: aplica las reglas | histórico | ídem |
| `prueba_sigma_verificar.py` | Ídem: evaluador independiente | histórico | ídem (ampliado después en `c3_verificar.py`) |
| `prueba_sigma_resumir.py` | Ídem: resumen orientativo | histórico | ídem |
| `prueba_sigma_origen.py` | Ídem: quién provoca cada aviso | histórico | ídem |
| `prueba_sigma_arbol_ataque.py` | Ídem: avisos del propio ataque | histórico | ídem |
| `mapa_vr_linux_solo_arbol.py` | ¿Se ven los casos mirando solo los procesos del ataque? | **dudoso** | su resultado («54 de 54») sale de la revisión del 29-nov (`_fases/velociraptor-windows/mapa.md`) y usa datos de la prueba provisional |
| `probar_ojos_windows.py` | Sondas sin ataques para elegir los sensores en Windows | vigente | `_fases/velociraptor-windows/datos/w0_w1/sondas.json`; `_fases/velociraptor-windows/RESULTADO_W0_W1.md` (no lo cita por nombre) |
| `vr_windows_comun.py` | Piezas comunes de Velociraptor Windows (misma máquina, marcas, horas) | vigente (biblioteca) | lo importan `orquestar_velociraptor_windows.py`, `legit_vr_windows.py`, `visibilidad_comun.py` |
| `orquestar_velociraptor_windows.py` | Campaña de 108 ventanas de Velociraptor en Windows | vigente | `_fases/velociraptor-windows/RESULTADO.md`; `Dataset/Ataques/Resultados/Velociraptor/windows_v1/` |
| `legit_vr_windows.py` | Piezas de la ventana de 72 h de Velociraptor en Windows | vigente | `Soporte/Laboratorio/velociraptor/windows/legit/RUNBOOK.md`; `_fases/velociraptor-windows-legit/plan.md` |
| `verificar_validez_ventana_vr_windows.py` | Criterios de validez (V1–V10) de esa ventana | vigente | `_fases/velociraptor-windows-legit/plan.md` |

## Reglas externas (C3)

| Programa | Para qué | Estado | Evidencia |
|---|---|---|---|
| `c3_eventos.py` | Pasa lo guardado por cada HIDS a un mismo formato de evento | vigente | `_fases/reglas-externas/RESULTADO.md` |
| `c3_sigma.py` | Aplica reglas Sigma con el motor de Velociraptor | vigente | lo importan `c3_windows.py`, `c3_linux.py`, `c3_legitimo.py` |
| `c3_windows.py` | C3 en los ataques de Windows (Wazuh y Velociraptor) | vigente | `_fases/reglas-externas/RESULTADO.md` |
| `c3_linux.py` | C3 en los ataques de Linux | vigente | `_fases/reglas-externas/RESULTADO.md` |
| `c3_legitimo.py` | Mismas reglas sobre las 72 h normales | vigente | `_fases/reglas-externas/RESULTADO.md`; `docs/datos.md` |
| `c3_tablas.py` | Tablas de C3 | vigente | `_fases/reglas-externas/datos/` |
| `c3_verificar.py` | Comprueba el motor con un evaluador de Sigma escrito aparte | vigente | `_fases/reglas-externas/RESULTADO.md` («evaluador de Sigma escrito aparte»; no lo cita por nombre) |

## Análisis final

| Programa | Para qué | Estado | Evidencia |
|---|---|---|---|
| `analisis_final.py` | Tabla maestra, por táctica, por caso y volumen | vigente | `_fases/analisis-final/datos/tabla_maestra.csv`; `docs/datos.md` |
| `analisis_visibilidad_linux.py` | Huellas de los ataques vistas por cada HIDS en Linux | vigente | `_fases/analisis-final/plan.md` |
| `analisis_visibilidad_windows.py` | Lo mismo en Windows | vigente | `_fases/velociraptor-windows/comprobadores/resumen_visibilidad.py`; `_fases/analisis-final/comprobadores/resumen_visibilidad.py` |
| `visibilidad_comun.py` | Criterio común de visibilidad (biblioteca) | vigente | lo importan los dos `analisis_visibilidad_*.py` |
| `inventario_ataques.py` | Origen de cada ataque y cobertura P1 de Windows | vigente | `_fases/analisis-final/plan.md` |
| `graficas_analisis.py` | Gráficas para la memoria | vigente | `_fases/analisis-final/plan.md` (A7) |
| `exportar_hoja_final.py` | Hoja de cálculo final comparativa (`Estudio-Velociraptor/TFG_HIDS_Wazuh_vs_Velociraptor.xlsx`): exporta las tablas vigentes; necesita `openpyxl` | vigente | `_fases/analisis-final/plan.md` (A7) |
| `resumen_pdf.py` | Resumen visual del TFG (`docs/resumen-tfg.pdf`, 6 páginas, lenguaje llano): lee las cifras de las tablas y lo imprime con Edge | vigente | `docs/resumen-tfg.pdf` |
| `preparar_envio.py` | Carpeta para el tutor en el Escritorio (`envio`): el PDF, el Excel final, la Tabla 1 y las gráficas (parte `1_Resultados` de la entrega); necesita `openpyxl` | vigente | pedido del autor (10-dic) |
| `excel_global.py` | **Excel final** con la forma de la plantilla del profesor (`Estudio-Comparativo/`): 12 conjuntos de reglas, Linux y Windows, y la Tabla 1; se para si no reproduce las cifras validadas; necesita `openpyxl`, `pyyaml` y LibreOffice | vigente | `_fases/tablas-profesor/plan.md` |
| `c3_sin_dobles.py` | Quita los avisos repetidos en los ataques de las reglas externas (copia en `D:\TFG-VMs\c3_sin_dobles`; los casos detectados no cambian) | vigente | auditoría del 10-dic |
| `t4_reglas_externas.py` | Métricas (como T4) de las reglas externas: TPR, precisión, F1 y usabilidad | vigente | `_fases/analisis-final/datos/t4_reglas_externas.csv` |

## Utilidades comunes

| Programa | Para qué | Estado | Evidencia |
|---|---|---|---|
| `metrica_hids.py` | Fórmulas congeladas de la métrica (TPR, FPR…) | vigente | `Soporte/Metrica/metrica_hids.md`; lo importan los programas de tabla |
| `tabla_comun.py` | Lectura y escritura de CSV y huellas, siempre igual | vigente | lo importan los programas de tabla y de análisis de las 72 h |

## Dudosos

Los marcados **dudoso** en las tablas de arriba no entran en ningún resultado vigente. Decidir si se archivan queda para el nivel 2 de la limpieza (mover lo viejo), aplazado: no se mueve ni se borra nada sellado.
