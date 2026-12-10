---
nombre: velociraptor-windows-legit — 72 h de actividad normal con Velociraptor en Windows
version: 1
fecha: 2026-12-03
estado: PLAN (preparación autorizada por el usuario el 3-dic «hasta justo antes de empezar la nueva ventana»; la ventana NO se arma sin avisarle)
depende_de: _fases/windows-legit/plan.md (ventana de Wazuh Windows que se replica, 17–20 nov) · _fases/velociraptor-v1l/plan.md (cómo se adaptó Linux) · _fases/velociraptor-windows/RESULTADO.md (ojos y sensores de Velociraptor en Windows)
---

# Velociraptor Windows: 72 h de actividad normal

## 1. Para qué
Grabar **72 h de actividad normal** en la víctima Windows con Velociraptor, **igual que se hizo con Wazuh** (17–20 nov), para medir después las falsas alarmas con las mismas reglas que se apliquen a los ataques. Velociraptor no trae reglas: este bloque **no da cifras de falsas alarmas**; deja el **crudo completo** y el **registro de cada acción con su resultado**.

## 2. Qué se replica de Wazuh Windows (comprobado en sus ficheros, no en documentos)
| Dimensión | Wazuh Windows (17–20 nov) | Velociraptor Windows | Estado |
|---|---|---|---|
| Máquina | foto `lab-listo-windows-legit-v2` | foto nueva **`lab-listo-vr-windows-legit`** = esa misma **sin Wazuh y con el cliente de Velociraptor** (mismo procedimiento que `lab-listo-vr-windows`) | IGUAL salvo el HIDS |
| Receta | `w1/w2/w3.json` (504 acciones: 163/178/163) y campaña de 22 marcas | **los mismos ficheros, byte a byte** (se comprueba su sha-256); el mapa de fechas se escribe en una carpeta **aparte** (no se tocan los sellados) | IGUAL |
| Ventana | 72 h; Wazuh Windows fue de **martes a viernes** (17→20 nov; el plan de entonces decía lun→jue) | **lun 7-dic 00:00Z → jue 10-dic 00:00Z** (decidido por el usuario el 4-dic; la propuesta inicial decía por error «mismos días de la semana») | DISTINTO declarado: lun–mié frente a mar–jue (la receta d1–d3 es la misma) |
| Registros de Windows | ampliados en `prep` (Security 512 MB, Sysmon 256 MB, PowerShell 128 MB) | **idéntico** (misma función) | IGUAL |
| Latido, keepalive, vigilancia | latido cada 5 min a `:9095`; vigilancia cada 30 min **sin entrar en la víctima** | idénticos; la vigilancia mira además el servidor de Velociraptor (en el PC) | IGUAL + extra |
| Pila del PC | GHOSTS API + PostgreSQL + «internet local» | la misma | IGUAL |
| Cosecha de la víctima | `cosecha_invitado.ps1` (5 `.evtx` completos, conteo por evento, logs del cliente, marcas de campaña, estado) | **el mismo script** (lo del agente Wazuh sale como aviso «no existe») | IGUAL |
| Lo que ve el HIDS | `archives` del manager | **dos ojos**: los `.evtx` subidos por Velociraptor y los sensores ETW (procesos, ficheros, red, DNS), los mismos de la campaña de ataques | INEVITABLE (otro HIDS) |
| Servidor | VM `wazuh-server` (2 VMs, ~1,6 GB libres) | servidor de Velociraptor **en el PC** (1 VM: más memoria libre) | INEVITABLE |
| Contraseña | hacía falta la del manager | **no hace falta ninguna** (clave SSH de la víctima) | MEJOR |
| Registro de acciones | solo agregado; 501 de 504 halladas después en lo grabado | **una fila por acción con su resultado** (salida que guarda GHOSTS, `errores.log` de la receta, registro web del PC) | MEJOR (pedido) |

## 3. Decisiones
| # | Decisión | Por qué |
|---|---|---|
| D1 | Foto `lab-listo-vr-windows-legit` desde `lab-listo-windows-legit-v2`: quitar Wazuh (desinstalador + carpeta residual con su clave antigua), instalar el cliente de Velociraptor 0.77.3 con la **misma configuración** que en la campaña. Comprobar antes/después: política de auditoría, configuración de Sysmon, Defender apagado, sesión `angel`, manifiesto del cliente GHOSTS (`4621046f…`), ningún resto de Wazuh, cliente inscrito y que vuelve solo tras arrancar | Es la máquina de la ventana de Wazuh salvo el HIDS |
| D2 | Sensores: **los de la campaña** (`Windows.ETW.KernelProcess`, `KernelFile`, `KernelNetwork`, `DNS` + `Generic.Client.Stats`); **sin** el de registro (excluido en la campaña) | Mismo ojo que en los ataques: lo que se mida en las 72 h se aplica a los ataques |
| D3 | Ojo principal al cerrar: subir los 5 `.evtx` por Velociraptor (como en la campaña) **y** copiarlos por SSH (como Wazuh). Las dos copias se comparan | «Guardar todo» y comprobar que coinciden |
| D4 | **Nada por SSH dentro de [t0, t1]**. Marca FIN después de t1 y esperar a que llegue a los 4 sensores antes de cerrar (la cola del cliente queda vacía) | Igual que Linux (D10) y que Wazuh (W-V4) |
| D5 | Programas del PC: **copias** de los de Wazuh con los cambios mínimos y **declarados** (`DIFF_*.txt`); los de Wazuh no se modifican | Igual que Linux |
| D6 | Si la ventana sale inválida, **se repite entera** | Igual que Wazuh |
| D7 | Resultado de cada acción: se exporta `history_timeline` completo (GHOSTS guarda la salida de las órdenes) + `errores.log` + `web_access.log`, y un programa clasifica cada acción (hecha y comprobada / hecha sin prueba / fallida). **Se aplica también a la ventana de Wazuh Windows**: su registro sigue en la base de datos (exportado el 3-dic a `D:\TFG-VMs\ghosts-bd-export-2026-12-03\`) | Cierra el pendiente «comprobar que las acciones funcionaron» |

## 4. Pasos y criterios de aceptación (fijados antes de ejecutar)
| Paso | Qué | Criterio |
|---|---|---|
| **L0** | PC: `D:` ≥ 60 GB, política de pausa de Windows Update, sin suspensión, tareas antiguas desactivadas, `git status` limpio | cada punto anotado |
| **L1** | Construir `lab-listo-vr-windows-legit` (D1) | 0 restos de Wazuh; cliente inscrito y vuelve tras arrancar; auditoría y Sysmon **idénticos** a `legit-v2`; manifiesto GHOSTS igual; **ninguna foto existente tocada** |
| **L2** | Programas `*_vr` (control del PC, despliegue, vigilancia, cosecha de Velociraptor, validez, resultado por acción) con pruebas | batería completa en verde; `DIFF_*` revisados; 0 cambios en los de Wazuh |
| **L3** | **Ensayo** (equivalente al WE0): `prep` + `arm` reales con una ventana corta (noche + primera hora de receta), vigilancia, cosecha, marca FIN, subida, verificación | 0 fallos; volumen por hora medido y proyectado a 72 h (disco del PC y de la víctima); acciones del ensayo con resultado |
| **L4** | **Aviso al usuario** con el estado y la hora de armado. **No se arma sin ese aviso.** Después: `prep` (t0−45 min) y `arm` (t0−20 min) el domingo 6-dic | puertas G-W1…G-W15 adaptadas en OK; huellas selladas antes de t0 |
| **L5** | 72 h sin tocar la víctima; vigilancia cada 30 min | V1–V10 |
| **L6** | Cosecha (t1+2 min) → marca FIN en los 4 sensores → subida de `.evtx` → copia íntegra del servidor → acciones → MANIFEST → 2 copias (D: y pendrive) → foto final | todo con sha-256 |
| **L7** | Verificación independiente y veredicto; `RESULTADO.md`; documentos | todo número sale de un programa |

## 5. Validez de la ventana (adaptación de W-V1…W-V10)
| # | Criterio |
|---|---|
| V1 Cobertura | hueco máximo entre sucesos de la víctima ≤ 10 min en **los `.evtx` subidos** y en el sensor ETW de red (el latido deja uno cada 5 min); primera fila ≤ t0+10 min, última ≥ t1−10 min |
| V1b/V2 Receta | primera acción de `d1` a 08:00±10 min; cada día ≥ 90 % de su receta; 0 acciones fuera de bloque |
| V3 Servidor y cliente | servidor vivo y cliente visto en todos los chequeos; si cae, se declara y se comprueba que no hubo pérdida |
| V4 0 contaminación | 0 sesiones SSH en [t0,t1]; 0 hijos de `vmtoolsd`; 0 `4624` desde `192.168.65.1` |
| V5 Aislamiento | sin ruta por defecto; solo la red del laboratorio |
| V6 Crudo | copiado antes de parar; MANIFEST con sha-256; 2 copias |
| V7 Sin cambios | sha-256 de Sysmon, configuración del cliente de Velociraptor, tabla de sensores, receta y campaña: iguales antes y después |
| V8 Estabilidad | PC sin reiniciar desde antes de t0; víctima sin reinicios |
| V9 Reloj | |Δ| ≤ 2 s en `prep` y en la cosecha |
| V10 Completitud | marca FIN en los 4 sensores; `.evtx` por Velociraptor = `.evtx` por SSH; pérdidas del cliente (si las anota) = 0 |
Válida con incidencia / inválida: las mismas reglas que Wazuh Windows (§5 de su plan).

## 6. Riesgos
| Riesgo | Trato |
|---|---|
| Volumen de ETW de ficheros (en la campaña, ~9 GB/día con 90 arranques) | el ensayo mide el volumen sin arranques; `D:` tiene > 500 GB |
| Efecto del observador (los sensores pesan) | se mide el uso de CPU/memoria en el ensayo y se declara |
| El servidor de Velociraptor cae | tarea del PC que lo relanza; el cliente guarda en su cola |
| El sistema de Claude Code para procesos largos por memoria | una sola VM; la vigilancia es una tarea del PC, no de esta sesión |
| PC reiniciado o suspendido | política de pausa de Windows Update y plan de energía (V8) |

## 7. Lo que NO es
No mide falsas alarmas (eso es C2/C3), no cambia la receta ni la métrica, no toca las fotos ni los programas de Wazuh.

## 8. Registro de ejecución
- **3-dic, L0:** PC con 553 GB libres en `D:`, pausa de Windows Update (política), sin suspensión, sin tareas antiguas, 12 GB de RAM libres.
- **3-dic, L1 hecho:** foto `lab-listo-vr-windows-legit` (hija de `lab-listo-windows-legit-v2`; ninguna otra tocada). Cliente `C.0a7873b8f7ffb83d`. Entre antes y después solo cambian el servicio de Wazuh (fuera), el de Velociraptor (dentro), la hora de la sesión y el disco libre; política de auditoría, Sysmon, receta GHOSTS (`4621046f…`), tamaños de registros, tareas y Defender **idénticos**. Evidencia: `Soporte/Laboratorio/velociraptor/windows/montaje_legit/evidencia_L1/`. (El primer intento se paró en la inscripción porque el servidor reescribe `first_seen_at`; se continuó desde ese punto.)
- **3-dic, L2 hecho:** copias declaradas (`VR:`) del control, despliegue y vigilancia de Wazuh; `legit_vr_windows.py`, `verificar_validez_ventana_vr_windows.py`, `resultado_acciones_windows.py`, `ventana_vr_windows.py` (cadena), tarea de rescate del servidor; pruebas en verde.
- **3-dic, mini-ensayo de 2 h (09:45–11:45Z) con el código real: VÁLIDO** (V1 hueco máx. 286 s en `.evtx` y 300 s en ETW de red; V3 4/4 chequeos sin alarma; V4 0 sesiones; V9 0,15 s; V10 marca FIN en los 4 sensores en 121 s y `.evtx` de Velociraptor = `.evtx` por SSH). 35 acciones: 33 comprobadas y 2 errores programados. Evidencia: `.../legit/evidencia/historico/ensayo-mini-2026-12-03/`.
- **3-dic, ensayo nocturno (23:00–09:00Z), preparación:** el 1.er intento falló (22:18Z, `exit 46`): el control comparaba la huella del invitado con el sello **de Wazuh**, que lleva sus fechas en `recetas\bloques_windows.env` y `recetas\calendario_windows.json`; Velociraptor despliega las suyas (`legit\recetas`, copiadas a las 09:36Z, **después** de preparar el mini-ensayo, que por eso pasó con el paquete antiguo). Comprobado: el sello de Wazuh con solo esas dos entradas cambiadas da **exactamente** la huella del invitado (`963e3cf8…`); las otras 293 entradas, iguales. Arreglo en `windows_legit_host_control_vr.ps1` (`Test-ManifiestoEsperado`: lo esperado = sello de Wazuh + esas dos huellas del host). 2.º intento (22:22Z): **manifiesto OK, prep rc=0**. El aviso `svc_WazuhSvc AUSENTE` del chequeo es lo esperado (Wazuh fuera) y no bloquea.
- **4-dic, ensayo nocturno de 10 h (23:00–09:00Z): VÁLIDO, V1–V10 PASS** (V1 hueco máx. 300 s en `.evtx` y 303 s en ETW de red; V3 20/20 chequeos sin alarma; V4 0 sesiones y 0 hijos de `vmtoolsd`; V7 sin diferencias antes/después; V8 0 reinicios; V9 0,14 s; V10 marca FIN en 4/4 sensores y `.evtx` de Velociraptor = `.evtx` por SSH). 29 acciones en la ventana: 27 comprobadas y 2 errores programados. Cierre automático en 10 min (cosecha, crudo, verificación, acciones, limpieza). Evidencia: `.../legit/evidencia/historico/ensayo-nocturno-2026-12-03/` (incluye el registro de la cadena); crudo en `D:\TFG-VMs\legitimo-vr-windows-2026-12-03\`. **Listo para la ventana real** (pendiente del acuerdo del usuario).
- **Hallazgos del ensayo (corregidos):** (1) en Windows el SSH del PC deja `4624` de tipo 3 **sin IP** y con proceso `sshd.exe`: el criterio heredado «0 `4624` desde 192.168.65.1» **estaba ciego**; ahora se cuentan las sesiones de `sshd.exe` (comprobado: 0 dentro y 254 si se incluye la hora del armado). **En la ventana de Wazuh Windows (17–20 nov) tampoco hubo ninguna** (solo en `prep`, `arm` y cosecha): su validez se mantiene. (2) La cadena no debe capturar la salida de `prep` por tubería (los servicios que arranca la heredan y no vuelve): escribe directamente en el registro. (3) V3 perdía la primera línea por la marca BOM. (4) GHOSTS escapa `%` como `%%` en la orden real (Sysmon): el clasificador lo deshace.
- **6-dic 18:32Z, ventana real ARMADA** (aviso del usuario el domingo): PC arrancado a las 18:27Z, `D:` con 542 GB libres, suspensión desactivada, `NoAutoUpdate=1`, ninguna VM encendida, `git` limpio, tabla de monitorización `RESULT=PASS`. Servidor de Velociraptor en marcha (8000/8001/8889) y tarea de rescate `TFG-LegitVRW-Servidor` registrada (desde 23:00Z, cada 30 min, 74 h). Cadena lanzada desacoplada (`ventana_vr_windows.py --t0 2026-12-07T00:00:00Z --t1 2026-12-10T00:00:00Z`, sin `--ensayo`; registro `D:\TFG-VMs\lab-logs\ventana_vr_windows_2026-12-07.txt`). Notas: `C:` tiene solo 9,6 GB libres (la ventana escribe en `D:`); el PC trae un arranque automático de `ghosts.exe` en el anfitrión (el cliente GHOSTS de `material-ghosts`), ajeno a la VM.
- **7–10 dic, VENTANA REAL de 72 h (00:00Z → 00:00Z): VÁLIDA, V1–V10 PASS.** Preparación 23:18Z (`rc=0`), armado 23:41Z (`rc=0`); vigilancia 144/144 chequeos sin fallos ni alarmas; cosecha y cierre automáticos (00:02–00:10Z), foto `post-vr-windows-legit-2026-12-07`, VM apagada. V1 hueco máx. 300 s en `.evtx` y 303 s en ETW de red; V4 0 sesiones; V8 0 reinicios; V9 1,06 s máx.; V10 marca FIN en 4/4 sensores y `.evtx` de Velociraptor = `.evtx` por SSH. **Acciones: 502 de 504 de la receta** (162 + 178 + 162; faltan 1 el día 1 y 1 el día 3, igual que en Wazuh Windows, ver arriba): 441 comprobadas, 60 errores programados y 1 sin prueba del efecto. Datos: `datos/resultado_acciones_vr_windows_2026-12-07*`. Evidencia: `.../legit/evidencia/historico/ventana-real-2026-12-07/`; crudo: `D:\TFG-VMs\legitimo-vr-windows-2026-12-07\` (7,5 GB).
  - **El primer veredicto de la cadena fue INVÁLIDA solo por V6:** la cadena no recibe `--copia2` y la V6 de una ventana real exige la segunda copia (0 ficheros que no cuadran con el MANIFEST). Hecha la copia y repetida la verificación con `--copia2`: **VÁLIDA** (`veredicto_validez_con_copia2.md`; el primero se conserva como `veredicto_validez.md`).
  - **Auditoría de la recogida (independiente de la verificación, 10-dic):** MANIFEST de `crudo_vr` (281 ficheros), de `cosecha` (67) y del invitado (65): 0 faltan y 0 distintos (huellas recalculadas). Sensores con eventos en las 72 horas, ninguna hora vacía: ETW de procesos (mín. 1649/h), ficheros (41 771/h), red (11/h) y DNS (16/h); Sysmon (mín. 28/h), Security (35/h) y PowerShell (48/h); `.evtx` de Sysmon y Security idénticos por SSH y por Velociraptor. Latidos 864 en la ventana (hueco máx. 300 s). Lo que el servidor recibió después de copiar el crudo (00:04–00:10Z, unas 4300 líneas de ETW) es **posterior** a t1: ningún evento de la ventana quedó fuera (prefijos idénticos byte a byte). Informe: `auditoria_recogida.txt`.
  - **Tres cosas que declarar:** (1) el crudo trae también ficheros de días anteriores (3, 4 y 6 de dic) y posteriores (10 de dic) porque comparte el almacén del servidor: hay que filtrar por fechas al analizar (comprobarlo en las órdenes de `analisis-final` §5); (2) `legit_vr_windows.py` solo copia `monitoring`, `monitoring_logs` y `collections` del cliente: las tablas auxiliares (`artifacts/`, `flow_index.json`, `client_info`) se copiaron aparte a `complemento_servidor\` (25 ficheros, 7 KB, con MANIFEST; sin `key.db` ni configuración); (3) el conteo de Sysmon del invitado (`conteo_por_evento.csv`) falló con un error de descripción de mensaje de Windows y no tiene filas de Sysmon (en el ensayo sí); no afecta a los datos, porque el `.evtx` está completo y es idéntico al de Velociraptor.
  - **Segunda copia (pendrive FAT32, 4,9 GB libres):** el crudo (8,08 GB) **no cabía**, así que se guardó con los ficheros grandes comprimidos (`.gz`; 324 MB). Cada fichero se verificó descomprimiendo y comparando el sha-256 con el original, y se repitió después releyendo desde el pendrive: 384 de 384 bien. Para usarlo, descomprimir. Informe: `verificacion_copia_pendrive.tsv`.
- **Resultado por acción de las cuatro ventanas de 72 h** (`resultado_acciones_windows.py` / `resultado_acciones_linux.py`; misma regla: la orden aparece como proceso en Sysmon o en auditd en ±120 s y, si es web, el servicio del PC la anota o curl devolvió 2xx):
  | Ventana | Registradas por GHOSTS | Comprobadas | Fallos programados | Sin prueba del efecto |
|---|---:|---:|---:|---:|
  | Wazuh Linux (2–5 nov) | 504 | 442 | 60 | 2 |
| Wazuh Windows (17–20 nov) | **502** de 504 | 441 | 60 | 1 |
| Velociraptor Linux (25–28 nov) | 504 | 442 | 60 | 2 |
| Velociraptor Windows (7–10 dic) | **502** de 504 | 441 | 60 | 1 |
  Ninguna acción registrada quedó sin ejecutar. «Sin prueba»: una conexión que la campaña hace fallar a propósito (puerto 8081 cerrado; se anota en su `fallo_rc.txt`, no en `errores.log`) y, en Linux, la consulta WebDAV `PROPFIND` (el receptor no la anota y GHOSTS no guarda la salida en Linux). En Wazuh Windows, 2 acciones de la receta (1 el día 1 y 1 el día 3) **no llegaron a lanzarse**: son la última del tramo 10:20–13:00 (sus esperas suman 159 de 160 min y en Windows las órdenes tardan más; GHOSTS cierra el tramo antes). Pasó igual en la ventana de Velociraptor Windows (misma receta). Las 502 lanzadas están también en los `archives` de Wazuh (la «tercera» del mapa del 29-nov era un fallo de aquella búsqueda). Datos: `datos/resultado_acciones_*.csv`. El registro completo de GHOSTS (todas las ventanas) se exportó el 3-dic a `D:\TFG-VMs\ghosts-bd-export-2026-12-03\` (sha-256 de `history_timeline.csv.gz`: `7dd3be5c…`).
