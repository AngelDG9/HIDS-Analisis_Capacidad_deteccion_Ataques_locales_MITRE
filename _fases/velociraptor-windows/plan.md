---
nombre: Velociraptor Windows - montaje, ojos, 54 casos x 2 y 72 h, con la misma vara que Wazuh
fecha: 2026-12-02
estado: EJECUTADO (ver RESULTADO.md y ../velociraptor-windows-legit/plan.md). Decision y ejecucion delegadas en el ejecutor; se ejecuta por etapas con puerta, y cada etapa deja su RESULTADO.
depende_de: _fases/velociraptor-windows/mapa.md (apartados 6-7) - _fases/repetir-windows/RESULTADO.md - _fases/velociraptor-ojos/plan.md y _fases/velociraptor-v1/plan.md (el modelo de Linux)
---

# Plan: `velociraptor-windows`

## 1. Para qué
Medir a **Velociraptor 0.77.3 virgen** sobre la **misma máquina Windows, los mismos 54 ataques x 2 y el mismo lanzador** que Wazuh, **guardando todo el crudo**, y dejar una comparación **justa** con Wazuh (Windows) y con Linux.
Velociraptor virgen **no trae reglas de comportamiento**: mide si **queda huella** (visibilidad), no si **avisa**. Las reglas (C2/C3) son un bloque posterior y opcional.

## 2. Lo que ya se sabe y hay que respetar (comprobado leyendo programas y datos)
- La medida de Wazuh Windows está **completa** (54 casos ejecutados; `repetir-windows`). Mismo molde para la campaña: `orquestar_repeticion_windows.py` (copia de material por caso, control de validez, registros de receptores, «misma máquina»).
- **Casi nada del orquestador de Velociraptor Linux sirve tal cual**: marcas INI/FIN emitidas con `echo`/`logger`, detector solo de EBPF, recorte por campos EBPF, anclas de auditd, lanzador `systemd-run`, cliente `C.dbc4…` fijo. Se reutiliza el **esqueleto** (tabla de monitorización, marcas, recorte, huellas, `fase_post`) y se escribe una versión Windows **nueva**, sin tocar la de Linux.
- **La campaña de Linux de Velociraptor no tuvo control de validez durante la ejecución** (se evaluó después, a mano). Aquí se **construye** y la campaña **falla** si el guion se para o no logra su efecto.
- Trampa del mapa: `Windows.Sysinternals.SysmonLogForward` puede desinstalar y reinstalar Sysmon si no coincide la huella: **no se usa**.
- Relojes: el reloj del servidor de Wazuh no existe aquí; se usa el reloj del PC con un **límite de desfase** como puerta.
- PC de 16 GB: con servidor de Velociraptor + una sola VM (sin servidor de Wazuh) queda memoria suficiente; **no** encender dos VMs.

## 3. Decisiones (y por qué las otras no)
| # | Decisión | Por qué | Alternativas descartadas |
|---|---|---|---|
| D1 | Máquina: la foto `lab-listo-windows-ataques-gui` **sin Wazuh y con el cliente de Velociraptor**, como foto nueva `lab-listo-vr-windows`. No se toca ninguna foto existente | Único cambio respecto a Wazuh, como en Linux (`lab-listo-vr`) | Máquina nueva: cambia demasiado y no comparaba |
| D2 | **Ojo principal = los mismos registros de eventos que leía Wazuh** (Security, System, Application, Sysmon, PowerShell), **subidos tal cual (`.evtx`) al final de cada ventana**, con marcas INI/FIN dentro | Equivale a subir `audit.log` en Linux: los mismos datos que Wazuh, sin tocar la máquina | Parsear en continuo (menos fiel; pierde si el canal rota); `SysmonLogForward` (puede cambiar la máquina) |
| D3 | **Segundo ojo = sensores propios (ETW)** de Velociraptor: procesos, ficheros, red, registro, DNS | Equivale a EBPF: es el sensor «de fábrica» de Velociraptor; ve cosas que los registros no | Solo registros: perdería lo que hace distinto a Velociraptor |
| D4 | Qué ojos y artifacts concretos se **decide con datos** (etapa W1, criterios fijados abajo antes de ver resultados) | En Linux la pasada de ojos evitó fallos caros | Elegir a ojo |
| D5 | **Verdad común de visibilidad independiente de cualquier sistema:** dos evaluadores a ciegas escriben, desde el **código** de cada guion, las huellas que debe dejar (instrucción [`D_senales_de_visibilidad.md`](instrucciones/D_senales_de_visibilidad.md), fijada **antes** de aplicarla), para los **109 guiones** (Linux y Windows). Se mide con ellas si **Wazuh** (todo lo que recogió) y **Velociraptor** (sus ojos) **ven** cada huella | Las hojas `esperado` de Windows eran demasiado amplias y las de Linux hablan «auditd». Así Wazuh y Velociraptor se comparan **en lo mismo**, por plataforma, y es reproducible | Usar las alertas de Wazuh como verdad (circular); usar las hojas antiguas (no comparables) |
| D6 | Se mantienen **también** las dos lecturas del recuento de Wazuh: **programas de la técnica** (listas ya existentes) y **huella causal de las alertas contadas** | Continuidad y comparación con lo ya publicado | — |
| D7 | Campaña: **una ventana = un ataque x una repetición, desde una foto limpia**; mismo lanzador (tarea programada, nivel más alto, sesión interactiva), mismo material por caso, mismo orden, **falla si el guion se para** (`validez_ataques.py` con los criterios ya fijados) | Comparabilidad y lo aprendido en `repetir-windows` | Reutilizar el estado «OK» del orquestador (no vale: ya falló dos veces) |
| D8 | t0/t1 con el **reloj del PC** (y `t0=` del propio guion si lo escribe); marcas INI (≥90 s antes de t0) y FIN (≥ t1+125 s) obligatorias: si no llegan, la ventana **falla** | Mismo contrato que Linux | — |
| D9 | Cada ventana guarda: evidencias del guion, trozos de los registros de los receptores del host, `misma_maquina.txt`, recortes de los ojos y huellas; **crudo íntegro** del servidor al final con manifiesto | «Se guarda todo» | — |
| D10 | **72 h de actividad normal** de Velociraptor Windows: bloque aparte dentro de este plan (W6), misma receta que Wazuh y **guardando además el resultado de cada acción** del simulador | Mismo método; arreglar la limitación detectada | — |

## 4. Equivalencia con Wazuh Windows (definitiva)
| Punto | Igual / distinto |
|---|---|
| Ataques, repeticiones, material, orden, lanzador, foto limpia por ventana | **Igual** |
| Máquina | **Igual**, quitando el agente de Wazuh y poniendo el cliente de Velociraptor (**único cambio**; la actividad propia del cliente se declara) |
| Versión de Velociraptor | 0.77.3, la misma que en Linux |
| Registros de eventos y políticas (auditoría, PowerShell, Sysmon `055FEBC6…`) | **Igual** (se comprueba en cada ventana contra lo guardado de Wazuh) |
| Vigilancia de ficheros y de registro **propia de Wazuh (syscheck)** | **Distinto, declarado**: Velociraptor la cubre solo con ETW de ficheros/registro. Las huellas de ese tipo se miden **por separado** |
| Qué cuenta como visto | Por huella (D5), **sin mirar ninguna alerta**; ventana de tiempo = [inicio del guion, t1 + 2 s]; se excluyen la preparación, el lanzador y las marcas |
| Falsas alarmas | **No se miden** (Velociraptor virgen no avisa); solo tras añadir reglas (bloque futuro) |

## 5. Pasos y puertas (cada una se cumple antes de seguir; **nada se salta**)
| Etapa | Qué | Puerta |
|---|---|---|
| **W0** Montaje | Servidor de Velociraptor en marcha; en la VM Windows (desde la foto de ataques) **quitar Wazuh**, instalar el cliente como servicio y crear la foto `lab-listo-vr-windows` | Cliente inscrito; **sin** Wazuh (servicio, procesos, ficheros); Sysmon, política de auditoría, PowerShell, Defender y sin internet **iguales** que en las ventanas de Wazuh (`misma_maquina.txt` de `windows_v4`); reloj con desfase < 2 s; revertir a la foto y volver a conectar solo |
| **W1** Ojos | Sondas **sin ataques** y luego un piloto corto (ver criterios en §6): marca INI/FIN visible, subida de `.evtx` completa, sensores ETW, formato real de los ficheros del servidor | Los criterios del §6 |
| **W2** Verdad común | Dos evaluadores a ciegas: huellas de los 109 guiones; criterios de lectura de cada tipo de huella | Los dos CSV completos; discrepancias resueltas por el más exigente y listadas |
| **W3** Programas nuevos | Extractor de recortes y orquestador Windows de Velociraptor, con control de validez; pruebas sin máquinas | Pruebas en verde; ensayo de 1 ventana por tipo especial (receptor del host, reinicio ATA067, material externo, ATA087, DNS) |
| **W4** Campaña | 54 casos x 2 = 108 ventanas, por **tandas de ~20**, revisando cada tanda; reintento único por ventana, **registrado** | `indice` con 108 filas; ninguna sin explicar; cada ventana **válida** (o parcial declarada: ATA063, 091, 106) |
| **W5** Verificación | Comprobador independiente (código propio): huellas del crudo, marcas, recorte recomputado, determinismo entre repeticiones (listando diferencias), validez | 0 fallos o cada fallo anotado |
| **W6** 72 h | Misma receta de Wazuh Windows (504 acciones, registros ampliados al empezar) sobre `lab-listo-windows-legit-v2` convertida a Velociraptor; **resultado de cada acción guardado** | Ventana válida (criterios V1–V9 de Linux adaptados) |
| **W7** Resultado | Tablas y comparación: por huella, **Wazuh y Velociraptor, en Windows y en Linux**, y por técnica; tres lecturas siempre | Todo número sale de un programa reproducible; límites declarados |

## 6. Criterios de la etapa W1 (fijados **antes** de ver resultados)
**Imprescindibles para un ojo:** (i) entrega la marca INI y la marca FIN en todas las ventanas de prueba; (ii) trae las huellas de proceso de los casos de prueba; (iii) repetición 1 = repetición 2 en «visto / no visto»; (iv) cualquier cambio en la máquina está declarado y es reversible.
**Entre los que pasan, por este orden:** 1º mismos datos que Wazuh; 2º cobertura (procesos + ficheros + red + registro + texto de PowerShell); 3º de fábrica / sin código propio; 4º volumen y retraso.
**Casos de prueba (fijados ahora):** ATA070 (programa), ATA061 (todo en PowerShell, texto de guion), ATA069 (ficheros), ATA056 y ATA074 (red al receptor), ATA063 (registro y arranque), ATA087 (servicio local). Mismos testigos que en `repetir-windows` donde se puede.
**Opciones a probar:** E = `.evtx` subidos al final; F = lectura continua de canales (artifact propio, solo si E falla); ETW = `Windows.ETW.KernelProcess`, `KernelFile`, `KernelNetwork`, `Registry`, `DNS`; P = `Windows.Events.ProcessCreation`/`TrackProcesses` (solo para ver si añaden algo).

## 7. Cambios en la máquina y el servidor (declarados)
Foto nueva `lab-listo-vr-windows`; **no** se modifica ninguna foto existente ni ninguna VM. Servicio del cliente de Velociraptor + su configuración (sin claves en el repositorio). Quitar el agente de Wazuh. Artifacts propios, si hacen falta, versionados en `Soporte/Laboratorio/velociraptor/artifacts_propios/`. Contraseña de las VMs **solo** como variable de entorno del proceso.

## 8. Verificación fijada
1. Cada ventana contada tiene su prueba de validez y sus marcas. 2. Huellas de todo lo guardado, con segunda copia en `C:\TFG-copia\`. 3. Comprobador independiente (W5). 4. Determinismo entre repeticiones, **listando** lo que difiera. 5. Programas nuevos con pruebas; la batería completa (620+) sigue en verde. 6. Nada anterior modificado (foto de huellas antes/después). 7. Revisión humana de una muestra de huellas y de lecturas.

## 9. Riesgos
| Riesgo | Trato |
|---|---|
| Los `.evtx` rotan o se bloquean | Marcas dentro del fichero subido; lectura por acceso NTFS crudo; si falla, F |
| La marca por SSH no es visible en Windows | Probado en W1; si no, otra marca (p. ej. evento propio en Application) |
| El esquema de horas de ETW/`evtx` en el servidor es distinto del de Linux | Extractor nuevo, con pruebas y recuento de «sin hora» (nunca silencioso) |
| El cliente de Velociraptor ensucia los registros | Se declara y se excluye por proceso, igual que en Linux |
| El PC se queda sin memoria (ya pasó) | Una sola VM; vigilar; reanudar por ventana; el crudo de lo hecho no se pierde |
| La regla de huellas se escribe después de ver datos de Wazuh | Se declara; los evaluadores no ven resultados ni datos |
| Cruzar la medianoche UTC en una ventana | Se evita como en el orquestador de Wazuh |

## 10. Lo que NO es
No mide falsas alarmas ni añade reglas (C2/C3); no cambia Wazuh ni sus tablas; no reescribe ataques; no usa `SysmonLogForward`; no usa ninguna cifra de Wazuh como verdad.

## 11. Anexo (3-dic-2026): ATA067 (reinicio de la máquina) y la marca de INICIO
- **Qué pasó:** en la campaña, ATA067 (`shutdown /r`) falló 2 veces × 2 intentos: al final, la marca de INICIO no estaba en el sensor ETW de DNS. La marca FIN **sí** llegó a los 4 sensores. Causa (a comprobar con los datos): los sensores entregan por tandas de 2–5 min y lo que tenía el cliente en memoria al reiniciar se pierde. Es un **límite real de Velociraptor ante reinicios**, no un fallo del ataque.
- **Decisión (D11):** repetir ATA067 con la opción nueva `--tolerar-ini-por-reinicio Windows.ETW.DNS`: solo se acepta que falte la marca de INICIO en ese sensor si la marca FIN **sí** llegó a él, y queda escrito en `lanzamiento.json` (`marca_ini_tolerada_por_reinicio`). Resto de puertas intactas. Los intentos fallidos se conservan fuera del repositorio (`D:\TFG-VMs\vr-windows-campana\fallos\`). A declarar en la memoria.
