# Velociraptor Windows — resultado parcial de W0 (montaje) y W1 (ojos), 2-dic-2026

Plan: [`plan.md`](plan.md). Estado: **W0 hecho. W1 hecho** (sondas, diseño de marcas y piloto de 7 casos × 2 con la campaña real). Todo lo de abajo sale de datos guardados en [`datos/w0_w1/`](datos/w0_w1/); el crudo de las sondas está fuera del repositorio (`D:\TFG-VMs\vr-windows\`).

## W0 · Montaje — ✅
| Puerta del plan | Resultado |
|---|---|
| Cliente inscrito en el servidor | Sí: `C.e606222c2d842462` (Windows 10, versión 0.77.3) |
| Sin Wazuh (servicio, procesos, ficheros, paquete) | Sí. El desinstalador dejó una carpeta con una clave antigua del agente y copias de configuración (inertes): **se borró** |
| Sysmon, política de auditoría, Defender, sin internet **iguales** que en las ventanas de Wazuh | Sí (`misma_maquina_w0.txt`: política idéntica a la de `windows_v4`, configuración de Sysmon `055FEBC6…`) |
| Reloj de la víctima frente al del PC | **0,08 s** (límite 2 s) |
| Revertir a la foto y que el cliente vuelva solo | Sí, en **48 s** (comprobado exigiendo una conexión *posterior* al arranque; mi primera comprobación contaba una conexión anterior y la rehice) |
| Foto nueva | `lab-listo-vr-windows` (la víctima, apagada). **No se tocó ninguna foto ni VM existente** |
Procedimiento reproducible: [`Soporte/Laboratorio/velociraptor/windows/montaje/`](../../Soporte/Laboratorio/velociraptor/windows/montaje/).

## W1 · Ojos — hallazgos de las sondas (sin ataques)
1. **Ojo principal viable.** Subir los `.evtx` con `Generic.Collectors.File` (acceso NTFS) funciona: **5 ficheros, 39 MB, 6 s**, completos (cabecera `ElfFile`), y dentro están las acciones de la sonda (inicio de proceso con su orden en Security y Sysmon; el texto de PowerShell en su canal). Son los mismos registros que leía Wazuh.
2. **Segundo ojo (ETW).** Funcionan `KernelProcess`, `KernelFile`, `KernelNetwork` y `DNS`. `KernelNetwork` **solo registra conexiones establecidas** (las rechazadas no salen). `Windows.Events.ProcessCreation` deja la línea de comandos vacía y `TrackProcesses` no entrega filas: **descartados**.
3. **El sensor de registro (ETW) se excluye de la campaña:** 3,4 GB en 1,5 horas (333 filas/s), la documentación de Velociraptor lo llama «experimental» y el registro ya queda en Sysmon 12/13/14 dentro de los `.evtx`. Decidido por el criterio de volumen del plan (§6) tras ver que además hizo que el recorte leyera ficheros de varios GB.
4. **Entrega por tandas.** Velociraptor entrega al servidor **cada 2–5 min**, y cada sensor a su ritmo. Consecuencia: la ventana solo puede cortarse cuando se ha visto una marca de FIN entregada por cada sensor.
5. **Límite real de Velociraptor (a declarar en la memoria):** el sensor de procesos **ve el inicio de proceso pero muchas veces sin nombre ni línea de comandos** (el rastreador de procesos no llega a rellenarlos). En 16 marcas emitidas tras arrancar la máquina, el texto de la marca salió en el sensor de procesos **1 de 16 veces**; DNS y red las vieron **16 de 16**. Por eso el texto exacto de las marcas se exige en los `.evtx` (completos), y para los sensores de procesos/ficheros se comprueba que **entregan filas con hora de evento** justo después de la marca.
6. **Marcas:** INICIO emitida dos veces con t0 ≥ 90 s después (se comprueba al final que llegó; su hora de evento demuestra que los sensores estaban vivos antes del ataque); FIN a ≥ t1 + 125 s, esperando a que llegue a todos. Cada una deja huella en proceso, ficheros, DNS y red.

## Lo que falta de W1 y por qué se paró
- **Piloto con ataques** (7 casos × 2) y decisión final de ojos con los criterios del §6 del plan. Hace falta una ventana de ensayo completa del orquestador (`orquestar_velociraptor_windows.py`, con pruebas en verde); **las últimas tres ventanas de ensayo no llegaron a cerrarse**: dos por fallos míos de diseño de marcas (corregidos y probados) y la última porque el sistema paró el proceso por falta de memoria (recorte que leía ficheros de GB; corregido: ahora lee solo los bytes de cada ventana).
- Tiempo estimado de la campaña completa: **~15 min por ventana (108 ventanas ≈ 27 h)**, casi todo espera de entrega de datos.

## Piloto (7 casos × 2: ATA056, 061, 063, 069, 070, 074, 087) — ✅ cumple los criterios del §6 del plan
- **Marcas INICIO/FIN:** vistas en todos los sensores y dentro de los `.evtx` en las 14 ventanas (una necesitó reintento automático por el retraso de escritura del registro de Windows; ahora el programa espera y repite).
- **Determinismo:** 207 huellas comparadas entre repetición 1 y 2: **0 diferencias** en las tres fuentes.
- **Validez:** 14 de 14 ejecutadas. **Parciales declarados:** ATA063 (2 de sus 3 acciones, igual que en Wazuh) y ATA087 (la ráfaga satura 191 de 200 conexiones pero la última sonda entra: `servicio_responde=True`; en Wazuh salió `False`; es un posible **efecto del observador**: los sensores pesados alteran el tiempo del ataque).
- **Qué ve cada ojo** (huellas de los dos evaluadores, repetición 1; detalle en `datos/piloto/`):

| Tipo de huella | Wazuh (todo lo que recogió) | Velociraptor `.evtx` | Velociraptor ETW |
|---|---:|---:|---:|
| Ficheros | 19/19 | **0/19** | 19/19 |
| Línea de comandos | 12/14 | 12/14 | **0/14** |
| Proceso | 10/10 | 10/10 | 10/10 |
| Red | 2/6 | 2/6 | **6/6** |
| Registro | 0/2 | 0/2 | 0/2 (sensor excluido) |
| Texto de PowerShell | 18/18 | 18/18 | 0/18 |

- Lectura: **cada ojo tiene su fuerte**. Ficheros: Wazuh por su vigilancia propia y Velociraptor solo por ETW. Red: el ETW de Velociraptor ve mucho más que Wazuh. Líneas de comandos y texto de PowerShell: solo los registros de Windows (Wazuh y `.evtx`). Procesos: los tres.
- **Límite de Velociraptor ETW (a declarar):** ve que arranca un proceso pero a menudo **sin su línea de comandos** (ej.: `robocopy` de ATA070 aparece, sin sus argumentos).
- Decisión: **los ojos del plan (D2 `.evtx` + D3 ETW de procesos, ficheros, red y DNS) se confirman**. El sensor de registro ETW sigue excluido (límite declarado: las huellas de registro no las ve ningún ojo).
