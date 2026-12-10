# Validez de la ventana de Velociraptor Windows 2026-12-07T00:00:00Z -> 2026-12-10T00:00:00Z

| Criterio | Estado | Detalle |
|---|---|---|
| V1 | PASS | hueco max .evtx (Sysmon+Security)=300 s (9119 sucesos); hueco max ETW red=303 s (1096 filas); limite 600 s |
| V2 | PASS | acciones por dia {'2026-12-07': 162, '2026-12-08': 178, '2026-12-09': 162} (receta {1: 163, 2: 178, 3: 163}; >=90 %); fuera de bloque=0 |
| V3 | PASS | chequeos sin alarma=144 con alarma=0 (esperados ~144) |
| V4 | PASS | sesiones 4624 por SSH (sshd.exe) o desde 192.168.65.1=0; hijos de vmtoolsd en 864 latidos=0 |
| V5 | PASS | latidos con ruta por defecto=0 de 864 |
| V6 | PASS | ficheros que no cuadran con MANIFEST=0; copia 2 en E:\TFG-copia-externa\legitimo-vr-windows-2026-12-07: True |
| V7 | PASS | diferencias antes/despues: ninguna |
| V8 | PASS | reinicios victima (6005/6006/6008/1074 en reinicios.txt)=0; PC arrancado 2026-12-06T18:27:19Z; Kernel-Power 41/42/107 en ventana=0 |
| V9 | PASS | delta en la cosecha=0.14 s; max |delta| de los latidos=1.057 s |
| V10 | PASS | marca FIN en 4/4 sensores; comparacion .evtx VR vs SSH: identicos en la ventana |

**Veredicto: VALIDA**
