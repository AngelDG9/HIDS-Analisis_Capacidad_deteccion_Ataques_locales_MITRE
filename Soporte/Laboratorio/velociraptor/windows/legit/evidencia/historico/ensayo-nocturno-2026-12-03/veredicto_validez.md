# Validez de la ventana de Velociraptor Windows 2026-12-03T23:00:00Z -> 2026-12-04T09:00:00Z (ENSAYO)

| Criterio | Estado | Detalle |
|---|---|---|
| V1 | PASS | hueco max .evtx (Sysmon+Security)=300 s (1095 sucesos); hueco max ETW red=303 s (147 filas); limite 600 s |
| V2 | NA | ensayo: 29 acciones en [t0,t1] por dia {'2026-12-04': 29}; fuera de bloque=0 |
| V3 | PASS | chequeos sin alarma=20 con alarma=0 (esperados ~20) |
| V4 | PASS | sesiones 4624 por SSH (sshd.exe) o desde 192.168.65.1=0; hijos de vmtoolsd en 120 latidos=0 |
| V5 | PASS | latidos con ruta por defecto=0 de 120 |
| V6 | PASS | ficheros que no cuadran con MANIFEST=0; sin copia 2 indicada |
| V7 | PASS | diferencias antes/despues: ninguna |
| V8 | PASS | reinicios victima (6005/6006/6008/1074 en reinicios.txt)=0; PC arrancado 2026-12-03T09:02:29Z; Kernel-Power 41/42/107 en ventana=0 |
| V9 | PASS | delta en la cosecha=0.14 s; max |delta| de los latidos=0.986 s |
| V10 | PASS | marca FIN en 4/4 sensores; comparacion .evtx VR vs SSH: identicos en la ventana |

**Veredicto: VALIDA**
