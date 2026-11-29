# Comprobación de la ventana V1-L (Velociraptor, Linux) · 2026-11-29

Plan: `_fases/velociraptor-v1l-comprobacion/plan.md`. Todo sale del crudo (solo lectura), sin máquinas virtuales.

## Resultado: lo simulado está en lo capturado
| Paso | Comprobación | Resultado |
|---|---|---|
| A1 | Recuento EBPF de `[t0,t1]` con código nuevo | **10 657 709** (igual que el exportador) · 0 líneas ilegibles · 0 duplicadas |
| A2 | 504 acciones -> `bash -c <comando exacto>` lanzado por el simulador | **504/504 en EBPF y 504/504 en auditd**; 0 `bash -c` del simulador sin acción en el libro |
| A2 | Control negativo | comando alterado: 0 · hora +67 min: 1 (la receta repite ese mismo comando a esa hora) |
| A3 | Programas lanzados por cada acción, EBPF frente a auditd | **mismo árbol en 504/504** (678 programas en cada fuente) |
| A3b | 52 acciones sin programas (solo escribe el shell) | **52/52** con la apertura de escritura de su fichero en EBPF |
| A4 | `execve` de auditd que faltan en EBPF | **56 de 218 375 (0,026 %)**, también con margen de 10 s. Casi todos hijos de subshells; ninguno cambia el árbol de una acción |
| A4 | ejecuciones de EBPF que faltan en auditd | **2 de 218 321**: `apport` (ver abajo) |

## Hallazgos
1. **El simulador (GHOSTS) se cierra con señal 6 en cada rotación de jornada** (07:45 del 26 y del 27): `apport -p<pid del cliente> -s6`. La rotación terminó `ok` y las acciones están completas. Es ruido del laboratorio; se declara.
2. Esos 2 `apport` solo están en EBPF.
3. auditd, **según sus reglas** (`tfg.rules`: execve, creat/truncate/rename/unlink y vigilancia de `/etc` y `lab-legit`), no registra escrituras normales en otras rutas; esas 52 escrituras se han comprobado solo en EBPF (no se han buscado en auditd).

## Límites
Las pérdidas solo se pueden medir en **ejecuciones** (es lo único que registran las dos fuentes); de aperturas de fichero y red no hay segunda fuente. Medido en 72 h de actividad legítima: en las ráfagas de los ataques se vieron pérdidas antes (V1), no re-medidas aquí.
