---
nombre: Velociraptor Linux - comprobacion de V1-L y prueba PROVISIONAL de reglas
fecha: 2026-11-29
estado: EJECUTADO y VERIFICADO (2026-11-29; verificacion propia, sin revisor independiente) - ver RESULTADO_COMPROBACION.md y linux_prueba_reglas_PROVISIONAL/LEEME_PROVISIONAL.md
depende_de: _fases/velociraptor-v1l/plan.md (V1-L) - Dataset/Ataques/Resultados/Velociraptor/linux_v1/RESULTADO_V1.md
---

# Plan - Comprobación de V1-L (Linux) y prueba provisional de reglas · 2026-11-29

Sin máquinas virtuales. Solo se LEE el crudo; nada de lo guardado se modifica. No se parte de la documentación: todo sale del crudo.

## Parte A · ¿Lo que simulamos está de verdad en lo capturado?
| Paso | Qué se hace | Qué esperamos |
|---|---|---|
| A1 | Releer las filas EBPF de `[t0,t1]` con código nuevo y recontar | Mismo total que el exportador |
| A2 | Emparejar las 504 acciones: un `bash -c` con el comando EXACTO, lanzado por el simulador, cerca de su hora, sin reutilizar eventos | 504/504 en EBPF y en auditd; todo fallo se explica |
| A3 | Efecto: para cada acción, los programas que lanza su shell, vistos en una fuente y en la otra | Coinciden; las diferencias se explican |
| A4 | Pérdidas en las 72 h: cada `execve` correcto de auditd frente a las ejecuciones de EBPF (mismo proceso, mismo programa, misma hora), y al revés | Se mide (no se fija umbral a posteriori); si falta >1 %, se investiga antes de ir a Windows |

## Parte B · Prueba de reglas (PROVISIONAL, NO VÁLIDA como resultado)
Objetivo: ver que la cadena **dato guardado -> regla -> aviso** funciona y qué campos faltan (importa para Windows).
- Reglas: **todas** las de SigmaHQ para Linux de creación de procesos, de un commit fijado. No se eligen a mano (así no se escogen las que "aciertan").
- Motor: el `sigma()` **del propio Velociraptor 0.77.3**, sin servidor, sobre el crudo guardado.
- Campos: EBPF -> nombres que usan las reglas (`Image`, `CommandLine`, `User`, `CurrentDirectory`; `ParentImage`/`ParentCommandLine` reconstruidos siguiendo el árbol de procesos). Se mide cuántos eventos quedan sin padre.
- Datos: las 110 ventanas de ataque V1 y las 72 h legítimas.
- Salida: reglas cargadas/rechazadas, avisos por ventana y en legítimo. **Prohibido** presentarlo como TPR/FPR; no se ajusta ninguna regla; no se elige C2/C3.
- No incluye Wazuh (su motor ya está probado; aplicarle reglas nuevas necesita su máquina) ni reglas sobre auditd.

## Parte C · Verificación
1. Controles: una regla propia que DEBE disparar (comando conocido) y otra que NO debe disparar nunca.
2. Cada aviso del motor se vuelve a evaluar con un evaluador independiente escrito aparte; y al revés para las reglas que dispararon (que no falten avisos).
3. A2 se comprueba por dos fuentes independientes (EBPF y auditd) y con una muestra mirada línea a línea.
4. Control negativo de A2: un comando inventado y las acciones desplazadas de hora NO deben emparejar.

## Salidas
Scripts en `_artefactos/scripts/`; intermedios grandes en `D:\TFG-VMs\analisis-v1l-comprobacion\`; resultado y tablas pequeñas en `Dataset/Legitimo/linux/velociraptor_v1l/` (o donde ya viva V1-L), con commit.

## Registro de ejecución (2026-11-29)
Hecho: A1-A4, B, C. Resultados en `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/comprobacion/` y `Dataset/Ataques/Resultados/Velociraptor/linux_prueba_reglas_PROVISIONAL/`.
**Cambios sobre el plan (decididos al ver los datos, se declaran):**
- A3b (escrituras de las acciones sin programas) y control de A4 con margen de 10 s: añadidos.
- El padre se reconstruye además con `sched_process_exit` y con las ejecuciones previas a t0.
- Recuento por **árbol del ataque**: añadido tras ver que la ventana entera incluye el ruido del lanzador por SSH.
- PyYAML 6.0.2 instalado en un entorno aislado (`D:\TFG-VMs\material-sigma\venv`) para el evaluador independiente.

## Fallos de método de este bloque (añadido después de ejecutar, 2026-11-29)
- La cabecera de este fichero se añadió después. El texto de las partes A, B y C y de «Salidas» no se ha tocado.
- **El plan no se subió a git antes de ejecutar** (va en el mismo commit que los resultados, `5781723`), así que git **no demuestra** que los criterios se fijaran antes de ver datos. En bloques anteriores sí se subía antes.
- No se presentó para aprobación (ni el nombre del bloque) antes de ejecutar, ni se mencionó en el resumen final.
- Faltan apartados habituales (riesgos, «lo que NO es»); no se escriben ahora para no aparentar que existían.
- «Salidas» preveía `Dataset/Legitimo/linux/velociraptor_v1l/`; la comprobación quedó en `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/comprobacion/` (junto a la ventana) y la prueba en `Dataset/Ataques/Resultados/Velociraptor/linux_prueba_reglas_PROVISIONAL/`.
- La verificación la hizo el mismo autor (evaluador escrito aparte, dos fuentes, controles); **no** hubo revisor independiente.
