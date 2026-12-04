---
nombre: orden-final — ordenar la documentación para la memoria y para quien siga esta línea
version: 2
fecha: 2026-12-04
estado: HECHO 4-dic (aprobado y ampliado por el usuario a todo el repositorio, «con cuidado»)
---

# Orden final de la documentación

## 1. Por qué y con qué límite
El repositorio tiene unos 12 700 ficheros (241 `.md` en `Dataset/`, 255 en `Soporte/`, 124 en `_fases/`, 128 programas). Casi todo está en carpetas **protegidas** (`Dataset/`, `Soporte/`, `Bitacora/`, `Hojas/`, `_fases/` antiguos): muchos ficheros están sellados con huellas y los resultados se reproducen con programas que los citan por su ruta. Por eso **no se borra ni se mueve nada**: el orden se consigue con **índices nuevos** y corrigiendo lo desfasado **fuera** de las carpetas protegidas. (Medido el 4-dic: 49 de los 128 programas no los cita ningún documento vigente, pero varios generaron resultados que siguen valiendo, como `recuento_tablas.py` con las tablas v4; moverlos rompería su reproducción.)

## 2. Qué se hace
| # | Pieza | Qué | Dónde (todo fichero nuevo o fuera de lo protegido) |
|---|---|---|---|
| O1 | **Índice de programas** | los 128 programas agrupados por para qué sirven (laboratorio y ataques, recuento de Wazuh, Velociraptor, reglas externas, análisis final, utilidades), una línea cada uno, y si es **vigente** (regenera un resultado que vale: cuál) o **histórico** (qué hizo y por qué ya no se usa) | `_artefactos/scripts/LEEME.md` (nuevo) |
| O2 | **Mapa de `Dataset/`** | qué carpeta de resultados vale (Wazuh `linux_v2`/`windows_v4`, Velociraptor `linux_v1`/`windows_v1`, actividad normal) y cuáles son antiguas | `Dataset/LEEME.md` (nuevo) |
| O3 | **Lo vigente en una página** | arriba de `_fases/INDICE.md`, los 8–10 bloques que sostienen los resultados actuales; el resto queda como historia debajo, sin tocarlo | `_fases/INDICE.md` (índice vivo) |
| O4 | **Documentos desfasados fuera de lo protegido** | `docs/proyecto.md` (las reglas añadidas ya están decididas: C3 sin C2), `Estudio-Velociraptor/README.md` (dice «vacío, placeholder») y una nota en `Estudio-Wazuh/` (el Excel es del 16-oct, v1); `docs/datos.md`: avisar de que `Hojas/LEEME.md` dice que Velociraptor no tiene tablas (no se edita: es protegido) | esos ficheros |
| O5 | **Comprobación** | todos los enlaces de los documentos de entrada (`README`, `ESTADO`, `docs/`, los índices nuevos) apuntan a algo que existe; ningún carácter de control; ninguna ruta protegida modificada (`git diff --stat` solo en los ficheros de esta tabla) | registro en §4 |
| O6 | **Documentos de orientación** (ampliación pedida por el usuario el 4-dic) | `README.md`, `ESTADO.md`, `CLAUDE.md`, `docs/*.md`: cada afirmación se comprueba contra datos, programas o la máquina (norma 1); lo desfasado se corrige, lo repetido se deja en un solo sitio con enlace, y se acorta lo que sobra | esos ficheros (no protegidos) |
| O7 | **Restos sueltos** | ficheros sin seguimiento en el árbol de trabajo, patrones de `.gitignore`, carpetas vacías o de presentación (`Estudio-*`), ficheros grandes en git: se listan y se decide caso a caso (nada protegido se mueve) | registro en §4 |

## 3. Qué NO se hace
- No se borra, mueve ni renombra nada; no se toca `_archivo/`.
- No se reescriben documentos sellados aunque estén desfasados: se señalan desde los índices.
- No se cambia ningún resultado ni ningún programa.

## 4. Registro
**4-dic, hecho** (nada borrado, movido ni renombrado; ningún fichero sellado tocado: los cambiados no figuran en ningún manifiesto de huellas):
- **O1** `_artefactos/scripts/LEEME.md`: los 128 programas (borrador de un ayudante, revisado: 128 de 128, sin que falte ni sobre ninguno; afirmaciones comprobadas al azar en el código). 103 vigentes, 21 históricos y 4 dudosos con su motivo.
- **O2** `Dataset/LEEME.md` · **O3** «Lo vigente en una página» en `_fases/INDICE.md` (y filas al día) · **O4** `Estudio-Velociraptor/README.md`, `Estudio-Wazuh/LEEME.md`.
- **O6** auditoría de los documentos de orientación por un revisor independiente (52 hallazgos: 10 errores, 24 desfasados, 8 repetidos, 10 mejoras; 0 enlaces rotos), comprobados y aplicados en `ESTADO.md`, `CLAUDE.md`, `docs/*.md` y los resultados de bloques recientes. Los más serios: la ventana de Velociraptor Windows propuesta (lun→jue) **no** caía en los mismos días que la de Wazuh Windows (mar→vie): queda **por decidir con el usuario**; la orden corta de `reglas-externas` para añadir Velociraptor Windows habría borrado filas (ahora remite a `analisis-final/plan.md` §5); dos tablas de origen de los ataques no coincidían (ahora una sola fuente: la auditoría de la fase 3 en Linux); el límite 1 de `reglas-externas` decía «revisada a mano» una muestra que revisó el asistente, no una persona (corregido).
- **O7** sin ficheros sueltos sin seguimiento; nada que mover (el mayor, 51 MB, está duplicado en dos carpetas protegidas). Copia al pendrive de lo que no tenía copia (exportación de GHOSTS y ensayos: 348 ficheros, 0 distintos) y `LEEME.md` del pendrive corregido.
- **O5** 0 enlaces o anclas rotos en 17 documentos de entrada; 0 caracteres de control (salvo los dos antiguos anotados en `ESTADO.md`).
- Además: licencias (`LICENSE`, `LICENSE-docs.md`, `TERCEROS.md`).
- **Recorte (petición del usuario: «quitar lo sobrante»):** `docs/datos.md` de 128 a ~85 líneas (resultados en dos tablas, «cómo leer las cifras», «dónde está cada cosa», copias y límites; nada perdido: lo largo queda en su fuente con enlace); `ESTADO.md` a una página (estado, qué falta, lo que te toca); `README.md` con el resultado en cuatro líneas y una tabla de carpetas con su mapa. Enlaces y anclas comprobados (0 rotos).
