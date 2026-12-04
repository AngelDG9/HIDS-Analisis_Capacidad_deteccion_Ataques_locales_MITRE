# Instrucciones para agentes

TFG: **capacidad de detección de ataques locales (MITRE ATT&CK) con dos HIDS, Wazuh y Velociraptor, en Linux y Windows.**

## Qué leer
1. **Siempre:** [`ESTADO.md`](ESTADO.md): dónde estamos y qué toca.
2. Según la tarea:
   - Usar o dar cifras, datos crudos, máquinas o copias → [`docs/datos.md`](docs/datos.md)
   - Antes de ejecutar, mover o editar **cualquier cosa** → [`docs/normas-y-trampas.md`](docs/normas-y-trampas.md)
   - Objetivo, alcance, método, tutor, glosario → [`docs/proyecto.md`](docs/proyecto.md)
   - Qué se hizo antes → [`_fases/INDICE.md`](_fases/INDICE.md)
   - Redactar la memoria → [`docs/guia-memoria.md`](docs/guia-memoria.md)
   - Qué carpeta de `Dataset/` vale → [`Dataset/LEEME.md`](Dataset/LEEME.md) · qué programa sirve → [`_artefactos/scripts/LEEME.md`](_artefactos/scripts/LEEME.md)

**No uses `_archivo/`**: está desfasado.

## Cómo hablar con el usuario
- **En español, breve y fácil.** Que se entienda todo: sin jerga, o explicada. Pocas cifras.
- Con **una recomendación clara**.
- **Investiga a fondo antes de contar un hallazgo.** Nada de medias noticias ni insinuaciones. Di qué está bien, qué está mal, si se ha perdido algo y qué recomiendas.

## Normas que no se saltan
1. **No te fíes de la documentación** (tampoco de esta): comprueba contra datos, programas o la máquina real. Si algo sale solo de un documento, dilo.
2. **No empieces un bloque nuevo sin que lo pida.** Cada bloque: nombre → plan en `_fases/<nombre>/plan.md` → commit y push → explicarlo en fácil → aprobación → ejecutar → verificar → resultado.
3. **Máxima comparabilidad** (Linux ↔ Windows, Wazuh ↔ Velociraptor): antes de diseñar, revisa cómo se hizo lo anterior. Qué cuenta como detección lo fija la **regla de pertenencia causal** (`docs/normas-y-trampas.md`). Si cambia cómo se puntúa una herramienta, se aplica a las dos o se dan las dos cifras.
4. **Se guardan todos los datos crudos.** Nada se borra ni se descarta en silencio. **Un ataque no está hecho hasta comprobar en su salida que se ejecutó.**
5. **El repositorio es público a propósito** (para que sirva a otros alumnos de esta línea de investigación): nada de secretos ni datos privados en git. **La contraseña de las VMs no se escribe en ningún sitio** (ficheros, git, registro, argumentos, tareas programadas, memoria). Solo como variable de entorno `TFG_MANAGER_PW` del proceso. Los zips del servidor de Velociraptor llevan claves: **nunca a git**.
6. **No edites ni muevas** lo que ya existe en `Dataset/`, `Soporte/`, `Bitacora/`, `Hojas/` y `_fases/` antiguos: muchos ficheros están sellados. Los resultados nuevos van en ficheros nuevos; si un plan aprobado necesita cambiar algo existente, antes se aplican los cuidados de huellas. En este repositorio, **ni `git checkout`, `stash`, `reset` ni clonarlo para trabajar**.
7. **Commit y push por hito**, **sin líneas de coautoría ni enlaces de sesión** en los mensajes. No apagues el PC si no lo pide. Sin que lo pida, **nunca** `git clean` ni borrar máquinas virtuales o sus fotos.
8. **No esquives bloqueos del sistema** (cortafuegos, permisos, Windows Update): da la orden para que la ejecute el usuario.

## Dónde está cada cosa
| Carpeta | Contenido |
|---|---|
| `Dataset/` | Ataques (guiones y resultados) y actividad normal |
| `Hojas/` | Tablas; cuál vale: [`Hojas/LEEME.md`](Hojas/LEEME.md) |
| `Soporte/` | Laboratorio, configuración de Wazuh, métrica congelada |
| `_artefactos/scripts/` | Programas y pruebas (`tests/`) |
| `Bitacora/` | Registro por ataque `ATA<NNN>` |
| `_fases/` | Plan y resultado de cada bloque |
| `_recursos/` | Material del profesor: **solo lectura**, fuera de git |
| `D:\TFG-VMs\` (fuera del repo) | Máquinas virtuales y datos crudos |

## Al terminar un trabajo
Actualiza `ESTADO.md` (corto: estado, no diario), añade la línea del bloque en `_fases/INDICE.md` y, si cambia qué datos valen, `docs/datos.md`. **Cada dato en un solo sitio**; en los demás, enlace.
