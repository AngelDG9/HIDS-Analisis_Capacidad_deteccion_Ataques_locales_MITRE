# Instrucción B — ¿lo que cuenta este aviso lo causó el ataque?

*(Texto fijado antes de contar. Lo reciben, igual, dos evaluadores que trabajan por separado y no ven resultados, hojas anteriores ni cómo se clasificó antes cada aviso.)*

Tienes los **guiones de ataque** (Linux en bash y Windows en PowerShell, sin comentarios) y una lista de **candidatos**: avisos de un sistema de detección que **no** consisten en «se ha ejecutado un programa» (cambios de ficheros o de registro, cuentas, servicios, registros del sistema, contenido de guiones…). Cada candidato trae el caso, el texto del aviso, el objeto al que se refiere (fichero, clave, cuenta, servicio, fragmento de texto…) y, si lo hay, qué proceso lo provocó y cuándo ocurrió respecto al inicio del guion.

Para cada candidato responde **SI**, **NO** o **DUDA**:

**SI** — se cumplen las dos:
1. **Lo que describe el aviso** (ese cambio, esa acción, ese texto) **lo causan las órdenes con las que el guion realiza la técnica**. Cita la línea.
2. No lo causa otra cosa: ni la preparación previa, ni el arranque del intérprete o del guion, ni las comprobaciones, la recogida de evidencias o la limpieza, ni la actividad normal del sistema.

Precisiones:
- No importa si el aviso está bien nombrado, si es genérico o específico, ni su nivel de gravedad. Importa **quién causó lo que describe**.
- Si el aviso informa de un cambio en un fichero u objeto, se pregunta quién causó **ese** cambio (el de la hora indicada). Que la preparación también tocara antes ese objeto no impide el SI; indícalo en el motivo escribiendo «también en preparación».
- Si el aviso se basa en el **texto de un guion PowerShell**, es SI solo si el fragmento que lo dispara pertenece a las órdenes de la técnica (no a las comprobaciones, las evidencias o la limpieza).
- Cosas que ocurrirían igual con **cualquier** guion (arrancar PowerShell, abrir sesión, usar permisos para lanzar) son NO.

**NO** — falla alguna de las dos.
**DUDA** — con lo que tienes no se puede saber.

## Salida
CSV con cabecera `id,veredicto,linea,motivo` (una fila por candidato, todos). `motivo`: 5–20 palabras.
