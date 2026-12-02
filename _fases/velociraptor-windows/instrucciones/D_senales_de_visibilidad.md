# Instrucción D — ¿qué huellas debe dejar cada ataque? (señales de visibilidad)

*(Texto fijado antes de aplicarlo. Lo reciben, igual, dos evaluadores que trabajan por separado y **no ven datos, alertas ni resultados**, solo el código de los guiones.)*

Tienes los guiones de ataque de un laboratorio (bash en Linux, PowerShell en Windows; sin comentarios). Para **cada guion**, leyendo **solo su código**, escribe las **señales**: cosas **observables desde fuera del propio guion** que la técnica provoca al ejecutarse (huellas). Servirán para comprobar, **sin mirar ninguna alerta**, si un sistema de vigilancia **llega a ver** el ataque.

## Qué escribir
Un CSV con cabecera `guion,tipo,patron,en_carpeta_lab,motivo`; varias filas por guion (**entre 2 y 8**):

| `tipo` | Qué es | `patron` |
|---|---|---|
| `proceso` | Un programa **que el guion lanza para realizar la técnica** | nombre del ejecutable en minúsculas, sin ruta (`rclone`, `git.exe`, `robocopy.exe`). **No** intérpretes ni shells (`bash`, `sh`, `powershell.exe`, `cmd.exe`) y **no** programas de simple comprobación o formato (`date`, `sha256sum`, `wc`, `sleep`, `Get-FileHash`…) |
| `linea_de_comandos` | Un argumento o fragmento **característico** de la orden de un proceso de la técnica | texto literal o expresión regular de **8 o más caracteres** |
| `fichero` | Un fichero o carpeta que la técnica **crea, modifica, borra, renombra o lee** como efecto propio | ruta o patrón (`*` permitido) |
| `registro` | (Windows) clave o valor del registro que la técnica toca | ruta o patrón |
| `red` | Conexión de red que la técnica hace | `ip:puerto` o `puerto` (con `tcp`/`udp` si se sabe) |
| `texto_de_guion` | Cadena **característica del código** del guion (aparecería en el registro de bloques de PowerShell) | texto literal de **12 o más caracteres**, sin variables |
| `servicio_o_tarea` | Servicio, tarea programada o cuenta que la técnica crea, cambia o borra | nombre |

- `en_carpeta_lab`: `si` si la ruta está dentro de la carpeta de trabajo del ataque (`/home/angel/lab-*` o `C:\lab-*`), `no` en otro caso. Para los tipos que no son `fichero` escribe `no`.
- `motivo`: en una frase, por qué la técnica provoca esa huella (cita la orden o la línea).

## Reglas
1. **Solo huellas que el código puede producir.** No inventes nada que el guion no haga.
2. **Las huellas son del efecto de la técnica**, no de la preparación ni del lanzador: no incluyas la copia del guion, su `chmod`, su lanzamiento, ni los marcadores `T0=`/`T1=`.
3. Si un guion hace varias cosas (varias órdenes), incluye **una fila por cada orden relevante**, hasta 8.
4. **Para cada guion debe haber al menos una fila**; si lo único observable es lo que hace dentro del intérprete (todo en PowerShell o `bash` sin otros programas), usa `texto_de_guion` y/o `fichero`/`registro`/`red` según corresponda.
5. Sé **igual de exigente en Linux y en Windows**.
6. El guion puede tener modos (`prestage`, `attack`, `cleanup`): solo cuenta el modo de ataque (o sin modo).
7. Si no puedes decidir con el código si algo ocurre (depende de datos), **no lo incluyas**.
