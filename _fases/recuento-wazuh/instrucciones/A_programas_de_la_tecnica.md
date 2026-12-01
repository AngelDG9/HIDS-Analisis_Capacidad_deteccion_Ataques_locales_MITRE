# Instrucción A — qué programas usa cada ataque para hacer su técnica

*(Texto fijado antes de contar. Lo reciben, igual, dos evaluadores que trabajan por separado y no ven avisos, resultados ni hojas anteriores.)*

Tienes una carpeta con los **guiones de ataque** de un laboratorio: unos en `bash` (Linux) y otros en PowerShell (Windows), sin las líneas de comentario. Para **cada guion** debes listar los **programas externos que el ataque ejecuta para realizar su técnica**.

Un programa **externo** es el que el sistema arranca como proceso aparte (un ejecutable). No lo son las órdenes internas del intérprete (`echo`, `printf`, `cd`, `read`… en bash) ni los *cmdlets*, métodos .NET o funciones de PowerShell, que se ejecutan dentro del propio PowerShell.

## Incluye
- Todo programa externo invocado por las **órdenes que realizan la técnica**, incluidos los auxiliares de esa misma orden: los de una tubería, `xargs`, `timeout`, `seq`, `find -exec`, los que un bucle de la técnica lanza, los que van dentro de `sudo …` o de `sh -c '…'`.
- Programas que la técnica escribe o compila y luego ejecuta.
- Programas que la técnica manda ejecutar a través de otro servicio (tarea programada, `cron`, servicio).

## No incluyas
1. Los **intérpretes de órdenes en que están escritos los guiones**, nunca: `sh`, `bash`, `dash` (Linux) y `cmd.exe`, `powershell.exe` (Windows), tampoco cuando la técnica abre otro. Si un intérprete ejecuta órdenes de la técnica, lista los programas externos que haya **dentro**.
2. `sudo` cuando solo sirve para tener permisos.
3. Lo que se usa **solo** para: comprobaciones de seguridad previas, preparar el escenario antes del ataque (modo `prestage` o equivalente), **verificar o demostrar** después que el ataque funcionó (leer el resultado, calcular huellas de evidencia, listar ficheros, `date`, esperas), guardar evidencias o limpiar (modo `cleanup`).

Si un programa se usa en la técnica **y además** para verificar, inclúyelo.
En guiones con modos (`prestage`, `attack`, `cleanup`) solo cuenta lo que se ejecuta en el modo de ataque (o sin modo).

## Salida
Un CSV con cabecera `guion,programa,linea,motivo`:
- `guion`: nombre del fichero tal como está.
- `programa`: nombre del ejecutable en minúsculas, sin ruta (en Windows con `.exe`). Si el ejecutable es uno creado por el propio ataque, su nombre de fichero.
- `linea`: número de línea del guion que lo justifica.
- `motivo`: 3–12 palabras.

**Cada guion debe aparecer al menos una vez**: si no usa ningún programa externo para la técnica, una fila con `programa` = `NINGUNO` y el motivo.
