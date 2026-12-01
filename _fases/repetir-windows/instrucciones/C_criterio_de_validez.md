# Instrucción C — ¿cómo se reconoce que el ataque funcionó?

*(Texto fijado antes de aplicarlo. Lo reciben, igual, dos evaluadores que trabajan por separado y **no ven salidas, alertas ni resultados**, solo el código.)*

Tienes los guiones de ataque de un laboratorio (bash en Linux, PowerShell en Windows; sin comentarios). Cada guion, al ejecutarse, deja una **salida** que se guarda:
- **Linux:** todo lo que el guion escribe por pantalla (stdout y stderr). Los modos `prestage`/`cleanup` se guardan aparte y no cuentan.
- **Windows:** el texto de los ficheros de evidencia que el guion escribe en su carpeta `evidencias\` (por ejemplo `efecto_local.txt`) y lo que escribe por pantalla.

Para **cada guion** escribe cómo se reconoce, **leyendo solo su código**, que la técnica **se ejecutó y consiguió su efecto**.

## Qué escribir
Un CSV con cabecera `guion,tipo,patron,motivo`; varias filas por guion:
- `exito`: una expresión regular (Python) que debe encontrarse **en alguna línea** de la salida si el efecto se consiguió. Pon **entre 1 y 4**; deben ser **imprescindibles** (si falta cualquiera, no se consiguió el efecto). Prefiere líneas que el propio guion escribe como resultado comprobado (`...=OK`, `ok=True`, un hash, un código HTTP 200…) a líneas triviales (`T0=...`).
- `parada`: expresión regular de una línea que indica que el guion **se paró o falló** antes de hacer la técnica (guardarraíles, `ERROR`, materiales ausentes). Puede haber 0 o varias.
- `parcial`: expresión regular de una línea que indica que la técnica **se ejecutó pero no logró todo** (el propio guion lo declara). Puede haber 0 o varias.

## Reglas
1. Una línea cuyo valor sea **el efecto esperado** (por ejemplo `servicio_responde=False` en un ataque de denegación de servicio) es éxito, no fallo. Piensa qué significa cada valor **para esa técnica**.
2. Si el guion **no escribe nada comprobable** del efecto, escribe una fila `exito` con patrón `SIN_COMPROBACION` y explica en `motivo` qué prueba habría que mirar fuera del guion (un registro del receptor, un fichero concreto…).
3. No inventes líneas que el código no pueda producir: cada patrón debe poder salir del código tal como está escrito. Las líneas que dependen de un valor (hashes, tamaños, horas) se escriben con `.*` o `\d+`.
4. Si una orden del guion puede fallar sin que el guion lo note, dilo en `motivo` del `exito` correspondiente.
5. El guion puede tener varios modos (`prestage`, `attack`, `cleanup`): solo cuenta el modo de ataque (o sin modo).

Cada guion debe aparecer **al menos con una fila `exito`**.
