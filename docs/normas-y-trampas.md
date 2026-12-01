# Normas de trabajo y trampas ya sufridas

Las normas básicas para agentes están en [`../CLAUDE.md`](../CLAUDE.md). Aquí va el detalle.

## Cómo se hace un bloque
1. **Nombre** y carpeta `_fases/<nombre-con-guiones>/`.
2. Antes de diseñar: **revisar cómo se hizo lo anterior** en datos, programas y máquinas, y dejar una tabla igual / distinto / por qué.
3. `plan.md` con cabecera (nombre, fecha, estado, `depende_de`) y: para qué, decisiones con su porqué, pasos con **criterios fijados antes**, verificación, riesgos y **lo que no es**.
4. **Commit y push del plan antes de ejecutar.** Explicarlo en fácil y **esperar el visto bueno**, toque o no máquinas virtuales.
5. Ejecutar declarando los cambios sobre el plan. Si son largos, por tandas, comprobando cada una.
6. **Verificar** (si el resultado importa, también con un revisor que no conozca las conclusiones) y escribir `RESULTADO.md`.
7. Comprobar que no se ha modificado el crudo, lo sellado ni ficheros previos.
8. Actualizar `ESTADO.md`, `_fases/INDICE.md` y, si toca, `docs/datos.md`. Commit y push.

**Commits sin firmas de herramientas:** nada de líneas `Co-Authored-By` ni enlaces de sesión (decisión del usuario, 1-dic).

**Criterios de calidad:** el resultado manda sobre el plan; lo sencillo antes; **un fallo es un fallo**; nunca se cambia un programa para que pase una prueba; las capturas de pantalla como prueba de un ataque las valida una persona; no se firman conclusiones sin revisar los datos; ninguna cita sin fuente consultada. La decisión de repetir una ventana se toma **antes** de mirar sus resultados.

## Pruebas automáticas
```
pytest _artefactos/scripts/tests
```
- **No** lanzar `pytest` desde la raíz (falla con la copia de Atomic Red Team).
- Desde Git Bash, poner `/c/Windows/System32` **primero** en el `PATH` (el `tar` de Git rompe 3 pruebas) y usar un `TMP`/`TEMP` con permiso de escritura.

## Huellas y finales de línea
Muchos ficheros llevan su **huella `sha256`** anotada en otro; se calcula sobre los **bytes en disco**.

- El repositorio **mezcla** finales de línea y tiene `core.autocrlf=true`: **cualquier operación de git que reescriba ficheros cambia sus huellas**. No usar `checkout`, `stash`, `reset` ni clonar para trabajar.
- `.gitattributes` protege `.b64`, `.png`, los `.sh` y un sello. Los `.csv` quedan sin proteger **a propósito** (protegerlos rompería 97 huellas).
- **Cadena por ataque:** `ATA<NNN>_esperado.csv` ↔ guion ↔ `-Audited.csv` / `-Revision.csv` ↔ `Bitacora/ATA<NNN>.json` ↔ `ATA<NNN>_meta.md`. Si algo cambia, hay que volver a generar y actualizar las citas. Comprobador: `_artefactos/scripts/auditar_cadena_huellas.py`.
- **Sellados:** `Soporte/Metrica/` (métrica congelada) · `Soporte/Laboratorio/legitimo_72h/sha256sums.txt` · `.../legitimo_72h_vr/sha256sums_vr.txt` · `.../windows/ataques/*sha256sums.txt` · los `MANIFEST*` de las evidencias. Antes de editar un fichero, buscar su ruta en ellos.
- Más de 170 documentos `.md` tienen su huella citada (fichas de ataque y de laboratorio): **no se retocan**.

## Qué cuenta como detección
**Regla de pertenencia causal v1** (Wazuh; usar la misma en Velociraptor): `_fases/recuento-wazuh/plan.md` y `Soporte/Metrica/anexo_pertenencia_causal.md`. Cambiarla obliga a aplicarla a todo o dar las dos cifras.

## Antes de añadir reglas (C2/C3)
Una regla propia o externa puede **tapar** una de fábrica. Antes de desplegar cualquiera hay que pasar `_artefactos/scripts/preflight_enmascaramiento.py` (**solo si termina en 0** se despliega) y declarar los solapamientos. Norma: apartado 9 de `Soporte/Wazuh/Configuracion/rulesets_diseno.md`.

## Contraseña y claves
- La contraseña de las VMs **no se escribe nunca** en ficheros, git, registros, argumentos, tareas programadas ni memorias. Solo en la variable `TFG_MANAGER_PW` del proceso. No usar opciones que la guarden.
- Hubo un incidente contenido: cuatro `*_logtest.txt` la guardaron en claro (nunca llegó al historial de git; se limpiaron y se corrigió la captura). **Recomendado cambiarla.** Cuidado con todo lo que capture entrada de programas.
- `D:\TFG-VMs\velociraptor-server\` y sus zips **contienen claves**.

## Datos
- **Guardar el crudo completo** (en Wazuh, `archives` y `alerts`; en Velociraptor, todo lo que suben los dos sensores), con `sha256`, en `D:\TFG-VMs`. Sin él hay que repetir.
- **Comprobar las copias comparando cada fichero original** (tamaño y CRC). Que un zip pase su autotest no demuestra que esté completo: ya pasó.

## Máquinas y PC
- Con servidor + víctima encendidos el PC queda con ~2 GB libres y **Claude Code puede cerrar un trabajo en segundo plano por falta de memoria** (pasó dos veces el 1-dic; se reanuda por ventana sin perder datos). Cerrar todo lo demás antes de una campaña.
- No tener encendidas dos VMs de víctima a la vez (PC de 16 GB). Con servidor y víctima Windows quedan pocos cientos de MB libres: cerrar navegadores y demás.
- Para mirar una VM sin arriesgarla: **copiar la carpeta entera y encender solo la copia**.
- Durante una ventana de medida **no se toca la VM** (ni SSH, ni `vmrun`, ni volver a una foto).
- Trabajos largos: lanzarlos desacoplados (WMI), no como tarea de fondo del agente.
- Servidor de Velociraptor: no arranca solo; usar `Soporte/Laboratorio/velociraptor/arrancar_servidor.ps1`.

## Trampas ya sufridas
**Antes de Velociraptor en Windows**, leer además los apartados 6 y 7 de [`../_fases/velociraptor-windows/mapa.md`](../_fases/velociraptor-windows/mapa.md) (cómo es la máquina y qué debe ser igual), Ojo: Wazuh descartaba **13** tipos de evento del registro Security (el mapa se [corrigió](../_fases/limpieza-documentacion/correcciones.md) el 1-dic). **Nada de Velociraptor Windows se ha probado en marcha**; parte de lo de abajo viene de Linux o de Wazuh.

### Al medir
| Trampa | Qué hacer |
|---|---|
| **Un total de detecciones no compara sistemas** si los ataques están hechos de forma distinta o la regla salta también sin ataque | Dar las tres lecturas (cualquier alerta · regla que no salta en lo normal · nivel 7+) y comparar por técnica |
| **Una ventana «OK» no significa que el ataque ocurriera:** 10 guiones de Windows se pararon y se dieron por buenos porque había datos | La campaña debe **leer la salida de cada guion y fallar** si se paró o no logró su efecto. Comprobador: `_fases/recuento-wazuh/comprobadores/ejecucion_de_los_ataques.py` |
| **El «OK» del orquestador no es el veredicto de validez** (en la repetición, 3 casos salieron «NO_VALIDO» por fallos de mi control, no del ataque) | Mirar `_fases/repetir-windows/datos/validez_automatica_*` y `validez.md`; si el control y la salida discrepan, leer la salida |
| **PowerShell 5.1 guarda en UTF-16** lo que redirige con `*>>` (p. ej. `rclone.out`): un lector UTF-8 no encuentra nada | Leer con detección de BOM (`validez_ataques.leer_texto`) |
| **Un receptor de pruebas equivocado hace fallar un ataque sin que el guion lo note** (ATA049: `sink_http` en vez de WebDAV) | Comprobar que el receptor admite lo que el guion usa (rclone/WebDAV necesita `MKCOL`) y mirar su registro |
| Al repetir una campaña se perdió el **paso de copiar programas y ficheros** de cada ataque | Comparar los pasos de preparación con la campaña anterior |
| Al agrupar avisos para juzgarlos se juntaron **causas distintas** | Un grupo = mismo aviso, objeto, causante, momento y ejecución |
| Comparar las **dos repeticiones** destapa fallos del programa que puntúa | Mirar siempre los casos que difieren |
| El **lanzador y la preparación** provocan avisos dentro de la ventana (Wazuh Windows; también en una prueba de reglas sobre Velociraptor) | Contar **solo lo que provoca el árbol de procesos del ataque**, cortando por la hora del suceso |
| Al arrancar, el agente de Wazuh repite su **revisión de seguridad** (reglas `19010/19011`) y puede parecer una detección | Tratarlas como ruido del laboratorio |
| La **vigilancia de ficheros** compara con lo último que vio: puede avisar de cambios de la preparación o antiguos | Mirar la fecha de modificación de cada fichero avisado |
| Wazuh sella los avisos **1–2 s tarde** | No cortar ventanas solo por la hora del aviso |
| Regla **`92213` (nivel 15)**: en los 54 ataques de Windows incluye el fichero temporal que crea PowerShell al arrancar | No aceptarla en bloque |
| En Velociraptor (EBPF) el **proceso padre** no viene en el evento | Usar también `sched_process_exit` |
| El **vigilante del simulador** usa `curl` y generó la mayoría de avisos en la prueba de reglas | Hacerlo identificable y separarlo |
| La receta usa `curl -A TFG-Legit/1.0`, que por sí solo dispara reglas | Declararlo |

### Al montar y ejecutar
| Trampa | Qué hacer |
|---|---|
| El artifact `Windows.Sysinternals.SysmonLogForward` de Velociraptor puede **desinstalar y reinstalar Sysmon** con una configuración de internet | No usarlo tal cual |
| `Linux.Events.ProcessExecutions` **añade su propia regla** a auditd | Cambia la telemetría: no usarlo para comparar |
| Según las notas de entonces: los avisos de ataques se sacan del **fichero diario** del servidor (no de `alerts.json`), las horas van en **UTC** y el extractor del servidor debe ser el del repositorio | Comprobarlo antes de medir |
| La receta de actividad normal de un día depende de los anteriores | No volver a una foto **entre días** |
| Registros de Windows pequeños (20 MB) que se pisan | Ampliarlos al empezar una ventana larga y comprobarlo |
| `logall_json=yes` a veces **no escribe** tras reiniciar el servidor de Wazuh; apagarlo borra `archives.json` | Comprobar con un evento de prueba antes de cada ventana y copiar antes de apagar |
| Un log sin tope **llenó el disco** y mató el agente; el vigilante solo miraba que el proceso siguiera vivo | Poner topes y vigilar **que haga cosas**, además del disco |
| La Windows invitada **se suspendía** a los 30 min | Suspensión desactivada y comprobada dentro de la foto |
| Reloj del invitado mal (zona horaria); la hora depende de VMware Tools | Comprobar la hora antes de medir |
| GHOSTS **perdía las órdenes con `\|`**; en Windows, `curl --compressed` fallaba y GHOSTS la daba por hecha | Probar cada orden de la receta y su código de salida |
| La «internet local» no se arrancaba y las descargas fallaban sin avisar | Comprobarla desde el invitado |
| Windows **reactiva su servicio de actualizaciones** solo | Vigilarlo y volver a pausarlo; el control de fondo es la política y el aislamiento |
| El cortafuegos del PC tiene reglas **por programa** (incluidas de bloqueo) | Pedir el cambio con permisos de administrador; **no** rodearlo |
| No usar `tail -F` sobre ficheros que el PC está escribiendo; durante la ventana de Velociraptor no lanzar a mano sus comprobaciones (actúan dentro de la VM) | Solo leer el registro de vigilancia |
