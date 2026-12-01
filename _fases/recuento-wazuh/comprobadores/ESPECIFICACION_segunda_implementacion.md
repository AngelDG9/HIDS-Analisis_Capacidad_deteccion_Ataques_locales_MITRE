# Especificación para una segunda implementación independiente

Hay que decidir, para cada alerta guardada de Wazuh, si cuenta como **detección** de un ataque, con la misma regla en Linux y Windows, y decir qué casos quedan detectados.

## Datos
- Crudo, solo lectura: `D:\TFG-VMs\ataques-linux-v2-2026-11-20\raw\` (agente `001`) y `D:\TFG-VMs\ataques-windows-v2-2026-11-20\raw\` (agente `002`). Por ventana `ATAnnn_iterK` o `ATAnnn_revK`: `*_alerts_*.jsonl.gz` (alertas) y `*_archives_*.jsonl.gz` (todos los eventos). Alguna **última** línea de un fichero está cortada y es posterior a la ventana; no debería haber otras ilegibles (usa un lector JSON que admita caracteres de control).
- `universo_alertas.csv`: las alertas que hay que clasificar (`plataforma, tag, rule_id, nivel, ts, rs`). El crudo tiene además alertas de antes y después que no entran. `rs` es la capa de reglas.
- `ventanas.csv`: `plataforma, tag, t1_utc` (final de la ventana).
- `listas_evaluador1.csv`, `listas_evaluador2.csv`: programas de la técnica por guion (`NINGUNO` = ninguno). Guion: `ATAnnn_ataque.sh` / `ATAnnn_ataque_rev.sh` (las ventanas `rev` usan el `_rev`) / `ATAnnn_ataque.ps1`.
- `juicios_por_alerta.csv`: veredictos (`v1`, `v2`: SI/NO/DUDA) de las alertas que se mandaron a juicio, identificadas por `plataforma, tag, rule_id, ts` (puede haber varias con la misma clave; `objeto` ayuda a distinguirlas). **No supongas que ese conjunto es correcto:** calcula tú qué alertas son candidatas y compara.
- `casos_canonicos.txt`: ventanas que representan a cada caso.

## La regla
Una alerta cuenta **solo si lo que describe lo causó la parte de ataque del guion**.
El **guion** es el proceso `bash ATAnnn_ataque*.sh` lanzado por `systemd` (Linux) o `powershell -File ATAnnn_ataque.ps1` lanzado por el `cmd` que ejecuta `run.cmd` desde la tarea programada (Windows). Debe haber exactamente uno por ventana.

En este orden:
1. **R1, origen.** No cuenta nada de: nuestra conexión SSH y sus órdenes (preparación, comprobaciones, limpieza), el lanzador y el propio arranque del guion (la creación de su proceso y, en Linux, lo que ejecuta ese mismo proceso para arrancar).
2. **R2, hora del suceso.** Si la alerta no viene del guion ni de sus descendientes y su suceso tiene hora propia (no la hora de la alerta): fuera si es anterior al arranque del guion (resolución de un segundo: el mismo segundo se mantiene) o posterior a `t1 + 2 s` (reloj del servidor). Sin hora, sigue adelante.
3. **R3, alertas de ejecución de un programa.** Cuentan solo si el programa lo lanzó el guion (él o sus descendientes; también lo que ejecute otro servicio por encargo del ataque y nombre la carpeta del ataque en su orden) **y** está en la lista de su guion. Los intérpretes de los guiones nunca cuentan: `sh`, `bash`, `dash` en Linux; `cmd.exe`, `powershell.exe` en Windows. En Linux el nombre puede ser el del ejecutable real o el de invocación.
4. **R4, ficheros del laboratorio.** No cuentan las alertas cuyo significado es «fichero creado, cambiado o borrado» cuando todas sus rutas están en carpetas creadas para el experimento (`/home/angel/lab-*`, `C:\lab-*`).
5. **R5, el resto.** Primero se quita el **fondo**: la misma regla sobre el mismo objeto (quitando el número de caso y las partes aleatorias de los nombres: temporales, identificadores, sufijos al azar, números largos; en sucesos de Windows no confundas el número de suceso) que aparece en **3 o más casos** distintos de la misma plataforma entre las alertas que llegan a este paso. En el texto de guiones PowerShell, el objeto es el texto. Lo demás se decide por los juicios.

## Cifras
- **Principal:** programa en la lista de **los dos** evaluadores; juicio **SI de los dos**.
- **Alta:** programa en la lista de **cualquiera**; juicio con **SI o DUDA de cualquiera**.
- Un caso está detectado a nivel N si en su ventana canónica hay al menos una alerta que cuenta con `rs` en {RS1, RS2} y nivel ≥ N. N ∈ {0, 3, 7, 10, 12}.

## Qué entregar
1. `casos.csv`: `plataforma, ata_id, variante (principal/alta), N0, N3, N7, N10, N12` (0/1).
2. `alertas_contadas.csv`: `plataforma, tag, variante, rule_id, ts, motivo` (todas las ventanas).
3. `diferencias_candidatos.csv`: alertas que tú consideras candidatas y no tienen juicio, y alertas con juicio que tú no consideras candidatas (di por qué).
4. Un informe breve con totales y **cualquier cosa de la regla o de los datos que te parezca ambigua, injusta entre las dos plataformas o sospechosa**. En particular: ¿hay algún caso detectado que a tu juicio no debería estarlo, o al revés?
