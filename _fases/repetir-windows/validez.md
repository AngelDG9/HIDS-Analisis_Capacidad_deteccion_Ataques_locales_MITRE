# Control de validez de las 109 ejecuciones (pasos 1–3 del plan)

**Pregunta:** ¿cada ataque guardado se ejecutó y consiguió su efecto? Se contesta sin máquinas, con las salidas ya guardadas.

## Cómo se hizo
1. Instrucción fijada y subida **antes** de aplicarla: [`instrucciones/C_criterio_de_validez.md`](instrucciones/C_criterio_de_validez.md).
2. Dos evaluadores que **solo vieron el código** de los 118 guiones (64 Linux con variantes `rev`, 54 Windows) escribieron, por separado, qué debe aparecer en la salida: [`datos/criterios_evaluador1.csv`](datos/criterios_evaluador1.csv), [`datos/criterios_evaluador2.csv`](datos/criterios_evaluador2.csv). Ocho guiones no escriben prueba de su efecto: ambos lo declararon.
3. Programa [`_artefactos/scripts/validez_ataques.py`](../../_artefactos/scripts/validez_ataques.py) (con pruebas): aplica los criterios a cada ventana; gana el resultado más exigente. Salida: `datos/validez_automatica_*_v2.csv`.
4. **Revisión a mano de todo lo que no salió «válido»** ([`comprobadores/adjudicar_validez.py`](comprobadores/adjudicar_validez.py)): se compara el criterio con la salida guardada y los registros de los receptores. No se mira ninguna alerta. Resultado: [`datos/validez_ejecuciones.csv`](datos/validez_ejecuciones.csv), con el motivo de cada decisión.

## Resultado
| | Válidos | Parcial | No ejecutado |
|---|---:|---:|---|
| Wazuh Linux (64 casos con `rev`) | 63 | 0 | **ATA049** |
| Wazuh Windows (54) | 43 | 1 (ATA063) | **ATA058, 078, 080, 091, 098, 099, 100, 101, 102, 106** |
| Velociraptor Linux (55) | 54 | 0 | **ATA049** (mismo guion, mismo fallo) |

- Los 10 de Windows se pararon por **material que no se copió** (rclone, git, sqlite3, Inveigh, VHD, DLL).
- **ATA049** (Linux): el guion usa `rclone` con `type = webdav`, que necesita `MKCOL`; el orquestador del 20-nov levantó el receptor `sink_http` (responde 501) en vez de `sink_webdav`. En la v1 (octubre) sí funcionó con el WebDAV. **Se repite con el receptor correcto y el guion intacto.**
- **ATA063** (Windows) queda **parcial y se declara**: dos de sus tres inhibiciones de recuperación se aplicaron; `reagentc /disable` no produjo efecto en esa foto. No es un defecto de preparación que repetir.
- Hubo avisos falsos que **no** son fallos del ataque: ATA045 (`residual=no` es lo bueno), ATA087 (`servicio_responde=False` es el efecto de una denegación de servicio), ATA105 (excepción de cierre de conexión del cliente tras capturar las credenciales) y siete casos con criterios mal escritos por un evaluador (015, 055, 066, 068, 072, 092, 105). Quedan justificados uno a uno en el CSV.
- Ocho guiones no prueban su efecto en su salida (026, 042, 048 en Linux; 075, 077, 085, 086, 088 en Windows): se comprobaron con el **registro del receptor** (bytes y huellas coinciden) o con las cifras de su propia evidencia.

## Límites
- Los dos evaluadores son la misma IA; la revisión a mano la hizo el asistente de IA, que ya había leído salidas. No afecta a detecciones (solo decide qué se repite).
- «Válido» significa que el guion escribió el efecto que se esperaba de su código o que lo prueba un receptor; no es una prueba independiente del sistema atacado.
