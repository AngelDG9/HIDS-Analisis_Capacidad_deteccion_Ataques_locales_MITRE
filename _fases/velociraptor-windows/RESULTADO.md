# Velociraptor en Windows — resultado de la campaña (2–3 dic 2026)

Plan: [`plan.md`](plan.md) (decisiones D1–D11). Montaje y piloto: [`RESULTADO_W0_W1.md`](RESULTADO_W0_W1.md). Datos: `Dataset/Ataques/Resultados/Velociraptor/windows_v1/` (por ventana: orden de lanzamiento, marcas, huellas, recortes) y [`datos/`](datos/). El crudo (19 GB) está fuera de git: [`docs/datos.md`](../../docs/datos.md).

## Qué se hizo
**54 ataques × 2 repeticiones = 108 ventanas**, cada una desde la misma foto limpia de la víctima (`lab-listo-vr-windows`), con los mismos guiones que Wazuh Windows. Dos «ojos» de Velociraptor: los **registros de Windows** (los mismos `.evtx` que leía Wazuh, subidos enteros) y **ETW** (procesos, ficheros, red, DNS). Cada ventana lleva marca de INICIO y de FIN para saber que los sensores estaban vivos y no se cortó ningún dato.

## Resultado
| Comprobación | Resultado |
|---|---|
| Ventanas guardadas | **108 de 108** (104 a la primera pasada; ATA063 ×2 «parcial»; ATA067 ×2 repetidas, ver abajo) |
| Validez (¿el ataque hizo lo suyo?) | **90 válidas, 10 sin prueba posible en su salida, 8 parciales, 0 no ejecutadas** ([`datos/validez_vr_windows.csv`](datos/validez_vr_windows.csv)) |
| Marcas, huellas sha-256, reloj < 2 s, misma configuración de la máquina | **0 problemas en 108** ([`datos/verificacion_campana.txt`](datos/verificacion_campana.txt)) |
| Repetibilidad (rep. 1 frente a rep. 2) | **1401 comprobaciones, 4 diferencias** (ATA077 y ATA088, una conexión de red en Sysmon que cambia de ventana) |

**Parciales declarados** (mismos que en Wazuh salvo ATA087): ATA063 (2 de 3 acciones), ATA091 (Inveigh no captura ningún hash), ATA106 (la inyección no deja marca del hook) y **ATA087** (la ráfaga satura 191 de 200 conexiones, pero la última entra; en Wazuh salió «no responde»: posible **efecto del observador**).
**Todos los ataques que en Wazuh no se ejecutaron por falta de material** (ATA058, 078, 080, 098–102) **sí se ejecutaron aquí**, porque el material ya estaba preparado.

## Qué ve cada herramienta (visibilidad, no alertas)
Huellas que dos evaluadores anotaron leyendo solo el código de cada ataque (467 huellas únicas) y si cada fuente las contiene. «Wazuh» = **todo lo que Wazuh recogió** (no solo lo que alertó); resumen: [`datos/resumen_visibilidad_campana.txt`](datos/resumen_visibilidad_campana.txt).

| Tipo de huella (evaluador 1) | Wazuh | Velociraptor registros (`.evtx`) | Velociraptor ETW |
|---|---:|---:|---:|
| Ficheros | 57/64 | 3/64 | **61/64** |
| Línea de comandos | 15/19 | 15/19 | 0/19 |
| Proceso | 12/12 | 12/12 | 10/12 |
| Red | 11/24 | 10/24 | **19/24** |
| Registro | 1/4 | 1/4 | 0/4 |
| Servicio o tarea | 3/4 | 2/4 | 0/4 |
| Texto de PowerShell | 85/88 | **88/88** | 0/88 |

- **Por separado:** Wazuh ve 404 de 467 huellas (incluye la vigilancia en tiempo real añadida sobre `C:\lab-attack`; sin ella, 61 %), Velociraptor (uniendo sus dos ojos) 439, y **445 las ve alguno de los tres**; 41 solo las ve Velociraptor, 6 solo Wazuh y **22 no las ve nadie**. El evaluador 2 da proporciones parecidas (220, 160 y 103 de 252 por fuente, en el mismo orden).
- **Cada ojo tiene su fuerte.** Ficheros y red: ETW de Velociraptor. Líneas de comandos y texto de PowerShell: los registros de Windows (Wazuh y `.evtx`). Procesos: los tres.
- Esto es **visibilidad**, no detección: que Wazuh *tenga* el dato no significa que alerte (la detección de Wazuh Windows es 24 de 54 en cualquier alerta; ver `_fases/repetir-windows/RESULTADO.md`). Velociraptor no trae reglas de alerta propias en este montaje; aquí se mide lo que sus sensores **ponen a disposición**.

## Límites que se declaran
1. **ATA067 (reinicio de Windows):** al reiniciar se pierde lo que el sensor de DNS tenía en memoria sin entregar; la marca de INICIO de la 1.ª repetición no llegó a ese sensor (la de FIN sí). Aceptado por D11 y anotado en `lanzamiento.json`; los 4 intentos fallidos se conservan fuera de git.
2. **ETW de procesos** ve el arranque de muchos procesos sin nombre ni línea de comandos (rastreador de procesos de Velociraptor): por eso las líneas de comandos salen solo de los `.evtx`.
3. **ETW de registro excluido** (3,4 GB en 1,5 h, «experimental»): las huellas de registro no las ve ningún ojo de Velociraptor aparte de Sysmon dentro de los `.evtx`.
4. Los dos evaluadores son la misma IA (hay muestra preparada para revisión humana). La comprobación de las acciones de las 72 h normales se hizo el 3-dic y la actividad legítima de Velociraptor en Windows fue el bloque siguiente ([registro](../velociraptor-windows-legit/plan.md#8-registro-de-ejecución)).
5. Todo con una única víctima y una única sesión de ataques por ventana; las diferencias entre repeticiones (4 de 1401) están listadas, no ocultas.
