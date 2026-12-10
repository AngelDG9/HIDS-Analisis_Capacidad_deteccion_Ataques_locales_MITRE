# Resultado de `repetir-windows` (1-dic-2026)

Plan: [`plan.md`](plan.md) · validez de las 109 ejecuciones: [`validez.md`](validez.md) · autoevaluación previa: [`autoevaluacion.md`](autoevaluacion.md).

## Qué se hizo
1. **Control de validez** de todos los ataques guardados (Wazuh Linux, Wazuh Windows y Velociraptor Linux) con criterios escritos por dos evaluadores que solo vieron el código. Hay que repetir **10 de Windows y ATA049**; ATA063 queda parcial y declarado ([`validez.md`](validez.md)).
2. **Repetición** con el mismo procedimiento del 20-nov y copia previa del material de cada caso:
   - **Windows:** ATA058, 078, 080, 091, 098–102 y 106, 2 repeticiones cada uno, más **3 casos testigo** (ATA061, 069, 070). 26 ventanas. Carpeta `Dataset/Ataques/Resultados/Wazuh/windows_v4/`.
   - **Linux (Wazuh):** ATA049 con el receptor WebDAV correcto, 2 repeticiones (`.../Wazuh/linux_v4/`).
   - **Linux (Velociraptor):** ATA049 igual, 2 repeticiones (`.../Velociraptor/linux_v4/`).
3. **Recuento** con la misma regla, los mismos programas y los mismos evaluadores. Solo hubo que juzgar 50 grupos nuevos; los otros 495 reutilizan su juicio. Tablas `Hojas/*_v4*.csv`.

## Resultado
Todos los ataques repetidos **ya se ejecutan** (en Windows, 22 ventanas válidas y 4 parciales declaradas). Los otros 98 casos salen **idénticos** al recuento v3 (mismo nivel y mismas reglas).

| Casos detectados | Linux (de 55) | Windows (de 54) | Antes (v3) Windows |
|---|---:|---:|---:|
| Alguna alerta causada por el ataque | 53 | **24** | 19 de 44 ejecutados |
| Con una regla que **no** salta en actividad normal | **3** | **12** | 11 de 44 |
| Nivel 7 o más (principal / alta) | 1 (2) | **7 (8)** | 6 (7) |
| Nivel 10 o más | 0 | **6** | 5 |
| Nivel 12 o más | 0 | **4** | 4 |

- Entre los diez repetidos se detectan: **ATA058** (rclone), **078** (git), **080** (sqlite3) y **106** (mavinject) por el programa; **ATA091** (Inveigh) por el texto de su propio código en PowerShell (nivel 10, N10 pasa de 5 a 6). **ATA098–102 (borrar disco) no se detectan**: lo único que dejan es tocar un fichero VHD dentro de la carpeta del laboratorio, que la regla excluye a propósito.
- **Parciales declarados:** ATA091 (Inveigh no captura ningún hash), ATA106 (el hook no deja marca) —ambos igual que en la v1 de octubre— y ATA063 (2 de sus 3 acciones).
- **ATA091** es el único caso con las dos repeticiones distintas («review»): en la segunda salta además un aviso de registro del cortafuegos.
- Sin la regla `92213` (DLL temporal al compilar), Windows queda en 22 / 5 / 4 / 2 (ATA073 y ATA097).
- **Linux sin detectar:** ATA013 y ATA034, como antes. ATA049 sigue detectado y ahora el envío **funciona** (3 ficheros subidos, con las mismas huellas que en octubre).

## Lo que **no** cambia la lectura
Los totales de Linux y Windows **siguen sin comparar solos**: 54 de 55 ataques de Linux abren un programa externo frente a 9 de 54 en Windows. La lectura «reglas que no saltan en lo normal» (3 frente a 12) y el nivel 7+ (1 frente a 7) sí son comparables y **invierten el orden** del total bruto. La segunda implementación calcula además que, si no se contara la regla genérica «se ejecutó un programa», quedarían 5 de 55 en Linux y 16 de 54 en Windows.

## Verificación
| Comprobación | Resultado |
|---|---|
| **Testigos:** ATA061, 069 y 070, por la cadena completa del recuento | 12 de 12 comparaciones **idénticas** al 20-nov (niveles y reglas) → [`datos/testigos_cadena_completa.txt`](datos/testigos_cadena_completa.txt) |
| «Misma máquina» antes de cada ventana de Windows (huella del agente `d360dfc5…`, política de auditoría, sin internet…) y reglas del servidor frente a la copia del 20-nov | Iguales (168 + 2 ficheros de reglas, ninguna distinta) |
| La cadena modificada reproduce el recuento anterior | Mismo rastro con la misma huella `8f5bb4d1…` sin tocar nada |
| Invariantes (nada de la preparación, nada de intérpretes, todo lo contado con programa de las dos listas o SI/SI…) | **0 fallos** en 169 761 alertas |
| Segunda implementación independiente (solo desde la especificación) | **1090 de 1090** celdas iguales; en Windows, alerta a alerta idénticas (170 y 248); en Linux las mismas 10 y 14 alertas sueltas de siempre, sin efecto en ningún caso → [`datos/verificacion_independiente_v4.txt`](datos/verificacion_independiente_v4.txt) |
| Lectura a mano del crudo de las ventanas nuevas | [`datos/muestra_a_mano_v4.txt`](datos/muestra_a_mano_v4.txt): todo lo contado es lo esperado (rclone, git, sqlite3, mavinject, Inveigh) |
| Crudo completo y con huellas, con segunda copia (`C:\TFG-copia\repetir-windows-2026-12\`) | 80 ficheros + manifiesto; la copia coincide |
| Nada anterior modificado | v2 y v3 intactos; `comparacion_linux_windows_v3.csv` se regenera idéntico |

## Aprendido (para no repetirlo)
- **«OK» del orquestador no significa que el ataque funcionara.** Ahora cada ventana pasa un control de validez y la campaña falla si el guion se para.
- **ATA049:** el receptor del puerto 9090 era el equivocado. Un receptor de pruebas puede hacer fallar un ataque sin que el guion lo note.
- El control de validez tuvo tres fallos de lectura del programa (variantes `rev`, texto en UTF-16 de PowerShell y prioridad de «parcial»); los tres detectados con datos reales y corregidos con prueba.

## Límites que quedan (declarados)
- Los dos evaluadores son la misma IA y la «revisión a mano» de validez la hizo el asistente de IA, no una persona. Una muestra de juicios la revisó después el autor, con apoyo de IA (10-dic, [`../revision-humana/resultado.md`](../revision-humana/resultado.md)).
- Los 10 casos repetidos son de **otra sesión** (1-dic) que los 44 válidos (20-nov); los testigos demuestran que la sesión reproduce, pero sigue siendo otra sesión. Se declara en la memoria.
- ATA098–102 no se detectan por cómo se excluye su único rastro; es una decisión de la regla, no un fallo del ataque.
- ATA091 se detecta por **el texto del código de la herramienta**, no por lo que hace.
- La regla de «pertenencia causal» se fijó después de ver datos (declarado en el anexo de la métrica).
- Los 109 ataques se validan con «lo que el guion dice que consiguió» o con el registro del receptor, no con una prueba independiente en la máquina atacada.
- Lo pendiente de las 72 h normales (acciones que se lanzaron pero no se comprobó que funcionaran) **no** se ha tocado.

## Dónde está todo
Datos nuevos: `windows_v4/`, `linux_v4/`, `Velociraptor/linux_v4/` · tablas `Hojas/*_v4*.csv` · base de recuento y rastro fuera del repo: `D:\TFG-VMs\recuento-v4\` (huella del rastro en [`datos/recuento/extraccion/rastro_sha256.txt`](datos/recuento/extraccion/rastro_sha256.txt)) · crudo: `D:\TFG-VMs\repetir-windows-2026-12\` · programas: `_artefactos/scripts/orquestar_repeticion_*.py`, `validez_ataques.py`, `_fases/repetir-windows/comprobadores/`.
