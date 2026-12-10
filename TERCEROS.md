# Material de terceros

Lo siguiente **no** es obra de este TFG o se deriva de obras ajenas, y conserva su licencia original.

| Material | Dónde se usa | Licencia y atribución |
|---|---|---|
| **MITRE ATT&CK®** (catálogo de tácticas y técnicas, v19.1) | `Hojas/corpus_host.csv`, `Hojas/T1_clasificacion.csv`, identificadores de técnica en todo el repositorio | Condiciones de uso de MITRE ATT&CK: <https://attack.mitre.org/resources/legal-and-branding/terms-of-use/>. © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. |
| **Atomic Red Team** (Red Canary) | ataques marcados como «ART tal cual» o «ART adaptado» (`_fases/analisis-final/datos/origen_ataques.csv`); el clon completo no está en git (`Soporte/Ataques/atomic-red-team.version`) | Licencia MIT, © Red Canary, Inc.: <https://github.com/redcanaryco/atomic-red-team> |
| **GHOSTS** (Carnegie Mellon University, SEI) | configuración del cliente (`Soporte/Laboratorio/ghosts/client_config/`, recetas de actividad normal); el programa no está en git | Licencia tipo MIT, © 2018 Carnegie Mellon University: <https://github.com/cmu-sei/GHOSTS> |
| **Reglas Sigma** (SigmaHQ) y **reglas de Hayabusa** (Yamato Security) | capa de reglas externas (`_fases/reglas-externas/`); las reglas no están en git, solo sus identificadores, títulos y versiones (`datos/versiones_reglas.txt`) | SigmaHQ: Detection Rule License 1.1 (<https://github.com/SigmaHQ/sigma>); Hayabusa (hayabusa-rules): Detection Rule License 1.1, <https://github.com/Yamato-Security/hayabusa-rules> |
| **Configuración de Sysmon** de SwiftOnSecurity (versión 74) | telemetría de las máquinas Windows (`Soporte/Laboratorio/windows/`); el fichero no está en git | Creative Commons Atribución 4.0 (indicada en la propia configuración): <https://github.com/SwiftOnSecurity/sysmon-config> |
| **Wazuh**, **Velociraptor**, **Sysmon** | herramientas medidas; no hay copias de sus programas en git | Wazuh: GPLv2 · Velociraptor: AGPLv3 · Sysmon: licencia de Microsoft Sysinternals |

Si se reutiliza algo de esta tabla, hay que respetar su licencia, no la de este repositorio.
