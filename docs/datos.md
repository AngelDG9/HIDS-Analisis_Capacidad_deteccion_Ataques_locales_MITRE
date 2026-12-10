# Datos y resultados: qué vale y dónde está

Comprobado contra los datos el 10-dic-2026. Siglas: [`proyecto.md`](proyecto.md#glosario).

## Resultados
**Excel final (formato del profesor, con métricas y poda de los dos HIDS):** [`Estudio-Comparativo/`](../Estudio-Comparativo/LEEME.md). Todo en una tabla: [`tabla_maestra.csv`](../_fases/analisis-final/datos/tabla_maestra.csv). Gráficas: [`graficas/`](../_fases/analisis-final/graficas/).

### Ataques
| Qué | Linux (55) | Windows (54) |
|---|---|---|
| Wazuh de fábrica: cualquier aviso · nivel 7+ | **53** · 1 | **24** · 7 |
| Solo reglas que no saltan en lo normal | 3 | 12 |
| Reglas externas, los dos HIDS igual: bajo+ · medio+ | 22 · 10 (25 · 11 con sensores propios) | 20 · 18 |
| Rastro guardado: Wazuh · Velociraptor | 65 % · 97 % | 61 % · 94 % |

### Actividad normal (72 h)
| Qué (por hora) | Linux | Windows |
|---|---|---|
| Wazuh de fábrica: cualquier aviso · nivel 7+ | 4 087 · 0,03 | 88 · 2 |
| Reglas externas medio+: Wazuh · Velociraptor | 1,35 · 1,26 | 14 · 9,7 |
| Datos guardados (MB): Wazuh · Velociraptor | 10 · 99 | 1,25 · 70 |

Las cuatro ventanas son válidas: Wazuh Linux 2–5 nov, Wazuh Windows 17–20 nov, Velociraptor Linux 25–28 nov y Velociraptor Windows 7–10 dic.

## Cómo leer las cifras
- Los totales de Linux y Windows no se comparan solos: dependen de cómo está escrito cada ataque.
- Wazuh y Velociraptor se comparan en lo mismo: rastro guardado y las mismas reglas externas (aplicadas después, con un solo motor).
- El rastro de Wazuh en Windows es sin la vigilancia extra que se puso sobre la carpeta de ataques (con ella, 87 %; las tablas dan esa).
- «Detectado» lo decide la regla de pertenencia causal ([anexo](../Soporte/Metrica/anexo_pertenencia_causal.md)).
- «De fábrica» = sin reglas de alarma añadidas, con auditd (5 reglas de recogida) o Sysmon activados. En Linux: sin las reglas de Wazuh sobre auditd (C0) 3 de 55; con ellas (C1) 53 de 55. C0 no es una campaña con auditd apagado.

## Dónde está cada cosa
| Busco… | Está en |
|---|---|
| Excel final y Tabla 1 (lo que se entrega) | [`Estudio-Comparativo/`](../Estudio-Comparativo/LEEME.md) |
| Tablas de Wazuh T1–T5 en CSV (cuál vale) | [`Hojas/LEEME.md`](../Hojas/LEEME.md) (protegido; dice que Velociraptor no tiene tablas: las suyas están en `_fases/velociraptor-windows/datos/`, `_fases/reglas-externas/datos/` y `_fases/analisis-final/datos/`) |
| Qué carpeta de resultados de ataques vale | [`Dataset/LEEME.md`](../Dataset/LEEME.md) |
| De dónde sale cada ataque (Atomic Red Team o propio) · cobertura de técnicas | [`origen_ataques.csv`](../_fases/analisis-final/datos/origen_ataques.csv) · `Hojas/cobertura_p1_linux.csv` y [`cobertura_p1_windows.csv`](../_fases/analisis-final/datos/cobertura_p1_windows.csv) |
| Qué programa sirve para qué | [`_artefactos/scripts/LEEME.md`](../_artefactos/scripts/LEEME.md) |
| Montaje del laboratorio (Wazuh 4.14.7 · Velociraptor 0.77.3) | `Soporte/Laboratorio/README.md`, `Soporte/Laboratorio/windows/`, `Soporte/Laboratorio/velociraptor/` |

### Datos crudos
Fuera de git, en `D:\TFG-VMs\`:
| Carpeta | Qué es |
|---|---|
| `ataques-linux-v2-2026-11-20\` · `ataques-windows-v2-2026-11-20\` · `repetir-windows-2026-12\` | Ataques de Wazuh vigentes (20-nov) y su repetición (1-dic) |
| `ataques-velociraptor-linux-v1\` · `vr-windows-campana\` | Ataques de Velociraptor (Linux; Windows 2–3 dic, 19 GB) |
| `legitimo-2026-11-02\` · `legitimo-windows-2026-11-17\` · `legitimo-vr-2026-11-25\` | 72 h normales: Wazuh Linux, Wazuh Windows, Velociraptor Linux |
| `legitimo-vr-windows-2026-12-07\` | **72 h de Velociraptor Windows (ventana real)**: `crudo_vr\` (7,5 GB; incluye días de antes y después: filtrar por fechas), `cosecha\`, `complemento_servidor\` y `productos\` |
| `legitimo-vr-windows-2026-12-03*\` | Ensayos de las 72 h de Velociraptor Windows |
| `ghosts-bd-export-2026-12-03\` | Base de datos completa de GHOSTS e historial de git (**no se puede regenerar**) |
| `recuento-wazuh\` · `recuento-v4\` · `c3\` · `resultado-acciones-windows\` | Rastro del recuento e intermedios (regenerables) |
| `velociraptor-server\` | Servidor de Velociraptor (**tiene claves: nunca a git ni a soportes externos**) |
| resto (`crudo-*`, `ataques-velociraptor-linux-{ojos,piloto}`, `legitimo-*` antiguos, `material-*`, `ISO\`, `lab-logs\`) | Versiones antiguas, pruebas, programas y registros |

### Máquinas virtuales
En `D:\TFG-VMs\`; fotos que importan:
- `wazuh-server`: `lab-listo`.
- `victima-linux`: `lab-listo`, `lab-listo-legit-v3` (72 h Wazuh), `lab-listo-vr` (ataques VR), `lab-listo-legit-vr` y `post-legit-vr-2026-11-28` (72 h VR).
- `victima-windows`: `lab-listo-windows-ataques-gui` (ataques), `lab-listo-windows-legit-v2` y `-post72h` (72 h), `lab-listo-vr-windows` (ataques VR), `lab-listo-vr-windows-legit` y `post-vr-windows-legit-2026-12-07` (72 h VR).
- No usar `fallo-2026-10-19-disco-lleno-NO-USAR`. `revision-vr-windows\` es una copia para mirar dentro (se puede borrar).

## Copias
- **Pendrive** `E:\TFG-copia-externa\` (FAT32): todo el crudo que no está en GitHub, verificado fichero a fichero (2-dic: 32 GB; 3-dic: campaña de VR Windows, con el fichero de más de 4 GB partido; 4-dic: base de GHOSTS y ensayos; 10-dic: ventana de Velociraptor Windows, con los ficheros grandes **comprimidos en `.gz`** porque no cabía entera: hay que descomprimirlos para usarlos). Inventario: su `LEEME.md` (copia en `D:\TFG-VMs\LEEME_copia_externa.md`).
- **Segundo disco** `C:\TFG-copia\` (revisado el 29-nov; **no incluye** la ventana de Velociraptor Windows del 7–10 dic; inventario `Soporte/Laboratorio/legitimo_72h_vr/ventana_real/INVENTARIO_COPIAS.md`). Al restaurar, usar los `*_COMPLETO.zip` / `*_ENTERO.zip` / `*_VERIF.zip`, no los primeros zips del inventario (estaban incompletos).
- **Sin copia:** las tres máquinas virtuales (unos 107 GB), `ISO\`, `material-ghosts` y los intermedios regenerables (`c3\`, `recuento-v4\`…). El código y los documentos, en GitHub.

## Límites que hay que declarar
1. Los ataques no usan evasión.
2. La actividad normal es simulada (GHOSTS), no de usuarios reales.
3. Es un laboratorio aislado, con el antivirus de Windows parado.
4. Algunas técnicas no se pueden reproducir en él.
5. Qué cuenta como detección se concretó durante el trabajo, y la clasificación de alertas se apoyó en IA, con revisión por muestreo.
