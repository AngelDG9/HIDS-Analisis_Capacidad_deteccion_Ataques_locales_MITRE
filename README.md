# TFG — Detección de ataques locales (MITRE ATT&CK) mediante HIDS

Trabajo Fin de Grado · Universidad de Sevilla, Dpto. Ingeniería Telemática.

Mide qué ataques locales (109 casos, casi todos de Impact, Exfiltration y Collection; algunos tocan además Credential Access) detectan **Wazuh** y **Velociraptor** en **Linux** y **Windows**, y cuántas falsas alarmas dan con 72 h de actividad normal simulada. Tres miradas: lo que avisan **de fábrica**, lo que avisan con las **mismas reglas externas publicadas** (SigmaHQ y Hayabusa) y la **visibilidad** (qué rastro de cada ataque guarda cada uno).

## El resultado en cuatro líneas
1. **De fábrica**, Wazuh avisa de casi todos los ataques de Linux, pero con avisos genéricos; con avisos serios (nivel 7 o más en la escala de Wazuh), de muy pocos.
2. **Con las mismas reglas** aplicadas a lo que guardó cada uno, salen **los mismos casos** (en Linux, con sus sensores propios, Velociraptor suma 3): en lo que leen los dos, la información es equivalente; la diferencia está en lo que Velociraptor recoge además.
3. **Velociraptor ve más** con sus sensores propios (ficheros y red), a cambio de guardar más datos: unas diez veces más que Wazuh en Linux y unas 55 en Windows. En falsas alarmas, con las mismas reglas son del mismo orden; Wazuh da más, en buena parte por avisos de su propio agente.
4. Con las reglas externas, la **exfiltración** es lo que mejor se detecta (en Linux, sobre todo por una regla sobre `curl` que también salta en lo normal) y la **recolección**, lo que menos.

Excel final: [`Estudio-Comparativo/`](Estudio-Comparativo/README.md) · resumen en 6 páginas: [`docs/resumen-tfg.pdf`](docs/resumen-tfg.pdf) · cifras y fuentes: [`docs/datos.md`](docs/datos.md) · gráficas: [`_fases/analisis-final/graficas/`](_fases/analisis-final/graficas/).

## Por dónde entrar
| Quiero… | Documento |
|---|---|
| **Saber en qué estado está** | [`ESTADO.md`](ESTADO.md) |
| **Ver qué resultados valen** y dónde están los datos | [`docs/datos.md`](docs/datos.md) |
| Entender de qué trata y cómo se mide | [`docs/proyecto.md`](docs/proyecto.md) |
| Redactar la memoria | [`docs/guia-memoria.md`](docs/guia-memoria.md) |
| Trabajar en el repositorio sin romper nada | [`docs/normas-y-trampas.md`](docs/normas-y-trampas.md) |
| Ver qué se hizo y cuándo | [`_fases/INDICE.md`](_fases/INDICE.md) |

Los agentes (Claude Code) leen [`CLAUDE.md`](CLAUDE.md).

## Carpetas
| Carpeta | Qué hay | Mapa |
|---|---|---|
| `Dataset/` | ataques (guiones, fichas y resultados) y actividad normal | [`Dataset/LEEME.md`](Dataset/LEEME.md) |
| `Hojas/` | tablas T1–T5 de Wazuh y catálogos | [`Hojas/LEEME.md`](Hojas/LEEME.md) |
| `_fases/` | plan y resultado de cada bloque de trabajo | [`_fases/INDICE.md`](_fases/INDICE.md) |
| `_artefactos/` | programas (con pruebas) y matriz MITRE | [`_artefactos/scripts/LEEME.md`](_artefactos/scripts/LEEME.md) |
| `Soporte/` | laboratorio, configuración de Wazuh, métrica congelada | montaje: `Soporte/Laboratorio/README.md` (Wazuh en Linux), `Soporte/Laboratorio/windows/README.md` y `Soporte/Laboratorio/velociraptor/MONTAJE_V0.md` |
| `Bitacora/` | registro por ataque `ATA<NNN>` | — |
| `Estudio-*/` | resultados por carpeta, como en los trabajos hermanos; **el Excel final y la Tabla 1 están en `Estudio-Comparativo/`**; las otras dos remiten a él | [`Estudio-Comparativo/`](Estudio-Comparativo/README.md) · [`Estudio-Velociraptor/`](Estudio-Velociraptor/README.md) · [`Estudio-Wazuh/`](Estudio-Wazuh/README.md) |

La estructura imita la de los TFG hermanos del grupo. **Antes de tocar nada:** muchos ficheros están sellados con huellas ([normas](docs/normas-y-trampas.md#huellas-y-finales-de-línea)).

## Licencia
Código: **MIT** ([`LICENSE`](LICENSE)). Documentos, tablas y gráficas: **CC BY 4.0** ([`LICENSE-docs.md`](LICENSE-docs.md)). Material de terceros (MITRE ATT&CK, Atomic Red Team, GHOSTS, reglas Sigma y Hayabusa): [`TERCEROS.md`](TERCEROS.md).
