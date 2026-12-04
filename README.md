# TFG — Detección de ataques locales (MITRE ATT&CK) mediante HIDS

Trabajo Fin de Grado · Universidad de Sevilla, Dpto. Ingeniería Telemática.

Mide cuántos ataques locales (Impact, Exfiltration y Collection) detectan **Wazuh** y **Velociraptor**, en **Linux** y **Windows**, y cuántas falsas alarmas dan con actividad normal (72 h por HIDS y sistema). Dos configuraciones: **de fábrica** y con **reglas externas publicadas** (SigmaHQ y Hayabusa, aplicadas con el mismo motor a lo que guardó cada HIDS). Además mide la **visibilidad**: qué huellas de cada ataque quedan en los datos de cada HIDS.

## Por dónde entrar
| Quiero saber... | Documento |
|---|---|
| **Cómo va y qué toca** | [`ESTADO.md`](ESTADO.md) |
| De qué trata y cómo se mide | [`docs/proyecto.md`](docs/proyecto.md) |
| **Qué resultados valen** y dónde están los datos | [`docs/datos.md`](docs/datos.md) |
| Cómo se trabaja y qué cuidados hay | [`docs/normas-y-trampas.md`](docs/normas-y-trampas.md) |
| Qué se ha ido haciendo | [`_fases/INDICE.md`](_fases/INDICE.md) |
| **Cómo redactar la memoria** (qué contar y de dónde sale cada cosa) | [`docs/guia-memoria.md`](docs/guia-memoria.md) |

Los agentes (Claude Code) leen [`CLAUDE.md`](CLAUDE.md). `_archivo/` guarda lo retirado: no usarlo.

## Carpetas
```
Dataset/      ataques (guiones y resultados) y actividad normal
Hojas/        tablas (ver Hojas/LEEME.md)
Soporte/      laboratorio, configuración de Wazuh, métrica
Bitacora/     registro por ataque ATA<NNN>
_artefactos/  programas, pruebas y matriz MITRE
_fases/       plan y resultado de cada bloque
Estudio-*/    material de presentación por herramienta
_archivo/     histórico retirado
_recursos/    material del profesor (no está en git)
```
La estructura de carpetas imita la de los TFG hermanos del grupo: no reorganizarla sin motivo.

## ⚠️ Antes de tocar nada
Muchos ficheros están **sellados con huellas** y este repositorio mezcla finales de línea. Leer [`docs/normas-y-trampas.md`](docs/normas-y-trampas.md#huellas-y-finales-de-línea).

## Licencia
Código: **MIT** ([`LICENSE`](LICENSE)). Documentos, tablas y gráficas: **CC BY 4.0** ([`LICENSE-docs.md`](LICENSE-docs.md)). El material de terceros (MITRE ATT&CK, Atomic Red Team, GHOSTS, reglas Sigma y Hayabusa) conserva su licencia: [`TERCEROS.md`](TERCEROS.md).
