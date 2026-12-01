# Archivo — histórico, **no usar**

Documentos retirados en el bloque `limpieza-documentacion` (2026-12-01). **Están desfasados.** Se guardan tal cual, sin cambiar una letra, como registro del proceso (sirven, por ejemplo, para la declaración de uso de IA).

Un agente **no debe leer esta carpeta** para saber cómo está el TFG ni cómo trabajar; solo si se le pide algo histórico concreto.

| Fichero archivado | Qué era | Dónde está ahora lo que sigue valiendo |
|---|---|---|
| `README_antiguo.md` | Portada | `../README.md` · cuidados con las huellas y las pruebas: `../docs/normas-y-trampas.md` |
| `context.md` | Contexto del TFG (16-oct) | `../docs/proyecto.md` |
| `requirements.md` | Requisitos (16-oct) | `../docs/proyecto.md` |
| `roadmap.md` | Fases, hitos y riesgos (10-nov) | `../ESTADO.md` · hitos en `../docs/proyecto.md` |
| `state.md` | Estado y diario (12-nov) | `../ESTADO.md` · bloques en `../_fases/INDICE.md` · normas y trampas en `../docs/normas-y-trampas.md` |
| `opencode/`, `opencode.json` | Sistema de agentes anterior (**ya no se usa**) | `../CLAUDE.md` y `../docs/normas-y-trampas.md` |

El `plan.md` que estaba suelto en la raíz (ventana legítima de Windows) está en `../_fases/windows-legit/plan.md`.

## Identificadores de commits
El 1-dic-2026 se reescribieron **solo los mensajes** del historial para quitar las líneas de coautoría de Claude, a petición del usuario. Contenido, autor, fechas y títulos no cambiaron, pero 73 commits tienen **identificador nuevo**. Los documentos que citan los antiguos se traducen con [`mapa_commits_reescritos.tsv`](mapa_commits_reescritos.tsv). El historial original está guardado fuera del repositorio.

Los informes antiguos del repositorio siguen citando `state.md`, `roadmap.md`, `plan.md`, etc. con sus rutas de entonces: **no se han reescrito**.
