# Inventario: qué se salvó de lo viejo y dónde está

Nada se ha destruido: los originales están en `_archivo/` (o en su nueva ruta) con el mismo contenido.

Destinos: **E** = `ESTADO.md` · **P** = `docs/proyecto.md` · **D** = `docs/datos.md` · **N** = `docs/normas-y-trampas.md` · **C** = `CLAUDE.md` · **I** = `_fases/INDICE.md` · **H** = `Hojas/LEEME.md`

## `README.md`
| Apartado | Destino |
|---|---|
| Título y propósito | README, P |
| Tabla de documentos y estructura | README, C |
| Cómo se trabaja (agentes opencode) | Descartado: ya no se usa. Mención en P (uso de IA) |
| Cómo lanzar las pruebas | N |
| Huellas y finales de línea | N |
| Acceso (sobremesa, portátil por Tailscale) | `Soporte/Laboratorio/README.md` (enlazado desde D) |

## `context.md`
| Apartado | Destino |
|---|---|
| Qué es, tutor, línea, objetivo, O1–O8 | P |
| Alcance y fuera de alcance | P |
| Método, prioridad R/E/S, notas operativas | P |
| Métrica en resumen | P (resumen y enlace a la fuente congelada) |
| Guía vigente / obsoleta | P |
| Homogeneidad con hermanos | P (resumido). La tabla completa de qué se imita queda solo en el archivo |
| Decisiones fijadas | P. Descartada «el push lo hace el humano» (cambió) |
| Glosario | P (recortado a lo que se usa) |
| Recursos y enlaces | P |

## `requirements.md`
| Apartado | Destino |
|---|---|
| Recursos estudiados | P (trabajos hermanos) |
| RF-01…11 y RNF-01…08 | P |
| Convenciones AUTO/HUMANO y matriz requisito↔bloque | Descartado: ligado al sistema y plan antiguos |
| Fuera de alcance | P |

## `roadmap.md`
| Apartado | Destino |
|---|---|
| Fases y secuencia de bloques | Superado: E (lo que toca) e I (lo hecho) |
| Orden de HIDS y plataformas; no mezclar | P |
| Hitos H0–H5 | P |
| Riesgos | Los que siguen vivos: N, E, D. Los de antes de medir, superados |
| Deudas y cosas a confirmar con el tutor | E |

## `state.md`
| Apartado | Destino |
|---|---|
| Regla del crudo | C, N |
| Diario de bloques | I (el detalle está en la carpeta de cada bloque) |
| Datos del laboratorio (versiones, VMs, fotos) | D y las guías de `Soporte/` |
| Fallos e incidentes | N (trampas) |
| Incidente de la contraseña y recomendación de cambiarla | N, E |
| Pendientes (finales de línea, filtro, evasión, declaración de IA) | E |
| Decisiones antiguas de selección de técnicas | Solo en el archivo (ya aplicadas en las tablas) |

## `plan.md` de la raíz
Movido entero a `_fases/windows-legit/plan.md`. Su lista **M-1…M-23** (qué declarar en la memoria) se enlaza desde D.

## `.opencode/` y `opencode.json`
A `_archivo/`. Reglas que siguen valiendo: nunca secretos, un fallo es un fallo, no cambiar código para pasar una prueba, las capturas las valida una persona, no firmar conclusiones sin auditar → N, C. Puertas de aprobación → N. Prohibición de `git push` → ya no rige.

## Memoria del agente (fuera del repo)
Copia previa: `D:\TFG-VMs\limpieza-documentacion-2026-12-01\memoria-antes\`.
| Nota | Destino |
|---|---|
| Ventana Windows 17–20 nov; encargo del 21-nov | I, D, N, C |
| Velociraptor V1 y V1-L | D, N, I |
| Comprobación de V1-L y prueba de reglas | D, N (trampas) |
| Mapa previo a Velociraptor Windows | E, D, I |
| Plan de esta limpieza | I |
| Tres notas de preferencias | Se quedan en memoria (una depurada); lo esencial también en C y N |

## Copias de trabajo extra
`D:\TFG\wt-analisis-windows` y `D:\TFG\wt-velociraptor` quitadas: 0 commits fuera de `main`, sin cambios, y lo único sin seguir eran 89 ficheros de caché de Python. **Las ramas se conservan.**
