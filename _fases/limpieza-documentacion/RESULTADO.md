---
nombre: Limpieza de la documentacion - resultado
fecha: 2026-12-01
estado: EJECUTADO y VERIFICADO (con una salvedad en la prueba del agente nuevo, abajo)
depende_de: plan.md
---

# Resultado de `limpieza-documentacion`

## Qué se ha hecho
- **Entrada nueva:** `CLAUDE.md`, `README.md`, `ESTADO.md`, `docs/{proyecto,datos,normas-y-trampas}.md`.
- **Índices:** `_fases/INDICE.md`, `Hojas/LEEME.md`, `_archivo/LEEME.md`.
- **Archivado sin cambiar nada:** `context.md`, `requirements.md`, `roadmap.md`, `state.md`, la portada antigua, `.opencode/` y `opencode.json` → `_archivo/`. El `plan.md` suelto → `_fases/windows-legit/`.
- **Memoria del agente:** de 10 notas a 4 (3 de preferencias y 1 puntero al repositorio). Copia previa en `D:\TFG-VMs\limpieza-documentacion-2026-12-01\memoria-antes\`.
- **Copias de trabajo extra** quitadas (`wt-analisis-windows`, `wt-velociraptor`); ramas conservadas.
- Inventario de lo salvado y descartado: `inventario.md`.

## Verificación (criterios del plan)
| # | Criterio | Resultado |
|---|---|---|
| 1 | Datos intactos | **Cumple.** De 10 312 ficheros (seguidos e ignorados por git): 11 movidos con contenido idéntico, ninguno desaparecido, y en su sitio solo cambian `README.md` (la original está archivada, idéntica) y el `plan.md` de este bloque (su estado). El resto de diferencias son ficheros nuevos. Tampoco cambian en `Dataset/`, `Soporte/`, `Bitacora/`, `_artefactos/` ni informes antiguos; en `Hojas/` solo se añade `LEEME.md` |
| 2 | Pruebas automáticas | **Cumple.** 575 pasan antes y después. El comprobador de huellas del proyecto: 2 368 citas, 0 desajustes (pasado al final) |
| 3 | Nada perdido (revisor independiente) | **Cumple tras corregir.** Encontró omisiones y errores; ver abajo |
| 4 | Prueba del agente nuevo (10 preguntas, «todas bien y sin dudas») | **No se cumplió a la primera.** 1.ª pasada: 5 seguras y 5 con dudas. Corregido. 2.ª pasada (solo esas 5, otro agente): 4 seguras y 1 con dudas, por un dato erróneo del mapa del 29-nov. Corregido con avisos en los documentos que llevan a él. **Esa última corrección no se ha vuelto a probar con otro agente** |
| 5 | `CLAUDE.md` + `ESTADO.md` ≤ 150 líneas | **Cumple** (79) |
| 6 | Enlaces | **Cumple.** Ninguno roto |

Matiz de las pruebas con agentes: a los dos que empezaban de cero les llegó cargado el índice de la memoria, así que no partían totalmente de cero.

## Lo importante que ha salido
1. **Wazuh Linux a nivel 7+:** el «2 de 55» no se sostiene (1 como mucho, y dudoso). Comprobado en las alertas originales. Estaba dado por bueno en el mapa del 29-nov. → `correcciones.md` §1.
2. **Mapa del 29-nov:** Wazuh Windows descartaba **13** tipos de evento de Security, no 5. → `correcciones.md` §2.
3. Del revisor, incorporado: control contra el enmascaramiento antes de C2/C3; pendientes sin anotar (acciones por caso vacías en las tablas vigentes, perfiles de Velociraptor, Excel con tablas antiguas); límites y hallazgos para la memoria; trampas; una frase sobre los dudosos que se entendía al revés; carpetas sin copia.

## Cambios sobre el plan
- Se archivó antes de escribir los documentos nuevos (orden de los pasos 2 y 3), y el inventario se escribió al final.
- Además de índices, se añaden en la carpeta del bloque `correcciones.md` y los comprobadores.
- La carpeta temporal de trabajo se borró sola a mitad; la foto inicial estaba guardada fuera y no se perdió.

## Lo que no se ha hecho
No se ha recontado nada, ni cambiado tablas o métrica, ni encendido máquinas virtuales (solo se listaron sus fotos). Las cifras de Velociraptor en `docs/datos.md` salen de sus informes (el revisor las cotejó con ellos), no se han recalculado desde el crudo en este bloque.

## Cómo repetir las comprobaciones
En `comprobadores/` (solo leen), desde la raíz: `comparar.py <foto_antes.tsv> <foto_despues.tsv>` (la foto inicial está en `D:\TFG-VMs\limpieza-documentacion-2026-12-01\`; el punto de partida en git es la marca `antes-limpieza`), `enlaces.py`, `linux_n7.py`, `linux_n7_crudo.py`.
