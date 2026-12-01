---
nombre: Limpieza de la documentacion y de la forma de organizarse
fecha: 2026-12-01
estado: EJECUTADO y VERIFICADO (2026-12-01), ver RESULTADO.md. Aprobado el mismo dia. Respuestas del usuario: ya no se usa opencode; lo viejo se archiva (no se borra).
depende_de: _fases/velociraptor-windows/mapa.md
---

# Plan: `limpieza-documentacion`

## Para qué
Que una persona o un agente que llegue de cero sepa en pocos minutos **qué es el TFG, dónde está, qué vale, qué no y qué toca**, sin perder nada importante.

## Lo comprobado (1-dic)
| Qué | Dato |
|---|---|
| Documentos en git | unos 600. **358 son fichas por ataque** (109 de órdenes, 109 de resultado, 140 de ensayo previo) |
| `state.md` (el que se mandaba leer primero) | 79 KB. Último cambio 12-nov: no recoge nada posterior (ventana Windows del 17-nov, cierre de Wazuh, Velociraptor) |
| `roadmap.md` | Último cambio 10-nov: da por pendiente Velociraptor, cuya parte de Linux ya está hecha |
| `README.md`, `context.md`, `requirements.md` | Último cambio 16-oct |
| `plan.md` de la raíz | Plan de la ventana de Windows. Dice «pendiente» y nunca se archivó |
| Forma de trabajar | `README.md` y `.opencode/` describen los agentes de opencode. **No hay `CLAUDE.md`**: un agente nuevo no recibe instrucciones del repositorio |
| Normas que se contradicen con la práctica | `requirements.md` dice que `push` lo hace el humano; ahora se hace commit y push por hito |
| Lo aprendido desde mediados de noviembre | Repartido entre `_fases/`, resultados sueltos y la memoria del agente (fuera del repositorio) |
| Documentos atados por huella | 176 `.md` tienen su huella actual citada en otro fichero. Ninguno de los de la raíz |
| Carpetas de bloques | 46 en `_fases/`; 111 ficheros citan rutas de `_fases/` |
| Copias de trabajo extra | `D:\TFG\wt-analisis-windows` y `D:\TFG\wt-velociraptor`: sin commits que falten en `main` y sin cambios a la vista |

## Decisiones y por qué
1. **Se ordena la entrada; los datos no se tocan.** El lío está en los documentos para orientarse. Fichas, informes y tablas son prueba de lo hecho y muchos van atados por huella. No se mueve ni se edita nada existente en `Dataset/`, `Soporte/`, `Bitacora/`, `Hojas/`, `_artefactos/` ni en las carpetas antiguas de `_fases/`. Allí solo se **añaden** índices.
2. **Documentos de entrada nuevos, cortos, y cada dato en un solo sitio:**

| Documento | Responde a |
|---|---|
| `CLAUDE.md` | Agente: qué leer, normas fijas, qué no tocar |
| `README.md` | Persona: qué es esto y por dónde se entra |
| `ESTADO.md` | Dónde estamos, qué toca, qué está pendiente. **El único que cambia a menudo** |
| `docs/proyecto.md` | Objetivo, alcance, método, tablas, decisiones fijadas, tutor, glosario |
| `docs/datos.md` | Qué resultados **valen**, cuáles son versiones viejas, cuáles están en duda, dónde está el crudo y las copias, qué va sellado |
| `docs/normas-y-trampas.md` | Cómo se hace un bloque, cuidados (huellas, finales de línea, máquinas, contraseña) y trampas ya sufridas |

3. **Índices:** `_fases/INDICE.md` (una línea por bloque: qué fue, en qué quedó, si sigue valiendo) y un `LEEME.md` en `Hojas/` (qué tabla es la buena). Las guías de laboratorio vigentes se señalan desde `docs/datos.md`.
4. **Lo viejo de la raíz** (`context.md`, `requirements.md`, `roadmap.md`, `state.md`) va a `_archivo/` con un aviso de «histórico, no usar». El `plan.md` suelto va a `_fases/windows-legit/`. `.opencode/` y `opencode.json` van a `_archivo/` (sirven para la declaración de uso de IA). *(Se puede cambiar: ver «Falta tu respuesta».)*
5. **Memoria del agente:** lo que sea del proyecto pasa al repositorio; en la memoria quedan tus preferencias y un puntero. Se guarda antes una copia de la memoria actual en `D:\TFG-VMs\`.
6. **Copias de trabajo extra:** se quitan solo si tampoco tienen ficheros ignorados que no estén en otro sitio. Las ramas se conservan.
7. **No se fía de los documentos viejos:** cada cifra de los nuevos se comprueba contra tablas o datos, o se marca «sin comprobar». Los ataques de Wazuh Windows se marcan **«en revisión»**.

## Pasos (y criterio para seguir)
| Paso | Qué | Criterio |
|---|---|---|
| 0 | Marca en git (`antes-limpieza`); lista de huellas de **todos** los ficheros del repositorio; pasar las pruebas automáticas; comprobar que ningún programa ni sello usa lo que se va a mover | Punto de partida anotado, con sus fallos previos si los hay. Si algo usa un fichero a mover, ese no se mueve |
| 1 | Inventario: de cada documento viejo, qué se salva, dónde queda y qué se descarta con su motivo (`inventario.md` en esta carpeta). Incluye la memoria del agente | Ningún apartado de los documentos viejos sin destino |
| 2 | Escribir los documentos nuevos y los índices | Cifras comprobadas |
| 3 | Mover lo viejo a `_archivo/` | Contenido idéntico (misma huella) en la ruta nueva |
| 4 | Memoria del agente y copias de trabajo extra | Copia previa hecha |
| 5 | Verificación | Todo el apartado siguiente |
| 6 | `RESULTADO.md`, commit y push | |

## Verificación (fijada antes)
1. **Datos intactos:** comparadas las huellas de antes y después, solo cambian los ficheros de la lista del plan (nuevos y movidos). Cualquier otro cambio es fallo.
2. **Pruebas automáticas:** mismo resultado que en el paso 0.
3. **Nada perdido:** un revisor independiente compara los documentos viejos con los nuevos y lista lo importante que falte. Cada punto se recupera o se justifica.
4. **Prueba del agente nuevo:** otro agente, partiendo de `CLAUDE.md` y sin leer `_archivo/` ni esta carpeta, responde a estas preguntas. Deben salir todas bien y sin dudas:
   1. ¿Qué mide el TFG y con qué herramientas y sistemas?
   2. ¿Qué está terminado y qué falta?
   3. ¿Qué toca ahora y qué no se puede empezar sin permiso?
   4. ¿Qué resultados de ataques valen y cuáles no? ¿Por qué?
   5. ¿Cuál es la tabla buena de ataques de Linux y cuál la de Windows?
   6. ¿Dónde están los datos crudos y qué copias faltan?
   7. ¿Qué ficheros no se pueden tocar y por qué?
   8. ¿Qué hay que hacer antes de ejecutar un bloque nuevo?
   9. ¿Cuáles son las normas sobre la contraseña, las máquinas y los commits?
   10. ¿Qué trampas hay que evitar al montar Velociraptor en Windows?
5. **Tamaño:** `CLAUDE.md` + `ESTADO.md` suman 150 líneas como mucho.
6. **Enlaces:** los de los documentos nuevos funcionan.

## Riesgos
- **Perder algo al resumir.** Cubierto: nada se destruye, inventario y revisor.
- **Romper huellas** (finales de línea). No se usa `checkout`, `stash`, `reset` ni clonado; se mide en el paso 5.
- **Enlaces antiguos** a `state.md` y similares dentro de informes viejos: quedan como están (son históricos) y `_archivo/LEEME.md` dice dónde ha ido cada cosa.

## Lo que NO es
No recuenta Wazuh Windows, no monta Velociraptor, no enciende máquinas, no cambia resultados ni la métrica, no reorganiza las carpetas de datos y no escribe la memoria del TFG.

## Falta tu respuesta
1. ¿Sigues usando **opencode**? Propuesta: archivarlo.
2. Lo viejo, ¿a `_archivo/` (propuesta) o borrado? Borrado también se puede recuperar con git, pero cuesta más encontrarlo.
