---
nombre: Recuento de los ataques de Wazuh con una sola regla (Linux y Windows)
fecha: 2026-12-01
estado: APROBADO para planificar, ejecutar y verificar (el usuario lo deja en manos del agente). Sin ejecutar.
depende_de: _fases/velociraptor-windows/mapa.md · _fases/limpieza-documentacion/correcciones.md
---

# Plan: `recuento-wazuh`

## Para qué
Volver a decidir, **con una sola regla y un solo programa para Linux y Windows**, qué avisos ya guardados cuentan como detección del ataque, y rehacer las tablas. **Prioridad: que sean comparables.** Sin encender máquinas ni repetir ataques. La misma regla servirá después para Velociraptor.

## Revisado antes de diseñar (datos y programas, 1-dic)
| # | Lo encontrado | Consecuencia |
|---|---|---|
| 1 | Las hojas de «qué cuenta» no siguen el mismo criterio: en Linux nombran el programa del ataque (121 señales, ningún intérprete `sh/bash/dash`); en Windows las **54** aceptan `powershell.exe` y `cmd.exe` | Hay que rehacerlas con un criterio común |
| 2 | El programa antiguo, además, daba por detección cualquier aviso que no hubiera salido en las 72 h (`novel`), sin mirar quién lo causó | Se elimina esa puerta |
| 3 | En Linux los guiones lanzan muchos programas de comprobación (`date` en los 55, `sleep` en 44…). En Windows las comprobaciones se hacen dentro de PowerShell | Contar «todo lo que lanza el guion» **no es comparable**: Linux detectaría todo por `date` |
| 4 | Windows tenía vigilancia de ficheros **en tiempo real sobre `C:\lab-attack`**; en Linux esa vigilancia solo miraba carpetas del sistema. Linux, a cambio, tiene reglas de auditd que avisan de ficheros en las carpetas del laboratorio | Los avisos de «fichero tocado» en carpetas del laboratorio se tratan igual en los dos |
| 5 | Windows registra además el **texto** de los guiones PowerShell (4104); Linux no tiene equivalente | Diferencia real: se declara y se da la cifra sin él |
| 6 | Están todos los eventos crudos; en la ventana canónica de los 109 casos se localiza **exactamente un** proceso del guion | Se puede seguir el rastro de cada aviso |
| 7 | La métrica congelada (§7 y §9.1) incluye como punto fijo el orden con que se decide qué es detección | Cambiarlo **obliga a declararlo y dar las dos cifras** |

## La regla (`pertenencia causal`, v1)
> Un aviso cuenta como detección **solo si lo que describe lo causó la parte de ataque del guion.**

Se aplica en este orden. «Guion» = `bash ATAxxx_ataque*.sh` (padre `systemd`) / `powershell -File ATAxxx_ataque.ps1` (padre `cmd run.cmd`).

| Paso | Se descarta o decide | Cómo |
|---|---|---|
| R1 **Origen** | Fuera: lo hecho por nuestra conexión y preparación, el lanzador, **el propio arranque del guion**, la limpieza y lo que hace el sistema por su cuenta | Árbol de procesos, con los eventos crudos |
| R2 **Hora del suceso** | Avisos sin proceso: fuera si lo que describen ocurrió antes de arrancar el guion o después del final de la ventana. Se usa la hora **del suceso** (modificación del fichero, hora del registro), no la del aviso | Si no trae hora, pasa a R5 |
| R3 **Avisos de programa** («se ha ejecutado X») | Cuenta **solo si** el programa lo lanzó el guion (él o sus descendientes) **y** X está en la lista de programas de la técnica de ese caso. Los intérpretes de los guiones (`sh`, `bash`, `dash`; `cmd.exe`, `powershell.exe`) **nunca** están | Listas: instrucción A |
| R4 **Ficheros del laboratorio** | No cuentan los avisos cuyo significado es «se ha creado, cambiado o borrado un fichero» cuando está en una carpeta que creamos para el experimento (`lab-attack`, `lab-legit`), en **los dos** sistemas | Vigilancia FIM, auditd y Sysmon de ficheros |
| R5 **Resto de avisos** | Antes se quita el **fondo**: el mismo aviso sobre el mismo objeto (quitando el número de caso) en **3 o más casos** distintos de la misma plataforma. Lo demás son **candidatos** que juzgan dos evaluadores | Juicios: instrucción B |

**Sin criterio mío en las decisiones de juicio:** las listas de R3 y los juicios de R5 los hacen **dos evaluadores independientes y a ciegas**. La cifra **principal** cuenta solo lo que **los dos** aprueban; la **alta** cuenta lo que apruebe **cualquiera**. Yo no desempato.

**Ya no habrá avisos «dudosos» pendientes:** cada aviso queda decidido por la regla (una duda de un evaluador es «no» en la principal y «sí» en la alta). No equivale a una revisión humana y se declara.

## Comparabilidad: Linux ↔ Windows
| Punto | Linux | Windows | Trato |
|---|---|---|---|
| Regla y programa | el mismo | el mismo | Solo cambia cómo se lee cada registro |
| Quién hace listas y juicios | los mismos dos evaluadores, misma instrucción | | |
| Información que ven | guiones sin líneas de comentario | igual | Los de Linux estaban mucho más comentados |
| Intérpretes excluidos | `sh`, `bash`, `dash` | `cmd.exe`, `powershell.exe` | Es la convención que ya seguía Linux; `plan.md` de la ventana Windows (M-23, 15-nov) ya pedía no contar el envoltorio |
| Aviso genérico de programa | `80792` | `67027` y similares | Cuentan igual, solo para programas de la lista |
| Cosas que no abren un programa | órdenes internas de bash | *cmdlets* y .NET | En ambos solo se ven por sus efectos |
| Texto de los guiones | no existe | 4104 | **Distinto.** Cuenta (es parte de la telemetría de serie definida) y se da la variante sin él |
| Ficheros del laboratorio | auditd | vigilancia en tiempo real y Sysmon | Fuera en los dos (R4) |
| Vigilancia de carpetas del sistema y registro | de fábrica | de fábrica (incluye registro) | Entra por R2 y R5 |
| Repeticiones y ventana canónica | métrica §8 | igual | Sin cambios |
| Tablas y fórmulas | mismos programas | | Sin cambios |

## Variantes (se calculan igual en los dos; se fijan ahora)
| Código | Qué cambia respecto a la principal |
|---|---|
| `publicada` | La cifra actual (v2), sin tocar |
| `principal` | La regla |
| `alta` | Basta un evaluador (listas y juicios) |
| `con-interpretes` | Cota por arriba: cuentan además los avisos de programa de **cualquier** intérprete que el guion abra como proceso aparte |
| `con-ficheros-lab` | Sin R4 |
| `sin-texto-de-guiones` | Sin avisos basados en el texto de PowerShell |
| `hojas-linux-originales` | Linux con las listas escritas **antes** de atacar (control de calibración) |

**Control de calibración:** si la instrucción A, aplicada a ciegas, reproduce en Linux las listas que se escribieron antes de atacar, el mismo criterio es fiable para Windows. Se informa del acuerdo (programas y casos).

## Sesgo, declarado
La regla se escribe **después** de ver datos (el mapa del 29-nov y el inventario de clases de aviso de hoy). Frenos: texto y criterios fijados y subidos **antes** de contar; evaluadores ciegos; sin desempate mío; variantes fijadas ahora; cifra antigua al lado. **Si tras ver los totales hubiera que cambiar algo, se declara el cambio y se dan las cifras de antes y después.** Conviene contárselo al tutor.

## Pasos (y criterio para seguir)
| Paso | Qué | Criterio |
|---|---|---|
| 0 | Foto de huellas de todo el repositorio y de las carpetas de datos crudos; pruebas en verde | Anotado |
| 1 | Carpeta ciega con los 118 guiones (64 Linux, con las 9 versiones de repetición, y 54 Windows) sin comentarios. Dos evaluadores, instrucción A | Todos los guiones respondidos por los dos |
| 2 | Programa de rastro (`procedencia`) para los dos sistemas, con pruebas | **236 de 236** ventanas con exactamente un proceso del guion; todo aviso con proceso queda atribuido o listado |
| 3 | R1–R4 y fondo de R5; lista de candidatos y lista de lo descartado como fondo | Cada aviso de las 236 ventanas en un solo grupo |
| 4 | Dos evaluadores, instrucción B | Todos los candidatos respondidos por los dos |
| 5 | Programa de recuento: auditados nuevos `linux_v3/` y `windows_v3/` (mismas 15 columnas) y variantes | Mismas alertas que en v2, una a una; determinista (dos pasadas, misma huella) |
| 6 | Tablas `_v3` con los **programas de tablas de siempre** (T2, T4, T5, doble uso, comparación) y anexo de la métrica | Cabeceras con huellas |
| 7 | Verificación | Apartado siguiente |
| 8 | Documentos, resultado, commit y push | |

## Verificación (fijada antes)
1. **Invariantes** comprobados por programa: ningún aviso contado viene de la preparación, el lanzador o el arranque; todo aviso de programa contado está en la lista; todo otro aviso contado tiene dos juicios guardados; ningún aviso de fichero del laboratorio en la principal.
2. **Segunda implementación independiente:** otro agente, con la regla, las listas y los juicios, pero **sin ver mi programa**, calcula qué casos se detectan en cada sistema (niveles 0, 3, 7, 10 y 12). Debe coincidir caso a caso; cada diferencia se explica y, si es un fallo, se corrige.
3. **Muestra a mano** (semilla fija): 20 avisos contados y 20 descartados por sistema, comprobados contra el crudo.
4. **Fondo:** revisar la lista de lo descartado como fondo en busca de objetos propios de una técnica.
5. **Casos delicados** uno a uno: reinicios (ATA038, ATA067), ataques que actúan a través de otro servicio (ATA021 y equivalentes), cuentas (ATA024, ATA065).
6. **Repeticiones:** la misma regla en las dos; los casos que no coincidan se marcan como manda la métrica.
7. **Nada original cambia:** auditados, tablas, hojas y crudo de antes, idénticos; solo hay ficheros nuevos y los documentos de estado.
8. **Pruebas:** las 575 existentes y las nuevas, en verde; comprobador de huellas coherente.

## Riesgos
- **Cifras mucho más bajas en Windows.** Es un resultado posible; no se ajusta la regla para evitarlo.
- **Evaluadores no del todo ciegos** (son agentes con acceso al disco): se les limita a su carpeta y se declara que no se puede impedir técnicamente.
- **Fondo demasiado agresivo o corto:** verificación 4.
- **Pocos casos de Linux cambian por la regla nueva** respecto a las hojas originales: se informa uno a uno.

## Lo que NO es
No repite ataques ni toca máquinas; no cambia el crudo, las hojas, los auditados ni las tablas v1/v2; no cambia fórmulas, casos ni ventanas; no recalcula las falsas alarmas de las 72 h (allí todo aviso cuenta, no hay que atribuir); no añade reglas C2/C3; no empieza Velociraptor Windows.
