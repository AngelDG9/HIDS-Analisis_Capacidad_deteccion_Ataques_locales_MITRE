---
nombre: ¿Estamos haciendo las cosas bien? (parada y autoevaluacion antes de repetir ataques)
fecha: 2026-12-01
estado: HECHA. Solo lectura de datos; no se ha cambiado ningun resultado.
depende_de: _fases/recuento-wazuh/RESULTADO.md
---

> **Nota (1-dic, noche):** este documento describe el estado **antes** de repetir. Lo que se hizo y su resultado: [`RESULTADO.md`](RESULTADO.md). Las cifras de aquí («19 de 44», «11 de 44») son las del recuento v3; las vigentes son las del v4.

# Autoevaluación

Pedida por el usuario antes de planificar la repetición. Cifras: `comprobadores/comparabilidad.py` (salida en `comparabilidad_salida.txt`), sobre el recuento principal.

## Respuesta corta
- **No se está perdiendo el tiempo:** se guardó todo el crudo, y por eso cada error se ha podido encontrar y arreglar sin rehacer lo anterior.
- **La regla es comparable. La cifra «Linux 53 frente a Windows 19» no lo es**, y presentarla sola llevaría a una conclusión falsa.
- **Rigor:** el recuento está verificado, pero faltan controles de validez.

## 1. Qué miden de verdad los totales
### 1.1 Dependen de cómo están escritos los ataques
| Casos ejecutados | Linux (55) | Windows (44) |
|---|---:|---:|
| La técnica abre otro programa | 54 → detectados **53** | 5 → detectados **5** |
| Todo se hace dentro del intérprete del guion | 1 → detectados 0 | 39 → detectados **14** |

La detección «a cualquier nivel» sigue casi exactamente a si el ataque abre un programa. Nuestros guiones de Linux usan programas (como es natural en `bash`); los de Windows usan sobre todo órdenes internas de PowerShell. Es en parte propio de cada sistema y en parte **una decisión nuestra al escribirlos**; con estos datos no se pueden separar.

### 1.2 «Detectado» incluye avisos que saltan igual sin ataque
Quitando las reglas que **también saltaron en las 72 h normales** de cada sistema (es la variante *Generalized Conservative* de la T5, ya en el método):

| | Linux (55) | Windows (44 ejecutados) |
|---|---:|---:|
| Alguna alerta causada por el ataque | 53 (96 %) | 19 (43 %) |
| Con una regla que **no** salta en actividad normal | **3 (5 %)** | **11 (25 %)** |
| Nivel 7 o más | 1 (2 %), dudoso | 6 (14 %) |

**El orden se invierte.** En Linux, 50 de los 53 se apoyan solo en reglas que también saltan sin ataque (sobre todo «se ha ejecutado un programa», 236 277 veces en 72 h). Las tablas T5 v3 dan 3/55 y 11/54 (sobre 54).

Reserva: es una medida gruesa. Basta que una regla saltara una vez en 72 h para descartarla.

### 1.3 No son exactamente las mismas técnicas
45 identificadores idénticos y 9 distintos por cada lado (en parte, técnica general en un sistema y subtécnica en el otro). En las 45 comunes (7 sin ejecutar en Windows): 13 detectadas en los dos, 24 solo en Linux, 1 en ninguno.

### Consecuencia
- **No concluir que «Wazuh detecta mejor en Linux».** Los datos no lo sostienen.
- Dar **siempre las tres lecturas juntas** (tabla de 1.2), con 1.1 al lado.
- La métrica congelada mantiene su titular (cualquier nivel); lo que cambia es que **nunca se presenta solo**. Qué lectura destacar conviene decidirlo con el tutor.
- **No reescribir los ataques de Windows para que abran programas:** sería ajustar el experimento al resultado. Se declara.

## 2. Velociraptor
Las cifras actuales de Velociraptor (54 de 54 casos con rastro) miden **visibilidad**; las de Wazuh, **alertas**. **No son comparables entre sí.** Hay dos comparaciones justas: (a) visibilidad contra visibilidad, midiendo en el crudo guardado de Wazuh si el rastro estaba, con el mismo criterio; (b) alertas contra alertas, cuando Velociraptor tenga reglas. La (a) se puede hacer sin máquinas.

## 3. Huecos de rigor
| # | Hueco | Estado / qué hacer |
|---|---|---|
| 1 | **Nunca se exigió que el ataque funcionara.** Por eso pasaron 10 que no se ejecutaron. De los demás se leyó su salida, sin criterio escrito por caso | Control de validez en el plan `repetir-windows`, para los **dos** sistemas |
| 2 | **72 h normales:** se comprobó que las acciones se **lanzaron** (504 / 501 / 504), no que **funcionaran**. El simulador no guardó el resultado (columna vacía) | Pendiente. Hay pruebas indirectas (registros de la web de pruebas, ficheros creados) |
| 3 | Los dos «evaluadores independientes» son **la misma IA**: sus errores pueden coincidir y su acuerdo vale menos que el de dos personas | Que **una persona** revise una muestra de juicios |
| 4 | Ceguera no total (les llegan notas y títulos de commits) | En adelante: sin cifras en los títulos ni en las notas hasta que juzguen |
| 5 | Regla fijada después de ver datos | Declararlo y validarlo con el tutor |
| 6 | La segunda implementación comprobó el **cálculo**, usando las mismas listas y juicios: no valida los juicios | Lo cubre el punto 3 |

## 4. Qué está sólido
El crudo completo y sus huellas; las ventanas de 72 h y sus criterios de validez; Linux ejecutó sus ataques (salvo el envío final de ATA049); las tablas se regeneran idénticas desde los datos; el cálculo del recuento coincide con una implementación independiente.
