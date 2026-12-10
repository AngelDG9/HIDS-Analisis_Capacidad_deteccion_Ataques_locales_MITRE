---
nombre: Velociraptor Windows - mapa previo (como se hizo todo lo anterior)
fecha: 2026-11-29
estado: REVISION terminada. No es un plan. No se ha montado, atacado ni recontado nada.
depende_de: _fases/velociraptor-v1l-comprobacion/plan.md
---

# Mapa antes de Velociraptor en Windows

> **Actualizado el 1-dic (tarde):** la medida de **Wazuh Windows ya está completa** (54 casos ejecutados, bloque `repetir-windows`; [resultado](../repetir-windows/RESULTADO.md)). Donde este mapa dice que «hay que repetir 10 casos», **ya está hecho**. Para la campaña de Velociraptor Windows hay un molde probado: `orquestar_repeticion_windows.py` (copia el material de cada caso antes de t0, control de validez con `validez_ataques.py`, registros de los receptores y comprobaciones de «misma máquina»). Material de los ataques: `D:\TFG-VMs\material-windows\`.

## 0. Resumen

| Parte | Cómo está |
|---|---|
| Datos originales guardados | Han servido para comprobarlo todo. No se ha tocado ninguno |
| Wazuh Linux, ataques | El **53 de 55 se sostiene**. El **2 de 55 en nivel alto, no** *(corregido el 1-dic)* |
| Wazuh, 72 h de actividad normal | **Las acciones están**: Linux 504 de 504; Windows 501 de 504 |
| **Wazuh Windows, ataques** | **El recuento está mal.** El «54 de 54» no se puede defender tal como está |
| Velociraptor Linux, ataques | **Se sostiene** en la comprobación hecha |
| Máquina Windows | Revisada por dentro en una copia. La original, intacta |

El fallo está en **cómo se contaron** los avisos, no en lo que se grabó. **Se puede recontar con lo guardado:** sin repetir ataques ni encender máquinas.

**Corregido el 1-dic:** esto vale para el recuento, pero **no para tener la medida completa**: en 10 de los 54 casos de Windows el ataque **no llegó a ejecutarse** (no se había mirado la salida de los guiones). Hay que repetirlos. Ver [`../recuento-wazuh/RESULTADO.md`](../recuento-wazuh/RESULTADO.md) §1.

## 1. Cómo se ha revisado
- Leyendo programas y datos originales, no solo documentos.
- Las acciones de las 72 h se han buscado una a una, con el texto exacto de cada orden, en lo que grabó Wazuh.
- Para cada aviso que contaba como detección se ha mirado **qué programa lo provocó y quién lo había lanzado**.
- El fallo de Windows lo revisó además un **segundo revisor** que no conocía el resultado y usó su propio método. Coinciden: en tres de los grupos del reparto difieren en un solo aviso, y los totales y las conclusiones son los mismos. Las cifras del apartado 2.1 son las del segundo revisor.
- La máquina Windows se miró en una **copia**. La original tiene los mismos 35 ficheros (nombre, tamaño y fecha) y sus 9 fotos (*snapshots*).

## 2. Wazuh Windows: qué pasa
Publicado: **54 de 54** ataques detectados (cualquier nivel) y **0 de 54** en nivel alto (7 o más).

### 2.1 De dónde salen los 849 avisos contados (54 ataques x 2 repeticiones)
| Quién provocó el aviso | Avisos | ¿Es el ataque? |
|---|---:|---|
| **Nuestras órdenes de preparación** (comprobar que el fichero se copió bien, crear la tarea que lanza el ataque). Ocurren **antes** de lanzarlo | 437 | No |
| El lanzador (la ventana de comandos que arranca el ataque) | 216 | No |
| El arranque del guion del ataque. Saldría igual con un guion vacío | 108 | No |
| Lo que hace el propio ataque después | 40 | **Sí** (con matices: 14 de 20 por repetición son un aviso genérico) |
| Piezas de decorado del ataque (víctima o servicio de juguete) | 10 | No |
| Servicios normales de Windows tras un reinicio (ATA067) | 38 | No |

### 2.2 Cuántos ataques quedan
| Qué se cuenta | Ataques de 54 |
|---|---:|
| Tal como está publicado | 54 |
| Quitando nuestra preparación | 54 |
| Quitando además el lanzador | 53-54 (solo por el arranque del guion) |
| Solo lo que ocurre después de arrancar el guion | **12** |
| Solo lo que es de verdad el comportamiento del ataque | **7** |

### 2.3 Y al revés: avisos buenos que NO se contaron
| Ataque | Aviso de Wazuh | Nivel |
|---|---|---:|
| ATA071, ATA104 | Captura de pantalla | 14 |
| ATA093 | Compresión de ficheros para llevárselos | 10 |
| ATA065 | Cuenta de usuario borrada (es el ataque en sí) | 8 |
| ATA062, ATA066, ATA095 | Ficheros del ataque cambiados o borrados | 7 |
| ATA072 | Lectura del portapapeles | 4 |
| ATA063 | Borrado de copias de seguridad de Windows (solo como aviso genérico de programa) | 3 |

Casi todos quedaron en «dudoso». Así que el **0 de 54 en nivel alto tampoco es correcto**.

**Trampa:** hay un aviso de **nivel 15** (regla 92213) en los 54 ataques que **no debe contar**: salta porque PowerShell crea un fichero temporal propio al arrancar. El cierre de Wazuh avisaba de que las 414 dudosas de nivel alto podían subir el resultado: **no se pueden aceptar en bloque**.

**Recuento orientativo del segundo revisor, hecho a mano: unos 18 ataques.** No es una cifra válida; puede ser otra al recontar con una regla escrita.

### 2.4 Por qué pasó
1. Cada ataque tiene una hoja que dice qué avisos cuentan. En Linux nombra **la herramienta del ataque** (openssl, curl...). En Windows, las 54 admiten **cualquier ventana de comandos o PowerShell que mencione la carpeta del ataque**, y la describen como «lanzador».
2. Nuestras órdenes de preparación **mencionan esa carpeta**.
3. El 21-nov se movió el inicio de cada ventana al momento del lanzamiento para incluir el lanzador. Wazuh sella los avisos **1-2 s tarde**, así que se colaron las órdenes anteriores.
4. El 15-nov ya se había escrito (`plan.md`, M-23) que el lanzador no debía contar, pensando en la versión antigua. En la versión nueva **no se aplicó** ni se recalcularon las comparaciones.
5. La contrarrevisión del 21-nov comprobó las sumas y dijo expresamente que **no podía comprobar si la clasificación era correcta**.
6. La auditoría del 24-nov no lo detectó. El 29-nov, antes de revisarlo, se dio por hecho que Wazuh ya filtraba el ruido y que Velociraptor debía contarse igual: **para Windows era falso**.

### 2.5 A qué afecta
- **Sí:** tablas de ataques de Windows (detección, precisión, F1, GM y las que salen de ellas), la comparación Linux-Windows, y las columnas de «primer aviso» y «tiempo hasta detectar» (en 52 de 54 el primer aviso es de nuestra preparación).
- **No:** ataques de Linux (este fallo concreto; su nivel alto tiene otro, apartado 3), avisos en las 72 h normales (su recuento no usa estas hojas; **no** se ha vuelto a auditar desde cero), datos originales y máquinas.

## 3. Wazuh Linux: el 53 de 55 se sostiene; el nivel alto, no
- **53 de 55** aunque se cuente **solo** lo que lanzan los programas del propio ataque.
- **Corregido el 1-dic:** aquí ponía que en nivel alto seguían los 2 de 55 como cambios reales. **Era erróneo**; se escribió sin mirar los avisos originales. Mirados: queda **1 como mucho, y dudoso**. Detalle: [`../limpieza-documentacion/correcciones.md`](../limpieza-documentacion/correcciones.md) §1.
- Se cuelan 37 avisos con la marca de nuestra sesión (parte es preparación y parte efecto del propio ataque, como una tarea programada). Quitarlos **no cambia** el resultado.
- Ya sabido y escrito (M-22): 49 de los 53 se apoyan solo en el aviso genérico «se ha ejecutado un programa». Es limitación a declarar, no un fallo.

## 4. Acciones de las 72 h
- **Linux: 504 de 504** encontradas con su texto exacto.
- **Windows: 501 de 504** encontradas, y no sobra ninguna orden del simulador. Las 3 que faltan (dos el 17-nov y una el 19-nov) son la primera o la última de un tramo horario. **No se sabe** si el simulador no las lanzó o no quedaron grabadas.
- Cierra la duda de la auditoría del 24-nov (en Windows no se guardó la lista de acciones).

## 5. Velociraptor Linux: cómo se hizo y comprobación
- Mismos 55 ataques x 2, mismo lanzador, cada ventana desde una foto limpia; la misma máquina sin Wazuh y con el mismo registro de Linux (auditd).
- Dos «ojos»: auditd (el principal para comparar: mismo origen que Wazuh) y el propio de Velociraptor (EBPF).
- Mide **si queda huella** del ataque, no si avisa (no trae reglas de comportamiento).
- Usa las mismas hojas que Wazuh Linux.
- Comprobación nueva: contando solo los procesos del propio ataque, **54 de 54** en las dos repeticiones (el caso 55 no tiene señal de programa, declarado desde antes). Hecha **solo con el ojo EBPF**.
- 72 h: la misma receta, 504 acciones comprobadas, ventana válida.

## 6. Máquina Windows (vista por dentro, en la copia)
Las dos fotos que importan: `lab-listo-windows-ataques-gui` (ataques) y `lab-listo-windows-legit-v2` (72 h).

| Dato | En las dos fotos |
|---|---|
| Sistema | Windows 10 Pro 22H2 (19045) |
| Sysmon (grabador detallado de Microsoft) | 15.22, misma configuración (huella `055FEBC6...C87162`) |
| Agente Wazuh | 4.14.7, mismo fichero de configuración |
| Qué leía Wazuh | Registros Security (quitando **13** tipos: 5145, 5156, 5447, 4656, 4658, 4663, 4660, 4670, 4690, 4703, 4907, 5152 y 5157; *corregido el 1-dic, ponía 5*), System, Application, Sysmon y PowerShell; y vigilancia de ficheros y registro |
| Registro de Windows | Anota cada programa con su orden completa y el contenido de los guiones PowerShell |
| Antivirus / actualizaciones / internet | Antivirus parado, actualizaciones bloqueadas por política, tarjeta de internet desconectada |
| Entrada | Sesión de `angel` automática |
| Tamaño de los registros | 20 MB (64 Sysmon, 15 PowerShell), se pisan al llenarse. En las 72 h de Wazuh se **ampliaron al empezar**: habrá que repetirlo |
| Diferencias | Servicio de actualizaciones: manual en la de ataques, desactivado en la de 72 h. El simulador solo está en la de 72 h |

## 7. Qué significa para Velociraptor Windows
**Borrador de equivalencia** (la tabla definitiva va en el plan):

| Punto | Igual / distinto | Por qué |
|---|---|---|
| Ataques, repeticiones, lanzador | Igual | Comparación directa |
| Máquina | Igual, quitando Wazuh y poniendo Velociraptor | Único cambio |
| Versión de Velociraptor | Igual que en Linux (0.77.3; el programa de Windows ya está descargado) | |
| Ojo principal | Copiar **los mismos registros** que leía Wazuh | Equivale a auditd en Linux |
| Segundo ojo | Sensores propios de Velociraptor en Windows (ETW) | Equivale a EBPF. **Hay que probarlos** |
| Vigilancia de ficheros propia de Wazuh | **Distinto** | No es un registro de Windows; habrá que ver qué lo cubre |
| Corte de las ventanas | Por la hora en que ocurrió cada cosa, y solo lo del propio ataque | Que no entre nuestra preparación |
| Hojas de «qué cuenta» | **Hay que corregirlas** | Con las actuales, Velociraptor «vería» 54 de 54 solo por nuestro lanzador |
| 72 h | Misma receta (504), registros ampliados, criterios de validez como en Linux | |

**Trampa:** la pieza ya hecha de Velociraptor para leer Sysmon (`Windows.Sysinternals.SysmonLogForward`) **puede desinstalar y reinstalar Sysmon** con una configuración bajada de internet si no coincide la huella. No usarla tal cual: cambiaría la máquina.

## 8. Orden recomendado
1. **Bloque nuevo: recontar Wazuh Windows.** Sin máquinas ni ataques. La regla se escribe y se aprueba **antes** de recontar, parecida a la de Linux: solo cuenta lo que provoca el propio ataque. Las cifras antiguas se conservan y se enseñan al lado. Hay que declarar que la regla se escribe **después** de haber visto los datos.
2. **Después, `velociraptor-windows`** (plan, montaje, ojos, piloto, ataques, 72 h).

**Por qué en ese orden:** las dos herramientas se miden con las mismas hojas. Conviene fijarlas **antes de ver datos de Velociraptor Windows**, para que nadie pueda decir que se ajustaron a favor de una.

## 9. Lo que este mapa NO cubre
- No se han vuelto a auditar desde cero las cifras de falsas alarmas de Wazuh.
- No se han revisado las versiones antiguas de ataques (lanzados por conexión remota).
- La comprobación nueva de Velociraptor Linux no incluye auditd.
- Nada de Velociraptor Windows se ha probado en marcha.
- No se sabe por qué faltan las 3 acciones de Windows.
- El «unos 18» es orientativo.

## 10. Cómo repetirlo
En `_artefactos/scripts/` (solo leen): `mapa_origen_detecciones_windows.py <carpeta_salida> [--todas]`, `mapa_origen_detecciones_linux.py <carpeta_salida>`, `mapa_acciones_wazuh_windows.py`, `mapa_acciones_wazuh_linux.py`, `mapa_vr_linux_solo_arbol.py`.
Fuera del repo, en `D:\TFG-VMs\mapa-velociraptor-windows\`: listas aviso por aviso, programas del segundo revisor, lo leído dentro de la máquina Windows y el programa que lo leyó.
Copia de la máquina: `D:\TFG-VMs\revision-vr-windows\` (21 GB, apagada; la original no se usó).
