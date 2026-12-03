---
nombre: reglas-externas — capa C3 (reglas de la comunidad) sobre todo lo grabado, en los dos HIDS y los dos sistemas
version: 1
fecha: 2026-12-03
estado: PLAN (pedido por el usuario el 3-dic: «no hacemos reglas propias; cogemos conjuntos de reglas publicados y probamos cómo se comporta todo, Velociraptor y Wazuh, Windows y Linux»)
depende_de: docs/proyecto.md (configuraciones C0–C3) · Soporte/Metrica/metrica_hids.md + anexo_pertenencia_causal.md · _fases/recuento-wazuh/ (regla R1–R5) · prueba provisional de Sigma en Velociraptor Linux (29-nov)
---

# Capa de reglas externas (C3)

## 1. Qué es y qué no
- **Es C3** de la métrica (C3 = reglas **externas**). **No hay C2** (reglas propias): decisión del usuario. Se declara.
- Velociraptor de fábrica **no avisa** de nada: sin esta capa no tiene detecciones ni falsas alarmas. Wazuh sí (C1, ya medido).
- **Nada se vuelve a ejecutar:** las reglas se aplican **fuera de línea al crudo ya guardado** (ataques y 72 h normales). Así las cuatro combinaciones se miden con los mismos datos que ya están verificados.

## 2. Conjuntos de reglas (versiones fijadas con su huella; no se elige ni se ajusta ninguna regla a mano)
| # | Conjunto | Para | Por qué |
|---|---|---|---|
| S1 | **SigmaHQ «core»** (`rules/`, commit `ddf1d4f…` del 28-nov, ya descargado) | Windows y Linux | El estándar abierto de reglas de detección; independiente de cada HIDS |
| S2 | **SigmaHQ «threat hunting»** (`rules-threat-hunting/`, mismo commit) | Windows y Linux | Reglas amplias, pensadas para buscar; dan el extremo «más avisos, más ruido» |
| S3 | **Hayabusa** (`Yamato-Security/hayabusa-rules`, versión fijada) | Windows | Conjunto curado para registros de Windows; es **el que usa Velociraptor** en su detección Sigma integrada |
Cada conjunto se lee **con tres umbrales** por el nivel de la regla (todas · `medium`+ · `high`+), igual que en Wazuh se leen niveles 0/7/10/12.
**Fuera (declarado):** reglas de comunidad en formato Wazuh (p. ej. SOCFortress): solo sirven para Wazuh, necesitan su máquina y no tienen equivalente en Velociraptor. Se nombran como trabajo futuro.

## 3. Cómo se aplican (igual para los cuatro)
- **Un solo motor:** `sigma()` de Velociraptor 0.77.3, sin servidor, sobre el crudo guardado (probado el 29-nov en Linux).
- **Los datos de cada HIDS, convertidos al mismo formato de evento:**
  - Windows · Wazuh: los `archives` (registros de Windows tal como los envió el agente). Windows · Velociraptor: los `.evtx` subidos (y, aparte, ETW).
  - Linux · Wazuh: los `archives` (auditd). Linux · Velociraptor: `audit.log` subido (mismos bytes que leía Wazuh) y EBPF aparte.
  - Mismo «diccionario» de campos y de fuentes (el de Velociraptor para registros de Windows; auditd → creación de procesos en Linux, como en la prueba del 29-nov).
- **Qué cuenta como detección:** la **misma regla de pertenencia causal (R1–R5)** que en el recuento de Wazuh, con el mismo programa: cada aviso se convierte en un «aviso» con su suceso y pasa por origen (árbol del guion), hora, listas de programas de la técnica, ficheros del laboratorio, fondo (≥ 3 casos) y **dos evaluadores a ciegas** para los candidatos. Principal = los dos; alta = uno.
- **Falsas alarmas:** los mismos conjuntos sobre las **72 h normales** de cada combinación, separando lo que provoca la instrumentación del laboratorio (latido, vigilancia), la receta y el sistema. Unidad común: **acción de GHOSTS y hora** (métrica §2).

## 4. Pasos y criterios (fijados antes de mirar resultados)
| Paso | Qué | Criterio |
|---|---|---|
| E1 | Descargar y fijar S3; huellas de S1–S3; inventario de reglas por fuente y nivel; cuántas no carga el motor y por qué | inventario guardado; 0 reglas tocadas |
| E2 | Conversor de cada fuente al evento común + ejecución del motor | **control positivo** (regla que debe saltar) y **negativo** (que no debe) en cada fuente; recuento de eventos leídos = eventos de la fuente |
| E3 | **Verificación independiente del motor:** para Windows, **Hayabusa** (otro programa) sobre los mismos `.evtx` con S3; para Linux, evaluador propio aparte (como el 29-nov) | diferencias listadas y explicadas |
| E4 | Ataques: avisos → R1–R5 → candidatos → dos evaluadores | todos los candidatos con dos juicios; invariantes del recuento |
| E5 | 72 h normales: avisos por hora y por acción, por origen | separado instrumentación / receta / sistema |
| E6 | Tablas: por combinación, conjunto y umbral: casos detectados (principal/alta), falsas alarmas, «regla que no salta en lo normal»; comparación **por técnica** | todo número sale de un programa |
| E7 | Comprobación de reproducibilidad (dos repeticiones de cada ataque) y `RESULTADO.md` | diferencias listadas |
Velociraptor Windows normal se añade cuando esté grabada su ventana (7–10 dic).

## 5. Riesgos y cómo se tratan
| Riesgo | Trato |
|---|---|
| Elegir reglas que «aciertan» | Conjuntos enteros, versión fijada antes de mirar, sin quitar ni ajustar reglas |
| El laboratorio provoca avisos (lanzador, SSH, latido) | R1 (árbol del guion) en ataques; en lo normal se separan por origen |
| Distinta riqueza de datos entre HIDS (Wazuh descarta 13 tipos de Security; Velociraptor ve el `.evtx` entero) | Es justo lo que se quiere medir: mismo «cerebro», distintos «ojos». Se declara |
| El motor de Velociraptor tenga fallos | Verificación independiente (E3) |
| Regla escrita después de ver datos | La regla R1–R5 ya existe y no cambia; los evaluadores son ciegos |

## 6. Lo que NO es
No escribe reglas propias (C2), no cambia la métrica ni las cifras de C1, no modifica Wazuh ni Velociraptor en las máquinas.
