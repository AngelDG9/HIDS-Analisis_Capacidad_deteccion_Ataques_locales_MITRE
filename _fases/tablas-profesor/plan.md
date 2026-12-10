# Bloque `tablas-profesor` — resultados con la forma de la plantilla del profesor

**10-dic-2026.** Objetivo: presentar los resultados con la forma de la plantilla del profesor.

## Qué faltaba frente a la plantilla (comprobado hoja a hoja con `_recursos/reuniones/03/`)
1. La plantilla pone **todas las herramientas lado a lado**; nuestras T1–T5 son solo de Wazuh. Velociraptor no tiene T2–T5.
2. La T2 de la plantilla resume **por técnica**; la nuestra va caso a caso.
3. Una hoja de T2, T4 y T5 **por nivel de gravedad**; fórmulas vivas en T4.
4. Faltan `RuleSets`, `(A) Ataques`, `(B) Legitimo` y los totales por táctica de la Tabla 1.

## Qué se hace
Programa nuevo `tablas_profesor.py` (sustituido esa tarde por `excel_global.py`) → `Estudio-Comparativo/` (Tabla 1; Tablas 2–5 de Linux y de Windows).
- Columnas: Wazuh C0 · Wazuh C1 · Wazuh + reglas externas · Velociraptor + reglas externas · Velociraptor + reglas externas + sensores propios.
- Niveles emparejados, como en la plantilla: Wazuh ≥0/3/7/10/12 ↔ externas ≥bajo/bajo/medio/alto/crítico.
- Fórmulas, unidades y poda: las de la **métrica congelada** (`metrica_hids.py`, `tabla5_pruning.py`), sin cambios.
- **Cálculo nuevo:** FPR, GM y poda de las reglas externas, con los avisos ya guardados de las 72 h. Unidad legítima = evento propio de cada HIDS (métrica §2: no comparable en crudo entre HIDS).
- Nada de experimentos nuevos ni de tocar `Hojas/`, `Dataset/` o `_fases/` antiguos.

## Cómo se comprueba
- Wazuh: cada cifra igual a T2–T5 v4.
- Reglas externas: casos iguales a `deteccion_c3.csv`; falsas alarmas iguales a `falsas_alarmas_c3.csv`.
- Fórmulas del Excel recalculadas con LibreOffice e iguales a las de Python.

## Registro
- **10-dic:** hecho. `tablas_profesor.py` (ya retirado) → `Estudio-Comparativo/` (3 Excel). Comprobado: Wazuh idéntico a T2–T5 v4 (incluida la poda, rehecha desde cero); reglas externas iguales a `deteccion_c3`, `falsas_alarmas_c3` y `t4_reglas_externas` (90 cifras); 650 celdas de T4 recalculadas con LibreOffice sin errores; eventos de Velociraptor Linux = 247 309, como constaba.
- Corregido al revisar: en la Tabla 1, las P1 con ataque en Linux son 54 (por etiquetas salían 48).
- La FPR de las reglas externas usa como unidad los eventos que las reglas pueden leer; con los sensores propios hay más eventos y la FPR baja aunque las falsas alarmas sean las mismas: comparar **por hora**.
- **10-dic, tarde (requisito: un Excel global):** los dos libros por sistema se sustituyen por **uno** (`excel_global.py`) con 12 conjuntos de reglas (cada colección externa por separado, y Wazuh + externas sumadas).
- **Corregido tras auditoría independiente:** en las reglas externas las alertas de ataque contaban repetidas (Windows, sucesos de PowerShell; Linux con sensores, auditd+EBPF) → `c3_sin_dobles.py`; los casos detectados no cambian. Cinco casos de Linux llevaban la técnica madre en vez de la subtécnica (59 técnicas, no 63); ATA001 es Atomic **adaptado** (6/27/76). Reglas base de Wazuh activas: 4468 (4471 contaba 3 comentadas); cifra corregida después a 4466. C0 no es «auditd apagado»: es sin las reglas de Wazuh sobre auditd.
