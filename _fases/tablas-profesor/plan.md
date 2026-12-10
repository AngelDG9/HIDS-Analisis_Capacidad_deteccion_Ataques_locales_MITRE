# Bloque `tablas-profesor` — resultados con la forma de la plantilla del profesor

**10-dic-2026.** Encargo del autor: «encárgate de que los resultados sean lo que el profesor quiera».

## Qué falta frente a su plantilla (comprobado hoja a hoja con `_recursos/reuniones/03/`)
1. Él pone **todas las herramientas lado a lado**; nuestras T1–T5 son solo de Wazuh. Velociraptor no tiene T2–T5.
2. Su T2 resume **por técnica**; la nuestra va caso a caso.
3. Una hoja de T2, T4 y T5 **por nivel de gravedad**; fórmulas vivas en T4.
4. Faltan `RuleSets`, `(A) Ataques`, `(B) Legitimo` y los totales por táctica de la Tabla 1.

## Qué se hace
Programa nuevo `_artefactos/scripts/tablas_profesor.py` → `Estudio-Comparativo/` (Tabla 1; Tablas 2–5 de Linux y de Windows).
- Columnas: Wazuh C0 · Wazuh C1 · Wazuh + reglas externas · Velociraptor + reglas externas · Velociraptor + reglas externas + sensores propios.
- Niveles emparejados, como él: Wazuh ≥0/3/7/10/12 ↔ externas ≥bajo/bajo/medio/alto/crítico.
- Fórmulas, unidades y poda: las de la **métrica congelada** (`metrica_hids.py`, `tabla5_pruning.py`), sin cambios.
- **Cálculo nuevo:** FPR, GM y poda de las reglas externas, con los avisos ya guardados de las 72 h. Unidad legítima = evento propio de cada HIDS (métrica §2: no comparable en crudo entre HIDS).
- Nada de experimentos nuevos ni de tocar `Hojas/`, `Dataset/` o `_fases/` antiguos.

## Cómo se comprueba
- Wazuh: cada cifra igual a T2–T5 v4.
- Reglas externas: casos iguales a `deteccion_c3.csv`; falsas alarmas iguales a `falsas_alarmas_c3.csv`.
- Fórmulas del Excel recalculadas con LibreOffice e iguales a las de Python.

## Registro
- **10-dic:** hecho. `tablas_profesor.py` → `Estudio-Comparativo/` (3 Excel). Comprobado: Wazuh idéntico a T2–T5 v4 (incluida la poda, rehecha desde cero); reglas externas iguales a `deteccion_c3`, `falsas_alarmas_c3` y `t4_reglas_externas` (90 cifras); 650 celdas de T4 recalculadas con LibreOffice sin errores; eventos de Velociraptor Linux = 247 309, como constaba.
- Corregido al revisar: en la Tabla 1, las P1 con ataque en Linux son 54 (por etiquetas salían 48).
- La FPR de las reglas externas usa como unidad los eventos que las reglas pueden leer; con los sensores propios hay más eventos y la FPR baja aunque las falsas alarmas sean las mismas: comparar **por hora**.
