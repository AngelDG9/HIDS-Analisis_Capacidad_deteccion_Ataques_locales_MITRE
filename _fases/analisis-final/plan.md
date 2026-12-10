---
nombre: analisis-final — tablas comparativas Wazuh ↔ Velociraptor y Linux ↔ Windows para la memoria
version: 1
fecha: 2026-12-03
estado: HECHO el 10-dic-2026 (tablas, gráficas y hoja de cálculo con las cuatro ventanas de 72 h)
depende_de: _fases/recuento-wazuh, _fases/repetir-windows (Wazuh C1 vigente, v4) · _fases/velociraptor-windows (campaña y visibilidad Windows) · _fases/reglas-externas (C3) · _fases/velociraptor-windows-legit (72 h que faltan)
---

# Análisis final

## 1. Qué produce
Un único sitio con **todas las cifras comparables**, sacadas por programa de los datos vigentes, y las gráficas para la memoria:
| # | Pieza | Estado |
|---|---|---|
| A1 | **Visibilidad en Linux** con la misma «verdad común» que Windows (huellas de los dos evaluadores, `senales_evaluador*.csv`, que ya cubren los guiones de Linux) buscadas en Wazuh (`archives`: auditd) y en Velociraptor (auditd subido y EBPF) | hecho |
| A2 | **Visibilidad en Windows** completa (108 ventanas) | hecho (`_fases/velociraptor-windows/RESULTADO.md`) |
| A3 | **Detección**: Wazuh C1 (de fábrica, v4) y C3 (reglas externas) de los dos HIDS; tres lecturas y variante alta | hecho (`Hojas/*_v4`, `_fases/reglas-externas/datos/`) |
| A4 | **Falsas alarmas** de las 72 h: Wazuh C1 (T3), C3 de las cuatro combinaciones | hecho (10-dic) |
| A5 | **Por técnica y táctica de MITRE**: qué combinación ve/detecta cada técnica | hecho |
| A6 | **Coste**: volumen de datos por hora, ruido propio del HIDS (efecto del observador), recursos | hecho (volumen y ruido propio; CPU y RAM no se midieron de forma comparable) |
| A7 | **Tabla maestra** (CSV y hoja de cálculo) + gráficas | hecho (`exportar_hoja_final.py`, nuevo; el viejo no se tocó) |

## 2. Reglas
- Cada cifra sale de un programa que lee los ficheros vigentes (los de `docs/datos.md`); nada se copia a mano.
- Comparaciones **por caso y por técnica**, nunca solo totales (los totales Linux/Windows dependen de cómo están escritos los ataques).
- Lo que faltaba (Velociraptor Windows normal) se marcó «pendiente» y se rellenó con una orden al existir.
- Límites declarados en la propia tabla (evaluadores = misma IA; escalas de nivel distintas; atribución de falsas alarmas aproximada).

## 3. Orden
Seguido: A1 (lo único que necesitaba código nuevo de lectura) → A5 → A6 → A7 → al terminar la ventana de Velociraptor Windows, A4 y regenerar todo.

## 4. Registro de avance
**3-dic (tarde).** Programa único `_artefactos/scripts/analisis_final.py` (lee los ficheros vigentes; nada a mano) → [`datos/`](datos/):
| # | Estado | Dónde |
|---|---|---|
| A1 | **hecho**: visibilidad Linux con la misma verdad común que Windows (574 huellas de la repetición 1): Wazuh 374, Velociraptor 557 (auditd 374 + EBPF, que ve ficheros y red); repetición 2 idéntica (0 diferencias en 1 722 comparaciones) | `datos/visibilidad_linux.csv`, `datos/resumen_visibilidad_linux.txt` (`analisis_visibilidad_linux.py`) |
| A3 | **hecho**, incluida la tercera fuente de C3 (Velociraptor con su ojo propio) | `_fases/reglas-externas/RESULTADO.md` |
| A4 | **hecho el 10-dic** con la ventana de Velociraptor Windows (con y sin ETW) | `_fases/reglas-externas/datos/falsas_alarmas_c3.csv` |
| A5 | **hecho**: por táctica y por caso | `datos/por_tactica.csv`, `datos/por_caso.csv` |
| A6 | **volumen hecho** (MB y eventos por hora de las 72 h normales, las cuatro ventanas); ruido propio del HIDS en `falsas_alarmas_c3.csv` (columna `hids`); CPU/RAM no se midió de forma comparable (declarado) | `datos/coste.csv` (`--coste`) |
| A7 | tabla maestra **hecha** (CSV); **4 gráficas** para la memoria (detección C3, visibilidad por tipo de huella, falsas alarmas por hora, volumen), se regeneran con una orden; paleta validada (daltonismo) y valor escrito en cada barra. **Hoja de cálculo hecha el 10-dic** (`Estudio-Velociraptor/TFG_HIDS_Wazuh_vs_Velociraptor.xlsx`, `exportar_hoja_final.py`; incluye Requisitos y Leyenda; `datos/requisitos_estudio_v2.csv`) | `datos/tabla_maestra.csv`, [`graficas/`](graficas/) (`graficas_analisis.py`, necesita matplotlib) |

**3-dic (noche), a petición del autor:** dos tablas para la memoria (`inventario_ataques.py`, lee las fichas y los índices; no toca nada):
- [`datos/origen_ataques.csv`](datos/origen_ataques.csv): de dónde sale cada ataque. Linux (copia de la auditoría de la fase 3, `Hojas/auditoria_origen.csv`, tras ver que la lectura automática de las fichas difería en ATA002/008/013/018): 5 Atomic Red Team tal cual, 4 adaptados, 46 propios (casi siempre porque Atomic Red Team no trae prueba para Linux). Windows: 2 tal cual, 22 adaptados, 30 propios. Cada fila cita lo que dice la ficha.
- [`datos/cobertura_p1_windows.csv`](datos/cobertura_p1_windows.csv): las 89 técnicas P1 del catálogo frente a Windows (77 tienen Windows como plataforma: 54 medidas, 14 cubiertas por sus subtécnicas y 9 no factibles; las otras 12 no son de Windows). No factibles en total, 21 con su motivo (nube/SaaS, dispositivos de red, hardware y la decisión D14 de `_fases/fase-03b-b2/plan.md`); ninguna sin justificar. **Asimetría a declarar:** T1491.002 (desfiguración externa) cuenta como cubierta en Linux por ATA007 (web local) y en Windows quedó fuera por D14 (sin web pública).

**10-dic, tras la ventana real de Velociraptor Windows (7–10 dic, válida):** ejecutadas las órdenes del §5.
- Falsas alarmas con las reglas externas, sin y con ETW (`D:\TFG-VMs\c3\legitimo\`; las filas de las otras fuentes no cambian: comprobado contra la copia de la tabla anterior). Velociraptor Windows: 2 670 avisos bajo+ (37 por hora), 699 medio+ (9,7) y 20 alto+; con ETW, 2 687 · 712 · 31. Wazuh Windows: 3 248 · 1 005 · 32. Lo que da la receta es idéntico en los dos (2 291 bajo+); la diferencia está en el propio agente de Wazuh (426 avisos).
- Solo reglas que no saltan en lo normal: Velociraptor Windows 19 / 18 / 5, igual que Wazuh Windows.
- Volumen: Velociraptor Windows 69,9 MB por hora (solo ETW) frente a 1,25 de Wazuh Windows (unas 55 veces más); en Linux, 99,1 frente a 10,05 (casi diez veces). Las cifras de Wazuh se corrigieron ese mismo día: antes sumaban los registros del propio manager (1,7 y 10,5).
- Tabla maestra, gráficas (el título de la de falsas alarmas decía «pendiente») y hoja de cálculo final regeneradas.

**10-dic, auditoría final antes de enviar al tutor** (tres revisiones independientes de solo lectura: cifras desde el origen, cosas escapadas y lectura del resumen sin contexto). Las cifras de detección, falsas alarmas y visibilidad se reprodujeron. Corregido:
- Volumen de Wazuh: sumaba los registros del propio manager; ahora solo lo del equipo vigilado (coincide con las unidades de T3).
- Visibilidad en Windows: se declara la vigilancia de ficheros añadida sobre la carpeta de ataques (sin ella, 61 % en vez de 87 %).
- Excel T1–T5: la exportación descartaba las filas de T4 que empiezan por `#` (casos, aciertos, fallos); T1 gana la cobertura de Windows.
- Añadidas las métricas de las reglas externas (`t4_reglas_externas.csv`; RF-05).
- Redacción: «el mismo motor» (no se comparó el de Wazuh), evaluadores no del todo ciegos, ATA101–102 no son de borrar disco, cobertura de Windows (77 aplicables, 9 no factibles), qué significa «de fábrica».

## 5. Al terminar la ventana de Velociraptor Windows (órdenes)
*(Ejecutadas el 10-dic-2026.)*
Con `C=D:\TFG-VMs\legitimo-vr-windows-<fecha>\crudo_vr` y `PY=D:\TFG-VMs\material-sigma\venv\Scripts\python.exe` (tiene PyYAML y matplotlib):
1. Falsas alarmas con las reglas externas, sin y con ETW: `%PY% _artefactos/scripts/c3_legitimo.py --dir D:\TFG-VMs\c3\legitimo --fuentes vr_windows,vr_windows_ojo --fase eventos --vr-windows %C%\evtx_vr --t0 <t0> --t1 <t1>`, lo mismo con `--fase sigma`, y `--fase resumen` con **todas** las fuentes (`wazuh_windows,wazuh_linux,vr_linux,vr_linux_ojo,vr_windows,vr_windows_ojo`): el resumen reescribe la tabla entera. Probado con el mini-ensayo (`D:\TFG-VMs\c3\legitimo_mini_vrw\`).
2. Tablas C3: `%PY% _artefactos/scripts/c3_tablas.py --windows D:\TFG-VMs\c3\windows --linux D:\TFG-VMs\c3\linux --legitimo D:\TFG-VMs\c3\legitimo --salida _fases/reglas-externas/datos`
3. Volumen: `python _artefactos/scripts/analisis_final.py --coste --vr-windows-crudo %C% --t0 <AAAA-MM-DD>` · tabla maestra: `python _artefactos/scripts/analisis_final.py` · gráficas: `%PY% _artefactos/scripts/graficas_analisis.py`.
