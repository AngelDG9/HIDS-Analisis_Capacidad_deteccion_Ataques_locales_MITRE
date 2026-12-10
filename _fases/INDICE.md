# Índice de bloques

Cada carpeta guarda el plan y el resultado de un bloque **tal como se escribieron entonces**: sus cifras y rutas pueden estar superadas. Para saber qué vale hoy: [`../docs/datos.md`](../docs/datos.md).

**Sigue:** ✅ su resultado se usa hoy · 🔧 preparación, ya aprovechada · 🕰️ superado por otro posterior · ⚠️ en revisión · ⏳ abierto.
Las cifras «de entonces» salen de los documentos de cada bloque.

## Lo vigente en una página
Los bloques que sostienen los resultados de hoy (el resto, más abajo, es la historia de cómo se llegó):
| Para… | Bloque |
|---|---|
| Qué técnicas y por qué | `fase-01` (catálogo) · cobertura: `Hojas/cobertura_p1_linux.csv` y `analisis-final/datos/cobertura_p1_windows.csv` |
| Wazuh: ataques y su recuento (v4) | `cierre-wazuh` (ejecución) → `recuento-wazuh` (regla única) → `repetir-windows` (repetición y validez) |
| Wazuh: 72 h normales | `legitimo-v3` (Linux) · `windows-legit` (Windows) |
| Velociraptor: ataques | `velociraptor-v1` (Linux) · `velociraptor-windows` (Windows) |
| Velociraptor: 72 h normales | `velociraptor-v1l` (Linux) · `velociraptor-windows-legit` (Windows) |
| Reglas externas (C3), los dos HIDS | `reglas-externas` |
| Tablas y gráficas finales | `analisis-final` · `tablas-profesor` |

## Arranque y laboratorio
| Bloque | Qué fue / en qué quedó | Sigue |
|---|---|---|
| `fase-01` | Catálogo de técnicas de MITRE | ✅ |
| `fase-02` | Laboratorio Wazuh Linux | ✅ |

## Ataques Linux con Wazuh (versión 1, sept.–2 oct)
Construyeron los 55 casos. Sus **medidas** quedaron superadas por la repetición del 20-nov (`cierre-wazuh`); los casos, guiones y criterios siguen.

| Bloque | Qué fue / en qué quedó | Sigue |
|---|---|---|
| `fase-03-filtro` | Programa que separa ruido y detección | 🔧 |
| `fase-03-preflight` | Control para que una regla propia no **tape** una de fábrica | 🔧 (no se usó: C3 se aplica fuera de línea y no hay C2) |
| `fase-03-atomic` | Atomic Red Team como fuente de ataques | 🔧 |
| `fase-03-piloto` · `-afinado` · `-piloto-custom` · `-cabos` · `-cabos-cierre` | Pilotos y arreglos | 🔧 |
| `fase-03-gitattributes` | Protección de huellas | ✅ |
| `fase-03-senales` · `-senales-ratificacion` · `-metrica` | Qué cuenta como detección | 🔧 |
| `fase-03-escalado` · `-ampliacion` · `-ampliacion-2` · `-p1-cierre` | Crecimiento hasta 55 casos (P1 de Linux cerrada) | ✅ casos |
| `fase-03-auditoria-metodologica` · `-repeticiones` | Auditoría y 9 repeticiones | ✅ |

## Windows: laboratorio y ataques (versión 1)
| Bloque | Qué fue / en qué quedó | Sigue |
|---|---|---|
| `fase-02b-diseno` · `-construccion` | Laboratorio Windows (Windows 10) | ✅ |
| `fase-02b-baseline` | Ruido de Windows en 2 ventanas de 4 h | 🕰️ por las 72 h |
| `fase-03b-b1` · `-b2` | 54 casos de Windows | ✅ casos · 🕰️ medidas |

## Cambio de enfoque (16-oct, tras reunión con el tutor)
| Bloque | Qué fue / en qué quedó | Sigue |
|---|---|---|
| `reencuadre` | Nuevo marco: solo P1, dos HIDS, virgen primero, 72 h | ✅ |
| `reencuadre-docs` | Documentos base de entonces | 🕰️ por `limpieza-documentacion` |
| `reencuadre-metrica` | **Métrica congelada**, plantillas y programas | ✅ |

## Actividad normal con Wazuh
| Bloque | Qué fue / en qué quedó | Sigue |
|---|---|---|
| `legitimo-infra` | GHOSTS e «internet local» | 🔧 |
| `legitimo-72h` | Primera ventana: **fallida** (disco lleno) | 🕰️ |
| `legitimo-fix` | Arreglo y actividad más realista | 🔧 |
| `legitimo-72h-v2` | Ventana **abortada** a propósito, antes de mirar resultados | 🕰️ |
| `legitimo-v3` | **72 h de Linux válidas** (2–5 nov) | ✅ |
| `legitimo-analisis` | Análisis de esas 72 h y recuento de ataques v1 con ellas | ✅ análisis |
| `windows-legit-prep` | Preparación del equivalente en Windows | 🔧 |
| `windows-legit` | **72 h de Windows válidas** (17–20 nov); plan con la lista M-1…M-23 para la memoria | ✅ |
| `analisis-windows-legit` | Programa de análisis de Windows y comparación de variantes (solo con v1) | 🔧 |
| `cierre-wazuh` | **Ataques repetidos (v2)** guardando todo, y tablas | ✅ datos · 🕰️ su recuento (ver `recuento-wazuh`) |

## Recuento
| Bloque | Qué fue / en qué quedó | Sigue |
|---|---|---|
| `recuento-wazuh` | **Regla única** para Linux y Windows (1-dic). Linux 53 de 55. Descubrió **10 ataques de Windows no ejecutados** | ✅ (Windows se completó en `repetir-windows`) |
| `repetir-windows` | Autoevaluación, **control de validez** de los 109 ataques y repetición de 10 de Windows + ATA049 (1-dic). Resultado: `RESULTADO.md` | ✅ |

## Velociraptor
| Bloque | Qué fue / en qué quedó | Sigue |
|---|---|---|
| `velociraptor-linux` | Primer diseño | 🕰️ |
| `velociraptor-linux-montaje` | Montaje en Linux | ✅ |
| `velociraptor-piloto-procesos` | Piloto y fuente de procesos | 🔧 |
| `velociraptor-ojos` | Qué sensor usar: auditd principal, EBPF también | ✅ |
| `auditoria-ventanas-wazuh` | Revisión de las 72 h de Wazuh antes de repetirlas | ✅ |
| `velociraptor-v1` | **Ataques Linux** (110 de 110 ventanas) | ✅ |
| `velociraptor-v1l` | **72 h Linux válidas** (25–28 nov) | ✅ |
| `velociraptor-v1l-comprobacion` | Comprobación de las 72 h y prueba **provisional** de reglas | ✅ comprobación |
| `velociraptor-windows` | Mapa previo (29-nov), **plan** (2-dic), montaje y sondas (`RESULTADO_W0_W1.md`) y **campaña de 108 ventanas** (`RESULTADO.md`, 2–3 dic) | ✅ |
| `velociraptor-windows-legit` | 72 h normales de Velociraptor en Windows: plan, mini-ensayo (2 h), ensayo nocturno (10 h) y **ventana real de 72 h (7–10 dic) válidas** (`plan.md` §8) | ✅ |
| `reglas-externas` | Capa C3: reglas de la comunidad (SigmaHQ, Hayabusa) sobre todo lo grabado, mismo motor y misma regla de pertenencia para los dos HIDS, más el ojo propio de Velociraptor (`RESULTADO.md`, 3-dic) | ✅ |
| `analisis-final` | Tablas y gráficas para la memoria: visibilidad Linux, por táctica y caso, volumen, tabla maestra, origen de los ataques y cobertura de Windows (`plan.md` §4, 3–4 dic) | ✅ (10-dic) |
| `tablas-profesor` | Tablas 1–5 con la forma de la plantilla del profesor: herramientas lado a lado, por nivel y por técnica; métricas y poda también para las reglas externas | ✅ (10-dic) |
| `revision-humana` | El autor revisó los 30 juicios de la muestra con una web local (`resultado.md`, `comprobacion_dudas.md`) | ✅ (10-dic) |

## Organización
| Bloque | Qué fue / en qué quedó | Sigue |
|---|---|---|
| `limpieza-documentacion` | Documentos nuevos de entrada y archivo de los viejos (1-dic) | ✅ |
| `orden-final` | Puesta a punto de todo el repositorio sin mover nada protegido: índices nuevos, documentos de orientación revisados, licencias y copia al día (`plan.md` §4, 4-dic) | ✅ |
