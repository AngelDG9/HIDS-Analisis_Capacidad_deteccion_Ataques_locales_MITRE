# PRUEBA PROVISIONAL DE REGLAS - NO ES UN RESULTADO DEL TFG (2026-11-29)

**Prohibido usar estas cifras como TPR o FPR.** Solo sirve para comprobar que la cadena *dato guardado -> regla -> aviso* funciona y qué falta. No se ha elegido ni ajustado ninguna regla.

- Reglas: **las 123** de `rules/linux/process_creation` de SigmaHQ, commit `ddf1d4f87fd283513ac1dbf7e178c8a4064047df` (2026-11-28), sin escoger. Quedan fuera las de auditd, ficheros, red y builtin (88). No incluye Wazuh.
- Motor: `sigma()` de Velociraptor 0.77.3, sin servidor, sobre el crudo guardado (segundos).
- Datos: 55 254 ejecuciones de las 110 ventanas de ataque V1 y 218 321 de las 72 h legítimas.

## Verificación
- Control positivo: 3 avisos (3 esperados por conteo directo). Control negativo: 0.
- Evaluador independiente (`prueba_sigma_verificar.py`) sobre todas las reglas y eventos: **8 102/8 102** y **1 115/1 115** avisos idénticos, ninguno de más ni de menos.
- Padre reconstruido frente a `prev_comm`: 8 desajustes de 216 158 en legítimo; 750 en ataques (los 3 casos principales: renombrados temporales de systemd).

## Lo que enseña la prueba (esto sí importa para Windows)
1. **El proceso padre no viene en el evento de EBPF.** Solo con las ejecuciones faltaba en el 99,3 % del legítimo (67 % leyendo también el arranque anterior a t0). Usando además `sched_process_exit` (subshells) queda en **1,0 %** (ataques: 4,3 %).
2. **La ventana de ataque está contaminada por el banco de pruebas.** La conexión SSH del lanzador ejecuta los scripts de bienvenida de Ubuntu dentro de `[t0,t1]`. Contando la ventana entera salían **55/55** casos con aviso: **falso**. Contando solo el árbol de `ATAxxx_ataque.sh` (una raíz en cada una de las 110 ventanas): **31/55** con algún aviso, **9/55** de nivel medio o más, **0** de nivel alto; las dos repeticiones dan las mismas reglas en 55/55. Que salte una regla **no** significa que detecte la técnica (no se ha revisado). Límite: lo que ejecuta otro servicio (p. ej. cron en ATA021) queda fuera del árbol.
3. **La instrumentación del laboratorio genera la mayoría de avisos del legítimo:** 861 de 1 115 son del vigilante del simulador (`tfg_keepalive.sh`, usa `curl`). De la actividad simulada: 194; resto del sistema: 60. Al medir falsos positivos hay que separarlo (y recordar que la receta usa `curl -A TFG-Legit/1.0`, que por sí solo dispara una regla de nivel medio).

Ficheros: `prueba_sigma_por_regla.csv`, `prueba_sigma_por_caso.csv` (solo árbol del ataque), `prueba_sigma_arbol_ataque.json`, `prueba_sigma_origen.json`, `C_verificacion_sigma.json`, `reglas_probadas.json`, `B_eventos.json`. `prueba_sigma_por_regla.csv` cuenta la ventana ENTERA (incluye el ruido del banco de pruebas). Intermedios (regenerables): `D:\TFG-VMs\analisis-v1l-comprobacion`; reglas: `D:\TFG-VMs\material-sigma`.
Reproducir: `comprobar_v1l_extraer.py` -> `comprobar_v1l_acciones.py` -> `prueba_sigma_preparar.py` -> `prueba_sigma_ejecutar.py` -> `prueba_sigma_verificar.py` (venv con PyYAML) -> `prueba_sigma_resumir.py` -> `prueba_sigma_origen.py` -> `prueba_sigma_arbol_ataque.py`.
