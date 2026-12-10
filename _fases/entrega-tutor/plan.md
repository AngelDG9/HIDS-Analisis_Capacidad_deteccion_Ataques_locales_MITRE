# Bloque `entrega-tutor` — lo que pide el profesor para revisar los datos

**10-dic-2026.** Estado: **pendiente de aprobación** (nada ejecutado).

## Qué pide (su correo del 10-dic)
1. Un Excel global como el suyo: `RuleSets`, `(A)`, `(B)`, `T2–T5`.
2. Ficheros de salida de los que salen las cifras, ordenados por detector y etapa (detección, análisis): logs de las detecciones y salidas de los programas.
3. Configuración de los detectores para reproducirlo: configuración, firmas y pasos de carga.

Reunión propuesta: **vie 18-dic 12:00**; el material, unos días antes (objetivo: **mar 15**).

## Paso 1 · Auditoría de lo que hay
Revisores independientes, sin reutilizar nuestros programas de cálculo donde se pueda:
- Rehacer las cifras principales desde los datos de partida y compararlas con Excel, PDF, gráficas y documentos.
- Comparar con su plantilla y con su correo, hoja a hoja.
- Comprobar que cada cifra tiene su fichero de origen guardado y legible.

Ya detectado: la columna «Wazuh + reglas externas» se llama mal (son solo las externas sobre datos de Wazuh); falta la columna con las dos sumadas; las colecciones externas no van por separado.

## Paso 2 · Montar la entrega (carpeta para Google Drive)
- `1_Excel/`: **un** Excel global (Linux y Windows) con la forma del suyo, con los tres arreglos del paso 1, y la Tabla 1.
- `2_Salidas/<detector>/<deteccion|analisis>/`: logs y alertas de ataques y actividad normal, y salidas de los programas; comprimido.
- `3_Configuracion/<detector>/`: ficheros de configuración, reglas (o su versión exacta y dónde descargarlas), telemetría (auditd, Sysmon) y pasos numerados.
- `LEEME`: qué hay en cada sitio y de qué fichero sale cada hoja.

Configuración que **no** está copiada fuera de las máquinas virtuales: servidor Wazuh, agente Linux y vigilancia de Velociraptor. Hay que **encenderlas, copiar y apagar** sin cambiar nada (las fotos no se tocan).

## Paso 3 · Auditoría final
- Con **solo** la carpeta de entrega: ¿se llega a las cifras del Excel?
- Búsqueda de contraseñas y claves en todo lo que se vaya a compartir (incluido dentro de los comprimidos). Las claves de Velociraptor no salen nunca.
- Fórmulas recalculadas; huellas de los ficheros para saber que la subida llegó entera.

## Límites
- No se repite ningún experimento ni se modifica ningún dato existente.
- La subida a Drive la hace el autor, compartida **solo con el correo del profesor**.

## Registro
