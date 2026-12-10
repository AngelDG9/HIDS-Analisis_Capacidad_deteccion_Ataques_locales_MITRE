# Declaración de uso de inteligencia artificial

*Texto para el capítulo de Metodología de la memoria (borrador del 10-dic-2026; revisarlo antes de entregar).*

En este trabajo se ha usado inteligencia artificial generativa como herramienta de apoyo.

**Herramientas**
- **opencode** con el modelo **DeepSeek V4.1 Flash** (22 de septiembre a 12 de noviembre de 2026), con agentes personalizados (orquestador, planificador, ejecutor y verificador).
- **Claude Code** con el modelo **Claude Sonnet 5.5** (desde el 13 de noviembre de 2026), con un agente principal que, para tareas concretas, lanza agentes auxiliares.

En las dos se siguió el mismo método de trabajo: por bloques, con un plan escrito, aprobación del autor, ejecución, comprobación del resultado y registro en el control de versiones.

**Para qué se ha usado**
- Programación y configuración: laboratorio, guiones de los ataques, automatización de las ejecuciones, programas de análisis, tablas y gráficas.
- Mantenimiento del repositorio y de su documentación, material de resumen y resolución de consultas técnicas.
- **Como evaluadores:** dos agentes de IA, por separado y a ciegas, juzgaron con una instrucción escrita qué avisos habían sido causados por cada ataque. El autor revisó una muestra de 30 de esos juicios: en los casos en que ambos opinaban igual, coincidió en 22 de 24.

**Qué corresponde al autor**
- La dirección del trabajo y las decisiones sobre su alcance y método: ninguna se ha tomado sin su aprobación.
- La revisión de los resultados.
- La redacción de esta memoria.
- La responsabilidad sobre todo su contenido.

Las cifras se generan con programas a partir de los datos originales, que se conservan íntegros, y todo el proceso queda registrado en el repositorio público del trabajo.
