# Anexo a la métrica — pertenencia causal v1 (2026-12-01)

La métrica congelada (`metrica_hids.md`, versión 1) **no se modifica**. Este anexo declara un cambio en uno de sus puntos fijos.

## Qué cambia
La métrica (§7 y §9.1) toma como punto fijo el **orden de decisión de la Fase 3** que decide, alerta a alerta, si algo es `deteccion` (pertenencia). **En el plano de ataque** ese orden se sustituye por la regla de **pertenencia causal v1**: una alerta cuenta solo si lo que describe lo causó la parte de ataque del guion. Regla completa, instrucciones de los evaluadores y datos: `_fases/recuento-wazuh/`.

## Qué no cambia
Las unidades, las fórmulas (§5), las reglas de conteo (§6), la ventana canónica (§8), los casos, los umbrales, la definición de «virgen», el plano legítimo (`M`, falsas alarmas) ni los programas que calculan las tablas.

## Cómo se identifica
- Tablas nuevas: sufijo `_v3` (principal) y `_v3_alta`. Su cabecera mantiene `metrica_version=1` (las fórmulas) y lleva en `nota` la pertenencia causal v1.
- Las tablas anteriores se conservan sin tocar. Según el apartado 9 de la métrica, cambiar un punto fijo **obliga a recalcular y declarar**: en la memoria se explican las dos y por qué se cambió.

## Por qué
El orden anterior admitía como detección, en Windows, alertas provocadas por la preparación y el lanzador (hojas que aceptaban cualquier consola o PowerShell que nombrara la carpeta del ataque) y, en los dos sistemas, cualquier alerta que no hubiera salido en las 72 h normales, sin mirar quién la causó.

## A declarar
La regla se escribió **después** de ver datos. Frenos usados: texto fijado y subido antes de contar, dos evaluadores a ciegas sin desempate del autor, variantes fijadas de antemano y cifras antiguas al lado. Conviene validarlo con el tutor.
