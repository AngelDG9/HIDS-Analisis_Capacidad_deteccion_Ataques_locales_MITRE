# windows_v4 — repeticion del 1-dic-2026 (bloque `repetir-windows`)

26 ventanas con el mismo procedimiento del 20-nov (foto `lab-listo-windows-ataques-gui`, tarea programada, FIM forzado, todo el registro guardado), con **copia previa del material** de cada caso:
- **Casos repetidos** (antes «no ejecutado»): ATA058, 078, 080, 091, 098, 099, 100, 101, 102, 106 (2 repeticiones cada uno).
- **Testigos** (ya validos el 20-nov; **no se cuentan**, sirven para comprobar que la sesion reproduce): ATA061, 069, 070.

**El campo `estado` de `windows_index.csv` es el del orquestador y NO es el veredicto de validez.** `NO_VALIDO` aparece en ATA058 (falso aviso: el control leia mal un fichero UTF-16, corregido despues), ATA091 y ATA106 (el propio guion declara efecto **parcial**, igual que en la v1). El veredicto vale lo que dice `_fases/repetir-windows/datos/validez_automatica_windows_v4.csv` y `validez.md`.
Crudo: `D:\TFG-VMs\repetir-windows-2026-12\{raw,crudo}` (+ copia en `C:\TFG-copia\`); huellas en `_fases/repetir-windows/datos/MANIFEST_crudo_repeticion_sha256.txt`. Cada ventana lleva `misma_maquina.txt` y `receptores/` (trozos de los registros de los servicios del host).
