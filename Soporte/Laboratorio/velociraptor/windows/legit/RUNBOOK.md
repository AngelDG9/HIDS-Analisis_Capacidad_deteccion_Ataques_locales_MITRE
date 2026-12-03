# RUNBOOK — 72 h de actividad normal con Velociraptor en Windows

Plan: [`_fases/velociraptor-windows-legit/plan.md`](../../../../../_fases/velociraptor-windows-legit/plan.md). **No hace falta ninguna contraseña.**
Rutas: programas en esta carpeta; crudo en `D:\TFG-VMs\legitimo-vr-windows-<fecha>\`; registro de la cadena en `D:\TFG-VMs\lab-logs\ventana_vr_windows_<fecha>.txt`.

## Antes (con el usuario avisado y de acuerdo: el PC queda 3 días encendido, sin suspender y sin programas pesados)
1. Servidor de Velociraptor en marcha: `powershell -File ..\..\arrancar_servidor.ps1` (con la herramienta PowerShell, no desde Git Bash).
2. Tarea de rescate del servidor: `powershell -File registrar_tareas_vr_windows.ps1 -T0 <t0> -T1 <t1>` y `-Verificar`.
3. `python _artefactos\scripts\legit_vr_windows.py tabla check` → `RESULT=PASS`.
4. Política de pausa de Windows Update del PC (`NoAutoUpdate=1`), suspensión desactivada, `D:` ≥ 60 GB, `git status` limpio.

## Lanzar la cadena (desacoplada de la sesión)
```
powershell -Command "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'python D:\TFG\HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE\Soporte\Laboratorio\velociraptor\windows\legit\ventana_vr_windows.py --t0 <t0> --t1 <t1>'; CurrentDirectory = 'D:\TFG\HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE' }"
```
Hace sola: `prep` (t0−45 min) → `arm` (t0−20; sella V7) → vigilancia cada 30 min (sin SSH) → `cosecha` (t1+2) → `crudo` (sello después, marca FIN, `.evtx` por Velociraptor, copia del servidor, acciones) → verificación V1–V10 → resultado por acción → `cleanup` → foto `post-vr-windows-legit-<fecha>`.

## Durante
Solo mirar el PC: `evidencia\vigilancia_windows.log` (una línea cada 30 min, `fallos=0`), `evidencia\ALARMA_*.txt`, `D:` libre. **No entrar en la víctima.** Si el servidor cae, la tarea lo relanza y el cliente guarda en su cola.

## Después
`productos\veredicto_validez.md` y `productos\resultado_acciones_resumen.txt`; segunda copia (pendrive) con verificación; `RESULTADO.md`, `ESTADO.md`, `docs/datos.md`; quitar la tarea (`-Eliminar`).
