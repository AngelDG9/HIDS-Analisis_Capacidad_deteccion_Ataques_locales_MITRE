# ============================================================================
# registrar_tareas_vr_windows.ps1 - tarea del PC para la ventana de 72 h de Velociraptor en Windows (velociraptor-windows-legit).
# UNA tarea: `TFG-LegitVRW-Servidor`, cada 30 min desde t0-60 min hasta t1+60 min: arranca el servidor de Velociraptor si ha
# caido (`arrancar_servidor.ps1` es idempotente y archiva el log anterior). Igual que la de Linux (V1-L, D7).
# La vigilancia NO es una tarea: es `watch_loop_vr.ps1` (un solo proceso, como en la ventana de Wazuh Windows).
# Sin contrasenas. Requiere sesion de administrador. ASCII puro.
# Uso: powershell -NoProfile -ExecutionPolicy Bypass -File registrar_tareas_vr_windows.ps1 -T0 <iso> -T1 <iso> [-Verificar | -Eliminar]
# ============================================================================
param(
  [string]$T0 = '',
  [string]$T1 = '',
  [switch]$Verificar,
  [switch]$Eliminar
)
$ErrorActionPreference = 'Stop'
$Repo = 'D:\TFG\HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE'
$Srv  = Join-Path $Repo 'Soporte\Laboratorio\velociraptor\arrancar_servidor.ps1'
$User = "$env:USERDOMAIN\$env:USERNAME"
$SERV = 'TFG-LegitVRW-Servidor'

if ($Eliminar) { Unregister-ScheduledTask -TaskName $SERV -Confirm:$false -ErrorAction SilentlyContinue; Write-Host "eliminada: $SERV"; exit 0 }
if ($Verificar) {
  $t = Get-ScheduledTask -TaskName $SERV -ErrorAction SilentlyContinue
  if (-not $t) { Write-Host "NO esta registrada $SERV"; exit 1 }
  $i = $t | Get-ScheduledTaskInfo
  Write-Host ("{0} estado={1} proxima_UTC={2} ultima={3} resultado={4}" -f $SERV, $t.State,
    $(if ($i.NextRunTime) { $i.NextRunTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '-' }), $i.LastRunTime, $i.LastTaskResult)
  exit 0
}
if (-not $T0 -or -not $T1) { throw 'faltan -T0 y -T1' }
$t0u = [datetime]::Parse($T0).ToUniversalTime(); $t1u = [datetime]::Parse($T1).ToUniversalTime()
if ($t1u -le $t0u) { throw "T1 ($T1) debe ser posterior a T0 ($T0)" }
$ini = $t0u.ToLocalTime().AddMinutes(-60)
$durHoras = [math]::Ceiling(($t1u - $t0u).TotalHours) + 2
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ("-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Srv`"")
$trigger = New-ScheduledTaskTrigger -Once -At $ini -RepetitionInterval (New-TimeSpan -Minutes 30) -RepetitionDuration (New-TimeSpan -Hours $durHoras)
$principal = New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $SERV -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Write-Host ("registrada: {0} desde {1} UTC cada 30 min durante {2} h" -f $SERV, $ini.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $durHoras)
