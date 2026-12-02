# -*- coding: utf-8 -*-
"""W0 paso 2: quita Wazuh de la victima Windows e instala el cliente de Velociraptor como servicio. Sin ataques."""
import os
import sys
import time

sys.path.insert(0, r"D:\TFG\HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE\_artefactos\scripts")
import orquestar_ataques_linux as L
import orquestar_velociraptor_linux as VR

EXE = r"D:\TFG-VMs\material-velociraptor\velociraptor.exe"
CFG = r"D:\TFG-VMs\velociraptor-server\client.config.yaml"


def g(cmd, t=180):
    rc, o, e = L.ssh(L.IP_W, 'powershell -NoProfile -Command "%s"' % cmd.replace('"', '\\"'), timeout=t)
    return rc, (o + e).strip()


print("1. parar y desinstalar Wazuh")
print(g("Stop-Service WazuhSvc -ErrorAction SilentlyContinue; (Get-Service WazuhSvc -ErrorAction SilentlyContinue).Status"))
rc, o = g("$p = Start-Process msiexec.exe -ArgumentList '/x','{D9770AF7-8335-4FEB-927C-C575B11A1F7B}','/qn','/norestart' -Wait -PassThru; $p.ExitCode", 600)
print("   msiexec rc:", rc, o)
print(g("Get-Service | Where-Object { $_.Name -match 'wazuh|ossec' } | Out-String; Test-Path 'C:\\Program Files (x86)\\ossec-agent'"))

print("2. copiar cliente de Velociraptor")
L.ssh(L.IP_W, 'cmd /c "if not exist C:\\vr-instalacion md C:\\vr-instalacion"', timeout=30)
for f in (EXE, CFG):
    rc, o, e = L.scp_to(L.IP_W, f, "C:/vr-instalacion/" + os.path.basename(f), timeout=300)
    print("   scp", os.path.basename(f), rc, e.strip()[:80])
print(g("(Get-FileHash C:\\vr-instalacion\\velociraptor.exe -Algorithm SHA256).Hash.ToLower()"))
print("   sha256 en el host:", L.sha256_file(EXE))

print("3. instalar el servicio")
print(g("cd C:\\vr-instalacion; & .\\velociraptor.exe --config client.config.yaml service install 2>&1 | Out-String", 300))
print(g("Start-Service Velociraptor -ErrorAction Continue; Start-Sleep 5; Get-Service Velociraptor | Select-Object Name,Status,StartType | Out-String"))

print("4. inscripcion en el servidor")
for i in range(24):
    time.sleep(10)
    rc, o, e = VR.vr_query("SELECT client_id, os_info.hostname AS host, os_info.system AS so, timestamp(epoch=last_seen_at/1000000) AS visto FROM clients() ORDER BY last_seen_at DESC LIMIT 5")
    if "DESKTOP" in o.upper() or "WINDOWS" in o.upper():
        break
print(o.strip()[:1200])
