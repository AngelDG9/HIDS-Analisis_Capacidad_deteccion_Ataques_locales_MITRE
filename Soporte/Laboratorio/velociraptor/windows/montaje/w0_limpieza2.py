# -*- coding: utf-8 -*-
import sys
sys.path.insert(0, r"D:\TFG\HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE\_artefactos\scripts")
import orquestar_ataques_linux as L


def g(cmd, t=180):
    rc, o, e = L.ssh(L.IP_W, 'powershell -NoProfile -Command "%s"' % cmd.replace('"', '\\"'), timeout=t)
    return (o + e).strip()


print(g("Remove-Item 'C:\\Program Files (x86)\\ossec-agent' -Recurse -Force -ErrorAction Continue; Remove-Item 'C:\\vr-instalacion' -Recurse -Force -ErrorAction Continue; 'carpeta wazuh existe: ' + (Test-Path 'C:\\Program Files (x86)\\ossec-agent'); 'instalacion existe: ' + (Test-Path 'C:\\vr-instalacion')"))
print(g("'servicios wazuh/ossec: ' + @(Get-Service | Where-Object { $_.Name -match 'wazuh|ossec' }).Count; 'procesos wazuh: ' + @(Get-Process | Where-Object { $_.Name -match 'wazuh|ossec' }).Count; 'paquetes wazuh: ' + @(Get-CimInstance Win32_Product -Filter \"Name like '%Wazuh%'\").Count"))
print(g("Get-Service Velociraptor,Sysmon64 | Select-Object Name,Status,StartType | Out-String; (Get-Item 'C:\\Program Files\\Velociraptor\\Velociraptor.exe').VersionInfo.FileVersion; Get-ChildItem 'C:\\Program Files\\Velociraptor' | Select-Object Name,Length | Out-String"))
