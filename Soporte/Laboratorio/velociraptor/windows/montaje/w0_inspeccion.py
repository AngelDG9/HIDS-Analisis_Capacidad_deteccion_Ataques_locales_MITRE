# -*- coding: utf-8 -*-
import sys
sys.path.insert(0, r"D:\TFG\HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE\_artefactos\scripts")
import orquestar_ataques_linux as L

CMDS = [
    ("servicios wazuh/sysmon/velociraptor", "Get-Service | Where-Object { $_.Name -match 'wazuh|ossec|sysmon|velociraptor' } | Select-Object Name,Status,StartType | Format-Table -AutoSize | Out-String"),
    ("wazuh paquete", "Get-CimInstance Win32_Product -Filter \"Name like '%Wazuh%'\" | Select-Object Name,Version,IdentifyingNumber | Format-List | Out-String"),
    ("wazuh carpeta", "Get-ChildItem 'C:\\Program Files (x86)\\ossec-agent' -ErrorAction SilentlyContinue | Select-Object -First 5 Name | Out-String"),
    ("procesos", "Get-Process | Where-Object { $_.Name -match 'wazuh|ossec|sysmon|velociraptor' } | Select-Object Name,Id | Out-String"),
    ("sysmon config hash", "(& 'C:\\Windows\\Sysmon64.exe' -c 2>&1 | Select-String -Pattern 'hash|Config file' | Out-String)"),
    ("os", "(Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber | Format-List | Out-String)"),
    ("tamanos evtx", "Get-ChildItem 'C:\\Windows\\System32\\winevt\\Logs' -Filter *.evtx | Where-Object { $_.Name -match '^(Security|System|Application)\\.evtx|Sysmon|PowerShell%4Operational' } | Select-Object Name,Length | Format-Table -AutoSize | Out-String"),
    ("sesion", "(quser 2>&1 | Out-String)"),
    ("zona horaria", "(Get-TimeZone).Id + ' ' + (Get-Date).ToUniversalTime().ToString('o')"),
    ("espacio C", "(Get-PSDrive C | Select-Object Used,Free | Format-List | Out-String)"),
]
for t, c in CMDS:
    rc, o, e = L.ssh(L.IP_W, 'powershell -NoProfile -Command "%s"' % c.replace('"', '\\"'), timeout=120)
    print("##", t, "(rc=%s)" % rc)
    print(o.strip()[:1500])
