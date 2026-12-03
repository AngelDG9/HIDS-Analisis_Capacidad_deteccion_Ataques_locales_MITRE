# -*- coding: utf-8 -*-
"""L1 de `velociraptor-windows-legit`: foto `lab-listo-vr-windows-legit` = `lab-listo-windows-legit-v2` sin Wazuh y con el
cliente de Velociraptor (mismo binario y configuracion que la campana de ataques). No toca ninguna foto existente.

Pasos: revertir a legit-v2 y arrancar -> foto «antes» (comprobaciones) -> desinstalar Wazuh y borrar su carpeta residual ->
instalar el cliente de Velociraptor -> inscripcion -> foto «despues» -> reinicio y reconexion -> apagar -> foto nueva.
Evidencia en `evidencia_L1/` (junto a este fichero). Uso: python construir_lab_listo_vr_windows_legit.py [--sin-foto]
Sin secretos (la victima usa la clave SSH del laboratorio).
"""
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, r"D:\TFG\HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE\_artefactos\scripts")
import orquestar_ataques_linux as L           # noqa: E402
import orquestar_velociraptor_linux as VR      # noqa: E402
import vr_windows_comun as V                   # noqa: E402

VMRUN = r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"
VMX = r"D:\TFG-VMs\victima-windows\victima-windows.vmx"
BASE = "lab-listo-windows-legit-v2"
NUEVA = "lab-listo-vr-windows-legit"
EXE = r"D:\TFG-VMs\material-velociraptor\velociraptor.exe"
CFG = r"D:\TFG-VMs\velociraptor-server\client.config.yaml"
EVID = os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidencia_L1")
CONOCIDOS = {"C.e606222c2d842462", "C.0421bea0cf56b59b", "C.dbc4d0ba705d6d27"}   # clientes ya inscritos antes de L1

EXTRA = [
    ("manifiesto_ghosts", "powershell -NoProfile -ExecutionPolicy Bypass -File C:/Users/angel/ghosts-client/verificar_windows.ps1 -Manifiesto"),
    ("verificar_windows", "powershell -NoProfile -ExecutionPolicy Bypass -File C:/Users/angel/ghosts-client/verificar_windows.ps1 -SinCampana"),
]
EXTRA_PS = [
    ("autologon", "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' | Select-Object AutoAdminLogon,DefaultUserName | Out-String"),
    ("tareas_tfg", "Get-ScheduledTask | Where-Object { $_.TaskName -like 'TFG*' } | Select-Object TaskName,State | Out-String"),
    ("hosts", "Get-Content C:\\Windows\\System32\\drivers\\etc\\hosts | Where-Object { $_ -notmatch '^#' -and $_.Trim() } | Out-String"),
    ("logs_tamano", "foreach ($n in 'Security','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-PowerShell/Operational','System','Application') { $n + ' ' + (Get-WinEvent -ListLog $n).MaximumSizeInBytes }"),
    ("disco", "[int]((Get-PSDrive C).Free/1MB)"),
    ("rutas", "@(Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue).Count"),
    ("defender_detalle", "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled | Out-String"),
    ("wazuh_paquete", "Get-ItemProperty 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'Wazuh' } | Select-Object DisplayName,DisplayVersion,PSChildName | Out-String"),
]


def log(m):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), m), flush=True)


def ps(cmd, t=300):
    rc, o, e = L.ssh(L.IP_W, 'powershell -NoProfile -Command "%s"' % cmd.replace('"', '\\"'), timeout=t)
    return rc, (o + e).strip()


def vmrun(*a, t=600):
    p = subprocess.run([VMRUN, "-T", "ws"] + list(a), capture_output=True, text=True, timeout=t)
    return p.returncode, (p.stdout + p.stderr).strip()


def foto(nombre):
    res = []
    for n, cmd in V.COMPROBACIONES:
        res.append("## %s\n%s" % (n, ps(cmd, 180)[1]))
    for n, cmd in EXTRA_PS:
        res.append("## %s\n%s" % (n, ps(cmd, 180)[1]))
    for n, cmd in EXTRA:
        rc, o, e = L.ssh(L.IP_W, cmd, timeout=300)
        res.append("## %s\n%s" % (n, (o + e).strip()))
    txt = "\n\n".join(res) + "\n"
    open(os.path.join(EVID, "foto_%s.txt" % nombre), "w", encoding="utf-8", newline="\n").write(txt)
    return txt


def main():
    os.makedirs(EVID, exist_ok=True)
    if "--continuar" in sys.argv:          # la VM ya tiene Wazuh fuera y el cliente instalado (primer intento parado en la inscripcion)
        antes = open(os.path.join(EVID, "foto_antes.txt"), encoding="utf-8").read()
        h_pc = L.sha256_file(EXE)
        t_inst = time.time() - 3600
        return parte2(antes, h_pc, t_inst)
    rc, snaps = vmrun("listSnapshots", VMX)
    open(os.path.join(EVID, "fotos_antes.txt"), "w", encoding="utf-8").write(snaps + "\n")
    if NUEVA in snaps.split():
        sys.exit("la foto %s ya existe: no se toca" % NUEVA)
    if BASE not in snaps.split():
        sys.exit("falta la foto base %s" % BASE)
    log("revertir a %s" % BASE)
    rc, o = vmrun("revertToSnapshot", VMX, BASE)
    if rc:
        sys.exit("revert rc=%s %s" % (rc, o))
    rc, lst = vmrun("list")
    encendida_tras_revert = VMX.lower() in lst.lower()
    if not encendida_tras_revert:
        rc, o = vmrun("start", VMX, "nogui")
        if rc:
            sys.exit("start rc=%s %s" % (rc, o))
    log("esperando SSH (foto encendida=%s)" % encendida_tras_revert)
    if not L.esperar_ssh(L.IP_W, 600):
        sys.exit("sin SSH")
    time.sleep(60)                                   # que acabe el inicio de sesion automatico
    antes = foto("antes")
    log("foto antes guardada")
    # --- quitar Wazuh
    rc, o = ps("$k = Get-ItemProperty 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'Wazuh' } | Select-Object -First 1; $k.PSChildName")
    codigo = o.strip().splitlines()[-1].strip() if o.strip() else ""
    log("codigo del paquete Wazuh: %r" % codigo)
    if not codigo.startswith("{"):
        sys.exit("no se encontro el paquete de Wazuh")
    log(ps("Stop-Service WazuhSvc -ErrorAction SilentlyContinue; (Get-Service WazuhSvc -ErrorAction SilentlyContinue).Status")[1])
    rc, o = ps("$p = Start-Process msiexec.exe -ArgumentList '/x','%s','/qn','/norestart' -Wait -PassThru; $p.ExitCode" % codigo, 900)
    log("msiexec /x rc=%s salida=%s" % (rc, o))
    log(ps("Remove-Item 'C:\\Program Files (x86)\\ossec-agent' -Recurse -Force -ErrorAction SilentlyContinue; 'carpeta wazuh: ' + (Test-Path 'C:\\Program Files (x86)\\ossec-agent')")[1])
    # --- cliente de Velociraptor
    L.ssh(L.IP_W, 'cmd /c "if not exist C:\\vr-instalacion md C:\\vr-instalacion"', timeout=30)
    for f in (EXE, CFG):
        rc, o, e = L.scp_to(L.IP_W, f, "C:/vr-instalacion/" + os.path.basename(f), timeout=600)
        log("scp %s rc=%s %s" % (os.path.basename(f), rc, e.strip()[:80]))
    h_vm = ps("(Get-FileHash C:\\vr-instalacion\\velociraptor.exe -Algorithm SHA256).Hash.ToLower()")[1].strip()
    h_pc = L.sha256_file(EXE)
    log("sha256 exe victima=%s pc=%s" % (h_vm, h_pc))
    if h_vm != h_pc:
        sys.exit("el binario copiado no coincide")
    log(ps("cd C:\\vr-instalacion; & .\\velociraptor.exe --config client.config.yaml service install 2>&1 | Out-String", 600)[1][-400:])
    log(ps("Start-Service Velociraptor -ErrorAction Continue; Start-Sleep 5; Get-Service Velociraptor | Select-Object Name,Status,StartType | Out-String")[1])
    log(ps("Remove-Item 'C:\\vr-instalacion' -Recurse -Force -ErrorAction SilentlyContinue; 'instalacion: ' + (Test-Path 'C:\\vr-instalacion')")[1])
    return parte2(antes, h_pc, time.time())


def parte2(antes, h_pc, t_inst):
    # --- inscripcion: un cliente NUEVO con el nombre de la victima, visto despues de instalar
    cid = None
    for i in range(36):
        time.sleep(10)
        rc, o, e = VR.vr_query("SELECT client_id, os_info.hostname AS host, first_seen_at, last_seen_at FROM clients() ORDER BY first_seen_at DESC LIMIT 3")
        try:
            filas = json.loads(o)
        except Exception:
            filas = []
        for f in filas:
            # `first_seen_at` NO sirve (el servidor lo reescribe al arrancar): cliente distinto de los ya conocidos, del nombre de
            # la victima y visto despues de instalar
            if f["client_id"] not in CONOCIDOS and "DESKTOP" in str(f.get("host", "")).upper() and f.get("last_seen_at", 0) / 1e6 > t_inst - 120:
                cid = f["client_id"]
                break
        if cid:
            break
    log("cliente nuevo: %s" % cid)
    if not cid:
        sys.exit("el cliente no se inscribio")
    despues = foto("despues")
    # --- reinicio: el cliente debe volver solo (conexion posterior al arranque)
    log("reinicio de prueba")
    L.ssh(L.IP_W, "shutdown /r /t 5 /f", timeout=30)
    time.sleep(40)
    t_boot = time.time()
    L.esperar_ssh(L.IP_W, 600)
    vuelto = False
    for i in range(60):
        rc, o, e = VR.vr_query("SELECT last_seen_at FROM clients(client_id='%s')" % cid)
        try:
            vuelto = json.loads(o)[0]["last_seen_at"] / 1e6 > t_boot
        except Exception:
            vuelto = False
        if vuelto:
            break
        time.sleep(10)
    log("cliente reconectado tras reinicio: %s (%.0f s)" % (vuelto, time.time() - t_boot))
    time.sleep(60)
    tras = foto("tras_reinicio")
    # --- comparacion antes/despues: solo deben cambiar el cliente de Velociraptor y la ausencia de Wazuh
    dif = []
    for n in [x[0] for x in V.COMPROBACIONES] + [x[0] for x in EXTRA_PS] + [x[0] for x in EXTRA]:
        a, d = V._seccion(antes, n), V._seccion(tras, n)
        if a != d:
            dif.append(n)
    resumen = {"cliente": cid, "reconecta_tras_reinicio": vuelto, "secciones_que_cambian": dif,
               "sin_wazuh_tras": V._seccion(tras, "sin_wazuh"), "sha256_exe": h_pc,
               "auditpol_igual_que_campana_vr": V._seccion(tras, "auditpol") == V._seccion(open(V.REF_AUDITPOL, encoding="utf-8").read(), "auditpol")}
    json.dump(resumen, open(os.path.join(EVID, "resumen_L1.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    log("resumen: %s" % resumen)
    esperadas = {"cliente_vr", "sin_wazuh", "wazuh_paquete", "verificar_windows", "disco", "sesion"}
    raras = [x for x in dif if x not in esperadas]
    if raras or not vuelto or resumen["sin_wazuh_tras"] != "servicios=0 procesos=0 carpeta=False":
        sys.exit("NO se hace la foto: cambios inesperados %s / reconecta=%s / sin_wazuh=%s" % (raras, vuelto, resumen["sin_wazuh_tras"]))
    if "--sin-foto" in sys.argv:
        log("--sin-foto: se deja la VM encendida y no se crea la foto")
        return
    log("apagado suave y foto %s" % NUEVA)
    L.ssh(L.IP_W, "shutdown /s /t 5 /f", timeout=30)
    for i in range(60):
        time.sleep(5)
        if VMX.lower() not in vmrun("list")[1].lower():
            break
    rc, o = vmrun("snapshot", VMX, NUEVA)
    log("snapshot rc=%s %s" % (rc, o))
    rc, snaps2 = vmrun("listSnapshots", VMX, "showTree")
    open(os.path.join(EVID, "fotos_despues.txt"), "w", encoding="utf-8").write(snaps2 + "\n")
    log(snaps2)


if __name__ == "__main__":
    main()
