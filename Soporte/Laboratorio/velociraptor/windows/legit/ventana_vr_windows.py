# -*- coding: utf-8 -*-
"""ventana_vr_windows.py - encadena la ventana de actividad normal de Velociraptor en Windows (equivalente de
`D:\\TFG-VMs\\lab-logs\\ventana_chain.sh` de Wazuh Windows), sin contrasenas:

  t0-45 min  prep (reintentos)        t0-20 min  arm          t0-20..t1  watch_loop_vr.ps1 (cada 30 min, sin SSH)
  t1+2 min   cosecha  ->  crudo (sello despues + legit_vr_windows.py cierre)  ->  verificacion V1-V10  ->  resultado por accion
  y, SOLO si la cosecha y el crudo estan hechos: cleanup (para la actividad, apaga la VM) -> foto final `post-<fecha>`.
Registro: D:\\TFG-VMs\\lab-logs\\ventana_vr_windows_<fecha>.txt. Se lanza DESACOPLADO (no depende de la sesion que lo arranca).
Uso: python ventana_vr_windows.py --t0 2026-12-07T00:00:00Z --t1 2026-12-10T00:00:00Z [--ensayo] [--sin-foto]
`--ensayo`: ventana corta (la verificacion no exige 72 h); por defecto no hace foto final.
"""
import argparse
import datetime as dt
import os
import subprocess
import sys
import time

REPO = r"D:\TFG\HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE"
DIR = os.path.join(REPO, "Soporte", "Laboratorio", "velociraptor", "windows", "legit")
CTL = os.path.join(DIR, "windows_legit_host_control_vr.ps1")
WATCH = os.path.join(DIR, "watch_loop_vr.ps1")
SCR = os.path.join(REPO, "_artefactos", "scripts")
VMRUN = r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"
VMX = r"D:\TFG-VMs\victima-windows\victima-windows.vmx"
LOG = None


def log(m):
    linea = "[%s] %s" % (dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), m)
    with open(LOG, "a", encoding="utf-8") as fh:
        fh.write(linea + "\n")
    print(linea, flush=True)


def esperar(t):
    while dt.datetime.now(dt.timezone.utc) < t:
        time.sleep(min(30, max(1, (t - dt.datetime.now(dt.timezone.utc)).total_seconds())))


def ps(fase, *extra, timeout=3600):
    # La salida va DIRECTA al fichero de registro (no a una tuberia): `prep` deja vivos procesos hijos (receptor del latido,
    # GHOSTS, internet local) que heredan la salida; con una tuberia la llamada no volveria nunca (medido el 3-dic).
    with open(LOG, "a", encoding="utf-8") as fh:
        p = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", CTL, "-Phase", fase] + list(extra),
                           stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=timeout, cwd=REPO)
    return p.returncode


def py(*args, timeout=6 * 3600):
    with open(LOG, "a", encoding="utf-8") as fh:
        p = subprocess.run([sys.executable] + list(args), stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                           timeout=timeout, cwd=REPO)
    return p.returncode


def main():
    global LOG
    ap = argparse.ArgumentParser()
    ap.add_argument("--t0", required=True)
    ap.add_argument("--t1", required=True)
    ap.add_argument("--ensayo", action="store_true")
    ap.add_argument("--sin-foto", action="store_true")
    ap.add_argument("--prep-min", type=int, default=45)
    ap.add_argument("--arm-min", type=int, default=20)
    a = ap.parse_args()
    t0 = dt.datetime.strptime(a.t0, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    t1 = dt.datetime.strptime(a.t1, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    fecha = t0.strftime("%Y-%m-%d")
    LOG = r"D:\TFG-VMs\lab-logs\ventana_vr_windows_%s%s.txt" % (fecha, "_ensayo" if a.ensayo else "")
    base = r"D:\TFG-VMs\legitimo-vr-windows-%s" % fecha
    log("VENTANA Velociraptor Windows t0=%s t1=%s ensayo=%s (sin contrasenas)" % (a.t0, a.t1, a.ensayo))
    # --- prep
    esperar(t0 - dt.timedelta(minutes=a.prep_min))
    rc = 1
    for i in range(1, 13):
        log("PREP intento %d" % i)
        rc = ps("prep")
        log("PREP rc=%s" % rc)
        if rc == 0:
            break
        time.sleep(120)
    if rc != 0:
        log("PREP FALLO tras reintentos: ventana NO lanzada")
        return 1
    # --- arm
    esperar(t0 - dt.timedelta(minutes=a.arm_min))
    log("ARM")
    rc = ps("arm", "-T0", a.t0, "-T1", a.t1)
    log("ARM rc=%s" % rc)
    if rc != 0:
        log("ARM FALLO: ventana NO lanzada")
        return 1
    # --- vigilancia (hasta t1)
    log("WATCH_LOOP arranca")
    with open(LOG, "a", encoding="utf-8") as fh:
        p = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", WATCH], stdout=fh,
                           stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, cwd=REPO)
    log("WATCH_LOOP fin rc=%s" % p.returncode)
    # --- cierre
    esperar(t1 + dt.timedelta(minutes=2))
    log("COSECHA")
    rc = ps("cosecha")
    log("COSECHA rc=%s" % rc)
    if rc != 0:
        log("COSECHA FALLO: parado (VM encendida, esperando revision)")
        return 1
    log("CRUDO")
    rc = ps("crudo", timeout=6 * 3600)
    log("CRUDO rc=%s" % rc)
    if rc != 0:
        log("CRUDO FALLO: parado (VM encendida, esperando revision)")
        return 1
    log("VERIFICACION V1-V10")
    args = [os.path.join(SCR, "verificar_validez_ventana_vr_windows.py"), "--dir", base, "--t0", a.t0, "--t1", a.t1,
            "--informe", os.path.join(base, "productos", "veredicto_validez.md")]
    if a.ensayo:
        args.append("--ensayo")
    log("VERIFICACION rc=%s" % py(*args))
    log("RESULTADO POR ACCION")
    log("ACCIONES rc=%s" % py(os.path.join(SCR, "resultado_acciones_windows.py"),
                              "--acciones", os.path.join(base, "crudo_vr", "acciones", "ghosts_acciones_por_accion.csv"),
                              "--sysmon", os.path.join(base, "cosecha", "invitado", "evtx", "Sysmon.evtx"),
                              "--web", os.path.join(base, "crudo_vr", "registros_pc", "web_access.log"),
                              "--t0", a.t0, "--t1", a.t1, "--salida", os.path.join(base, "productos", "resultado_acciones.csv"),
                              "--resumen", os.path.join(base, "productos", "resultado_acciones_resumen.txt")))
    log("CLEANUP")
    log("CLEANUP rc=%s" % ps("cleanup"))
    if not (a.ensayo or a.sin_foto):
        nombre = "post-vr-windows-legit-%s" % fecha
        p = subprocess.run([VMRUN, "-T", "ws", "snapshot", VMX, nombre], capture_output=True, text=True)
        log("FOTO %s rc=%s %s" % (nombre, p.returncode, (p.stdout + p.stderr).strip()))
    log("VENTANA TERMINADA")
    return 0


if __name__ == "__main__":
    sys.exit(main())
