#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probar_ojos_windows.py - etapa W1 de `velociraptor-windows`: sondas SIN ataques para decidir los «ojos».

Con la victima Windows ya inscrita (foto `lab-listo-vr-windows` en marcha) y la tabla de monitorizacion del servidor con los
sensores candidatos, ejecuta acciones conocidas en la victima (proceso con marca, fichero, red al sumidero del host, registro,
DNS, texto de PowerShell) y mira QUE sensor las ve y con que forma. Despues sube los `.evtx` con `Generic.Collectors.File`
(accessor ntfs) y comprueba que traen las acciones. Todo el crudo se guarda; nada de esto es resultado de ataques.

Uso (raiz del repo, contrasena NO necesaria: la victima Windows usa clave SSH):
    python _artefactos/scripts/probar_ojos_windows.py --out D:\\TFG-VMs\\vr-windows\\sondas
"""
from __future__ import annotations

import argparse
import datetime as dt
import gzip
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import orquestar_ataques_linux as L                  # noqa: E402
import orquestar_velociraptor_linux as VR            # noqa: E402
import extraer_ventana_velociraptor as EX            # noqa: E402

CLIENTE = "C.e606222c2d842462"                       # cliente de la victima Windows (inscrito en W0)
MON = os.path.join(VR.SRV, "datastore", "clients", CLIENTE, "monitoring")
SINK = os.path.join(L.REPO, "Soporte", "Ataques", "receiver", "sink_http.py")

SENSORES = {
    "Windows.ETW.KernelProcess": {},
    "Windows.ETW.KernelFile": {},
    "Windows.ETW.KernelNetwork": {},
    "Windows.ETW.Registry": {},
    "Windows.ETW.DNS": {},
    "Windows.Events.ProcessCreation": {},
    "Windows.Events.TrackProcesses": {},
}
CONOCIDOS = sorted(set(SENSORES) | {"Windows.ETW.FileCreation", "Windows.ETW.WMIProcessCreate", "Windows.Events.ServiceCreation"})
EVTX = ["Security", "System", "Application", "Microsoft-Windows-Sysmon%4Operational", "Microsoft-Windows-PowerShell%4Operational"]

ACCIONES = [
    ("proceso_con_marca", 'cmd /c echo TFGMARKSONDA1'),
    ("fichero_crear_borrar", 'powershell -NoProfile -Command "New-Item -ItemType Directory -Force C:\\lab-attack\\sonda | Out-Null; Set-Content C:\\lab-attack\\sonda\\sonda_a.txt TFGFICHERO; Rename-Item C:\\lab-attack\\sonda\\sonda_a.txt sonda_b.txt; Remove-Item C:\\lab-attack\\sonda\\sonda_b.txt"'),
    ("red_al_sumidero", 'powershell -NoProfile -Command "$c = New-Object Net.Sockets.TcpClient; $c.Connect(\'192.168.65.1\', 9090); $c.Close()"'),
    ("registro", 'reg add HKCU\\Software\\TFGSonda /v valor /t REG_SZ /d TFGREGVALOR /f'),
    ("dns", 'powershell -NoProfile -Command "try { Resolve-DnsName tfg-sonda-dns.example -ErrorAction Stop } catch { }"'),
    ("texto_powershell", 'powershell -NoProfile -Command "Write-Output TFGTEXTOUNICO12345"'),
]
TOKENS = {"proceso_con_marca": "TFGMARKSONDA1", "fichero": "sonda_a.txt", "fichero_b": "sonda_b.txt", "red": "9090",
          "registro": "TFGSonda", "dns": "tfg-sonda-dns", "texto": "TFGTEXTOUNICO12345"}


def vql(q, t=120):
    return VR.vr_query(q, t)


def poner_tabla():
    for a in CONOCIDOS + ["Linux.Events.EBPF", "Linux.Events.ProcessExecutions", "Linux.Events.TrackProcesses", "Linux.Events.Journal",
                          "Linux.Events.DNS", "Linux.Events.HTTPConnections", "Linux.Events.SSHLogin", "Linux.Events.SSHBruteforce"]:
        vql("SELECT rm_client_monitoring(artifact='%s') AS r FROM scope()" % a)
    for a in SENSORES:
        rc, o, e = vql("SELECT add_client_monitoring(artifact='%s') AS r FROM scope()" % a)
        if rc != 0:
            raise RuntimeError("add_client_monitoring %s: %s" % (a, e[-200:]))
    t = set(VR.tabla_actual())
    if set(SENSORES) - t:
        raise RuntimeError("la tabla no quedo como se pidio: %s" % sorted(t))
    return sorted(t)


def cliente_visto():
    rc, o, e = vql("SELECT last_seen_at FROM clients(client_id='%s')" % CLIENTE, 60)
    try:
        return json.loads(o)[0]["last_seen_at"] / 1e6
    except (ValueError, IndexError, KeyError):
        return 0


def g(cmd, t=120):
    rc, o, e = L.ssh(L.IP_W, cmd, timeout=t)
    return rc, (o + e).strip()


def filas(artifact):
    d = os.path.join(MON, artifact)
    res = []
    if os.path.isdir(d):
        for f in sorted(os.listdir(d)):
            if f.endswith(".json"):
                res += EX.leer_filas(os.path.join(d, f))
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--espera", type=int, default=90)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    res = {"inicio_utc": VR.iso(VR.now_utc_dt())}
    res["tabla"] = poner_tabla()
    t_tabla = time.time()
    # el cliente recoge la tabla nueva al reconectar o en su siguiente consulta: se espera a ver filas de algun sensor
    for _ in range(36):
        if any(os.path.isdir(os.path.join(MON, s)) for s in SENSORES):
            break
        time.sleep(10)
    res["segundos_hasta_ver_sensores"] = round(time.time() - t_tabla)
    time.sleep(30)
    sink = subprocess.Popen([sys.executable, "-I", SINK, "--bind", L.IP_H, "--port", "9090", "--tcp-port", "9091",
                             "--log", os.path.join(a.out, "sumidero.log")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    try:
        t_acc = time.time()
        res["acciones"] = {}
        for nombre, cmd in ACCIONES:
            t = time.time()
            rc, o = g(cmd)
            res["acciones"][nombre] = {"rc": rc, "t_epoch": round(t, 3), "salida": o[:160]}
            time.sleep(3)
    finally:
        sink.terminate()
    time.sleep(a.espera)
    # --- lo que ve cada sensor
    res["sensores"] = {}
    for s in SENSORES:
        fs = filas(s)
        txt = b"\n".join(x[0] for x in fs).decode("utf-8", "replace")
        info = {"filas": len(fs), "tokens": {k: len(re.findall(re.escape(v), txt, re.I)) for k, v in TOKENS.items()}}
        if fs:
            info["campos"] = sorted(fs[0][1].keys())[:30]
            info["ejemplo"] = fs[0][0].decode("utf-8", "replace")[:400]
        res["sensores"][s] = info
        with gzip.GzipFile(os.path.join(a.out, s + ".jsonl.gz"), "wb", mtime=0) as gz:
            gz.write(b"\n".join(x[0] for x in fs))
    # volumen en reposo: filas por segundo en los 60 s posteriores a la espera
    n0 = {s: len(filas(s)) for s in SENSORES}
    time.sleep(60)
    res["filas_por_s_en_reposo"] = {s: round((len(filas(s)) - n0[s]) / 60.0, 2) for s in SENSORES}
    # --- subida de .evtx
    spec = "Glob\n" + "\n".join("Windows\\System32\\winevt\\Logs\\%s.evtx" % x for x in EVTX)
    t = time.time()
    rc, o, e = vql("SELECT collect_client(client_id='%s', artifacts='Generic.Collectors.File', env=dict(Root='C:', Accessor='ntfs', collectionSpec=\"%s\")) AS f FROM scope()" % (CLIENTE, spec))
    m = re.search(r"F\.[A-Z0-9]+", o)
    fid = m.group(0) if m else None
    res["evtx"] = {"flow_id": fid, "collect_rc": rc}
    estado = None
    for _ in range(120):
        rc, o2, e2 = vql("SELECT state FROM flows(client_id='%s', flow_id='%s')" % (CLIENTE, fid), 60)
        if "FINISHED" in o2 or "ERROR" in o2:
            estado = "FINISHED" if "FINISHED" in o2 else "ERROR"
            break
        time.sleep(5)
    res["evtx"]["estado"] = estado
    res["evtx"]["segundos"] = round(time.time() - t)
    res["evtx"]["ficheros"] = {}
    up = os.path.join(VR.SRV, "datastore", "clients", CLIENTE, "collections", fid or "-", "uploads")
    for d, _, fs in os.walk(up):
        for f in fs:
            p = os.path.join(d, f)
            try:
                b = EX._flujos(open(p, "rb").read())
            except Exception as ex:                  # noqa: BLE001
                res["evtx"]["ficheros"][f] = {"bytes_en_disco": os.path.getsize(p), "no_descomprime": str(ex)[:80]}
                continue
            u16 = lambda s: s.encode("utf-16-le")
            info = {"bytes_en_disco": os.path.getsize(p), "bytes": len(b), "cabecera": b[:8].decode("latin1"),
                    "tokens_utf16": {k: b.count(u16(v)) for k, v in TOKENS.items()}}
            res["evtx"]["ficheros"][f] = info
            with gzip.GzipFile(os.path.join(a.out, "evtx_" + f + ".gz"), "wb", mtime=0) as gz:
                gz.write(b)
    res["fin_utc"] = VR.iso(VR.now_utc_dt())
    with open(os.path.join(a.out, "sondas.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(res, fh, ensure_ascii=False, indent=1)
    print(json.dumps({k: res[k] for k in ("segundos_hasta_ver_sensores", "filas_por_s_en_reposo")}, indent=1))
    for s, i in res["sensores"].items():
        print("%-34s filas=%-6d tokens=%s" % (s, i["filas"], {k: v for k, v in i["tokens"].items() if v}))
    print("evtx:", res["evtx"]["estado"], "en", res["evtx"]["segundos"], "s")
    for f, i in res["evtx"]["ficheros"].items():
        print("  ", f, i.get("bytes"), i.get("cabecera"), {k: v for k, v in i.get("tokens_utf16", {}).items() if v})


if __name__ == "__main__":
    main()
