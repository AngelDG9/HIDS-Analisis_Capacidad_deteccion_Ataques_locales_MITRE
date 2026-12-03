#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verificar_validez_ventana_vr_windows.py - criterios V1..V10 de la ventana de actividad normal de Velociraptor en Windows
(`_fases/velociraptor-windows-legit/plan.md` §5). SOLO LEE lo guardado (y el registro de eventos del PC para V8). Codigo propio.

Entrada: la carpeta de la ventana (`D:\\TFG-VMs\\legitimo-vr-windows-<fecha>`), con `cosecha\\` (programa de la victima, igual que
Wazuh) y `crudo_vr\\` (`legit_vr_windows.py cierre`). Escribe un informe Markdown con PASS/FAIL/NA por criterio y el veredicto
(mismas reglas que Wazuh: VALIDA | VALIDA CON INCIDENCIA (solo V3/V9 con incidencias declaradas) | INVALIDA).
Uso: python verificar_validez_ventana_vr_windows.py --dir D:\\TFG-VMs\\legitimo-vr-windows-2026-12-07 --t0 ... --t1 ...
        --informe <md> [--copia2 <carpeta>] [--ensayo]
`--ensayo`: ventana corta (no 72 h): V2 compara solo con lo programado entre t0 y t1 y V8 no exige el PC sin reiniciar.
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys

VR_EXE = r"D:\TFG-VMs\material-velociraptor\velociraptor.exe"
SENSORES = ["Windows.ETW.KernelProcess", "Windows.ETW.KernelFile", "Windows.ETW.KernelNetwork", "Windows.ETW.DNS"]
RECETA_DIA = {1: 163, 2: 178, 3: 163}           # acciones por dia (jornada + campana), igual que Wazuh
HUECO_MAX_S = 600


def iso(s):
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


# ------------------------------------------------------------------ funciones puras (probadas)
def hueco_maximo(tiempos, t0, t1):
    """Mayor hueco (s) entre sucesos consecutivos dentro de [t0,t1], contando los bordes. Lista de epoch."""
    ts = sorted(t for t in tiempos if t0 <= t <= t1)
    if not ts:
        return t1 - t0, None, None
    puntos = [t0] + ts + [t1]
    gaps = [(puntos[i + 1] - puntos[i], puntos[i]) for i in range(len(puntos) - 1)]
    g, desde = max(gaps)
    return g, ts[0], ts[-1]


def acciones_por_dia(filas, t0, t1):
    c = collections.Counter()
    for f in filas:
        t = dt.datetime.strptime(f["createdutc"][:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc).timestamp()
        if t0 <= t < t1:
            c[f["createdutc"][:10]] += 1
    return dict(sorted(c.items()))


def fuera_de_bloque(filas, t0, t1, ini="08:00", fin="17:50"):
    """Acciones fuera del horario de la receta (jornada 08:00-17:00Z + campana hasta 17:50Z)."""
    return [f["createdutc"] for f in filas if not (ini <= f["createdutc"][11:16] <= fin)
            and t0 <= dt.datetime.strptime(f["createdutc"][:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc).timestamp() < t1]


def veredicto(res):
    fallos = [k for k, (e, _) in res.items() if e == "FAIL"]
    if not fallos:
        return "VALIDA"
    if set(fallos) <= {"V3", "V9"}:
        return "VALIDA CON INCIDENCIA"
    return "INVALIDA"


# ------------------------------------------------------------------ lectura
def evtx_tiempos(ruta_evtx, t0, t1, tmp):
    """[(epoch, id, canal_eventdata)] de un .evtx (o .evtx.gz) en [t0,t1], con el analizador de Velociraptor."""
    p = ruta_evtx
    if p.endswith(".gz"):
        os.makedirs(tmp, exist_ok=True)
        p = os.path.join(tmp, os.path.basename(p)[:-3].replace("%", "_"))
        with gzip.open(ruta_evtx, "rb") as a, open(p, "wb") as b:
            for blk in iter(lambda: a.read(1 << 20), b""):
                b.write(blk)
    q = ("SELECT System.TimeCreated.SystemTime AS t, System.EventID.Value AS id, EventData.IpAddress AS ip, "
         "EventData.LogonType AS lt, EventData.ProcessName AS pn FROM parse_evtx(filename='%s') WHERE t >= %f AND t <= %f" % (p.replace("\\", "/"), t0, t1))
    env = dict(os.environ, __COMPAT_LAYER="RunAsInvoker")
    r = subprocess.run([VR_EXE, "query", q, "--format", "jsonl"], capture_output=True, env=env, timeout=3600)
    out = []
    for linea in r.stdout.decode("utf-8", "replace").splitlines():
        if linea.startswith("{"):
            try:
                d = json.loads(linea)
                out.append((float(d["t"]), d.get("id"), d.get("ip"), d.get("lt"), d.get("pn") or ""))
            except (ValueError, KeyError):
                pass
    if p != ruta_evtx:
        os.remove(p)
    return out


def etw_tiempos(carpeta_monitoring, sensor, t0, t1):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import vr_windows_comun as V
    ts = []
    d = os.path.join(carpeta_monitoring, sensor)
    if not os.path.isdir(d):
        return ts
    dias = {(dt.datetime.fromtimestamp(t0, dt.timezone.utc) + dt.timedelta(days=k)).strftime("%Y-%m-%d") for k in range(-1, int((t1 - t0) // 86400) + 3)}
    for f in sorted(os.listdir(d)):
        if not f.endswith(".json") or f[:10] not in dias:
            continue
        with open(os.path.join(d, f), "rb") as fh:
            for linea in fh:
                if not linea.startswith(b"{"):
                    continue
                try:
                    h, origen = V.hora_evento_windows(json.loads(linea))
                except ValueError:
                    continue
                if origen == "evento" and t0 <= h.timestamp() <= t1:
                    ts.append(h.timestamp())
    return ts


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--t0", required=True)
    ap.add_argument("--t1", required=True)
    ap.add_argument("--informe", required=True)
    ap.add_argument("--copia2", default="")
    ap.add_argument("--ensayo", action="store_true")
    a = ap.parse_args(argv)
    t0, t1 = iso(a.t0).timestamp(), iso(a.t1).timestamp()
    cos, cru = os.path.join(a.dir, "cosecha"), os.path.join(a.dir, "crudo_vr")
    tmp = os.path.join(a.dir, "tmp_verif")
    res, det = {}, []

    # V1 cobertura: .evtx subidos por Velociraptor (Sysmon y Security) y sensor ETW de red
    ev_dir = os.path.join(cru, "evtx_vr")
    t_sysmon = [x[0] for x in evtx_tiempos(os.path.join(ev_dir, "Microsoft-Windows-Sysmon%4Operational.evtx.gz"), t0, t1, tmp)]
    sec = evtx_tiempos(os.path.join(ev_dir, "Security.evtx.gz"), t0, t1, tmp)
    g1, p1, u1 = hueco_maximo(t_sysmon + [x[0] for x in sec], t0, t1)
    t_red = etw_tiempos(os.path.join(cru, "datastore_cliente", "monitoring"), "Windows.ETW.KernelNetwork", t0, t1)
    g2, p2, u2 = hueco_maximo(t_red, t0, t1)
    ok1 = g1 <= HUECO_MAX_S and g2 <= HUECO_MAX_S
    res["V1"] = ("PASS" if ok1 else "FAIL", "hueco max .evtx (Sysmon+Security)=%.0f s (%d sucesos); hueco max ETW red=%.0f s (%d filas); limite %d s"
                 % (g1, len(t_sysmon) + len(sec), g2, len(t_red), HUECO_MAX_S))

    # V1b/V2 receta
    csv.field_size_limit(10 ** 9)
    filas = list(csv.DictReader(open(os.path.join(cru, "acciones", "ghosts_acciones_por_accion.csv"), encoding="utf-8", errors="replace", newline="")))
    pd_ = acciones_por_dia(filas, t0, t1)
    fb = fuera_de_bloque(filas, t0, t1)
    if a.ensayo:
        res["V2"] = ("NA", "ensayo: %d acciones en [t0,t1] por dia %s; fuera de bloque=%d" % (sum(pd_.values()), pd_, len(fb)))
    else:
        dias = sorted(pd_)
        malos = [d for k, d in enumerate(dias[:3], 1) if pd_[d] < 0.9 * RECETA_DIA[k]]
        ok2 = len(dias) >= 3 and not malos and not fb
        res["V2"] = ("PASS" if ok2 else "FAIL", "acciones por dia %s (receta %s; >=90 %%); fuera de bloque=%d" % (pd_, RECETA_DIA, len(fb)))

    # V3 servidor y cliente: lineas de vigilancia dentro de la ventana
    vig = os.path.join(cru, "registros_pc", "evidencia_vigilancia_windows.log")
    n_ok = n_al = 0
    if os.path.isfile(vig):
        for l in open(vig, encoding="utf-8-sig", errors="replace"):
            m = re.match(r"\[(\S+)\] (.*)", l)
            if not m:
                continue
            try:
                t = iso(m.group(1)).timestamp()
            except ValueError:
                continue
            if t0 <= t <= t1:
                if m.group(2).startswith("ALARMA"):
                    n_al += 1
                else:
                    n_ok += 1
    esperados = int((t1 - t0) // 1800)
    res["V3"] = ("PASS" if n_al == 0 and n_ok >= max(1, esperados - 4) else "FAIL",
                 "chequeos sin alarma=%d con alarma=%d (esperados ~%d)" % (n_ok, n_al, esperados))

    # V4 contaminacion: inicios de sesion desde el PC dentro de la ventana; hijos de vmtoolsd en el latido
    # En Windows, el SSH del PC deja 4624 de tipo 3 SIN direccion ("-") y con proceso `sshd.exe` (medido en el ensayo del 3-dic):
    # se cuentan esas sesiones y, por si acaso, cualquier 4624 desde la IP del PC.
    logon_pc = [x for x in sec if x[1] == 4624 and (str(x[2]) == "192.168.65.1" or "sshd" in str(x[4]).lower())]
    hb = os.path.join(cru, "registros_pc", "evidencia_heartbeat.jsonl")
    hijos = 0
    rutas = 0
    deltas = []
    n_hb = 0
    if os.path.isfile(hb):
        for l in open(hb, encoding="utf-8", errors="replace"):
            try:
                o = json.loads(l)
                t = iso(o.get("recv_utc", o.get("ts_utc"))).timestamp()
            except (ValueError, TypeError):
                continue
            if t0 <= t <= t1:
                n_hb += 1
                hijos += int(o.get("hijos_vmtoolsd") or 0)
                rutas += int(o.get("ruta_defecto") or 0)
                if o.get("delta_s") is not None:
                    deltas.append(float(o["delta_s"]))
    res["V4"] = ("PASS" if not logon_pc and hijos == 0 else "FAIL", "sesiones 4624 por SSH (sshd.exe) o desde 192.168.65.1=%d; hijos de vmtoolsd en %d latidos=%d" % (len(logon_pc), n_hb, hijos))
    res["V5"] = ("PASS" if rutas == 0 and n_hb > 0 else "FAIL", "latidos con ruta por defecto=%d de %d" % (rutas, n_hb))

    # V6 crudo: MANIFEST de crudo_vr y de la cosecha recomprobados; copia 2
    malos = []
    for base, man in ((cru, "MANIFEST.tsv"),):
        for l in list(open(os.path.join(base, man), encoding="utf-8"))[1:]:
            f, n, h = l.rstrip("\n").split("\t")
            p = os.path.join(base, f)
            if not os.path.isfile(p) or sha(p) != h:
                malos.append(f)
    c2 = "sin copia 2 indicada"
    ok_c2 = not a.ensayo and bool(a.copia2)
    if a.copia2:
        ok_c2 = os.path.isfile(os.path.join(a.copia2, "crudo_vr", "MANIFEST.tsv"))
        c2 = "copia 2 en %s: %s" % (a.copia2, ok_c2)
    ok6 = not malos and os.path.isfile(os.path.join(cru, "crudo.done")) and os.path.isfile(os.path.join(cos, "cosecha.done")) and (ok_c2 or a.ensayo)
    res["V6"] = ("PASS" if ok6 else "FAIL", "ficheros que no cuadran con MANIFEST=%d; %s" % (len(malos), c2))

    # V7 sin cambios
    sa = os.path.join(cru, "registros_pc", "evidencia_sello_antes.json")
    sd = os.path.join(cru, "registros_pc", "evidencia_sello_despues.json")
    if os.path.isfile(sa) and os.path.isfile(sd):
        A, D = json.load(open(sa, encoding="utf-8")), json.load(open(sd, encoding="utf-8"))
        dif = [k for k in ("ficheros_pc", "client_config_pc", "tabla_sha", "victima") if A.get(k) != D.get(k)]
        res["V7"] = ("PASS" if not dif else "FAIL", "diferencias antes/despues: %s" % (dif or "ninguna"))
    else:
        res["V7"] = ("NA" if a.ensayo else "FAIL", "faltan los sellos antes/despues")

    # V8 estabilidad: reinicios de la victima (cosecha) y del PC
    rein = os.path.join(cos, "invitado", "sistema", "reinicios.txt")
    txt = open(rein, encoding="utf-8", errors="replace").read() if os.path.isfile(rein) else ""
    n_rein = len(re.findall(r"\b(6005|6006|6008|1074)\b", txt))
    ps = subprocess.run(["powershell", "-NoProfile", "-Command",
                         "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); "
                         "@(Get-WinEvent -FilterHashtable @{LogName='System'; Id=41,42,107; StartTime=[datetime]::Parse('%s').ToLocalTime()} "
                         "-ErrorAction SilentlyContinue | Where-Object { $_.TimeCreated.ToUniversalTime() -le [datetime]::Parse('%s').ToUniversalTime() }).Count" % (a.t0, a.t1)],
                        capture_output=True, text=True, timeout=120)
    lineas = ps.stdout.split()
    boot = lineas[0] if lineas else "?"
    kp = int(lineas[1]) if len(lineas) > 1 and lineas[1].isdigit() else -1
    ok8 = n_rein == 0 and kp == 0 and (a.ensayo or (boot != "?" and iso(boot).timestamp() < t0))
    res["V8"] = ("PASS" if ok8 else "FAIL", "reinicios victima (6005/6006/6008/1074 en reinicios.txt)=%d; PC arrancado %s; Kernel-Power 41/42/107 en ventana=%d" % (n_rein, boot, kp))

    # V9 reloj
    dr = None
    cd = os.path.join(cos, "cosecha.done")
    if os.path.isfile(cd):
        m = re.search(r"delta_reloj_s=(-?[\d.]+)", open(cd, encoding="utf-8-sig", errors="replace").read())
        dr = float(m.group(1)) if m else None
    dmax = max((abs(x) for x in deltas), default=None)
    ok9 = dr is not None and abs(dr) <= 2 and (dmax is None or dmax <= 5)
    res["V9"] = ("PASS" if ok9 else "FAIL", "delta en la cosecha=%s s; max |delta| de los latidos=%s s" % (dr, dmax))

    # V10 completitud: marca FIN en los 4 sensores; .evtx de Velociraptor = .evtx copiados por SSH (mismos sucesos en la ventana)
    fases = json.load(open(os.path.join(cru, "fases.json"), encoding="utf-8"))
    por = fases.get("marca_fin", {}).get("por_sensor", {})
    fin_ok = all(s in por for s in SENSORES)
    comp = []
    for canal_vr, canal_cos in (("Security.evtx.gz", "Security.evtx"), ("Microsoft-Windows-Sysmon%4Operational.evtx.gz", "Sysmon.evtx")):
        pc = os.path.join(cos, "invitado", "evtx", canal_cos)
        if not os.path.isfile(pc):
            comp.append("%s: falta la copia por SSH" % canal_cos)
            continue
        a_ = collections.Counter(x[1] for x in evtx_tiempos(os.path.join(ev_dir, canal_vr), t0, t1, tmp))
        b_ = collections.Counter(x[1] for x in evtx_tiempos(pc, t0, t1, tmp))
        if a_ != b_:
            comp.append("%s: Velociraptor %d sucesos, SSH %d" % (canal_cos, sum(a_.values()), sum(b_.values())))
    res["V10"] = ("PASS" if fin_ok and not comp else "FAIL", "marca FIN en %d/4 sensores; comparacion .evtx VR vs SSH: %s" % (len(por), comp or "identicos en la ventana"))

    ver = veredicto(res)
    out = ["# Validez de la ventana de Velociraptor Windows %s -> %s%s" % (a.t0, a.t1, " (ENSAYO)" if a.ensayo else ""), "",
           "| Criterio | Estado | Detalle |", "|---|---|---|"]
    out += ["| %s | %s | %s |" % (k, e, d) for k, (e, d) in res.items()]
    out += ["", "**Veredicto: %s**" % ver, ""]
    os.makedirs(os.path.dirname(os.path.abspath(a.informe)), exist_ok=True)
    open(a.informe, "w", encoding="utf-8", newline="\n").write("\n".join(out))
    print("\n".join(out))
    return 0 if ver != "INVALIDA" else 1


if __name__ == "__main__":
    sys.exit(main())
