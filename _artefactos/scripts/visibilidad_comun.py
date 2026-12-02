# -*- coding: utf-8 -*-
"""visibilidad_comun.py - ¿llega a verse cada huella de un ataque? Mismo criterio para Wazuh y Velociraptor, Windows y Linux.

Las HUELLAS (señales) las escribieron dos evaluadores a ciegas desde el codigo de cada guion
(`_fases/velociraptor-windows/instrucciones/D_senales_de_visibilidad.md`); aqui se lee lo que grabo cada sistema, se pasa a un
formato comun de sucesos y se comprueba si cada huella aparece en la ventana del ataque. No interviene ninguna alerta ni regla.

Suceso comun: dict(t=epoch, k=kind, ...) con
  k='proc'   : name (ejecutable, minusculas, sin .exe), cmd (linea de comandos), parent (ejecutable del padre, minusculas)
  k='file'   : path (minusculas, '/' como separador)
  k='reg'    : key  (minusculas, '\\' como separador, HKLM/HKCU/... normalizado)
  k='net'    : ip, port
  k='dns'    : q
  k='script' : text (bloque de PowerShell)
  k='svc'    : text (servicio o tarea)
Sin secretos.
"""
from __future__ import annotations

import csv
import fnmatch
import gzip
import json
import os
import re
import subprocess
import datetime as dt

TIPOS = ("proceso", "linea_de_comandos", "fichero", "registro", "red", "texto_de_guion", "servicio_o_tarea")


# ----------------------------------------------------------------------------- señales
def clave_guion(nombre):
    """ATA049_ataque.sh -> ATA049 ; ATA024_ataque_rev.sh -> ATA024_rev ; ATA070_ataque.ps1 -> ATA070"""
    n = re.sub(r"\.(sh|ps1)$", "", nombre.strip()).replace("_ataque", "")
    return n


def leer_senales(ruta):
    res = {}
    with open(ruta, encoding="utf-8", newline="") as fh:
        for f in csv.DictReader(fh):
            t = f["tipo"].strip()
            if t not in TIPOS:
                raise ValueError("tipo desconocido %r" % t)
            res.setdefault(clave_guion(f["guion"]), []).append({"tipo": t, "patron": f["patron"].strip(),
                                                                 "lab": f["en_carpeta_lab"].strip().lower() == "si"})
    return res


# ----------------------------------------------------------------------------- normalizacion
def norm_path(p):
    p = (p or "").lower().replace("\\\\", "\\").replace("\\", "/")
    p = re.sub(r"/{2,}", "/", p)
    return p.replace("//?/", "").replace("/??/", "")


def norm_key(k):
    k = (k or "").lower().replace("/", "\\")
    for corto, largo in (("hklm", "hkey_local_machine"), ("hkcu", "hkey_current_user"), ("hku", "hkey_users"), ("hkcr", "hkey_classes_root")):
        k = re.sub(r"^%s(?=\\|$)" % largo, corto, k)
    k = re.sub(r"^\\registry\\machine", "hklm", k)
    k = re.sub(r"^\\registry\\user", "hku", k)
    return k


def nombre_exe(p):
    n = (p or "").lower().replace("\\", "/").rsplit("/", 1)[-1]
    return n[:-4] if n.endswith(".exe") else n


def epoch(s):
    s = s.strip().replace("Z", "+00:00")
    if "." in s:
        cab, resto = s.split(".", 1)
        m = re.match(r"(\d+)(.*)", resto)
        s = cab + "." + m.group(1)[:6].ljust(6, "0") + m.group(2)
    d = dt.datetime.fromisoformat(s)
    return (d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)).timestamp()


def _g(d, *ks):
    for k in ks:
        if isinstance(d, dict) and k in d:
            d = d[k]
        else:
            return None
    return d


def _ed(ed, *nombres):
    """Campo de EventData sin distinguir mayusculas (Wazuh usa lowerCamel, Velociraptor CamelCase)."""
    if not isinstance(ed, dict):
        return None
    bajo = {k.lower(): v for k, v in ed.items()}
    for n in nombres:
        v = bajo.get(n.lower())
        if v not in (None, ""):
            return v
    return None


def sucesos_de_evento_windows(canal, eid, ed, t, sysd=None):
    """Convierte UN evento de Windows (Security/System/Sysmon/PowerShell/...) a sucesos comunes."""
    canal = (canal or "").lower()
    eid = str(eid)
    out = []
    if "sysmon" in canal:
        if eid == "1":
            out.append(dict(t=t, k="proc", name=nombre_exe(_ed(ed, "image")), cmd=_ed(ed, "commandLine") or "",
                            parent=nombre_exe(_ed(ed, "parentImage"))))
        elif eid == "3":
            out.append(dict(t=t, k="net", ip=_ed(ed, "destinationIp") or "", port=str(_ed(ed, "destinationPort") or "")))
        elif eid in ("11", "23", "26", "15"):
            out.append(dict(t=t, k="file", path=norm_path(_ed(ed, "targetFilename"))))
        elif eid in ("12", "13", "14"):
            out.append(dict(t=t, k="reg", key=norm_key(_ed(ed, "targetObject"))))
        elif eid == "22":
            out.append(dict(t=t, k="dns", q=(_ed(ed, "queryName") or "").lower()))
        elif eid in ("19", "20", "21"):
            out.append(dict(t=t, k="svc", text=json.dumps(ed, ensure_ascii=False).lower()))
    elif "powershell" in canal:
        if eid == "4104":
            out.append(dict(t=t, k="script", text=_ed(ed, "scriptBlockText") or ""))
    elif canal == "security":
        if eid == "4688":
            out.append(dict(t=t, k="proc", name=nombre_exe(_ed(ed, "newProcessName")), cmd=_ed(ed, "commandLine") or "",
                            parent=nombre_exe(_ed(ed, "parentProcessName"))))
        elif eid in ("4698", "4699", "4700", "4701", "4702", "4697", "4720", "4722", "4726", "4732", "5140", "5142", "5143", "5144"):
            out.append(dict(t=t, k="svc", text=json.dumps(ed, ensure_ascii=False).lower()))
    elif canal == "system":
        if eid in ("7045", "7036", "7040", "7034", "6005", "6006", "1074"):
            out.append(dict(t=t, k="svc", text=json.dumps(ed, ensure_ascii=False).lower()))
    return out


# ----------------------------------------------------------------------------- fuentes de Windows
def sucesos_wazuh_windows(ruta_archives_gz):
    """Todo lo que recogio el agente de Wazuh (archives.json): eventos de Windows y vigilancia de ficheros/registro."""
    res = []
    with gzip.open(ruta_archives_gz, "rt", encoding="utf-8", errors="replace") as fh:
        for linea in fh:
            if not linea.startswith("{"):
                continue
            try:
                d = json.loads(linea)
            except ValueError:
                continue
            w = _g(d, "data", "win")
            if isinstance(w, dict):
                s = w.get("system", {})
                try:
                    t = epoch(s.get("systemTime"))
                except Exception:      # noqa: BLE001
                    continue
                res += sucesos_de_evento_windows(s.get("channel", "").split("-")[-1] if "sysmon" not in s.get("channel", "").lower()
                                                  and "powershell" not in s.get("channel", "").lower() else s.get("channel", ""),
                                                  s.get("eventID"), w.get("eventdata", {}), t)
                continue
            sc = d.get("syscheck")
            if isinstance(sc, dict) and sc.get("path"):
                try:
                    t = epoch(d.get("timestamp"))
                except Exception:      # noqa: BLE001
                    continue
                p = sc["path"]
                if re.match(r"^(hk|\\registry)", p.lower()):
                    res.append(dict(t=t, k="reg", key=norm_key(p)))
                else:
                    res.append(dict(t=t, k="file", path=norm_path(p)))
    return res


def sucesos_vr_evtx(carpeta_evtx_gz, t_ini, t_fin, velociraptor_exe, tmp):
    """Lee los .evtx subidos (gz) con el analizador de Velociraptor (`parse_evtx`), solo la ventana [t_ini, t_fin]."""
    res = []
    os.makedirs(tmp, exist_ok=True)
    for f in sorted(os.listdir(carpeta_evtx_gz)):
        if not f.endswith(".gz"):
            continue
        canal = f[:-len(".evtx.gz")].replace("%4", "/")
        destino = os.path.join(tmp, f[:-3].replace("%", "_"))
        with gzip.open(os.path.join(carpeta_evtx_gz, f), "rb") as a, open(destino, "wb") as b:
            while True:
                bloque = a.read(1 << 20)
                if not bloque:
                    break
                b.write(bloque)
        q = ("SELECT System.TimeCreated.SystemTime AS t, System.EventID.Value AS id, EventData FROM parse_evtx(filename='%s') "
             "WHERE t >= %f AND t <= %f" % (destino.replace("\\", "/"), t_ini, t_fin))
        env = dict(os.environ, __COMPAT_LAYER="RunAsInvoker")
        p = subprocess.run([velociraptor_exe, "query", q, "--format", "jsonl"], capture_output=True, env=env, timeout=1800)
        for linea in p.stdout.decode("utf-8", "replace").splitlines():
            if not linea.startswith("{"):
                continue
            try:
                d = json.loads(linea)
            except ValueError:
                continue
            res += sucesos_de_evento_windows(canal.split("/")[0] if canal.lower() in ("security", "system", "application")
                                              else canal, d.get("id"), d.get("EventData") or {}, float(d["t"]))
        os.remove(destino)
    return res


def _hora_etw(r):
    from vr_windows_comun import hora_evento_windows
    h, origen = hora_evento_windows(r)
    return (h.timestamp() if h else None), origen


def sucesos_vr_etw(carpeta_raw):
    """Sensores ETW de Velociraptor en Windows (recortes gz de la ventana)."""
    res = []
    procs = {}                                    # (pid, inicio) -> info enriquecida

    def leer(art):
        p = os.path.join(carpeta_raw, art + ".jsonl.gz")
        if not os.path.isfile(p):
            return
        with gzip.open(p, "rt", encoding="utf-8", errors="replace") as fh:
            for l in fh:
                if l.startswith("{"):
                    try:
                        yield json.loads(l)
                    except ValueError:
                        continue
    for r in leer("Windows.ETW.KernelProcess"):
        pi = r.get("ParentProcInfo") or {}
        if pi.get("Pid") and pi.get("StartTime"):
            procs[(pi["Pid"], pi["StartTime"])] = pi
        if r.get("EventType") == "ProcessStart":
            t, o = _hora_etw(r)
            img = re.sub(r"^\\device\\harddiskvolume\d+", "", (r.get("EventData", {}).get("ImageName") or "").lower())
            if t and img:
                res.append(dict(t=t, k="proc", name=nombre_exe(img), cmd="", parent=nombre_exe(pi.get("Exe") or ""), solo_imagen=True))
    for r in leer("Windows.ETW.KernelFile"):
        t, o = _hora_etw(r)
        pi = r.get("ProcInfo") or {}                     # el proceso que abre el fichero: tambien trae su linea de comandos
        if pi.get("Pid") and pi.get("StartTime"):
            procs[(pi["Pid"], pi["StartTime"])] = pi
        n = (r.get("EventData") or {}).get("FileName")
        if t and n:
            res.append(dict(t=t, k="file", path=norm_path(n)))
    for r in leer("Windows.ETW.KernelNetwork"):
        t, o = _hora_etw(r)
        pi = r.get("ProcInfo") or {}
        if pi.get("Pid") and pi.get("StartTime"):
            procs[(pi["Pid"], pi["StartTime"])] = pi
        ed = r.get("EventData") or {}
        if t and ed.get("dport"):
            res.append(dict(t=t, k="net", ip=ed.get("daddr") or "", port=str(ed.get("dport"))))
    for r in leer("Windows.ETW.DNS"):
        t, o = _hora_etw(r)
        pi = r.get("Process") or {}
        if pi.get("Pid") and pi.get("StartTime"):
            procs[(pi["Pid"], pi["StartTime"])] = pi
        if t and r.get("Query"):
            res.append(dict(t=t, k="dns", q=r["Query"].lower()))
    for r in leer("Windows.ETW.Registry"):
        t, o = _hora_etw(r)
        if t and r.get("KeyName"):
            res.append(dict(t=t, k="reg", key=norm_key(r["KeyName"])))
    # tabla de procesos (nombre, linea de comandos) construida con la informacion enriquecida que trae CUALQUIER sensor
    for (pid, ini), pi in procs.items():
        try:
            t = epoch(ini)
        except Exception:      # noqa: BLE001
            continue
        if pi.get("Exe"):
            res.append(dict(t=t, k="proc", name=nombre_exe(pi["Exe"]), cmd=pi.get("CommandLine") or "", parent=nombre_exe(pi.get("ParentImage") or "")))
    return res


# ----------------------------------------------------------------------------- comprobacion de una huella
def glob_a_regex(patron):
    p = re.escape(norm_path(patron)).replace(r"\*", ".*").replace(r"\?", ".")
    return re.compile(p)


def huella_vista(senal, sucesos, t_ini, t_fin):
    """¿Hay algun suceso de la ventana [t_ini, t_fin] que corresponda a la huella? Devuelve (bool, n)."""
    tp, pat = senal["tipo"], senal["patron"]
    en = [s for s in sucesos if t_ini <= s["t"] <= t_fin]
    n = 0
    if tp == "proceso":
        nombre = nombre_exe(pat)
        n = sum(1 for s in en if s["k"] == "proc" and s["name"] == nombre)
    elif tp == "linea_de_comandos":
        try:
            rx = re.compile(pat, re.I)
        except re.error:
            rx = re.compile(re.escape(pat), re.I)
        n = sum(1 for s in en if s["k"] == "proc" and rx.search(s.get("cmd", "")))
    elif tp == "fichero":
        rx = glob_a_regex(pat)
        n = sum(1 for s in en if s["k"] == "file" and rx.search(s["path"]))
    elif tp == "registro":
        rx = re.compile(re.escape(norm_key(pat)).replace(r"\*", ".*"))
        n = sum(1 for s in en if s["k"] == "reg" and rx.search(s["key"]))
    elif tp == "red":
        m = re.search(r"(?:(\d{1,3}(?:\.\d{1,3}){3}):)?(?<![\d.])(\d{1,5})(?![\d.])", re.sub(r"\b(tcp|udp)\b", " ", pat, flags=re.I))
        if m:
            ip, port = m.group(1), m.group(2)
            n = sum(1 for s in en if s["k"] == "net" and s["port"] == port and (ip is None or s["ip"] == ip))
    elif tp == "texto_de_guion":
        t = pat.lower()
        n = sum(1 for s in en if (s["k"] == "script" and t in s["text"].lower()) or (s["k"] == "proc" and t in s.get("cmd", "").lower()))
    elif tp == "servicio_o_tarea":
        t = pat.lower()
        n = sum(1 for s in en if (s["k"] == "svc" and t in s["text"]) or (s["k"] == "proc" and t in s.get("cmd", "").lower()))
    return n > 0, n


def inicio_guion(sucesos, ata, margen=0.0):
    """Instante en que arranca el guion: el primer proceso cuya linea de comandos nombra `<ATA>_ataque`."""
    clave = ("%s_ataque" % ata).lower()
    ts = [s["t"] for s in sucesos if s["k"] == "proc" and clave in s.get("cmd", "").lower()]
    return (min(ts) - margen) if ts else None
