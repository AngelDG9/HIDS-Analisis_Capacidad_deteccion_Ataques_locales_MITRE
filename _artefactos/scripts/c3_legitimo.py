#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""c3_legitimo.py - bloque `reglas-externas`, paso E5: las MISMAS reglas (y el mismo motor) sobre las 72 h de actividad normal.

Fuentes (crudo ya guardado; solo lee):
  wazuh_windows   `archives` 17-19 nov (agente 002)          ventana 2026-11-17T00:00Z -> 2026-11-20T00:00Z
  wazuh_linux     `archives` 2-5 nov (agente 001)            ventana 2026-11-02T00:00Z -> 2026-11-05T00:00Z
  vr_linux        `audit.log` copiado de la victima          ventana 2026-11-25T00:00Z -> 2026-11-28T00:00Z
  vr_windows      `.evtx` subidos por Velociraptor (cuando exista la ventana; --vr-windows <carpeta crudo_vr> --t0 --t1)
  vr_windows_ojo  lo anterior MAS el ETW de ficheros, red y DNS (crudo_vr/datastore_cliente/monitoring) traducido a Sysmon
  vr_linux_ojo    vr_linux MAS el EBPF de ficheros y red de las mismas 72 h
Cada aviso (sin los de nivel `informational`) se atribuye por su ARBOL DE PROCESOS a quien lo causo:
  receta            desciende del cliente del simulador (GHOSTS: `ghosts.exe` / cliente de Linux)
  instrumentacion   desciende del latido/vigilante del laboratorio (`tfg_keepalive*`)
  hids              lo provoca el propio HIDS (agente de Wazuh, cliente de Velociraptor)
  sistema           el resto con proceso conocido
  sin_proceso       el evento no lleva proceso (p. ej. inicios de sesion)
Salidas en --dir: avisos por fuente, `falsas_alarmas.csv` (fuente, conjunto, umbral, origen, avisos, reglas distintas),
`reglas_en_normal.csv` (reglas que saltan en lo normal, para la lectura «regla que no salta en lo normal»).
Uso: python c3_legitimo.py --dir D:\\TFG-VMs\\c3\\legitimo [--fuentes wazuh_windows,wazuh_linux,vr_linux] [--fase eventos|sigma|resumen|todo]
"""
from __future__ import annotations

import argparse
import collections
import csv
import glob
import gzip
import io
import json
import os
import re
import sys
import tarfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c3_eventos as E                # noqa: E402
import c3_linux as CL                 # noqa: E402
import c3_sigma as CS                 # noqa: E402
import c3_windows as CW               # noqa: E402

# vr_linux_ojo = el auditd de Velociraptor MAS su ojo propio (EBPF traducido como en los ataques: c3_linux.ebpf_a_eventos)
EBPF_NORMAL = r"D:\TFG-VMs\legitimo-vr-2026-11-25\crudo_servidor\monitoring\Linux.Events.EBPF"
VENTANAS = {
    "vr_linux_ojo": ("2026-11-25T00:00:00Z", "2026-11-28T00:00:00Z"),
    "wazuh_windows": ("2026-11-17T00:00:00Z", "2026-11-20T00:00:00Z"),
    "wazuh_linux": ("2026-11-02T00:00:00Z", "2026-11-05T00:00:00Z"),
    "vr_linux": ("2026-11-25T00:00:00Z", "2026-11-28T00:00:00Z"),
}
FICHEROS = {
    "wazuh_windows": sorted(glob.glob(r"D:\TFG-VMs\legitimo-windows-2026-11-17\crudo\archives\ossec-archive-1[789].json.gz")),
    # el dia ANTERIOR (crudo completo del manager) solo para reconstruir los procesos que arrancaron antes de t0
    "wazuh_linux": [r"D:\TFG-VMs\crudo-linux\extract\archives\2026\Nov\ossec-archive-01.json.gz"] +
                   sorted(glob.glob(r"D:\TFG-VMs\legitimo-2026-11-02\denominador\ossec-archive-0[2345].json*")),
    "vr_linux": [r"D:\TFG-VMs\legitimo-vr-2026-11-25\evidencia\root_audit.tar.gz"],
}
SYSMON_PREVIO = {"wazuh_windows": r"D:\TFG-VMs\legitimo-windows-2026-11-17\cosecha\invitado\evtx\Sysmon.evtx"}
NIVEL = CW.NIVEL
ESQUEMA_W = E.cargar_esquema(CW.ESQUEMA) if os.path.isfile(CW.ESQUEMA) else {}


def inicios_sysmon_evtx(ruta, t_ini, t_fin, tmp):
    """Inicios de proceso (Sysmon 1) de un .evtx (o .evtx.gz) entre t_ini y t_fin, en formato de evento comun."""
    if ruta.endswith(".gz"):
        carpeta = os.path.dirname(ruta)
        for e in E.vr_evtx(carpeta, t_ini, t_fin, tmp, "previo"):
            if e["System"]["EventID"]["Value"] == 1 and "Sysmon" in e["System"]["Channel"]:
                yield e
        return
    import subprocess
    q = ("SELECT System, EventData FROM parse_evtx(filename='%s') WHERE System.EventID.Value = 1 AND "
         "System.TimeCreated.SystemTime >= %f AND System.TimeCreated.SystemTime < %f" % (ruta.replace("\\", "/"), t_ini, t_fin))
    r = subprocess.run([E.VR_EXE, "query", q, "--format", "jsonl"], capture_output=True, env=dict(os.environ, __COMPAT_LAYER="RunAsInvoker"))
    for l in r.stdout.decode("utf-8", "replace").splitlines():
        if l.startswith("{"):
            d = json.loads(l)
            s = d["System"]
            yield E.evento_comun(1, s.get("Channel", ""), s.get("Computer", ""), (s.get("Provider") or {}).get("Name", ""),
                                 s["TimeCreated"]["SystemTime"], d.get("EventData") or {}, "previo", "previo")
UMBRALES = CW.UMBRALES


def ep(s):
    return E.iso_a_epoch(s)


def _abrir(p):
    return gzip.open(p, "rt", encoding="utf-8", errors="replace") if p.endswith(".gz") else open(p, encoding="utf-8", errors="replace")


# ------------------------------------------------------------------ eventos
def eventos_windows_wazuh(fuente, fe):
    t0, t1 = (ep(x) for x in VENTANAS[fuente])
    n = 0
    for p in FICHEROS[fuente]:
        with _abrir(p) as fh:
            for i, l in enumerate(fh):
                if '"win"' not in l or '"002"' not in l:
                    continue
                try:
                    e = E.de_wazuh(json.loads(l, strict=False), fuente)
                    if e and ESQUEMA_W:
                        E.restaurar_campos(e, ESQUEMA_W)
                except ValueError:
                    continue
                if e and t0 <= e["System"]["TimeCreated"]["SystemTime"] < t1:
                    e["_ref"] = "%s:%d" % (os.path.basename(p), i)
                    fe.write(json.dumps(e, ensure_ascii=False) + "\n")
                    n += 1
    return n


def eventos_windows_vr(carpeta_evtx, t0, t1, fe, tmp):
    n = 0
    for i, e in enumerate(E.vr_evtx(carpeta_evtx, t0, t1, tmp, "vr_windows")):
        e["_ref"] = i
        fe.write(json.dumps(e, ensure_ascii=False) + "\n")
        n += 1
    return n


def _lineas_audit_vr(p):
    with tarfile.open(p) as tf:
        for m in sorted(tf.getmembers(), key=lambda m: m.name):
            if m.isfile() and "audit.log" in m.name:
                for l in io.TextIOWrapper(tf.extractfile(m), encoding="utf-8", errors="replace"):
                    yield l.rstrip("\n")


PREVIO_S = 6 * 3600          # horas antes de t0 que se leen SOLO para reconstruir el arbol de procesos (sus avisos no cuentan)


def eventos_linux(fuente, fe):
    t0, t1 = (ep(x) for x in VENTANAS[fuente])
    t0 -= PREVIO_S
    sucesos = []
    if fuente == "wazuh_linux":
        for p in FICHEROS[fuente]:
            with _abrir(p) as fh:
                for i, l in enumerate(fh):
                    if '"audit"' not in l:
                        continue
                    try:
                        d = json.loads(l, strict=False)
                    except ValueError:
                        continue
                    if (d.get("agent") or {}).get("id") != "001" or not (d.get("data") or {}).get("audit"):
                        continue
                    regs = CL.registros(d.get("full_log", ""))
                    if regs and t0 <= regs[0][1] < t1:
                        sucesos.append((regs[0][1], regs[0][2], "%s:%d" % (os.path.basename(p), i), regs))
    else:
        grupos = collections.OrderedDict()
        for l in _lineas_audit_vr(FICHEROS[fuente][0]):
            m = re.search(r"msg=audit\((\d+\.\d+):(\d+)\)", l)
            if m and t0 <= float(m.group(1)) < t1:
                grupos.setdefault((float(m.group(1)), int(m.group(2))), []).append(l.replace("\x1d", " "))
        for k, ls in grupos.items():
            regs = CL.registros("\n".join(ls))
            if regs:
                sucesos.append((k[0], k[1], "%.3f:%d" % k, regs))
    padres, n = {}, 0
    for _t, _s, ref, regs in CL.juntar_por_serie(sucesos):     # Wazuh parte algunos sucesos en varias lineas
        for ev in CL.eventos_de_suceso(regs, padres, fuente, ref):
            fe.write(json.dumps(ev, ensure_ascii=False) + "\n")
            n += 1
    return n


# ------------------------------------------------------------------ origen de cada aviso
SIMULADOR = ("ghosts.exe", "ghosts.client.linux")          # ejecutable del cliente GHOSTS (Windows, Linux)


def clase_de_proceso(imagen, orden):
    """Clase de UN proceso por su ejecutable y su orden. OJO (medido el 3-dic): el vigilante y sus ayudantes viven en la carpeta
    `ghosts-client`, asi que «contiene ghosts» NO sirve: el simulador se reconoce por su EJECUTABLE."""
    img = re.split(r"[\\/]", (imagen or "").lower())[-1]
    o = (orden or "").lower()
    if "tfg_keepalive" in o or "client_ctl.sh" in o:
        return "instrumentacion"
    if img in SIMULADOR:
        return "receta"
    if "ossec-agent" in o or "wazuh" in img or "velociraptor" in img or "ossec-agent" in (imagen or "").lower():
        return "hids"
    return None


def clase_de_cadena(procesos):
    """[(imagen, orden)] del proceso y sus antecesores, del mas cercano al mas lejano: manda el PRIMERO que se reconoce (el
    vigilante relanza el simulador; lo que lanza el simulador es receta)."""
    for img, orden in procesos:
        c = clase_de_proceso(img, orden)
        if c:
            return c
    return "sistema"


class ArbolWindows:
    def __init__(self, eventos):
        self.p = {}
        self.pid = collections.defaultdict(list)
        for e in eventos:
            s, d = e["System"], e["EventData"]
            if s["EventID"]["Value"] == 1 and "Sysmon" in s["Channel"]:
                g = d.get("ProcessGuid", "").strip("{}").lower()
                self.p[g] = (d.get("ParentProcessGuid", "").strip("{}").lower(), d.get("Image", ""), d.get("CommandLine", ""),
                             d.get("ParentImage", ""), d.get("ParentCommandLine", ""))
                try:
                    self.pid[int(d.get("ProcessId", "0"))].append((s["TimeCreated"]["SystemTime"], g))
                except ValueError:
                    pass

    def cadena(self, g):
        out, visto = [], set()
        while g in self.p and g not in visto:
            visto.add(g)
            pg, img, cmd, pimg, pcmd = self.p[g]
            out += [(img, cmd), (pimg, pcmd)]
            g = pg
        return out

    def guid_de(self, e):
        d, s = e["EventData"], e["System"]
        for k in ("ProcessGuid", "SourceProcessGuid", "SourceProcessGUID"):
            if d.get(k):
                return d[k].strip("{}").lower()
        pid = None
        if s["EventID"]["Value"] == 4688 and d.get("NewProcessId", "").startswith("0x"):
            pid = int(d["NewProcessId"], 16)
        elif d.get("ProcessId", "").startswith("0x"):
            pid = int(d["ProcessId"], 16)
        elif s.get("Execution", {}).get("ProcessID", "").isdigit() and "PowerShell" in s["Channel"]:
            pid = int(s["Execution"]["ProcessID"])
        if pid is None:
            return None
        t = s["TimeCreated"]["SystemTime"]
        c = [(tt, g) for tt, g in self.pid.get(pid, []) if tt <= t + 2]
        return max(c)[1] if c else None

    def origen(self, e):
        g = self.guid_de(e)
        if not g:
            d = e["EventData"]
            txt = [(d.get("Image", "") or d.get("NewProcessName", ""), d.get("CommandLine", "")), (d.get("ParentProcessName", ""), "")]
            return clase_de_cadena(txt) if any(a or b for a, b in txt) else "sin_proceso"
        cad = self.cadena(g)
        return clase_de_cadena(cad) if cad else "sistema"


class ArbolLinux:
    """Arbol por PID y TIEMPO: en 72 h los PID se reutilizan (medido el 3-dic: con un solo valor por PID, parte del vigilante
    caia en «sistema»). El proceso de un PID en el instante t es el ULTIMO execve de ese PID anterior o igual a t."""
    def __init__(self, eventos):
        import bisect
        self._b = bisect
        self.p = collections.defaultdict(list)          # pid -> [(t, ppid, img, cmd)] ordenado
        self.exe = collections.defaultdict(list)        # pid -> [(t, exe)] de CUALQUIER llamada auditada (procesos sin execve visto)
        for e in eventos:
            if e.get("_categoria") == "process_creation":
                self.p[e["ProcessId"]].append((float(e.get("_t") or 0), e["ParentProcessId"], e["Image"], e["CommandLine"]))
            elif e.get("_pid") and e.get("_exe"):
                v = self.exe[e["_pid"]]
                if not v or v[-1][1] != e["_exe"]:
                    v.append((float(e.get("_t") or 0), e["_exe"]))
        for v in list(self.p.values()) + list(self.exe.values()):
            v.sort()

    def _en(self, pid, t):
        v = self.p.get(pid)
        if not v:
            return None
        i = self._b.bisect_right(v, (t, "￿")) - 1
        return v[i] if i >= 0 else None

    def origen(self, e):
        pid = e.get("ProcessId") or e.get("_pid")
        if not pid:
            return "sin_proceso"
        t = float(e.get("_t") or 0)
        out, visto, x = [(e.get("Image") or e.get("_exe", ""), e.get("CommandLine", ""))], set(), pid
        roto = False
        while x and (x, t) not in visto:
            visto.add((x, t))
            r = self._en(x, t)
            if not r:
                v = self.exe.get(x) or []
                i = self._b.bisect_right(v, (t, "￿")) - 1
                # proceso arrancado antes: su ejecutable sale de sus otras llamadas, SOLO si se vio en la ultima hora (los PID se
                # reutilizan: un dato viejo puede ser de otro proceso; medido el 3-dic con `pgrep` del vigilante)
                if i >= 0 and t - v[i][0] <= 3600:
                    out += [(v[i][1], "")]
                roto = x not in ("0", "1")                # padre sin execve conocido (p. ej. subshell `$(...)`)
                break
            t, pp, img, cmd = r
            out += [(img, cmd)]
            x = pp
        c = clase_de_cadena(out)
        if c != "sistema":
            return c
        # regla declarada: una orden escrita TAL CUAL en los programas del vigilante es instrumentacion (sus subshells no
        # dejan execve y cortan el arbol; medido el 3-dic con `curl .../api/machines` de tfg_keepalive.sh)
        if any(orden_en_vigilante(cmd) for _img, cmd in out[:2]):
            return "instrumentacion"
        return "sin_arbol" if roto else "sistema"


_VIGILANTE = None


def orden_en_vigilante(orden):
    global _VIGILANTE
    if _VIGILANTE is None:
        base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "Soporte", "Laboratorio")
        textos = []
        for p in (os.path.join(base, "legitimo_72h", "guest", "tfg_keepalive.sh"), os.path.join(base, "ghosts", "client_ctl.sh"),
                  os.path.join(base, "windows", "guest", "tfg_keepalive_windows.ps1")):
            if os.path.isfile(p):
                textos.append(open(p, encoding="utf-8", errors="replace").read())
        _VIGILANTE = re.sub(r"[\"'\s]+", " ", "\n".join(textos)).lower()
    o = re.sub(r"[\"'\s]+", " ", orden or "").strip().lower()
    return len(o) >= 12 and o in _VIGILANTE


# ------------------------------------------------------------------ fases
def eventos_windows_ojo(d, vr_win, fe):
    """vr_windows_ojo = los .evtx de Velociraptor (ya generados como vr_windows) MAS su ETW de ficheros, red y DNS traducido a
    Sysmon como en los ataques (c3_eventos.etw_a_sysmon). El ETW se lee del datastore copiado al cierre (monitoring/), linea a
    linea (unos 200 MB por hora de ficheros)."""
    base = os.path.join(d, "eventos_vr_windows.jsonl")
    if not os.path.isfile(base):
        raise SystemExit("antes hay que generar vr_windows (fase eventos)")
    t0, t1 = ep(vr_win["t0"]), ep(vr_win["t1"])
    procs = collections.defaultdict(list)            # pid -> [(t, guid)] de los inicios de proceso de Sysmon
    evtx_previo = os.path.join(vr_win["evtx"], "Microsoft-Windows-Sysmon%4Operational.evtx.gz")
    if os.path.isfile(evtx_previo):
        for e in inicios_sysmon_evtx(evtx_previo, t0 - 48 * 3600, t0, os.path.join(d, "tmp")):
            procs[str(e["EventData"].get("ProcessId", ""))].append((e["System"]["TimeCreated"]["SystemTime"], e["EventData"].get("ProcessGuid", ""),
                                                                    e["EventData"].get("Image", ""), e["EventData"].get("User", "")))
    n = 0
    with open(base, encoding="utf-8") as fh:
        for l in fh:
            if '"Value": 1}' in l and "Sysmon" in l:
                e = json.loads(l)
                procs[str(e["EventData"].get("ProcessId", ""))].append((e["System"]["TimeCreated"]["SystemTime"], e["EventData"].get("ProcessGuid", ""),
                                                                    e["EventData"].get("Image", ""), e["EventData"].get("User", "")))
            fe.write(l)
            n += 1
    for v in procs.values():
        v.sort()

    def _ultimo(pid, t):
        c = [x for x in procs.get(str(pid), []) if x[0] <= t + 2]
        return c[-1] if c else None

    def guid_de(pid, t):
        u = _ultimo(pid, t)
        return u[1] if u else ""

    def imagen_de(pid, t):
        u = _ultimo(pid, t)
        return (u[2], u[3]) if u else ("", "")
    mon = vr_win.get("monitoring") or os.path.join(os.path.dirname(os.path.normpath(vr_win["evtx"])), "datastore_cliente", "monitoring")
    ref = 10 ** 9
    for sensor, claves in (("Windows.ETW.KernelFile", ('"CreateNewFile"', '"NameDelete"')), ("Windows.ETW.KernelNetwork", None),
                           ("Windows.ETW.DNS", None)):
        for p in sorted(glob.glob(os.path.join(mon, sensor, "*.json"))):
            with open(p, encoding="utf-8", errors="replace") as fh:
                for l in fh:
                    if claves and not any(c in l for c in claves):      # atajo: el resto de tipos no se traduce
                        continue
                    try:
                        e = E.etw_a_sysmon(json.loads(l), sensor, guid_de, "vr_windows_ojo", imagen_de)
                    except (ValueError, TypeError):
                        continue
                    if e and t0 <= e["System"]["TimeCreated"]["SystemTime"] < t1:
                        e["_ref"] = ref
                        ref += 1
                        fe.write(json.dumps(e, ensure_ascii=False) + "\n")
                        n += 1
    return n


def eventos_linux_ojo(d, fe):
    """Los eventos de auditd de vr_linux (ya generados) + EBPF de las 72 h (y 6 h antes, solo para el arbol), linea a linea."""
    base = os.path.join(d, "eventos_vr_linux.jsonl")
    if not os.path.isfile(base):
        raise SystemExit("antes hay que generar vr_linux (fase eventos)")
    n = 0
    with open(base, encoding="utf-8") as fh:
        for l in fh:
            fe.write(l.replace('"_ventana": "vr_linux"', '"_ventana": "vr_linux_ojo"'))
            n += 1
    t0, t1 = (ep(x) for x in VENTANAS["vr_linux_ojo"])
    padres, ref = {}, 0
    for dia in ("2026-11-24", "2026-11-25", "2026-11-26", "2026-11-27", "2026-11-28"):
        p = os.path.join(EBPF_NORMAL, dia + ".json")
        if not os.path.isfile(p):
            continue
        with open(p, encoding="utf-8", errors="replace") as fh:
            for l in fh:
                if '"security_file_open"' in l and '"flags"' in l:          # atajo: abrir sin crear no se usa (se mira O_CREAT)
                    try:
                        fl = int(l.split('"flags":', 1)[1].split(",", 1)[0])
                    except ValueError:
                        fl = 0
                    if not fl & CL.O_CREAT:
                        continue
                try:
                    fila = json.loads(l)
                except ValueError:
                    continue
                evs, _texto = CL.ebpf_a_eventos(fila, padres, "vr_linux_ojo", 10 ** 9 + ref)   # numero (no choca con auditd)
                ref += 1
                for e in evs:
                    # todas las clases, como en los ataques (c3_linux.eventos_vr_ebpf); la ejecucion que ven los dos ojos se cuenta
                    # una vez en el resumen (mismo aviso, mismo PID, < 2 s)
                    if t0 - PREVIO_S <= e["_t"] < t1:
                        fe.write(json.dumps(e, ensure_ascii=False) + "\n")
                        n += 1
    return n


def plataforma(fuente):
    return "linux" if "linux" in fuente else "windows"


def f_eventos(d, fuentes, vr_win):
    for f in fuentes:
        with open(os.path.join(d, "eventos_%s.jsonl" % f), "w", encoding="utf-8") as fe:
            if f == "vr_windows":
                n = eventos_windows_vr(vr_win["evtx"], ep(vr_win["t0"]), ep(vr_win["t1"]), fe, os.path.join(d, "tmp"))
            elif f == "vr_windows_ojo":
                n = eventos_windows_ojo(d, vr_win, fe)
            elif plataforma(f) == "windows":
                n = eventos_windows_wazuh(f, fe)
            else:
                n = eventos_linux(f, fe) if f != "vr_linux_ojo" else eventos_linux_ojo(d, fe)
        print("EVENTOS", f, n, flush=True)


def f_sigma(d, fuentes):
    inv_w = CW.inventario()
    fs_w = CW.reglas_de_conjuntos(inv_w)
    fs_l, inv_l = CL.reglas_linux()
    for f in fuentes:
        pl = plataforma(f)
        sal = os.path.join(d, "avisos_%s.jsonl" % f)
        rc, nc, nf = CS.ejecutar(os.path.join(d, "eventos_%s.jsonl" % f), fs_w if pl == "windows" else fs_l, sal, plataforma=pl)
        print("SIGMA", f, "rc", rc, "avisos", sum(1 for _ in open(sal, "rb")), flush=True)


def f_resumen(d, fuentes, vr_win):
    inv_w = CW.anadir_origen(CW.inventario())        # mismo id de regla que en los ataques
    _, inv_l = CL.reglas_linux()
    filas, reglas_normal = [], []
    for f in fuentes:
        pl = plataforma(f)
        # se lee el fichero de eventos linea a linea y solo se guardan los inicios de proceso (memoria: 2 millones de eventos
        # en Linux no caben en un PC de 16 GB junto a la maquina virtual; medido el 3-dic)
        def inicios(ruta=os.path.join(d, "eventos_%s.jsonl" % f)):
            with open(ruta, encoding="utf-8") as fh:
                for l in fh:
                    if ('"process_creation"' in l or ('"_categoria": "auditd"' in l and '"type": "SYSCALL"' in l)) if pl == "linux" else ('"Value": 1}' in l and "Sysmon" in l):
                        yield json.loads(l)
        t0, t1 = (ep(x) for x in (VENTANAS.get(f) or (vr_win["t0"], vr_win["t1"])))
        if pl == "windows":
            # procesos que arrancaron ANTES de t0 (el vigilante, el cliente): sus inicios estan en el Sysmon.evtx completo de la
            # victima (cosecha de Wazuh; en Velociraptor, los propios .evtx). Solo sirven para el arbol, no para contar avisos.
            previos = []
            evtx_previo = SYSMON_PREVIO.get(f) or (vr_win.get("evtx") and os.path.join(vr_win["evtx"], "Microsoft-Windows-Sysmon%4Operational.evtx.gz"))
            if evtx_previo and os.path.isfile(evtx_previo):
                previos = list(inicios_sysmon_evtx(evtx_previo, t0 - 48 * 3600, t0, os.path.join(d, "tmp")))
            print("ARBOL", f, "inicios previos a t0:", len(previos), flush=True)
            arbol = ArbolWindows(list(previos) + list(inicios()))
        else:
            arbol = ArbolLinux(inicios())
        horas = (t1 - t0) / 3600.0
        cuenta = collections.defaultdict(collections.Counter)
        reglas = collections.defaultdict(set)
        vistos = set()
        doble = collections.defaultdict(list)
        with open(os.path.join(d, "avisos_origen_%s.csv" % f), "w", encoding="utf-8", newline="") as fo:
            w = csv.writer(fo, lineterminator="\n")
            w.writerow(["t", "conjunto", "regla_id", "regla_origen", "nivel", "titulo", "origen"])
            for l in open(os.path.join(d, "avisos_%s.jsonl" % f), encoding="utf-8"):
                a = json.loads(l)
                inv = inv_w if pl == "windows" else inv_l
                ir = inv.get(a["regla_id"])
                if not ir:
                    continue
                if pl == "windows" and ir["conjunto"] not in CW.CONJUNTOS:
                    continue
                nv = NIVEL.get(a.get("nivel") or ir["nivel"], 0)
                if nv == 0:
                    continue
                ta = a["System"]["TimeCreated"]["SystemTime"] if pl == "windows" else float(a.get("_t") or 0)
                if not (t0 <= ta < t1):              # lo leido antes de t0 solo sirve para el arbol
                    continue
                k = (a["regla_id"], a.get("_ref"), a.get("_categoria", ""))
                if k in vistos:
                    continue
                vistos.add(k)
                if f.endswith("_ojo") and pl == "linux" and a.get("_categoria") == "process_creation":
                    # la misma ejecucion vista por auditd y por EBPF: un solo aviso (misma regla, mismo PID, menos de 2 s)
                    previas = doble[(a["regla_id"], a.get("_pid"))]
                    if any(abs(ta - x) < 2 for x in previas):
                        continue
                    previas.append(ta)
                orig = arbol.origen(a)
                rid = ir.get("origen") or a["regla_id"]
                t = a["System"]["TimeCreated"]["SystemTime"] if pl == "windows" else a.get("_t")
                w.writerow(["%.3f" % float(t or 0), ir["conjunto"], a["regla_id"], rid, nv, ir["titulo"], orig])
                for u, n in UMBRALES.items():
                    if nv >= n:
                        for conj in (ir["conjunto"], "TODOS"):
                            cuenta[(conj, u)][orig] += 1
                            reglas[(conj, u, orig)].add(rid)
                            reglas[(conj, u, "*")].add(rid)
        for (conj, u), c in sorted(cuenta.items()):
            tot = sum(c.values())
            filas.append([f, conj, u, tot, round(tot / horas, 2), c.get("receta", 0), round(c.get("receta", 0) / 504.0, 3),
                          c.get("instrumentacion", 0), c.get("hids", 0), c.get("sistema", 0), c.get("sin_proceso", 0),
                          c.get("sin_arbol", 0),
                          len(reglas[(conj, u, "*")])])
        for (conj, u, orig), rs in sorted(reglas.items()):
            for r in sorted(rs):
                reglas_normal.append([f, conj, u, orig, r])
        print("RESUMEN", f, "listo", flush=True)
    with open(os.path.join(d, "falsas_alarmas.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["fuente", "conjunto", "umbral", "avisos", "avisos_por_hora", "receta", "receta_por_accion", "instrumentacion",
                    "hids", "sistema", "sin_proceso", "sin_arbol", "reglas_distintas"])
        w.writerows(filas)
    with open(os.path.join(d, "reglas_en_normal.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["fuente", "conjunto", "umbral", "origen", "regla"])
        w.writerows(reglas_normal)
    for r in filas:
        if r[1] == "TODOS":
            print(r)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--fuentes", default="wazuh_windows,wazuh_linux,vr_linux")
    ap.add_argument("--fase", default="todo", choices=("eventos", "sigma", "resumen", "todo"))
    ap.add_argument("--vr-windows", default="")
    ap.add_argument("--t0", default="")
    ap.add_argument("--t1", default="")
    a = ap.parse_args(argv)
    os.makedirs(a.dir, exist_ok=True)
    fuentes = [x for x in a.fuentes.split(",") if x]
    vr_win = {"evtx": a.vr_windows, "t0": a.t0, "t1": a.t1}
    if a.fase in ("eventos", "todo"):
        f_eventos(a.dir, fuentes, vr_win)
    if a.fase in ("sigma", "todo"):
        f_sigma(a.dir, fuentes)
    if a.fase in ("resumen", "todo"):
        f_resumen(a.dir, fuentes, vr_win)
    return 0


if __name__ == "__main__":
    sys.exit(main())
