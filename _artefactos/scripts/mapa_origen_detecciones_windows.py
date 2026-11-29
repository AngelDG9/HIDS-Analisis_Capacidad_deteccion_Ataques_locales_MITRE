# -*- coding: utf-8 -*-
"""Quien provoca cada alerta contada como deteccion en Wazuh Windows v2. SOLO LECTURA.
O = ordenes del orquestador (descienden de sshd)   W = envoltorio de lanzamiento (cmd run.cmd lanzado por la tarea)
S = arranque del script del ataque (powershell -File ATAxxx_ataque.ps1)
D = algo hecho DENTRO del propio proceso del script (no es crear un programa)   A = programa lanzado por el script (o sus hijos)
X = otra cosa del sistema    ? = no se puede atribuir
"""
import csv, gzip, json, os, re, collections, sys, datetime as dt

REPO = r"D:\TFG\HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE"
RAW = r"D:\TFG-VMs\ataques-windows-v2-2026-11-20\raw"
AUD = os.path.join(REPO, r"Dataset\Ataques\Resultados\Wazuh\windows_v2\M1b\Auditado")
OUT = sys.argv[1]
TODAS = "--todas" in sys.argv   # clasifica TODAS las alertas (no solo las contadas como deteccion)


def jl(p):
    with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
        for l in f:
            try:
                yield json.loads(l)
            except Exception:
                pass


def n(s):
    return re.sub(r"\\{2,}", r"\\", s or "").lower()


def hora(s):
    return dt.datetime.strptime(s.replace("T", " ")[:19], "%Y-%m-%d %H:%M:%S") + dt.timedelta(
        seconds=float("0." + (re.sub(r"\D", "", s[20:26]) or "0")))


def analizar(tag):
    ata = tag.split("_")[0]
    alerts = list(jl(os.path.join(RAW, tag + "_alerts_002.jsonl.gz")))
    procs = {}
    por_pid = collections.defaultdict(list)
    for d in list(jl(os.path.join(RAW, tag + "_archives_002.jsonl.gz"))) + alerts:
        w = (d.get("data") or {}).get("win") or {}
        s, e = w.get("system") or {}, w.get("eventdata") or {}
        if s.get("eventID") == "1" and "Sysmon" in (s.get("channel") or "") and e.get("processGuid") not in procs:
            p = {"g": e["processGuid"], "pg": e.get("parentProcessGuid"), "pid": int(e.get("processId", 0)),
                 "img": n(e.get("image")), "cmd": n(e.get("commandLine")), "pimg": n(e.get("parentImage")),
                 "pcmd": n(e.get("parentCommandLine")), "t": hora(e["utcTime"])}
            procs[p["g"]] = p
            por_pid[p["pid"]].append(p)
    marca = ("lab-attack\\" + ata + "\\run.cmd").lower()
    W = {g for g, p in procs.items() if p["img"].endswith("cmd.exe") and marca in p["cmd"] and p["pimg"].endswith("svchost.exe")}
    S = {g for g, p in procs.items() if p["pg"] in W and "_ataque.ps1" in p["cmd"]}

    def clase(g):
        if g in W:
            return "W"
        if g in S:
            return "S"
        vistos, p = set(), procs.get(g)
        while p and p["g"] not in vistos:
            vistos.add(p["g"])
            if p["pg"] in S:
                return "A"
            if p["pg"] in W:
                return "W"
            if p["pimg"].endswith("sshd.exe") or p["img"].endswith("sshd.exe"):
                return "O"
            p = procs.get(p["pg"])
        return "X"

    def por_numero(pid, t):
        c = [p for p in por_pid.get(pid, []) if p["t"] <= t + dt.timedelta(seconds=2)]
        return max(c, key=lambda p: p["t"]) if c else None

    idx = collections.defaultdict(list)
    for d in alerts:
        idx[(d["rule"]["id"], d["timestamp"][:23])].append(d)

    rows = [r for r in csv.DictReader(l for l in open(os.path.join(AUD, tag + "-Audited.csv"), encoding="utf-8", newline="") if not l.startswith("#"))
            if TODAS or r["categoria"] == "deteccion"]
    usados = collections.Counter()
    res = []
    for r in rows:
        k = (r["rule_id"], r["timestamp_utc"][:23])
        cand = idx.get(k, [])
        if not cand:
            res.append(dict(r, origen="?", img="", cmd="", ev="sin alerta cruda", det=""))
            continue
        d = cand[min(usados[k], len(cand) - 1)]
        usados[k] += 1
        w = (d.get("data") or {}).get("win") or {}
        s, e = w.get("system") or {}, w.get("eventdata") or {}
        eid, ch = s.get("eventID"), s.get("channel") or ""
        o, img, cmd, det = "?", "", "", ""
        if "Sysmon" in ch:
            g = e.get("processGuid") or e.get("sourceProcessGuid") or e.get("sourceProcessGUID")
            img, cmd = n(e.get("image") or e.get("sourceImage")), n(e.get("commandLine"))
            det = n(e.get("targetObject") or e.get("targetFilename") or "")
            if g in procs:
                o = clase(g)
                if eid != "1" and o == "S":
                    o = "D"
            else:
                o = "?"
        elif eid == "4688":
            img, cmd = n(e.get("newProcessName")), n(e.get("commandLine"))
            t = hora(s["systemTime"])
            p = por_numero(int(e.get("newProcessId", "0x0"), 16), t)
            if p and abs((p["t"] - t).total_seconds()) < 3:
                o = clase(p["g"])
            else:
                pp = por_numero(int(e.get("processId", "0x0"), 16), t)
                if pp:
                    cp = clase(pp["g"])
                    o = {"W": "W", "S": "A", "A": "A", "O": "O", "X": "X"}[cp]
                    if cp == "W" and "_ataque.ps1" in cmd:
                        o = "S"
        else:
            pid = s.get("processID")
            det = n(e.get("targetObject") or e.get("objectName") or (d.get("syscheck") or {}).get("path") or e.get("scriptBlockText") or "")[:160]
            if "PowerShell" in ch and pid:
                p = por_numero(int(pid), hora(s["systemTime"]))
                if p:
                    o = clase(p["g"])
                    o = "D" if o == "S" else o
            elif d.get("syscheck"):
                o = "FIM"
            elif eid and e.get("processId", "").startswith("0x"):
                p = por_numero(int(e["processId"], 16), hora(s["systemTime"]))
                if p:
                    o = clase(p["g"])
                    o = "D" if o == "S" else o
        res.append(dict(r, origen=o, img=img.split("\\")[-1], cmd=cmd[:200], ev=("%s/%s" % (ch.split("-")[-1], eid)), det=det[:160]))
    return res, len(W), len(S)


rep = {r["ata_id"] for r in csv.DictReader(l for l in open(os.path.join(REPO, r"Hojas\repeticiones.csv"), encoding="utf-8") if not l.startswith("#"))}
todo = []
sin_raiz = []
for i in range(56, 110):
    for it in (1, 2):
        tag = "ATA%03d_iter%d" % (i, it)
        res, nw, ns = analizar(tag)
        if nw != 1 or ns != 1:
            sin_raiz.append((tag, nw, ns))
        for x in res:
            x["tag"] = tag
        todo += res
cols = ["tag", "ata_id", "iter", "timestamp_utc", "categoria", "rule_id", "rule_level", "rs_origen", "motivo", "origen", "ev", "img", "cmd", "det", "rule_description"]
with open(os.path.join(OUT, ("win_origen_TODAS.csv" if TODAS else "win_origen_alertas.csv")), "w", encoding="utf-8", newline="") as f:
    wr = csv.DictWriter(f, cols, extrasaction="ignore")
    wr.writeheader()
    wr.writerows(todo)
print("alertas contadas como deteccion (108 ventanas):", len(todo))
print("ventanas sin exactamente 1 envoltorio y 1 script:", len(sin_raiz), sin_raiz[:12])
print("por origen:", dict(collections.Counter(x["origen"] for x in todo)))
for it in ("1", "2"):
    sub = [x for x in todo if x["tag"].endswith("_iter" + it)]
    print("--- repeticion", it)
    for nombre, quedan in (("tal como esta", "OWSDAX?FIM"), ("sin ordenes del orquestador", "WSDAX?FIM"), ("sin orquestador ni envoltorio run.cmd", "SDAX?FIM"),
                           ("solo lo que hace el script (D, A, FIM, X, ?)", "DAX?FIM"), ("solo D y A", "DA")):
        ok = lambda x: (x["origen"] in quedan.replace("FIM", "")) or (x["origen"] == "FIM" and "FIM" in quedan)
        for niv in (0, 7):
            casos = {x["tag"].split("_")[0] for x in sub if ok(x) and int(x["rule_level"]) >= niv}
            print("   %-46s N>=%d: %2d de 54" % (nombre, niv, len(casos)))
print("reglas por origen:")
c = collections.Counter((x["origen"], x["rule_id"], x["rule_level"], x["rule_description"][:70]) for x in todo)
for k, v in sorted(c.items(), key=lambda kv: (kv[0][0], -kv[1])):
    print("   ", k, v)
