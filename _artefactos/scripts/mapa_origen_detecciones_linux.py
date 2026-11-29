# -*- coding: utf-8 -*-
"""Quien provoca cada alerta contada como deteccion en Wazuh Linux v2 (ventana canonica y las dos repeticiones). SOLO LECTURA.
R = el arranque del script del ataque (bash ATAxxx_ataque.sh, padre systemd)   A = programa lanzado por el script (o sus hijos)
O = ordenes del orquestador (sesion SSH, auid=1000)   X = otra cosa   N = alerta que no es de un programa (cuentas, ficheros, servicios)
"""
import csv, gzip, json, os, re, collections, sys, glob

REPO = r"D:\TFG\HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE"
RAW = r"D:\TFG-VMs\ataques-linux-v2-2026-11-20\raw"
AUD = os.path.join(REPO, r"Dataset\Ataques\Resultados\Wazuh\linux_v2\M1b\Auditado")
OUT = sys.argv[1]


def jl(p):
    with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
        for l in f:
            try:
                yield json.loads(l)
            except Exception:
                pass


def orden(ex):
    return " ".join(ex[k] for k in sorted((k for k in ex if re.fullmatch(r"a\d+", k)), key=lambda x: int(x[1:])))


def leer(p):
    return list(csv.DictReader(l for l in open(p, encoding="utf-8", newline="") if not l.startswith("#")))


todo, sin_raiz = [], []
for fa in sorted(glob.glob(os.path.join(AUD, "*-Audited.csv"))):
    tag = os.path.basename(fa).replace("-Audited.csv", "")
    ata = tag.split("_")[0]
    alerts = list(jl(os.path.join(RAW, tag + "_alerts_001.jsonl.gz")))
    ejec = []
    for d in alerts:
        a = (d.get("data") or {}).get("audit") or {}
        if a.get("execve"):
            ejec.append((d["timestamp"], a, orden(a["execve"])))
    ejec.sort(key=lambda t: t[0])
    raiz = {a["pid"] for _, a, c in ejec if a.get("ppid") == "1" and re.search(r"(bash|sh) .*%s\w*\.sh" % ata, c) and a.get("auid") == "4294967295"}
    if len(raiz) < 1:
        sin_raiz.append(tag)
    arbol = set(raiz)
    for _, a, _c in ejec:
        if a.get("ppid") in arbol:
            arbol.add(a["pid"])
    idx = collections.defaultdict(list)
    for d in alerts:
        idx[(d["rule"]["id"], d["timestamp"][:23])].append(d)
    usados = collections.Counter()
    for r in leer(fa):
        if r["categoria"] != "deteccion":
            continue
        k = (r["rule_id"], r["timestamp_utc"][:23])
        cand = idx.get(k, [])
        if r["evidencia"].startswith("audit_exe="):
            exe = r["evidencia"].split("=", 1)[1].split(";")[0]
            c2 = [d for d in cand if ((d.get("data") or {}).get("audit") or {}).get("exe") == exe]
            cand = c2 or cand
        o, exe, cmd, auid, cwd = "?", "", "", "", ""
        if cand:
            d = cand[min(usados[k + (r["evidencia"],)], len(cand) - 1)]
            usados[k + (r["evidencia"],)] += 1
            a = (d.get("data") or {}).get("audit") or {}
            if not a:
                o = "N"
            else:
                exe, auid, cwd = a.get("exe", ""), a.get("auid", ""), a.get("cwd", "")
                cmd = orden(a.get("execve", {}))
                if a.get("pid") in raiz and a.get("ppid") == "1":
                    o = "R"
                elif a.get("pid") in arbol or a.get("ppid") in arbol:
                    o = "A"
                elif auid == "1000":
                    o = "O"
                elif auid == "4294967295" and ("/lab-attack/%s" % ata) in cwd:
                    o = "A"
                else:
                    o = "X"
        todo.append(dict(r, tag=tag, origen=o, exe=exe, cmd=cmd[:200], auid=auid, cwd=cwd))
cols = ["tag", "ata_id", "iter", "timestamp_utc", "rule_id", "rule_level", "rs_origen", "motivo", "origen", "exe", "cmd", "auid", "cwd", "rule_description"]
with open(os.path.join(OUT, "lin_origen_alertas.csv"), "w", encoding="utf-8", newline="") as f:
    wr = csv.DictWriter(f, cols, extrasaction="ignore")
    wr.writeheader()
    wr.writerows(todo)
print("ventanas:", len(glob.glob(os.path.join(AUD, "*-Audited.csv"))), "| sin raiz de ataque encontrada:", len(sin_raiz), sin_raiz[:20])
print("alertas contadas como deteccion:", len(todo), "por origen:", dict(collections.Counter(x["origen"] for x in todo)))
rep = {r["ata_id"] for r in leer(os.path.join(REPO, r"Hojas\repeticiones.csv"))}
canon = ["ATA%03d_%s" % (i, "rev1" if "ATA%03d" % i in rep else "iter1") for i in range(1, 56)]
sub = [x for x in todo if x["tag"] in canon]
for nombre, quedan in (("tal como esta", "RAONX?"), ("sin ordenes del orquestador", "RANX?"), ("sin orquestador ni arranque del script", "ANX?"), ("solo programas lanzados por el script (A)", "A")):
    for niv in (0, 7):
        casos = {x["ata_id"] for x in sub if x["origen"] in quedan and int(x["rule_level"]) >= niv}
        print("   %-46s N>=%d: %2d de 55" % (nombre, niv, len(casos)))
c = collections.Counter((x["origen"], x["rule_id"]) for x in todo)
print("reglas por origen:", sorted(c.items()))
for o in "RO?X":
    ej = [x for x in todo if x["origen"] == o]
    print("== ejemplos origen", o, len(ej), "casos:", len({x["ata_id"] for x in ej}))
    for x in ej[:6]:
        print("    ", x["tag"], x["rule_id"], x["exe"], "|", x["cmd"][:110], "| cwd", x["cwd"])
