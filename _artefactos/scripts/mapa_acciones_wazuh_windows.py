# -*- coding: utf-8 -*-
"""Comprueba las acciones de la receta Windows contra los eventos Sysmon 1 guardados por Wazuh en las 72 h. SOLO LECTURA."""
import gzip, json, re, collections, sys, os, html

RAW = r"D:\TFG-VMs\legitimo-windows-2026-11-17\crudo\archives"
REC = r"D:\TFG\HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE\Soporte\Laboratorio\windows\recetas"


def norm(s):
    s = re.sub(r"\\{2,}", r"\\", (s or "").replace("\t", "\\t"))
    s = html.unescape(s.replace('\\"', '"')).replace("%%", "%")
    return re.sub(r"\s+", " ", s).strip()


tot_ok = tot = 0
for dia, w in (("17", "w1"), ("18", "w2"), ("19", "w3")):
    receta = []
    d = json.load(open(os.path.join(REC, w + ".json"), encoding="utf-8-sig"))
    for h in d["TimeLineHandlers"]:
        for e in h["TimeLineEvents"]:
            receta.append((h.get("UtcTimeOn", ""), e["Command"]))
    padres = collections.Counter()
    hijos = []
    n = 0
    with gzip.open(os.path.join(RAW, "ossec-archive-%s.json.gz" % dia), "rt", encoding="utf-8", errors="replace") as f:
        for l in f:
            if "ghosts" not in l.lower():
                continue
            try:
                j = json.loads(l)
            except Exception:
                continue
            win = (j.get("data") or {}).get("win") or {}
            s, e = win.get("system") or {}, win.get("eventdata") or {}
            if s.get("eventID") == "1" and "Sysmon" in (s.get("channel") or ""):
                pimg = norm(e.get("parentImage")).lower()
                if pimg.endswith("ghosts.exe"):
                    img = norm(e.get("image")).lower().split("\\")[-1]
                    padres[img] += 1
                    hijos.append((e.get("utcTime"), norm(e.get("commandLine"))))
    hijos.sort()
    usados = [False] * len(hijos)
    faltan = []
    for i, (bloque, cmd) in enumerate(receta):
        c = norm(cmd)
        hall = None
        for k, (t, cl) in enumerate(hijos):
            if not usados[k] and (cl.endswith(c) or cl.endswith(c + '"') or c in cl):
                hall = k
                break
        if hall is None:
            faltan.append((i, bloque, c[:150]))
        else:
            usados[hall] = True
    ok = len(receta) - len(faltan)
    tot_ok += ok
    tot += len(receta)
    print("dia %s (%s): receta=%d  procesos hijos de ghosts.exe=%d %s  emparejadas=%d  sin emparejar=%d  hijos sin usar=%d"
          % (dia, w, len(receta), len(hijos), dict(padres), ok, len(faltan), usados.count(False)))
    for x in faltan[:6]:
        print("    FALTA", x)
    for k, (t, cl) in enumerate(hijos):
        if not usados[k]:
            print("    SOBRA", t, cl[:170])
            if sum(1 for u in usados[:k + 1] if not u) >= 5:
                break
print("TOTAL emparejadas %d de %d" % (tot_ok, tot))
