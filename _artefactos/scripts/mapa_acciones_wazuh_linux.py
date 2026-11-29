# -*- coding: utf-8 -*-
"""Comprueba las acciones de la receta Linux contra las ejecuciones guardadas por Wazuh en las 72 h (2-4 nov). SOLO LECTURA."""
import gzip, json, re, collections, os, html

RAW = r"D:\TFG-VMs\legitimo-2026-11-02\denominador"
REC = r"D:\TFG\HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE\Soporte\Laboratorio\legitimo_72h\recetas"


def norm(s):
    return re.sub(r"\s+", " ", s or "").strip()


def descifra(v):
    if v and len(v) >= 4 and len(v) % 2 == 0 and re.fullmatch(r"[0-9A-F]+", v):
        try:
            return bytes.fromhex(v).decode("utf-8", "replace")
        except Exception:
            return v
    return v


tot = tot_ok = 0
for dia, d in (("02", "d1"), ("03", "d2"), ("04", "d3")):
    receta = []
    j = json.load(open(os.path.join(REC, d + ".json"), encoding="utf-8-sig"))
    for h in j["TimeLineHandlers"]:
        for e in h["TimeLineEvents"]:
            receta.append(norm(e["Command"]))
    ejec = collections.Counter()
    muestra = 0
    with gzip.open(os.path.join(RAW, "ossec-archive-%s.json.gz" % dia), "rt", encoding="utf-8", errors="replace") as f:
        for l in f:
            if '"execve"' not in l:
                continue
            try:
                r = json.loads(l)
            except Exception:
                continue
            ex = ((r.get("data") or {}).get("audit") or {}).get("execve") or {}
            a0, a1, a2 = ex.get("a0", ""), ex.get("a1", ""), ex.get("a2", "")
            if a1 == "-c" and a0.endswith("bash"):
                m = re.search(r'type=EXECVE msg=\S+ argc=\d+ a0="[^"]*" a1="-c" a2=(?:"([^"]*)"|([0-9A-F]+))', r.get("full_log", ""))
                if m:
                    ejec[norm(m.group(1) if m.group(1) is not None else bytes.fromhex(m.group(2)).decode("utf-8", "replace"))] += 1
                else:
                    ejec["(sin texto)"] += 1
    quedan = collections.Counter(ejec)
    faltan = []
    for i, c in enumerate(receta):
        if quedan[c] > 0:
            quedan[c] -= 1
        else:
            faltan.append((i, c[:140]))
    ok = len(receta) - len(faltan)
    tot += len(receta)
    tot_ok += ok
    print("dia %s (%s): receta=%d  'bash -c' distintos=%d  emparejadas=%d  sin emparejar=%d" % (dia, d, len(receta), len(ejec), ok, len(faltan)))
    for x in faltan[:4]:
        print("    FALTA", x)
        pref = x[1][:30]
        cerca = [k for k in ejec if k.startswith(pref)][:2]
        for k in cerca:
            print("      parecido:", k[:200])
print("TOTAL %d de %d" % (tot_ok, tot))
