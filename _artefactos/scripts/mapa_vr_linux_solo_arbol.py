# -*- coding: utf-8 -*-
"""Velociraptor Linux V1: la visibilidad por caso se mantiene si solo se miran los procesos del PROPIO ataque? SOLO LECTURA.
Usa las ejecuciones EBPF ya preparadas por prueba_sigma_preparar.py (v1_eventos.jsonl) y las mismas senales por caso que Wazuh.
Arbol del ataque = ejecucion de `bash ATAxxx_ataque.sh` y todo lo que desciende de ella (mismo criterio que prueba_sigma_arbol_ataque.py).
Un caso cuenta si alguna senal `deteccion` de tipo audit_exe (nombre o ruta) aparece en un proceso del arbol con la carpeta ancla.
"""
import collections, csv, fnmatch, glob, json, os, re

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
EV = r"D:\TFG-VMs\analisis-v1l-comprobacion\v1_eventos.jsonl"


def leer(p):
    return list(csv.DictReader(l for l in open(p, encoding="utf-8", newline="") if not l.startswith("#")))


senales = {}
for p in glob.glob(os.path.join(REPO, "Dataset", "Ataques", "Comandos", "T*", "ATA*_esperado.csv")):
    senales[os.path.basename(p)[:6]] = [r for r in leer(p) if r["tipo"] == "deteccion"]
raiz_rx = re.compile(r"^(\S*/)?(bash|sh)( -\w+)* (\S*/)?(ATA\d{3})\w*_?ataque\w*\.sh( |$)")
pids = collections.defaultdict(set)
visto = collections.defaultdict(set)      # ventana -> senales vistas dentro del arbol
for line in open(EV, encoding="utf-8"):
    e = json.loads(line)
    v = e["_ventana"]
    ata = v.split("_")[0]
    m = raiz_rx.match(e["CommandLine"])
    raiz = bool(m and m.group(5) == ata)
    if raiz:
        pids[v].add(e["_pid"])
    elif not (pids[v] and (e["_pid"] in pids[v] or e["_ppid"] in pids[v] or e.get("_padre_pid") in pids[v])):
        continue
    pids[v].add(e["_pid"])
    sig = senales.get(ata, [])
    anclas = [s["patron"] for s in sig if s["campo"] == "audit_cwd"]
    cwd = e.get("CurrentDirectory") or ""
    anclado = not anclas or any(fnmatch.fnmatchcase(cwd, a) or fnmatch.fnmatchcase(cwd + "/", a) for a in anclas)
    img = e.get("Image") or ""
    arg0 = (e.get("CommandLine") or "").split(" ")[0]
    for s in sig:
        if s["campo"] != "audit_exe" or not anclado:
            continue
        cands = [img, os.path.basename(img), arg0, os.path.basename(arg0)]
        if any(fnmatch.fnmatchcase(c, s["patron"]) for c in cands):
            visto[v].add(s["senal_id"])
con_exe = [a for a in sorted(senales) if any(s["campo"] == "audit_exe" for s in senales[a])]
for it in ("iter1", "iter2"):
    si = [a for a in con_exe if visto.get("%s_%s" % (a, it))]
    print("%s: casos con senal de programa=%d | vistos dentro del arbol del propio ataque=%d | no vistos en el arbol: %s"
          % (it, len(con_exe), len(si), [a for a in con_exe if a not in si]))
print("casos sin ninguna senal de programa:", [a for a in sorted(senales) if a not in con_exe], "| total casos con fichero de senales:", len(senales))
