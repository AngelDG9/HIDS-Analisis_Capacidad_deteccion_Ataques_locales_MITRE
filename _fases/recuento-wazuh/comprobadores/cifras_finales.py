# -*- coding: utf-8 -*-
"""Cifras finales y comparacion alerta a alerta con la segunda implementacion. Solo lee.
Uso (raiz): python cifras_finales.py <alertas_contadas_del_verificador.csv>"""
import collections
import csv
import sys


def leer(p):
    with open(p, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(l for l in fh if not l.startswith("#")))


D = "_fases/recuento-wazuh/datos"
mias = leer(D + "/alertas_contadas.csv")
otras = leer(sys.argv[1])
print("== alerta a alerta (plataforma, ventana, regla, instante) frente al verificador independiente")
for so in ("linux", "windows"):
    for v in ("principal", "alta"):
        a = collections.Counter((x["tag"], x["rule_id"], x["ts"][:23]) for x in mias if x["plataforma"] == so and x["variante"] == v)
        b = collections.Counter((x["tag"], x["rule_id"], x["ts"][:23]) for x in otras
                                if x["plataforma"].strip().lower() == so and x["variante"] == v)
        solo_a, solo_b = a - b, b - a
        print("  %-7s %-9s mias %5d  suyas %5d  en comun %5d  solo mias %3d  solo suyas %3d" % (
            so, v, sum(a.values()), sum(b.values()), sum((a & b).values()), sum(solo_a.values()), sum(solo_b.values())))
        if v == "principal" and (solo_a or solo_b):
            print("      reglas solo mias:", dict(collections.Counter(k[1] for k in solo_a.elements())),
                  "| solo suyas:", dict(collections.Counter(k[1] for k in solo_b.elements())))

casos = leer(D + "/casos_por_variante.csv")
paradas = {f["tag"][:6] for f in leer(D + "/ejecucion_ventanas.csv")
           if f["plataforma"] == "windows" and f["paradas"] and ("GUARDARRAIL" in f["paradas"] or "ERROR: falta" in f["paradas"])}
por_tag = collections.Counter(f["tag"][:6] for f in leer(D + "/ejecucion_ventanas.csv")
                              if f["plataforma"] == "windows" and ("GUARDARRAIL" in f["paradas"] or "ERROR: falta" in f["paradas"]))
print("\n== Windows: casos cuyo guion se paro antes de atacar (en las dos repeticiones):",
      len([c for c in paradas if por_tag[c] == 2]), sorted(c for c in paradas if por_tag[c] == 2))
sel = lambda v: [c for c in casos if c["plataforma"] == "windows" and c["variante"] == v and c["ventana"] == "canonica"]
solo_dll = {"ATA073", "ATA097"}
for v in ("principal", "alta", "sin-texto-de-guiones", "con-ficheros-lab"):
    x = sel(v)
    ej = [c for c in x if c["ata_id"] not in paradas]
    print("  %-22s sobre 54: %s  |  sobre los %d ejecutados: %s  |  detectados entre los NO ejecutados: %d" % (
        v, " ".join("N%d=%d" % (u, sum(int(c["N%d" % u]) for c in x)) for u in (0, 7, 10, 12)), len(ej),
        " ".join("N%d=%d" % (u, sum(int(c["N%d" % u]) for c in ej)) for u in (0, 7, 10, 12)),
        sum(int(c["N0"]) for c in x if c["ata_id"] in paradas)))
# cuanto depende del efecto secundario de compilar (DLL temporal de Add-Type, regla 92213)
canon = [a for a in mias if a["plataforma"] == "windows" and a["variante"] == "principal" and a["tag"].endswith("_iter1")]
sin = [a for a in canon if a["rule_id"] != "92213"]
for u in (0, 7, 10, 12):
    base = {a["tag"][:6] for a in canon if int(a["nivel"]) >= u}
    otro = {a["tag"][:6] for a in sin if int(a["nivel"]) >= u}
    print("  sin la regla 92213 (DLL temporal al compilar) N%-2d: %2d (en vez de %d); se pierden %s" % (u, len(otro), len(base), sorted(base - otro)))
