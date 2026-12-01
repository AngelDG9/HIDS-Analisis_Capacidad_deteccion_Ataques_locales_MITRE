#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recuento_informe.py - detalle del bloque `recuento-wazuh`: acuerdo entre evaluadores, calibracion contra
las listas escritas antes de atacar, y en que se apoya cada caso detectado. Solo lee.

Uso (desde la raiz):  python _artefactos/scripts/recuento_informe.py --datos _fases/recuento-wazuh/datos
"""

from __future__ import annotations

import argparse
import collections
import fnmatch
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import recuento_contar as C  # noqa: E402


def kappa(pares):
    n = len(pares)
    po = sum(1 for a, b in pares if a == b) / n
    ca, cb = collections.Counter(a for a, _ in pares), collections.Counter(b for _, b in pares)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return po, (po - pe) / (1 - pe) if pe < 1 else 1.0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--datos", required=True)
    a = ap.parse_args(argv)
    d = a.datos
    cand = {c["id"]: c for c in C.leer_csv(os.path.join(d, "candidatos.csv"))}
    guiones = {l.strip()["guion"] if False else l["guion"] for l in C.leer_csv(os.path.join(d, "listas_evaluador1.csv"))}
    l1 = C.leer_lista(os.path.join(d, "listas_evaluador1.csv"), guiones)
    l2 = C.leer_lista(os.path.join(d, "listas_evaluador2.csv"), guiones)
    orig = C.listas_originales()
    j1 = C.leer_juicios(os.path.join(d, "juicios_evaluador1.csv"), set(cand))
    j2 = C.leer_juicios(os.path.join(d, "juicios_evaluador2.csv"), set(cand))

    print("== A. listas de programas: acuerdo entre los dos evaluadores")
    for so, ext in (("linux", ".sh"), ("windows", ".ps1")):
        gs = sorted(g for g in guiones if g.endswith(ext))
        iguales = sum(l1[g] == l2[g] for g in gs)
        inter = sum(len(l1[g] & l2[g]) for g in gs)
        union = sum(len(l1[g] | l2[g]) for g in gs)
        print("  %-7s guiones %3d | listas identicas %3d | programas en comun %3d de %3d (%.0f %%) | sin ningun programa (en comun) %d"
              % (so, len(gs), iguales, inter, union, 100.0 * inter / max(1, union), sum(not (l1[g] & l2[g]) for g in gs)))

    print("\n== calibracion: listas a ciegas frente a las escritas ANTES de atacar (Linux)")
    gs = sorted(g for g in guiones if g.endswith(".sh") and g in orig)
    tot_o = cubiertos = extra = comunes_n = 0
    sin_nada_comun = []
    for g in gs:
        ciega = l1[g] & l2[g]
        pats = orig[g]
        cub = {p for p in pats if any(fnmatch.fnmatchcase(n, p) for n in ciega)}
        tot_o += len(pats)
        cubiertos += len(cub)
        casan = {n for n in ciega if any(fnmatch.fnmatchcase(n, p) for p in pats)}
        comunes_n += len(casan)
        extra += len(ciega - casan)
        if pats and not casan:
            sin_nada_comun.append((g, sorted(pats), sorted(ciega)))
    print("  guiones %d | programas de las listas originales recuperados a ciegas: %d de %d (%.0f %%)" % (
        len(gs), cubiertos, tot_o, 100.0 * cubiertos / tot_o))
    print("  programas a ciegas que ya estaban en la original: %d | que la original no tenia: %d" % (comunes_n, extra))
    print("  guiones sin ningun programa en comun:", len(sin_nada_comun), sin_nada_comun[:6])

    print("\n== B. juicios: acuerdo entre los dos evaluadores")
    for so in ("linux", "windows"):
        ids = [i for i in cand if cand[i]["sistema"] == so]
        pares = [(j1[i], j2[i]) for i in ids]
        po, k = kappa(pares)
        si1, si2 = [(x == "SI") for x, _ in pares], [(y == "SI") for _, y in pares]
        po2, k2 = kappa(list(zip(si1, si2)))
        print("  %-7s %3d | acuerdo SI/NO/DUDA %.0f %% (kappa %.2f) | acuerdo «es SI o no» %.0f %% (kappa %.2f) | SI de los dos %d, de uno solo %d"
              % (so, len(ids), 100 * po, k, 100 * po2, k2, sum(a and b for a, b in zip(si1, si2)),
                 sum(a != b for a, b in zip(si1, si2))))

    casos = C.leer_csv(os.path.join(d, "casos_por_variante.csv"))
    alertas = C.leer_csv(os.path.join(d, "alertas_contadas.csv"))
    rep = {r["ata_id"] for r in C.leer_csv("Hojas/repeticiones.csv")}
    canon = lambda t: t.split("_")[1] == ("rev1" if t.split("_")[0] in rep else "iter1")
    for so in ("linux", "windows"):
        det = [c for c in casos if c["plataforma"] == so and c["variante"] == "principal" and c["ventana"] == "canonica"]
        print("\n== %s principal | NO detectados (cualquier nivel): %s" % (so, " ".join(c["ata_id"] for c in det if c["N0"] == "0")))
        for u in ("N7", "N10", "N12"):
            print("   %-3s detectados: %s" % (u, " ".join(c["ata_id"] for c in det if c[u] == "1") or "-"))
        por_caso = collections.defaultdict(collections.Counter)
        niveles = {}
        for x in alertas:
            if x["plataforma"] == so and x["variante"] == "principal" and canon(x["tag"]):
                clave = (x["rule_id"], x["motivo"] if x["grupo"] == "PROGRAMA" else x["grupo"])
                por_caso[x["tag"][:6]][clave] += 1
                niveles[x["rule_id"]] = x["nivel"]
        if so == "windows":
            print("   en que se apoya cada caso detectado (regla/nivel, motivo):")
            for ata in sorted(por_caso):
                print("     %s  %s" % (ata, " | ".join("%s/N%s %s x%d" % (r, niveles[r], m.replace("R5_candidato", "juicio"), n)
                                                    for (r, m), n in sorted(por_caso[ata].items()))))
        print("   alertas de nivel 7+ contadas:")
        for x in alertas:
            if x["plataforma"] == so and x["variante"] == "principal" and canon(x["tag"]) and int(x["nivel"]) >= 7:
                print("     %s regla %s N%s %s | %s" % (x["tag"], x["rule_id"], x["nivel"], x["motivo"], x["objeto"][:110].replace("\n", " ")))
        solo_programa = sum(1 for ata in por_caso if all(m.startswith("programa:") for _r, m in por_caso[ata]))
        genericas = {"linux": {"80792"}, "windows": {"67027"}}[so]
        solo_generica = [ata for ata in por_caso if {r for r, _m in por_caso[ata]} <= genericas]
        print("   casos que se apoyan solo en avisos de programa: %d | solo en el aviso generico %s: %d de %d" % (
            solo_programa, "/".join(genericas), len(solo_generica), len(por_caso)))

    rv = C.leer_csv(os.path.join(d, "repeticiones_v3.csv"))
    print("\n== repeticiones en review:", [(x["plataforma"], x["ata_id"]) for x in rv if x["doble_iteracion"] == "review"])
    difs = []
    for so in ("linux", "windows"):
        p = {c["ata_id"]: c for c in casos if c["plataforma"] == so and c["variante"] == "principal" and c["ventana"] == "canonica"}
        s = {c["ata_id"]: c for c in casos if c["plataforma"] == so and c["variante"] == "principal" and c["ventana"] == "segunda"}
        difs += [(so, a_, u) for a_ in p for u in ("N0", "N7", "N10", "N12") if p[a_][u] != s[a_][u]]
    print("== casos que cambian entre las dos repeticiones (detectado / no):", difs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
