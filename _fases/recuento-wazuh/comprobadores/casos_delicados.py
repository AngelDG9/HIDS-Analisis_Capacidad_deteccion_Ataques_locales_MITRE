# -*- coding: utf-8 -*-
"""Revision a mano: en que se apoya cada caso delicado, y programas que sostienen cada caso. Solo lee."""
import collections
import sys

sys.path.insert(0, "_artefactos/scripts")
import recuento_contar as C  # noqa: E402

D = "_fases/recuento-wazuh/datos"
al = C.leer_csv(D + "/alertas_contadas.csv")
rep = {r["ata_id"] for r in C.leer_csv("Hojas/repeticiones.csv")}
canon = [a for a in al if a["variante"] == "principal" and a["tag"].split("_")[1] == ("rev1" if a["tag"][:6] in rep else "iter1")]
for ata in ("ATA021", "ATA024", "ATA038", "ATA065", "ATA067"):
    xs = [a for a in canon if a["tag"][:6] == ata]
    print("\n== %s: %d alertas contadas" % (ata, len(xs)))
    g = collections.Counter()
    ej = {}
    for a in xs:
        k = (a["rule_id"], a["nivel"], a["grupo"], a["programas"] if a["grupo"] == "PROGRAMA" else "", a["origen"])
        g[k] += 1
        ej.setdefault(k, a["objeto"])
    for k, n in sorted(g.items(), key=lambda kv: -kv[1])[:14]:
        print("   %-6s N%-2s %-12s %-22s %-11s x%-3d %s" % (k[0], k[1], k[2].replace("R5_candidato", "juicio"), k[3][:22], k[4], n,
                                                            "" if k[3] else ej[k][:95].replace("\n", " ")))
    if len(g) > 14:
        print("   ... y %d grupos mas" % (len(g) - 14))

print("\n== programas que sostienen cada caso de Linux (principal, canonica)")
prog = collections.defaultdict(set)
for a in canon:
    if a["plataforma"] == "linux" and a["motivo"].startswith("programa:"):
        prog[a["tag"][:6]].add(a["motivo"].split(":", 1)[1])
for ata in sorted(prog):
    print("  %s %s" % (ata, ",".join(sorted(prog[ata]))), end=";")
print("\n casos Linux detectados sin ningun programa:", sorted({a["tag"][:6] for a in canon if a["plataforma"] == "linux"} - set(prog)))
flojos = {"mkdir", "cat", "ls", "grep", "head", "sleep", "date", "awk", "mawk", "gawk", "id", "whoami", "hostname", "seq", "timeout", "wc", "stat", "chmod", "chown"}
print(" casos Linux cuyos unicos programas son auxiliares genericos:", {k: sorted(v) for k, v in prog.items() if v <= flojos})
