# -*- coding: utf-8 -*-
"""Construye la base «union» para recontar con la MISMA cadena del bloque `recuento-wazuh`:
las ventanas de la v2 que valen + las ventanas repetidas de la v4 (en lugar de las que no se ejecutaron).

Sale en `--destino` (fuera del repo): `<so>/M1b/Auditado`, `<so>/Bitacora`, `<so>/Logs/<tag>/times.log` (Linux) y
`raw/<so>` (ENLACES DUROS al crudo de cada campana: no se copia ni se toca nada).
Para las ventanas nuevas, el `-Audited.csv` M1b se genera con el MISMO filtro y el MISMO catalogo M1b que en la v2
(sin la revision previa, que no existe para ventanas nuevas).

Uso (desde la raiz del repo): python _fases/repetir-windows/comprobadores/construir_base_v4.py --destino D:\\...\\base
"""
import argparse
import glob
import json
import os
import shutil
import subprocess
import sys

W = "Dataset/Ataques/Resultados/Wazuh"
REPETIDOS = {
    "windows": ["ATA058", "ATA078", "ATA080", "ATA091", "ATA098", "ATA099", "ATA100", "ATA101", "ATA102", "ATA106"],
    "linux": ["ATA049"],
}
RAW_V2 = {"linux": r"D:\TFG-VMs\ataques-linux-v2-2026-11-20\raw", "windows": r"D:\TFG-VMs\ataques-windows-v2-2026-11-20\raw"}
RAW_V4 = {"linux": r"D:\TFG-VMs\repetir-windows-2026-12\linux\raw", "windows": r"D:\TFG-VMs\repetir-windows-2026-12\raw"}
FILTRO = {"linux": "filtrar_ruido.py", "windows": "filtrar_ruido_windows.py"}
CATALOGO = {"linux": "Dataset/Legitimo/legitimo_72h/analisis/catalogo_M1b.csv",
            "windows": W + "/windows_v2/catalogo_M1b_windows_v2.csv"}


def esperado(so, ata):
    base = "Dataset/Ataques/Comandos/windows" if so == "windows" else "Dataset/Ataques/Comandos"
    r = glob.glob("%s/T*/%s_esperado.csv" % (base, ata))
    if len(r) != 1:
        raise SystemExit("esperado de %s: %d ficheros" % (ata, len(r)))
    return r[0]


def enlazar(origen, destino):
    if os.path.exists(destino):
        return
    try:
        os.link(origen, destino)
    except OSError:
        shutil.copy2(origen, destino)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--destino", required=True)
    ap.add_argument("--con-testigos", action="store_true",
                    help="sustituye tambien ATA061/069/070 por sus ventanas nuevas (solo para comprobar los testigos)")
    a = ap.parse_args()
    if a.con_testigos:
        REPETIDOS["windows"] = REPETIDOS["windows"] + ["ATA061", "ATA069", "ATA070"]
    for so in ("linux", "windows"):
        v2, v4 = "%s/%s_v2" % (W, so), "%s/%s_v4" % (W, so)
        d = os.path.join(a.destino, so)
        for sub in ("M1b/Auditado", "Bitacora", "Logs"):
            os.makedirs(os.path.join(d, sub), exist_ok=True)
        rep = set(REPETIDOS[so])
        # --- ventanas v2 que se conservan
        for p in glob.glob(v2 + "/M1b/Auditado/*-Audited.csv"):
            tag = os.path.basename(p)[:-len("-Audited.csv")]
            if tag.split("_")[0] not in rep:
                shutil.copy2(p, os.path.join(d, "M1b", "Auditado", os.path.basename(p)))
                lg = os.path.join(v2, "Logs", tag, "times.log")
                if os.path.isfile(lg):
                    os.makedirs(os.path.join(d, "Logs", tag), exist_ok=True)
                    shutil.copy2(lg, os.path.join(d, "Logs", tag, "times.log"))
        for p in glob.glob(v2 + "/Bitacora/ATA*.json"):
            if os.path.basename(p)[:-5] not in rep:
                shutil.copy2(p, os.path.join(d, "Bitacora", os.path.basename(p)))
        # --- ventanas v4 repetidas
        for ata in sorted(rep):
            b = json.load(open("%s/Bitacora/%s.json" % (v2, ata), encoding="utf-8"))
            its = []
            for it in (1, 2):
                tag = "%s_iter%d" % (ata, it)
                lj = json.load(open("%s/Logs/%s/lanzamiento.json" % (v4, tag), encoding="utf-8"))
                det = "%s/CSV/%s-Detalle.csv" % (v4, tag)
                out = os.path.join(d, "M1b", "Auditado", tag + "-Audited.csv")
                rev = os.path.join(d, "M1b", "Auditado", tag + "-Revision.csv")
                cmd = [sys.executable, "-I", "_artefactos/scripts/" + FILTRO[so], "--alerta", det, "--ata", ata,
                       "--iter", str(it), "--esperado", esperado(so, ata), "--catalogo", CATALOGO[so],
                       "--out", out, "--rev-out", rev]
                r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
                if r.returncode:
                    raise SystemExit("filtro %s: %s" % (tag, r.stderr[-400:]))
                its.append({"iter": it, "variante": "base", "t0": lj["t0"], "t1": lj["t1"],
                            "duracion_s": int((__import__("datetime").datetime.strptime(lj["t1"], "%Y-%m-%dT%H:%M:%SZ") -
                                               __import__("datetime").datetime.strptime(lj["t0"], "%Y-%m-%dT%H:%M:%SZ")).total_seconds()),
                            "snapshot": lj.get("snapshot", ""), "detalle": det,
                            "audited": "%s/%s_v4/M1b/Auditado/%s-Audited.csv" % (W, so, tag), "metrico_o2": "",
                            "lanzador": b["iteraciones"][0].get("lanzador", ""), "version_datos": 4})
                lg = "%s/Logs/%s/times.log" % (v4, tag)
                if os.path.isfile(lg):
                    os.makedirs(os.path.join(d, "Logs", tag), exist_ok=True)
                    shutil.copy2(lg, os.path.join(d, "Logs", tag, "times.log"))
            b["iteraciones"] = its
            json.dump(b, open(os.path.join(d, "Bitacora", ata + ".json"), "w", encoding="utf-8", newline="\n"),
                      ensure_ascii=False, indent=1)
        # --- crudo: enlaces duros (v2 completo + v4 de las repetidas)
        raw = os.path.join(a.destino, "raw", so)
        os.makedirs(raw, exist_ok=True)
        n = 0
        for f in glob.glob(RAW_V2[so] + "/*"):
            if os.path.isfile(f) and os.path.basename(f).split("_")[0] not in rep:
                enlazar(f, os.path.join(raw, os.path.basename(f)))
                n += 1
        for f in glob.glob(RAW_V4[so] + "/*"):
            if os.path.isfile(f) and os.path.basename(f).split("_")[0] in rep:
                enlazar(f, os.path.join(raw, os.path.basename(f)))
                n += 1
        print(so, "ventanas auditadas:", len(glob.glob(d + "/M1b/Auditado/*-Audited.csv")), "| ficheros de crudo enlazados:", n)


if __name__ == "__main__":
    main()
