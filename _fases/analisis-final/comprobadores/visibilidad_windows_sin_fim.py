# -*- coding: utf-8 -*-
"""¿Cuanto rastro de los ataques ve Wazuh en Windows SIN la vigilancia de ficheros añadida sobre C:\\lab-attack? (solo lee)

Al agente de Wazuh de Windows se le configuro vigilancia en tiempo real de la carpeta de los ataques
(Soporte/Laboratorio/windows/ataques/B1.0_infra.md). Aqui se repite la medida de visibilidad (mismas funciones y huellas
que `analisis_visibilidad_windows.py`, primera ejecucion) quitando los registros de esa vigilancia.
Uso (raiz del repo): python _fases/analisis-final/comprobadores/visibilidad_windows_sin_fim.py
"""
import collections
import csv
import gzip
import json
import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(REPO, "_artefactos", "scripts"))
import analisis_visibilidad_windows as AV   # noqa: E402
import visibilidad_comun as VC              # noqa: E402

VR_LOGS = os.path.join(REPO, "Dataset", "Ataques", "Resultados", "Velociraptor", "windows_v1", "Logs")


def sin_fim(ruta, tmp):
    quitados = 0
    with gzip.open(ruta, "rt", encoding="utf-8", errors="replace") as a, gzip.open(tmp, "wt", encoding="utf-8") as b:
        for linea in a:
            if '"syscheck"' in linea and "lab-attack" in linea.lower():
                quitados += 1
                continue
            b.write(linea)
    return quitados


def main():
    sen = {n: VC.leer_senales(AV.SENALES[n]) for n in (1, 2)}
    tot = {k: collections.Counter() for k in ("con", "sin")}
    vistas = {k: collections.Counter() for k in ("con", "sin")}
    quitados = 0
    original = VC.sucesos_wazuh_windows
    tmp = os.path.join(tempfile.mkdtemp(), "a.jsonl.gz")
    for tag in sorted(os.listdir(VR_LOGS)):
        ata, it = tag.split("_iter")
        lj = json.load(open(os.path.join(VR_LOGS, tag, "lanzamiento.json"), encoding="utf-8"))
        if int(it) != 1 or lj.get("estado") not in ("OK", "NO_VALIDO"):
            continue
        for modo in ("con", "sin"):
            if modo == "con":
                VC.sucesos_wazuh_windows = original
            else:
                def filtrada(ruta):
                    nonlocal quitados
                    quitados += sin_fim(ruta, tmp)
                    return original(tmp)
                VC.sucesos_wazuh_windows = filtrada
            su, t1, _ = AV.ventana_wazuh(ata, 1)
            ini = VC.inicio_guion(su, ata)
            if ini is None:
                ini = VC.epoch(lj["t0"])
            for n in (1, 2):
                for s in sen[n].get(ata, []):
                    v, _c = VC.huella_vista(s, su, ini - 0.5, t1 + 2)
                    tot[modo][s["tipo"]] += 1
                    vistas[modo][s["tipo"]] += int(v)
    VC.sucesos_wazuh_windows = original
    print("registros de vigilancia sobre C:\\lab-attack quitados:", quitados)
    destino = os.path.join(REPO, "_fases", "analisis-final", "datos", "visibilidad_windows_wazuh_sin_fim.csv")
    with open(destino, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["vigilancia_sobre_la_carpeta_de_ataques", "tipo", "huellas_vistas", "huellas"])
        for modo in ("con", "sin"):
            for t in sorted(tot[modo]):
                w.writerow([modo, t, vistas[modo][t], tot[modo][t]])
            w.writerow([modo, "TOTAL", sum(vistas[modo].values()), sum(tot[modo].values())])
    for modo in ("con", "sin"):
        v, t = sum(vistas[modo].values()), sum(tot[modo].values())
        print("%s la vigilancia: Wazuh ve %d de %d huellas (%.0f %%); ficheros %d de %d; red %d de %d"
              % (modo, v, t, 100 * v / t, vistas[modo]["fichero"], tot[modo]["fichero"], vistas[modo]["red"], tot[modo]["red"]))


if __name__ == "__main__":
    main()
