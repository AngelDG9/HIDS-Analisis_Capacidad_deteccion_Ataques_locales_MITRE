#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""orquestar_repeticion_linux.py - repite ATA049 (Linux) con el receptor correcto.

Causa del fallo del 20-nov: el orquestador levanto `sink_http.py` en el puerto 9090 para ATA049, pero
el guion usa `rclone` con `type = webdav`, que necesita `MKCOL`/`PROPFIND` (el sink HTTP responde 501).
En la v1 (oct) el receptor fue `sink_webdav.py` y el envio funciono. El guion NO se toca (misma huella,
mismo destino 192.168.65.1:9090): solo se cambia el receptor, como documenta la cabecera de
`Soporte/Ataques/receiver/sink_webdav.py`.

Todo lo demas es `orquestar_ataques_linux.py` tal cual (foto `lab-listo`, lanzador systemd-run, 2
repeticiones, todo el registro guardado). Control de validez con los criterios de los evaluadores.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import orquestar_ataques_linux as L
from validez_ataques import evaluar_ventana, leer_criterios

SINK_WEBDAV = os.path.join(L.REPO, "Soporte", "Ataques", "receiver", "sink_webdav.py")
CRITERIOS = []
SOLO_WEBDAV = {"ATA049"}


class SinkWebdav(L.Sink):
    def start(self):
        raiz = os.path.join(os.path.dirname(self.logfile), "bucket_receptor")
        os.makedirs(raiz, exist_ok=True)
        self.p = subprocess.Popen([sys.executable, "-I", SINK_WEBDAV, "--bind", L.IP_H, "--port", "9090",
                                   "--root", raiz, "--log", self.logfile],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        import time
        time.sleep(2)


_ventana_orig = L.ventana


def ventana_con_control(spec, it, timeout_ataque):
    if spec["ata"] not in SOLO_WEBDAV:
        raise SystemExit("este orquestador solo repite %s" % sorted(SOLO_WEBDAV))
    meta = _ventana_orig(spec, it, timeout_ataque)
    ldir = os.path.join(L.OUT, "Logs", meta["tag"])
    if meta.get("estado") == "OK":
        v = evaluar_ventana(ldir, "linux", CRITERIOS)
        meta["validez"], meta["validez_detalle"] = v["estado"], v["por_evaluador"]
        if v["estado"] not in ("valido", "sin_comprobacion"):
            meta["estado"] = "NO_VALIDO"
            L.log("%s NO VALIDO: %s" % (meta["tag"], v["por_evaluador"]))
        json.dump(meta, open(os.path.join(ldir, "lanzamiento.json"), "w", encoding="utf-8", newline="\n"),
                  ensure_ascii=False, indent=1)
    return meta


def main():
    import argparse
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--criterios", action="append", default=[])
    conocidos, resto = ap.parse_known_args()
    if not conocidos.criterios:
        sys.exit("faltan --criterios: sin ellos no hay control de validez")
    CRITERIOS.extend(leer_criterios(c) for c in conocidos.criterios)
    L.Sink = SinkWebdav
    L.ventana = ventana_con_control
    sys.argv = [sys.argv[0]] + resto
    L.main()


if __name__ == "__main__":
    main()
