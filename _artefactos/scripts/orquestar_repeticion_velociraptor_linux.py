#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""orquestar_repeticion_velociraptor_linux.py - repite ATA049 en Velociraptor Linux con el receptor correcto.

Mismo motivo y misma solucion que `orquestar_repeticion_linux.py` (Wazuh): el guion usa rclone por WebDAV y el
orquestador levantaba `sink_http.py` (501 a MKCOL). El guion NO se toca; solo se levanta `sink_webdav.py` en el 9090.
Todo lo demas es `orquestar_velociraptor_v1.py` (cfg S: EBPF completo + audit.log, foto `lab-listo-vr`, 2 repeticiones),
sin modificarlo. Salida en una carpeta nueva: no se toca `linux_v1`.

Uso: TFG_MANAGER_PW (solo entorno) python orquestar_repeticion_velociraptor_linux.py [--fase run|post]
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import orquestar_ataques_linux as olx            # noqa: E402
import orquestar_repeticion_linux as rl          # noqa: E402
import orquestar_velociraptor_v1 as v1           # noqa: E402

LAB = r"D:\TFG-VMs\repetir-windows-2026-12\vr-linux"
OUT = os.path.join(olx.REPO, "Dataset", "Ataques", "Resultados", "Velociraptor", "linux_v4")


def main():
    olx.Sink = rl.SinkWebdav
    os.makedirs(LAB, exist_ok=True)
    defecto = {"--only": "ATA049", "--out": OUT, "--raw": os.path.join(LAB, "raw"), "--crudo": os.path.join(LAB, "crudo"),
               "--log": os.path.join(LAB, "campana_vr.log")}
    for k, v in defecto.items():
        if k not in sys.argv:
            sys.argv += [k, v]
    v1.main()


if __name__ == "__main__":
    main()
