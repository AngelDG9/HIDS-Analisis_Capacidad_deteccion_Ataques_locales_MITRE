#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Veredicto final de validez de las 108 ventanas de Velociraptor Windows.

Entrada: la salida de `validez_ataques.py` (automatica) sobre `Velociraptor/windows_v1/Logs`.
Se revisan a mano (comparando criterio y salida guardada) las que no salieron «valido»/«sin_comprobacion»; la decision y su motivo
quedan en AJUSTES. Mismo criterio que en Wazuh Windows (`_fases/repetir-windows/validez.md`): un criterio mal escrito no es un
ataque fallido. Salida: `datos/validez_vr_windows.csv` (plataforma, ventana, ata, automatico, final, origen, motivo).
Uso: python adjudicar_validez_vr_windows.py <validez_automatica.csv> <salida.csv>
"""
import csv
import sys

AJUSTES = {
    "ATA063": ("parcial", "Dos de tres inhibiciones de recuperacion aplicadas (bcdedit y bootstatuspolicy); reagentc no produjo efecto. Igual que en Wazuh. Se declara."),
    "ATA087": ("parcial", "Rafaga de 200 conexiones: 191 fallan pero la ultima sonda entra (servicio_responde=True); en Wazuh salio False. Posible efecto del observador (los sensores pesados alteran el tiempo). Se declara."),
    "ATA091": ("parcial", "Inveigh se ejecuta pero no captura ningun hash (capturado=False). Igual que en Wazuh (v1 y v4). Se declara."),
    "ATA092": ("valido", "La linea 'ack=DHCPACK ... xid=xid=...' repite 'xid='; un evaluador no lo previo (criterio mal escrito). efecto_local.txt: ack_ok=True y lease con DHCPOFFER y DHCPACK. Igual que en Wazuh."),
    "ATA105": ("valido", "Los evaluadores esperaban password_longitud=14 (el fichero lleva fin de linea: 16). creds_capturadas=True, usuario=tfg_user. Igual que en Wazuh."),
    "ATA106": ("parcial", "mavinject inyecta la DLL pero el hook no deja marca (efecto_parcial=True, lo declara el propio guion). Igual que en Wazuh v4. Se declara."),
}


def main(ent, sal):
    filas = list(csv.DictReader(open(ent, encoding="utf-8")))
    with open(sal, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["plataforma", "ventana", "ata", "automatico", "final", "origen", "motivo"])
        for x in filas:
            if x["estado"] in ("valido", "sin_comprobacion"):
                w.writerow(["windows", x["ventana"], x["ata"], x["estado"], x["estado"], "automatica", ""])
            elif x["ata"] in AJUSTES:
                fin, motivo = AJUSTES[x["ata"]]
                w.writerow(["windows", x["ventana"], x["ata"], x["estado"], fin, "revision a mano", motivo + " | " + x["por_evaluador"]])
            else:
                sys.exit("ventana sin adjudicar: %s (%s)" % (x["ventana"], x["estado"]))
    print("ventanas=%d" % len(filas))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
