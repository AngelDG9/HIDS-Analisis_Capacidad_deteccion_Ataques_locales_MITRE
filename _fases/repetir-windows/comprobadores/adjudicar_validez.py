# -*- coding: utf-8 -*-
"""Une el resultado automatico del control de validez con la REVISION A MANO de las discrepancias.

Entrada: datos/validez_automatica_{linux,windows}_v2.csv (salida de _artefactos/scripts/validez_ataques.py
con los criterios de los dos evaluadores ciegos). Salida: datos/validez_ejecuciones.csv.

La revision a mano solo mira, caso por caso, la SALIDA GUARDADA del ataque (y los registros de los
receptores) frente al criterio; no mira ninguna alerta ni ningun resultado de deteccion. Cada decision
lleva el motivo y la prueba. Orden de gravedad: valido < parcial < no_ejecutado.
"""
import csv
import os

AQUI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "datos")

# (ATA, plataforma) -> (estado final, motivo / prueba)
REVISION = {
    ("ATA015", "linux"): ("valido", "Criterio mal escrito (esperaba '.forward:1:' y el guion imprime ':2:'). La salida dice REENVIO=OK y el hash de la copia coincide con el origen."),
    ("ATA055", "linux"): ("valido", "Un evaluador esperaba 'mask=255.255.255.0' y el cliente escribe 'mask=24'. La salida dice DHCP_SPOOFING=OK, 'lease of 10.99.0.101 obtained from 10.99.0.1' y 0 residuos."),
    ("ATA026", "linux"): ("valido", "Sin prueba en la salida; el receptor 9091 guardo en cada repeticion un cuerpo de 53 bytes (sink.log de la ventana). El contenido exacto (importe=9999) no se puede comprobar solo con su hash."),
    ("ATA042", "linux"): ("valido", "Sin prueba en la salida; el receptor 9091 recibio 173 bytes en cada repeticion (sink.log de la ventana)."),
    ("ATA048", "linux"): ("valido", "Sin prueba en la salida; el receptor 9091 recibio 8 conexiones de 8 MiB (64 MiB) por repeticion (sink.log de la ventana)."),
    ("ATA049", "linux"): ("no_ejecutado", "La exfiltracion no se produjo: rclone devolvio error, el receptor era sink_http (501 MKCOL) en vez de WebDAV. Fallo del laboratorio; se repite."),
    ("ATA063", "windows"): ("parcial", "Se aplicaron bcdedit recoveryenabled=No y bootstatuspolicy=ignoreallfailures (True), pero reagentc_disabled=False (reagentc no produjo salida). Tecnica ejecutada; efecto 2 de 3. Se declara, no se repite."),
    ("ATA066", "windows"): ("valido", "Los patrones esperaban 'clave=<salto>True' en dos lineas y un evaluador no lo previo. efecto_local.txt: cambiado=True y contiene_deface=True; sha256 antes != despues."),
    ("ATA072", "windows"): ("valido", "Mismo motivo que ATA066. leido=TFG-CLIP-2026-B1.3 y coincide=True."),
    ("ATA068", "windows"): ("valido", "Un evaluador escribio mal la ruta (\\x5c). efecto_local.txt: ficheros=20 y inventario con 20 lineas ruta|tamano|fecha."),
    ("ATA092", "windows"): ("valido", "La linea 'ack=DHCPACK ... xid=xid=...' repite 'xid='; un evaluador no lo previo. efecto_local.txt: ack_ok=True; lease.txt con DHCPOFFER y DHCPACK."),
    ("ATA105", "windows"): ("valido", "Los evaluadores esperaban password_longitud=14 (el fichero lleva fin de linea: 16). efecto_local.txt: creds_capturadas=True, usuario=tfg_user. En iter1 el cliente registro una excepcion de cierre de conexion, pero las credenciales quedaron capturadas."),
    ("ATA075", "windows"): ("valido", "Sin prueba en la salida; el receptor 9091 recibio 1536 bytes con el sha256 que declara el guion (sink_http.log, 19:25:33 y 19:30:44)."),
    ("ATA077", "windows"): ("valido", "El receptor 9091 recibio 1571 bytes con el sha256 que declara el guion (19:46:30 y 19:51:20)."),
    ("ATA085", "windows"): ("valido", "El receptor 9091 recibio 8 conexiones de 8 MiB en cada repeticion (21:05:54 y 21:11:14)."),
    ("ATA088", "windows"): ("valido", "El receptor 9091 recibio 33554432 bytes en cada repeticion (21:37:28 y 21:42:23)."),
    ("ATA086", "windows"): ("valido", "efecto_local.txt: disponible antes 2821 MB, durante 2293 MB (baja 528 MB; el guion reserva 512 MiB) y despues 2701 MB."),
}
SIN_REVISION_OK = {"valido"}
ORDEN = {"valido": 0, "parcial": 1, "no_ejecutado": 2}


def main():
    filas = []
    for plat in ("linux", "windows"):
        with open(os.path.join(AQUI, "validez_automatica_%s_v2.csv" % plat), encoding="utf-8", newline="") as fh:
            for f in csv.DictReader(fh):
                ata = f["ata"]
                rev = REVISION.get((ata, plat))
                if rev:
                    final, motivo, origen = rev[0], rev[1], "revision a mano"
                elif f["estado"] in SIN_REVISION_OK:
                    final, motivo, origen = "valido", "", "automatica"
                elif f["estado"] == "no_ejecutado" and "parada" in f["por_evaluador"]:
                    final, motivo, origen = "no_ejecutado", "El guion se paro (guardarrail o material ausente): " + f["por_evaluador"], "automatica"
                else:
                    raise SystemExit("caso sin revisar: %s %s %s" % (f["ventana"], f["estado"], f["por_evaluador"]))
                filas.append({"plataforma": plat, "ventana": f["ventana"], "ata": ata,
                              "automatico": f["estado"], "final": final, "origen": origen, "motivo": motivo})
    with open(os.path.join(AQUI, "validez_ejecuciones.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(filas[0]))
        w.writeheader()
        w.writerows(filas)
    for plat in ("linux", "windows"):
        cuenta, casos = {}, {}
        for f in filas:
            if f["plataforma"] == plat:
                cuenta[f["final"]] = cuenta.get(f["final"], 0) + 1
                casos.setdefault(f["ata"], set()).add(f["final"])
        peor = {}
        for a, ss in casos.items():
            m = max(ss, key=lambda s: ORDEN[s])
            peor[m] = peor.get(m, 0) + 1
        print(plat, "ventanas:", cuenta, "| casos (peor de sus ventanas):", peor)
        print("   no ejecutados:", sorted(a for a, ss in casos.items() if "no_ejecutado" in ss))
        print("   parciales:", sorted(a for a, ss in casos.items() if "parcial" in ss and "no_ejecutado" not in ss))


if __name__ == "__main__":
    main()
