#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Web local para la revision humana de los 30 juicios. Solo escucha en 127.0.0.1.

Los veredictos de los evaluadores NO se envian al navegador hasta que el autor contesta los 30 y pulsa «Terminar»;
desde entonces las respuestas quedan fijas. Cada respuesta se guarda al momento en ../respuestas.json.
Uso: python servidor.py [--abrir]  ->  http://127.0.0.1:8765
"""
import csv
import datetime as dt
import json
import os
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

AQUI = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(AQUI)
REPO = os.path.dirname(os.path.dirname(BASE))
REC = os.path.join(REPO, "_fases", "repetir-windows", "datos", "recuento")
RESP = os.path.join(BASE, "respuestas.json")
RES_JSON = os.path.join(BASE, "resultado.json")
RES_MD = os.path.join(BASE, "resultado.md")
URL = "http://127.0.0.1:8765"


def cargar(ruta, defecto):
    if not os.path.isfile(ruta):
        return defecto
    with open(ruta, encoding="utf-8") as f:
        return json.load(f)


def guardar(ruta, obj):
    tmp = ruta + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(tmp, ruta)


DATOS = cargar(os.path.join(AQUI, "datos.json"), None)


def ahora():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def juicios(n):
    with open(os.path.join(REC, "juicios_evaluador%d.csv" % n), encoding="utf-8-sig", newline="") as f:
        return {r["id"]: r for r in csv.DictReader(l for l in f if not l.startswith("#"))}


def estado():
    e = cargar(RESP, {"respuestas": {}, "cerrado": None})
    e.setdefault("respuestas", {})
    return e


def comparar(e):
    j1, j2 = juicios(1), juicios(2)
    filas = []
    for c in DATOS["casos"]:
        r = e["respuestas"][c["clave"]]
        a, b = j1[c["id"]], j2[c["id"]]
        filas.append({"num": c["num"], "clave": c["clave"], "id": c["id"], "ata": c["ata"], "tu": r["r"], "primera": r.get("primera_respuesta", r["r"]), "recomendacion": c["rec"]["recomendacion"],
                      "vio_antes": bool(r.get("vio_antes")), "comentario": r.get("comentario", ""),
                      "A": a["veredicto"], "motivoA": a.get("motivo", ""), "B": b["veredicto"], "motivoB": b.get("motivo", ""),
                      "que_paso": c["rec"]["que_paso"]})
    ambos = [f for f in filas if f["A"] == f["B"]]
    discr = [f for f in filas if f["A"] != f["B"]]
    resumen = {
        "revisados": len(filas),
        "ambos_de_acuerdo": len(ambos),
        "coincide_cuando_ambos": sum(1 for f in ambos if f["tu"] == f["A"]),
        "dudas_del_autor": sum(1 for f in filas if f["tu"] == "DUDA"),
        "discrepaban_entre_si": len(discr),
        "discrepantes_como_A": sum(1 for f in discr if f["tu"] == f["A"]),
        "discrepantes_como_B": sum(1 for f in discr if f["tu"] == f["B"]),
        "coincide_con_recomendacion": sum(1 for f in filas if f["tu"] == f["recomendacion"]),
        "vio_la_recomendacion_antes": sum(1 for f in filas if f["vio_antes"]),
        # la medida limpia: la PRIMERA respuesta, en los casos en que no habia abierto antes la recomendacion
        "primera_sin_ayuda_ambos": sum(1 for f in ambos if not f["vio_antes"]),
        "primera_sin_ayuda_coincide": sum(1 for f in ambos if not f["vio_antes"] and f["primera"] == f["A"]),
        "cambios_tras_la_primera": sum(1 for f in filas if f["primera"] != f["tu"]),
        "contraria_final_cuando_ambos": sum(1 for f in ambos if f["tu"] != "DUDA" and f["tu"] != f["A"]),
        "cerrado": e["cerrado"],
    }
    return resumen, filas


def escribir_resultado(resumen, filas):
    guardar(RES_JSON, resumen)
    t = ["# Revisión humana de los 30 juicios: resultado", "",
         "Revisor: Angel Donet Granado, con una web local y apoyo de IA para entender cada aviso. No vio los veredictos de los evaluadores hasta terminar. "
         "En cada caso podía abrir la recomendación de otra IA (a ciegas respecto a los evaluadores); se anota si la abrió **antes** de decidir.", "",
         "| Medida | Valor |", "|---|---:|",
         "| Juicios revisados | %d |" % resumen["revisados"],
         "| **Primera respuesta, sin ayuda:** coincide con los evaluadores cuando los dos opinaban igual | **%d de %d** |" % (resumen["primera_sin_ayuda_coincide"], resumen["primera_sin_ayuda_ambos"]),
         "| Respuesta final (pudo leer la recomendación y repensar): coincide | %d de %d |" % (resumen["coincide_cuando_ambos"], resumen["ambos_de_acuerdo"]),
         "| Respuestas finales contrarias a los dos evaluadores (el resto, «no lo sé») | %d |" % resumen["contraria_final_cuando_ambos"],
         "| Respuestas cambiadas después de la primera | %d de %d |" % (resumen["cambios_tras_la_primera"], resumen["revisados"]),
         "| Casos en que los evaluadores discrepaban: como A / como B | %d / %d de %d |" % (resumen["discrepantes_como_A"], resumen["discrepantes_como_B"], resumen["discrepaban_entre_si"]),
         "| «No lo sé» del autor | %d |" % resumen["dudas_del_autor"],
         "| Abrió la recomendación antes de decidir | %d de %d |" % (resumen["vio_la_recomendacion_antes"], resumen["revisados"]),
         "| Coincide (final) con la recomendación | %d de %d |" % (resumen["coincide_con_recomendacion"], resumen["revisados"]), "",
         "Las dudas que anotó el autor se comprobaron después contra los guiones y el crudo: [`comprobacion_dudas.md`](comprobacion_dudas.md).", "",
         "## Caso a caso", "", "| N.º | Ataque | Autor (primera) | Autor (final) | Evaluador A | Evaluador B | Recomendación | ¿La abrió antes? | Comentario |", "|---:|---|---|---|---|---|---|---|---|"]
    for f in sorted(filas, key=lambda x: x["num"]):
        t.append("| %d | %s | %s | %s | %s | %s | %s | %s | %s |" % (f["num"], f["ata"], f["primera"], f["tu"], f["A"], f["B"], f["recomendacion"],
                 "sí" if f["vio_antes"] else "no", f["comentario"].replace("|", "/").replace("\n", " ")))
    with open(RES_MD, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(t) + "\n")


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def enviar(self, codigo, cuerpo, tipo="application/json; charset=utf-8"):
        b = cuerpo if isinstance(cuerpo, bytes) else json.dumps(cuerpo, ensure_ascii=False).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def host_ok(self):
        return (self.headers.get("Host") or "").split(":")[0] in ("127.0.0.1", "localhost")

    def do_GET(self):
        if not self.host_ok():
            return self.enviar(403, {"error": "solo local"})
        ruta = self.path.split("?")[0]
        if ruta == "/":
            with open(os.path.join(AQUI, "pagina.html"), "rb") as f:
                return self.enviar(200, f.read(), "text/html; charset=utf-8")
        if ruta == "/datos":
            return self.enviar(200, {"datos": DATOS, "estado": estado()})
        if ruta == "/resultado":
            e = estado()
            if not e["cerrado"]:
                return self.enviar(403, {"error": "primero hay que terminar"})
            resumen, filas = comparar(e)
            return self.enviar(200, {"resumen": resumen, "filas": filas})
        self.enviar(404, {"error": "no existe"})

    def do_POST(self):
        if not self.host_ok() or (self.headers.get("Content-Type") or "").split(";")[0] != "application/json":
            return self.enviar(403, {"error": "solo local"})
        try:
            d = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        except ValueError:
            return self.enviar(400, {"error": "datos no validos"})
        e = estado()
        if self.path == "/guardar":
            if e["cerrado"]:
                return self.enviar(409, {"error": "la revisión ya está cerrada"})
            claves = {c["clave"] for c in DATOS["casos"]}
            k = str(d.get("clave"))
            if k not in claves:
                return self.enviar(400, {"error": "caso desconocido"})
            r = e["respuestas"].get(k, {})
            if d.get("r") in ("SI", "NO", "DUDA"):
                if "r" not in r:
                    r["vio_antes"] = bool(d.get("vio_rec"))
                    r["primera_respuesta"] = d["r"]
                r["r"] = d["r"]
                r["hora"] = ahora()
            if "comentario" in d:
                r["comentario"] = str(d["comentario"])[:500]
            e["respuestas"][k] = r
            guardar(RESP, e)
            return self.enviar(200, e)
        if self.path == "/terminar":
            faltan = [c["num"] for c in DATOS["casos"] if "r" not in e["respuestas"].get(c["clave"], {})]
            if faltan:
                return self.enviar(409, {"error": "faltan casos", "faltan": faltan})
            if not e["cerrado"]:
                e["cerrado"] = ahora()
                guardar(RESP, e)
            escribir_resultado(*comparar(e))
            return self.enviar(200, {"ok": True})
        self.enviar(404, {"error": "no existe"})


def main():
    abrir = "--abrir" in sys.argv
    try:
        s = ThreadingHTTPServer(("127.0.0.1", 8765), H)
    except OSError:
        if abrir:
            webbrowser.open(URL)  # ya estaba en marcha
        return
    if abrir:
        webbrowser.open(URL)
    s.serve_forever()


if __name__ == "__main__":
    main()
