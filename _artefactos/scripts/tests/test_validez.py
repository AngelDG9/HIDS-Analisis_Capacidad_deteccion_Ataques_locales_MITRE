# -*- coding: utf-8 -*-
"""Pruebas de validez_ataques.py (control de «el ataque funcionó»)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import validez_ataques as V  # noqa: E402


def _crit(tmp_path, filas, nombre="c.csv"):
    p = tmp_path / nombre
    p.write_text("guion,tipo,patron,motivo\n" + "\n".join(filas) + "\n", encoding="utf-8")
    return V.leer_criterios(str(p))


def _ventana(tmp_path, tag, plataforma, texto):
    d = tmp_path / "Logs" / tag
    if plataforma == "linux":
        d.mkdir(parents=True)
        (d / "ejecucion.out").write_text(texto, encoding="utf-8")
    else:
        (d / "evidencias").mkdir(parents=True)
        (d / "evidencias" / "efecto_local.txt").write_text(texto, encoding="utf-8")
    return str(d)


def test_valido_y_parada_y_parcial(tmp_path):
    c = _crit(tmp_path, ["ATA001,exito,^EXFIL=OK,x", "ATA001,exito,^rc=0$,x",
                         "ATA001,parada,GUARDARRAIL,x"])
    d = _ventana(tmp_path, "ATA001_iter1", "linux", "EXFIL=OK\nrc=0\n")
    assert V.evaluar_ventana(d, "linux", [c])["estado"] == "valido"
    d = _ventana(tmp_path, "ATA001_iter2", "linux", "EXFIL=OK\nrc=1\n")
    assert V.evaluar_ventana(d, "linux", [c])["estado"] == "parcial"
    d = _ventana(tmp_path, "ATA001_iter3", "linux", "GUARDARRAIL: no\nEXFIL=OK\nrc=0\n")
    assert V.evaluar_ventana(d, "linux", [c])["estado"] == "no_ejecutado"
    d = _ventana(tmp_path, "ATA001_iter4", "linux", "nada\n")
    assert V.evaluar_ventana(d, "linux", [c])["estado"] == "no_ejecutado"


def test_efecto_esperado_es_exito_y_gana_el_mas_exigente(tmp_path):
    c1 = _crit(tmp_path, ["ATA087,exito,servicio_responde=False,x"], "a.csv")
    c2 = _crit(tmp_path, ["ATA087,exito,servicio_responde=False,x", "ATA087,exito,ok=\\d+,x"], "b.csv")
    d = _ventana(tmp_path, "ATA087_iter1", "windows", "servicio_responde=False\n")
    assert V.evaluar_ventana(d, "windows", [c1])["estado"] == "valido"
    assert V.evaluar_ventana(d, "windows", [c1, c2])["estado"] == "parcial"


def test_sin_salida_y_sin_criterio_no_son_validos(tmp_path):
    c = _crit(tmp_path, ["ATA002,exito,OK,x"])
    d = _ventana(tmp_path, "ATA002_iter1", "windows", "")
    assert V.evaluar_ventana(d, "windows", [c])["estado"] == "no_ejecutado"
    d = _ventana(tmp_path, "ATA003_iter1", "windows", "OK\n")
    assert V.evaluar_ventana(d, "windows", [c])["estado"] == "no_ejecutado"


def test_sin_comprobacion_se_declara(tmp_path):
    c = _crit(tmp_path, ["ATA004,exito,SIN_COMPROBACION,mirar receptor"])
    d = _ventana(tmp_path, "ATA004_iter1", "linux", "algo\n")
    assert V.evaluar_ventana(d, "linux", [c])["estado"] == "sin_comprobacion"


def test_nombre_de_guion_con_extension(tmp_path):
    c = _crit(tmp_path, ["ATA005_ataque.sh,exito,^OK$,x"])
    assert "ATA005" in c


def test_salida_utf16_de_powershell(tmp_path):
    c = _crit(tmp_path, ["ATA058,exito,Copied \(new\),x"])
    d = tmp_path / "Logs" / "ATA058_iter1" / "evidencias"
    d.mkdir(parents=True)
    (d / "rclone.out").write_bytes("INFO : a.csv: Copied (new)\n".encode("utf-16"))
    assert V.evaluar_ventana(str(d.parent), "windows", [c])["estado"] == "valido"


def test_parcial_declarado_sin_exito(tmp_path):
    c = _crit(tmp_path, ["ATA091,exito,^capturado=True$,x", "ATA091,parcial,^capturado=False$,x",
                         "ATA091,parada,^GUARDARRAIL,x"])
    d = _ventana(tmp_path, "ATA091_iter1", "windows", "capturado=False\n")
    assert V.evaluar_ventana(d, "windows", [c])["estado"] == "parcial"


def test_valores_partidos_de_powershell(tmp_path):
    texto = "cambiado=\r\nTrue\r\ncontiene_deface=\r\nTrue\r\nok=1\r\n"
    assert V.une_valores_partidos(texto) == "cambiado=True\r\ncontiene_deface=True\r\nok=1\r\n"
    # un evaluador escribio el patron en una linea y otro en dos: valen los dos
    c1 = _crit(tmp_path, ["ATA066,exito,^cambiado=True$,x"], "u.csv")
    c2 = _crit(tmp_path, [r'ATA066,exito,"cambiado=\r?\nTrue\r?$",x'], "d.csv")
    d = _ventana(tmp_path, "ATA066_iter1", "windows", texto)
    assert V.evaluar_ventana(d, "windows", [c1, c2])["estado"] == "valido"
