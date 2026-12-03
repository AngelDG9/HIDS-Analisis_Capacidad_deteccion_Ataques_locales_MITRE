# -*- coding: utf-8 -*-
"""Pruebas sin maquinas de la ventana de actividad normal de Velociraptor en Windows: validez (V1-V10) y resultado por accion."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import resultado_acciones_windows as R                 # noqa: E402
import verificar_validez_ventana_vr_windows as VV      # noqa: E402


def test_hueco_maximo_cuenta_los_bordes():
    g, p, u = VV.hueco_maximo([100, 400, 500], 0, 1000)
    assert g == 500 and p == 100 and u == 500
    g, p, u = VV.hueco_maximo([], 0, 1000)
    assert g == 1000 and p is None


def test_hueco_maximo_ignora_fuera_de_ventana():
    g, _, _ = VV.hueco_maximo([-50, 300, 1200], 0, 1000)
    assert g == 700


def test_acciones_por_dia_y_fuera_de_bloque():
    filas = [{"createdutc": "2026-12-07 08:00:01"}, {"createdutc": "2026-12-07 17:49:00"},
             {"createdutc": "2026-12-08 03:00:00"}, {"createdutc": "2026-12-10 08:00:00"}]
    t0 = VV.iso("2026-12-07T00:00:00Z").timestamp()
    t1 = VV.iso("2026-12-10T00:00:00Z").timestamp()
    assert VV.acciones_por_dia(filas, t0, t1) == {"2026-12-07": 2, "2026-12-08": 1}
    assert VV.fuera_de_bloque(filas, t0, t1) == ["2026-12-08 03:00:00"]


def test_veredicto():
    assert VV.veredicto({"V1": ("PASS", ""), "V2": ("NA", "")}) == "VALIDA"
    assert VV.veredicto({"V3": ("FAIL", ""), "V9": ("FAIL", "")}) == "VALIDA CON INCIDENCIA"
    assert VV.veredicto({"V3": ("FAIL", ""), "V4": ("FAIL", "")}) == "INVALIDA"


def test_norm_deshace_el_escape_de_ghosts():
    assert R.norm('"cmd" /c echo %%DATE%%') == "cmd /c echo %date%"


def test_clave_es_lo_que_va_tras_el_cd():
    assert R.clave("cd /d C:\\Users\\angel && dir C:\\Users") == "dir c:\\users"


def _acc(cmd, t=1000.0, res=""):
    return {"t": t, "command": cmd, "result": res}


def test_clasificar_proceso_visto_y_no_visto():
    procs = [(1010.0, R.norm('"cmd" /c cd /d C:\\x && type C:\\x\\a.txt'))]
    assert R.clasificar(_acc("cd /d C:\\x && type C:\\x\\a.txt"), procs, [])["resultado"] == "ok_comprobada"
    assert R.clasificar(_acc("cd /d C:\\x && type C:\\x\\b.txt"), procs, [])["resultado"] == "no_visto"
    lejos = [(1500.0, procs[0][1])]
    assert R.clasificar(_acc("cd /d C:\\x && type C:\\x\\a.txt"), lejos, [])["resultado"] == "no_visto"


def test_clasificar_web_y_error_programado():
    cmd = "cd /d C:\\d && curl.exe -sS http://intranet.local:8080/ -o x"
    procs = [(1000.0, R.norm('"cmd" /c ' + cmd))]
    assert R.clasificar(_acc(cmd), procs, [(1001.0, "8080", "200")])["resultado"] == "ok_comprobada"
    assert R.clasificar(_acc(cmd, res="201"), procs, [])["resultado"] == "ok_comprobada"      # WebDAV: el codigo lo guarda GHOSTS
    assert R.clasificar(_acc(cmd), procs, [(1001.0, "8080", "404")])["resultado"] == "ok_sin_prueba"
    assert R.clasificar(_acc(cmd), procs, [(1001.0, "9092", "rx")])["resultado"] == "ok_sin_prueba"   # otro servicio no vale
    err = "cd /d C:\\d && dir C:\\nada >nul 2>&1 & if errorlevel 1 (>> C:\\d\\errores.log echo x)"
    procs2 = [(1000.0, R.norm('"cmd" /c ' + err))]
    assert R.clasificar(_acc(err), procs2, [])["resultado"] == "error_programado"


def test_linux_decodifica_execve_de_auditd():
    import resultado_acciones_linux as RL
    orden = "cd /home/angel && ls -la"
    hexa = orden.encode().hex().upper()
    linea = 'type=EXECVE msg=audit(1795713419.999:163662): argc=3 a0="bash" a1="-c" a2=%s' % hexa
    assert RL.execves_de_texto(linea) == [(1795713419.999, orden)]
    partida = 'type=EXECVE msg=audit(10.5:1): argc=3 a0="bash" a1="-c" a2_len=46 a2[0]=%s a2[1]=%s' % (hexa[:20], hexa[20:])
    assert RL.execves_de_texto(partida) == [(10.5, orden)]
    wazuh = '"full_log":"type=EXECVE msg=audit(11.0:2): argc=3 a0=\\"bash\\" a1=\\"-c\\" a2=\\"date\\""'
    assert RL.execves_de_texto(wazuh) == [(11.0, "date")]
