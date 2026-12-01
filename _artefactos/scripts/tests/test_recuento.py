# -*- coding: utf-8 -*-
"""Pruebas del bloque `recuento-wazuh` con datos sinteticos (no usan el crudo del laboratorio)."""
import gzip
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import recuento_contar as C  # noqa: E402
import recuento_procedencia as P  # noqa: E402
import recuento_regla as R  # noqa: E402


def alerta(**kw):
    a = {"tipo": "otro", "origen": "SIN_PROCESO", "hora": None, "rutas": [], "objeto": "", "texto_guion": False,
         "rule_id": "1", "programas": set()}
    a.update(kw)
    return a


@pytest.mark.parametrize("origen", ["SSH", "LANZADOR", "ARRANQUE"])
def test_r1_preparacion_lanzador_y_arranque_nunca_pasan(origen):
    for so in ("linux", "windows"):
        assert R.grupo_inicial(so, alerta(origen=origen, tipo="programa"), 100.0, 200.0) == "R1_origen"


def test_r2_suceso_sin_proceso_fuera_de_la_ejecucion():
    assert R.grupo_inicial("linux", alerta(hora=99.0), 100.5, 200.0) == "R2_hora"
    assert R.grupo_inicial("linux", alerta(hora=100.0), 100.5, 200.0) == "R5"  # mismo segundo
    assert R.grupo_inicial("linux", alerta(hora=201.0), 100.5, 200.0) == "R2_hora"
    assert R.grupo_inicial("linux", alerta(hora=None), 100.5, 200.0) == "R5"
    # lo que viene del arbol del guion no se corta por hora
    assert R.grupo_inicial("linux", alerta(origen="ARBOL", hora=99.0), 100.5, 200.0) == "R5"


@pytest.mark.parametrize("so,ruta", [("linux", "/home/angel/lab-attack/ATA001/x"), ("linux", "/home/angel/lab-legit/y"),
                                     ("windows", "C:\\lab-attack\\ATA070\\z.txt"), ("windows", "c:\\\\lab-attack\\\\a")])
def test_r4_ficheros_del_laboratorio_en_los_dos_sistemas(so, ruta):
    assert R.grupo_inicial(so, alerta(tipo="fichero", origen="ARBOL", rutas=[ruta]), 0.0, 9.0) == "R4_fichero_lab"


def test_r4_no_aplica_si_alguna_ruta_es_del_sistema():
    a = alerta(tipo="fichero", origen="ARBOL", rutas=["/home/angel/lab-attack/ATA001/x", "/etc/passwd"])
    assert R.grupo_inicial("linux", a, 0.0, 9.0) == "R5"


@pytest.mark.parametrize("so,shell", [("linux", "dash"), ("linux", "bash"), ("windows", "powershell.exe"),
                                      ("windows", "cmd.exe")])
def test_r3_los_interpretes_nunca_cuentan(so, shell):
    a = alerta(tipo="programa", origen="ARBOL", programas={shell})
    assert R.programa_en_lista(so, a, {shell}) is None


def test_r3_solo_programas_del_arbol_y_de_la_lista():
    a = alerta(tipo="programa", origen="ARBOL", programas={"curl"})
    assert R.programa_en_lista("linux", a, {"curl"}) == "curl"
    assert R.programa_en_lista("linux", a, {"openssl"}) is None
    assert R.programa_en_lista("linux", dict(a, origen="SISTEMA"), {"curl"}) is None


def test_fondo_exige_tres_casos_de_la_misma_plataforma():
    def v(so, tag, obj):
        return {"plataforma": so, "tag": tag, "alertas": [dict(alerta(objeto=obj), grupo="R5")]}
    vs = [v("linux", "ATA001_iter1", "/x/ATA001"), v("linux", "ATA001_iter2", "/x/ATA001"),
          v("linux", "ATA002_iter1", "/x/ATA002"), v("windows", "ATA056_iter1", "/x/ATA056")]
    R.aplicar_fondo(vs)
    assert [x["alertas"][0]["grupo"] for x in vs] == ["R5_candidato"] * 4  # 2 casos en linux, 1 en windows
    vs = [v("linux", "ATA%03d_iter1" % i, "/x/ATA%03d" % i) for i in (1, 2, 3)]
    R.aplicar_fondo(vs)
    assert {x["alertas"][0]["grupo"] for x in vs} == {"R5_fondo"}


@pytest.mark.parametrize("a,b", [
    (r"HKLM\System\Services\AarSvc_74a52 Type", r"HKLM\System\Services\AarSvc_5c24c Type"),
    ("/run/systemd/sessions/.#1278f85b9232028309 /run/systemd/sessions/12",
     "/run/systemd/sessions/.#120985d2ca05f76e2b /run/systemd/sessions/7"),
    (r"C:\Users\angel\AppData\Local\Temp\0lfbmfpl\0lfbmfpl.dll", r"C:\Users\angel\AppData\Local\Temp\1oolw5wg\1oolw5wg.dll"),
])
def test_las_partes_aleatorias_no_distinguen_objetos(a, b):
    assert P.normalizar_objeto(a) == P.normalizar_objeto(b)


@pytest.mark.parametrize("a,b", [("/etc/passwd", "/etc/shadow"),
                                 (r"HKLM\System\Services\ToyService Start", r"HKLM\System\Services\BITS Start")])
def test_objetos_distintos_siguen_siendo_distintos(a, b):
    assert P.normalizar_objeto(a) != P.normalizar_objeto(b)


def _gz(tmp_path, lineas):
    ruta = str(tmp_path / "x.jsonl.gz")
    with gzip.open(ruta, "wb") as fh:
        fh.write(b"\n".join(lineas) + b"\n")
    return ruta


def test_linea_cortada_solo_se_tolera_si_es_la_ultima_y_posterior(tmp_path):
    buena = json.dumps({"timestamp": "2026-11-20T10:00:00.000+0000"}).encode()
    cortada = b'{"timestamp":"2026-11-20T10:05:00.000+0000","rule":{"lev'
    fin = P.epoch("2026-11-20T10:01:00")
    anotadas = []
    assert len(list(P.leer_jsonl([_gz(tmp_path, [buena, cortada])], fin, anotadas))) == 1
    assert len(anotadas) == 1
    with pytest.raises(P.CrudoIlegible):  # en medio del fichero
        list(P.leer_jsonl([_gz(tmp_path, [cortada, buena])], fin, []))
    with pytest.raises(P.CrudoIlegible):  # dentro de la ventana
        list(P.leer_jsonl([_gz(tmp_path, [buena, cortada])], P.epoch("2026-11-20T11:00:00"), []))


def fila(**kw):
    f = {"plataforma": "linux", "grupo": "PROGRAMA", "origen": "ARBOL", "programas": ["curl"], "guion": "g",
         "texto_guion": False, "candidato": "C1"}
    f.update(kw)
    return f


LISTAS = {"principal": {"g": {"curl"}}, "alta": {"g": {"curl", "date"}}, "originales": {"g": {"/nada", "cu*"}}}


@pytest.mark.parametrize("v1,v2,principal,alta", [("SI", "SI", True, True), ("SI", "NO", False, True),
                                                  ("DUDA", "NO", False, True), ("NO", "NO", False, False),
                                                  ("SI", "DUDA", False, True)])
def test_principal_exige_los_dos_y_alta_basta_uno(v1, v2, principal, alta):
    j = ({"C1": v1}, {"C1": v2})
    f = fila(grupo="R5_candidato")
    assert C.decidir(f, "principal", LISTAS, j)[0] is principal
    assert C.decidir(f, "alta", LISTAS, j)[0] is alta


def test_programas_en_principal_alta_e_interpretes():
    j = ({}, {})
    assert C.decidir(fila(), "principal", LISTAS, j)[0]
    assert not C.decidir(fila(programas=["date"]), "principal", LISTAS, j)[0]
    assert C.decidir(fila(programas=["date"]), "alta", LISTAS, j)[0]
    assert not C.decidir(fila(programas=["dash", "sh"]), "principal", LISTAS, j)[0]
    assert C.decidir(fila(programas=["dash", "sh"]), "con-interpretes", LISTAS, j)[0]
    assert not C.decidir(fila(origen="SISTEMA"), "alta", LISTAS, j)[0]


@pytest.mark.parametrize("grupo", ["R1_origen", "R2_hora", "R5_fondo"])
def test_lo_descartado_no_cuenta_en_ninguna_variante(grupo):
    for v in C.VARIANTES:
        assert not C.decidir(fila(grupo=grupo), v, LISTAS, ({}, {}))[0]


def test_fichero_del_laboratorio_solo_en_su_variante():
    for v in C.VARIANTES:
        assert C.decidir(fila(grupo="R4_fichero_lab"), v, LISTAS, ({}, {}))[0] is (v == "con-ficheros-lab")


def test_doble_iteracion():
    a = [{"rule_id": "1"}] * 10
    assert C.doble_iteracion(a, [{"rule_id": "1"}] * 12) == "iguales"
    assert C.doble_iteracion(a, [{"rule_id": "1"}] * 13) == "review"
    assert C.doble_iteracion(a, [{"rule_id": "2"}] * 10) == "review"
    assert C.doble_iteracion([], []) == "iguales"


def test_una_lista_sin_respuesta_para_un_guion_falla(tmp_path):
    p = tmp_path / "l.csv"
    p.write_text("guion,programa,linea,motivo\na,NINGUNO,1,x\n", encoding="utf-8")
    assert C.leer_lista(str(p), {"a"}) == {"a": set()}
    with pytest.raises(ValueError):
        C.leer_lista(str(p), {"a", "b"})


def test_juicios_incompletos_o_invalidos_fallan(tmp_path):
    p = tmp_path / "j.csv"
    p.write_text("id,veredicto,linea,motivo\nC1,SI,1,x\n", encoding="utf-8")
    assert C.leer_juicios(str(p), {"C1"}) == {"C1": "SI"}
    with pytest.raises(ValueError):
        C.leer_juicios(str(p), {"C1", "C2"})
    p.write_text("id,veredicto,linea,motivo\nC1,QUIZA,1,x\n", encoding="utf-8")
    with pytest.raises(ValueError):
        C.leer_juicios(str(p), {"C1"})


# ---- regresiones de los tres fallos corregidos tras el primer recuento ----
def test_la_carpeta_de_trabajo_se_lee_de_la_linea_original_si_falta():
    linea = 'type=SYSCALL msg=audit(1.5:2): x type=CWD msg=audit(1.5:2): cwd="/home/angel/lab-attack/ATA024" type=PATH'
    assert P._audit_cwd({}, linea) == "/home/angel/lab-attack/ATA024"
    assert P._audit_cwd({"cwd": "/otra"}, linea) == "/otra"
    assert P._audit_cwd({}, "sin carpeta") == ""


def test_temporales_de_compilacion_con_y_sin_cifras_son_el_mismo_objeto():
    base = r"C:\Users\angel\AppData\Local\Temp\{0}\{0}.dll"
    assert P.normalizar_objeto(base.format("grwuklfr")) == P.normalizar_objeto(base.format("4gsq4w1r"))


def test_un_grupo_no_junta_causas_distintas_ni_momentos_separados():
    import recuento_extraer as E
    comun = dict(grupo="R5_candidato", origen="ARBOL", objeto="/etc/passwd", seg=1.0)
    a = alerta(**dict(comun, orden="useradd"))
    b = alerta(**dict(comun, orden="userdel"))
    c = alerta(**dict(comun, orden="useradd", seg=60.0))
    d = alerta(**dict(comun, orden="useradd", seg=2.0))
    E.marcar_momentos([a, b, c, d])
    ids = [E.id_candidato("linux", "g", x) for x in (a, b, c, d)]
    assert ids[0] != ids[1], "causas distintas"
    assert ids[0] != ids[2], "momentos separados"
    assert ids[0] == ids[3], "misma causa y mismo momento"


def test_dos_compilaciones_o_dos_sucesos_distintos_no_comparten_juicio():
    import recuento_extraer as E
    base = dict(grupo="R5_candidato", origen="ARBOL", seg=1.0)
    c1 = alerta(**dict(base, objeto=r"C:\Temp\aaaaaaaa\aaaaaaaa.dll", orden=r"csc @c:\temp\aaaaaaaa\aaaaaaaa.cmdline"))
    c2 = alerta(**dict(base, seg=2.0, objeto=r"C:\Temp\bbbbbbbb\bbbbbbbb.dll",
                       orden=r"csc @c:\temp\bbbbbbbb\bbbbbbbb.cmdline"))
    e1 = alerta(**dict(base, origen="SIN_PROCESO", orden="", objeto="Security/4720 targetUserName=x"))
    e2 = alerta(**dict(base, origen="SIN_PROCESO", orden="", objeto="Security/4722 targetUserName=x"))
    E.marcar_momentos([c1, c2, e1, e2])
    ids = [E.id_candidato("windows", "g", x) for x in (c1, c2, e1, e2)]
    assert len(set(ids)) == 4
