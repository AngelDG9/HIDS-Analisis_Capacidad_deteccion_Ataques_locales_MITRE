# -*- coding: utf-8 -*-
"""Pruebas de vr_windows_comun.py (funciones puras: horas ETW, recorte, marcas, misma maquina)."""
import datetime as dt
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import vr_windows_comun as V  # noqa: E402

U = dt.timezone.utc


def test_hora_createtime_con_marcas_invisibles():
    row = {"EventData": {"CreateTime": "‎2026‎-‎12‎-‎02T09:43:55.661910200Z"}, "_ts": 1}
    h, origen = V.hora_evento_windows(row)
    assert origen == "evento" and h == dt.datetime(2026, 12, 2, 9, 43, 55, 661910, tzinfo=U)


def test_hora_de_cada_sensor():
    assert V.hora_evento_windows({"_System": {"TimeStamp": "2026-12-02T09:43:24.9065752Z"}, "_ts": 1})[1] == "evento"
    assert V.hora_evento_windows({"EventTime": "2026-12-02T09:43:32.163588Z"})[1] == "evento"
    assert V.hora_evento_windows({"Timestamp": "2026-12-02T09:43:22Z"})[1] == "evento"


def test_sin_hora_de_evento_cae_a_recepcion_o_nada():
    h, o = V.hora_evento_windows({"_ts": 1796204637})
    assert o == "recepcion" and h.year == 2026
    assert V.hora_evento_windows({}) == (None, "ninguna")


def test_recorte_cuenta_lo_que_no_tiene_hora():
    f = lambda d: (b"{}", d)
    filas = [f({"Timestamp": "2026-12-02T09:00:00Z"}), f({"Timestamp": "2026-12-02T09:10:00Z"}), f({}), f({"_ts": 1796204637})]
    dentro, sin, recep = V.recortar_windows(filas, dt.datetime(2026, 12, 2, 8, 59, tzinfo=U), dt.datetime(2026, 12, 2, 9, 5, tzinfo=U))
    assert len(dentro) == 2 and sin == 1 and recep == 1      # la de hora de evento dentro + la que solo tiene hora de recepcion (se conserva)


def test_marcas_en_evtx_utf16():
    b = b"xx" + "TFGMARKINIabc".encode("utf-16-le") + b"yy" + "TFGMARKFINabc".encode("utf-16-le") * 2
    assert V.marcas_en_evtx(b, ["TFGMARKINIabc", "TFGMARKFINabc", "NOESTA"]) == {"TFGMARKINIabc": 1, "TFGMARKFINabc": 2, "NOESTA": 0}


def _texto(**cambios):
    base = {"auditpol": "POLITICA A", "sysmon": "Sysmon64 Running", "sysmon_config": "Config hash: SHA256=" + V.SYSMON_HASH,
            "internet": "False", "cliente_vr": "Velociraptor Running Automatic\n0.77.3.0",
            "sin_wazuh": "servicios=0 procesos=0 carpeta=False"}
    base.update(cambios)
    return "\n\n".join("## %s\n%s" % (k, v) for k, v in base.items()) + "\n"


def test_misma_maquina_ok_y_cada_fallo():
    ref = _texto()
    assert V.evaluar_misma_maquina(_texto(), ref) == []
    assert any("auditoria" in f for f in V.evaluar_misma_maquina(_texto(auditpol="OTRA"), ref))
    assert any("Sysmon" in f for f in V.evaluar_misma_maquina(_texto(sysmon_config="Config hash: SHA256=0000"), ref))
    assert any("internet" in f for f in V.evaluar_misma_maquina(_texto(internet="True"), ref))
    assert any("Wazuh" in f for f in V.evaluar_misma_maquina(_texto(sin_wazuh="servicios=1 procesos=0 carpeta=False"), ref))
    assert any("no estan en marcha" in f for f in V.evaluar_misma_maquina(_texto(cliente_vr="Velociraptor Stopped"), ref))


def test_puerto_y_vista_por_sensor():
    m = "TFGMARKINIATA070iter11796206736"
    assert V.epoch_de_marca(m) == 1796206736
    # procesos/ficheros/registro: filas con hora de evento a partir de la marca (FIN: las ultimas; INICIO: ventana de 150 s)
    fila = lambda ts: ('{"EventType":"ProcessStart","_System":{"TimeStamp":"%s"}}\n' % ts).encode()   # inicio de proceso: se lee siempre
    tarde, pronto, lejos = fila("2026-12-02T10:19:00Z"), fila("2026-12-02T10:10:00Z"), fila("2026-12-02T10:30:00Z")
    assert V.vista_en_sensor(pronto + tarde, "Windows.ETW.KernelFile", m)                      # FIN: ultima fila >= marca
    assert not V.vista_en_sensor(pronto, "Windows.ETW.KernelFile", m)
    assert V.vista_en_sensor(tarde, "Windows.ETW.KernelProcess", m, ventana_s=150)              # INICIO: dentro de la ventana
    assert not V.vista_en_sensor(lejos, "Windows.ETW.KernelProcess", m, ventana_s=150)          # demasiado tarde: no prueba nada
    assert not V.vista_en_sensor(b"nada", "Windows.ETW.KernelFile", m)
    assert V.vista_en_sensor(b'"Query":"tfgmarkiniata070iter11796206736.tfg.invalid"', "Windows.ETW.DNS", m)
    # red: conexion al 9090 DESPUES de crear la marca (epoch 1796206736 = 2026-12-02T10:18:56Z)
    despues = b'{"EventType":"ConnectionAttempted","_System":{"TimeStamp":"2026-12-02T10:19:30.5Z"},"EventData":{"dport":"9090"}}\n'
    antes = b'{"EventType":"ConnectionAttempted","_System":{"TimeStamp":"2026-12-02T10:10:00.5Z"},"EventData":{"dport":"9090"}}\n'
    otro = b'{"EventType":"ConnectionAttempted","_System":{"TimeStamp":"2026-12-02T10:19:30.5Z"},"EventData":{"dport":"8000"}}\n'
    assert V.vista_en_sensor(antes + despues, "Windows.ETW.KernelNetwork", m)
    assert not V.vista_en_sensor(antes, "Windows.ETW.KernelNetwork", m)
    assert not V.vista_en_sensor(otro, "Windows.ETW.KernelNetwork", m)


def test_script_de_marca_tiene_los_cuatro_rastros():
    assert "echo $m" in V.PS_MARCA and "Resolve-DnsName" in V.PS_MARCA and "TcpClient" in V.PS_MARCA
    assert V.PS_MARCA.count("\r\n") == 5


def test_recorte_por_bytes_solo_lee_el_trozo(tmp_path, monkeypatch):
    srv = str(tmp_path)
    hoy = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    d = tmp_path / "datastore" / "clients" / V.CLIENTE_W / "monitoring" / "Windows.ETW.KernelFile"
    d.mkdir(parents=True)
    fila = lambda ts: '{"EventType":"FileOpen","_System":{"TimeStamp":"%s"}}\n' % ts
    antes = fila("2026-12-02T09:00:00Z")                         # anterior a la marca de INICIO: no se lee
    dentro = fila("2026-12-02T10:00:10Z") + fila("2026-12-02T10:00:20Z")
    fuera_t = fila("2026-12-02T12:00:00Z")                       # dentro del trozo pero fuera de [t0, t1]
    despues = fila("2026-12-02T10:00:30Z")                       # posterior a la marca FIN: no se lee
    (d / (hoy + ".json")).write_text(antes + dentro + fuera_t + despues, encoding="utf-8")
    desde, hasta = len(antes.encode()), len((antes + dentro + fuera_t).encode())
    lineas, sin, rec, leidos = V.recortar_trozo_windows(srv, "Windows.ETW.KernelFile", desde, hasta,
                                                        dt.datetime(2026, 12, 2, 10, 0, 0, tzinfo=U), dt.datetime(2026, 12, 2, 10, 1, 0, tzinfo=U))
    assert len(lineas) == 2 and sin == 0 and rec == 0 and leidos == hasta - desde
