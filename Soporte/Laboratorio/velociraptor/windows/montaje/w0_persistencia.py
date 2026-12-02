# -*- coding: utf-8 -*-
import json
import sys
import time

sys.path.insert(0, r"D:\TFG\HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE\_artefactos\scripts")
import orquestar_ataques_linux as L
import orquestar_ataques_windows as W
import orquestar_velociraptor_linux as VR
import vr_windows_comun as V

W.SNAP = "lab-listo-vr-windows"
cid = "C.e606222c2d842462"
t_ini = time.time()
W.vm_reset()
print("ssh:", L.esperar_ssh(L.IP_W, 360), "tras %.0f s" % (time.time() - t_ini))
visto = None
for i in range(60):
    rc, o, e = VR.vr_query("SELECT last_seen_at FROM clients(client_id='%s')" % cid)
    try:
        ls = json.loads(o)[0]["last_seen_at"] / 1e6
    except Exception:
        ls = 0
    if ls > t_ini + 5:           # conexion POSTERIOR al arranque
        visto = ls
        break
    time.sleep(10)
print("cliente reconectado por si solo:", visto is not None, "| %.0f s tras arrancar" % ((visto or 0) - t_ini) if visto else "")
time.sleep(30)
try:
    V.misma_maquina(r"D:\TFG-VMs\vr-windows\w0_persistencia_mm")
    print("MISMA MAQUINA tras revertir: OK")
except Exception as ex:
    print("FALLO:", ex)
