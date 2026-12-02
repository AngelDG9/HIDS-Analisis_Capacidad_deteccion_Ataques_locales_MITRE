# -*- coding: utf-8 -*-
"""W0 paso 1: vuelve la victima Windows a la foto de ataques, la enciende y espera SSH. Solo infraestructura, sin ataques."""
import sys
sys.path.insert(0, r"D:\TFG\HIDS-Analisis_Capacidad_deteccion_Ataques_locales_MITRE\_artefactos\scripts")
import orquestar_ataques_linux as L
import orquestar_ataques_windows as W

W.vm_reset()
ok = L.esperar_ssh(L.IP_W, 360)
print("ssh_windows:", ok)
rc, o, e = L.ssh(L.IP_W, "hostname && whoami", timeout=30)
print(o.strip())
