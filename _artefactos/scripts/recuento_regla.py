#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recuento_regla.py - regla de `pertenencia causal` v1, la MISMA para Linux y Windows.

Bloque `recuento-wazuh`. Aplica los pasos R1-R5 del plan a los registros de `recuento_procedencia.py`.
Fase 1 (este modulo, sin listas ni juicios): decide el GRUPO de cada alerta.
  R1_origen          preparacion/conexion, lanzador, arranque del guion
  R2_hora            suceso sin proceso del guion, fuera de [arranque del guion, fin de ventana]
  PROGRAMA           alerta de ejecucion de un programa (R3: la deciden las listas)
  R4_fichero_lab     aviso de fichero en una carpeta creada para el experimento
  R5_candidato/fondo resto: fondo si (regla, objeto) aparece en >= 3 casos de la plataforma
"""

from __future__ import annotations

import collections
import math
import re

import recuento_procedencia as P

UMBRAL_FONDO = 3
CARPETAS_LAB = {"linux": ("/home/angel/lab-",), "windows": ("c:\\lab-",)}
ORIGEN_EXCLUIDO = ("SSH", "LANZADOR", "ARRANQUE")
ORIGEN_ATAQUE = ("GUION", "ARBOL", "DELEGADO")


def es_ruta_lab(plataforma, ruta):
    r = (ruta or "").lower() if plataforma == "windows" else (ruta or "")
    if plataforma == "windows":
        r = re.sub(r"\\{2,}", r"\\", r)
    return r.startswith(CARPETAS_LAB[plataforma])


def grupo_inicial(plataforma, a, inicio, fin):
    """R1, R2, separacion de programas y R4. Devuelve el grupo; 'R5' = pasa a fondo/candidato."""
    if a["origen"] in ORIGEN_EXCLUIDO:
        return "R1_origen"
    if a["origen"] not in ORIGEN_ATAQUE and a["hora"] is not None:
        # resolucion de un segundo: lo ocurrido en el mismo segundo del arranque se mantiene
        if math.floor(a["hora"]) < math.floor(inicio) or a["hora"] > fin:
            return "R2_hora"
    if a["tipo"] == "programa":
        return "PROGRAMA"
    if a["tipo"] == "fichero" and a["rutas"] and all(es_ruta_lab(plataforma, r) for r in a["rutas"]):
        return "R4_fichero_lab"
    return "R5"


def clave_fondo(a):
    obj = a["objeto"]
    if a["texto_guion"]:
        obj = obj.split(" ", 1)[0]
    return (a["rule_id"], P.normalizar_objeto(obj))


def aplicar_fondo(ventanas, umbral=UMBRAL_FONDO):
    """`ventanas`: lista de dicts {tag, plataforma, alertas:[...]} con `grupo` ya puesto. Marca R5_*."""
    casos = collections.defaultdict(set)
    for v in ventanas:
        for a in v["alertas"]:
            if a["grupo"] == "R5":
                casos[(v["plataforma"],) + clave_fondo(a)].add(v["tag"].split("_")[0])
    for v in ventanas:
        for a in v["alertas"]:
            if a["grupo"] == "R5":
                n = len(casos[(v["plataforma"],) + clave_fondo(a)])
                a["grupo"] = "R5_fondo" if n >= umbral else "R5_candidato"
                a["casos_con_mismo_objeto"] = n
    return casos


def es_interprete(plataforma, nombres):
    return any(n in P.SHELLS[plataforma] for n in nombres)


def programa_en_lista(plataforma, a, lista):
    """R3. El interprete manda sobre el nombre de invocacion (p. ej. `sh` que es `dash`)."""
    if a["origen"] not in ("ARBOL", "DELEGADO"):
        return None
    if es_interprete(plataforma, a["programas"]):
        return None
    for n in sorted(a["programas"]):
        if n in lista:
            return n
    return None
