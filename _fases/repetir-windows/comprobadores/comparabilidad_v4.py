# Generado desde comparabilidad.py (mismas preguntas; datos v4).
# -*- coding: utf-8 -*-
"""Solo lee. Preguntas de comparabilidad: (1) ¿son las mismas tecnicas? (2) ¿los ataques estan hechos igual?
(3) ¿lo 'detectado' distingue un ataque de la actividad normal?"""
import csv, collections, re, io, sys, os

# ejecutar desde la raiz del repositorio


def rd(p):
    t = open(p, 'rb').read().decode('utf-8-sig', 'replace')
    return list(csv.DictReader(l for l in t.splitlines(True) if not l.startswith('#')))


D = '_fases/repetir-windows/datos/recuento'
PARADOS = set()   # v4: los 54 casos se ejecutaron (parciales declarados: ATA063, ATA091, ATA106)
T2 = {so: {r['ata_id']: r for r in rd('Hojas/T2_ataques%s_v4.csv' % s) if r['config'] == 'C1' and r['umbral'] == '0'}
      for so, s in (('linux', ''), ('windows', '_windows'))}


def tec(r):
    return r['id_tecnica'].strip()


print('== 1. ¿Son las mismas tecnicas? (identificador de tecnica o subtecnica)')
L = collections.defaultdict(list)
W = collections.defaultdict(list)
for a, r in T2['linux'].items():
    L[tec(r)].append(a)
for a, r in T2['windows'].items():
    W[tec(r)].append(a)
comunes = sorted(set(L) & set(W))
print('  Linux %d tecnicas en %d casos | Windows %d en %d | identicas en los dos: %d' % (len(L), 55, len(W), 54, len(comunes)))
print('  solo Linux:', sorted(set(L) - set(W)))
print('  solo Windows:', sorted(set(W) - set(L)))

casos = rd(D + '/casos_por_variante.csv')
res = {(c['plataforma'], c['ata_id']): c for c in casos if c['variante'] == 'principal' and c['ventana'] == 'canonica'}
print('\n== 1b. En las tecnicas comunes (caso a caso, Windows ejecutado)')
tabla = collections.Counter()
for t in comunes:
    l = any(res[('linux', a)]['N0'] == '1' for a in L[t])
    ws = [a for a in W[t] if a not in PARADOS]
    if not ws:
        tabla['Windows no ejecutado'] += 1
        continue
    w = any(res[('windows', a)]['N0'] == '1' for a in ws)
    tabla[('Linux si' if l else 'Linux no') + ' / ' + ('Windows si' if w else 'Windows no')] += 1
print(' ', dict(tabla))

print('\n== 2. ¿Estan hechos igual los ataques? (guiones que abren algun programa externo para la tecnica, segun los dos evaluadores)')
g = {f['guion'] for f in rd(D + '/listas_evaluador1.csv')}
li = [collections.defaultdict(set), collections.defaultdict(set)]
for n in (1, 2):
    for f in rd(D + '/listas_evaluador%d.csv' % n):
        if f['programa'].strip().lower() != 'ninguno':
            li[n - 1][f['guion']].add(f['programa'].lower())
for so, ext, ids in (('linux', '.sh', T2['linux']), ('windows', '.ps1', T2['windows'])):
    rep = {l.split(',')[0] for l in open('Hojas/repeticiones.csv', encoding='utf-8') if l.startswith('ATA')}
    vivos = [a for a in ids if a not in PARADOS]
    con = [a for a in vivos if li[0].get('%s_ataque%s%s' % (a, '_rev' if a in rep else '', ext), set()) & li[1].get('%s_ataque%s%s' % (a, '_rev' if a in rep else '', ext), set())]
    det = {a for a in vivos if res[(so, a)]['N0'] == '1'}
    print('  %-7s ejecutados %2d | abren programa %2d (de ellos detectados %2d) | todo dentro del interprete %2d (de ellos detectados %2d)' % (
        so, len(vivos), len(con), len(det & set(con)), len(vivos) - len(con), len(det - set(con))))

print('\n== 3. ¿La deteccion distingue un ataque de la actividad normal? Solo avisos de reglas que NUNCA salieron en las 72 h normales de ese sistema')
cat = {'linux': 'Dataset/Legitimo/legitimo_72h/analisis/catalogo_ruido_72h.csv',
       'windows': 'Dataset/Legitimo/windows/legitimo_72h/analisis/catalogo_ruido_windows.csv'}
normal = {so: {r.get('rule_id') or r.get('rule.id') for r in rd(p)} for so, p in cat.items()}
alertas = rd(D + '/alertas_contadas.csv')
rep = {r['ata_id'] for r in rd('Hojas/repeticiones.csv')}
for so in ('linux', 'windows'):
    canon = [a for a in alertas if a['plataforma'] == so and a['variante'] == 'principal'
             and a['tag'].split('_')[1] == ('rev1' if a['tag'][:6] in rep else 'iter1')]
    total = 55 if so == 'linux' else 54
    print('  %s: reglas que salen en la actividad normal: %d' % (so, len(normal[so])))
    for u in (0, 7):
        todos = {a['tag'][:6] for a in canon if int(a['nivel']) >= u}
        limpios = {a['tag'][:6] for a in canon if int(a['nivel']) >= u and a['rule_id'] not in normal[so]}
        print('     nivel %d+: detectados %2d de %d | con alguna regla que no sale en lo normal: %2d  %s' % (
            u, len(todos), total, len(limpios), ' '.join(sorted(limpios)) if len(limpios) <= 20 else ''))
    solo = {a['tag'][:6] for a in canon} - {a['tag'][:6] for a in canon if a['rule_id'] not in normal[so]}
    print('     detectados SOLO con reglas que tambien saltan en la actividad normal: %d' % len(solo))
