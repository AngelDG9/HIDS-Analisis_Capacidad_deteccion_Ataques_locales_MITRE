"""Solo lee: todos los avisos que cuentan como deteccion a nivel >= 7 en Wazuh Linux v2 (ventana canonica)."""
import csv, glob, io, os

B = 'Dataset/Ataques/Resultados/Wazuh/linux_v2/M1b/Auditado'


def leer(p):
    t = open(p, 'rb').read().decode('utf-8-sig', 'replace')
    return list(csv.DictReader(io.StringIO('\n'.join(l for l in t.splitlines() if not l.startswith('#')))))


t2 = leer('Hojas/T2_ataques_v2.csv')
si = [r for r in t2 if r['config'] == 'C1' and r['umbral'] == '7' and r['Detection'].upper().startswith('S')]
for r in si:
    ata, vent = r['ata_id'], r['ventana_canonica']
    print(f"\n######## {ata}  ventana={vent}  t0={r['t0_utc']} t1={r['t1_utc']}  #Alertas={r['#Alertas']}  1a={r['primera_evidencia_rule_id']} a los {r['t_hasta_1a_deteccion_s']} s")
    fs = sorted(glob.glob(f'{B}/*{ata}*'))
    print('ficheros:', [os.path.basename(f) for f in fs])
    suf = '_rev' if vent.startswith('rev') else ''
    for f in fs:
        n = os.path.basename(f)
        if ('_rev' in n) != bool(suf) or 'iter1' not in n and 'rev1' not in n:
            continue
        rows = leer(f)
        cols = list(rows[0].keys())
        det = [x for x in rows if x.get('categoria') == 'deteccion' and int(x.get('rule_level') or 0) >= 7]
        otras = [x for x in rows if x.get('categoria') != 'deteccion' and int(x.get('rule_level') or 0) >= 7]
        print(f'{n}: {len(rows)} filas; deteccion N>=7: {len(det)}; otras categorias N>=7: {len(otras)}')
        print('columnas:', cols)
        for x in det:
            print('  DET', {k: (v[:260] if v else v) for k, v in x.items() if k in ('timestamp', 'rule_id', 'rule_level', 'rule_description', 'motivo', 'full_log', 'syscheck_path', 'path', 'command', 'detalle', 'data', 'evidencia', 'atribucion') and v})
