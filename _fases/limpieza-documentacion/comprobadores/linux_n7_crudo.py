"""Solo lee: detalle crudo de los avisos de nivel >= 7 de ATA024 (rev1) y ATA038 (rev1) en Wazuh Linux v2."""
import gzip, json, glob

R = 'D:/TFG-VMs/ataques-linux-v2-2026-11-20/raw'
for ata in ('ATA024_rev1', 'ATA038_rev1'):
    print(f'\n######## {ata}')
    L = f'Dataset/Ataques/Resultados/Wazuh/linux_v2/Logs/{ata}'
    for n in ('times.log', 'prestage.out', 'ejecucion.out'):
        try:
            t = open(f'{L}/{n}', encoding='utf-8', errors='replace').read()
            print(f'--- {n}\n' + t[:900])
        except OSError:
            pass
    for f in sorted(glob.glob(f'{R}/{ata}_alerts_*.jsonl.gz')):
        for line in gzip.open(f, 'rt', encoding='utf-8', errors='replace'):
            a = json.loads(line)
            r = a.get('rule', {})
            if int(r.get('level', 0)) < 7:
                continue
            s = a.get('syscheck', {})
            print(f"\n* {a.get('timestamp')} regla {r.get('id')} nivel {r.get('level')} :: {r.get('description')[:130]}")
            if s:
                print('   fichero:', s.get('path'), '| evento:', s.get('event'), '| cambiado:', s.get('changed_attributes'))
                print('   mtime antes -> despues:', s.get('mtime_before'), '->', s.get('mtime_after'))
                if s.get('diff'):
                    print('   diff:', s.get('diff')[:300].replace('\n', ' // '))
            if a.get('full_log') and not s:
                print('   log:', a['full_log'][:300])
