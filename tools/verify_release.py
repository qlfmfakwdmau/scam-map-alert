"""Local-only reproducible verification; no capture/UAC/game interaction."""
import ast
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import unittest

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
OUTPUT=ROOT/'verification-output'
sys.path.insert(0,str(ROOT))
os.environ.setdefault('QT_QPA_PLATFORM','offscreen')


def main():
    from map_alert.paths import is_admin
    if is_admin():raise SystemExit('Run verification as a normal user')
    OUTPUT.mkdir(exist_ok=True)
    suite=unittest.defaultTestLoader.discover(str(ROOT/'tests'),top_level_dir=str(ROOT))
    with (OUTPUT/'tests.txt').open('w',encoding='utf-8') as log:
        result=unittest.TextTestRunner(stream=log,verbosity=2).run(suite)
    print(f'Tests: {result.testsRun}; failures: {len(result.failures)}; errors: {len(result.errors)}')
    forbidden_imports={'requests','urllib','http','socket','websockets','win32api','pymem'}
    forbidden_calls={'WriteProcessMemory','CreateRemoteThread','SendInput','WinDivertSend','eval','exec'}
    problems=[]; audited=0
    for path in list((ROOT/'map_alert').glob('*.py'))+[ROOT/'map.py',ROOT/'receiver.py']:
        tree=ast.parse(path.read_text(encoding='utf-8-sig'));audited+=1
        for node in ast.walk(tree):
            names=[]
            if isinstance(node,ast.Import):names=[x.name.split('.')[0] for x in node.names]
            if isinstance(node,ast.ImportFrom):names=[(node.module or '').split('.')[0]]
            for name in names:
                if name in forbidden_imports:problems.append(f'{path.name}:{node.lineno}: import {name}')
            if isinstance(node,ast.Call):
                name=node.func.attr if isinstance(node.func,ast.Attribute) else node.func.id if isinstance(node.func,ast.Name) else ''
                if name in forbidden_calls and (name not in ('exec','eval') or isinstance(node.func,ast.Name)):
                    problems.append(f'{path.name}:{node.lineno}: {name}')
    report=dict(normal_privilege=not is_admin(),tests=result.testsRun,failures=len(result.failures),
                errors=len(result.errors),static_files=audited,static_findings=problems,
                note='Static deny-list is review assistance, not a proof that all dependencies are harmless.')
    from PySide6.QtWidgets import QApplication
    from map_alert.ui import MainWindow,AlertPopup
    app=QApplication.instance() or QApplication([])
    sample=OUTPUT/'ui-test-data';sample.mkdir(exist_ok=True)
    (sample/'settings.json').write_text(json.dumps(dict(roots=['C:/Users/Player/Documents/StarCraft/Maps','C:/Games/StarCraft/Maps'])),encoding='utf-8')
    w=MainWindow(sample,demo=True);w.show();app.processEvents()
    w.grab().save(str(OUTPUT/'main-preview.png'))
    w.select_tab(1);app.processEvents();w.grab().save(str(OUTPUT/'settings-preview.png'))
    w.select_tab(0)
    from map_alert.catalog import lookup
    captured=json.loads((ROOT/'evidence/live-capture.json').read_text(encoding='utf-8')) if (ROOT/'evidence/live-capture.json').is_file() else {'events':[]}
    real_map=next((e for e in captured['events'] if e.get('kind')=='map'),None)
    if real_map:
        ctx={k:real_map[k] for k in ('kind','room','digest','map_name')}
        verdict=lookup(ctx['digest'])
        if verdict:
            alerts=[];w.show_alert=lambda *a:alerts.append(a)
            before=time.perf_counter();w.on_event(ctx);w.on_event(dict(kind='result',context=ctx,result=verdict));app.processEvents()
            report['live_map_replayed_to_ui']=len(alerts)==1
            report['ui_apply_ms']=round((time.perf_counter()-before)*1000,2)
            w.grab().save(str(OUTPUT/'detected-preview.png'))
            popup=AlertPopup(verdict,ctx['map_name'],preview=True);popup.show();app.processEvents()
            popup.grab().save(str(OUTPUT/'alert-preview.png'));popup.close()
    # Synthetic metadata verifies layout only; it is not a new live capture.
    ctx=dict(kind='map',room='layout',digest='4a7e41e5f4d1f77640d2b6bf27de0f6b',map_name='투혼 1.3',
             room_title='3:3 투혼 · 예시',host='Player')
    verdict=dict(lookup(ctx['digest']),file='투혼.scx')
    w.show_alert=lambda *a:None
    w.on_event(dict(kind='status',state='listening',detail='SC:R 연결됨'))
    w.start.setText('감지 중지');w.on_event(ctx);w.on_event(dict(kind='result',context=ctx,result=verdict))
    app.processEvents();w.grab().save(str(OUTPUT/'compact-preview.png'))
    w.open_history(w.history_list.item(0));app.processEvents()
    w.history_popup.grab().save(str(OUTPUT/'history-preview.png'));w.history_popup.close();app.processEvents()
    w.resize(440,500)
    w.on_event(dict(ctx,room_title='긴 방 제목 '*30,host='LongPlayerName'*10,map_name='LongMapName'*15))
    w.on_event(dict(kind='result',context=ctx,result=dict(verdict,file='LongFilename'*20+'.scx')))
    app.processEvents()
    report['compact_default_size']=[480,540]
    report['compact_min_width_horizontal_scroll']=w.stack.currentWidget().horizontalScrollBar().maximum()
    report['compact_metadata_elided']=all(v.width()>0 and v.fontMetrics().horizontalAdvance(v.text())>v.width() for v in w.metadata.values())
    w.grab().save(str(OUTPUT/'compact-long-names.png'))
    w.quitting=True;w.close();app.processEvents()
    import psutil
    process=psutil.Process()
    try:
        report['verification_process_inet_connections']=len(process.net_connections(kind='inet'))
    except (OSError,RuntimeError,psutil.Error):
        report['verification_process_inet_connections']='Not measurable in this restricted environment'
    report['gui_rss_mib']=round(process.memory_info().rss/1024**2,1)
    (OUTPUT/'verification.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(report,ensure_ascii=False,indent=2))
    return 0 if result.wasSuccessful() and not problems else 1


if __name__=='__main__':raise SystemExit(main())
