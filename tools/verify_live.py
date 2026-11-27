"""Opt-in real receiver check. Shows UAC; no game commands, account/chat logs."""
import argparse
import json
from pathlib import Path
import sys
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def main():
    from map_alert.bridge import ReceiverBridge
    from map_alert.paths import is_admin
    import psutil
    if is_admin(): raise SystemExit('Run this controller WITHOUT Administrator.')
    parser=argparse.ArgumentParser();parser.add_argument('--seconds',type=int,default=60)
    args=parser.parse_args()
    output=Path(__file__).resolve().parents[1]/'verification-output'/'live-capture.json'
    output.parent.mkdir(exist_ok=True)
    events=[];lock=threading.Lock();started=time.monotonic();connected=threading.Event()
    def callback(event):
        with lock:
            item=dict(elapsed=round(time.monotonic()-started,3),**event)
            events.append(item)
            output.write_text(json.dumps(dict(controller_admin=False,events=events),ensure_ascii=False,indent=2),encoding='utf-8')
        print(json.dumps(item,ensure_ascii=False),flush=True)
        if event.get('state')=='listening':connected.set()
    bridge=ReceiverBridge(callback);bridge.start()
    if connected.wait(90):
        until=time.monotonic()+min(180,args.seconds)
        while time.monotonic()<until and bridge.alive:time.sleep(.2)
    bridge.stop()
    if bridge.thread:bridge.thread.join(5)
    p=psutil.Process()
    summary=dict(controller_admin=False,controller_inet_connections=len(p.net_connections(kind='inet')),events=events,
                 receiver_stopped=not bridge.alive)
    output.write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding='utf-8')
    print('Verified receiver stopped:',not bridge.alive,flush=True)


if __name__=='__main__':main()
