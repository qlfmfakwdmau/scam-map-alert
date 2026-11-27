"""Normal-user background indexing and analysis. All paths stay on this PC."""
import hashlib
import json
import multiprocessing as mp
import os
from pathlib import Path
import queue
import sqlite3
import threading
import time

from .analyzer import MAX_FILE, RULE
from .catalog import lookup
from .paths import local_path


def parse_worker(connection, path, digest):
    from .paths import is_admin
    from .analyzer import analyze
    try:
        if is_admin():
            result = dict(status='unknown', title='권한 분리 확인 실패', reason='맵 분석은 일반 권한에서만 실행됩니다.', basis='')
        else:
            result = analyze(path, digest)
        connection.send_bytes(json.dumps(result, ensure_ascii=False).encode('utf-8'))
    finally:
        connection.close()


def isolated_analysis(path, digest):
    ctx = mp.get_context('spawn')
    read, write = ctx.Pipe(duplex=False)
    process = ctx.Process(target=parse_worker, args=(write, str(path), digest), daemon=True)
    process.start()
    write.close()
    try:
        if read.poll(5):
            return json.loads(read.recv_bytes(8192))
        return dict(status='unknown', title='분석 시간 제한에 도달했습니다',
                    reason='보호되었거나 복잡한 맵입니다. 정상으로 판정하지 않았습니다.', basis='5초 제한')
    except (EOFError, OSError, ValueError):
        return dict(status='unknown', title='맵을 분석하지 못했습니다', reason='맵 데이터 구조를 확인할 수 없습니다.', basis='')
    finally:
        read.close()
        process.join(.2)
        if process.is_alive():
            process.terminate()  # Only our own unprivileged parser process.
            process.join(1)
        process.close()


class MapIndex:
    def __init__(self, folder):
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(folder/'maps.sqlite3', timeout=2)
        self.db.execute('CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY, size INTEGER, mtime INTEGER, hash TEXT)')
        self.db.execute('CREATE INDEX IF NOT EXISTS hashes ON files(hash)')
        self.db.execute('CREATE TABLE IF NOT EXISTS verdicts(hash TEXT PRIMARY KEY, rule TEXT, payload TEXT)')
        self.files = []
        self.position = 0
        self.roots = []
        self.total_hashed = 0

    def scan(self, roots):
        self.roots = [Path(p).resolve() for p in roots if local_path(p) and Path(p).is_dir() and local_path(Path(p).resolve())]
        found = {}
        for root in self.roots:
            for directory, dirs, files in os.walk(root, followlinks=False):
                dirs[:] = [d for d in dirs if d.lower() not in ('replays', '.git', '.venv') and
                           not Path(directory, d).is_symlink() and not Path(directory, d).is_junction()]
                if len(Path(directory).relative_to(root).parts) >= 20:
                    dirs.clear()
                for name in files:
                    p = Path(directory, name)
                    if p.suffix.lower() not in ('.scx', '.scm') or p.is_symlink():
                        continue
                    try:
                        st = p.stat()
                        # Do not hydrate cloud-only placeholders by reading them.
                        if getattr(st, 'st_file_attributes', 0) & (0x1000 | 0x40000 | 0x400000):
                            continue
                        if 0 < st.st_size <= MAX_FILE:
                            found[str(p)] = (st.st_mtime_ns, st.st_size)
                    except OSError:
                        continue
                    if len(found) >= 20000:
                        break
                if len(found) >= 20000:
                    break
            if len(found) >= 20000:
                break
        files = [(p, size, stamp) for p, (stamp, size) in sorted(found.items(), key=lambda i: -i[1][0])]
        if files != self.files:
            self.files = files
            self.position = 0
        # Bound persisted metadata; no deleted maps or files outside current roots.
        keep = set(found)
        self.db.executemany('DELETE FROM files WHERE path=?',
                            ((p,) for (p,) in self.db.execute('SELECT path FROM files').fetchall() if p not in keep))
        self.db.commit()

    def hash_one(self, item):
        name, size, stamp = item
        row = self.db.execute('SELECT hash FROM files WHERE path=? AND size=? AND mtime=?', (name, size, stamp)).fetchone()
        if row:
            return row[0]
        p = Path(name)
        try:
            before = p.stat()
            if (before.st_size, before.st_mtime_ns) != (size, stamp):
                return None
            h, count = hashlib.md5(), 0
            with p.open('rb') as stream:
                while chunk := stream.read(256*1024):
                    count += len(chunk)
                    if count > MAX_FILE:
                        return None
                    h.update(chunk)
                    time.sleep(.008)  # <= about 32 MiB/s, outside GUI/game threads.
            after = p.stat()
            if count != size or (after.st_size, after.st_mtime_ns) != (size, stamp):
                return None  # A downloading file is retried after a rescan.
            digest = h.hexdigest()
            self.db.execute('INSERT OR REPLACE INTO files VALUES(?,?,?,?)', (name, size, stamp, digest))
            self.db.commit()
            self.total_hashed += size
            return digest
        except OSError:
            return None

    def find(self, digest):
        for name, size, stamp in self.db.execute('SELECT path,size,mtime FROM files WHERE hash=?', (digest,)):
            try:
                p = Path(name)
                st = p.stat()
                if any(p.is_relative_to(root) for root in self.roots) and (st.st_size, st.st_mtime_ns) == (size, stamp):
                    return p
            except OSError:
                continue
        return None

    def cached(self, digest):
        row = self.db.execute('SELECT payload FROM verdicts WHERE hash=? AND rule=?', (digest, RULE)).fetchone()
        return json.loads(row[0]) if row else None

    def save_result(self, digest, result):
        if result.get('status') in ('clear', 'warning', 'danger') and result.get('digest') == digest:
            self.db.execute('INSERT OR REPLACE INTO verdicts VALUES(?,?,?)', (digest, RULE, json.dumps(result, ensure_ascii=False)))
            self.db.execute('DELETE FROM verdicts WHERE rowid NOT IN (SELECT rowid FROM verdicts ORDER BY rowid DESC LIMIT 5000)')
            self.db.commit()


class InspectionService:
    def __init__(self, folder, roots, callback):
        self.folder, self.roots, self.callback = folder, roots, callback
        self.commands = queue.Queue(maxsize=64)
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True, name='local-map-analysis')
        self.thread.start()

    def submit(self, event):
        try:
            self.commands.put_nowait(event)
        except queue.Full:
            # Latest room wins; no unbounded work queued behind departed rooms.
            while not self.commands.empty():
                try: self.commands.get_nowait()
                except queue.Empty: break
            self.commands.put_nowait(event)

    def run(self):
        index = None
        pending = None
        scanned = 0.0
        warned_missing = False
        immediate = None
        try:
            index = MapIndex(self.folder)
            while not self.stop_event.is_set():
                try:
                    event = self.commands.get(timeout=.04)
                except queue.Empty:
                    event = None
                now = time.monotonic()
                if event:
                    if event['kind'] in ('leave', 'entered'):
                        pending = None
                        immediate = None
                    elif event['kind'] == 'roots':
                        self.roots = event['roots']
                        scanned = 0
                    elif event['kind'] == 'map':
                        pending = dict(event, started=now)
                        warned_missing = False
                        immediate = lookup(event['digest']) or index.cached(event['digest'])
                        result = immediate
                        if result:
                            self.callback(dict(kind='result', context=event, result=result))
                            if result.get('file'): pending = None
                        else:
                            scanned = 0  # Prioritize just-downloaded files on entry.
                if now-scanned > 10:
                    index.scan(self.roots)
                    scanned = now
                    self.callback(dict(kind='index', count=len(index.files)))
                if pending:
                    path = index.find(pending['digest'])
                    if path:
                        # A known hash warns immediately; only enrich its filename
                        # when the existing background index locates the file.
                        result = dict(immediate, file=path.name) if immediate else isolated_analysis(path, pending['digest'])
                        index.save_result(pending['digest'], result)
                        self.callback(dict(kind='result', context=pending, result=result))
                        pending = None
                    elif not immediate and not warned_missing and now-pending['started'] > 8:
                        self.callback(dict(kind='result', context=pending, result=dict(status='pending',
                            title='맵 파일 대기', reason='다운로드 또는 맵 폴더 확인', basis='')))
                        warned_missing = True
                if index.position < len(index.files):
                    item = index.files[index.position]
                    index.position += 1
                    index.hash_one(item)
        except Exception as exc:
            self.callback(dict(kind='service_error', detail=f'로컬 검사 오류: {type(exc).__name__}'))
        finally:
            if index:
                index.db.close()

    def close(self):
        self.stop_event.set()
