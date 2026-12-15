"""Private rolling OpenVPN journal. Only the writer thread touches disk."""
import asyncio
import base64
import hashlib
import os
import queue
import re
import shutil
import sqlite3
import stat
import threading
import time
from uuid import uuid4


DAY = 86400
MIB = 1024 ** 2
INSTANCE_LIMIT = 32 * MIB
TOTAL_LIMIT = 128 * MIB
RESERVE = 256 * MIB
CURSOR = re.compile(r'([0-9a-f]{32}):([1-9][0-9]{0,17})')


class Journal:
    def __init__(self, path, owner, binding):
        self.path = path / 'vpn-logs'
        self.owner = (owner['daemon_id'], owner['enrollment_id'])
        self.binding = hashlib.sha256(':'.join((*self.owner, binding)).encode()).hexdigest()
        self.writes = queue.Queue(1024)
        self.reads = queue.Queue(4)
        self.allowed = frozenset()
        self.loss_lock = threading.Lock()
        self.lost = {}
        self.wake = threading.Event()
        self.closing = False
        self.thread = threading.Thread(target=self.run, name='vpn-journal', daemon=True)

    def retain(self, desired):
        self.allowed = frozenset(i for i, body in desired.items() if body['desired_state'] != 'deleted')
        self.wake.set()

    def emit(self, ident, generation, data=b'', marker=''):
        if ident not in self.allowed:
            return
        try:
            self.writes.put_nowait((ident, time.time(), generation, data, marker))
        except queue.Full:
            with self.loss_lock:
                self.lost[ident] = time.time()
        self.wake.set()

    async def read(self, ident, direction, cursor):
        loop = asyncio.get_running_loop()
        future = loop.create_future()
        self.reads.put_nowait((loop, future, ident, direction, cursor))
        self.wake.set()
        return await asyncio.wait_for(future, 3)

    async def close(self):
        self.closing = True
        self.wake.set()
        deadline = time.monotonic() + 2
        while self.thread.is_alive() and time.monotonic() < deadline:
            await asyncio.sleep(.025)

    def connect(self):
        self.path.mkdir(mode=0o700, exist_ok=True)
        if self.path.is_symlink() or self.path.stat().st_mode & 0o077:
            raise OSError('Unsafe log directory')
        path = self.path / (self.binding + '.sqlite3')
        for old in self.path.iterdir():
            if not old.name.startswith(path.name) and re.fullmatch(r'[a-f0-9]{64}\.sqlite3(-journal)?', old.name):
                old.unlink()
        # Do not rely on the caller's umask. A newly created SQLite file
        # must already be private before SQLite writes its first page.
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        details = path.lstat()
        if not stat.S_ISREG(details.st_mode) or details.st_mode & 0o077 or details.st_nlink != 1:
            raise OSError('Unsafe log file')
        db = sqlite3.connect(path, timeout=.25)
        try:
            self.initialize(db)
        except BaseException:
            db.close()
            raise
        return db

    @staticmethod
    def initialize(db):
        db.executescript("""
            PRAGMA secure_delete=ON;
            PRAGMA temp_store=MEMORY;
            PRAGMA cache_size=-2048;
            PRAGMA max_page_count=65536;
            CREATE TABLE IF NOT EXISTS streams (
                id TEXT PRIMARY KEY, epoch TEXT, size INTEGER DEFAULT 0,
                lost REAL DEFAULT 0, expired REAL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS entries (
                n INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT, stamp REAL,
                generation TEXT, data BLOB, marker TEXT);
            CREATE INDEX IF NOT EXISTS by_instance ON entries(id,n);
            CREATE INDEX IF NOT EXISTS by_time ON entries(stamp);
            CREATE TRIGGER IF NOT EXISTS grow AFTER INSERT ON entries BEGIN
                UPDATE streams SET size=size+length(new.data)+256 WHERE id=new.id;
            END;
            CREATE TRIGGER IF NOT EXISTS shrink AFTER DELETE ON entries BEGIN
                UPDATE streams SET size=size-length(old.data)-256 WHERE id=old.id;
            END;
        """)

    def maintain(self, db, allowed, now):
        for ident, in db.execute('SELECT id FROM streams').fetchall():
            if ident not in allowed:
                db.execute('DELETE FROM entries WHERE id=?', (ident,))
                db.execute('DELETE FROM streams WHERE id=?', (ident,))
        for ident in allowed:
            db.execute('INSERT OR IGNORE INTO streams(id,epoch) VALUES (?,?)', (ident, uuid4().hex))
        cutoff = now - 7 * DAY
        db.execute('UPDATE streams SET expired=? WHERE id IN (SELECT id FROM entries WHERE stamp<?)',
                   (now, cutoff))
        db.execute('DELETE FROM entries WHERE stamp<?', (cutoff,))

    @staticmethod
    def trim(db, now):
        sizes = dict(db.execute('SELECT id,size FROM streams'))
        total = sum(sizes.values())
        while total > TOTAL_LIMIT or any(size > INSTANCE_LIMIT for size in sizes.values()):
            over = next((i for i, size in sizes.items() if size > INSTANCE_LIMIT), None)
            clause = 'WHERE id=?' if over else ''
            rows = db.execute(f'SELECT n,id,length(data)+256 FROM entries {clause} ORDER BY n LIMIT 128',
                              (over,) if over else ()).fetchall()
            if not rows:
                raise ValueError('Inconsistent log accounting')
            for n, ident, size in rows:
                db.execute('DELETE FROM entries WHERE n=?', (n,))
                db.execute('UPDATE streams SET lost=? WHERE id=?', (now, ident))
                total -= size
                sizes[ident] -= size
                if over and sizes[over] <= INSTANCE_LIMIT or not over and total <= TOTAL_LIMIT:
                    break

    def page(self, db, ident, direction, cursor):
        epoch, lost, expired = db.execute('SELECT epoch,lost,expired FROM streams WHERE id=?',
                                         (ident,)).fetchone()
        cutoff = time.time() - 7 * DAY
        def edge(order):
            row = db.execute(f'SELECT n,stamp FROM entries WHERE id=? AND stamp>=? ORDER BY n {order} LIMIT 1',
                             (ident, cutoff)).fetchone()
            return [f'{epoch}:{row[0]}', row[1]] if row else None

        reset = False
        position = 0
        if cursor:
            key, number = CURSOR.fullmatch(cursor).groups()
            position = int(number)
            reset = key != epoch or not db.execute(
                'SELECT 1 FROM entries WHERE id=? AND n=? AND stamp>=?', (ident, position, cutoff)).fetchone()
        if reset or not cursor:
            direction, position = 'before', 0
        forward = direction == 'after'
        op, order = ('>', 'ASC') if forward else ('<', 'DESC')
        rows = db.execute(f'''SELECT n,stamp,generation,data,marker FROM entries
            WHERE id=? AND stamp>=? AND n{op}? ORDER BY n {order} LIMIT 257''',
            (ident, cutoff, position or (0 if forward else 2**63 - 1)))
        result, size, more = [], 0, False
        for n, stamp, generation, data, marker in rows:
            size += len(data)
            if len(result) == 256 or size > 112 * 1024:
                more = True
                break
            result.append([f'{epoch}:{n}', stamp, generation, base64.b64encode(data).decode(), marker])
        return dict(rows=result if forward else result[::-1], more=more, reset=reset,
                    oldest=edge('ASC'), newest=edge('DESC'), expired=bool(expired),
                    loss=max(lost, self.lost.get(ident, 0)) > cutoff)

    @staticmethod
    def deliver(future, result):
        if not future.done():
            future.set_result(result)

    def run(self):
        db = previous = None
        sweep = 0
        while True:
            self.wake.clear()
            batch = []
            for _ in range(128):
                try:
                    batch.append(self.writes.get_nowait())
                except queue.Empty:
                    break
            allowed = self.allowed
            now = time.time()
            try:
                if db is None:
                    db = self.connect()
                with self.loss_lock:
                    dropped = self.lost.copy()
                maintain = previous != allowed or time.monotonic() >= sweep
                with db:
                    if maintain:
                        self.maintain(db, allowed, now)
                    for ident, stamp in dropped.items():
                        db.execute('UPDATE streams SET lost=max(lost,?) WHERE id=?', (stamp, ident))
                    if batch:
                        if shutil.disk_usage(self.path).free < RESERVE + 4 * MIB:
                            for ident, *_ in batch:
                                db.execute('UPDATE streams SET lost=? WHERE id=?', (now, ident))
                        else:
                            db.executemany('INSERT INTO entries(id,stamp,generation,data,marker) VALUES (?,?,?,?,?)',
                                           (row for row in batch if row[0] in allowed))
                            self.trim(db, now)
                if maintain:
                    previous, sweep = allowed, time.monotonic() + 60
                with self.loss_lock:
                    for ident, stamp in dropped.items():
                        if self.lost.get(ident) == stamp:
                            self.lost.pop(ident, None)
                if not self.reads.empty():
                    loop, future, ident, direction, cursor = self.reads.get_nowait()
                    result = self.page(db, ident, direction, cursor) if ident in allowed else None
                    loop.call_soon_threadsafe(self.deliver, future, result)
            except Exception:
                with self.loss_lock:
                    for ident, *_ in batch:
                        self.lost[ident] = now
                if db:
                    db.close()
                db = previous = None
                if self.closing:
                    return
                time.sleep(1)
            if self.closing and self.writes.empty():
                if db:
                    db.close()
                return
            if self.writes.empty() and self.reads.empty():
                self.wake.wait(30)
