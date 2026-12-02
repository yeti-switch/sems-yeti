"""
fake Redis server (RESP2) listening on several local ports. records every accepted connection
and the commands received on it. answers:
  * ROLE: master
  * SCRIPT LOAD: depends on the mode:
      ok      - sha1 of the script
      loading - '-LOADING' error (replica in full resync)
      drop    - no reply, the socket is closed DROP_DELAY after the first SCRIPT LOAD
                (all SCRIPT LOADs of the connection are pending at that moment)
  * EVALSHA: depends on evalsha_mode:
      reply         - empty array
      hold_readonly - no reply. when the second EVALSHA of a connection arrives, the first one is answered
                      with '-READONLY' and the second one stays pending (hiredis keeps the context open
                      in the 'disconnecting' state until every pending reply arrives)
  * AUTH: OK if 'password' is not set or matches the last AUTH argument, '-WRONGPASS' otherwise.
    with 'password' set, any other command before a successful AUTH gets '-NOAUTH'
  * SUBSCRIBE: subscribe confirmations, PING: PONG, SELECT/CLIENT: OK
"""

import hashlib
import socket
import threading
import time

MODES = ("ok", "loading", "drop")
EVALSHA_MODES = ("reply", "hold_readonly")
DROP_DELAY = 0.3


def _bulk(s):
    b = s.encode() if isinstance(s, str) else s
    return b"$%d\r\n%s\r\n" % (len(b), b)


class FakeRedisConn:
    def __init__(self, sock, port):
        self.sock = sock
        self.port = port
        self.opened = time.monotonic()
        self.commands = []  # [[b"SCRIPT", b"LOAD", b"..."], ...]
        self.script_loads = 0
        self.auth = None  # arguments of the last AUTH
        self.authenticated = False
        self.evalsha_held = 0
        self.closed_by_peer = threading.Event()  # EOF from SEMS
        self.closed_by_server = False
        self._lock = threading.Lock()

    def send(self, data):
        with self._lock:
            if self.closed_by_server:
                return
            try:
                self.sock.sendall(data)
            except OSError:
                pass

    def close(self):
        with self._lock:
            if self.closed_by_server:
                return
            self.closed_by_server = True
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.sock.close()

    def __repr__(self):
        return (f"<FakeRedisConn :{self.port} script_loads={self.script_loads} auth={self.auth} "
                f"evalsha_held={self.evalsha_held} peer_closed={self.closed_by_peer.is_set()} server_closed={self.closed_by_server}>")


def _parse(buf):
    """parses one RESP array of bulk strings (or an inline command).
    returns (args, rest) or (None, buf) if incomplete"""
    if not buf:
        return None, buf
    if buf[:1] != b"*":
        end = buf.find(b"\r\n")
        if end < 0:
            return None, buf
        return buf[:end].split(), buf[end + 2:]
    end = buf.find(b"\r\n")
    if end < 0:
        return None, buf
    n = int(buf[1:end])
    pos = end + 2
    args = []
    for _ in range(n):
        end = buf.find(b"\r\n", pos)
        if end < 0:
            return None, buf
        assert buf[pos:pos + 1] == b"$", f"unexpected RESP: {buf[pos:pos + 20]!r}"
        size = int(buf[pos + 1:end])
        start = end + 2
        if len(buf) < start + size + 2:
            return None, buf
        args.append(buf[start:start + size])
        pos = start + size + 2
    return args, buf[pos:]


class FakeRedis:
    def __init__(self, ports, mode="ok", host="127.0.0.1", password=None):
        assert mode in MODES
        self.mode = mode
        self.password = password
        self.evalsha_mode = "reply"
        self.readonly_sent = threading.Event()
        self.ports = list(ports)
        self.conns = []
        self._cond = threading.Condition()
        self._stopped = False
        self._listeners = []
        self._threads = []
        for port in self.ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, port))
            s.listen(16)
            s.settimeout(0.2)
            self._listeners.append(s)
            t = threading.Thread(target=self._accept_loop, args=(s, port), daemon=True)
            t.start()
            self._threads.append(t)

    def set_mode(self, mode):
        assert mode in MODES
        self.mode = mode

    def set_evalsha_mode(self, mode):
        assert mode in EVALSHA_MODES
        self.evalsha_mode = mode

    def snapshot(self):
        with self._cond:
            return list(self.conns)

    def wait(self, predicate, timeout):
        """waits until predicate(conns) is true. returns its last value"""
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                ret = predicate(list(self.conns))
                left = deadline - time.monotonic()
                if ret or left <= 0:
                    return ret
                self._cond.wait(min(left, 0.1))

    def stop(self):
        self._stopped = True
        for s in self._listeners:
            s.close()
        for c in self.snapshot():
            c.close()
        for t in self._threads:
            t.join(2)

    def _notify(self):
        with self._cond:
            self._cond.notify_all()

    def _accept_loop(self, listener, port):
        while not self._stopped:
            try:
                sock, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            conn = FakeRedisConn(sock, port)
            with self._cond:
                self.conns.append(conn)
                self._cond.notify_all()
            t = threading.Thread(target=self._serve, args=(conn,), daemon=True)
            t.start()

    def _serve(self, conn):
        buf = b""
        conn.sock.settimeout(0.2)
        while not self._stopped and not conn.closed_by_server:
            try:
                data = conn.sock.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                conn.closed_by_peer.set()
                self._notify()
                break
            buf += data
            while True:
                args, buf = _parse(buf)
                if args is None:
                    break
                with self._cond:
                    conn.commands.append(args)
                    self._cond.notify_all()
                self._reply(conn, args)
        self._notify()

    def _reply(self, conn, args):
        cmd = args[0].upper() if args else b""
        if cmd == b"AUTH":
            with self._cond:
                conn.auth = [a.decode(errors="replace") for a in args[1:]]
                conn.authenticated = self.password is None or (len(args) > 1 and args[-1] == self.password.encode())
                self._cond.notify_all()
            if conn.authenticated:
                conn.send(b"+OK\r\n")
            else:
                conn.send(b"-WRONGPASS invalid username-password pair or user is disabled.\r\n")
        elif self.password is not None and not conn.authenticated:
            conn.send(b"-NOAUTH Authentication required.\r\n")
        elif cmd == b"ROLE":
            conn.send(b"*3\r\n" + _bulk("master") + b":0\r\n*0\r\n")
        elif cmd == b"SCRIPT" and len(args) > 2 and args[1].upper() == b"LOAD":
            with self._cond:
                conn.script_loads += 1
                self._cond.notify_all()
            if self.mode == "ok":
                conn.send(_bulk(hashlib.sha1(args[2]).hexdigest()))
            elif self.mode == "loading":
                conn.send(b"-LOADING Redis is loading the dataset in memory\r\n")
            elif conn.script_loads == 1:  # drop
                threading.Timer(DROP_DELAY, lambda: (conn.close(), self._notify())).start()
        elif cmd == b"EVALSHA":
            if self.evalsha_mode == "reply":
                conn.send(b"*0\r\n")
                return
            with self._cond:
                conn.evalsha_held += 1
                held = conn.evalsha_held
                self._cond.notify_all()
            if held == 2:
                # answers the first held EVALSHA, the second one stays pending
                conn.send(b"-READONLY You can't write against a read only replica.\r\n")
                self.readonly_sent.set()
                self._notify()
        elif cmd == b"SUBSCRIBE":
            for i, ch in enumerate(args[1:], 1):
                conn.send(b"*3\r\n" + _bulk("subscribe") + _bulk(ch) + b":%d\r\n" % i)
        elif cmd == b"PING":
            conn.send(b"+PONG\r\n")
        elif cmd in (b"SELECT", b"CLIENT"):
            conn.send(b"+OK\r\n")
        else:
            conn.send(b"-ERR unknown command '%s'\r\n" % cmd)
