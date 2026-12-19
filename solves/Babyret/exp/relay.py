#!/usr/bin/env python3
# TCP relay: 宿主机监听 -> 转发到远程靶机（纯 TCP，不做 TLS，让 Kali 的 TLS 握手穿透）
import socket, threading, sys

LISTEN_PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 10000
TARGET = ('117.21.200.176', 9997)

def pipe(a, b):
    try:
        while True:
            d = a.recv(4096)
            if not d:
                break
            b.sendall(d)
    except Exception:
        pass
    finally:
        for s in (a, b):
            try:
                s.close()
            except Exception:
                pass

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('0.0.0.0', LISTEN_PORT))
srv.listen(50)
print(f'relay listening 0.0.0.0:{LISTEN_PORT} -> {TARGET[0]}:{TARGET[1]}', flush=True)
while True:
    c, _ = srv.accept()
    t = socket.create_connection(TARGET)
    threading.Thread(target=pipe, args=(c, t), daemon=True).start()
    threading.Thread(target=pipe, args=(t, c), daemon=True).start()
