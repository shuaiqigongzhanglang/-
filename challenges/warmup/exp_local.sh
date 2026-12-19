#!/usr/bin/env bash
# warmup 本地验证：程序 main() 直接 system("/bin/sh")，
# 无需任何溢出/ROP，运行即获得 shell。
cd /home/kali/ctf/warmup
python3 <<'PYEOF'
from pwn import *
context(arch='amd64', os='linux', log_level='info')

io = process('./warmup')
# 验证拿到的是真实 shell
io.send(b"id; echo PWNED_SHELL_OK; uname -a; pwd\n")
print(io.recvrepeat(timeout=3).decode(errors='replace'))
io.close()
print("[+] local shell verified")
PYEOF
