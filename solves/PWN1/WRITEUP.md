# PWN1（pwn，1 分）

## 结论
`CTF2{d7039a64-d9bf-4648-8e2e-e2f536b3a04e}`

得分点：token 后门——`scanf("%s", &buf)` 读全局 buf，`Serialization()` 校验 token 通过后直接 `system("/bin/sh")`。

## 环境与材料
- 目标：CTF2 靶机（SSL，`*.env.ctf2.wetolink.com:9997`）
- 附件：pwn1.zip → `pwn`（x86-64，PIE 关 / NX 开 / partial RELRO / 无 canary）
- challenge_id：`01192f5a-69e9-4810-a3c3-f34c9069a558`

## 解题过程
### 1. 信息收集
`main`（0x400889）用 `scanf("%s", &buf)` 读全局 `buf`（0x6010c0，.bss），`Serialization()`（0x4007f9）校验：`strlen(buf)==121 && buf[0:5]=="dead-" && buf[116:121]=="-beef"`，通过后 `system("/bin/sh")`（`/bin/sh`@0x4009a7）。

### 2. 利用
token = `b"dead-" + b"A"*111 + b"-beef"`（121 字节，中间任意无空白字符）。

### 3. 取 flag
```
CTF2{d7039a64-d9bf-4648-8e2e-e2f536b3a04e}
```

## 失败路线
- 预设「栈溢出」角度：输入读入的是全局 .bss 缓冲，非栈，不成立。

## 复现
```bash
python challenges/PWN1/remote_host.py
```
