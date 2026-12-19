# PWN7（pwn，1 分）

## 结论
`CTF2{df50e3ee-271d-4739-97a2-b12a6425525b}`

得分点：`dlopen` 泄漏 `malloc` 地址 + `scanf` 栈溢出 ret2libc（glibc 2.23）。

## 环境与材料
- 目标：CTF2 靶机（SSL）
- 附件：pwn7.zip → `pwn`（x86-64，PIE 关 / NX 开 / partial RELRO / 无 canary，stripped）
- challenge_id：`7cbc53f0-635f-48c7-9bfe-00c57a08bf25`
- 远程 libc：glibc 2.23（`malloc=0x84180 system=0x453a0 binsh=0x18ce57 ret=0x1f8ec`）

## 解题过程
### 1. 信息收集
`main` 先 `dlopen("libc")` → `dlsym("malloc")` → `printf("your gift : %p\n", malloc)` 直接泄漏 malloc 地址，再 `scanf("%s", v5)` 读入 256 字节栈缓冲无边界。

### 2. 关键坑
- 二进制自带 `ret`（0x400db4）第二字节是 `0x0d`（CR），被 `scanf %s` 截断 → 改用 libc 内 `ret` gadget（实测 0x1f8ec）。
- `scanf %s` 遇空白字节截断 payload → ASLR 重试。
- 泄漏的是 `malloc` 非 `puts`，2.23 的 malloc 偏移需实测（libc.rip 下载 libc 读 `0x84180`）。

### 3. 利用
偏移 0x118，`pop rdi`=0x400e23，payload = `A*0x118 + pop_rdi + binsh + ret + system`。

### 4. 取 flag
```
CTF2{df50e3ee-271d-4739-97a2-b12a6425525b}
```

## 复现
```bash
python solves/PWN7/exp/remote_host.py
```
