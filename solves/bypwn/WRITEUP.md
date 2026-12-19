# bypwn（pwn，1 分）

## 结论
`CTF2{d739a918-d37e-4580-9071-6d9ad5c7ff88}`

得分点：`scanf("%s")` 栈溢出 + `strdup` 越界读泄漏 `main_rbp` + ret2shellcode（NX 关）。

## 环境与材料
- 目标：CTF2 靶机（SSL）
- 附件：`bypwn`（ELF x86-64，PIE 关 / **NX 关** / partial RELRO / 无 canary，stripped）
- challenge_id：`d2ae2499-b652-495e-bf14-d5075b58f68e`

## 解题过程
### 1. 信息收集
`main` 用 `__isoc99_scanf("%s", v4)` 读入 72 字节缓冲（`rbp-0x50`），无长度限制。`sub_4007F9` 用 `read(0, s, 0x20)` 后 `strdup(s)+printf`，`s` 无 NUL 结尾 → 越界读到 saved rbp 泄漏 `main_rbp`。

### 2. 假设与验证
- 无 `jmp rsp`/`call rsp` gadget（`.text` 无），唯一 `call rsp` 在不可执行的 `.eh_frame_hdr` → 排除。
- 改用泄漏栈地址放 shellcode。

### 3. 利用
1. 发 32 字节非 NUL 触发泄漏，取 `main_rbp`（6 字节）。
2. `shellcode_addr = main_rbp + 0x10`（返回地址之后）。
3. 偏移到 ret = 0x58，payload = `A*0x58 + p64(shellcode_addr) + shellcode`（23 字节 execve("/bin/sh")）。
4. `scanf %s` 遇空白截断 → 检查 `shellcode_addr` 低 6 字节无空白，否则重连重试（ASLR，≈91%/次）。

### 4. 取 flag
```
CTF2{d739a918-d37e-4580-9071-6d9ad5c7ff88}
```

## 失败路线
- `jmp rsp` 跳 shellcode：无该 gadget，放弃。

## 复现
```bash
python solves/bypwn/exp/remote_host.py
```
