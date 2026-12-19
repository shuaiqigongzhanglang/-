# babystack（pwn，1 分）

## 结论
`CTF2{b0126162-c74d-4541-8204-e0871406c9a6}`

得分点：`read(0, buf, 0x20)` 向 16 字节栈缓冲读 32 字节 → 16 字节溢出 → ret2text 到后门 `system("/bin/sh")`。

## 环境与材料
- 目标：CTF2 靶机（SSL，`*.env.ctf2.wetolink.com:9997`）
- 附件：`babystack`（ELF x86-64，PIE 关 / NX 开 / partial RELRO / 无 canary，not stripped）
- challenge_id：`083f004b-cdf3-4aea-9636-1cd5d4744f9c`

## 解题过程
### 1. 信息收集
`buf` 在 `rbp-0x10`，偏移到 RIP = 16 + 8 = **24**。后门 `backdoor@0x401186` = `system("/bin/sh")`（`/bin/sh` @ 0x402004）。

### 2. 假设与验证
- 直接 `ret` 到 `0x401186` → **崩溃**（SIGSEGV）。
- 原因：入口 `push rbp` 使 `call system` 前 `rsp%16==8`，glibc `system` 内 `movaps` 崩。

### 3. 利用
payload = `b'A'*24 + p64(0x401187)`（ret 到入口+1，跳过 `push rbp`，保持栈对齐），read 恰读满 32 字节后 ret 进后门。

### 4. 取 flag
```
CTF2{b0126162-c74d-4541-8204-e0871406c9a6}
```

## 失败路线
- ret 到 `0x401186`（含 `push rbp`）→ 栈不对齐崩溃，放弃，改 ret `0x401187`。

## 复现
```bash
python challenges/babystack/remote_host.py
```
