# bypwn2（pwn，1 分）

## 结论
`CTF2{a2511f0d-9bb3-41f0-b299-c28df2ca4720}`

得分点：`scanf("%s")` 栈溢出 + `strdup` 越界读泄漏 `main_rbp` + ret2shellcode（NX 关）。**与第一批 bypwn 同一二进制**（BuildID 相同），复用 exp。

## 环境与材料
- 目标：CTF2 靶机（SSL）
- 附件：bypwn.zip → `bypwn`（x86-64，PIE 关 / NX 关 / partial RELRO / 无 canary，stripped）
- challenge_id：`f65b2c55-d546-4add-b2e6-e0b0994ba93e`

## 解题过程
### 1. 复用判断
BuildID 与第一批 bypwn 相同（`c791f7...`）→ 复用 exp。

### 2. 利用
1. 泄漏 `main_rbp`（发 32 非 NUL 触发 `strdup` 越界读）。
2. `shellcode_addr = main_rbp + 0x10`，偏移到 ret = 0x58。
3. payload = `A*0x58 + p64(shellcode_addr) + shellcode`（23 字节 execve）。
4. ASLR 重试（`scanf %s` 遇空白截断）。

### 3. 取 flag
```
CTF2{a2511f0d-9bb3-41f0-b299-c28df2ca4720}
```

## 复现
```bash
python solves/bypwn2/exp/remote_host.py
```
