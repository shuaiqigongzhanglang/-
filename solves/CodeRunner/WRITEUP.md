# CodeRunner（pwn，1 分）

## 结论
`CTF2{7121f3ad-c8d0-42b5-94e4-ce25c13c5169}`

得分点：shellcode runner（`mmap` RWX + seccomp 杀 execve/write + `read` 0x80 无空字节检查），用无空字节 ORW + sendfile 泄 flag。

## 环境与材料
- 目标：CTF2 靶机（SSL）
- 附件：`CodeRunner`（ELF x86-64，PIE 关 / NX 开 / partial RELRO / 无 canary，stripped）
- challenge_id：`b8337e11-7e99-4406-9c82-277ec86a61cb`

## 解题过程
### 1. 信息收集
`main`：`seccomp(ALLOW, KILL execve=0x3b, KILL write=0x1)` → `mmap(RWX)` → `read(0, buf, 0x80)` → 逐字节拒绝 `0x00` → `call buf`。

### 2. 假设与验证
- `write` 被 seccomp 杀 → 用 `sendfile(1, fd, 0, 0x80)` 泄 flag。
- `read` 把 fd 偏移推到 EOF，`sendfile` 返回 0 → 必须在 sendfile 前 `lseek(fd, 0, SEEK_SET)`（strace 实测 `sendfile(...)=0`）。

### 3. 利用
109 字节无空字节 shellcode：`open("/flag")` → `read` → `lseek(0)` → `sendfile(1, fd, 0, 0x80)` → `exit`。
- `"/flag"` 用 `mov rax,imm32("flag")` + `shl rax,8` + `add rax,0x2f` 构造，规避 imm64 空字节。
- `/flag` 打开失败 fallback 到相对路径 `"flag"`。

### 4. 取 flag
```
CTF2{7121f3ad-c8d0-42b5-94e4-ce25c13c5169}
```

## 失败路线
- 直接 `write(1, fd)` 泄 flag：seccomp 杀 write，放弃。
- sendfile 不先 lseek：返回 0 字节，修复后成功。

## 复现
```bash
python solves/CodeRunner/exp/remote_host.py
```
