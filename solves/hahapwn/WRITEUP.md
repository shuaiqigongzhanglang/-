# hahapwn（PWN，Hard）

## 结论

```
CTF2{69148d62-00f7-4921-b750-e950281a7ff0}
```

考点：格式化字符串泄漏 canary/栈/libc + 栈溢出 ROP；seccomp 禁 execve → ORW；但 `/flag` 是**占位假 flag**（`flag{flag_test}`），真实 flag 在**环境变量 FLAG**，用 `getenv("FLAG")` 读取。

## 环境与材料

- 目标：CTF2 远程 SSL（`*.env.ctf2.wetolink.com:9997`）
- 附件：`pwn`（BUUCTF #3373）+ `libc.so.6`，x86-64，no PIE / NX / partial RELRO / **canary**，动态链接
- 远程 libc：`libc6_2.23-0ubuntu11.3_amd64`（BuildID `1ca54a6e...`）

## 解题过程

### 1. 信息收集

```bash
checksec --file=pwn   # no PIE / NX / partial RELRO / canary
objdump -d pwn        # welcome: printf(buf) 格式化字符串 + read 溢出
```

`welcome` 两条漏洞：
1. `printf(buf)`（buf 是第一次 `read(0,buf,0x40)` 读入）→ 格式化字符串泄漏
2. 第二次 `read(0,buf2,0x200)` 读 512 字节进 104 字节缓冲 → 溢出（覆盖 canary + 返回地址）

`main` 里 seccomp：`prctl(PR_SET_NO_NEW_PRIVS)` + `prctl(PR_SET_SECCOMP)`，BPF 规则 **execve(59) → KILL**，其余 ALLOW。

### 2. 假设与验证

- 格式化字符串偏移：`canary=%27$p`、`main rbp=%28$p`、`puts=%9$s`（payload 偏移 24 放 `puts@got`）。
- seccomp 禁 execve → 不能 `system("/bin/sh")`，改 ORW（open/read/write 均未禁）。
- **假 flag 坑**：ORW 读 `flag`/`/flag` 均返回 `flag{flag_test}`（占位）；`/proc`、`/etc` 全读空（最小化容器）。真实 flag 在**环境变量 FLAG**。

### 3. 利用

固定地址（no PIE）：`pop rdi;ret=0x400943`、`pop rsi;pop r15;ret=0x400941`、`puts@plt=0x4005b0`、`puts@got=0x601018`、`.bss=0x601800`

远程 libc `0ubuntu11.3`（**比附件 0ubuntu11.2 的 open/read/write 各 +0x40**）：

| 符号 | 11.2 附件 | 11.3 远程 |
|---|---|---|
| puts | 0x6f6a0 | 0x6f6a0 |
| open | 0xf70f0 | **0xf7130** |
| read | 0xf7310 | **0xf7350** |
| write | 0xf7370 | **0xf73b0** |
| getenv | — | 0x39780 |

泄漏 `read@got` 低 12 位定版（0x310=11.2 / 0x350=11.3）。

读环境变量 ROP（没有干净 `mov rdi,rax;ret`，用 `mov rsi,rbx;mov rdi,rax;call rcx` @ `libc+0x87824` + `pop rcx;...;ret` @ `libc+0x10203b`）：

```
pop rdi; "FLAG" ; getenv          # rax = getenv("FLAG") -> value 指针
pop rcx,rbx,rbp,r12; puts@plt ... # rcx = puts
mov rdi,rax; call rcx             # puts(value)
```

### 4. 取 flag

```
=== OUTPUT ===
CTF2{69148d62-00f7-4921-b750-e950281a7ff0}
```

## 失败路线

- **ORW 读 `/flag` 拿到 `flag{flag_test}`**：占位假 flag，不是真实答案（真实 flag 在环境变量）。
- **读 `/proc/self/environ`/`/etc/passwd`**：全空，最小化容器不可读。
- **`system("/bin/sh")`**：seccomp 禁 execve，被 KILL。
- **附件 libc 偏移直接套远程**：open/read/write 差 0x40，导致 ORW 读空（read 跳到错地址）——必须按 `read@got` 低 12 位定版。

## 复现

```bash
# 远程（宿主机）
python solves/hahapwn/exp/getenv_flag.py
```
