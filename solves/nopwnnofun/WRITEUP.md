# nopwnnofun（PWN，Hard）

## 结论

```
CTF2{f3a0d835-471e-4e2e-a252-38cd58a5b8c6}
```

考点：有符号 size 比较绕过（`-ffffff00` 触发 256 字节读）+ 栈地址泄漏 + ret2shellcode（**NX 关闭**）。

## 环境与材料

- 目标：CTF2 远程 SSL（`*.env.ctf2.wetolink.com:9997`）
- 附件：`nopwnnofun`，ELF x86-64 stripped，**no PIE / NX disabled / partial RELRO / no canary**（checksec 实测，不信题面）

## 解题过程

### 1. 信息收集

```bash
checksec --file=nopwnnofun   # NX disabled（栈可执行），这是关键
```

两条漏洞组合：

1. **栈地址泄漏**（"give your data"）：`memset` 32 字节缓冲后 `read(0,buf,0x20)` 读满 32 字节无 NUL 终止，`strdup`+`printf("check it, %s")` 把 `saved rbp`（main 帧指针）泄漏 6 字节。
2. **有符号 size 比较**（"input content"）：size 由 `strtol(...,16)` 解析，`cmp rdx(0x40),rax; cmovle rax,rdx`（有符号 `<=`）封顶 64。输入 `-ffffff00` → 低 32 位 0x100=256，通过 `!=0` 检查、跳过封顶，`read(0,buf,256)` 溢出 main 的 80 字节缓冲。

### 2. 假设与验证

- 没有 `jmp rsp`/`call rsp`（只有 `jmp rax`/`call rax`，main 尾部 `mov eax,0` 清 rax 无法用）→ 不用 ret2reg，改用「泄漏栈地址 + 直接 ret 到缓冲」。
- NX 关闭 → shellcode 直接放栈执行。

### 3. 利用

- 泄漏 `rbp_main` → `buf = rbp_main - 0x50`（main 缓冲 `[rbp-0x50]`）。
- 溢出偏移 88 = 80 字节缓冲 + 8 字节 saved rbp。
- payload = `shellcode(48B) + "A"*(88-48) + p64(buf)`。
- main `leave;ret` 跳到栈上 shellcode → `execve("/bin/sh")`。

### 4. 取 flag

```
bye~
CTF2{f3a0d835-471e-4e2e-a252-38cd58a5b8c6}
```

## 失败路线

- **溢出后立刻 `sendline` 命令**：256 字节 `read` 把命令一起吞进缓冲 → `sleep(0.5)` 等 read 只吃 payload、execve 完成再发命令。
- **泄漏 low byte 为 0x00 截断**：`rbp` 低字节可能 0x00 导致泄漏短于 6 字节 → 重试循环（20 次）。

## 复现

```bash
python solves/nopwnnofun/exp/exploit_remote.py
```
