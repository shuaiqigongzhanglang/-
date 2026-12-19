# PWN13（pwn，1 分）

## 结论
`CTF2{6154547f-a2cf-4aff-9911-8a53f88b073f}`

得分点：静态链接 `memcpy` 栈溢出（恰好 16 字节）+ ret2syscall + 栈迁移。

## 环境与材料
- 目标：CTF2 靶机（SSL）
- 附件：pwn13.zip → `pwn13`（x86-64 **静态链接**，PIE 关 / NX 开 / partial RELRO / 无 canary，not stripped）
- challenge_id：`77b5a98b-6c25-4cb4-90e3-cb1b6d35745e`

## 解题过程
### 1. 信息收集
`playgame`：`scanf("%d%d%d")` → `n0x310 = a+b+c+864`（无符号比较，须 1..0x310）→ `malloc(n0x310)` → `read(0,buf,n0x310)` → `xx()` 里 `memcpy(栈[768], buf, n0x310)`。取 `a+b+c=-80`（如 `0 0 -80`）得 `n0x310=784=0x310`，溢出恰好 16 字节 = saved rbp + 返回地址。返回地址在缓冲起始偏移 776。

### 2. 利用
无 `/bin/sh`/`system` 后门，走 ret2syscall + 栈迁移：
- pivot：`haha` 函数体的 `sub rsp,0x300; ret`（0x4009b9），把 ROP 链搬回已在栈上的 payload。
- 两段：`read(0, .bss, 8)` 写入 `/bin/sh` → `execve("/bin/sh",0,0)`。

### 3. Gadget（静态链接固定地址）
| 用途 | 地址 |
|---|---|
| 栈迁移 `sub rsp,0x300;ret` | 0x4009b9 |
| pop rax / pop rdi / pop rsi / pop rdx | 0x41f854 / 0x401756 / 0x401877 / 0x442d06 |
| syscall | 0x46f7b5 |
| .bss（存 /bin/sh） | 0x6cc000 |

### 4. 取 flag
```
CTF2{6154547f-a2cf-4aff-9911-8a53f88b073f}
```

## 复现
```bash
python challenges/PWN13/remote_host.py
```
