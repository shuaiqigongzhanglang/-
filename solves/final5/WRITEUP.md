# final5（PWN，Hard）

## 结论

```
CTF2{9ccbdf88-dedb-40d9-ad76-83d32c471220}
```

考点：i386 栈溢出 + 栈迁移 + ret2dlresolve（导入表无 puts/write/printf、无 int 0x80 无法 ret2syscall，故走 dlresolve 现场解析 system，libc 版本无关）。

## 环境与材料

- 目标：CTF2 远程 SSL
- 附件：`pwn`，i386，no PIE / NX / partial RELRO / no canary，stripped

## 解题过程

漏洞函数 `0x804845b`：`char buf[0x2a]`，`read(0,buf,0x40)` 溢出 18 字节；`scanf("%s", 0x804a060)` 无界写 `.bss`。

利用链：
1. read 溢出：`"A"*0x2e + p32(PIVOT=0x804ae00) + p32(leave_ret=0x804848b)` → 栈迁移到高位 bss
2. scanf 写入伪造 dlresolve 结构 + ROP 链（`plt0` + 假重定位偏移 `0x1f48`）
3. `_dl_runtime_resolve` 解析出 `system("/bin/sh")`

## 关键坑

- `read@plt=0x8048320` 低字节是空格 → 被 `scanf("%s")` 截断，故 ROP 不经过 read 直接走 plt0。
- 栈迁移必须迁高位（0x804ae00）：system 需 ~1.5KB 栈空间，低位会撞 RELRO 只读区。

## 复现

```bash
python solves/final5/exp/exploit_remote.py
```
