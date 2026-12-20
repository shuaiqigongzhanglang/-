# Approoooooooaching（PWN，Hard）

## 结论

```
CTF2{477e13e0-2ce3-4449-a8e9-1ff2665ae259}
```

考点：brainfuck 变体解释器的 tape 指针（signed int）**无下界检查** → 越界读写栈上返回地址 → 单字节部分覆写 ret2win（后门 `system("/bin/sh")`）。

## 环境与材料

- 目标：CTF2 远程 SSL（`*.env.ctf2.wetolink.com:9997`）
- 附件：`bf`（publibc_1.zip），x86-64，PIE / NX / full RELRO / canary，stripped

## 解题过程

程序是菜单驱动的 esolang 解释器（1=分配堆缓冲，2=读源码，3=编译，4=执行）。指令：`!`右移 / `i`左移 / `$`+1 / `#`-1 / `x`putchar / `y`getchar / `*``@`循环。

choice 4 在**栈上**分配 0x20010 字节 tape，执行器 tape 指针是 signed int，只查上界 `<=0xFFFE`，**无下界检查**。`i`（左移）可把指针移到负数索引，读写 `sub_151D` 自己的栈帧。

- `sub_151D` 返回地址 = `tape_base - 8` = tape 索引 -4（低字节 `0xa7`）
- 后门 `system("/bin/sh")` @ `0x19d8`

利用：`iiii`（4×左移到索引 -4）+ `$`×54（把返回地址低字节 0xa7+54=0xdd）→ 跳 `0x19dd`（跳过 `push rbp`，保证 `call system` 时 rsp%16==0）。

## 关键坑

- 跳 `0x19d8` 入口会因 `push rbp` 使 `call system` 前 rsp%16==8 → glibc movaps 崩；必须跳 `0x19dd` 跳过 prologue。
- 无需泄漏 PIE（单字节部分覆写，跨页共享高位）、无需 libc、无需碰 canary。

## 复现

```bash
python solves/Approoooooooaching/exp/exploit_remote.py
```
