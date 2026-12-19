# mvmp（pwn，1 分）

## 结论
`CTF2{9e78b4d0-bcec-4435-8f11-4940723b01c6}`

得分点：VM 保护题——逆向 `vvmm` 的 vm 指令集，利用 vm 栈缓冲区溢出，注入 `execve("/bin/sh")` 的 vm 字节码（无需 host 泄漏/libc）。

## 环境与材料
- 目标：CTF2 靶机（SSL）
- 附件：mvmp.zip → 嵌套 zip → `vvmm`（x86-64 PIE vm 解释器）+ `vmcode`（474 字节 vm 字节码）
- challenge_id：`ca4d2383-1eeb-469b-813f-784721f6fb50`

## 解题过程
### 1. 逆向 vm
`vvmm` 用 `s[12]` 结构体（IP/r0..r5/SP/flag）解释 mmap 的 RWX 区域。指令编码 `opcode=(case<<2)|type`，type=低 2 位：type0=3 字节 BE imm24、type1=1 字节 reg、type2=2 字节 reg,reg、type3=1 字节 reg+4 字节 LE imm32。

关键 opcode：`0xd0`（case 52）= `syscall(sysno, code+r0, r1, r2, ...)`——把 r0 当 `code_base+r0` 指针，r1/r2 直接传（可设 NULL argv/envp）。

### 2. vmcode 逻辑
```
write(1,"What's your name?\n")
read(0, 0x2FFC4, 80)     # 写入 24 字节 vm 栈缓冲 -> 溢出
write(1,"hello "+name)
exit(0)
```

### 3. 利用
1. Stage 1（60 字节溢出）：覆盖 `get_name` 返回地址 → `0xbb`（vmcode 的 read wrapper），重定向其返回 → `0x200`（注入代码地址），并填 fd/dest/count。
2. Stage 2：重定向的 read 把注入的 vmcode 写到 `code+0x200` 并跳转执行。
3. 注入 vmcode：`mov r0,0x216; mov r1,0; mov r2,0; syscall 59`（用 `0xd0` opcode）+ `/bin/sh\0`。

### 4. 取 flag
```
CTF2{9e78b4d0-bcec-4435-8f11-4940723b01c6}
```

## 复现
```bash
python solves/mvmp/exp/remote_host.py
```
