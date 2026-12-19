# Babyret（pwn，1 分）

## 结论
`CTF2{cd3c3ef7-5af5-40de-afc0-7a0e6e09f527}`

得分点：i386 栈溢出 + 栈迁移 + **ret2dlresolve**（无 `puts/write/printf` 泄漏函数，libc 版本无关）。

## 环境与材料
- 目标：CTF2 靶机（SSL）
- 附件：babyret.zip → `pwn`（**i386 32位**，PIE 关 / NX 开 / partial RELRO / 无 canary，stripped）
- challenge_id：`c4c448c7-08d5-409a-9256-9c5dd22017c9`

## 解题过程
### 1. 信息收集
`sub_804845B`：`buf@ebp-0x2a`，`read(0,buf,0x40)` 读 64 字节 → 22 字节溢出（saved ebp @+42，返回地址 @+46）。随后 `scanf("%s", 0x804A060)` 无限长写入 .bss。导入仅 `read/scanf/__libc_start_main/__gmon_start__`，无泄漏函数 → 走 ret2dlresolve。

### 2. 关键坑
- **偏移是 46 不是 60**：`sub esp,0x38` 分配 56 字节，但 buf 实际在 `[ebp-0x2a]`。
- **动态链接器栈空间不足**：链放 .bss 低位（0x804a060）会撞 RELRO 边界只读页，`_dl_fixup` 在 `push` 处 SIGSEGV；先 pivot 到高位 `.bss`（0x804a900）留 ~2KB 可写栈。

### 3. 利用
- `leave;ret`=0x804848b，plt0=0x8048310，pivot=0x804a900。
- stage1：`A*42 + p32(pivot) + p32(leave_ret) + B*14`（64 字节）
- stage2：scanf 写无空白链 + `Ret2dlresolvePayload(system, "/bin/sh")`，触发 resolver → `system("/bin/sh")`。

### 4. 取 flag
```
CTF2{cd3c3ef7-5af5-40de-afc0-7a0e6e09f527}
```

## 复现
Kali 网络断时走宿主机 TCP relay：
```bash
# 宿主机：python solves/Babyret/exp/relay.py 10000  (转发 117.21.200.176:9997)
# Kali：bash ~/kali-run.sh solves/Babyret/exp/exp_kali.sh
```
