# repeater（pwn，1 分）

## 结论
`CTF2{07b1efac-b93c-4ce0-a2a7-28fb2e2340d1}`

得分点：`read` 栈溢出 + canary 泄漏（覆盖低字节）+ ret2libc（glibc 2.23）。

## 环境与材料
- 目标：CTF2 靶机（SSL）
- 附件：`repeater`（ELF x86-64，PIE 关 / NX 开 / partial RELRO / **canary 开**，stripped）
- challenge_id：`7a9c0e95-f139-4e5b-b8b8-d2cd4bde3ca3`
- 远程 libc：`libc6_2.23-0ubuntu11.3_amd64`（puts=0x6f6a0 / system=0x453a0 / str_bin_sh=0x18ce57）

## 解题过程
### 1. 信息收集
`main` 循环：`read(0, buf, 0x100)` 读入 40 字节栈缓冲（`rbp-0x30`），`puts(buf)`，`scanf("%d")` 决定是否继续。栈布局：`buf`@0 / `canary`@0x28 / `saved rbp`@0x30 / `ret`@0x38。

### 2. 假设与验证
- 泄漏 canary：发 `A*40 + B`，覆盖 canary 低字节（0x00），`puts` 越界吐出 canary 剩余 7 字节。
- 泄漏 puts：`pop rdi; puts@got; puts@plt; main`，`puts(puts@got)` 打真实地址。
- 判 libc 版本：泄漏 puts 低 12 位 = `0x6a0`，用 libc.rip 查得 `libc6_2.23`（**puts=0x6f6a0 非 0x6f690**）。

### 3. 利用
gadget（No PIE）：`pop rdi;ret`=0x400933，`ret`=0x4005f9（栈对齐），`main`=0x4007d9，`puts@plt`=0x400610，`puts@got`=0x601018。
三阶段：泄漏 canary → 泄漏 puts 得 base → `system("/bin/sh")`（链前加 `ret` 对齐 movaps）。

### 4. 取 flag
```
CTF2{07b1efac-b93c-4ce0-a2a7-28fb2e2340d1}
```

## 失败路线
- 用本地 Kali glibc 2.43 偏移（puts=0x81e20）打远程：版本不符，会崩。改用 2.23 偏移。

## 复现
```bash
python challenges/repeater/remote_host.py
```
