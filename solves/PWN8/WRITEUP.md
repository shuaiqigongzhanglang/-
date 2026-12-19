# PWN8（pwn，1 分）

## 结论
`CTF2{1f006e3b-21fc-473b-b8ff-6ecc9755cf04}`

得分点：可控长度 `read` 栈溢出 → ret2libc（glibc 2.23）。扫描器按字符串误判 rev，实为 PWN。

## 环境与材料
- 目标：CTF2 靶机（SSL）
- 附件：pwn8.zip → `pwn`（x86-64，PIE 关 / NX 开 / partial RELRO / 无 canary，stripped）
- challenge_id：`53f2360a-6de2-436a-bee8-aeb27853968c`
- 远程 libc：glibc 2.23（puts=0x6f6a0 system=0x453a0 binsh=0x18ce57）

## 解题过程
### 1. 信息收集
`sub_4006A9`：`char buf[88]@rbp-0x60; char buf_1[80]@rbp-0xB0; size_t nbytes@rbp-0x8`。`read(0,buf,0x60)` 读 96 字节覆盖 `nbytes`，`read(0,buf_1,nbytes)` 用可控长度溢出。

### 2. 关键偏移
- `buf_1 → return addr` = 0xB8（184）
- 第一次 read 覆盖 `nbytes` = 偏移 88
- gadget：`pop rdi;ret`=0x400793，`ret`=0x400509，`main`=0x40070b，`puts@plt`=0x400520，`puts@got`=0x601018

### 3. 利用
1. 第一次 read：`A*88 + p64(0x200)` 覆盖 nbytes
2. 第二次 read：`A*184 + pop_rdi + puts_got + puts_plt + main` 泄漏 puts
3. `libc_base = puts - 0x6f6a0`，二进栈 `ret + pop_rdi + binsh + system`

### 4. 取 flag
```
CTF2{1f006e3b-21fc-473b-b8ff-6ecc9755cf04}
```

## 失败路线
- 误判为 rev：字符串特征误导，实际是可溢出 PWN。

## 复现
```bash
python solves/PWN8/exp/remote_host.py
```
