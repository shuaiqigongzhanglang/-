# repeater2（pwn，1 分）

## 结论
`CTF2{519f6427-737e-4fc9-95ef-104f5a866cb7}`

得分点：栈溢出 + canary 泄漏 + ret2libc（glibc 2.23）。**与第一批 repeater 是同一个二进制**（BuildID 相同，平台重复导入），直接复用 exp。

## 环境与材料
- 目标：CTF2 靶机（SSL）
- 附件：repeater.zip → `repeater`（x86-64，PIE 关 / NX 开 / partial RELRO / canary 开，stripped）
- challenge_id：`40106d6e-35ac-4017-8685-c29148a12f65`

## 解题过程
### 1. 复用判断
`file` 对比 BuildID 与第一批 repeater 完全一致（`36b059...`）→ 同一二进制，exp 复用。

### 2. 利用
- 泄漏 canary：`A*40 + B` 覆盖 canary 低字节，puts 越界吐 7 字节。
- 泄漏 puts：`pop rdi(0x400933) + puts@got(0x601018) + puts@plt(0x400610) + main(0x4007d9)`。
- glibc 2.23：puts=0x6f6a0 / system=0x453a0 / binsh=0x18ce57。
- 三进栈 `system("/bin/sh")`（链前塞 `ret` 0x4005f9 对齐）。

### 3. 取 flag
```
CTF2{519f6427-737e-4fc9-95ef-104f5a866cb7}
```

## 复现
```bash
python challenges/repeater2/remote_host.py
```
