# 小明的加密器（PWN，Hard）

## 结论

```
CTF2{f80f1efd-4755-4cd0-9e48-38492fcd53c7}
```

考点：ARM 32 位栈溢出 + 后门 `system("/bin/sh")`（ret2text）+ **Thumb 模式位必须置 1** + 溢出字节被 XOR 加密（key 依赖 `rand()`，可预测）。

## 环境与材料

- 目标：CTF2 远程 SSL
- 附件：`pwn`，ARM 32 位 EABI5，no PIE / NX / partial RELRO / no canary

## 解题过程

`sub_107BC` 栈溢出：`src[84]` 在 `[R7+8]`，`n = read(0, buf, size)` 最多 0x200 字节写入，远超 84。溢出写 `src[i] = key ^ buf[i]`，key = `35 * (rand()%5)`，`srand(time(NULL))` 播种。

- saved LR 偏移 = 92 字节（`[R7+0x64]`，`POP {R4,R7,PC}` 取 PC）
- 死代码后门 `sub_108A4`（0x108a4）直接 `system("/bin/sh")`

利用：把 saved LR 覆写为 `0x108a5`（`0x108a4 | 1`，Thumb 位），构造 `buf[i] = key ^ 目标字节`。key 只有 5 取值 {0,35,70,105,140}，用 Kali glibc 的 `rand()`（纯 C、跨架构一致）按 time 窗口预测，逐个尝试。

## 关键坑

- **ARM Thumb 模式位**：`POP {PC}` 加载返回地址时 bit[0] 决定 Thumb/ARM 态。跳 Thumb 函数必须 `addr | 1`，否则 SIGILL。
- **溢出字节被 XOR 加密**：key 依赖 `rand()`，glibc rand 跨架构一致，用 ctypes 调本机 libc 复现（key 5 取值）。

## 复现

```bash
python solves/xiaoming_encryptor/exp/exploit_remote.py
```
