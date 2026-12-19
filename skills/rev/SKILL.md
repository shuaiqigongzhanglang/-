---
name: ctf-rev
description: CTF 逆向手法库。静态定位、动态跟输入变换、字节码 VM + z3 反解、标准算法识别（TEA/PRESENT）、OLLVM 平坦化、APK/证书派生密钥。附件是 ELF/PE/APK/pyc 且要求输入正确序列时调用。
---

# CTF Rev（逆向）

## 何时进入

- 附件是 ELF/PE/APK/pyc，题面要求「输入正确序列 / 校验通过 / 求 flag」。
- 目标是还原算法或绕过校验，不是通读整个二进制。

## 0. 三十秒定位

```bash
file ./chall                       # 架构、加壳
strings -a -n 6 ./chall | grep -iE 'flag|pass|key|correct|wrong' | head
./chall                            # 跑一遍看输入输出行为
# 动态跟行为：ltrace/strace 看调了哪些函数、比较了什么
# 有符号直接找 main；无符号找 entry -> __libc_start_main 的第一个参数
```

## 1. 手法矩阵（现象 → 手法）

| 现象 | 手法 |
|---|---|
| 自写字节码/VM 解释器 | 还原 opcode handler → 符号执行/z3 反解输入；全可逆则反向执行 |
| OLLVM 平坦化（大量 switch/dispatcher） | 找真实块、还原控制流；或符号执行 + z3 |
| 标准算法魔数（0x9E3779B9 等） | 识别 TEA/XTEA/RC4/PRESENT 直接套解，别硬逆 |
| 状态机/协议校验 | z3 反解隐藏常量（MULT/ROT/MASK），预测下一状态 |
| APK | jadx 看 Java 层 + so 层；证书/签名派生密钥离线复现 |
| .pyc | pycdc/pycdas 反编译 |
| WoW64 / Heaven's Gate / 反调试 | 先过反调试，再按 x64/x86 分别看 |
| 校验通过才出 flag | 找比较点（strcmp/memcmp/异或），patch 或逆推正确输入 |

## 2. 模板

```python
# 逆向出算法后用 z3 反解的标准姿势
from z3 import *
# 注意：BitVec 的 >> 是算术右移，循环移位必须用 z3.RotateLeft/RotateRight
s = Solver()
x = [BitVec(f'x{i}', 8) for i in range(n)]
s.add(约束...)
s.check(); m = s.model()
print(bytes([m[x[i]].as_long() for i in range(n)]))
```

## 3. 关键坑（沉淀真实失败）

- **z3 `>>` 是算术右移**（符号扩展）：循环移位别手写 `(x<<n)|(x>>(8-n))`，用 `z3.RotateLeft/RotateRight`。
- **对称输入骗过验证**：用对称输入验证算法时，两个错误会抵消（如「v1先/v0后 + 写回交换」都错但结果对）；必须用 gdb 实测非对称输入。
- **PIE stripped 下 gdb 断点乱飞**：`set disable-randomization on` 固定基址，按「基址+偏移」下断。
- **VM 寄存器位宽**：32 位 ROL 作用于整 32 位，别截成 8 位。
- **指令 tag 字符串与 opcode 整型混用**：VM 反解时 tag 用字符串、opcode 用整数会静默跳过某些指令，统一类型。
- **TEA v0 先更新、写回不交换**：不同实现细节不同，先确认轮函数顺序，别硬套模板。
- **环形读值易错**：OCR/ASCII 读环形序列都读成假的旋转序列，用字节级解析。
- **jadx zip64 报错**：`invalid zip64 extra data field` 用 Python `zipfile` extractall 绕过。
- **别信 BACKUP_...B64**：可能是假 flag 占位。

## 4. 完成定义

- **有 flag**：提交还原的算法逻辑 + 解算脚本（exp.py）+ flag 原文 + 关键地址/魔数。
- **无 flag**：说明阻塞在「VM 没还原 / 反调试过不去 / 算法识别不出」，给下一步需要的材料（缺符号、缺样本、缺时间）。
