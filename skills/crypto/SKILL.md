---
name: ctf-crypto
description: CTF 密码学手法库。RSA/数论、格攻击/HNP、长度扩展攻击、MITM 分组、签名/配置重绑定、PRNG。题面给了 n/e/c 或大整数/密文/签名时调用。
---

# CTF Crypto（密码学）

## 何时进入

- 题面给了 `n,e,c`、大整数、密文、签名、密钥交换或随机数样本。
- 目标是还原明文/私钥/flag。

## 0. 三十秒定位

1. 分清是「算法已给」还是「算法要猜」；给了源码先看实现细节（padding、nonce 处理、默认值）。
2. 大整数先 `factorint` 试分解；看是否小 e（低加密指数）、公共模数、p-q 接近。
3. 签名题看 nonce 是否复用/泄露 MSB；PRNG 题看种子是否可预测（时间、π/e 常数）。

## 1. 手法矩阵（现象 → 手法）

| 现象 | 手法 |
|---|---|
| 小 e（e=3 且明文短） | 低加密指数攻击：`iroot(c, e)` |
| n 可分解（p,q 接近/小因子） | 直接分解；`factordb` / yafu |
| 两密文同 n 不同 e | 共模攻击 |
| nonce 复用（ECDSA/DSA） | `k=(z1-z2)/(s1-s2)` 恢复私钥 |
| nonce MSB 泄露 | HNP 构格 LLL 恢复私钥 |
| 已知 md5(key+msg) 要算 append | 长度扩展攻击（hashpumpy） |
| 输出可拆两半、各依赖独立子密钥 | MITM 分组：64-bit key + numpy searchsorted 匹配 |
| 签名只覆盖部分字段 | 借未签名 header 字段重绑定 |
| 兼容层对缺失字段用默认值 | 默认值即授权 |
| PRNG 用 π/e 常数或时间作种子 | 复现 PRNG 序列 |

## 2. 模板

```python
# 长度扩展攻击（Kali ~/hpvenv/bin/python）
import hashpumpy
# 已知 md5(secret+msg)，要 md5(secret+msg+append)，key 长度不确定时试 k∈[1,31]

# 格攻击 HNP（nonce 泄露）
from sympy import Matrix
# 构格 -> Matrix.lll() 取短向量恢复私钥
```

## 3. 关键坑（沉淀真实失败）

- **secp256k1 域素数 p**：别少写一组 `ffffffff`。
- **Kannan 短向量是 `(e,-s_U,β)`**：注意符号，别写反。
- **sympy `Matrix.lll()` 够快**：不必等 fplll。
- **hashpumpy key 长度**：不确定时试多个 k∈[1,31] 都过。
- **`and eax,0FFFFFFh` 只用低 24 位**：前导 0 要补 7 位。
- **派生密钥要算最终 hex**：不是 seed，是经 PBKDF2/SHA256 后的最终密钥。
- **对称输入骗过验证**：加密/解密 round-trip 验证时两个错误会抵消，用非对称输入实测。

## 4. 完成定义

- **有 flag**：提交解算脚本 + 参数（n/e/p/q/k）+ 中间值 + flag 原文。
- **无 flag**：说明阻塞在「n 分不出 / 格攻击不收 / 算法没识别」，给下一步需要的材料。
