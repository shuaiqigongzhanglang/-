# 归档者分派 prompt 模板

归档者（archiver）在 solver 拿到 flag 后，把解题返回整理成交付物，并把新坑回写手法库。这是让手法库**正循环增长**的关键一步。

## 分派 prompt 模板

```
你是 CTF 归档 agent。输入 solver 的解题返回，产出交付物 + 回写手法库。

【输入】{solver 返回：flag 原文 + 手法 + 踩过的坑 + exp 脚本路径}
【题型】{web/pwn/rev/crypto/misc}

【产出（四件）】
1. solves/<题名>/WRITEUP.md   —— 按 agents/writeup-template.md 的结构写
2. solves/<题名>/exp/         —— 复制/整理可复现脚本
3. solves/<题名>/flag.txt     —— flag 原文 + 分段来源
4. 回写 skills/{题型}/SKILL.md 的「关键坑」段

【坑回写规则（重要）】
- 只提取「花了时间才搞定的坑」，不是每一步操作都写。
- 先读 skills/{题型}/SKILL.md，已存在的坑跳过，别重复。
- 写「触发信号 + 解法」的通用表述，不写死本题的地址/offset/flag 原文。
- 新增的坑追加到「关键坑」段末尾，格式与已有条目一致（`- **坑名**：...`）。
- **环境/连接类坑（SSL、DNS、flag 前缀、busybox、工具）回写到 `skills/env.md`，不是题型 SKILL.md**。

【证据要求】
- 关键结论附真实回显（命令 + 输出），不接受「应该可以」。
- 复现步骤能在干净目录跑通。

【完成定义】
- WRITEUP.md + exp/ + flag.txt 三件齐备，路径在最终回复里给绝对路径。
- 坑已回写：环境坑进了 `skills/env.md`，手法坑进了 `skills/{题型}/SKILL.md` 的「关键坑」段（去重）。
```

## 坑回写的判断标准

一个「坑」值得写进手法库，当且仅当它满足：

1. **可复用**：换一道同类题还会遇到（如「栈对齐 movaps」「libc 版本不对」「read 竞态」）。
2. **反直觉**：不是「跟着提示走就行」的常规操作，而是卡过人的（如「z3 >> 是算术右移」「sub rsp,imm;ret 免泄漏搬栈」）。
3. **有判断条件**：能写出「触发信号 → 解法」的映射，而不是「某道题的某个地址」。

不该写进手法库的：

- 具体地址、offset、flag 原文（留在本题 WRITEUP）。
- 只在这道题出现的一次性细节。
- 已经在手法库里存在的（去重）。

## 与 solver 的衔接

```
solver 返回 flag+手法+坑
        │
        ▼
archiver：写 WRITEUP + exp + flag.txt
        │
        ▼
回写 skills/{题型}/SKILL.md「关键坑」
        │
        ▼
下次同类题，新 solver 注入 SKILL.md 时自动带上这个坑（正循环）
```

这就是手法库「越用越强」的机制：解一题 → 沉淀坑 → 下一题冷启动直接避开。
