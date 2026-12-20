# Agent 角色定义

四个角色，其中「拉题」与「编排」合并为一个编排者。

## 角色表

| 角色 | 触发 | 职责 | 产出 |
|---|---|---|---|
| **orchestrator 编排者** | 新题目落地 / 目录扫描 | 拉题扫描、file/checksec 分类、建 TaskList、按角度分派、盯进度（**只派发，不亲自解题**） | 任务清单 + 分派 prompt |
| **solver 解题者**（×N） | 被分派到一道题的一个角度 | 独立解题（静态 idalib + 动态 kali-run.sh），返回 flag/阻塞 | `flag + 手法 + 坑` |
| **archiver 归档者** | 收到 solver 返回 | 整理 WP + exp，回写 skills/ 手法库 + 记忆索引 | `WRITEUP.md + exp/ + flag.txt` |

## 解题者分派 prompt 模板（自包含，冷启动可用）

> 完整按题型细化的模板 + 角度切分 + 手法库注入方式见 [`solver-templates.md`](solver-templates.md)。下面是通用版速览。

```
你是 CTF {题型} 解题 agent。目标：拿到 flag，或明确阻塞点。

【题目】{题目名 / 绝对路径 / URL}
【flag 格式】{flag{...} 等，从题面反推}
【题型】{web/pwn/rev/crypto/misc}
【已知坑】{父任务已排除的路线、禁止动作、爆破上限}
【工具路由】
  - 静态分析：idalib MCP（idb_open → decompile/disasm）
  - 动态调试/跑 exploit：bash ~/kali-run.sh '命令'（pwntools/gdb/ROPgadget 在 Kali）
【手法库】{注入对应题型 SKILL.md 全文}

【完成定义】
  - 拿到 flag：返回 flag 原文 + 完整获取链 + exp 路径
  - 没拿到：返回「已排除清单 + 剩余假设 + 需要的外部条件」
```

## 归档者模板

> 交付物结构与坑回写流程见 [`writeup-template.md`](writeup-template.md) 和 [`archiver-template.md`](archiver-template.md)。核心是「坑回写」：解完一题 → 把新坑沉淀进 `skills/{题型}/SKILL.md` 的「关键坑」段 → 下一题冷启动自动带上，形成手法库正循环。

## 协作约定

1. **分派给不同角度**，不复制同一路线（见 `docs/architecture.md` 第 2 节）。
2. **子任务继承父任务**的模型/预算/截止时间；父任务已排除的路线写进 prompt。
3. **并发数 3–5**：Kali 只有一台 VM，并发跑 gdb/pwntools 会争资源。
4. **停滞换维度**：连续三次结束检查无新证据 → 换（源码/运行时/协议/密码学/旁路），而非重复同一 payload。

## 已落地

solver / archiver 已落地为：`scripts/gen_prompt.py` 生成自包含 prompt（`solver` / `archiver` 子命令）+ `ctf-orchestrate` skill 驱动 `Agent` 工具后台并行 spawn + `TaskCreate/TaskUpdate` 状态机。编排闭环见 `.claude/skills/ctf-orchestrate/SKILL.md`。
