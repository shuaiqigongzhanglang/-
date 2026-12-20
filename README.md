# ctf-agents — 多 Agent CTF 解题项目

面向 CTF 的多 Agent 自动化解题系统。目标是：把「拉题 → 分解 → 并行解题 → 归档」做成一条可复用、可积累的流水线，让每个解题 Agent 通过**手法库注入**跳过从零推导。

> 参照：`prtseek`（2026 黄鹤杯第一，triage/command/solver/writeup 四角色）审计结论见 `docs/prtseek-takeaways.md`。

## 目录结构

```
ctf-agents/
├── README.md               # 本文件
├── CLAUDE.md               # 项目指令（开工流程、分派红线、记忆约定）
├── .gitignore              # 排除二进制/IDA 中间产物
├── .claude/skills/ctf-orchestrate/SKILL.md  # 「开工」入口技能
├── docs/
│   ├── architecture.md     # 系统架构：角色、分派、预算、证据分级
│   └── prtseek-takeaways.md# 参照项目审计的可取之处
├── skills/                 # 手法库（解题 Agent 冷启动的知识注入源）
│   ├── README.md           # 技能文件格式规范
│   ├── env.md              # 通用环境坑（跨题型：SSL/DNS/flag前缀/busybox）
│   ├── seed-patterns.md    # 从旧 patterns.md 迁入的原始手法库
│   ├── pwn/SKILL.md        # 题型：二进制利用
│   ├── web/SKILL.md        # 题型：Web
│   ├── rev/SKILL.md        # 题型：逆向
│   ├── crypto/SKILL.md     # 题型：密码学
│   └── misc/SKILL.md       # 题型：杂项/取证
├── agents/                 # Agent 角色定义 + 分派/归档模板
│   ├── README.md           # 四角色职责与协作
│   ├── solver-templates.md # 解题者分派 prompt 模板（按题型）
│   ├── writeup-template.md # WRITEUP 结构 + 目录规范
│   └── archiver-template.md# 归档者 prompt + 坑回写规则
├── solves/                 # 已解题目归档（solves/<题名>/WRITEUP + exp + flag）
└── scripts/
    └── scan_challenges.py  # 拉题：扫描目录、题型分类、多文件分组、清单输出
```

## 核心设计（一句话）

**四角色流水线**，其中「拉题」与「编排」合并为一个编排者：

```
编排者(orchestrator) ──扫描目录/分解任务──▶ 解题者(solver × N，按角度并行)
        ▲                                          │
        └──────── 归档者(archiver) 回写手法库 ◀─────┘（flag + 手法 + 坑）
```

> **spawn / 收编 / 归档已落地**：`scripts/gen_prompt.py` 生成自包含 prompt，`ctf-orchestrate` skill 驱动 `Agent` 工具并行 spawn，收编按正则提 flag 判 `accepted` / 阻塞。编排闭环见 `.claude/skills/ctf-orchestrate/SKILL.md`。

三个决定成败的机制（详见 `docs/architecture.md`）：

1. **分派「不同角度」而非复制**：同一题派多个 solver，每个拿不同攻击面（如 pwn 拆「栈/堆/格式化/沙箱」）。
2. **手法库注入**：解题 Agent 冷启动时喂入对应题型的手法库，跳过重新推导 —— 系统天花板 = 手法库覆盖率。
3. **证据分级 + 反伪报成功**：`inference → observed → reproduced → accepted`，跑完 ≠ 解出。

## 快速开始

```bash
# 拉题：扫描一个题目目录，产出清单（含题型/保护/目标文件）
python scripts/scan_challenges.py /path/to/challenges --json

# 生成一道题一个角度的自包含 solver prompt（编排者贴进 Agent 工具 spawn）
python scripts/gen_prompt.py solver --name <题名> --category <题型> \
  --angle <角度> --target <目标绝对路径或 URL>

# 触发编排闭环（拉题→分解→并行解题→归档）
#   在 Claude Code 会话里输入 /ctf-orchestrate，或直接说「开工」
```

## 状态

- [x] 建立目录与文档骨架
- [x] 迁入既有手法库（patterns.md → skills/seed-patterns.md）
- [x] 把手 `seed-patterns.md` 拆分成 `pwn/ web/ rev/ crypto/ misc/` 各 SKILL.md，并补「完成定义」
- [x] 拉题脚本扩展（scan_challenges.py：魔数识别 + 题型分类 + 多文件题分组 + 清单输出）
- [x] 编排流程文档化（ctf-orchestrate：逐步含 TaskCreate/Agent 工具调用）
- [x] 解题 Agent 分派模板（agents/solver-templates.md：按题型细化 + 手法库注入）
- [x] 归档 Agent（agents/writeup-template.md + archiver-template.md：WP 结构 + 坑回写循环）
- [x] 一致性修复：目录统一 `solves/`、`.gitignore`、`skills/env.md`（通用环境坑）
- [x] 编排闭环落地（`scripts/gen_prompt.py` 生成自包含 prompt + `ctf-orchestrate` 可执行闭环 + 收编/归档判定）
- [ ] 端到端实测（用一道新题真跑一遍：扫描→分派→解题→归档）
