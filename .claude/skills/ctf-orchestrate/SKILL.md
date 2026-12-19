---
name: ctf-orchestrate
description: CTF 多 agent 解题「开工」入口。用户说「开工」或要拉题/解 CTF 题/分派解题时调用，进入四角色编排流程（拉题→分解→并行解题→归档）。
---

# CTF 开工（编排入口）

进入多 agent CTF 解题编排流程。目标是拿到 flag，或明确每个角度的阻塞点。

## 编排流程（逐步，含具体工具调用）

### 第 1 步 拉题

```bash
python scripts/scan_challenges.py <题目目录> --json
```

产出每道题的清单：`name / category / confidence / files[].kind/arch/pie/nx/relro/canary/role`。`role=target` 是要打的目标文件（绝对路径在 `files[].path`）。

### 第 2 步 建任务清单

对每道题 `TaskCreate`：subject=题名；description=题型 + 目标绝对路径 + 保护 + 分派角度。

### 第 3 步 分解 + 分派解题

按题型和角度拆子任务，每个角度一个 solver（`Agent` 工具，`run_in_background: true`，并发 3–5）。角度切分：

- web：①鉴权/越权 ②注入面 ③文件类 ④客户端/JWT
- pwn：①栈与ROP ②堆 ③格式化/整数 ④沙箱/seccomp
- rev：①静态定位 ②动态跟输入 ③字节码VM ④反调试
- crypto：①数论/RSA ②格攻击 ③分组/流 ④签名/随机数
- misc：①隐写 ②流量 ③内存 ④压缩包

solver 的 prompt 按 `agents/solver-templates.md` 填，必须自包含（绝对路径/URL/flag 格式/已知坑/禁止动作/已排除路线），并要求 solver **先读 `skills/env.md` + `skills/<题型>/SKILL.md`**。

### 第 4 步 收结果

- solver 返回 flag → 转第 5 步归档。
- solver 返回阻塞（「已排除 + 还差什么」）→ 记入该题 TaskList，换角度重派；连续三次无新证据 → 换维度（源码/运行时/协议/密码学/旁路）。

### 第 5 步 归档 + 回写（必做）

按 `agents/archiver-template.md`：

1. `solves/<题名>/WRITEUP.md + exp/ + flag.txt`
2. 新坑回写：**环境/连接坑 → `skills/env.md`**；**题型手法坑 → `skills/<题型>/SKILL.md` 的「关键坑」段**（去重，别重复已有条目）。

## 关键约定

- 手法库格式见 `skills/README.md`；每条必须含「完成定义」。
- 证据分级：inference / observed / reproduced / accepted，跑完 ≠ 解出。
- 未拿到 flag 不算阻塞：交「已排除 + 剩余假设 + 需要的外部条件」。
- 并发 3–5：Kali 只有一台 VM，并发跑 gdb/pwntools 会争资源。

## 工具

- 拉题：`python scripts/scan_challenges.py <目录>`
- 静态分析：idalib MCP
- 动态/exploit：`bash ~/kali-run.sh '命令'`
