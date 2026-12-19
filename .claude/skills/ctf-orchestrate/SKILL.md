---
name: ctf-orchestrate
description: CTF 多 agent 解题「开工」入口。用户说「开工」或要拉题/解 CTF 题/分派解题时调用，进入四角色编排流程（拉题→分解→并行解题→归档）。
---

# CTF 开工（编排入口）

进入多 agent CTF 解题编排流程。目标是拿到 flag，或明确每个角度的阻塞点。

## 流程

1. **拉题**：确认题目目录，运行 `python scripts/scan_challenges.py <目录>` 产出附件清单（类型/架构/保护）。
2. **分解**：判题型，按「角度」拆子任务：
   - web：①鉴权/越权 ②注入面 ③文件类 ④客户端/JWT
   - pwn：①栈与ROP ②堆 ③格式化/整数 ④沙箱/seccomp
   - rev：①静态定位 ②动态跟输入 ③字节码VM ④反调试
   - crypto：①数论/RSA ②格攻击 ③分组/流密码 ④签名/随机数
3. **分派解题**：每个角度一个 solver（后台 Agent 并行，并发 3–5），prompt 自包含：
   - 绝对路径 / URL / flag 格式 / 已知坑 / 禁止动作 / 已排除路线
   - 注入 `skills/<题型>/SKILL.md` 手法库全文
   - 工具路由：静态 idalib MCP，动态 `bash ~/kali-run.sh '命令'`
4. **归档**：收 flag 后写 `WRITEUP.md + exp/ + flag.txt`，把新坑回写手法库「关键坑」。

## 关键约定

- 手法库格式见 `skills/README.md`，每条必须含「完成定义」。
- 证据分级：inference / observed / reproduced / accepted，跑完 ≠ 解出。
- 未拿到 flag 不算阻塞：交「已排除 + 剩余假设 + 需要的外部条件」。
- 停滞换维度：连续三次无新证据 → 换（源码/运行时/协议/密码学/旁路）。

## 工具

- 拉题：`python scripts/scan_challenges.py <目录>`
- 静态分析：idalib MCP
- 动态/exploit：`bash ~/kali-run.sh '命令'`
