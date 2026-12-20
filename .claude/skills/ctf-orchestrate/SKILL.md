---
name: ctf-orchestrate
description: CTF 多 agent 解题「开工」入口。用户说「开工」或要拉题/解 CTF 题/分派解题时调用，进入四角色编排流程（拉题→分解→并行解题→归档）。
---

# CTF 开工（编排入口）

进入多 agent CTF 解题编排流程。目标是拿到 flag，或明确每个角度的阻塞点。

> 本 skill 是**可执行闭环**：确定性部分（扫描、prompt 生成、归档指令）由脚本完成，你（编排者）只需做判断 + spawn。prompt 生成器是 `scripts/gen_prompt.py`（权威模板来源）。

## 职责边界（红线）

你是编排者，**只派发，不解题**。无论题目难度、题型如何，解题一律交给 solver 子 agent，你不亲自下场——不直接调 idalib / kali-run.sh / 写 exp / 跑 payload / 读二进制逆逻辑。

- **简单题**（一眼出 flag）：也走完整「分派 solver → 收编 → 归档」流程，不因「这题我会」而自己解。
- **难题**（solver 卡住 / 未解出）：不亲自上手补，而是换角度重派、换维度（源码/运行时/协议/密码学/旁路）、记录阻塞。
- **你只做**：扫描 → 分解 → 生成 prompt → spawn solver → 收编判 flag → 归档回写。

## 编排流程（逐步，含具体工具调用）

### 第 1 步 拉题

```bash
python scripts/scan_challenges.py <题目目录> --json
```

产出每道题的清单：`name / category / confidence / files[].kind/arch/pie/nx/relro/canary/role`。`role=target` 是要打的目标文件（绝对路径在 `files[].path`）。

### 第 2 步 建任务清单

对每道题 `TaskCreate`：subject=题名；description=题型 + 目标绝对路径 + 保护 + 分派角度。后续 solver 完成/阻塞用 `TaskUpdate` 更新状态。

### 第 3 步 分解 + 分派解题（并行）

对每道题，按题型取角度（`python scripts/gen_prompt.py angles --category <题型>` 列可选角度），每个角度一个 solver：

1. 生成 prompt：
   ```bash
   python scripts/gen_prompt.py solver \
     --name <题名> --category <题型> --angle <角度> \
     --target <目标绝对路径或 URL> [--flag-format <前缀>] [--excluded <已排除路线>]
   ```
2. 把上一步 stdout 原样作为 `prompt`，用 `Agent` 工具 spawn（`subagent_type=general-purpose`，`run_in_background: true`，并发 3–5）。

角度切分（同题多 solver 各取一个，**不复制同一路线**；措辞与 `gen_prompt.py angles` 一致）：
- web：①鉴权/越权 ②注入面(SQLi/SSTI/RCE) ③文件类(上传/包含/反序列化) ④客户端/JWT/加密实现
- pwn：①栈与ROP ②堆 ③格式化/整数 ④沙箱/seccomp
- rev：①静态定位关键函数 ②动态跟踪输入变换 ③字节码VM/自写算法 ④反调试/加壳
- crypto：①数论/RSA ②格攻击 ③分组/流密码 ④签名/随机数
- misc：①隐写 ②流量分析 ③内存/镜像 ④压缩包/杂项

### 第 4 步 收结果（判定 flag / 阻塞）

读 solver 的最终返回，按正则提 flag：

```
(flag\{[^}]+\}|DASCTF\{[^}]+\}|CTF2\{[^}]+\}|NSSCTF\{[^}]+\}|SYC\{[^}]+\}|MYCTF\{[^}]+\})
```

- **命中 → 先过滤假 flag 再判 `accepted`**：
  - 排除占位假 flag（内容含 `flag_test` / `flag{test}` / `not_flag` / `placeholder` / `example`）；
  - 核对前缀符合平台预期（CTF2 靶机应是 `CTF2{...}`，拿到 `flag{...}` 要警惕是占位）；
  - 通过 → 有提交接口的平台先提交验证（见第 5.5 步），否则转第 5 步归档。
- **未命中** → 记「已排除清单 + 剩余假设 + 需要的外部条件」到该题 TaskList；换角度重派，或连续三次无新证据 → 换维度（源码/运行时/协议/密码学/旁路）而非重复同一 payload。

证据分级：`inference → observed → reproduced → accepted`，**跑完 ≠ 解出**。正则命中只是 `observed`，平台提交通过才是 `accepted`。

### 第 5.5 步 平台提交验证（accepted）

CTF2 靶机拿到 flag 后，先提交平台验证，确认 `accepted` 再归档：

```bash
python scripts/ctf2_mcp.py submit <practice_ground_id> <challenge_id> <flag> [--sub-flag-id <id>]
```

- 返回 `correct/accepted/solved=true` → 确认 `accepted`，转第 5 步归档。
- 返回失败/错误 → flag 可能仍是假 flag（占位），回到第 4 步换来源再查（环境变量 `FLAG` / 其他文件）。
- 带容器的题要 `requires_running_target_for_submit=true` 时，先 `ctf2_start_challenge_environment` 再提交。

> 本地目录题（`challenges/` 拉下来的、非平台实时靶机）没有提交接口，跳过此步直接归档。

### 第 5 步 归档 + 回写（必做）

```bash
python scripts/gen_prompt.py archiver --name <题名> --category <题型> \
  --result "<solver 的最终返回原文>"
```

把上一步 stdout 作为 `prompt`，spawn archiver（`subagent_type=general-purpose`），产出：

1. `solves/<题名>/WRITEUP.md + exp/ + flag.txt`（结构见 `agents/writeup-template.md`）
2. 坑回写：**环境/连接坑 → `skills/env.md`**；**题型手法坑 → `skills/<题型>/SKILL.md` 的「关键坑」段**（去重，别重复已有条目）。

## 关键约定

- 手法库格式见 `skills/README.md`；每条必须含「完成定义」。
- solver 是冷上下文，prompt 必须自包含（绝对路径/URL/flag 格式/已知坑/禁止动作/已排除路线）——`gen_prompt.py` 已保证。
- 未拿到 flag 不算阻塞：交「已排除 + 剩余假设 + 需要的外部条件」。
- 并发 3–5：Kali 只有一台 VM，并发跑 gdb/pwntools 会争资源。

## 工具

- 拉题：`python scripts/scan_challenges.py <目录>`
- 生成 prompt：`python scripts/gen_prompt.py solver|archiver|angles ...`
- spawn solver/archiver：`Agent` 工具（general-purpose，后台并行）
- 状态机：`TaskCreate` / `TaskUpdate`
- 静态分析：idalib MCP（由 solver 自己调用）
- 动态/exploit：`bash ~/kali-run.sh '命令'`（由 solver 自己调用）
