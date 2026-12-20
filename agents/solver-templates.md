# Solver 分派 prompt 模板

> **脚本 `scripts/gen_prompt.py` 是本模板的可执行权威实现**（`solver` 子命令）。编排者分派时直接跑它生成自包含 prompt，不要手工拼。本文件是说明 + 角度切分表来源，模板文本若与脚本不一致以脚本为准。

编排者分派 solver 时用下面的模板生成 prompt。**子 agent 冷上下文（不继承主会话），模板必须自包含**：路径、flag 格式、工具路由、完成定义都要写死，别让 solver 猜。

## 基础模板（填占位符）

```
你是 CTF {题型} 解题 agent，目标：拿到 flag，或明确阻塞点。

【题目】{题目名}
【目标】{绝对路径 / URL / nc host port}
【flag 格式】{flag{ / DASCTF{ / CTF2{ / NSSCTF{ / SYC{ ...}
【题型】{web/pwn/rev/crypto/misc}

【第一步：读手法库】必读 skills/{题型}/SKILL.md，严格按它的「手法矩阵 + 关键坑 + 完成定义」执行，别从零试。

【工具路由】
- 静态分析：idalib MCP（idb_open → decompile/disasm）
- 动态调试 / 跑 exploit：bash ~/kali-run.sh '命令'（pwntools/gdb/ROPgadget 在 Kali VM）
- 扫描附件：python scripts/scan_challenges.py <目录>

【已知约束】
- 父任务已排除的路线：{已排除}
- 禁止动作：{不可逆写 / 爆破上限 500 / 不碰非题目目标}
- 一次性服务：连接断开状态重置，脚本要一次跑通。

【证据要求】
- 每个关键结论附真实回显（命令 + 输出），不接受「应该可以」。
- 验证等级：inference → observed → reproduced → accepted，跑完 ≠ 解出。

【完成定义】
- 拿到 flag：返回 flag 原文 + 完整获取链 + exp 脚本路径。
- 没拿到：返回「已排除清单 + 剩余假设 + 需要的外部条件」。未拿到 flag 本身不算阻塞。
```

## 按题型的配置

| 题型 | 注入 skill | 分派角度（同题多 solver 各取一个，措辞与 `gen_prompt.py` 一致） | 工具强调 |
|---|---|---|---|
| pwn | `skills/pwn/SKILL.md` | ①栈与ROP ②堆 ③格式化/整数 ④沙箱/seccomp | kali-run.sh（gdb/pwntools/ROPgadget） |
| rev | `skills/rev/SKILL.md` | ①静态定位关键函数 ②动态跟踪输入变换 ③字节码VM/自写算法 ④反调试/加壳 | idalib + kali（ltrace/strace） |
| web | `skills/web/SKILL.md` | ①鉴权/越权 ②注入面(SQLi/SSTI/RCE) ③文件类(上传/包含/反序列化) ④客户端/JWT/加密实现 | kali（curl/ffuf/sqlmap） |
| crypto | `skills/crypto/SKILL.md` | ①数论/RSA ②格攻击 ③分组/流密码 ④签名/随机数 | python + 已装库 |
| misc | `skills/misc/SKILL.md` | ①隐写 ②流量分析 ③内存/镜像 ④压缩包/杂项 | kali（binwalk/zsteg/tshark/volatility） |

## 编排者分派步骤

1. `python scripts/scan_challenges.py <目录> --json` 拿清单（题型/文件/保护）。
2. 按题型 + 角度，为每个 solver 填模板（一个 solver 一个角度）。
3. 用 `Agent` 工具后台并行 spawn（`run_in_background: true`，并发 3–5）。
4. 收结果：有 flag → 交归档（step 5）；阻塞 → 记「已排除」喂给下一轮，换维度重派。

## 手法库注入的两种方式

- **方式 A（推荐）**：让 solver 自己 `Read skills/{题型}/SKILL.md`。子 agent 有 Read 工具、且项目文件在其 cwd 下时，冷上下文也能读。
- **方式 B（兜底）**：solver 环境读不到项目文件时，编排者先把 SKILL.md 全文贴进 `{手法库}` 占位符再派。

## 红线

- **不同角度，不复制**：同一题的多个 solver 必须拿不同攻击面。
- **硬信息写死**：绝对路径、URL、flag 格式、已排除路线。
- **未拿到 flag 不算阻塞**：要交「已排除 + 还差什么」，连续三次无新证据 → 换维度。
