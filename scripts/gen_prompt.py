#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CTF solver / archiver dispatch prompt generator.

Turns the markdown templates under agents/ (solver-templates.md,
archiver-template.md) into something executable: the orchestrator (main
session) uses this to produce a *self-contained* prompt, then feeds it straight
into the Agent tool to spawn a sub-agent. Sub-agents start cold (no inherited
context), so the prompt must hard-code path / flag prefix / tool routing /
completion definition.

Usage:
    # solver prompt (one angle of one challenge)
    python gen_prompt.py solver --name final5 --category pwn \\
        --angle 栈与ROP --target C:/Users/root/ctf-agents/challenges/final5/pwn

    # solver prompt with explicit flag prefix + already-excluded routes
    python gen_prompt.py solver --name X --category web --angle 注入面 \\
        --target http://... --flag-format "DASCTF{" --excluded "SQLi 无果"

    # archiver prompt, appending the solver's return
    python gen_prompt.py archiver --name final5 --category pwn --result-file solver.txt

    # list the angles for a category
    python gen_prompt.py angles --category pwn

This file is the *authoritative* template source; the .md files are docs.
"""
import argparse
import sys
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def _force_utf8():
    # On Windows the console codepage may be GBK; prompt text is Chinese and
    # must reach the orchestrator as UTF-8 (via pipe/redirect). Reconfigure both
    # stdout (prompts) and stderr (error messages). No-op elsewhere.
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream.encoding and stream.encoding.lower() not in ("utf-8", "utf8"):
                stream.reconfigure(encoding="utf-8")
        except Exception:
            pass


# ---------------- angle split table (mirrors agents/solver-templates.md) ----------------
# category -> injected skill + tool routing + 4 angles
TYPE_CFG = {
    "pwn": {
        "skill": "skills/pwn/SKILL.md",
        "tools": "- 静态分析：idalib MCP（idb_open → decompile/disasm）\n"
                 "- 动态调试 / 跑 exploit：bash ~/kali-run.sh '命令'（pwntools/gdb/ROPgadget 在 Kali VM）",
        "angles": ["栈与ROP", "堆", "格式化/整数", "沙箱/seccomp"],
    },
    "rev": {
        "skill": "skills/rev/SKILL.md",
        "tools": "- 静态分析：idalib MCP（idb_open → decompile/disasm）\n"
                 "- 动态跟踪：bash ~/kali-run.sh '命令'（ltrace/strace/gdb 在 Kali VM）",
        "angles": ["静态定位关键函数", "动态跟踪输入变换", "字节码VM/自写算法", "反调试/加壳"],
    },
    "web": {
        "skill": "skills/web/SKILL.md",
        "tools": "- 请求/爆破：bash ~/kali-run.sh '命令'（curl/ffuf/sqlmap 在 Kali VM）\n"
                 "- 源码审计：直接 Read 附件源码",
        "angles": ["鉴权/越权", "注入面(SQLi/SSTI/RCE)", "文件类(上传/包含/反序列化)", "客户端/JWT/加密实现"],
    },
    "crypto": {
        "skill": "skills/crypto/SKILL.md",
        "tools": "- 本地脚本：python（宿主机，或 bash ~/kali-run.sh 'python ...'）\n"
                 "- 数论库：gmpy2 / sympy / sage（Kali）",
        "angles": ["数论/RSA", "格攻击", "分组/流密码", "签名/随机数"],
    },
    "misc": {
        "skill": "skills/misc/SKILL.md",
        "tools": "- 取证/隐写：bash ~/kali-run.sh '命令'（binwalk/zsteg/tshark/volatility 在 Kali VM）",
        "angles": ["隐写", "流量分析", "内存/镜像", "压缩包/杂项"],
    },
}

# flag prefix hint (from skills/env.md, cross-platform)
DEFAULT_FLAG_HINT = (
    "按平台判断：flag{ / DASCTF{ / CTF2{ / NSSCTF{ / SYC{ / MYCTF{ ..."
    "（从题面/附件/已知信息反推，别死磕 flag{）"
)

# ---------------- solver prompt template (self-contained) ----------------
SOLVER_TEMPLATE = """你是 CTF {category} 解题 agent。目标：拿到 flag，或明确阻塞点。

【题目】{name}
【目标】{target}
【flag 格式】{flag_format}
【题型】{category}

【你的分派角度】{angle}
{other_angles_note}

【第一步：读手法库】必读 {skill} 和 skills/env.md，严格按它们的「手法矩阵 + 关键坑 + 完成定义」执行，别从零试。

【工具路由】
{tools}
- 扫描附件：python scripts/scan_challenges.py <目录>

【已知约束】
- 父任务已排除的路线：{excluded}
- 禁止动作：不做不可逆写；爆破上限 500 次；不碰非题目目标。
- 一次性服务：连接断开状态重置，脚本要一次跑通。

【证据要求】
- 每个关键结论附真实回显（命令 + 输出），不接受「应该可以」。
- 验证等级：inference → observed → reproduced → accepted，跑完 ≠ 解出。

【完成定义】
- 拿到 flag：返回 flag 原文 + 完整获取链 + exp 脚本路径。
  - 交叉验证 flag 来源：/flag、/flag.txt、环境变量 FLAG、/proc/1/environ 多处一起看；排除占位假 flag（如 flag{{flag_test}}、flag{{test}}、not_flag、placeholder）；确认前缀符合题面/平台预期。
- 没拿到：返回「已排除清单 + 剩余假设 + 需要的外部条件」。未拿到 flag 本身不算阻塞。
"""

# ---------------- archiver prompt template (mirrors agents/archiver-template.md) ----------------
ARCHIVER_TEMPLATE = """你是 CTF 归档 agent。输入 solver 的解题返回，产出交付物 + 回写手法库。

【输入】solver 的解题返回（flag 原文 + 手法 + 踩过的坑 + exp 脚本路径）：
{solver_output}

【题目】{name}
【题型】{category}

【产出（四件）】
1. solves/{name}/WRITEUP.md   —— 按 agents/writeup-template.md 的结构写
2. solves/{name}/exp/         —— 复制/整理可复现脚本
3. solves/{name}/flag.txt     —— flag 原文 + 分段来源
4. 回写 skills/{category}/SKILL.md 的「关键坑」段

【坑回写规则（重要）】
- 只提取「花了时间才搞定的坑」，不是每一步操作都写。
- 先读 skills/{category}/SKILL.md，已存在的坑跳过，别重复。
- 写「触发信号 + 解法」的通用表述，不写死本题的地址/offset/flag 原文。
- 新增的坑追加到「关键坑」段末尾，格式与已有条目一致（`- **坑名**：...`）。
- 环境/连接类坑（SSL、DNS、flag 前缀、busybox、工具）回写到 skills/env.md，不是题型 SKILL.md。

【证据要求】
- 关键结论附真实回显（命令 + 输出），不接受「应该可以」。
- 复现步骤能在干净目录跑通。

【完成定义】
- WRITEUP.md + exp/ + flag.txt 三件齐备，路径在最终回复里给绝对路径。
- 坑已回写：环境坑进 skills/env.md，手法坑进 skills/{category}/SKILL.md 的「关键坑」段（去重）。
"""


def _require_category(category):
    if category not in TYPE_CFG:
        sys.exit(f"[error] unknown category '{category}'. valid: {', '.join(TYPE_CFG)}")
    return TYPE_CFG[category]


def _angle_note(angles, chosen):
    others = [a for a in angles if a != chosen]
    if not others:
        return "（本角度为唯一分派，无其他 solver 并行）"
    return "同题其他 solver 分别负责：" + "、".join(others) + \
           " —— 这些路线已被占用，你不要重复做，专注自己的角度。"


def cmd_angles(category):
    cfg = _require_category(category)
    print(f"{category} 角度（一次分派各取一个）:")
    for i, a in enumerate(cfg["angles"], 1):
        print(f"  {i}. {a}")


def cmd_solver(args):
    cfg = _require_category(args.category)
    if args.angle not in cfg["angles"]:
        sys.exit(f"[error] angle '{args.angle}' not in {args.category}. "
                 f"valid: {', '.join(cfg['angles'])}")
    flag_format = args.flag_format or DEFAULT_FLAG_HINT
    excluded = args.excluded or "（无）"
    note = _angle_note(cfg["angles"], args.angle)
    out = SOLVER_TEMPLATE.format(
        name=args.name,
        target=args.target,
        flag_format=flag_format,
        category=args.category,
        angle=args.angle,
        other_angles_note=note,
        skill=cfg["skill"],
        tools=cfg["tools"],
        excluded=excluded,
    )
    print(out)


def cmd_archiver(args):
    _require_category(args.category)
    if args.result_file:
        with open(args.result_file, "r", encoding="utf-8", errors="replace") as f:
            solver_output = f.read().strip()
    elif args.result:
        solver_output = args.result
    else:
        solver_output = "（编排者：把 solver 的最终返回原文粘在这里）"
    out = ARCHIVER_TEMPLATE.format(
        name=args.name,
        category=args.category,
        solver_output=solver_output,
    )
    print(out)


def main():
    _force_utf8()
    p = argparse.ArgumentParser(description="CTF solver/archiver 分派 prompt 生成器")
    sub = p.add_subparsers(dest="cmd")

    pa = sub.add_parser("angles", help="list angles for a category")
    pa.add_argument("--category", required=True)
    pa.set_defaults(func=lambda a: cmd_angles(a.category))

    ps = sub.add_parser("solver", help="generate a solver prompt")
    ps.add_argument("--name", required=True, help="challenge name")
    ps.add_argument("--category", required=True, help="pwn/rev/web/crypto/misc")
    ps.add_argument("--angle", required=True, help="one angle from the category")
    ps.add_argument("--target", required=True, help="absolute path / URL / nc host:port")
    ps.add_argument("--flag-format", default=None, help="override flag prefix hint")
    ps.add_argument("--excluded", default=None, help="routes already excluded by parent")
    ps.set_defaults(func=cmd_solver)

    par = sub.add_parser("archiver", help="generate an archiver prompt")
    par.add_argument("--name", required=True)
    par.add_argument("--category", required=True)
    par.add_argument("--result", default=None, help="solver return text (inline)")
    par.add_argument("--result-file", default=None, help="path to file holding solver return")
    par.set_defaults(func=cmd_archiver)

    args = p.parse_args()
    if not args.cmd:
        p.print_help()
        sys.exit(1)
    args.func(args)


if __name__ == "__main__":
    main()
