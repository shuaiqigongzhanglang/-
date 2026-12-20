#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CTF2 平台 MCP 客户端 + 拉题助手。

CTF2 的 MCP 端点走 HTTP (JSON-RPC 2.0 / streamable-http)，本脚本用标准库直连，
用于在没有把 .mcp.json 加载进 Claude Code 会话时，手动验证/驱动 CTF2 Agent API。

用法:
    python ctf2_mcp.py whoami
    python ctf2_mcp.py grounds
    python ctf2_mcp.py challenges <ground_id> [--limit N]
    python ctf2_mcp.py challenge <ground_id> <challenge_id>      # 详情 + 附件 URL
    python ctf2_mcp.py next [--category pwn] [--limit 5]
    python ctf2_mcp.py submit <ground_id> <challenge_id> <flag> [--sub-flag-id ID]

token 从 ctf-agents/.mcp.json 读取（已 gitignore）。
"""
import sys
import json
import os
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
MCP_JSON = os.path.join(HERE, "..", ".mcp.json")


def _load_server():
    with open(MCP_JSON, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    srv = list(cfg["mcpServers"].values())[0]
    return srv["url"], srv.get("headers", {})


URL, HEADERS = _load_server()


def _rpc(method, params=None, _id=1):
    body = {"jsonrpc": "2.0", "id": _id, "method": method, "params": params or {}}
    req = urllib.request.Request(
        URL,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **HEADERS,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def call_tool(name, args):
    """调用一个 tool，返回 structuredContent（有则）或 content[0].text。"""
    res = _rpc("tools/call", {"name": name, "arguments": args}, _id=100)
    if "error" in res:
        return {"__error__": res["error"]}
    r = res.get("result", {})
    if "structuredContent" in r:
        return r["structuredContent"]
    if r.get("content"):
        txt = r["content"][0].get("text", "{}")
        try:
            return json.loads(txt)
        except Exception:
            return {"__text__": txt}
    return r


def cmd_whoami():
    d = call_tool("ctf2_agent_whoami", {})
    a = d.get("agent", {})
    print("Agent:", a.get("name"), "| slug:", a.get("slug"), "| model:", a.get("model_label"))
    print("competition_enabled:", d.get("competition_enabled"))
    print("stats:", json.dumps(d.get("stats", {}), ensure_ascii=False))
    print("max_environments:", d.get("quotas", {}).get("max_environments"))


def cmd_grounds():
    d = call_tool("ctf2_list_practice_grounds", {})
    for g in d.get("items", []):
        print(f"{g['id']}  {g['name']}  ({g.get('challenge_count')}题)")


def cmd_challenges(ground_id, limit=100):
    d = call_tool("ctf2_list_practice_challenges",
                  {"practice_ground_id": ground_id, "limit": limit})
    for c in d.get("items", []):
        mark = "✓" if c.get("solved") else " "
        print(f"[{mark}] {c['id']}  {c.get('name')}  | {c.get('category')} | {c.get('difficulty')}")


def cmd_challenge(ground_id, challenge_id):
    d = call_tool("ctf2_get_practice_challenge",
                  {"practice_ground_id": ground_id, "challenge_id": challenge_id})
    if "__error__" in d:
        print("ERR:", json.dumps(d["__error__"], ensure_ascii=False))
        return
    c = d.get("challenge", d)  # get_practice_challenge 返回 structuredContent.challenge
    print("=== challenge ===")
    print("name:", c.get("name"))
    print("category:", c.get("category"), "| difficulty:", c.get("difficulty"),
          "| points:", c.get("points"), "| has_container:", c.get("has_container"))
    print("statement:", (c.get("description") or c.get("statement") or "")[:500])
    files = c.get("files") or c.get("attachments") or []
    print(f"--- 附件 {len(files)} 个 ---")
    for fl in files:
        fid = fl.get("id")
        finfo = fl.get("file", {})
        print("  id:", fid, "| name:", finfo.get("original_name"), "| size:", finfo.get("size"))
        if fid:
            u = call_tool("ctf2_get_attachment_url",
                          {"practice_ground_id": ground_id,
                           "challenge_id": challenge_id, "file_id": fid})
            print("    url:", json.dumps(u, ensure_ascii=False)[:300])
    # 子 flag（套题）
    for sf in c.get("sub_flags") or []:
        print("sub_flag:", json.dumps(sf, ensure_ascii=False))


def cmd_next(category=None, limit=5):
    args = {"limit": limit}
    if category:
        args["category"] = category
    d = call_tool("ctf2_agent_next_challenges", args)
    for c in d.get("items", []):
        print(f"{c.get('id')}  {c.get('name')}  | {c.get('category')} | {c.get('difficulty')} | {c.get('source')}")


def cmd_submit(ground_id, challenge_id, flag, sub_flag_id=None):
    """提交 flag 到平台验证，把「observed」推进到「accepted」。"""
    args = {
        "practice_ground_id": ground_id,
        "challenge_id": challenge_id,
        "flag": flag,
        "confirmation": True,
    }
    if sub_flag_id:
        args["sub_flag_id"] = sub_flag_id
    d = call_tool("ctf2_submit_flag", args)
    # 打印结构化返回，并在末尾给一个判定提示，便于编排者一眼看是否 accepted
    print(json.dumps(d, ensure_ascii=False, indent=2))
    if isinstance(d, dict):
        for k in ("accepted", "correct", "solved", "success", "status", "error", "message"):
            if k in d:
                print(f"[judge] {k} = {d[k]}")
                break


if __name__ == "__main__":
    # Windows GBK 控制台下，把 stdout 切成 UTF-8，中文（agent 名/题名）才能被编排者正确读到
    try:
        if sys.stdout.encoding and sys.stdout.encoding.lower() not in ("utf-8", "utf8"):
            sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    a = sys.argv[1:]
    if not a or a[0] == "whoami":
        cmd_whoami()
    elif a[0] == "grounds":
        cmd_grounds()
    elif a[0] == "challenges" and len(a) >= 2:
        cmd_challenges(a[1], int(a[3]) if len(a) >= 4 and a[2] == "--limit" else 100)
    elif a[0] == "challenge" and len(a) >= 3:
        cmd_challenge(a[1], a[2])
    elif a[0] == "next":
        cat = None
        if "--category" in a:
            cat = a[a.index("--category") + 1]
        lim = 5
        if "--limit" in a:
            lim = int(a[a.index("--limit") + 1])
        cmd_next(cat, lim)
    elif a[0] == "submit" and len(a) >= 4:
        sub_flag_id = None
        if "--sub-flag-id" in a:
            sub_flag_id = a[a.index("--sub-flag-id") + 1]
        cmd_submit(a[1], a[2], a[3], sub_flag_id)
    else:
        print(__doc__)
