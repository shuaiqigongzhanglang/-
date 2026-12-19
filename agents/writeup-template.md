# Writeup 模板与目录规范

归档者产出的交付物规范。每题一个目录放在 `solves/` 下。

## 目录布局

```
solves/<题名>/
  WRITEUP.md        解题主文档
  exp/              利用脚本（可复现）
    exp.py          主脚本，参数化 host/port
    payload.*       构造脚本
  artifacts/        关键证据：请求原文、dump、截图、中间文件
  flag.txt          flag 原文 + 分段来源
```

- 脚本必须**改目标地址后直接跑通**：`python exp.py --host 1.2.3.4 --port 8080`。
- 中间文件不要塞进根目录，避免污染。

## WRITEUP.md 结构

```markdown
# <题目名>（<题型>，<分值>）

## 结论
flag 原文，一行。
得分点：一句话说明漏洞/考点本质。

## 环境与材料
- 目标：URL / nc 地址 / 附件列表（含 sha256）
- 依赖：python 包、系统工具版本

## 解题过程
### 1. 信息收集
做了什么 → 命令 → 真实输出片段 → 得到什么结论

### 2. 假设与验证
每条假设：为什么这么想 → 怎么验 → 结果（成立/排除）

### 3. 利用
完整请求/payload，逐段解释为什么需要这一字节

### 4. 取 flag
最后一步的原文输出

## 失败路线（重要）
试过但不通的路径、失败原因、为什么放弃 —— 防止下一个人重走

## 复现
bash 步骤，从零到 flag
```

## 证据要求

- 每个关键结论后面必须跟**真实回显**（命令 + 输出片段），不接受「应该可以」。
- HTTP 类贴原始请求（`curl -v` 或 raw 报文），不要只写「访问了 /admin」。
- 二进制类贴偏移、gadget 地址、libc 版本；crypto 贴参数与中间值（n、e、p、q）。
- 失败尝试也要保留：写明「这样不行，因为返回 500 / 因为过滤了 `flag` 关键字」。

## EXP 脚本规范

```python
#!/usr/bin/env python3
"""<题目> 利用脚本 —— 用法: python exp.py --host H --port P"""
import argparse, requests

def exploit(host, port):
    base = f"http://{host}:{port}"
    r = requests.get(f"{base}/api/x", params={"id": "1 union select ..."}, timeout=10)
    assert "flag{" in r.text, r.text[:200]
    return r.text

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", default=80, type=int)
    a = ap.parse_args()
    print(exploit(a.host, a.port))
```

- 失败要抛异常并打印响应片段，不要静默返回空。
- 爆破/重试要有上限和间隔，别把靶机打挂。
- 依赖第三方库时在文件头注释写 `pip install` 行。

## 提交前自检

- [ ] flag 与题面要求的格式一致（前缀、大括号、是否含空格）
- [ ] flag 不含编辑器/终端自动加的换行或高亮字符
- [ ] 复现步骤在干净目录能跑通（不是靠上一轮的临时文件）
- [ ] 没有把无关目标写进脚本默认值
- [ ] 未解题目写好「剩余假设 + 需要的材料」
