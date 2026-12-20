# IRS（PWN，Hard，DiceCTF 2024）

## 结论

```
CTF2{8758ea1c-0c71-4aa6-a97b-6ab44e0fad0a}
```

考点：Python 3.12 沙箱逃逸 —— AST 黑名单过滤 + audit hook 绕过，核心是 CPython **GH-91153 bytearray UAF** 获得任意读写 → 清空 C 级 audit hook 链头 → `os.system` 读 flag。

## 环境与材料

- 目标：CTF2 远程 SSL（`*.env.ctf2.wetolink.com:9997`）
- 附件：`irs`（自定义解释器，嵌 Python 3.12.1）、`irs.c`、`audit.py`

## 解题过程

`irs` 是嵌 Python 的解释器，C 扩展 `irs.audit()` 注册 audit hook：exec 事件后任何 audit 事件 → `exit(0)`。`audit.py` 先 AST 黑名单（禁 `__`/`attr` 子串等），再 `exec(c,{}, {})`。

绕过链：
1. `"{__getitem__.xx}".format_map(vars(dict))` 抛 AttributeError，`.obj` 泄漏 `dict.__getitem__`（绕过 AST 的 `__` 检查）
2. `gi = lambda o,k: g(dict(vars(o)), k)` 当 getattr 用，绕 Attribute/Subscript 黑名单
3. `object.__subclasses__()` → `os._wrap_close.__init__.__globals__` → `system`
4. **GH-91153 UAF**：`bytearray.__setitem__(uaf, 23, B())` 中 `B.__index__` 先 `del uaf[:]` 释放缓冲区、再 `memory=bytearray()` 复用，写回覆盖 `ob_size=0x0100000000000000` → memory 变成任意读写器
5. 从 system 的 type 指针向下扫 `\x7fELF` 魔数定位 libpython base
6. 清空 `_PyRuntime.audit_hooks.head`（`base+0x5accc0+0xbf8`，python:3.12.1-slim-bookworm 偏移）
7. `os.system("cat /flag* ...")`

## 关键坑

- 偏移 `_PyRuntime=base+0x5accc0`、`audit_hooks.head=+0xbf8` 是**构建相关**的，仅对 python:3.12.1-slim-bookworm 成立。
- 用 `str(obj)` 解析 method-wrapper 指针（`id()` 触发 audit）。
- payload 多行通过 `input("> ")` 循环读入，不能有空行。

## 复现

```bash
python solves/IRS/exp/exploit_remote.py
```
