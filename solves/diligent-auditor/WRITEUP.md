# diligent-auditor（PWN，Hard，DiceCTF 2024）

> 状态：**本地打通（reproduced），远程未拿到真实 flag**。远程 flag 文件无换行，readline 读入空（见「失败路线」）。

## 结论

原题解法：Python 3.12 audit-hook pyjail —— 用 `rlcompleter` 的 import 副作用加载 `readline`，借 `readline.read_history_file`（无 audit 的 C 读文件）读 flag。本地复现成功（`CTF2{fake_flag_for_testing}`）。

## 环境与材料

- 目标：CTF2 远程 SSL（`*.env.ctf2.wetolink.com:9997`），Python 3.12.1（`python:3.12.1-slim-bookworm`）
- 附件：`jail.py`（`mod?`/`cod?` 两行输入，≤16 小写 mod、≤512 printable cod）

## 题目机制

`jail.py` 拼一段 code 并 `os.execv` 重新执行：
1. `import {mod}`（audit hook 注册**之前**）
2. 封 `_posixsubprocess`、删光 `sys.modules`
3. `sys.addaudithook(...)` → **任何 audit 事件 `os._exit(1)`**
4. 清空当前帧的 `f_builtins/f_globals/f_locals`
5. `exec cod`

## 解题过程（原题 readline 方案）

**mod = `rlcompleter`**：import 时把 `readline` 一起加载（`rlcompleter.Completer.__globals__['readline']`）。Python 3.12 的 `readline.read_history_file` 走 GNU readline 的 C `read_history()`，**不触发 audit**。

三段逃逸（cod 单行 498 字符，全 printable）：

1. **恢复对象**（audit hook 只清当前帧，`__subclasses__` 纯内省不触发 audit）：
   - `_wrap_close.__init__.__globals__` = os 模块（`os.write`）
   - `Completer.__init__.__globals__['readline']` = readline
   - `catch_warnings.__init__.__globals__['sys']` = sys
2. **泄 flag 文件名**：import 系统用 `FileFinder` 扫过 cwd，目录列表缓存在 `sys.path_importer_cache['/srv/app']._path_cache`。遍历所有 `FileFinder._path_cache` 找 `startswith('flag')`。
3. **无 audit 读文件 + 输出**：`rl.read_history_file(路径)`（C read_history，无 audit）→ `rl.get_history_item(1)` 取回 → `os.write(1, ...)`（无缓冲）。

完整 cod：

```python
subs=().__class__.__base__.__subclasses__();og=[c for c in subs if c.__name__=='_wrap_close'][0].__init__.__globals__;rl=[c for c in subs if c.__name__=='Completer'][0].__init__.__globals__['readline'];s=[c for c in subs if c.__name__=='catch_warnings'][0].__init__.__globals__['sys'];ow=og['write'];[(rl.read_history_file(v.path+'/'+n),ow(1,rl.get_history_item(1).encode()))for v in s.path_importer_cache.values()if v.__class__.__name__=='FileFinder'for n in v._path_cache if n.startswith('flag')]
```

## 失败路线（远程未通的原因）

- **flag 文件无换行**：CTF2 平台生成的 `flag-*.txt` 末尾**没有换行符**。GNU readline 的 `read_history` 用 `fgets` 逐行读，最后一行无 `\n` 时 `fgets` 读到 EOF 返回 NULL，该行被丢弃 → history 空，`get_history_item(1)` = `None`。
  - 实测：读 `/srv/app/run`（有换行）→ 成功读入第一行；读 flag（无换行）→ `get_current_history_length` = 0。
  - 原题 DiceCTF 2024 的 flag 文件带换行，所以 writeup 方案能过；CTF2 迁移后无换行，卡住。
- **os.open/os.openat/os.listdir 均触发 audit** → `os._exit(1)`，无法直接读文件。
- **flag 未预打开**（fd 3-6 空）、**环境变量空**（pwn.red/jail 清空）。
- **bytearray UAF 单行化**：要清空 audit hook 需 GH-91153 UAF 任意写 `_PyRuntime.audit_hooks.head`，但 cod 单行 ≤512、builtins 清空，IRS 的 49 行链无法完整压进单行 —— 未继续。

## 复现（本地）

```bash
# 本地起 jail.py（Python 3.12.1 + GNU readline，flag 文件带换行）
python3 jail.py
# 输入 mod=rlcompleter，cod=上面的单行
```

## 远程打靶（未成功）

```bash
python solves/diligent-auditor/exp/exploit_remote.py  # flag 无换行，读入空
```
