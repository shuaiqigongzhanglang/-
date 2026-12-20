# Pike（PWN，Hard）

## 结论

```
CTF2{4013e768-466c-4510-bb9a-06ade1298b6b}
```

考点：rpyc RPC 服务 CVE-2019-16328（`HANDLE_CMP` 的 `op` 参数客户端可控、无 `_check_attr` 过滤 → 任意属性访问绕过 `exposed_`/`safe_attrs` 白名单）→ 拿到服务端 `builtins.eval` → RCE 读 flag。

## 环境与材料

- 目标：CTF2 远程 SSL（`*.env.ctf2.wetolink.com:9997`，SNI 分流，转发到容器内 rpyc 9999）
- 附件：`server.py`（rpyc 4.1.0 `ThreadedServer(CalcService)`，只暴露 `exposed_add/sub/mul/div`）、Dockerfile（`WORKDIR /app` + `COPY server.py flag.txt`）
- 依赖：`rpyc==4.1.0`（**必须 ≤4.1.1**，4.1.2+ 已修；宿主机/Kali 默认 6.0.2 不可用，需 `PYTHONPATH` 指向 4.1.0 源码）

## 解题过程

### 1. 信息收集

server.py 用 rpyc 4.1.0，默认 `allow_all_attrs=False`。`_handle_getattr` 走 `_check_attr` 只放行 `exposed_` 前缀；但 `_handle_cmp` 里：

```python
def _handle_cmp(self, obj, other, op='__cmp__'):
    return getattr(type(obj), op)(obj, other)   # op 完全客户端可控，无过滤
```

客户端发 `HANDLE_CMP` 且 `op='__getattribute__'` → `object.__getattribute__(远程对象, 任意名)` 绕过白名单。

### 2. 利用链

```
root._protocol (Connection) 
  -> _dispatch_request (函数) -> __globals__ (protocol 模块 dict，含 import sys)
  -> ['sys'].modules['builtins'] (builtins 模块)
  -> builtins.eval (raw getattr) -> eval(payload)  == RCE
```

### 3. 远程连接（SSL SNI）

CTF2 的 9997 是 SSL，且需 SNI 分流。rpyc 4.1.0 的 `ssl_connect` 不传 `server_hostname`，需手动 `ssl.wrap_socket(..., server_hostname=host)` 后 `rpyc.connect_stream(SocketStream(ss))`。

### 4. 取 flag

```
CTF2{4013e768-466c-4510-bb9a-06ade1298b6b}
```

（flag 同时存在于 `/flag` 和 `/app/flag.txt`，payload 三处都 cat）

## 复现

```bash
PYTHONPATH=challenges/Pike/rpyc-4.1.0 python solves/Pike/exp/exploit_remote.py
```
