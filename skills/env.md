---
name: ctf-env
description: CTF 通用环境坑（跨题型）。远程连接(SSL/nc)、DNS/代理、flag 前缀、busybox、工具环境。所有题型都可能遇到，遇到环境/连接问题先查这里。
---

# CTF 通用环境坑（跨题型）

> 与各题型 SKILL.md 分开：这里是**环境/连接/平台**层面的坑，不是某个题型的漏洞手法。解任何题前，先把这里扫一遍。

## 何时进入

- 远程连不上、DNS 解析异常、SSL 握手失败、nc 立刻 EOF。
- flag 前缀不确定、目标环境精简（无 id/uname）、`cat` 报错。
- 工具缺（as/keystone）、路径不对（vmrun C:/D:）。

## 1. 远程连接

- **CTF2/wetolink 远程走 SSL**：`remote(host, 9997, ssl=True, sni=host)`，不是裸 `nc`。判断：连接立刻 EOF / 握手失败。
- **Kali DNS 被 Clash fake-ip 污染**：解析出 `198.18.x.x` 是假 IP。宿主机用 DoH 拿真实 IP：
  ```bash
  curl -s "https://dns.google/resolve?name=<域>&type=A"   # Answer[].data 即真实 IP
  ```
- **Kali DNS 全断（连 DoH 都走不通）**：改宿主机侧直连——Python 标准库：
  ```python
  import ssl, socket
  ctx = ssl.create_default_context()
  ctx.check_hostname = False
  ctx.verify_mode = ssl.CERT_NONE
  s = ctx.wrap_socket(socket.create_connection((真实IP, 9997)), server_hostname=域名)  # 设 SNI
  ```

## 2. 远程 shell 环境

- **busybox 精简**：无 `id`/`uname`；`2>/dev/null` 会因 `/dev/null` 不可写报错 → **直接 `cat flag`，别加重定向**。
- **flag 前缀看平台**：`flag{` / `DASCTF{` / `CTF2{` / `NSSCTF{` / `SYC{` / `MYCTF{` ...，别死磕 `flag{`。
- **flag 位置**：`/flag`、`/flag.txt`、环境变量 `FLAG`、`/proc/1/environ`、数据库 `flag` 表。拿到 shell 三处一起看。
- **假 flag 干扰**：`env` 里可能埋 `FLAG=not_flag` 之类占位，别被骗；以实际能读到的 flag 文件为准。

## 3. 工具环境

- **Linux 工具默认走 Kali**：pwn/逆向/渗透 → `bash ~/kali-run.sh '命令'`（pwntools/gdb/ROPgadget/nmap/sqlmap 都在 Kali VM），宿主机 Windows 缺这些。
- **pwntools `asm()` 报「Could not find 'as'」**：宿主机缺 binutils，用 keystone 汇编。
- **vmrun CopyFile 源路径用 D: 报「未找到」**：源路径必须用 C: 盘形式。
- **IDA imports 地址 ≠ 真实 GOT 槽**：新 GOT 布局下，真实 GOT 槽 = `readelf -r` 里 `R_X86_64_JUMP_SLOT` 的 offset，不是 IDA 里那批伪 thunk 地址。

## 4. 完成定义

- 环境/连接问题解决后，把「触发信号 → 解法」追加到本文件的对应小节，供后续题型复用。
- 若问题仍卡在环境（如无法出网、缺凭据），明确写出「需要什么外部条件」，不视为解题阻塞。
