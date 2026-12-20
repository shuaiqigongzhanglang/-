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
- **Kali 网络全断（`Network is unreachable` / DNS `Temporary failure`）**：Kali 路由/DNS 双断时，**别再用 Kali 打远程**，直接从宿主机（Windows）跑 Python 标准库 `ssl+socket` 连真实 IP 打靶。宿主机拿真实 IP：`curl -s "https://dns.google/resolve?name=<域>&type=A"`。
- **CTF2/wetolink 靶机同 IP 靠 SNI 分流**：同一批环境的 `*.env.ctf2.wetolink.com` 域名都解析到**同一个 IP**（如 117.21.200.176），靠 TLS SNI 区分容器；直连时 `server_hostname=域名` 必须填对。
- **宿主机 SSL socket 读泄漏用逐字节 recv**：宿主机标准库写 exploit 时，`recv(4096)` 会一次读走后续数据导致 `recvuntil`/`recvn` 读空；改用 `recv(1)` 逐字节读（数据量小，几十字节，性能无影响）。
- **宿主机 SSL socket 打靶别用 `shutdown(SHUT_WR)`**：TLS 下 `shutdown(SHUT_WR)` 发 close_notify 会过早关闭连接，导致 shell 输出（flag）没返回就断；改用「sendall payload → sleep(≥1s) → sendall 命令 → 超时 recv」分步收发，拿 shell 后多发 0.5~1.5s 再送命令。
- **Kali 网络断但要跑 pwntools/Ret2dlresolve 时用宿主机 TCP relay**：Kali DNS+路由双断（`Network unreachable`），但 Kali 能 ping 通宿主机 `192.168.110.1`（VMware host-only 网关）。解法：宿主机跑纯 TCP 转发（`监听 0.0.0.0:10000 → 转发 117.21.200.176:9997`，不做 TLS），Kali 里 `remote('192.168.110.1', 10000, ssl=True, sni='远程host')` 让 TLS 握手穿透隧道、SNI 保持正确。适合「必须用 Kali 侧工具（Ret2dlresolvePayload/asm）但 Kali 无网」的场景。

## 2. 远程 shell 环境

- **busybox 精简**：无 `id`/`uname`；`2>/dev/null` 会因 `/dev/null` 不可写报错 → **直接 `cat flag`，别加重定向**。
- **flag 前缀看平台**：`flag{` / `DASCTF{` / `CTF2{` / `NSSCTF{` / `SYC{` / `MYCTF{` ...，别死磕 `flag{`。
- **flag 位置**：`/flag`、`/flag.txt`、环境变量 `FLAG`、`/proc/1/environ`、数据库 `flag` 表。拿到 shell 三处一起看。
- **假 flag 干扰**：`env` 里可能埋 `FLAG=not_flag` 之类占位，别被骗；以实际能读到的 flag 文件为准。
- **CTF2 平台的 flag 文件可能无换行**：迁移题（尤其 DiceCTF 原题）的 `flag-*.txt` 末尾常**没有 `\n`**（`echo -n` 生成）。GNU readline 的 `read_history`/`read_history_file` 用 `fgets` 逐行读，最后一行无换行会被丢弃（`get_current_history_length`=0）。原题 writeup 用 readline 读 flag 的方案，在 CTF2 上会读入空——解 Python jail 时别默认 flag 有换行，优先用不依赖换行的读法（os.read 已开 fd / UAF 清 audit hook）。

## 3. 工具环境

- **Linux 工具默认走 Kali**：pwn/逆向/渗透 → `bash ~/kali-run.sh '命令'`（pwntools/gdb/ROPgadget/nmap/sqlmap 都在 Kali VM），宿主机 Windows 缺这些。
- **pwntools `asm()` 报「Could not find 'as'」**：宿主机缺 binutils，用 keystone 汇编。
- **vmrun CopyFile 源路径用 D: 报「未找到」**：源路径必须用 C: 盘形式。
- **IDA imports 地址 ≠ 真实 GOT 槽**：新 GOT 布局下，真实 GOT 槽 = `readelf -r` 里 `R_X86_64_JUMP_SLOT` 的 offset，不是 IDA 里那批伪 thunk 地址。
- **kali-run.sh「上传脚本失败」**：`vmrun list` 显示 VM 在跑但 CopyFileFromHostToGuest 报 `The VMware Tools are not running` → 进 Kali guest 执行 `sudo systemctl restart open-vm-tools`（或 `sudo vmtoolsd`），重启后再用 vmrun。别误判成 VMX/密码错。

## 4. 完成定义

- 环境/连接问题解决后，把「触发信号 → 解法」追加到本文件的对应小节，供后续题型复用。
- 若问题仍卡在环境（如无法出网、缺凭据），明确写出「需要什么外部条件」，不视为解题阻塞。
