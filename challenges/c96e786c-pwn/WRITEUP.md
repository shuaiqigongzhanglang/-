# c96e786c — spawn-shell 签到题（CTF2）

## 题目
- 附件：`chall`（ELF 64-bit PIE x86-64，动态链接，not stripped，无 canary，NX，partial RELRO）
- 远程：`qf6wdyhfsb6efytgzc4qddfmu4.env.ctf2.wetolink.com:9997`（SSL，SNI 认证）

## 漏洞 / 逻辑
二进制极小，`main` 只有一句话：

```c
int main() { system("/bin/sh"); return 0; }
```

无任何输入函数（导入仅 `system` + CRT 运行时），无 canary、无溢出。这就是个「连上即弹 shell」的题，**不需要构造 exploit**，连上远程直接 `cat /flag`。

## 解题
1. 静态：`file` + `strings` + idalib 反编译确认 `main → system("/bin/sh")`。
2. 连远程（`/flag` 在根目录）：
   ```
   $ cat /flag
   CTF2{d12f37f3-fc20-465c-b753-3c215921fc70}
   ```

## Flag
`CTF2{d12f37f3-fc20-465c-b753-3c215921fc70}`

## 关键坑（回写手法库）
1. **CTF2/wetolink 远程是 SSL**：`remote(host, 9997, ssl=True, sni=host)`，不是裸 nc。
2. **Kali DNS 这次全断**（连 DoH 都走不通，不是单纯的 Clash fake-ip 污染）——见 memory [[ctfconn]]。改用宿主机侧：
   - 宿主机 `curl --proxy http://127.0.0.1:7897 "https://dns.google/resolve?name=<域>&type=A"` 拿真实 IP（本题 `117.21.200.176`）。
   - 宿主机 Python 标准库 `ssl.create_default_context()` + `check_hostname=False` + `verify_mode=CERT_NONE`，`wrap_socket(server_hostname=域名)` 设 SNI，直连真实 IP。
3. 签到题 flag 通常在 `/flag`，43 字节；`env` 里还埋了个 `FLAG=not_flag` 干扰项，别被骗。
