# warmup（pwn，1 分）

## 结论
`CTF2{46df77c7-9be8-4aa7-9d8b-611b7dcb3984}`

得分点：二进制 `main()` 直接 `system("/bin/sh")`，无任何输入函数，连接即得 shell，`cat /flag*` 读 flag。

## 环境与材料
- 目标：CTF2 练习场 BUUCTF 迁移题，SSL 靶机（`nc_ssl`），`*.env.ctf2.wetolink.com:9997`
- 附件：`warmup`（ELF x86-64，PIE 关 / NX 开 / partial RELRO / 无 canary，not stripped）
- challenge_id：`12583107-c4e0-402c-bb50-ceb487a87492`

## 解题过程
### 1. 信息收集
`main` 反编译（0x401166）：`setbuf(stdin/out/err, 0); system("/bin/sh"); return 0;`
import 表只有 `setbuf / system / __libc_start_main / __gmon_start__`，无 `read/gets/scanf`。字符串仅 `/bin/sh`（0x402004）。

### 2. 假设与验证
- 假设「栈溢出」→ 排除：无输入函数，无缓冲区。
- 结论：白给 shell，直接连上送命令。

### 3. 利用
连接后往现成 `/bin/sh` 送 `cat /flag*` 即可，无需任何 payload。

### 4. 取 flag
```
CTF2{46df77c7-9be8-4aa7-9d8b-611b7dcb3984}
```
环境里 `FLAG=not_flag` 是假干扰，真实 flag 在 `cat /flag*`。

## 失败路线
- 走「栈溢出 + ret2libc」预设角度：不成立（无输入函数），已排除。

## 复现
```bash
python solves/warmup/exp/remote_host.py
```
（宿主机标准库 ssl+socket 直连，见 `skills/env.md` 网络坑）
