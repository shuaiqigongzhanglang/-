# pivoting（PWN，Hard）

## 结论

```
CTF2{39dedbca-b3e5-4bb8-ab00-616c0724dabe}
```

考点：16 字节栈溢出 + 栈迁移（leave;ret）+ ret2csu 二次读入 + ret2libc。远程 libc 需按泄漏低 12 位定版（glibc 2.23 小版本 puts 有 0x10 差异）。

## 环境与材料

- 目标：CTF2 远程 SSL（`*.env.ctf2.wetolink.com:9997`，SNI 分流）
- 附件：`pivoting`（BUUCTF #4051），ELF x86-64，no PIE / NX / partial RELRO / no canary，导入仅 `puts`/`read`/`setbuf`
- 远程 libc：`libc6_2.23-0ubuntu11_amd64`（BuildID `1ca54a6e...`）

## 解题过程

### 1. 信息收集

```bash
checksec --file=pivoting      # no PIE / NX / partial RELRO / no canary
objdump -d pivoting           # 定位 main / gadget
```

`main`：`sub rsp,0x10`（缓冲 16 字节），两次 `read`：
1. `read(0, bss_buf=0x4040a0, 0x100)` —— 读 256 字节到全局 `.bss`
2. `read(0, rbp-0x10, 0x20)` —— 读 32 字节到 16 字节栈缓冲 → **16 字节溢出**（覆盖 saved rbp + 返回地址）

### 2. 假设与验证

- 溢出只有 16 字节，无法直接铺 ROP 链 → 需**栈迁移**。
- 假设：`leave;ret` pivot 到第一次读的 `.bss`（0x4040a0）。验证：**直接迁到 0x4040a0 再调 puts/system 会崩** —— `puts`/`system` 需要 rsp 下方 ~0x120+ 字节栈空间，一路写到 0x404060/0x404070/0x404080 的 `stdout/stdin/stderr`（COPY 重定位槽）导致其被破坏。
- 修正：`.bss` 可写段实测是 `0x404000–0x405000`（不止声明的 `_end=0x4041a0`），用 ret2csu `read` 把真正链加载到高位 `0x404900`，留足栈空间。

### 3. 利用

固定地址（no PIE）：

| gadget | 地址 |
|---|---|
| pop rdi;ret | 0x401263 |
| ret | 0x401019 |
| leave;ret | 0x4011fd |
| __libc_csu_init pop | 0x40125a |
| __libc_csu_init call | 0x401240 |
| main | 0x401176 |
| puts@plt / got | 0x401030 / 0x404018 |
| read@got | 0x404028 |

利用链：

1. 第一次 read 写 loader 到 `bss_buf`：`[0, csu_read(0, 0x404900, 0x400, ...)]`
2. 16 字节溢出：saved rbp=`bss_buf`，返回地址=`leave;ret` → pivot 到 `bss_buf`
3. loader 用 ret2csu 调 `read(0, 0x404900, 0x400)` 读真正链到高位 bss，再 `leave;ret` 迁到 `0x404900`
4. stage1：`puts(puts@got)` 泄漏 libc → `ret main` 复用读入口
5. 泄漏 `puts` 低 12 位 = `0x690` → libc.rip 定版 `libc6_2.23-0ubuntu11_amd64`（puts=0x6f690）
6. stage2：`pop rdi; ret + /bin/sh + ret(对齐) + system`

### 4. 取 flag

```
[*] puts = 0x70f81dcc2690  base = 0x70f81dc53000
CTF2{39dedbca-b3e5-4bb8-ab00-616c0724dabe}
```

## 失败路线

- **栈直接迁到 0x4040a0 低位**：调 puts/system 破坏 stdio 重定位槽（0x404060-0x404080），崩溃 → 改迁高位 0x404900。
- **泄漏用 `recvline().strip()`**：puts 地址低字节是空格 0x20 时会吃掉前导空格导致地址错 → 改 `recvuntil(b"\n", drop=True)`。

## 复现

```bash
# 本地（Kali）
bash ~/kali-run.sh 'python3 /home/kali/ctf/pivoting/exp.py'
# 远程（宿主机）
python solves/pivoting/exp/exploit_remote.py
```
