---
name: patterns
description: 手法库总索引 — 从已解题目沉淀的可复用攻击手法，触发信号→手法→已解例题→关键坑
verified: 2026-12-11
metadata: 
  node_type: memory
  type: reference
  originSessionId: 41f03a1f-e496-459c-9ff7-0a5e68c4a61d
---

# 手法库索引（patterns）

> 用途：新题来了先按「触发信号」在这里查，命中就跳到对应例题抄 payload 微调，而不是从零试。
> 约定：每条「已解例题」用 `[[题名]]` 链回原记忆文件，flag/payload 原文不搬家，这里只做索引+跨题结论；具体偏移/地址回例题原文。
> 单一事实源：跨题原则（如栈对齐、fake-ip、z3 坑）以本文件为准；原文记忆里的同类段落是「本题事实」记录、不重复维护，两处不一致时以本文件为准。

---

## 一、通用环境坑（跨题最高频，先扫一遍）

| 触发信号 | 坑 & 解法 | 出处 |
|---|---|---|
| 本地通、远程崩 / system 内 movaps SIGSEGV | **栈对齐**：调 system 前 rsp%16 须 ==8，不够就加一个 `ret`（双 ret）；或跳过 `push rbp`（跳 win+5） | [[babyof-solved]] [[attachment-race-pwn]] [[ret2libc-0xgame]] |
| Kali 里 `getent`/`nc` 域名解析成 198.18.x.x 连不上 | Clash fake-ip 污染；`from ctfconn import remote` 自动 DoH 拿真 IP（已装 ctfconn.py） | [[clash-fakeip-kali-dns]] |
| `%s` 打印 buf 时 canary/rbp 泄不全 | `%s` 遇 `\x00` 截断，canary 最低字节固定 0x00，须多踩 1 字节顶掉它再 leak | [[attachment-canary-nopoprdi]] |
| LibcSearcher3 报 `No matched libc` | 装完必须 `extract_libc()` 解压 db；多候选删一个重复 `.symbols` 让匹配唯一 | [[babyof-solved]] |
| 远程 `/bin/sh` 是 busybox 精简 | 无 `id`/`uname`；`2>/dev/null` 会因 /dev/null 不可写报错 → 直接 `cat flag` | [[attachment-race-pwn]] [[mips64-ret2win-b80]] |
| z3 里 `>>` 对 BitVec 结果不对 | BitVec 的 `>>` 是算术右移（符号扩展）；循环移位用 `z3.RotateLeft/Right`，别手写 `(x<<n)|(x>>(8-n))` | [[vvmm]] |
| PIE stripped 下 gdb 断点乱飞 | `set disable-randomization on` 固定基址，按 基址+偏移 下断 | [[011vm-re]] |
| sendline(payload) 后紧跟的命令被同一个 read 吃掉 | 发命令前 `time.sleep(1)` 或改用 `interactive` | [[babyof-solved]] |
| pwntools `asm()` 报 "Could not find 'as'" | 宿主机缺 binutils；用 keystone 汇编，`SYS_execve` 正则替换成 59 | [[pwn-channel-shellcode]] |
| vmrun CopyFile 源路径用 D: 报"未找到" | 源路径必须用 C: 盘形式 | [[mips64-ret2win-b80]] |
| 远程 flag 前缀不是 `flag{` | DASCTF 平台是 `DASCTF{`，搜 flag{ 会漏 | [[goodbye-shell]] |
| 对称输入 round-trip 验证算法被骗 | 对称输入让「v1先/v0后 + 写回交换」两个错误抵消；用 gdb 实测非对称输入 | [[011vm-re]] |
| pwntools `find_gadget(['pop rdi'])` 误报 NONE | libc 里 pop rdi/pop rsi 常是字节错位 gadget（`5f c3`/`5e c3`，IDA 显示为函数尾字节）；直接 dump `ROP.gadgets` 手动找 | [[taffy-bottle-pwn]] |
| **IDA imports 地址 ≠ 真实 GOT 槽**（新 GOT 布局） | binutils 2.39+ CET「二级 GOT」：`.plt.sec` `jmp [real_got]`，真实 GOT 槽 = `readelf -r` 里 `R_X86_64_JUMP_SLOT` 的 offset；idalib `imports`/`extern` 段给的那批地址（如 0x404058）是伪 thunk，读出来是 GCC 版本串不是函数指针 | [[the-door-ezlibc]] |

---

## 二、PWN

### 栈迁移 stack pivot（leave;ret）
- **触发信号**: 溢出字节不够放整条 ROP 链 / 二进制只有 `leave;ret` 无 pop rdi / 只能控 rbp
- **手法**: 用 `leave;ret`（或 `pop rsp;ret`）把 rsp 劫持到 bss/可控大缓冲，链放那边；rbp 设为 `start-0x8` 免 dummy qword
- **免泄漏搬栈（sub rsp, imm; ret）**: 溢出只够盖 saved rbp+ret、且无任何地址泄漏时，若函数尾部有 `sub rsp, 0x300; ret` 类 gadget，ret 跳它把 rsp 从「当前 rsp=RBP+0x10」搬回「自己的栈缓冲 RBP-0x300+」，ROP 链直接躺在栈缓冲里执行，无需知道绝对地址。注意 sub 的 imm 常比需要多 0x10，链前垫 0x10。已解 [[pwn13-bulls-and-cows]]
- **已解例题**: [[pwn1-stack-pivot]]（readn 读满 0x200、第二轮链全在 p3）[[attachment-canary-nopoprdi]]（跳 vuln 主体控 rbp 泄 libc）[[goodbye-shell]]（16 字节溢出 partial read 不破坏 read/write）[[taffy-bottle-pwn]]（pop_rsp_ret 迁 bss + ORW）
- **关键坑**: `readn` 是循环读满才返回，第一步必须发满 512 字节否则卡死；pivot 偏移只填 buf 不加 8；第二轮 readn 会覆盖自己的 saved rbp 意外完成 pivot；**两阶段 bss 重叠**——迁栈后回 main 重跑，下一轮 `read` 写 buf_ 会覆盖自己的返回地址，偏移 0x08 显式填 `call read` 下一条指令地址续流

### 栈对齐（movaps，双 ret）
- **触发信号**: 本地通远程 SIGSEGV / do_system 入口 rsp%16==0 崩
- **手法**: 调 system 前垫 `ret`（双 ret）使入口 rsp%16==8；或跳 `win+5` 跳过 `push rbp`
- **已解例题**: [[babyof-solved]] [[attachment-race-pwn]]（gitf+5=0x401222）[[ret2libc-0xgame]]（对齐随 pop 奇偶翻转）[[attachment-canary-nopoprdi]]
- **关键坑**: 三阶段链每次 vuln 调用对齐会翻转，stage 单独数 ret 个数

### ret2win / ret2libc 基础
- **触发信号**: 无 PIE、有 backdoor/system、找得到返回地址偏移
- **手法**: 盖返回地址跳 backdoor；或被 hook 的 system 换成 open+read+puts 读文件
- **已解例题**: [[ennead-gate-ret2win]]（72 字节偏移、空串绕过 strncmp）[[ret2libc-0xgame]]（system 被换 ls，改 open/read/puts 读 fd=6）[[mips64-ret2win-b80]]（跳 backdoor+0x20 跳过 gp 重算）
- **关键坑**: `strncmp(s1,s2,strlen(s1))` 长度用输入长，空串必过；MIPS 跳 backdoor 入口会重算 $gp 崩，+0x20 跳过；system 被换 `ls` 时千万别混入 system 调用（会崩）

### 泄 libc 原语（无 pop rdi / 无写）
- **触发信号**: gadget 极少、无 pop rdi，但需要 libc base
- **手法**: 泄栈上的 main 返回地址（`__libc_start_call_main+0x80` 类偏移）；或 partial read 覆写 got 指向 write 原语再泄
- **已解例题**: [[attachment-canary-nopoprdi]]（栈上泄 `__libc_start_call_main` 返回点 = base+0x29d90）[[goodbye-shell]]（partial read 覆写 seccomp_load@got → write 原语）
- **关键坑**: partial read 只写 8 字节，别越界写到相邻 got

### seccomp ORW（禁 execve）
- **触发信号**: seccomp 只禁 execve/execveat，拿不到 shell
- **手法**: ROP 调 open+read+write 读 /flag；fd 可能不是 3（harness 占 3/4/5，实测 fd=6）
- **已解例题**: [[goodbye-shell]] [[ret2libc-0xgame]] [[taffy-bottle-pwn]]
- **关键坑**: 先确认 flag 路径 `/flag` 还是 `/home/ctf/flag`；flag 前缀看平台

### shellcode 投递/执行
- **触发信号**: mmap RWX 直接跳 / read 后 call buf / 极短 shellcode
- **手法**: 极短 shellcode 分两段读（stage1 修寄存器，stage2 execve）；keystone 汇编绕过无 as
- **已解例题**: [[liangci-huixiang]]（9 字节，先 `xor edx,edx; mov dl,0xff` 修 rdx 避免 EFAULT）[[pwn-channel-shellcode]]
- **关键坑**: 进入时 rdx=buf 是巨型 count，直接 syscall read 会 EFAULT，必须先修小

### 堆：unsorted bin attack
- **触发信号**: 全局变量要改大值、堆溢出、glibc 2.23/2.24（无 tcache）
- **手法**: free 一个 chunk，溢出相邻 chunk 改其 `bk=目标-0x10`，再 malloc 触发 `bck->fd=unsorted_bin` 把 unsorted 地址写进目标
- **已解例题**: [[magicheap-dasctf]]
- **关键坑**: glibc 2.29+ 加 `bck->fd != victim` 校验会崩，此招不可用；远端 2.23 连接用 `remote(host,port,ssl=True,sni=host)`

### 内核提权
- **触发信号**: 给 SSH 进容器、/flag root 只读、init 故意关 kptr_restrict 等
- **手法**: 找 CVE 原语（页缓存任意写 / 本地提权），修公开 PoC 的 bug
- **已解例题**: [[linux-kernel-cow]]（CVE-2026-31431 CopyFail 4 字节页缓存写 → su）
- **关键坑**: 公开 PoC 常 4 处 bug（MSG_MORE 传参位置 / lseek 复位 / recv 缓冲 / payload execve x32），逐个修

---

## 三、Web

### 原型污染
- **触发信号**: 路径 setter 赋值 / 黑名单拦 `__proto__` 或 id/role/isAdmin
- **手法**: 用黑名单漏掉的 `constructor.prototype` 绕过，写进类原型让实例经原型链继承
- **已解例题**: [[themeforge]]（`constructor.prototype.isAdmin=true`）
- **关键坑**: 防护必须同时拦 `constructor`，否则形同虚设

### HPP 绕过 WAF + 布尔盲注
- **触发信号**: WAF 拦注入 / 参数解析双端不一致
- **手法**: HPP 双参数（edge 取首、应用取末）绕过；日志行 `rows_sent=1/0` 当盲注真值重建值
- **已解例题**: [[silentconfig]]
- **关键坑**: 缺位用连字符/版本 nibble 语义补齐

---

## 四、Crypto

### 格攻击 / HNP（nonce 泄露或复用）
- **触发信号**: 签名/密钥生成 nonce 有 MSB 泄露、nonce 复用、LWE/RLWE 样本
- **手法**: nonce 复用 `k=(z1-z2)/(s1-s2)`；MSB 泄露构格 LLL 恢复私钥；RLWE 用 Kannan 嵌入 uSVP
- **已解例题**: [[cold-forge]]（FROST nonce MSB→HNP）[[geely-v2x-shadow-certificate]]（nonce 复用）[[slashkem]]（ML-KEM CPA+格）
- **关键坑**: secp256k1 域素数 p 别少写一组 `ffffffff`；Kannan 短向量是 `(e,-s_U,β)` 注意符号；sympy `Matrix.lll()` 够快，不必等 fplll

### 长度扩展攻击
- **触发信号**: 已知 `md5(key+msg)`，要算 `md5(key+msg+append)`
- **手法**: hashpumpy；append 内容注意前导/填充细节
- **已解例题**: [[shigatsu-hash-length]]（response 带前导空格 `" TOO"`）
- **关键坑**: key 长度不确定时试多个 k∈[1,31] 都过

### MITM 分组（密钥空间拆分）
- **触发信号**: 输出可拆成两半、各依赖一个独立子密钥
- **手法**: 枚举 A 算中间态、枚举 B 逆推，64-bit key + numpy searchsorted 匹配
- **已解例题**: [[simd-tiny-block-encryptor]]（π/e PRNG + SIMD 分组）
- **关键坑**: `and eax,0FFFFFFh` 只用低 24 位，前导 0 补 7 位

### 签名/配置重绑定 & 默认值滥用
- **触发信号**: 签名只覆盖部分字段 / 兼容层对缺失字段用默认值当授权
- **手法**: 借未签名 header 字段（如 merge_mode=advisory_first）放行低版本重绑定；利用默认值即授权
- **已解例题**: [[geely-tsp-shadow-rebinding]] [[geely-pnc-migration]]
- **关键坑**: 看清楚哪些字段进了签名、哪些没进

---

## 五、RE

### 字节码 VM + z3 反解
- **触发信号**: 字节码解释器 / 编译期模板 VM / 容器加密的 VM 程序
- **手法**: 还原 opcode handler → 符号执行 → z3 反解输入；或 VM 全可逆则反向执行
- **已解例题**: [[vvmm]]（VMC2 容器+流密码解密+z3）[[compile-me-maybe]]（全可逆回推 witness）[[lastone-re]]（Heaven's Gate+VM）[[geely-atrium]]（8 路 lane CRC 拼 VM 程序）[[011vm-re]]（OLLVM 平坦化+TEA）
- **关键坑**: z3 `>>` 算术右移、用 RotateLeft；VM 寄存器位宽（32 位 ROL 作用于整 32 位）；指令 tag 字符串与 opcode 整型混用会静默跳过某些指令

### 标准算法识别（TEA / PRESENT / 哈希）
- **触发信号**: 大量 32 轮异或移位 / 查表 S-box / 魔数 0x9E3779B9
- **手法**: 识别标准算法（TEA delta=0x9E3779B9；PRESENT S-box `[C,5,6,B,9,0,A,D,...]`）直接套解
- **已解例题**: [[011vm-re]]（TEA）[[geely-sentinel2]]（PRESENT S-box 环形读值易错）
- **关键坑**: TEA v0 先更新、写回不交换；环形读值用 OCR/ASCII 都读成假的旋转序列

### 状态机 / 协议预测（z3 反解）
- **触发信号**: CAN 帧/传感器帧要预测下一帧 / 坐标变换+HMAC
- **手法**: z3 反解隐藏常量（MULT/ROT/MASK），预测下一帧；坐标变换与速度按满精度推导
- **已解例题**: [[geely-sentinel2]] [[geely-adas-fusion]]
- **关键坑**: 速度从满精度融合位置推导再 round，别先 round 位置再推

### APK：证书/签名派生密钥
- **触发信号**: APK 里密钥从签名证书或包信息派生
- **手法**: `pkcs7.load_der_pkcs7_certificates(META-INF/*.RSA)` 提证书 DER 当盐/密钥，离线复现
- **已解例题**: [[gongde-muyu-apk]]（证书→SHA256 盐→PBKDF2→AES-CBC）[[pixel-oracle]]（native gate 还原 + jadx zip64 绕过）
- **关键坑**: jadx 报 "invalid zip64 extra data field" 用 Python zipfile extractall 绕过；别信 `BACKUP_...B64`（假 flag）

---

## 六、取证 / 应急响应

### 日志关联 + 攻击链还原
- **触发信号**: 给多份日志/镜像，要还原攻击 IP/webshell/后门/key/flag
- **手法**: 时间戳+payload 关联多源日志；UPX 解包→idalib 逆向；jar 用 javap；密码学派生 key 要算最终密钥 hex 不是 seed
- **已解例题**: [[linux-forensics]]（6 答案全还原）[[silentconfig]]（日志布尔盲注重建 token）
- **关键坑**: request_id 命名空间各源独立，靠时间+payload 关联；答案5 是派生密钥 hex 不是 SEED

---

## 附：工具路由速查（跨类）
- 动态执行/调试/跑 exploit → Kali `kali-run.sh`（[[prefer-kali-tools]] [[kali-vm-connection]]）
- 静态逆向 → idalib MCP 无头分析（[[idalib-mcp-headless]]）
- APK → jadx/apktool/frida；.pyc → pycdc（[[pycdc-rs-installed]]）
- 长度扩展 → hashpumpy（Kali `~/hpvenv/bin/python`，[[hashpumpy-installed]]）
- 授权门禁：目标 ACT 前必须 case-init 生成 scope.md 且 auth=granted（[[reverse-skill-deployed]]）
