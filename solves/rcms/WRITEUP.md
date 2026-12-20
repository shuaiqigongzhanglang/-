# rcms（PWN，Hard）

> 状态：**未解出**（solver 本地 2.23 复现，远程是 glibc 2.27，利用链重写未完成）。

## 题目

BUUCTF「远程连接系统好像出了一点问题」，x86-64，**PIE / NX / full RELRO / canary 全开**，not stripped。菜单驱动堆管理器（1 add / 2 delete / 3 change / 4 show / 5 exit）。

## 已确认的漏洞

`delet()` 释放堆块后**不置空 `heap_list[idx]`** → UAF + double-free。`size_list` 上限 0x430、`heap_list` 上限 20 项，无溢出，唯一原语是 UAF。

题目自带两个 win 条件：
- `sandbox()`（`prctl(PR_SET_SECCOMP)`）：只拦 `execve`，ORW 放行。
- `gift()`（**PIE + 0xfd8**）：`mmap(0x10000, RWX)` + `read(0x200)` + 执行。main 里 `malloc(0x20)` 后把 gift 地址写进该 chunk（`0x1122`/`0x112f-0x1136`）。

## 关键结论：远程是 glibc 2.27，不是 2.23

solver 假设远程 2.23（无 tcache），但实测远程泄漏低 12 位不匹配 2.23：

| 泄漏 | 2.23（solver 假设） | 2.27（实测远程） |
|---|---|---|
| unsorted bin 泄漏偏移 | `0x3c4b78`（low12 `0xb78`） | **`0x3ebca0`**（low12 `0xca0`） |
| `__malloc_hook` | `0x3c4b10` | **`0x3ebc30`** |
| heap_base 偏移 | `chunk0_data - 0x2040` | **`chunk0_data - 0x2a0`** |

本地用 `ld-2.27.so` + `libc-2.27.so`（从 `libc6_2.27-3ubuntu1_amd64.deb` 提取）跑 rcms，泄漏 low12 与远程完全一致（heap `0x2a0` / libc `0xca0`），确认远程 2.27。

## 已完成的利用步骤（2.27，本地验证通过）

1. **泄漏 heap**：free 两个 0x60 chunk → tcache fd → `chunk0_data`，`heap_base = chunk0_data - 0x2a0` ✅
2. **泄漏 libc**：free 0x430 chunk 进 unsorted bin → `libc_base = leak - 0x3ebca0` ✅

## 卡点（未完成）

3. **泄漏 PIE（gift 指针）**：2.27 的 tcache poisoning 到 gift chunk 失败。gdb 实测 heap_base 到 `+0x290` 全是 0，**没有** solver 描述的「页对齐 heap_base、size 0x31 的 gift chunk」—— 这是 2.23 的布局，2.27（有 tcache）的 heap 布局不同，gift chunk（main 里 `malloc(0x20)` 存的 gift 指针）的实际位置尚未定位。

## 下一步方向

- gdb 定位 main `malloc(0x20)` 的 gift chunk 在 2.27 heap 里的真实偏移（可能在 heap_base 之前，或与 stdin 缓冲 chunk 的布局有关）。
- 定位后：tcache poisoning 到 gift chunk user data 泄漏 gift 指针 → tcache poisoning 到 `__malloc_hook`（2.27 tcache 不校验 size，直接改 fd）→ 触发 malloc 跳 gift → ORW shellcode。

## 复现（已完成的泄漏步骤）

```bash
# Kali（ld-2.27 + libc-2.27 从 deb 提取，见 challenges/rcms/）
python3 solves/rcms/exp/exp_27.py   # 本地 2.27，跑到泄漏 heap/libc 后卡在 gift
```
