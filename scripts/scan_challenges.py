#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""拉题扫描：扫描一个本地题目目录，识别附件类型并产出清单。

用法:
    python scan_challenges.py <目录> [--json]

对 ELF 用 pyelftools 读保护（arch/PIE/NX/RELRO/canary），
非 ELF 按魔数识别（PE/zip/py 等）。产出可直接喂给编排者建 TaskList。

依赖: pip install pyelftools   （宿主机已装）
"""
import os
import sys
import json
import hashlib

ELF_MAGIC = b"\x7fELF"
PE_MAGIC = b"MZ"
ZIP_MAGIC = b"PK\x03\x04"
PYC_MAGIC_3 = b"\x42\x0d\x0d\x0a"  # 3.7+ 略有差异，这里只做粗判

MACH = {
    "EM_X86_64": "x86-64", "EM_386": "i386", "EM_AARCH64": "aarch64",
    "EM_ARM": "arm", "EM_MIPS": "mips", "EM_PPC": "powerpc", "EM_RISCV": "riscv",
}


def identify(path, head):
    if head.startswith(ELF_MAGIC):
        return "elf"
    if head.startswith(PE_MAGIC):
        return "pe"
    if head.startswith(ZIP_MAGIC):
        return "zip"
    if head.startswith(PYC_MAGIC_3):
        return "pyc"
    return "unknown"


def elf_info(path):
    """返回 (arch, pie, nx, relro, canary) 或 None。"""
    try:
        from elftools.elf.elffile import ELFFile
        from elftools.elf.constants import P_FLAGS
    except ImportError:
        return None
    with open(path, "rb") as f:
        elf = ELFFile(f)
        arch = MACH.get(elf["e_machine"], elf["e_machine"])
        pie = elf["e_type"] == "ET_DYN"

        nx = relro = True
        has_gnu_stack = has_gnu_relro = False
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_GNU_STACK":
                has_gnu_stack = True
                nx = not (seg["p_flags"] & P_FLAGS.PF_X)
            if seg["p_type"] == "PT_GNU_RELRO":
                has_gnu_relro = True
        if not has_gnu_stack:
            nx = False  # 旧链接器：无 GNU_STACK 视为可执行栈
        relro = "full" if has_gnu_relro and _has_bind_now(elf) else (
            "partial" if has_gnu_relro else "none")

        canary = _has_canary(elf, path)
        return arch, pie, nx, relro, canary


def _has_bind_now(elf):
    from elftools.elf.constants import P_FLAGS
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_DYNAMIC":
            for tag in seg.iter_tags():
                if tag["d_tag"] == "DT_FLAGS" and tag.entry.d_val & 0x8:
                    return True
                if tag["d_tag"] == "DT_FLAGS_1" and tag.entry.d_val & 0x8:
                    return True
    return False


def _has_canary(elf, path):
    try:
        for sec in elf.iter_sections():
            if sec.name == ".symtab" or sec.name == ".dynsym":
                for sym in sec.iter_symbols():
                    if sym.name in ("__stack_chk_fail", "__stack_chk_guard"):
                        return True
    except Exception:
        pass
    # 兜底：stripped 时按字符串粗判
    try:
        with open(path, "rb") as f:
            return b"__stack_chk_fail" in f.read()
    except Exception:
        return False


def scan(directory):
    rows = []
    for name in sorted(os.listdir(directory)):
        p = os.path.join(directory, name)
        if not os.path.isfile(p):
            continue
        with open(p, "rb") as f:
            head = f.read(16)
        kind = identify(p, head)
        size = os.path.getsize(p)
        sha = hashlib.sha256(open(p, "rb").read()).hexdigest()[:12]
        row = {"name": name, "type": kind, "size": size, "sha256": sha}
        if kind == "elf":
            info = elf_info(p)
            if info:
                arch, pie, nx, relro, canary = info
                row.update({"arch": arch, "pie": pie, "nx": nx,
                            "relro": relro, "canary": canary})
        rows.append(row)
    return rows


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    directory = sys.argv[1]
    rows = scan(directory)
    if "--json" in sys.argv:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return
    hdr = ["name", "type", "arch", "pie", "nx", "relro", "canary", "size"]
    print("\t".join(hdr))
    for r in rows:
        print("\t".join(str(r.get(k, "-")) for k in hdr))


if __name__ == "__main__":
    main()
