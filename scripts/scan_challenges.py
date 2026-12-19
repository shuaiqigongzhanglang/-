#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""拉题扫描：扫描题目目录，识别题型/附件/保护，产出清单喂给编排者。

用法:
    python scan_challenges.py <目录> [--json]

- 目录下每个子目录视为一道题（无子目录时整个目录算一道）。
- ELF/PE 用 pyelftools 读保护（arch/PIE/NX/RELRO/canary）。
- 按文件类型 + 结构特征猜题型（pwn/rev/web/crypto/misc），标注置信度。
- 输出字段用 ASCII（name/category/kind/role/arch/... + 英文 reason/desc），避免 Windows GBK 乱码。

依赖: pip install pyelftools
"""
import os
import sys
import json
import hashlib
import re


# ---------------- 魔数 / 类型识别 ----------------
def sniff(path):
    """读文件头，返回 (kind, desc)。desc 用英文，避免终端乱码。"""
    try:
        with open(path, "rb") as f:
            head = f.read(64)
    except Exception:
        return "unreadable", ""
    if head.startswith(b"\x7fELF"):
        return "elf", "ELF binary/library"
    if head.startswith(b"MZ"):
        return "pe", "PE executable"
    if head.startswith(b"PK\x03\x04"):
        return "zip", "zip archive"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z", "7z archive"
    if head.startswith(b"\x1f\x8b"):
        return "gzip", "gzip"
    if head.startswith(b"\x89PNG"):
        return "png", "PNG image"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpg", "JPG image"
    if head.startswith(b"GIF8"):
        return "gif", "GIF image"
    if head.startswith(b"BM"):
        return "bmp", "BMP image"
    if head.startswith(b"RIFF") and head[8:12] == b"WAVE":
        return "wav", "WAV audio"
    if head.startswith(b"ID3") or head[:2] == b"\xff\xfb":
        return "mp3", "MP3 audio"
    if head.startswith(b"\xd4\xc3\xb2\xa1") or head.startswith(b"\xa1\xb2\xc3\xd4"):
        return "pcap", "pcap traffic"
    if head.startswith(b"\x0a\x0d\x0d\x0a"):
        return "pcapng", "pcapng traffic"
    if head.startswith(b"%PDF"):
        return "pdf", "PDF"
    if head.startswith(b"SQLite format 3"):
        return "sqlite", "SQLite database"
    if head.startswith(b"\x42\x0d\x0d\x0a") or head.startswith(b"\x03\xf3\x0d\x0a"):
        return "pyc", "Python bytecode"
    if head.startswith(b"PK"):
        return "archive", "archive"
    return "unknown", ""


# ---------------- ELF 保护 ----------------
MACH = {
    "EM_X86_64": "x86-64", "EM_386": "i386", "EM_AARCH64": "aarch64",
    "EM_ARM": "arm", "EM_MIPS": "mips", "EM_PPC": "powerpc", "EM_RISCV": "riscv",
}


def _has_bind_now(elf):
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
            if sec.name in (".symtab", ".dynsym"):
                for sym in sec.iter_symbols():
                    if sym.name in ("__stack_chk_fail", "__stack_chk_guard"):
                        return True
    except Exception:
        pass
    try:
        with open(path, "rb") as f:
            return b"__stack_chk_fail" in f.read()
    except Exception:
        return False


def elf_info(path):
    """返回 dict(arch, pie, nx, relro, canary) 或 None。"""
    try:
        from elftools.elf.elffile import ELFFile
        from elftools.elf.constants import P_FLAGS
    except ImportError:
        return None
    try:
        with open(path, "rb") as f:
            elf = ELFFile(f)
            arch = MACH.get(elf["e_machine"], elf["e_machine"])
            pie = elf["e_type"] == "ET_DYN"
            nx = relro_flag = True
            has_stack = has_relro = False
            for seg in elf.iter_segments():
                if seg["p_type"] == "PT_GNU_STACK":
                    has_stack = True
                    nx = not (seg["p_flags"] & P_FLAGS.PF_X)
                if seg["p_type"] == "PT_GNU_RELRO":
                    has_relro = True
            if not has_stack:
                nx = False
            relro = "full" if (has_relro and _has_bind_now(elf)) else (
                "partial" if has_relro else "none")
            canary = _has_canary(elf, path)
            return {"arch": arch, "pie": pie, "nx": nx, "relro": relro, "canary": canary}
    except Exception:
        return None


# ---------------- 二进制提示（区分 pwn/rev） ----------------
PNW_MARK = b"system\x00|/bin/sh|scanf|gets\x00|read|socket|bind|listen|free\x00|malloc"
REV_MARK = b"correct|wrong|congrat|flag|key|password|success"


def binary_hints(path, max_read=1 << 20):
    """粗略字符串提示，用于 pwn/rev 区分。"""
    try:
        with open(path, "rb") as f:
            data = f.read(max_read)
    except Exception:
        return {}
    pwn = len(re.findall(PNW_MARK, data, re.I))
    rev = len(re.findall(REV_MARK, data, re.I))
    return {"pwn_markers": pwn, "rev_markers": rev}


# ---------------- 题型分类 ----------------
WEB_STRONG = ("dockerfile", "docker-compose", "package.json", "index.php", "index.html",
              "web.xml", "pom.xml", "composer.json", "nginx", "app.js", "requirements.txt")
WEB_EXT = (".php", ".js", ".java", ".go", ".html", ".jsp", ".asp")
WEB_PY_IMPORT = (b"flask", b"django", b"tornado", b"bottle", b"aiohttp", b"fastapi",
                 b"app.route", b"import app", b"wsgi", b"uvicorn")
CRYPTO_IMPORT = (b"from Crypto", b"import Crypto", b"gmpy2", b"from sympy", b"import sympy",
                 b"getPrime", b"isPrime", b"discrete_log", b"bytes_to_long", b"long_to_bytes")


def classify(files):
    """根据文件列表猜题型，返回 (category, confidence, reason)。"""
    kinds = [f["kind"] for f in files]
    names_lower = " ".join(f["name"].lower() for f in files)
    has_bin = any(k in ("elf", "pe") for k in kinds)
    has_libc = ("libc" in names_lower) or ("ld-linux" in names_lower)
    has_web_strong = any(w in names_lower for w in WEB_STRONG)
    has_web_ext = any(ext in names_lower for ext in WEB_EXT)
    has_media = any(k in ("png", "jpg", "gif", "bmp", "wav", "mp3", "pcap", "pcapng") for k in kinds)
    py_files = [f for f in files if f["name"].endswith(".py")]
    has_archive = any(k in ("zip", "7z", "gzip", "archive") for k in kinds)

    # 1) 二进制 → pwn/rev
    if has_bin:
        if has_libc:
            return "pwn", "high", "ELF/PE + libc/ld attached -> classic pwn (ret2libc)"
        target = next((f for f in files if f["kind"] in ("elf", "pe")), None)
        if target:
            h = binary_hints(target["path"])
            if h["pwn_markers"] >= 2 and h["pwn_markers"] > h["rev_markers"]:
                return "pwn", "medium", "binary has system/read/scanf exploit markers"
            if h["rev_markers"] >= 2 and h["rev_markers"] > h["pwn_markers"]:
                return "rev", "medium", "binary has correct/wrong/flag check markers"
        return "rev", "low", "ELF/PE no libc, no strong marker -> default rev (could be pwn, run to see)"

    # 2) 强 web 特征文件
    if has_web_strong:
        return "web", "high", "has Dockerfile/package.json/index.php web markers"

    # 3) 媒体 → misc
    if has_media:
        return "misc", "high", "image/audio/traffic -> misc"

    # 4) Python 脚本：按内容区分 crypto / web
    if py_files:
        for f in py_files:
            try:
                with open(f["path"], "rb") as fh:
                    content = fh.read(65536)
            except Exception:
                continue
            if any(m in content for m in CRYPTO_IMPORT):
                return "crypto", "high", "python has Crypto/gmpy2/sympy number-theory markers"
            if any(m in content for m in WEB_PY_IMPORT):
                return "web", "medium", "python web framework (flask/django/...)"
        return "crypto", "low", "python script no clear marker -> default crypto, inspect content"

    # 5) 其他 web 源码后缀
    if has_web_ext:
        return "web", "medium", "web source files (js/java/go/php etc.)"

    # 6) 压缩包
    if has_archive:
        return "web", "low", "archive -> unpack then classify"

    return "unknown", "low", "cannot classify, needs triage"


# ---------------- 扫描 ----------------
def _file_entry(path, name):
    kind, desc = sniff(path)
    size = os.path.getsize(path)
    entry = {"name": name, "path": path, "kind": kind, "desc": desc, "size": size}
    if kind == "elf":
        info = elf_info(path)
        if info:
            entry.update(info)
    return entry


def _role(name, kind):
    n = name.lower()
    if kind in ("elf", "pe"):
        if "libc" in n or n.startswith("ld-") or "ld-linux" in n:
            return "libc"
        return "target"
    if n in ("readme", "readme.txt", "readme.md") or n.endswith(".md") or n.endswith(".txt"):
        return "description"
    if n.startswith("dockerfile") or n.startswith("docker-compose") or n.endswith(".sh"):
        return "env"
    return "attachment"


def _classify_challenge(dirpath, files):
    entries = []
    for name, path in files:
        e = _file_entry(path, name)
        e["role"] = _role(name, e["kind"])
        entries.append(e)
    cat, conf, reason = classify(entries)
    return {
        "name": os.path.basename(dirpath.rstrip("/\\")),
        "dir": dirpath,
        "category": cat,
        "confidence": conf,
        "reason": reason,
        "files": entries,
    }


def scan(base):
    """base 下每个子目录 = 一道题；无子目录时 base 本身 = 一道题。"""
    base = os.path.abspath(base)
    subdirs = [os.path.join(base, d) for d in sorted(os.listdir(base))
               if os.path.isdir(os.path.join(base, d))]
    results = []
    if subdirs:
        for d in subdirs:
            files = [(n, os.path.join(d, n)) for n in sorted(os.listdir(d))
                     if os.path.isfile(os.path.join(d, n))]
            if files:
                results.append(_classify_challenge(d, files))
    else:
        files = [(n, os.path.join(base, n)) for n in sorted(os.listdir(base))
                 if os.path.isfile(os.path.join(base, n))]
        if files:
            results.append(_classify_challenge(base, files))
    return results


def _flat(rows):
    out = []
    for c in rows:
        for f in c["files"]:
            out.append({
                "challenge": c["name"],
                "category": c["category"],
                "confidence": c["confidence"],
                "role": f["role"],
                "file": f["name"],
                "kind": f["kind"],
                "arch": f.get("arch", "-"),
                "pie": f.get("pie", "-"),
                "nx": f.get("nx", "-"),
                "relro": f.get("relro", "-"),
                "canary": f.get("canary", "-"),
                "size": f["size"],
            })
    return out


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    directory = sys.argv[1]
    rows = scan(directory)
    if "--json" in sys.argv:
        print(json.dumps(rows, ensure_ascii=True, indent=2))
        return
    if not rows:
        print("(no files detected)")
        return
    flat = _flat(rows)
    cols = ["challenge", "category", "confidence", "role", "file",
            "kind", "arch", "pie", "nx", "relro", "canary"]
    print("\t".join(cols))
    for r in flat:
        print("\t".join(str(r.get(c, "-")) for c in cols))


if __name__ == "__main__":
    main()
