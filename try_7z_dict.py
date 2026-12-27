#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
7z 加密包字典验证器（仅用于恢复你自己的文件）

依赖: py7zr (pip install py7zr)
用法:
    python try_7z_dict.py <加密文件.7z> <候选字典.txt> [--workers 8] [--start 0] [--limit 400]
"""

from __future__ import annotations

import argparse
import concurrent.futures
import sys
import time
from pathlib import Path

ARCHIVE = ""


def _init(archive: str) -> None:
    global ARCHIVE
    ARCHIVE = archive


def check(pwd: str) -> str | None:
    import py7zr
    try:
        with py7zr.SevenZipFile(ARCHIVE, "r", password=pwd) as z:
            z.getnames()
        return pwd
    except Exception:
        return None


def main() -> int:
    global ARCHIVE
    ap = argparse.ArgumentParser(description="7z 加密包多进程字典验证")
    ap.add_argument("archive", help="目标 .7z 文件")
    ap.add_argument("dict", help="候选密码字典（UTF-8，每行一条）")
    ap.add_argument("--workers", type=int, default=8, help="并发进程数（默认 8）")
    ap.add_argument("--start", type=int, default=0, help="从第几条开始（默认 0）")
    ap.add_argument("--limit", type=int, default=0, help="最多试几条（默认全部）")
    args = ap.parse_args()

    ARCHIVE = str(Path(args.archive).resolve())
    words = [w.rstrip("\r\n") for w in Path(args.dict).read_text(
        encoding="utf-8", errors="ignore").splitlines() if w.strip()]
    words = words[args.start:]
    if args.limit:
        words = words[:args.limit]
    if not words:
        print("[!] 没有待验证的候选密码")
        return 2

    print(f"目标: {ARCHIVE}\n候选: {len(words)} 条 | 并发: {args.workers} 进程", flush=True)
    t0 = time.perf_counter()
    hit = None
    with concurrent.futures.ProcessPoolExecutor(
        max_workers=args.workers, initializer=_init, initargs=(ARCHIVE,)
    ) as ex:
        for i, pwd in enumerate(ex.map(check, words, chunksize=4), 1):
            if pwd is not None:
                hit = pwd
                break
            if i % 200 == 0:
                el = time.perf_counter() - t0
                print(f"  已试 {i}/{len(words)} | 用时 {el:.1f}s | {i/el:.1f} H/s", flush=True)
    el = time.perf_counter() - t0
    if hit:
        print(f"\n>>> 命中密码: {hit!r} (第 {i} 条, 用时 {el:.1f}s)", flush=True)
        import py7zr
        with py7zr.SevenZipFile(ARCHIVE, "r", password=hit) as z:
            print("    包内文件:", z.getnames())
            print("    完整校验:", z.test())
        return 0
    print(f"\n未命中（共试 {i}/{len(words)} 条，用时 {el:.1f}s）", flush=True)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
