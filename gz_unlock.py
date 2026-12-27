#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GZ 压缩包诊断与密码恢复助手

背景：标准 gzip(.gz, RFC 1952) 格式本身不支持密码保护。
"忘记 .gz 密码" 通常是以下几种情况之一：
  1) 文件扩展名被改错，真实格式是 ZIP / RAR / 7z；
  2) 是 .tar.gz，里面的某个文件是加密的 ZIP / RAR / 7z；
  3) 数据先被 OpenSSL / GPG 加密，又被 gzip 压缩（或反之）；
  4) 文件其实未加密，只是解压工具或后缀名不对。

本程序负责"先诊断、后恢复"，避免在不可能的空间里盲跑：
  - 识别真实文件格式（含 gzip 多层嵌套，最多 3 层）
  - 检查 ZIP / RAR 是否加密、加密方式与参数
  - 对诊断出的 ZIP / RAR 加密包，调用已安装的 archive-password-recovery 引擎
  - 对 OpenSSL Salted__ 加密层，用候选字典做离线验证
  - 对 7z 加密包，解析 AES 迭代参数，并支持多进程密码本字典验证（需 py7zr）
  - 对长随机密码，明确给出可行性结论，不做无望尝试

仅用于恢复你自己拥有/有权访问的文件。
用法：
  python gz_unlock.py <文件路径>                 # 只诊断，不改动文件
  python gz_unlock.py <文件路径> --extract       # 诊断并解出内嵌层到磁盘
  python gz_unlock.py <文件路径> --recover       # 诊断并在可破时自动尝试恢复
  python gz_unlock.py <文件路径> --recover --level fast --dict 候选.txt
  python gz_unlock.py 加密文件.7z --recover --dict 密码本.txt --workers 10 --verify
  python gz_unlock.py --selftest                 # 内置自检（不依赖外部文件）
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import multiprocessing
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import threading
import time
import zipfile
from pathlib import Path

MAX_SNIFF = 8 * 1024 * 1024          # 诊断时最多解压 8 MB 用于识别内部格式
MAX_HEAD = 64 * 1024
RECOVER_SCRIPT = Path(
    os.environ.get(
        "GZ_RECOVER_SCRIPT",
        Path.home() / ".workbuddy" / "skills" / "archive-password-recovery" / "scripts" / "rar_unlock.py",
    )
)
AES_256_CBC_METHOD = b"\x06\xf1\x07\x01"   # 7z AES-256-CBC + SHA-256
_7Z_TARGET = ""                            # 多进程工作进程的全局目标路径
_7Z_SAMPLE = None                          # (最小文件名, CRC32)，用于真实内容校验
_7Z_TMP = None                             # 工作进程的临时解压目录


class TaskControl:
    """任务暂停 / 继续 / 停止控制（线程安全，Web 与命令行共用）。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._paused = False
        self._cancelled = False
        self._resume = threading.Event()
        self._resume.set()
        self._pause_started: float | None = None
        self.paused_seconds = 0.0

    def pause(self) -> None:
        with self._lock:
            if not self._paused and not self._cancelled:
                self._paused = True
                self._resume.clear()
                self._pause_started = time.perf_counter()

    def resume(self) -> None:
        with self._lock:
            if self._paused:
                if self._pause_started is not None:
                    self.paused_seconds += time.perf_counter() - self._pause_started
                    self._pause_started = None
                self._paused = False
                self._resume.set()

    def stop(self) -> None:
        with self._lock:
            if self._paused and self._pause_started is not None:
                self.paused_seconds += time.perf_counter() - self._pause_started
                self._pause_started = None
            self._paused = False
            self._cancelled = True
            self._resume.set()

    @property
    def is_paused(self) -> bool:
        with self._lock:
            return self._paused

    @property
    def is_cancelled(self) -> bool:
        with self._lock:
            return self._cancelled

    def wait_if_paused(self) -> None:
        """暂停时阻塞等待，直到继续或停止。"""
        while True:
            with self._lock:
                if self._cancelled:
                    return
                if not self._paused:
                    return
                ev = self._resume
            ev.wait(0.25)


# --------------------------------------------------------------------------- #
# 格式识别
# --------------------------------------------------------------------------- #

def sniff(data: bytes) -> str:
    """根据文件头字节返回格式名。"""
    if data.startswith(b"\x1f\x8b\x08"):
        return "GZIP"
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06") or data.startswith(b"PK\x07\x08"):
        return "ZIP"
    if data.startswith(b"Rar!\x1a\x07\x01\x00"):
        return "RAR5"
    if data.startswith(b"Rar!\x1a\x07\x00"):
        return "RAR4"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7Z"
    if data.startswith(b"Salted__"):
        return "OPENSSL_ENC"
    if data.startswith(b"\x84\x0f\x49\xe6") or data.startswith(b"-----BEGIN PGP MESSAGE"):
        return "GPG"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "TAR"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "XZ"
    if data.startswith(b"BZh"):
        return "BZIP2"
    if data.startswith(b"\x28\xb5\x2f\xfd"):
        return "ZSTD"
    if data.startswith(b"\x04\x22\x4d\x18"):
        return "LZ4"
    return "UNKNOWN"


def gzip_header_info(data: bytes) -> str:
    """解析 gzip 头部固定字段与可选字段，不解压内容。"""
    if len(data) < 10 or not data.startswith(b"\x1f\x8b\x08"):
        return "非 gzip 头"
    _id1, _id2, cm, flg, mtime, xfl, os_id = struct.unpack("<BBBBIBB", data[:10])
    parts = [
        f"压缩方法={cm}(deflate)",
        f"FLG=0x{flg:02x}",
        f"XFL=0x{xfl:02x}",
        f"OS=0x{os_id:02x}",
    ]
    # RFC 1952 中 FLG bit5 为保留位，绝无加密字段
    bits = []
    for bit, name in ((0x01, "FTEXT"), (0x02, "FHCRC"), (0x04, "FEXTRA"),
                      (0x08, "FNAME"), (0x10, "FCOMMENT"), (0x20, "保留位")):
        if flg & bit:
            bits.append(name)
    parts.append("标志=" + (",".join(bits) if bits else "无"))
    off = 10
    if flg & 0x04 and off + 2 <= len(data):
        xlen = struct.unpack_from("<H", data, off)[0]
        off += 2 + xlen
    if flg & 0x08:
        end = data.find(b"\x00", off)
        if end != -1:
            parts.append("原文件名=" + data[off:end].decode("utf-8", "replace"))
            off = end + 1
    if flg & 0x10:
        end = data.find(b"\x00", off)
        if end != -1:
            parts.append("注释=" + data[off:end].decode("utf-8", "replace")[:80])
    return " | ".join(parts)


def zip_encryption_info(path: Path) -> list[str]:
    """列出 ZIP 中每个条目的加密方式。"""
    out = []
    try:
        with zipfile.ZipFile(path) as zf:
            for zi in zf.infolist():
                if zi.flag_bits & 0x1:
                    # 检查 WinZip AES 扩展区 0x9901
                    aes = None
                    with open(path, "rb") as f:
                        f.seek(zi.header_offset)
                        lh = f.read(30)
                        if len(lh) == 30 and lh[:4] == b"PK\x03\x04":
                            name_len, extra_len = struct.unpack_from("<HH", lh, 26)
                            f.seek(zi.header_offset + 30 + name_len)
                            extra = f.read(extra_len)
                            p = 0
                            while p + 4 <= len(extra):
                                hid, hsz = struct.unpack_from("<HH", extra, p)
                                if hid == 0x9901 and hsz >= 7:
                                    ver, vendor, strength = struct.unpack_from("<HHB", extra, p + 4)
                                    aes = f"WinZip AES-{ {1: 128, 2: 192, 3: 256}.get(strength, '?') }位"
                                    break
                                p += 4 + hsz
                    out.append(f"  - {zi.filename} : {aes or 'ZipCrypto(传统加密)'}"
                               f", 压缩后 {zi.compress_size} 字节")
    except Exception as exc:
        out.append(f"  - ZIP 解析失败: {exc}")
    return out


def peek_gzip(path: Path, limit: int = MAX_SNIFF) -> bytes:
    """只解压 gzip 的前 limit 字节，用于快速判断内部格式。"""
    with gzip.open(path, "rb") as gz:
        return gz.read(limit)


# --------------------------------------------------------------------------- #
# 7z 加密参数解析与字典验证（依赖 py7zr）
# --------------------------------------------------------------------------- #

def _import_py7zr():
    try:
        import py7zr
        return py7zr
    except ImportError:
        return None


def _describe_7z_coders(coders) -> list[str]:
    """把 7z coder 列表转成可读的加密/压缩参数。"""
    out = []
    for c in coders or []:
        method = c.get("method", b"") or b""
        props = c.get("properties", b"") or b""
        if method == AES_256_CBC_METHOD:
            cycles = props[0] & 0x3F if props else 0
            out.append(f"  加密: AES-256-CBC + SHA-256 KDF, 迭代 2^{cycles} = {1 << cycles:,} 次")
        elif method.startswith(b"\x03"):
            out.append("  压缩: LZMA2")
        elif method.startswith(b"\x21"):
            out.append("  压缩: LZMA")
    return out


def _coders_from_header(z) -> list[dict]:
    try:
        ms = z.archive.header.main_streams
        if ms and ms.unpackinfo and ms.unpackinfo.folders:
            return ms.unpackinfo.folders[0].coders or []
    except Exception:
        pass
    return []


def sevenzip_info(path: Path) -> list[str]:
    """读取 7z 头信息，报告加密方式、迭代次数与是否加密文件名。"""
    py7zr = _import_py7zr()
    if py7zr is None:
        return ["  [!] 需要 py7zr 才能解析 7z：pip install py7zr"]
    out = []
    try:
        with py7zr.SevenZipFile(path, "r") as z:
            names = z.getnames()
        out.append(f"  文件名未加密（包内 {len(names)} 个条目）")
        if names:
            out.append("  条目示例: " + ", ".join(names[:5]))
        out += _describe_7z_coders(_coders_from_header(z))
        out.append("  结论: 文件名可见；内容若加密可用 --recover --dict <密码本> 验证。")
        return out
    except py7zr.exceptions.PasswordRequired as exc:
        out.append("  文件名已加密（-mhe=on），需密码才能列出条目")
        coders = getattr(exc, "coders", None)
        if coders is None and exc.args and isinstance(exc.args[0], list):
            coders = exc.args[0]
        out += _describe_7z_coders(coders)
        out.append("  结论: 可用 --recover --dict <密码本> 做定向字典验证；")
        out.append("        长随机密码仍不可行，建议先寻找密码线索。")
        return out
    except Exception as exc:
        out.append(f"  [!] 7z 解析失败: {type(exc).__name__}: {exc}")
        return out


def _init_7z_worker(path: str) -> None:
    global _7Z_TARGET, _7Z_SAMPLE, _7Z_TMP
    import tempfile
    _7Z_TARGET = path
    _7Z_SAMPLE = None
    _7Z_TMP = tempfile.TemporaryDirectory(prefix="gz7z_")
    try:
        import py7zr
        with py7zr.SevenZipFile(path, "r") as z:
            infos = z.list()
        cands = [i for i in infos if not i.is_directory and (i.uncompressed or 0) > 0]
        if cands:
            best = min(cands, key=lambda x: x.uncompressed)
            _7Z_SAMPLE = (best.filename, best.crc32)
    except Exception:
        # 文件名已加密时无法预读条目，将在首次成功解密头部后确定样本文件
        pass


def _check_7z_pwd(pwd: str) -> str | None:
    """工作进程：对 7z 加密包验证一个候选密码。

    不能只靠 getnames()：文件名未加密（-mhe=off）时任何密码都能列出条目，
    必须定向解压一个最小文件并比对 CRC32 才能确认密码正确。
    """
    global _7Z_SAMPLE
    import shutil
    import zlib
    from pathlib import Path
    import py7zr
    try:
        with py7zr.SevenZipFile(_7Z_TARGET, "r", password=pwd) as z:
            if _7Z_SAMPLE is None:
                infos = [i for i in z.list()
                         if not i.is_directory and (i.uncompressed or 0) > 0]
                if not infos:
                    z.getnames()
                    return pwd
                best = min(infos, key=lambda x: x.uncompressed)
                _7Z_SAMPLE = (best.filename, best.crc32)
            name, crc = _7Z_SAMPLE
            td = Path(_7Z_TMP.name)
            for child in td.iterdir():
                if child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    child.unlink(missing_ok=True)
            z.extract(path=str(td), targets=[name])
            data = (td / name).read_bytes()
            if crc is None or (zlib.crc32(data) & 0xFFFFFFFF) == (crc & 0xFFFFFFFF):
                return pwd
    except Exception:
        return None
    return None


def try_7z_dict(path: Path, words: list[str], workers: int | None = None,
                progress_cb=None, control: TaskControl | None = None) -> str | None:
    """多进程字典验证 7z 加密包，命中返回密码，否则返回 None。

    progress_cb(done, total, elapsed) 可选，用于向界面上报进度。
    control 可选，支持暂停 / 继续 / 停止。
    """
    if _import_py7zr() is None:
        print("  [!] 需要 py7zr 库才能验证 7z：pip install py7zr")
        return None
    if not words:
        return None
    n = workers if workers and workers > 0 else min(10, max(1, (os.cpu_count() or 4) - 2))
    print(f"  7z 字典验证: {len(words):,} 条候选 | {n} 进程", flush=True)
    t0 = time.perf_counter()
    ctx = multiprocessing.get_context("spawn")
    pool = ctx.Pool(processes=n, initializer=_init_7z_worker,
                    initargs=(str(path.resolve()),))
    done = 0
    try:
        for start in range(0, len(words), n):
            if control:
                control.wait_if_paused()
                if control.is_cancelled:
                    print("  [已停止] 密码本验证已中止。", flush=True)
                    return None
            batch = words[start:start + n]
            for hit in pool.imap_unordered(_check_7z_pwd, batch, chunksize=1):
                done += 1
                el = time.perf_counter() - t0 - (control.paused_seconds if control else 0)
                if hit is not None:
                    print(f"  7z 字典进度: {done:,}/{len(words):,} | {el:.1f}s", flush=True)
                    if progress_cb:
                        progress_cb(done, len(words), el)
                    return hit
                if progress_cb:
                    progress_cb(done, len(words), el)
                if done % 200 == 0:
                    rate = done / el if el > 0 else 0
                    print(f"  7z 字典进度: {done:,}/{len(words):,} | {el:.1f}s | {rate:.1f} H/s", flush=True)
    finally:
        pool.terminate()
        pool.join()
    return None


# --------------------------------------------------------------------------- #
# OpenSSL 加密层的字典验证（gzip + openssl 常见组合）
# --------------------------------------------------------------------------- #

def _evp_bytes_to_key(password: bytes, salt: bytes, key_len: int, iv_len: int,
                      digest: str = "md5", iterations: int = 1) -> tuple[bytes, bytes]:
    """OpenSSL EVP_BytesToKey 兼容实现。"""
    derived = b""
    prev = b""
    while len(derived) < key_len + iv_len:
        h = hashlib.new(digest)
        h.update(prev + password + salt)
        for _ in range(iterations - 1):
            h.update(h.digest())
        prev = h.digest()
        derived += prev
    return derived[:key_len], derived[key_len:key_len + iv_len]


def try_openssl_dict(data: bytes, words: list[str]) -> str | None:
    """对 OpenSSL Salted__ 数据做字典尝试（AES-256-CBC / AES-128-CBC）。"""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        print("  [!] 需要 cryptography 库才能验证 OpenSSL 加密层：pip install cryptography")
        return None
    if len(data) < 32 or data[:8] != b"Salted__":
        return None
    salt, ct = data[8:16], data[16:]
    for pwd in words:
        pb = pwd.encode("utf-8")
        for key_len, digest in ((32, "md5"), (32, "sha256"), (16, "md5")):
            key, iv = _evp_bytes_to_key(pb, salt, key_len, 16, digest)
            dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
            plain = dec.update(ct[: len(ct) // 16 * 16]) + dec.finalize()
            pad = plain[-1] if plain else 0
            if not (1 <= pad <= 16) or plain[-pad:] != bytes([pad]) * pad:
                continue
            plain = plain[:-pad]
            fmt = sniff(plain)
            if fmt != "UNKNOWN":
                return f"{pwd}  (OpenSSL AES-{key_len * 8}-CBC, KDF={digest}, 明文格式={fmt})"
    return None


# --------------------------------------------------------------------------- #
# 诊断主流程
# --------------------------------------------------------------------------- #

def diagnose(path: Path, depth: int = 0, max_depth: int = 3,
             extract_dir: Path | None = None, outer_name: str = "") -> dict:
    """递归诊断一个文件的真实格式与加密状态。"""
    indent = "  " * depth
    with open(path, "rb") as f:
        head = f.read(MAX_HEAD)
    fmt = sniff(head)
    display = outer_name or path.name
    print(f"{indent}[{display}] 大小={path.stat().st_size:,} 字节 | 真实格式={fmt}")

    result = {"path": path, "format": fmt, "encrypted": False, "inner": []}

    if fmt == "GZIP":
        print(f"{indent}  gzip 头: {gzip_header_info(head)}")
        print(f"{indent}  说明: RFC 1952 的 gzip 格式没有密码字段，文件本身不可能因 gzip 而要求密码。")
        try:
            payload = peek_gzip(path)
        except Exception as exc:
            print(f"{indent}  [!] gzip 解压失败（文件可能损坏或不是真正的 gzip）: {exc}")
            return result
        inner_fmt = sniff(payload)
        print(f"{indent}  gzip 解压后前 {len(payload):,} 字节的格式 = {inner_fmt}")
        if inner_fmt == "TAR":
            print(f"{indent}  这是一个 .tar.gz 包：外层无密码；请检查包内是否有加密的 ZIP/RAR/7z 文件。")
            if depth < max_depth:
                try:
                    with tarfile.open(path, "r:gz") as tf:
                        members = tf.getmembers()
                    print(f"{indent}  包内共 {len(members)} 个条目，前 10 个：")
                    for m in members[:10]:
                        print(f"{indent}    - {m.name} ({m.size:,} 字节)")
                except Exception as exc:
                    print(f"{indent}  [!] 读取 tar 目录失败: {exc}")
        elif inner_fmt in ("ZIP", "RAR5", "RAR4", "7Z", "OPENSSL_ENC"):
            if extract_dir is not None and depth < max_depth:
                target_dir = extract_dir
                target_dir.mkdir(parents=True, exist_ok=True)
                ext = {"ZIP": ".zip", "RAR5": ".rar", "RAR4": ".rar",
                       "7Z": ".7z", "OPENSSL_ENC": ".enc"}[inner_fmt]
                inner_path = target_dir / (path.stem + "_inner" + ext)
                with gzip.open(path, "rb") as gz, open(inner_path, "wb") as out:
                    shutil.copyfileobj(gz, out, length=1024 * 1024)
                print(f"{indent}  -> 已解出内嵌层: {inner_path}")
                sub = diagnose(inner_path, depth + 1, max_depth, extract_dir,
                               outer_name=f"gzip 内嵌层 ({inner_path.name})")
                result["inner"].append(sub)
            else:
                print(f"{indent}  gzip 内嵌 {inner_fmt} 加密/归档层；"
                      f"加 --extract 可将其解出后做密码恢复。")
        elif inner_fmt == "UNKNOWN":
            print(f"{indent}  前 32 字节: {payload[:32].hex()}")
            print(f"{indent}  可打印片段: {''.join(chr(c) if 32 <= c < 127 else '.' for c in payload[:64])}")
            print(f"{indent}  可能为纯数据、自定义加密或已损坏的流；需要确认生成方式。")
        else:
            print(f"{indent}  内层为 {inner_fmt}，可直接解压。")

    elif fmt == "ZIP":
        enc = zip_encryption_info(path)
        if enc:
            result["encrypted"] = True
            print(f"{indent}  [加密条目 {len(enc)} 个]")
            for line in enc:
                print(f"{indent}{line}")
            print(f"{indent}  结论: 可恢复（调用 archive-password-recovery 引擎，ZIP 无需额外下载）")
        else:
            print(f"{indent}  结论: 未加密，可直接解压。")

    elif fmt in ("RAR5", "RAR4"):
        print(f"{indent}  结论: {fmt} 格式；是否加密及是否可恢复请用 archive-password-recovery 的 --info 确认。")
        result["encrypted"] = True   # 需进一步探测

    elif fmt == "7Z":
        result["encrypted"] = True
        for line in sevenzip_info(path):
            print(f"{indent}{line}")

    elif fmt == "OPENSSL_ENC":
        result["encrypted"] = True
        print(f"{indent}  结论: OpenSSL 'Salted__' 加密数据（常见于 openssl enc 加密后再 gzip）。")
        print(f"{indent}  可用 --recover --dict <候选字典> 尝试常见口令。")

    elif fmt == "GPG":
        result["encrypted"] = True
        print(f"{indent}  结论: GPG/PGP 加密数据，需要对应私钥或口令，不属于压缩包密码恢复范畴。")

    else:
        print(f"{indent}  前 32 字节: {head[:32].hex()}")
        print(f"{indent}  可打印片段: {''.join(chr(c) if 32 <= c < 127 else '.' for c in head[:64])}")
        print(f"{indent}  结论: 未识别的格式；如果双击时提示要密码，很可能是扩展名被改错或文件不完整。")

    return result


# --------------------------------------------------------------------------- #
# 恢复调度
# --------------------------------------------------------------------------- #

def call_recovery_engine(path: Path, level: str = "fast", custom_dict: str | None = None,
                         verify: bool = False) -> int:
    """调用已安装的 archive-password-recovery 引擎。"""
    if not RECOVER_SCRIPT.exists():
        print(f"[!] 未找到恢复引擎: {RECOVER_SCRIPT}")
        return 2
    cmd = [sys.executable, str(RECOVER_SCRIPT), str(path), "--level", level]
    if custom_dict:
        cmd += ["--dict", custom_dict]
    if verify:
        cmd += ["--verify"]
    print(f"\n>>> 调用恢复引擎: {' '.join(cmd)}", flush=True)
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace", bufsize=1,
    )
    assert proc.stdout is not None
    for line in proc.stdout:
        print(line, end="", flush=True)
    return proc.wait()


def recover(path: Path, level: str, custom_dict: str | None,
            extract_dir: Path | None, verify: bool, workers: int | None = None,
            progress_cb=None, control: TaskControl | None = None) -> int:
    res = diagnose(path, extract_dir=extract_dir)
    print("\n" + "=" * 68)

    def walk(r: dict) -> int:
        if r["format"] in ("ZIP", "RAR5", "RAR4"):
            return call_recovery_engine(r["path"], level, custom_dict, verify)
        if r["format"] == "7Z":
            if not custom_dict or not Path(custom_dict).is_file():
                print("  [!] 7z 恢复需要候选密码字典：请加 --dict <密码本.txt>（UTF-8 每行一条）")
                return 1
            words = [w.strip() for w in Path(custom_dict).read_text(
                encoding="utf-8", errors="ignore").splitlines() if w.strip()]
            found = try_7z_dict(r["path"], words, workers, progress_cb, control)
            if control and control.is_cancelled:
                return 2
            if found:
                print(f">>> 命中 7z 密码: {found}")
                if verify:
                    py7zr = _import_py7zr()
                    if py7zr is not None:
                        with py7zr.SevenZipFile(r["path"], "r", password=found) as z:
                            print("    包内文件:", z.getnames())
                            print("    完整校验:", z.test())
                return 0
            print(f">>> 7z 字典未命中（共 {len(words):,} 条）。可补充更贴合线索的候选词后重试。")
            return 1
        if r["format"] == "OPENSSL_ENC":
            words = []
            if custom_dict and Path(custom_dict).exists():
                words = [w.strip() for w in Path(custom_dict).read_text(
                    encoding="utf-8", errors="ignore").splitlines() if w.strip()]
            with open(r["path"], "rb") as f:
                blob = f.read(2 * 1024 * 1024)
            found = try_openssl_dict(blob, words)
            if found:
                print(f">>> 命中 OpenSSL 口令: {found}")
                return 0
            print(f">>> 字典未命中（尝试 {len(words)} 条）。可补充更贴合个人习惯的候选字典后重试。")
            return 1
        for sub in r["inner"]:
            rc = walk(sub)
            if rc == 0:
                return 0
        return 1

    return walk(res)


# --------------------------------------------------------------------------- #
# 自检（纯内存/临时目录，不触碰用户文件）
# --------------------------------------------------------------------------- #

def selftest() -> int:
    import tempfile
    with tempfile.TemporaryDirectory(prefix="gz_unlock_test_") as td:
        td = Path(td)
        # 1) 普通 tar.gz（无密码）
        plain = td / "plain.txt"
        plain.write_text("hello gzip", encoding="utf-8")
        tgz = td / "sample.tar.gz"
        with tarfile.open(tgz, "w:gz") as tf:
            tf.add(plain, arcname="plain.txt")
        # 2) gzip 包裹未加密 zip
        zp = td / "inner.zip"
        with zipfile.ZipFile(zp, "w") as zf:
            zf.writestr("a.txt", "hello zip")
        gz_zip = td / "wrapped.gz"
        with open(zp, "rb") as f, gzip.open(gz_zip, "wb") as g:
            g.write(f.read())
        # 3) 改名为 .gz 的 zip
        fake = td / "fake.gz"
        fake.write_bytes(zp.read_bytes())

        for p in (tgz, gz_zip, fake):
            print("-" * 68)
            diagnose(p, max_depth=1)
        if _import_py7zr() is not None:
            import py7zr
            z7 = td / "sample.7z"
            with py7zr.SevenZipFile(z7, "w", password="SelfTest_2026!", header_encryption=True) as z:
                z.write(plain, arcname="plain.txt")
            print("-" * 68)
            diagnose(z7, max_depth=1)
            hit = try_7z_dict(z7, ["wrong1", "SelfTest_2026!", "wrong2"], workers=2)
            print(f"  7z 字典验证自检(-mhe=on): {'命中 SelfTest_2026!' if hit == 'SelfTest_2026!' else '失败'}")
            assert hit == "SelfTest_2026!", "7z 字典验证未命中已知密码"
            # 文件名未加密时，getnames() 不校验密码，必须靠 CRC 内容校验排除假阳性
            z7_off = td / "sample_mhe_off.7z"
            with py7zr.SevenZipFile(z7_off, "w", password="SelfTest_2026!",
                                    header_encryption=False) as z:
                z.write(plain, arcname="plain.txt")
            hit_off = try_7z_dict(z7_off, ["LD", "ld", "SelfTest_2026!"], workers=2)
            print(f"  7z 字典验证自检(-mhe=off): {'命中 SelfTest_2026!' if hit_off == 'SelfTest_2026!' else '失败'}")
            assert hit_off == "SelfTest_2026!", "7z 文件名未加密时出现密码假阳性"
        else:
            print("\n[提示] 未安装 py7zr，跳过 7z 自检（pip install py7zr 可启用）。")
    print("\n自检完成：所有诊断分支均正常。")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=".GZ 压缩包诊断与密码恢复助手（仅用于自己的文件）")
    ap.add_argument("archive", nargs="?", help="目标文件路径（任意扩展名，会自动识别真实格式）")
    ap.add_argument("--extract", action="store_true", help="把 gzip 内嵌层解出到磁盘")
    ap.add_argument("--out", help="内嵌层输出目录（默认 <文件所在目录>/_gz_inner）")
    ap.add_argument("--recover", action="store_true", help="诊断后自动调用密码恢复引擎")
    ap.add_argument("--level", choices=["fast", "mid", "deep"], default="fast",
                    help="恢复强度档位（默认 fast；mid/deep 可能长时间占用算力）")
    ap.add_argument("--dict", help="自定义候选密码字典（UTF-8，每行一条；7z/OpenSSL 恢复必需）")
    ap.add_argument("--workers", type=int, default=0,
                    help="7z 字典验证并发进程数（默认自动，约 CPU 核心数-2）")
    ap.add_argument("--verify", action="store_true", help="命中后调用 7z 做完整解压校验")
    ap.add_argument("--selftest", action="store_true", help="运行内置自检")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if not args.archive:
        ap.error("请提供目标文件路径，或使用 --selftest")

    path = Path(args.archive)
    if not path.is_file():
        print(f"[!] 文件不存在: {path}")
        return 2

    out_dir = Path(args.out) if args.out else (path.parent / "_gz_inner" if args.extract else None)
    if args.recover:
        return recover(path, args.level, args.dict,
                       out_dir or (path.parent / "_gz_inner"), args.verify, args.workers)
    diagnose(path, extract_dir=out_dir)
    print("\n提示：本程序只读取文件头做判断，不会修改或删除你的原始文件。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
