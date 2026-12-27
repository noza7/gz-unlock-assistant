#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GZ 解锁助手 · 本地 Web 界面后端（Python 标准库，零依赖）

启动方式：
    python gz_unlock_web.py            # 自动打开浏览器
    python gz_unlock_web.py --port 18765
    python gz_unlock_web.py --no-browser

仅监听 127.0.0.1，所有文件读取都在本机完成，不会上传到任何外部服务。
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import string
import sys
import threading
import time
import uuid
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

import gz_unlock

HERE = Path(__file__).resolve().parent
UI_FILE = HERE / "web_ui.html"
VERSION = "2.1"

TASKS: dict[str, dict] = {}
CONTROLS: dict[str, gz_unlock.TaskControl] = {}
TASKS_LOCK = threading.Lock()
TASK_RUN_LOCK = threading.Lock()
ORIG_STDERR = sys.stderr


class LogCapture:
    """把诊断/恢复过程的 print 输出收集到对应任务，供界面实时轮询。"""

    def __init__(self, task: dict):
        self.task = task

    def write(self, s: str) -> int:
        if s:
            with TASKS_LOCK:
                for line in s.splitlines():
                    self.task["lines"].append(line)
                if len(self.task["lines"]) > 4000:
                    self.task["lines"] = self.task["lines"][-4000:]
        return len(s)

    def flush(self) -> None:
        pass


def list_drives() -> list[dict]:
    if os.name == "nt":
        import ctypes
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        return [{"name": f"{ch}:\\", "path": f"{ch}:\\"}
                for i, ch in enumerate(string.ascii_uppercase) if mask & (1 << i)]
    return [{"name": "/", "path": "/"}]


def shortcuts() -> list[dict]:
    """常用目录快捷入口。"""
    home = Path.home()
    candidates = [
        ("桌面", home / "Desktop"),
        ("下载", home / "Downloads"),
        ("文档", home / "Documents"),
        ("本程序", HERE),
    ]
    out, seen = [], set()
    for name, p in candidates:
        if p.exists():
            rp = str(p.resolve())
            if rp not in seen:
                seen.add(rp)
                out.append({"name": name, "path": rp})
    return out


def browse(target: str | None) -> dict:
    """列出目录内容（只读）。target 为空时返回磁盘根目录列表。"""
    if not target:
        return {"current": "", "parent": None, "drives": list_drives(),
                "shortcuts": shortcuts(), "dirs": [], "files": []}
    p = Path(target)
    if not p.exists():
        raise FileNotFoundError(f"路径不存在: {target}")
    if p.is_file():
        p = p.parent
    p = p.resolve()
    dirs, files = [], []
    try:
        for entry in sorted(p.iterdir(), key=lambda e: (not e.is_dir(), e.name.lower())):
            try:
                if entry.is_dir():
                    dirs.append({"name": entry.name, "path": str(entry)})
                elif entry.is_file():
                    st = entry.stat()
                    files.append({
                        "name": entry.name,
                        "path": str(entry),
                        "size": st.st_size,
                        "mtime": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
                    })
                if len(dirs) + len(files) >= 2000:
                    break
            except OSError:
                continue
    except PermissionError as exc:
        raise PermissionError(f"无权限读取目录: {p}") from exc
    parent = str(p.parent) if p.parent != p else None
    return {"current": str(p), "parent": parent, "drives": list_drives(),
            "shortcuts": shortcuts(), "dirs": dirs, "files": files}


def run_task(task_id: str, action: str, params: dict) -> None:
    with TASKS_LOCK:
        task = TASKS[task_id]
        control = CONTROLS.get(task_id) or gz_unlock.TaskControl()
        CONTROLS[task_id] = control
    task["status"] = "running"

    def set_progress(phase: str, done=None, total=None, rate=None, eta=None) -> None:
        with TASKS_LOCK:
            old = task.get("progress") or {}
            task["progress"] = {
                "phase": phase,
                "done": old.get("done") if done is None else done,
                "total": old.get("total") if total is None else total,
                "rate": old.get("rate") if rate is None else rate,
                "eta": old.get("eta") if eta is None else eta,
            }

    def on_7z_progress(done: int, total: int, elapsed: float) -> None:
        rate = done / elapsed if elapsed > 0 else 0
        eta = (total - done) / rate if rate > 0 and total else None
        set_progress("正在验证密码本", done, total, round(rate, 1),
                     round(eta, 1) if eta is not None else None)

    try:
        with TASK_RUN_LOCK, contextlib.redirect_stdout(LogCapture(task)), contextlib.redirect_stderr(LogCapture(task)):
            set_progress("正在识别文件格式…")
            path = Path(params["path"])
            if action == "diagnose":
                out = params.get("out_dir") or (
                    str(path.parent / "_gz_inner") if params.get("extract") else None
                )
                gz_unlock.diagnose(
                    path,
                    extract_dir=Path(out) if out else None,
                )
                set_progress("诊断完成")
            elif action == "recover":
                out = params.get("out_dir") or str(path.parent / "_gz_inner")
                code = gz_unlock.recover(
                    path,
                    level=params.get("level", "fast"),
                    custom_dict=params.get("dict") or None,
                    extract_dir=Path(out),
                    verify=bool(params.get("verify", False)),
                    workers=max(0, min(32, int(params.get("workers") or 0))),
                    progress_cb=on_7z_progress,
                    control=control,
                )
                print(f"\n[恢复流程结束，返回码 {code}]", flush=True)
                if code == 2:
                    task["status"] = "stopped"
                    set_progress("已停止")
                else:
                    set_progress("命中密码" if code == 0 else "流程结束（未命中或不可行）")
            else:
                raise ValueError(f"未知操作: {action}")
    except Exception as exc:
        print(f"\n[错误] {type(exc).__name__}: {exc}", flush=True)
        task["status"] = "error"
        task["error"] = str(exc)
        set_progress("执行出错")
    else:
        if task["status"] == "running":
            task["status"] = "done"
    finally:
        task["finished_at"] = time.time()


class LocalServer(ThreadingHTTPServer):
    # 不启用 SO_REUSEADDR，避免 Windows 上撞到已有服务却“启动成功但收不到请求”
    allow_reuse_address = False
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    server_version = "GZUnlockUI/1.0"

    def log_message(self, fmt: str, *args) -> None:
        # 只记录 API 调用，屏蔽静态资源噪音
        if "/api/" in self.path:
            ORIG_STDERR.write("[HTTP] " + (fmt % args) + "\n")
            ORIG_STDERR.flush()

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj: dict, code: int = 200) -> None:
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _body_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path
        try:
            if route == "/api/version":
                self._json({"version": VERSION, "port": self.server.server_address[1]})
                return

            if route in ("/", "/index.html", "/web_ui.html"):
                if not UI_FILE.exists():
                    self._json({"error": "缺少 web_ui.html"}, 500)
                    return
                self._send(200, UI_FILE.read_bytes(), "text/html; charset=utf-8")
                return

            if route == "/api/browse":
                qs = {}
                for part in parsed.query.split("&"):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        qs[unquote(k)] = unquote(v)
                self._json(browse(qs.get("dir")))
                return

            if route.startswith("/api/task/"):
                tid = route.split("/")[-1]
                with TASKS_LOCK:
                    task = TASKS.get(tid)
                if not task:
                    self._json({"error": "任务不存在"}, 404)
                    return
                with TASKS_LOCK:
                    lines = list(task["lines"])
                    control = CONTROLS.get(tid)
                    paused = bool(control and control.is_paused)
                self._json({
                    "id": tid,
                    "status": task["status"],
                    "lines": lines,
                    "error": task.get("error"),
                    "progress": task.get("progress"),
                    "paused": paused,
                })
                return

            self._json({"error": "未找到接口"}, 404)
        except Exception as exc:
            self._json({"error": f"{type(exc).__name__}: {exc}"}, 400)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path
        try:
            data = self._body_json()
            if route.startswith("/api/control/"):
                tid = route.split("/")[-1]
                with TASKS_LOCK:
                    task = TASKS.get(tid)
                    control = CONTROLS.get(tid)
                if not task or not control:
                    self._json({"error": "任务不存在"}, 404)
                    return
                if task["status"] not in ("queued", "running"):
                    self._json({"error": "任务已结束"}, 400)
                    return
                act = data.get("action", "")
                if act == "pause":
                    control.pause()
                    with TASKS_LOCK:
                        task["progress"]["phase"] = "已暂停"
                    print("\n[已暂停] 等待继续…", flush=True)
                elif act == "resume":
                    control.resume()
                    with TASKS_LOCK:
                        task["progress"]["phase"] = "正在验证密码本"
                    print("\n[已继续]", flush=True)
                elif act == "stop":
                    control.stop()
                    with TASKS_LOCK:
                        task["progress"]["phase"] = "正在停止…"
                    print("\n[停止请求] 正在中止任务…", flush=True)
                else:
                    self._json({"error": "无效的控制指令"}, 400)
                    return
                self._json({"ok": True, "paused": control.is_paused})
                return

            if route in ("/api/diagnose", "/api/recover"):
                path = data.get("path", "").strip().strip('"')
                if not path or not Path(path).is_file():
                    self._json({"error": f"文件不存在或路径无效：{path}"}, 400)
                    return
                action = "diagnose" if route.endswith("diagnose") else "recover"
                tid = uuid.uuid4().hex[:12]
                with TASKS_LOCK:
                    TASKS[tid] = {
                        "status": "queued", "lines": [], "error": None,
                        "progress": {"phase": "排队中", "done": None, "total": None,
                                     "rate": None, "eta": None},
                        "created_at": time.time(),
                    }
                    CONTROLS[tid] = gz_unlock.TaskControl()
                t = threading.Thread(target=run_task, args=(tid, action, {**data, "path": path}),
                                     daemon=True)
                t.start()
                self._json({"task_id": tid})
                return
            self._json({"error": "未找到接口"}, 404)
        except Exception as exc:
            self._json({"error": f"{type(exc).__name__}: {exc}"}, 400)


def main() -> int:
    ap = argparse.ArgumentParser(description="GZ 解锁助手 · 本地 Web 界面")
    ap.add_argument("--port", type=int, default=18765, help="监听端口（默认 18765）")
    ap.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    args = ap.parse_args()

    server = None
    actual_port = args.port
    for port in range(args.port, args.port + 50):
        try:
            server = LocalServer(("127.0.0.1", port), Handler)
            actual_port = port
            break
        except OSError:
            continue
    if server is None:
        print(f"[!] 端口 {args.port}~{args.port + 49} 均被占用，请用 --port 指定其他端口。")
        return 1
    url = f"http://127.0.0.1:{actual_port}/"
    print("=" * 60)
    print(f"  GZ 解锁助手 v{VERSION} · 本地图形界面已启动")
    print(f"  访问地址: {url}")
    print("  所有操作在本机完成，关闭本窗口即停止服务")
    print("  若浏览器仍显示旧界面，请关闭旧窗口后刷新本地址")
    print("=" * 60, flush=True)
    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n服务已停止。")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
