#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GZ 解锁助手 · 原生 Windows 桌面窗口（无需浏览器 / 无需端口）。

复用 gz_unlock.py 的诊断与恢复引擎，提供系统文件对话框、实时进度条、
暂停 / 继续 / 停止与命中密码展示。
"""
from __future__ import annotations

import contextlib
import os
import queue
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import gz_unlock

VERSION = "3.1"


def _default_dict() -> Path | None:
    """自动发现本地密码本：优先环境变量 GZ_DEFAULT_DICT，其次程序目录下的 密码本*.txt。"""
    env = os.environ.get("GZ_DEFAULT_DICT")
    if env:
        p = Path(env)
        return p if p.is_file() else None
    for p in sorted(HERE.glob("密码本*.txt")):
        if p.is_file():
            return p
    return None


DEFAULT_DICT = _default_dict()


class QueueWriter:
    """把 print 输出按行送入队列，供主线程安全刷新界面。"""

    def __init__(self, q: queue.Queue) -> None:
        self.q = q
        self.buf = ""

    def write(self, s: str) -> None:
        self.buf += s
        while "\n" in self.buf:
            line, self.buf = self.buf.split("\n", 1)
            self.q.put(("log", line.rstrip("\r")))

    def flush(self) -> None:
        if self.buf:
            self.q.put(("log", self.buf.rstrip("\r")))
            self.buf = ""


class App:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.q: queue.Queue = queue.Queue()
        self.control: gz_unlock.TaskControl | None = None
        self.worker: threading.Thread | None = None
        self.running = False
        self.last_hit: str | None = None
        self._hit_shown = False
        self.t0 = 0.0

        root.title(f"GZ 解锁助手 v{VERSION} · 本机运行")
        root.geometry("980x720")
        root.minsize(820, 600)

        style = ttk.Style()
        try:
            style.theme_use("vista")
        except Exception:
            pass
        style.configure("Blue.Horizontal.TProgressbar", troughcolor="#e2e8f0",
                        background="#2563eb", thickness=14)

        self._build()
        self._load_recent()
        self.root.after(80, self._poll)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------ #
    # 界面构建
    # ------------------------------------------------------------------ #
    def _build(self) -> None:
        root = self.root
        top = tk.Frame(root, bg="#1e293b", padx=16, pady=12)
        top.pack(fill="x")
        tk.Label(top, text="GZ 解锁助手", bg="#1e293b", fg="#ffffff",
                 font=("Microsoft YaHei UI", 16, "bold")).pack(side="left")
        tk.Label(top, text=f"  v{VERSION}", bg="#1e293b", fg="#93c5fd",
                 font=("Microsoft YaHei UI", 10)).pack(side="left", pady=5)
        tk.Label(top, text="● 仅本机运行 · 文件不上传", bg="#1e293b", fg="#6ee7b7",
                 font=("Microsoft YaHei UI", 10)).pack(side="right", pady=5)

        body = tk.Frame(root, padx=16, pady=12)
        body.pack(fill="both", expand=True)

        # 1. 目标文件
        f1 = tk.LabelFrame(body, text=" 1  选择目标文件 ", padx=10, pady=8,
                           font=("Microsoft YaHei UI", 10, "bold"))
        f1.pack(fill="x", pady=(0, 8))
        row = tk.Frame(f1)
        row.pack(fill="x")
        self.var_path = tk.StringVar()
        tk.Entry(row, textvariable=self.var_path, font=("Microsoft YaHei UI", 10)).pack(
            side="left", fill="x", expand=True, ipady=4)
        tk.Button(row, text="选择文件…", command=self.pick_file, width=13,
                  font=("Microsoft YaHei UI", 10)).pack(side="left", padx=(8, 0))
        tk.Button(row, text="粘贴路径", command=self.paste_path, width=10,
                  font=("Microsoft YaHei UI", 10)).pack(side="left", padx=(6, 0))
        self.cmb_recent_files = ttk.Combobox(f1, state="readonly",
                                             font=("Microsoft YaHei UI", 9))
        self.cmb_recent_files.pack(fill="x", pady=(6, 0))
        self.cmb_recent_files.bind("<<ComboboxSelected>>",
                                   lambda e: self.var_path.set(self.cmb_recent_files.get()))

        # 2. 恢复选项
        f2 = tk.LabelFrame(body, text=" 2  恢复选项 ", padx=10, pady=8,
                           font=("Microsoft YaHei UI", 10, "bold"))
        f2.pack(fill="x", pady=(0, 8))
        r_dict = tk.Frame(f2)
        r_dict.pack(fill="x")
        tk.Label(r_dict, text="候选密码本 (7z 必需)", width=18, anchor="w",
                 font=("Microsoft YaHei UI", 10)).pack(side="left")
        self.var_dict = tk.StringVar()
        tk.Entry(r_dict, textvariable=self.var_dict, font=("Microsoft YaHei UI", 10)).pack(
            side="left", fill="x", expand=True, ipady=3)
        tk.Button(r_dict, text="选择密码本…", command=self.pick_dict, width=13,
                  font=("Microsoft YaHei UI", 10)).pack(side="left", padx=(8, 0))
        self.cmb_recent_dicts = ttk.Combobox(f2, state="readonly",
                                             font=("Microsoft YaHei UI", 9))
        self.cmb_recent_dicts.pack(fill="x", pady=(6, 0))
        self.cmb_recent_dicts.bind("<<ComboboxSelected>>",
                                   lambda e: self.var_dict.set(self.cmb_recent_dicts.get()))

        r_opt = tk.Frame(f2)
        r_opt.pack(fill="x", pady=(8, 0))
        tk.Label(r_opt, text="强度", font=("Microsoft YaHei UI", 10)).pack(side="left")
        self.var_level = tk.StringVar(value="fast")
        ttk.Combobox(r_opt, textvariable=self.var_level, state="readonly", width=10,
                     values=["fast", "mid", "deep"]).pack(side="left", padx=(4, 14))
        tk.Label(r_opt, text="7z 并发进程数", font=("Microsoft YaHei UI", 10)).pack(side="left")
        self.var_workers = tk.StringVar(value="0")
        tk.Spinbox(r_opt, from_=0, to=32, width=5, textvariable=self.var_workers,
                   font=("Microsoft YaHei UI", 10)).pack(side="left", padx=(4, 14))
        tk.Label(r_opt, text="(0=自动)", fg="#64748b",
                 font=("Microsoft YaHei UI", 9)).pack(side="left")
        self.var_verify = tk.BooleanVar(value=False)
        tk.Checkbutton(r_opt, text="命中后完整校验", variable=self.var_verify,
                       font=("Microsoft YaHei UI", 10)).pack(side="left", padx=(14, 0))
        self.var_extract = tk.BooleanVar(value=False)
        tk.Checkbutton(r_opt, text="解出 gzip 内嵌层", variable=self.var_extract,
                       font=("Microsoft YaHei UI", 10)).pack(side="left", padx=(8, 0))

        # 操作按钮
        r_act = tk.Frame(body)
        r_act.pack(fill="x", pady=(2, 10))
        self.btn_diag = tk.Button(r_act, text="仅诊断（只读）", command=lambda: self.start("diagnose"),
                                  bg="#0d9488", fg="white", activebackground="#0f766e",
                                  font=("Microsoft YaHei UI", 10, "bold"), padx=16, pady=7)
        self.btn_diag.pack(side="left")
        self.btn_rec = tk.Button(r_act, text="诊断并尝试恢复", command=lambda: self.start("recover"),
                                 bg="#2563eb", fg="white", activebackground="#1d4ed8",
                                 font=("Microsoft YaHei UI", 10, "bold"), padx=16, pady=7)
        self.btn_rec.pack(side="left", padx=(10, 0))
        self.btn_pause = tk.Button(r_act, text="⏸ 暂停", command=self.toggle_pause,
                                   state="disabled", font=("Microsoft YaHei UI", 10), padx=12, pady=7)
        self.btn_pause.pack(side="left", padx=(20, 0))
        self.btn_stop = tk.Button(r_act, text="⏹ 停止", command=self.stop_task,
                                  state="disabled", font=("Microsoft YaHei UI", 10), padx=12, pady=7)
        self.btn_stop.pack(side="left", padx=(8, 0))
        self.lbl_status = tk.Label(r_act, text="等待操作", fg="#475569",
                                   font=("Microsoft YaHei UI", 10, "bold"))
        self.lbl_status.pack(side="right")

        # 进度区
        f_prog = tk.LabelFrame(body, text=" 3  执行进度 ", padx=10, pady=8,
                               font=("Microsoft YaHei UI", 10, "bold"))
        f_prog.pack(fill="x", pady=(0, 8))
        self.lbl_phase = tk.Label(f_prog, text="尚未开始", anchor="w",
                                  font=("Microsoft YaHei UI", 10))
        self.lbl_phase.pack(fill="x")
        self.pb = ttk.Progressbar(f_prog, style="Blue.Horizontal.TProgressbar",
                                  mode="determinate", maximum=100)
        self.pb.pack(fill="x", pady=(6, 4))
        self.lbl_meta = tk.Label(f_prog, text="", anchor="w", fg="#64748b",
                                 font=("Microsoft YaHei UI", 9))
        self.lbl_meta.pack(fill="x")

        # 命中结果
        self.f_hit = tk.Frame(body, bg="#fef08a", padx=12, pady=8,
                              highlightbackground="#eab308", highlightthickness=2)
        self.lbl_hit = tk.Label(self.f_hit, bg="#fef08a", fg="#000000", anchor="w",
                                font=("Consolas", 15, "bold"))
        self.lbl_hit.pack(side="left", fill="x", expand=True)
        tk.Button(self.f_hit, text="复制密码", command=self.copy_pwd,
                  font=("Microsoft YaHei UI", 9)).pack(side="left", padx=(8, 0))

        # 日志
        f_log = tk.LabelFrame(body, text=" 4  运行日志 ", padx=8, pady=6,
                              font=("Microsoft YaHei UI", 10, "bold"))
        f_log.pack(fill="both", expand=True)
        self.txt = tk.Text(f_log, bg="#0f172a", fg="#dbe4f3", insertbackground="#fff",
                           font=("Consolas", 10), state="disabled", wrap="word")
        self.txt.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(f_log, orient="vertical", command=self.txt.yview)
        sb.pack(side="right", fill="y")
        self.txt.configure(yscrollcommand=sb.set)
        self.txt.tag_configure("hit", foreground="#000000", background="#fde047",
                               font=("Consolas", 12, "bold"),
                               borderwidth=1, relief="solid")
        self.txt.tag_configure("err", foreground="#fca5a5")
        self.txt.tag_configure("ok", foreground="#6ee7b7")
        self._append("选择文件与密码本后点击按钮开始。仅在本机处理，不上传任何文件。\n")

    # ------------------------------------------------------------------ #
    # 文件选择
    # ------------------------------------------------------------------ #
    def pick_file(self) -> None:
        p = filedialog.askopenfilename(title="选择要诊断 / 恢复的文件",
                                       initialdir=self._init_dir(self.var_path.get()))
        if p:
            self.var_path.set(p)
            self._save_recent("files", p)

    def pick_dict(self) -> None:
        p = filedialog.askopenfilename(
            title="选择候选密码本",
            filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")],
            initialdir=self._init_dir(self.var_dict.get()))
        if p:
            self.var_dict.set(p)
            self._save_recent("dicts", p)

    def paste_path(self) -> None:
        try:
            txt = self.root.clipboard_get().strip().strip('"')
        except Exception:
            txt = ""
        if txt:
            self.var_path.set(txt)
            self._save_recent("files", txt)
        else:
            messagebox.showinfo("剪贴板为空", "请先复制文件路径，再点「粘贴路径」。")

    @staticmethod
    def _init_dir(path: str) -> str:
        if path and Path(path).parent.is_dir():
            return str(Path(path).parent)
        return str(HERE)

    def _recent_file(self, name: str) -> Path:
        return HERE / ".workbuddy" / f"recent_{name}.txt"

    def _load_recent(self) -> None:
        pairs = []
        for key, cmb, var in (("files", self.cmb_recent_files, self.var_path),
                              ("dicts", self.cmb_recent_dicts, self.var_dict)):
            p = self._recent_file(key)
            arr = [x for x in p.read_text(encoding="utf-8").splitlines()
                   if x and Path(x).exists()] if p.exists() else []
            cmb["values"] = arr
            if arr and not var.get():
                var.set(arr[0])
            pairs.append(arr)
        if not self.var_dict.get() and DEFAULT_DICT.is_file():
            self.var_dict.set(str(DEFAULT_DICT))

    def _save_recent(self, key: str, path: str) -> None:
        p = self._recent_file(key)
        arr = [x for x in p.read_text(encoding="utf-8").splitlines() if x] if p.exists() else []
        arr = [path] + [x for x in arr if x != path]
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("\n".join(arr[:8]) + "\n", encoding="utf-8")
        cmb = self.cmb_recent_files if key == "files" else self.cmb_recent_dicts
        cmb["values"] = [x for x in arr[:8] if Path(x).exists()]

    # ------------------------------------------------------------------ #
    # 任务执行
    # ------------------------------------------------------------------ #
    def start(self, action: str) -> None:
        if self.running:
            return
        path = self.var_path.get().strip().strip('"')
        if not path:
            messagebox.showwarning("未选择文件", "请先点「选择文件…」指定目标文件。")
            return
        if not Path(path).is_file():
            messagebox.showerror("文件不存在", f"找不到文件：\n{path}")
            return
        dic = self.var_dict.get().strip().strip('"') or None
        if action == "recover" and not (dic and Path(dic).is_file()):
            messagebox.showwarning("未选择密码本", "7z 恢复需要候选密码本，请点「选择密码本…」。")
            return

        self.running = True
        self.last_hit = None
        self._hit_shown = False
        self.f_hit.pack_forget()
        self.txt.configure(state="normal")
        self.txt.delete("1.0", "end")
        self.txt.configure(state="disabled")
        self.pb["value"] = 0
        self.lbl_phase.config(text="正在启动…")
        self.lbl_meta.config(text="")
        self._set_status("正在诊断…" if action == "diagnose" else "正在恢复…", "#2563eb")
        self.btn_diag.config(state="disabled")
        self.btn_rec.config(state="disabled")
        self.btn_pause.config(state="normal", text="⏸ 暂停")
        self.btn_stop.config(state="normal")
        self.control = gz_unlock.TaskControl()
        self.t0 = time.perf_counter()

        def on_progress(done: int, total: int, elapsed: float) -> None:
            rate = done / elapsed if elapsed > 0 else 0
            eta = (total - done) / rate if rate > 0 else 0
            self.q.put(("progress", (done, total, rate, eta)))

        def work() -> None:
            try:
                with contextlib.redirect_stdout(QueueWriter(self.q)), \
                     contextlib.redirect_stderr(QueueWriter(self.q)):
                    out = Path(path).parent / "_gz_inner" if self.var_extract.get() else None
                    if action == "diagnose":
                        gz_unlock.diagnose(Path(path), extract_dir=out)
                        self.q.put(("phase", "诊断完成"))
                        code = 0
                    else:
                        code = gz_unlock.recover(
                            Path(path), self.var_level.get(), dic, out,
                            self.var_verify.get(),
                            workers=max(0, min(32, int(self.var_workers.get() or 0))),
                            progress_cb=on_progress, control=self.control)
                        self.q.put(("phase", "命中密码" if code == 0 else
                                    "已停止" if code == 2 else "流程结束（未命中或不可行）"))
                self.q.put(("done", code))
            except Exception as exc:
                self.q.put(("log", f"[错误] {type(exc).__name__}: {exc}"))
                self.q.put(("phase", "执行出错"))
                self.q.put(("done", -1))

        self.worker = threading.Thread(target=work, daemon=True)
        self.worker.start()
        self._save_recent("files", path)
        if dic:
            self._save_recent("dicts", dic)

    def toggle_pause(self) -> None:
        if not self.control or not self.running:
            return
        if self.control.is_paused:
            self.control.resume()
            self.btn_pause.config(text="⏸ 暂停")
            self._set_status("正在恢复…", "#2563eb")
            self.q.put(("log", "[已继续] 从断点继续验证…"))
        else:
            self.control.pause()
            self.btn_pause.config(text="▶ 继续")
            self._set_status("已暂停", "#b45309")
            self.q.put(("phase", "已暂停"))
            self.q.put(("log", "[已暂停] 等待继续…"))

    def stop_task(self) -> None:
        if not self.control or not self.running:
            return
        self.control.stop()
        self.btn_pause.config(state="disabled")
        self.btn_stop.config(state="disabled")
        self._set_status("正在停止…", "#dc2626")

    def _on_close(self) -> None:
        if self.running and self.control:
            if not messagebox.askokcancel("任务仍在运行", "停止当前任务并退出程序？"):
                return
            self.control.stop()
        self.root.destroy()

    # ------------------------------------------------------------------ #
    # 主线程刷新
    # ------------------------------------------------------------------ #
    def _poll(self) -> None:
        try:
            while True:
                kind, data = self.q.get_nowait()
                if kind == "log":
                    self._append(data + "\n")
                    m = re_hit(data)
                    if m and not self._hit_shown:
                        self._hit_shown = True
                        self.last_hit = m
                        self.lbl_hit.config(text="已找到解压密码：" + m)
                        self.f_hit.pack(fill="x", pady=(0, 8))
                        self.root.clipboard_clear()
                        self.root.clipboard_append(m)
                        messagebox.showinfo(
                            "已找到解压密码",
                            f"密码：{m}\n\n已自动复制到剪贴板，可直接粘贴使用。")
                elif kind == "progress":
                    done, total, rate, eta = data
                    pct = min(100.0, done / total * 100) if total else 0
                    self.pb["value"] = pct
                    self.lbl_phase.config(text=f"7z 字典验证  {pct:.1f}%")
                    parts = [f"已验证 {done:,} / {total:,} 条"]
                    if rate:
                        parts.append(f"速率 {rate:.1f} H/s")
                    if eta:
                        parts.append("预计剩余 " + fmt_eta(eta))
                    self.lbl_meta.config(text="  ·  ".join(parts))
                elif kind == "phase":
                    self.lbl_phase.config(text=data)
                elif kind == "done":
                    self.running = False
                    self.btn_diag.config(state="normal")
                    self.btn_rec.config(state="normal")
                    self.btn_pause.config(state="disabled")
                    self.btn_stop.config(state="disabled")
                    if data == 2:
                        self._set_status("已停止", "#dc2626")
                    elif self.last_hit:
                        self._set_status("已命中密码", "#047857")
                    elif data == 0:
                        self._set_status("已完成", "#047857")
                    elif data == -1:
                        self._set_status("执行出错", "#dc2626")
                    else:
                        self._set_status("已完成（未命中）", "#475569")
                    if self.pb["value"] == 0 and data == 0:
                        self.pb["value"] = 100
        except queue.Empty:
            pass
        self.root.after(80, self._poll)

    def _append(self, text: str) -> None:
        self.txt.configure(state="normal")
        start = self.txt.index("end-1c")
        self.txt.insert("end", text)
        end = self.txt.index("end-1c")
        if "[错误]" in text or "不可行" in text or "未命中" in text or "不支持" in text:
            self.txt.tag_add("err", start, end)
        elif ("命中" in text or "密码:" in text or "密码：" in text) and "未命中" not in text:
            self.txt.tag_add("hit", start, end)
        elif "结论" in text:
            self.txt.tag_add("ok", start, end)
        self.txt.see("end")
        self.txt.configure(state="disabled")

    def _set_status(self, text: str, color: str) -> None:
        self.lbl_status.config(text=text, fg=color)

    def copy_pwd(self) -> None:
        if self.last_hit:
            self.root.clipboard_clear()
            self.root.clipboard_append(self.last_hit)
            self.root.update()


def re_hit(line: str) -> str | None:
    import re
    m = re.search(r">>>\s*命中\s*(?:7z\s*)?密码[:：]\s*(.+)$", line)
    if m:
        return m.group(1).strip()
    m = re.search(r">>>\s*命中 OpenSSL 口令[:：]\s*(.+?)\s*\(", line)
    return m.group(1).strip() if m else None


def fmt_eta(sec: float) -> str:
    if sec < 60:
        return f"{int(sec) + 1} 秒"
    if sec < 3600:
        return f"{sec / 60:.1f} 分钟"
    return f"{sec / 3600:.1f} 小时"


def main() -> int:
    root = tk.Tk()
    App(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
