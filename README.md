# GZ 解锁助手

一个**先诊断、后恢复**的本地压缩包诊断与密码恢复工具集，提供命令行、Windows 桌面窗口和本地 Web 三种界面。

> 背景：标准 gzip（`.gz`，RFC 1952）格式本身**不支持密码保护**。所谓「忘记 .gz 密码」通常是扩展名被改错、`.tar.gz` 内嵌了加密的 ZIP/RAR/7z、或数据先经 OpenSSL/GPG 加密后再压缩。本工具先识别真实格式与加密参数，再决定能否恢复，避免在不可能的方向上盲目跑字典。

> 仅用于恢复**你自己拥有或有权访问**的文件。所有处理均在本机完成，不上传文件、不联网。

## 功能

- **格式识别**：按文件头识别 GZIP / ZIP / RAR4 / RAR5 / 7Z / OpenSSL `Salted__` / GPG / TAR / XZ / BZIP2 / ZSTD / LZ4，支持 gzip 多层嵌套（最多 3 层）。
- **ZIP**：列出加密条目，区分传统 ZipCrypto 与 WinZip AES-128/192/256。
- **7Z**：解析 AES-256-CBC + SHA-256 KDF 迭代次数与文件名是否加密；多进程字典验证，并定向解压最小文件比对 CRC32，避免 `-mhe=off` 时的密码假阳性。
- **OpenSSL `Salted__`**：兼容 `EVP_BytesToKey`，对 AES-128/256-CBC（MD5 / SHA-256 KDF）做离线字典验证。
- **RAR / ZIP 恢复**：可调用本机已安装的 `archive-password-recovery` 引擎（路径可用环境变量 `GZ_RECOVER_SCRIPT` 指定，默认 `~/.workbuddy/skills/archive-password-recovery/scripts/rar_unlock.py`）。
- **任务控制**：暂停 / 继续 / 停止，实时进度与日志（桌面与 Web 界面共用 `TaskControl`）。
- **可行性判断**：对长随机密码明确给出不可行结论，不做无望尝试。

## 三种使用方式

### 1. Windows 桌面界面（推荐）

双击 `start_ui.bat`（自动检测带 tkinter 的 Python，并按需安装 `py7zr`），或直接运行：

```bash
python desktop_ui.py
```

提供文件选择、密码本选择、进度条、暂停/继续/停止、命中密码自动复制。

### 2. 本地 Web 界面

```bash
python gz_unlock_web.py              # 启动并自动打开浏览器
python gz_unlock_web.py --port 18765 # 指定端口（端口冲突时自动顺延 50 个）
python gz_unlock_web.py --no-browser # 不自动打开浏览器
```

仅监听 `127.0.0.1`，可浏览本机目录、拖拽选文件、实时查看日志与进度。

### 3. 命令行

```bash
python gz_unlock.py <文件路径>                                   # 仅诊断，不改动原文件
python gz_unlock.py <文件路径> --extract                         # 解出 gzip 内嵌层
python gz_unlock.py <文件路径> --recover --level fast            # 诊断并尝试恢复
python gz_unlock.py 加密文件.7z --recover --dict 候选.txt --workers 10 --verify
python gz_unlock.py --selftest                                   # 内置自检（临时目录，不碰用户文件）
```

辅助脚本 `try_7z_dict.py` 可单独做 7z 多进程字典验证，支持 `--start` / `--limit` 分段跑：

```bash
python try_7z_dict.py <加密文件.7z> <候选字典.txt> --workers 8
```

## 依赖

| 组件 | 用途 | 安装 |
| --- | --- | --- |
| Python 3.10+ | 核心与全部界面 | 桌面版需带 `tkinter` |
| `py7zr` | 7z 头解析与字典验证 | `pip install py7zr` |
| `cryptography` | OpenSSL `Salted__` 层验证 | `pip install cryptography` |
| `archive-password-recovery` | ZIP / RAR 恢复引擎（可选） | 本机技能脚本，用 `GZ_RECOVER_SCRIPT` 指定路径 |

Web 后端仅使用 Python 标准库，零第三方依赖。

## 候选密码本

7z / OpenSSL 恢复需要一份 UTF-8 编码的候选密码本（每行一条）。**本仓库不包含任何个人密码本**（由 `.gitignore` 排除 `密码本*.txt` 等文件），请自行准备，并在界面中选择或通过 `--dict` 指定。桌面版会自动发现程序目录下匹配 `密码本*.txt` 的文件，也可用环境变量 `GZ_DEFAULT_DICT` 指定默认路径。

## 目录结构

```
gz_unlock.py       核心引擎：格式诊断、7z/OpenSSL 字典验证、任务控制、自检
desktop_ui.py      tkinter 桌面界面（v3.1）
start_ui.bat       Windows 一键启动脚本
gz_unlock_web.py   本地 Web 后端（v2.1，标准库）
web_ui.html        本地 Web 前端
try_7z_dict.py     独立 7z 字典验证工具
```

## 安全与免责声明

- 只读取文件头与临时解压内容用于判断，**不会修改或删除原始文件**；诊断模式完全只读。
- 命中长随机密码在算力上不可行，请优先寻找密码线索。
- 请仅在合法授权范围内使用，勿用于破解他人文件。
