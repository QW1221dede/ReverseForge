# -*- coding: utf-8 -*-
"""
============================================================================
 rf.server.web_app · Web UI 后端（静态页 + Agent SSE 流）
============================================================================

    给 rf/ui/web.html 供服务：
        GET  /            页面本体
        GET  /health      { llm, plugins, tools }
        POST /agent/run   目标 + 意图 → SSE 流式返回每一步

    为什么单独起一个服务，而不是塞进 api_server：
        api_server 是给外部 AI 客户端做 /call 分发的，接口语义不同；
        Web UI 需要的是"一次请求、长连接、持续推事件"，两套混在一起
        容易互相拖慢。分开跑，互不影响。

    只用标准库（http.server），不引入 Flask/FastAPI —— 打包后少一个事故源。
============================================================================
"""
from __future__ import annotations

import json
import subprocess
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

WEB_HTML = Path(__file__).resolve().parent.parent / "ui" / "web.html"
MAX_BODY = 4 << 20


def _want_chinese(explicit=None) -> bool:
    """回复语言：显式参数优先，否则跟随设置页「语言」下拉。"""
    try:
        from .. import config
        return config.want_chinese(explicit)
    except Exception:                                # noqa: BLE001
        return bool(explicit) if explicit is not None else True

# 能开 --app 模式的浏览器（app 模式无地址栏/标签页，看起来是独立应用窗口）
_BROWSERS = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
]


def _profile_dir() -> Path:
    """独立配置目录，不跟用户日常浏览器混在一起。"""
    # 同 memory：config.APP_DIR 不存在，except 兜底把 WebView2 配置甩到
    # Path.home()/"ReverseForge"。统一到 DATA_ROOT。
    from .. import config
    d = config.DATA_ROOT / "webview"
    d.mkdir(parents=True, exist_ok=True)
    return d


def open_app_window(url: str, size: tuple[int, int] = (1320, 880)) -> bool:
    """用 app 模式开一个独立窗口；找不到浏览器就返回 False。"""
    for exe in _BROWSERS:
        if not Path(exe).is_file():
            continue
        try:
            args = [
                exe,
                f"--app={url}",
                f"--user-data-dir={_profile_dir()}",
                f"--window-size={size[0]},{size[1]}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-features=Translate,GlobalMediaControls",
            ]
            subprocess.Popen(args, close_fds=True)
            return True
        except Exception:                                # noqa: BLE001
            continue
    return False


def _health() -> dict:
    info = {"llm": "", "plugins": 0, "tools": 0}
    try:
        from ..agent.loop import _load_llm_cfg
        cfg = _load_llm_cfg()
        info["llm"] = str(cfg.get("model") or "")
    except Exception:                                    # noqa: BLE001
        pass
    try:
        from ..agent import plugins as pl
        d = pl.list_plugins()
        info["plugins"] = d.get("count", 0)
    except Exception:                                    # noqa: BLE001
        pass
    try:
        from .api_server import tool_schema
        info["tools"] = len(tool_schema())
    except Exception:                                    # noqa: BLE001
        pass
    return info


def _tools_payload() -> list[dict]:
    """工具清单（含分组），给前端手动调用面板用。"""
    try:
        from .api_server import TOOLS, tool_schema
        sch = {t["name"]: t for t in tool_schema()}
        out = []
        for t in TOOLS:
            s = sch.get(t["name"], {})
            out.append({
                "name": t["name"],
                "desc": t["desc"],
                "write": bool(t.get("write")),
                "params": t.get("params") or {},
                "types": t.get("types") or {},
                "required": (s.get("parameters") or {}).get("required") or [],
                "group": _group_of(t["name"], t["desc"]),
            })
        return out
    except Exception:                                    # noqa: BLE001
        return []


_GROUPS = [
    ("识别", ("file_type", "scan_any", "identify", "garble", "strings")),
    ("解密", ("decrypt_auto", "keys_any", "segments")),
    ("授权", ("auth_scan", "auth_apply")),
    ("补丁", ("patch_scan", "patch_apply")),
    ("原生", ("elf", "pe", "disasm", "functions", "ghidra_decompile")),
    ("安卓", ("apk_info", "apk_unpack")),
    ("网络", ("hijack_analyze", "hijack_pack", "hijack_capture", "hijack_replay")),
    ("其他", ("annotate",)),
]


def _group_of(name: str, desc: str = "") -> str:
    for g, names in _GROUPS:
        if name in names:
            return g
    return "其他"


class Handler(BaseHTTPRequestHandler):
    server_version = "ReverseForge-Web/1.0"

    def log_message(self, fmt, *args):                   # 静音，避免刷终端
        pass

    # ---------------- 基础 ----------------
    def _send(self, code: int, body: bytes, ctype: str) -> None:
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, code: int, obj: dict) -> None:
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    # ---------------- GET ----------------
    def do_GET(self) -> None:                            # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            try:
                html = WEB_HTML.read_text(encoding="utf-8")
            except OSError as e:
                self._send(500, f"页面缺失：{e}".encode(), "text/plain; charset=utf-8")
                return
            self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
        elif path == "/health":
            self._json(200, _health())
        elif path == "/tools":
            self._json(200, {"tools": _tools_payload()})
        else:
            self._send(404, b"not found", "text/plain")

    # ---------------- POST ----------------
    def do_POST(self) -> None:                           # noqa: N802
        path = self.path.split("?", 1)[0]
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > MAX_BODY:
            self._json(400, {"ok": False, "error": "请求体为空或过大"})
            return
        try:
            body = json.loads(self.rfile.read(n).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._json(400, {"ok": False, "error": "不是合法 JSON"})
            return
        if path == "/agent/run":
            self._agent_run(body)
        elif path == "/call":
            self._do_call(body)
        else:
            self._json(404, {"ok": False, "error": "没有这个接口"})

    # ---------------- 手动调工具 ----------------
    def _do_call(self, body: dict) -> None:
        """手动模式：直接调一个工具，返回原始结果。"""
        name = str(body.get("tool") or "").strip()
        args = body.get("args") or {}
        if not name:
            self._json(400, {"ok": False, "error": "tool 不能为空"})
            return
        try:
            from .api_server import TOOLS, _coerce_args, _plain
            spec = next((t for t in TOOLS if t["name"] == name), None)
            if spec is None:
                # 插件工具
                try:
                    from ..agent import plugins as pl
                    res = pl.call(name, args)
                    self._json(200, {"ok": True, "tool": name,
                                     "result": _plain(res), "plugin": True})
                except KeyError:
                    self._json(404, {"ok": False, "error": f"没有这个工具：{name}"})
                return

            from ..api import make_api
            api = make_api()
            fn = getattr(api, name, None)
            if fn is None:
                self._json(500, {"ok": False, "error": f"API 未实现：{name}"})
                return
            import time as _t
            t0 = _t.time()
            res = fn(**_coerce_args(args, spec))
            self._json(200, {"ok": True, "tool": name,
                             "elapsed_ms": int((_t.time() - t0) * 1000),
                             "result": _plain(res)})
        except TypeError as e:
            self._json(400, {"ok": False, "error": f"参数不对：{e}"})
        except Exception as e:                           # noqa: BLE001
            self._json(500, {"ok": False, "error": f"{type(e).__name__}: {e}"})

    # ---------------- Agent SSE ----------------
    def _agent_run(self, body: dict) -> None:
        goal = str(body.get("goal") or "").strip()
        if not goal:
            self._json(400, {"ok": False, "error": "goal 不能为空"})
            return
        targets = [str(t) for t in (body.get("targets") or []) if str(t).strip()]

        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError):
            return

        dead = {"v": False}

        def emit(kind: str, payload: dict) -> None:
            if dead["v"]:
                return
            data = dict(payload or {})
            data["kind"] = kind
            try:
                chunk = ("data: " + json.dumps(data, ensure_ascii=False) + "\n\n")
                self.wfile.write(chunk.encode("utf-8"))
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                dead["v"] = True

        try:
            from ..api import make_api
            from ..agent.loop import AgentLoop
            from ..agent import typeplugins as tp

            hints = []
            for t in targets[:20]:
                try:
                    h = tp.match_file(t)
                except Exception:                        # noqa: BLE001
                    h = None
                if h:
                    hints.append({"path": t, "name": h["name"],
                                  "tools": h["tools"], "note": h["note"]})

            loop = AgentLoop(
                make_api(),
                deep_think=bool(body.get("deep", True)),
                force_chinese=_want_chinese(body.get("chinese")),
                parallel=bool(body.get("parallel", True)),
                allow_write=bool(body.get("allow_write", False)),
                on_event=emit,
            )
            r = loop.run(goal, targets, hints)
            emit("final", {"text": r.text() if not r.conclusion else r.conclusion,
                           "stats": r.stats, "ok": r.ok, "steps": r.steps})
            emit("done", {"steps": r.steps, "elapsed": round(r.elapsed, 1)})
        except Exception as e:                           # noqa: BLE001
            emit("error", {"error": f"{type(e).__name__}: {e}"})
            emit("done", {"steps": 0})


def serve(port: int = 8765, open_browser: bool = True,
          host: str = "127.0.0.1") -> None:
    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    url = f"http://{host}:{port}/"
    print(f"[ReverseForge] Web UI: {url}")

    if open_browser:
        def _open() -> None:
            time.sleep(0.7)
            # 优先独立应用窗口（无地址栏），退化为系统浏览器
            if not open_app_window(url):
                webbrowser.open(url)

        threading.Thread(target=_open, daemon=True).start()

    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    import sys
    p = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    serve(port=p)
