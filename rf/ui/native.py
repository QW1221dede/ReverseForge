# -*- coding: utf-8 -*-
"""
============================================================================
 rf.ui.native · 原生窗口宿主（pywebview + WebView2）
============================================================================

【为什么不用 --web 那套】
    之前的做法是：起一个本地 HTTP 服务 + 用浏览器打开。
    问题：
      · 监听端口（netstat 能看到）
      · 浏览器历史里有记录
      · 系统里留下连接痕迹
    对一个标榜"纯本地"的工具来说，这是原则性错误。

【这套怎么做的】
    pywebview 创建原生窗口（WinForms 宿主），内嵌 WebView2 渲染 HTML。
        · 不监听任何端口
        · 不启动浏览器进程
        · 不发任何网络请求
        · JS ↔ Python 走进程内调用（window.pywebview.api.*）
    窗口是真正的桌面窗口：有标题栏、能最小化、任务栏独立图标。

【界面从哪来】
    还是 rf/ui/web.html 那一份。好看的部分留着，去掉 fetch('/xxx')，
    换成 pywebview 的进程内调用。

【流式怎么做】
    pywebview 的 JS→Python 是同步的，没有 SSE。
    Agent 跑在后台线程，每个事件用 window.evaluate_js() 主动推给页面：
        JS 侧暴露 window.__rfPush(ev)，Python 侧调它。
    效果和 SSE 一样，但不走网络。
============================================================================
"""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

WEB_HTML = Path(__file__).resolve().parent / "web.html"


def _brief(obj: Any, n: int = 160) -> str:
    """把工具结果压成一行摘要。"""
    if obj is None:
        return ""
    if isinstance(obj, str):
        return obj[:n]
    if isinstance(obj, (int, float, bool)):
        return str(obj)
    try:
        s = json.dumps(obj, ensure_ascii=False, default=str)
    except Exception:                                    # noqa: BLE001
        s = str(obj)
    s = s.replace("\n", " ")
    return s if len(s) <= n else s[:n] + "…"


class Bridge:
    """暴露给 JS 的接口。方法名就是 window.pywebview.api.<name>。"""

    def __init__(self) -> None:
        self.window: Any = None
        self._loop: Any = None
        self._api: Any = None
        self._auto_busy = False
        self._sid: str | None = None
        self._lock = threading.Lock()

    # ---------------- 基础信息 ----------------
    def health(self) -> dict:
        info = {"llm": "", "plugins": 0, "tools": 0, "native": True}
        try:
            from ..agent.loop import _load_llm_cfg
            cfg = _load_llm_cfg()
            info["llm"] = str(cfg.get("model") or "")
        except Exception:                                # noqa: BLE001
            pass
        try:
            from ..agent import plugins as pl
            info["plugins"] = pl.list_plugins().get("count", 0)
        except Exception:                                # noqa: BLE001
            pass
        try:
            from ..server.api_server import tool_schema
            info["tools"] = len(tool_schema())
        except Exception:                                # noqa: BLE001
            pass
        try:
            from ..tools import capabilities as caps
            s = caps.coverage_report().get("summary", {})
            info["caps"] = {"ready": s.get("ready", 0),
                            "total": s.get("total", 0),
                            "score": s.get("score", 0)}
        except Exception:                                # noqa: BLE001
            pass
        return info

    def tools(self) -> dict:
        try:
            from ..server.web_app import _tools_payload
            return {"tools": _tools_payload()}
        except Exception as e:                           # noqa: BLE001
            return {"tools": [], "error": str(e)}

    # ---------------- 能力矩阵（百家之长）----------------
    def capabilities(self) -> dict:
        """全栈能力覆盖度：每项能力能用吗、缺哪一环。"""
        try:
            from ..tools import capabilities as caps
            return caps.coverage_report()
        except Exception as e:                           # noqa: BLE001
            return {"rows": [], "summary": {}, "error": str(e)}

    def cap_matrix(self) -> dict:
        """完整矩阵（能力 × 方案 × 可用状态）。"""
        try:
            from ..tools import capabilities as caps
            return {"rows": caps.full_matrix()}
        except Exception as e:                           # noqa: BLE001
            return {"rows": [], "error": str(e)}

    def cap_detail(self, cap_id: str) -> dict:
        """单项能力：方案清单 + 缺口。"""
        try:
            from ..tools import capabilities as caps
            cap = caps.catalog.capability(cap_id)
            if not cap:
                return {"ok": False, "error": f"未知能力：{cap_id}"}
            return {
                "ok": True,
                "id": cap.id,
                "name": cap.name,
                "desc": cap.desc,
                "stage": cap.stage,
                "core": list(cap.core),
                "ready": caps.capability_ready(cap_id),
                "solutions": caps.plans_for(cap_id),
                "missing": caps.missing_links(cap_id),
            }
        except Exception as e:                           # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def cap_refresh(self) -> dict:
        """重新探测（用户刚装完工具时用）。"""
        try:
            from ..tools import capabilities as caps
            caps.refresh()
            return caps.coverage_report()
        except Exception as e:                           # noqa: BLE001
            return {"rows": [], "summary": {}, "error": str(e)}

    def cap_exec(self, cap: str, target: str = "",
                 prefer: str = "", args: list | None = None) -> dict:
        """按能力真正执行一次分析。"""
        try:
            from ..tools import exec as capexec
            res = capexec.cap_exec(cap, target=target or None,
                                   prefer=prefer or "", args=args or [])
            return {
                "ok": res.ok, "cap": res.cap, "tool": res.tool,
                "tool_note": res.tool_note, "data": res.data,
                "out": res.out[:20000], "rc": res.rc,
                "error": res.error, "missing": res.missing,
            }
        except Exception as e:                           # noqa: BLE001
            return {"ok": False, "error": str(e)}

    # ---------------- 手动调工具 ----------------
    def call(self, tool: str, args: dict | None = None) -> dict:
        name = str(tool or "").strip()
        a = args or {}
        if not name:
            return {"ok": False, "error": "tool 不能为空"}
        try:
            from ..server.api_server import TOOLS, _coerce_args, _plain
            spec = next((t for t in TOOLS if t["name"] == name), None)
            if spec is None:
                try:
                    from ..agent import plugins as pl
                    return {"ok": True, "result": _plain(pl.call(name, a)),
                            "plugin": True}
                except KeyError:
                    return {"ok": False, "error": f"没有这个工具：{name}"}

            api = self._get_api()
            fn = getattr(api, name, None)
            if fn is None:
                return {"ok": False, "error": f"API 未实现：{name}"}
            real = _coerce_args(a, spec)

            # 先过三态规则：deny 直接拒，ask 记一笔后放行
            if spec.get("write"):
                try:
                    from ..safety import policy as _pl
                    pol = _pl.current()
                    for _k2, _v2 in real.items():
                        if _k2 in ("path", "target", "src", "smali_root",
                                   "out", "out_dir", "log") and isinstance(_v2, str):
                            d = pol.check("write", _v2)
                            if d["decision"] == "deny":
                                return {"ok": False,
                                        "error": "被安全规则拒绝：%s（%s）" % (
                                            _v2, d.get("reason", ""))}
                except Exception:        # noqa: BLE001
                    pass

            if spec.get("write"):
                try:
                    from ..safety import backup as _bk
                    sess = _bk.current()
                    for _k, _v in real.items():
                        if _k in ("path", "target", "src", "smali_root",
                                  "out", "out_dir", "log") and isinstance(_v, str):
                            _r = sess.snapshot(_v)
                            if not _r.get("ok"):
                                return {"ok": False,
                                        "error": "已拒绝写入：%s（%s）" % (
                                            _v, _r.get("reason", ""))}
                except Exception as _e:          # noqa: BLE001
                    return {"ok": False, "error": "备份层不可用，已拒绝写入：%r" % _e}
            import time as _t
            t0 = _t.time()
            res = fn(**real)
            el = _t.time() - t0
            try:
                from ..safety import audit as _au
                _au.log(name, a, True, el, backup=bool(spec.get("write")))
            except Exception:        # noqa: BLE001
                pass
            return {"ok": True, "tool": name,
                    "elapsed_ms": int(el * 1000),
                    "result": _plain(res)}
        except TypeError as e:
            return {"ok": False, "error": f"参数不对：{e}"}
        except Exception as e:                           # noqa: BLE001
            return {"ok": False, "error": f"{type(e).__name__}: {e}"}

    # ---------------- Agent ----------------
    def run_agent(self, payload: dict | None = None) -> dict:
        p = payload or {}
        goal = str(p.get("goal") or "").strip()
        if not goal:
            return {"ok": False, "error": "goal 不能为空"}
        with self._lock:
            if self._loop is not None:
                return {"ok": False, "error": "已有任务在跑"}

        # 没指定会话就新建一个，并把消息记进去
        from ..agent import sessions as S
        sid = str(p.get("sid") or self._sid or "").strip()
        if not sid or not S.load(sid):
            sid = S.create(goal[:28])["id"]
        self._sid = sid
        S.append(sid, {"role": "user", "text": goal,
                       "targets": p.get("targets") or []})
        # 辅助任务模型：给会话起标题（截图机制：生成标题不影响主对话）
        if p.get("sid") is None:
            def _title():
                from ..agent import auxmodel as aux, sessions as S2
                t = aux.gen_title(goal)
                if t:
                    S2.rename(sid, t)
            threading.Thread(target=_title, daemon=True).start()
        S.set_status(sid, "running")
        p["_sid"] = sid

        threading.Thread(target=self._agent_worker, args=(p,), daemon=True).start()
        return {"ok": True, "sid": sid}

    def stop_agent(self) -> dict:
        if self._loop is not None:
            try:
                self._loop.stop()
            except Exception:                            # noqa: BLE001
                pass
        return {"ok": True}

    def _agent_worker(self, p: dict) -> None:
        try:
            from ..agent.loop import AgentLoop
            from ..agent import typeplugins as tp

            goal = str(p.get("goal") or "").strip()
            targets = [str(t) for t in (p.get("targets") or []) if str(t).strip()]

            hints = []
            for t in targets[:20]:
                try:
                    h = tp.match_file(t)
                except Exception:                        # noqa: BLE001
                    h = None
                if h:
                    hints.append({"path": t, "name": h["name"],
                                  "tools": h["tools"], "note": h["note"]})

            from .. import config as _cfg
            try:
                _ag = json.loads(_cfg.CONFIG_FILE.read_text(encoding="utf-8")).get("agent") or {}
            except Exception:                            # noqa: BLE001
                _ag = {}
            # 经济模式：让上下文更早触发压缩（截图机制：自动在合适时机压缩）
            from .. import config as _cfg2
            try:
                _rules = json.loads(_cfg2.CONFIG_FILE.read_text(encoding="utf-8")).get("rules") or {}
            except Exception:                            # noqa: BLE001
                _rules = {}
            _budget = int(p.get("budget") or _ag.get("budget") or 500_000)
            if _rules.get("economy", True):
                _budget = int(_budget * 0.6)

            loop = AgentLoop(
                self._get_api(),
                budget=_budget,
                deep_think=bool(p.get("deep", _ag.get("deep_think", True))),
                force_chinese=_cfg2.want_chinese(p.get("chinese")),
                parallel=bool(p.get("parallel", _ag.get("parallel", True))),
                max_steps=int(p.get("max_steps") or _ag.get("max_steps") or 30),
                allow_write=bool(p.get("allow_write", False)),
                on_event=self._push,
            )
            self._loop = loop
            r = loop.run(goal, targets, hints)
            self._push("final", {"text": r.text() if not r.conclusion else r.conclusion,
                                 "stats": r.stats, "ok": r.ok, "steps": r.steps})
            self._push("done", {"steps": r.steps,
                                "elapsed": round(r.elapsed, 1)})
        except Exception as e:                           # noqa: BLE001
            self._push("error", {"error": f"{type(e).__name__}: {e}"})
            self._push("done", {"steps": 0})
            if self._sid:
                try:
                    from ..agent import sessions as S
                    S.set_status(self._sid, "failed")
                except Exception:                        # noqa: BLE001
                    pass
        finally:
            self._loop = None
            if self._sid:
                try:
                    from ..agent import sessions as S
                    if (S.load(self._sid) or {}).get("status") == "running":
                        S.set_status(self._sid, "done")
                except Exception:                        # noqa: BLE001
                    pass

    # ---------------- 事件推送 ----------------
    def _push(self, kind: str, payload: dict) -> None:
        # 落盘：会话历史
        if self._sid:
            try:
                from ..agent import sessions as S
                p = payload or {}
                m = None
                if kind == "think" and p.get("text"):
                    m = {"role": "think", "text": p.get("text")}
                elif kind == "step":
                    m = {"role": "tool", "tool": p.get("tool"),
                         "ok": p.get("ok"), "args": p.get("args"),
                         "summary": p.get("summary"),
                         "elapsed": p.get("elapsed")}
                elif kind == "final":
                    m = {"role": "final", "text": p.get("text", "")}
                if m:
                    S.append(self._sid, m)
            except Exception:                            # noqa: BLE001
                pass

        if not self.window:
            return
        data = dict(payload or {})
        data["kind"] = kind
        try:
            self.window.evaluate_js(
                "window.__rfPush && window.__rfPush(%s);"
                % json.dumps(data, ensure_ascii=False))
        except Exception:                                # noqa: BLE001
            pass

    # ---------------- 辅助任务模型预览 ----------------
    def aux_preview(self, text: str, mode: str = "title") -> dict:
        """让用户在设置页试一下辅助模型是否真的配好了。"""
        from ..agent import auxmodel as aux
        t = str(text or "")[:500]
        if mode == "title":
            r = aux.gen_title(t)
        elif mode == "summary":
            r = aux.gen_summary(t)
        elif mode == "enhance":
            r = aux.enhance(t)
        else:
            return {"ok": False, "error": "未知模式"}
        return {"ok": bool(r), "result": r,
                "error": "" if r else "辅助模型未配置或请求失败"}

    # ---------------- 安全策略（对接 policy.py 的 sandbox 段） ----------------
    def sec_get(self) -> dict:
        from .. import config
        try:
            raw = json.loads(config.CONFIG_FILE.read_text(encoding="utf-8"))
        except Exception:                                # noqa: BLE001
            raw = {}
        sb = raw.get("sandbox") or {}
        return {
            "ok": True,
            "delete_protection": bool(sb.get("deleteProtection", True)),
            "bulk_threshold": int(sb.get("safeDeleteBulkThreshold") or 20),
            "allow_write": list(sb.get("extraAllowWrite") or []),
        }

    def sec_set(self, payload: dict | None = None) -> dict:
        from .. import config
        p = payload or {}
        try:
            raw = json.loads(config.CONFIG_FILE.read_text(encoding="utf-8"))
        except Exception:                                # noqa: BLE001
            raw = {}
        sb = raw.setdefault("sandbox", {})
        sb["deleteProtection"] = bool(p.get("delete_protection", True))
        try:
            sb["safeDeleteBulkThreshold"] = max(1, int(p.get("bulk_threshold") or 20))
        except (TypeError, ValueError):
            sb["safeDeleteBulkThreshold"] = 20
        sb["extraAllowWrite"] = [str(x).strip() for x in (p.get("allow_write") or []) if str(x).strip()]
        config.CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        config.CONFIG_FILE.write_text(
            json.dumps(raw, ensure_ascii=False, indent=2), encoding="utf-8")
        # 策略是进程内缓存的，写完立刻重载，不能等下次启动
        from ..safety import policy as _pol
        _pol.set_policy(_pol.Policy.from_settings())
        return {"ok": True}

    # ---------------- 智能体全局参数（AgentLoop 已有这些参数） ----------------
    def agent_cfg_get(self) -> dict:
        from .. import config
        try:
            raw = json.loads(config.CONFIG_FILE.read_text(encoding="utf-8"))
        except Exception:                                # noqa: BLE001
            raw = {}
        a = raw.get("agent") or {}
        return {
            "ok": True,
            "deep_think": bool(a.get("deep_think", True)),
            "parallel": bool(a.get("parallel", True)),
            "max_steps": int(a.get("max_steps") or 30),
            "budget": int(a.get("budget") or 500_000),
        }

    def agent_cfg_set(self, payload: dict | None = None) -> dict:
        from .. import config
        p = payload or {}
        try:
            raw = json.loads(config.CONFIG_FILE.read_text(encoding="utf-8"))
        except Exception:                                # noqa: BLE001
            raw = {}
        a = raw.setdefault("agent", {})
        a["deep_think"] = bool(p.get("deep_think", True))
        a["parallel"] = bool(p.get("parallel", True))
        for k, dv in (("max_steps", 30), ("budget", 500_000)):
            try:
                a[k] = max(1, int(p.get(k) or dv))
            except (TypeError, ValueError):
                a[k] = dv
        config.CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        config.CONFIG_FILE.write_text(
            json.dumps(raw, ensure_ascii=False, indent=2), encoding="utf-8")
        return {"ok": True}

    # ---------------- 系统集成 ----------------
    def sys_status(self) -> dict:
        from ..safety import sysintegrate as SI
        return {"ok": True, **SI.status()}

    def sys_autostart(self, enable: bool = True) -> dict:
        from ..safety import sysintegrate as SI
        return SI.set_autostart(bool(enable))

    def sys_nosleep(self, enable: bool = True) -> dict:
        from ..safety import sysintegrate as SI
        return SI.prevent_sleep(bool(enable))

    # ---------------- 长期记忆 ----------------
    def memory_get(self, workspace: str = "") -> dict:
        from ..agent import memory as M
        return {
            "ok": True,
            "user": M.user_get(),
            "project": M.project_get(workspace),
            "facts": M.facts(limit=80),
            "stats": M.stats(),
        }

    def memory_set_user(self, payload: dict | None = None) -> dict:
        from ..agent import memory as M
        p2 = payload or {}
        u = M.user_set(
            call_me=str(p2.get("call_me") or ""),
            lang=str(p2.get("lang") or "zh"),
            style=str(p2.get("style") or "default"),
            notes=str(p2.get("notes") or ""),
        )
        return {"ok": True, "user": u}

    def memory_set_project(self, payload: dict | None = None) -> dict:
        from ..agent import memory as M
        p2 = payload or {}
        banned = [x for x in str(p2.get("banned") or "").splitlines() if x.strip()]
        r = M.project_set(
            workspace=str(p2.get("workspace") or ""),
            notes=str(p2.get("notes") or ""),
            banned=banned,
        )
        return {"ok": True, "project": r}

    def memory_add(self, text: str) -> dict:
        from ..agent import memory as M
        r = M.add_fact(str(text or ""))
        return {"ok": bool(r)}

    def memory_forget(self, kw: str) -> dict:
        from ..agent import memory as M
        return {"ok": True, "removed": M.forget(str(kw or ""))}

    def memory_import(self) -> dict:
        """选一个文件往里导（对应「数据导入」）。"""
        from ..agent import memory as M
        try:
            import webview
            r = self.window.create_file_dialog(webview.OPEN_DIALOG, allow_multiple=False)
            if not r:
                return {"ok": False, "cancelled": True}
            p2 = r[0] if isinstance(r, (list, tuple)) else r
            return M.import_from(p2)
        except Exception as e:                           # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def memory_reset(self, scope: str = "facts") -> dict:
        from ..agent import memory as M
        return M.reset(str(scope or "facts"))

    # ---------------- 定时任务 ----------------
    def task_list(self) -> dict:
        from ..agent import automations as A
        items = []
        for t in A.listing():
            items.append({
                "id": t.id, "name": t.name, "prompt": t.prompt,
                "status": t.status, "schedule_type": t.schedule_type,
                "human": t.human(), "next_run_at": t.next_run_at,
                "last_run_at": t.last_run_at, "runs": t.runs,
                "last_error": t.last_error,
            })
        return {"ok": True, "items": items}

    def task_create(self, payload: dict | None = None) -> dict:
        from ..agent import automations as A
        p2 = payload or {}
        name = str(p2.get("name") or "").strip()
        prompt = str(p2.get("prompt") or "").strip()
        if not name or not prompt:
            return {"ok": False, "error": "名称和指令都不能为空"}
        t = A.Automation(
            name=name, prompt=prompt,
            schedule_type=str(p2.get("schedule_type") or "recurring"),
            rrule=str(p2.get("rrule") or ""),
            scheduled_at=str(p2.get("scheduled_at") or ""),
            cwds=[str(x) for x in (p2.get("cwds") or []) if str(x).strip()],
        )
        t.next_run_at = t.next_run()
        if not t.next_run_at:
            return {"ok": False, "error": "算不出执行时间，检查规则格式"}
        A.save(t)
        return {"ok": True, "task": {"id": t.id, "human": t.human()}}

    def task_delete(self, tid: str) -> dict:
        from ..agent import automations as A
        return {"ok": A.delete(str(tid))}

    def task_toggle(self, tid: str) -> dict:
        from ..agent import automations as A
        t = A.toggle(str(tid))
        return {"ok": bool(t), "status": (t.status if t else "")}

    # ---------------- 设置（模型配置） ----------------
    def settings_get(self) -> dict:
        """读出当前配置（key 打码）。"""
        raw = {}
        # 文件损坏和"还没配过"必须分开说。原来一律 raw={}，配置解析失败时
        # 界面只显示"还没填完整的接口地址"，用户以为是没填，实际是文件坏了
        # ——api_key、模型名全在里面，只能全部重填。
        broken = ""
        try:
            from .. import config
            p = config.CONFIG_FILE
            if p.exists():
                try:
                    raw = json.loads(p.read_text(encoding="utf-8"))
                except ValueError as e:
                    broken = f"配置文件解析失败（{type(e).__name__}）：{p}\n请检查该文件是否为合法 JSON，或从备份恢复。"
                    raw = {}
        except Exception as e:                           # noqa: BLE001
            broken = f"读取配置失败：{type(e).__name__}: {e}"
        llm = raw.get("llm") or {}
        tr = raw.get("translator") or {}
        ui = raw.get("ui") or {}
        dbg = lambda k: (k[:6] + "…" + k[-4:]) if k and len(k) > 12 else ("已填" if k else "")
        rules = raw.get("rules") or {}
        return {
            "ok": True,
            "llm": {
                "base_url": llm.get("base_url", ""),
                "api_key_masked": dbg(llm.get("api_key", "")),
                "has_key": bool(llm.get("api_key")),
                "model": llm.get("model", ""),
                "profile": llm.get("profile", ""),
            },
            "aux": {
                "model": (raw.get("aux") or {}).get("model", ""),
                "base_url": (raw.get("aux") or {}).get("base_url", ""),
                "has_key": bool((raw.get("aux") or {}).get("api_key")),
            },
            "translator": {
                "base_url": tr.get("base_url", ""),
                "has_key": bool(tr.get("api_key")),
                "model": tr.get("model", ""),
            },
            "rules": {
                "global": rules.get("global", ""),
                "style": rules.get("style", "default"),
                "economy": bool(rules.get("economy", True)),
                "idle_hours": int(rules.get("idle_hours") or 6),
            },
            "ui": {
                "lang": ui.get("lang", "zh"),
                "font_size": ui.get("font_size", "default"),
            },
            # 配置文件坏了才非空；界面据此提示，而不是让人以为"没填"
            "broken": broken,
            "path": str(config.CONFIG_FILE),
        }

    def settings_save(self, payload: dict | None = None) -> dict:
        """保存模型配置。空字符串表示不改（避免打码值回写）。"""
        p = payload or {}
        try:
            from .. import config
            try:
                raw = json.loads(config.CONFIG_FILE.read_text(encoding="utf-8"))
            except Exception:                            # noqa: BLE001
                raw = {}
            llm = raw.setdefault("llm", {})
            for k in ("base_url", "model", "profile"):
                v = str(p.get(k) or "").strip()
                if v:
                    llm[k] = v
            key = str(p.get("api_key") or "").strip()
            if key and "…" not in key:                   # 打码值不回写
                llm["api_key"] = key
            if "timeout" not in llm:
                llm["timeout"] = 120

            ui = raw.setdefault("ui", {})
            if p.get("lang"):
                ui["lang"] = str(p["lang"])
            if p.get("font_size"):
                ui["font_size"] = str(p["font_size"])

            # 全局规则：每次都生效的追加指令
            rules = raw.setdefault("rules", {})
            if p.get("global_rule") is not None:
                rules["global"] = str(p["global_rule"])[:8000]
            if p.get("style"):
                rules["style"] = str(p["style"])
            if p.get("economy") is not None:
                rules["economy"] = bool(p["economy"])
            if p.get("idle_hours") is not None:
                try:
                    rules["idle_hours"] = max(1, int(p["idle_hours"]))
                except (TypeError, ValueError):
                    pass

            # 辅助任务模型：生成标题/摘要用，省钱
            aux = raw.setdefault("aux", {})
            for k in ("model", "base_url"):
                v = str(p.get("aux_" + k) or "").strip()
                if v:
                    aux[k] = v
            ak = str(p.get("aux_api_key") or "").strip()
            if ak and "…" not in ak:
                aux["api_key"] = ak

            config.CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
            # 原子写：先写临时文件再 replace。
            # 原来直接 write_text —— 它是"先截断再写"，写到一半失败就留下
            # 半截 JSON，下次启动解析失败，整个配置（含 api_key）读不出来，
            # 而界面只会显示"还没填完整的接口地址"，看不出是文件坏了。
            tmp = config.CONFIG_FILE.with_name(config.CONFIG_FILE.name + ".tmp")
            tmp.write_text(
                json.dumps(raw, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(config.CONFIG_FILE)
            # 清掉缓存，让下次读配置生效
            return {"ok": True, "path": str(config.CONFIG_FILE)}
        except Exception as e:                           # noqa: BLE001
            return {"ok": False, "error": f"{type(e).__name__}: {e}"}

    def settings_test(self) -> dict:
        """用当前配置发一个最小请求，验证能不能通。"""
        try:
            from ..agent.loop import _load_llm_cfg, _chat_once
            cfg = _load_llm_cfg()
            if not cfg:
                return {"ok": False, "error": "还没填完整的接口地址 / Key / 模型名"}
            r = _chat_once(cfg, "回复两个字：可用", timeout=25)
            if r:
                return {"ok": True, "reply": r[:80]}
            return {"ok": False, "error": "请求失败，检查地址和 Key"}
        except Exception as e:                           # noqa: BLE001
            return {"ok": False, "error": f"{type(e).__name__}: {e}"}

    # ---------------- 会话 ----------------
    def session_new(self, title: str = "新任务") -> dict:
        from ..agent import sessions as S
        s = S.create(title)
        self._sid = s["id"]
        return {"ok": True, "session": s}

    def session_list(self) -> dict:
        from ..agent import sessions as S
        return {"ok": True, "items": S.listing()}

    def session_load(self, sid: str) -> dict:
        from ..agent import sessions as S
        s = S.load(str(sid))
        if not s:
            return {"ok": False, "error": "会话不存在"}
        self._sid = s["id"]
        return {"ok": True, "session": s}

    def session_delete(self, sid: str) -> dict:
        from ..agent import sessions as S
        return {"ok": S.delete(str(sid))}

    def session_rename(self, sid: str, title: str) -> dict:
        from ..agent import sessions as S
        return {"ok": S.rename(str(sid), title)}

    # ---------------- 文件选取 ----------------
    def pick_files(self) -> dict:
        """弹原生文件选择框，返回绝对路径。"""
        try:
            import webview
            r = self.window.create_file_dialog(
                webview.OPEN_DIALOG, allow_multiple=True)
            if not r:
                return {"ok": False, "paths": [], "cancelled": True}
            paths = [str(x) for x in r]
            return {"ok": True, "paths": paths}
        except Exception as e:                           # noqa: BLE001
            return {"ok": False, "paths": [], "error": str(e)}

    def pick_dir(self) -> dict:
        """弹原生目录选择框。"""
        try:
            import webview
            r = self.window.create_file_dialog(webview.FOLDER_DIALOG)
            if not r:
                return {"ok": False, "paths": [], "cancelled": True}
            p = r[0] if isinstance(r, (list, tuple)) else r
            return {"ok": True, "paths": [str(p)]}
        except Exception as e:                           # noqa: BLE001
            return {"ok": False, "paths": [], "error": str(e)}

    def find_file(self, name: str) -> dict:
        """拖拽拿不到路径时按文件名在常见目录里找。"""
        import os
        from pathlib import Path as _P

        nm = str(name or "").strip()
        if not nm:
            return {"ok": False, "paths": []}

        home = _P.home()
        roots = [home / "Desktop", home / "Downloads", home / "Documents",
                 _P.cwd(), _P(os.environ.get("TEMP", "."))]
        hits: list[str] = []
        for root in roots:
            try:
                if not root.is_dir():
                    continue
                for p in root.rglob(nm) if root != _P.cwd() else root.glob(nm):
                    if p.is_file():
                        hits.append(str(p))
                        if len(hits) >= 5:
                            return {"ok": True, "paths": hits, "guessed": True}
            except (OSError, PermissionError):
                continue
        return {"ok": bool(hits), "paths": hits, "guessed": bool(hits)}

    def scan_files(self, paths: list | None = None) -> dict:
        """批量识别：每个文件给类型、大小、推荐工具链。"""
        from pathlib import Path as _P
        out = []
        for p in (paths or []):
            sp = str(p)
            item = {"path": sp, "name": _P(sp).name, "size": 0,
                    "type": "", "tools": "", "ok": False}
            try:
                fp = _P(sp)
                item["size"] = fp.stat().st_size if fp.is_file() else 0
                from ..agent import typeplugins as tp
                h = tp.match_file(fp) if fp.is_file() else None
                if h:
                    item.update(type=h["name"], tools=h["tools"], ok=True)
                else:
                    item["type"] = "未识别"
            except Exception as e:                       # noqa: BLE001
                item["error"] = str(e)
            out.append(item)
        return {"ok": True, "items": out}

    # ---------------- 全自动化 ----------------
    def full_auto(self, payload: dict | None = None) -> dict:
        """一键流程：扫描 → 解密 → 找校验 → 重建 → 输出。"""
        p = payload or {}
        target = str(p.get("target") or "").strip()
        if not target:
            return {"ok": False, "error": "target 不能为空"}
        with self._lock:
            if self._auto_busy:
                return {"ok": False, "error": "已有流程在跑"}
            self._auto_busy = True
        threading.Thread(target=self._auto_worker, args=(p,), daemon=True).start()
        return {"ok": True}

    def _auto_worker(self, p: dict) -> None:
        steps: list[dict] = []

        def emit(step: str, ok: bool, detail: str = "", pct: int = 0) -> None:
            steps.append({"step": step, "ok": ok, "detail": detail})
            self._push("auto", {"step": step, "ok": ok, "detail": detail,
                                "pct": pct, "steps": steps})

        try:
            target = str(p.get("target") or "").strip()
            api = self._get_api()

            emit("扫描目录", True, target, 5)
            try:
                scan = api.scan_any(target)
            except Exception as e:                       # noqa: BLE001
                emit("扫描失败", False, f"{type(e).__name__}: {e}", 10)
                self._push("auto_done", {"ok": False, "steps": steps})
                return
            emit("扫描完成", True, _brief(scan, 220), 30)

            # 后面几步还没接到 16_full_auto.py，如实标注，不假装成功
            emit("解密 / 还原", False, "待接入：scripts/16_full_auto.py", 45)
            emit("定位校验点", False, "待接入：同一脚本", 60)
            emit("重建产物", False, "待接入：同一脚本", 75)
            emit("说明", True, "完整流程当前请用 --classic 的「全自动化」页", 100)
            self._push("auto_done", {"ok": True, "steps": steps})
        except Exception as e:                           # noqa: BLE001
            self._push("auto_done", {"ok": False, "error": str(e), "steps": steps})
        finally:
            self._auto_busy = False

    # ---------------- 内部 ----------------
    def _get_api(self):
        if self._api is None:
            from ..api import make_api
            self._api = make_api()
        return self._api


def serve(title: str = "ReverseForge · 逆锻台",
          size: tuple[int, int] = (1320, 880),
          debug: bool = False) -> None:
    """创建原生窗口并进入事件循环。阻塞直到窗口关闭。"""
    import webview

    try:
        html = WEB_HTML.read_text(encoding="utf-8")
    except OSError as e:
        raise SystemExit(f"界面文件缺失：{WEB_HTML}（{e}）")

    bridge = Bridge()
    window = webview.create_window(
        title, html=html,
        width=size[0], height=size[1],
        min_size=(980, 640),
        background_color="#ffffff",
        text_select=True,
    )
    bridge.window = window
    window.expose(
        bridge.health, bridge.tools, bridge.call,
        bridge.run_agent, bridge.stop_agent,
        bridge.pick_files, bridge.pick_dir, bridge.find_file,
        bridge.scan_files, bridge.full_auto,
        bridge.session_new, bridge.session_list, bridge.session_load,
        bridge.session_delete, bridge.session_rename,
        bridge.settings_get, bridge.settings_save, bridge.settings_test,
        bridge.task_list, bridge.task_create, bridge.task_delete, bridge.task_toggle,
        bridge.aux_preview, bridge.sec_get, bridge.sec_set, bridge.agent_cfg_get, bridge.agent_cfg_set,
        bridge.sys_status, bridge.sys_autostart, bridge.sys_nosleep,
        bridge.memory_get, bridge.memory_set_user, bridge.memory_set_project,
        bridge.memory_add, bridge.memory_forget, bridge.memory_import, bridge.memory_reset,
    )

    icon = Path(__file__).resolve().parents[2] / "build" / "app.ico"
    kwargs: dict[str, Any] = {}
    if icon.is_file():
        try:
            window.icon = str(icon)
        except Exception:                                # noqa: BLE001
            pass

    # 启动定时任务调度器（后台线程，30 秒一查）
    try:
        from ..agent import automations as _A
        sch = _A.Scheduler(on_fire=_A.make_agent_runner(bridge))
        sch.start()
        bridge._scheduler = sch
    except Exception:                                    # noqa: BLE001
        pass

    webview.start(debug=debug, **kwargs)
