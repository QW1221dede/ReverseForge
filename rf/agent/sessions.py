# -*- coding: utf-8 -*-
"""
============================================================================
 rf.agent.sessions · 会话持久化
============================================================================

【抄的是 WorkBuddy 的工作逻辑，不是界面】
    之前的 Agent 是「一问一答」：输入 → 跑完 → 结束，关掉就没了。
    WorkBuddy 是「持续会话」：侧栏一堆任务，点哪个回到哪个，关掉再开还在。

    差的不只是 UI，是这四件事：
      1. 会话要落盘（关掉程序历史还在）
      2. 多轮要接续（追问时知道前面干了什么）
      3. 侧栏要能列（多个任务并存、可切换）
      4. 状态要可见（进行中/完成/失败）

【存哪】
    %APP_DIR%\\sessions\\<id>.json
    一个会话一个文件，坏了只坏一个，不会整片丢。

【结构】
    {
      "id": "20261129-0121-a3f2",
      "title": "分析 delta.sh",
      "created": 1732891234.5,
      "updated": 1732891299.1,
      "status": "done",              // idle / running / done / failed
      "messages": [
        {"role": "user",  "text": "...", "targets": [...], "ts": ...},
        {"role": "think", "text": "...", "ts": ...},
        {"role": "tool",  "tool": "file_type", "ok": true,
         "args": {...}, "summary": "...", "elapsed": 0.4, "ts": ...},
        {"role": "final", "text": "...", "ts": ...}
      ]
    }
============================================================================
"""
from __future__ import annotations

import json
import time
from pathlib import Path

MAX_MESSAGES = 400          # 单会话消息上限，超出丢最老的（保留首条用户消息）


def _root() -> Path:
    # 同 memory：config.APP_DIR 不存在，except 兜底把会话甩到
    # Path.home()/"ReverseForge"，与 settings.json 分家。统一到 DATA_ROOT。
    from .. import config
    d = config.DATA_ROOT / "sessions"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _new_id() -> str:
    t = time.localtime()
    return time.strftime("%Y%m%d-%H%M%S", t) + "-" + format(
        int(time.time() * 1000) % 0xffff, "04x")


def _path(sid: str) -> Path:
    safe = "".join(c for c in sid if c.isalnum() or c in "-_")
    return _root() / f"{safe}.json"


# ---------------------------------------------------------------------------
# 读写
# ---------------------------------------------------------------------------

def create(title: str = "新任务") -> dict:
    s = {
        "id": _new_id(),
        "title": title,
        "created": time.time(),
        "updated": time.time(),
        "status": "idle",
        "messages": [],
    }
    save(s)
    return s


def load(sid: str) -> dict | None:
    p = _path(sid)
    if not p.is_file():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def save(s: dict) -> None:
    if not s or not s.get("id"):
        return
    s["updated"] = time.time()
    msgs = s.get("messages") or []
    if len(msgs) > MAX_MESSAGES:
        # 保留第一条用户消息（任务原意），其余只留最近
        head = [m for m in msgs[:1]]
        s["messages"] = head + msgs[-(MAX_MESSAGES - 1):]
    p = _path(s["id"])
    tmp = p.with_suffix(".tmp")
    try:
        tmp.write_text(json.dumps(s, ensure_ascii=False, indent=1),
                       encoding="utf-8")
        tmp.replace(p)
    except OSError:
        pass


def delete(sid: str) -> bool:
    p = _path(sid)
    if p.is_file():
        try:
            p.unlink()
            return True
        except OSError:
            return False
    return False


def rename(sid: str, title: str) -> bool:
    s = load(sid)
    if not s:
        return False
    s["title"] = (title or "").strip()[:60] or "未命名"
    save(s)
    return True


# ---------------------------------------------------------------------------
# 列表
# ---------------------------------------------------------------------------

def listing(limit: int = 60) -> list[dict]:
    """按更新时间倒序，只返回摘要字段。"""
    items = []
    for p in _root().glob("*.json"):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        msgs = d.get("messages") or []
        items.append({
            "id": d.get("id", p.stem),
            "title": d.get("title") or "未命名",
            "updated": d.get("updated", 0),
            "status": d.get("status", "idle"),
            "count": len(msgs),
            "preview": _preview(msgs),
        })
    items.sort(key=lambda x: -x["updated"])
    return items[:limit]


def _preview(msgs: list[dict], n: int = 46) -> str:
    for m in msgs:
        if m.get("role") == "user":
            t = (m.get("text") or "").strip().replace("\n", " ")
            return t[:n] + ("…" if len(t) > n else "")
    return ""


# ---------------------------------------------------------------------------
# 追加
# ---------------------------------------------------------------------------

def append(sid: str, msg: dict) -> dict | None:
    s = load(sid)
    if not s:
        return None
    msg = dict(msg or {})
    msg.setdefault("ts", time.time())
    s.setdefault("messages", []).append(msg)
    # 首条用户消息自动当标题
    if msg.get("role") == "user" and (s.get("title") in ("", "新任务", None)):
        t = (msg.get("text") or "").strip().replace("\n", " ")
        s["title"] = (t[:28] + "…") if len(t) > 28 else (t or "新任务")
    save(s)
    return s


def set_status(sid: str, status: str) -> None:
    s = load(sid)
    if s:
        s["status"] = status
        save(s)


# ---------------------------------------------------------------------------
# 给 Agent 的上下文：把历史压成一段话，接续追问
# ---------------------------------------------------------------------------

def history_brief(sid: str, rounds: int = 3, max_chars: int = 1200) -> str:
    """最近几轮的「用户问」+「结论」，用于新任务接续上下文。"""
    s = load(sid)
    if not s:
        return ""
    msgs = s.get("messages") or []
    lines: list[str] = []
    for m in msgs[-(rounds * 6):]:
        role = m.get("role")
        if role == "user":
            t = (m.get("text") or "").strip().replace("\n", " ")
            if t:
                lines.append("用户：" + t[:200])
        elif role == "final":
            t = (m.get("text") or "").strip().replace("\n", " ")
            if t:
                lines.append("上次结论：" + t[:300])
    out = "\n".join(lines[-8:])
    return out[:max_chars]
