# -*- coding: utf-8 -*-
"""
============================================================================
 rf.safety.audit · 审计日志
============================================================================

【为什么要有】
    Agent 干了什么，事后必须能查：哪个工具、什么参数、成没成、多久。
    WorkBuddy 的审计中心就是这个思路——拦截和放行都记，可查可导出。

    对逆向工具尤其重要：改过一次字节之后想复盘"到底改了哪几处"，
    光看聊天记录是不够的。

【存哪】
    %APP_DIR%\\audit\\2026-11-29.jsonl     一天一个文件
    每行一条 JSON，追加写，不覆盖。

【记什么】
    ts        时间戳
    tool      工具名
    args      参数（路径打码到目录级，避免泄露完整路径）
    ok        成功/失败
    elapsed   耗时
    error     错误摘要
    backup    是否触发了备份
    session   所属会话（如果有）

【怎么查】
    python -m rf.safety.audit            # 今天的记录数
    python -m rf.safety.audit --tail 20   # 最后 20 条
    python -m rf.safety.audit --grep auth # 搜工具名
============================================================================
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

MAX_LINE = 4000


def _dir() -> Path:
    # 同 memory：config.APP_DIR 不存在，except 兜底把审计日志甩到
    # Path.home()/"ReverseForge"。统一到 DATA_ROOT。
    from .. import config
    d = config.DATA_ROOT / "audit"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _file(day: str | None = None) -> Path:
    return _dir() / f"{day or time.strftime('%Y-%m-%d')}.jsonl"


def _mask(v: str, n: int = 90) -> str:
    """路径只留最后两段，避免日志里堆满完整路径。"""
    s = str(v)
    if len(s) > n:
        parts = s.replace("\\", "/").split("/")
        s = ("…/" + "/".join(parts[-2:])) if len(parts) > 2 else s[:n] + "…"
    return s


def _tail_hash() -> str:
    """取当日最后一条的 hash，作为本条的 prevHash。"""
    p = _file()
    if not p.is_file():
        return "genesis"
    try:
        with p.open("rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 8192))
            tail = f.read().decode("utf-8", "ignore").strip().splitlines()
        for ln in reversed(tail):
            try:
                return json.loads(ln).get("hash") or "genesis"
            except ValueError:
                continue
    except OSError:
        pass
    return "genesis"


def log(tool: str, args: dict | None = None, ok: bool = True,
        elapsed: float = 0.0, error: str = "", backup: bool = False,
        session: str = "", category: str = "tool",
        decision: str = "", extra: dict | None = None) -> None:
    rec = {
        "ts": round(time.time(), 3),
        "time": time.strftime("%H:%M:%S"),
        "category": category,
        "tool": tool,
        "args": {k: _mask(v) if isinstance(v, str) else v
                 for k, v in (args or {}).items()},
        "ok": bool(ok),
        "decision": decision or ("allow" if ok else "deny"),
        "elapsed": round(float(elapsed or 0), 2),
    }
    if error:
        rec["error"] = str(error)[:300]
    if backup:
        rec["backup"] = True
    if session:
        rec["session"] = session
    if extra:
        rec.update({k: v for k, v in extra.items() if k not in rec})

    # 哈希链：这条的 hash 覆盖 prevHash + 本条内容，改任何一条都会断链
    prev = _tail_hash()
    rec["prevHash"] = prev
    body = json.dumps({k: v for k, v in rec.items() if k != "hash"},
                      ensure_ascii=False, sort_keys=True)
    rec["hash"] = hashlib.sha256((prev + body).encode("utf-8")).hexdigest()[:32]

    try:
        line = json.dumps(rec, ensure_ascii=False)
        if len(line) > MAX_LINE + 200:
            line = line[:MAX_LINE + 200] + '"}'
        with _file().open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def verify(day: str | None = None) -> dict:
    """校验当天日志的哈希链是否完整。"""
    p = _file(day)
    if not p.is_file():
        return {"ok": True, "count": 0, "broken_at": None}
    prev = "genesis"
    n = 0
    for i, ln in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines()):
        ln = ln.strip()
        if not ln:
            continue
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        n += 1
        if r.get("prevHash") != prev:
            return {"ok": False, "count": n, "broken_at": i + 1,
                    "reason": "prevHash 不匹配"}
        body = json.dumps({k: v for k, v in r.items() if k != "hash"},
                          ensure_ascii=False, sort_keys=True)
        calc = hashlib.sha256((prev + body).encode("utf-8")).hexdigest()[:32]
        if calc != r.get("hash"):
            return {"ok": False, "count": n, "broken_at": i + 1,
                    "reason": "hash 校验失败（记录被改过）"}
        prev = r["hash"]
    return {"ok": True, "count": n, "broken_at": None}


def read(day: str | None = None, tail: int = 0,
         grep: str = "") -> list[dict]:
    p = _file(day)
    if not p.is_file():
        return []
    out = []
    try:
        for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            ln = ln.strip()
            if not ln:
                continue
            if grep and grep.lower() not in ln.lower():
                continue
            try:
                out.append(json.loads(ln))
            except ValueError:
                continue
    except OSError:
        return out
    return out[-tail:] if tail else out


def summary(day: str | None = None) -> dict:
    rows = read(day)
    by_tool: dict[str, int] = {}
    fails = 0
    for r in rows:
        t = r.get("tool", "?")
        by_tool[t] = by_tool.get(t, 0) + 1
        if not r.get("ok"):
            fails += 1
    return {"day": day or time.strftime("%Y-%m-%d"),
            "total": len(rows), "fails": fails,
            "by_tool": dict(sorted(by_tool.items(), key=lambda x: -x[1])[:15]),
            "file": str(_file(day))}


if __name__ == "__main__":
    import sys
    argv = sys.argv[1:]
    if "--tail" in argv:
        n = 20
        i = argv.index("--tail")
        if i + 1 < len(argv):
            try:
                n = int(argv[i + 1])
            except ValueError:
                pass
        for r in read(tail=n):
            print("%s  %-22s %s %.2fs %s" % (
                r.get("time", ""), r.get("tool", ""),
                "OK  " if r.get("ok") else "FAIL",
                r.get("elapsed", 0), r.get("error", "")))
    elif "--grep" in argv:
        i = argv.index("--grep")
        kw = argv[i + 1] if i + 1 < len(argv) else ""
        for r in read(grep=kw):
            print(json.dumps(r, ensure_ascii=False))
    else:
        print(json.dumps(summary(), ensure_ascii=False, indent=2))
