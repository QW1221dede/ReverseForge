# -*- coding: utf-8 -*-
"""
============================================================================
 rf.agent.memory · 长期记忆（跨会话）
============================================================================

【和 sessions 的区别】
    sessions  一次任务的历史，关掉那个任务就看不到了
    memory    跨会话的长期事实：你是谁、你习惯什么、这个项目有哪些约定、
              哪些方案试过不行、哪些路径是禁区

    前者是「这次聊了什么」，后者是「你应该一直记得什么」。

【三层】
    user      用户级：称呼、语言偏好、常用目录、禁区
    project   项目级：这个样本库的结构、已确认的结论、已否决的方案
    fact      事实级：单条可验证结论（"a.bin 是 UPX 加壳的 AArch64 ELF"）

【怎么进上下文】
    每轮开始时，按 user → project → 相关 fact 的顺序拼进系统提示。
    不是全量塞 —— 按关键词和最近使用排序，只取前 N 条，避免撑爆。

【怎么写入】
    1) 手动：设置页里直接编辑
    2) 自动：一轮任务结束后，从结论里提取
       · 明确的事实陈述（"是/不是/位于/包含"）
       · 用户偏好（"以后都/不要再/我喜欢"）
       · 否决记录（"试过 X 不行"）
    自动提取要克制 —— 记多了就是噪音。

【存哪】
    %APP_DIR%\\memory\\user.json        用户级（单条）
    %APP_DIR%\\memory\\project.json     项目级（按 workspace 分）
    %APP_DIR%\\memory\\facts.jsonl      事实流（追加，可回溯）

【迁移】
    import_from(path) 支持从 JSON / JSONL / 纯文本导入，
    对应 WorkBuddy 设置里的「数据导入」。
============================================================================
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

MAX_FACTS = 500
MAX_INJECT = 18          # 每轮最多注入多少条事实


def _root() -> Path:
    # 原先写的是 config.APP_DIR —— config 里没有这个属性，AttributeError
    # 被下面的 except 吞掉，记忆全落到 Path.home()/"ReverseForge"，跟
    # settings.json 分居两个根目录。现在统一用 config.DATA_ROOT。
    from .. import config
    d = config.DATA_ROOT / "memory"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _read_json(p: Path, default: dict) -> dict:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return dict(default)


def _write_json(p: Path, d: dict) -> None:
    """
    原子写。

    原来直接 write_text：写到一半被打断（关窗、杀进程、断电）会留下
    半截 JSON。下次读时 _read_json 会静默返回默认值 —— 用户的长期记忆
    就这么无声消失了，而且界面上看不出任何异常。

    改成先写临时文件再 replace：replace 在同一文件系统内是原子的，
    要么是旧内容，要么是完整新内容，不会出现半截。
    """
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_text(json.dumps(d, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(p)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# 用户级
# ---------------------------------------------------------------------------

def user_get() -> dict:
    return _read_json(_root() / "user.json", {
        "name": "", "call_me": "", "lang": "zh",
        "style": "default", "notes": "",
        "updated": 0,
    })


def user_set(**kw) -> dict:
    d = user_get()
    for k, v in kw.items():
        if v is not None:
            d[k] = v
    d["updated"] = time.time()
    _write_json(_root() / "user.json", d)
    return d


# ---------------------------------------------------------------------------
# 项目级
# ---------------------------------------------------------------------------

def project_get(workspace: str = "") -> dict:
    key = _wkey(workspace)
    allp = _read_json(_root() / "project.json", {})
    return allp.get(key) or {"notes": "", "banned": [], "updated": 0}


def project_set(workspace: str = "", notes: str | None = None,
                banned: list[str] | None = None) -> dict:
    key = _wkey(workspace)
    allp = _read_json(_root() / "project.json", {})
    cur = allp.get(key) or {"notes": "", "banned": [], "updated": 0}
    if notes is not None:
        cur["notes"] = notes[:4000]
    if banned is not None:
        cur["banned"] = [str(b) for b in banned][:50]
    cur["updated"] = time.time()
    allp[key] = cur
    _write_json(_root() / "project.json", allp)
    return cur


def _wkey(workspace: str) -> str:
    s = (workspace or "").strip()
    if not s:
        return "_default"
    return re.sub(r"[^a-zA-Z0-9_.-]+", "_", s)[:60] or "_default"


# ---------------------------------------------------------------------------
# 事实流
# ---------------------------------------------------------------------------

def add_fact(text: str, *, kind: str = "fact", tags: list[str] | None = None,
             source: str = "") -> dict | None:
    t = (text or "").strip()
    if len(t) < 6 or len(t) > 600:
        return None
    # 去重：完全一样的不重复记
    for f in facts(limit=200):
        if f.get("text") == t:
            return None
    rec = {
        "text": t, "kind": kind, "tags": tags or [],
        "source": source, "at": time.time(), "used": 0,
    }
    p = _root() / "facts.jsonl"
    try:
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        _trim()
    except OSError:
        return None
    return rec


def facts(limit: int = 0, kw: str = "") -> list[dict]:
    p = _root() / "facts.jsonl"
    if not p.is_file():
        return []
    out = []
    try:
        for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                r = json.loads(ln)
            except ValueError:
                continue
            if kw and kw.lower() not in (r.get("text") or "").lower():
                continue
            out.append(r)
    except OSError:
        return []
    out.sort(key=lambda x: -float(x.get("at") or 0))
    return out[:limit] if limit else out


def _trim() -> None:
    allf = facts()
    if len(allf) <= MAX_FACTS:
        return
    keep = allf[:MAX_FACTS]
    p = _root() / "facts.jsonl"
    try:
        with p.open("w", encoding="utf-8") as fh:
            for r in keep:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    except OSError:
        pass


def forget(text_like: str) -> int:
    """删掉包含某段文字的事实。"""
    allf = facts()
    keep = [r for r in allf if text_like not in (r.get("text") or "")]
    p = _root() / "facts.jsonl"
    try:
        with p.open("w", encoding="utf-8") as fh:
            for r in keep:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    except OSError:
        return 0
    return len(allf) - len(keep)


# ---------------------------------------------------------------------------
# 组装进提示词
# ---------------------------------------------------------------------------

def brief(workspace: str = "", question: str = "") -> str:
    """拼一段记忆摘要，给系统提示用。"""
    u = user_get()
    pj = project_get(workspace)
    lines: list[str] = []

    bits = []
    if u.get("call_me"):
        bits.append(f"称呼用户为「{u['call_me']}」")
    if u.get("lang") == "zh":
        bits.append("默认用中文")
    if u.get("style") == "brief":
        bits.append("回复简洁")
    elif u.get("style") == "detail":
        bits.append("回复详细")
    if u.get("notes"):
        bits.append(str(u["notes"])[:300])
    if bits:
        lines.append("【关于用户】" + "；".join(bits))

    if pj.get("notes"):
        lines.append("【本项目约定】" + str(pj["notes"])[:500])
    if pj.get("banned"):
        lines.append("【禁区】" + "；".join(str(x) for x in pj["banned"][:8]))

    # 相关事实：先按问题关键词筛，不够再按最近
    picked: list[dict] = []
    if question:
        kws = [w for w in re.findall(r"[\w\u4e00-\u9fa5]{2,}", question)][:6]
        for kw in kws:
            for f in facts(kw=kw):
                if f not in picked:
                    picked.append(f)
                if len(picked) >= MAX_INJECT:
                    break
            if len(picked) >= MAX_INJECT:
                break
    if len(picked) < MAX_INJECT:
        for f in facts(limit=MAX_INJECT):
            if f not in picked:
                picked.append(f)
            if len(picked) >= MAX_INJECT:
                break

    # 辅助任务模型：记忆筛选（截图机制）。失败自动回退上面的关键词结果。
    if len(picked) > 4 and question:
        try:
            from . import auxmodel as _aux
            _picked = _aux.pick_facts(question, picked)
            if _picked is not None:
                picked = _picked[:MAX_INJECT]
        except Exception:                                # noqa: BLE001
            pass

    if picked:
        lines.append("【记得的事】")
        for f in picked:
            lines.append("- " + str(f.get("text"))[:160])

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 自动提取（克制）
# ---------------------------------------------------------------------------

_PAT = [
    (re.compile(r"(以后|今后|下次|往后)(都|请|要|别|不要)"), "pref"),
    (re.compile(r"(我|我们)(习惯|喜欢|要求|希望)"), "pref"),
    (re.compile(r"(这个|该|此)(项目|目录|样本|仓库)"), "proj"),
    (re.compile(r"(试过|用过|走过).{0,20}(不行|失败|没用|走不通)"), "dead"),
    (re.compile(r"(确认|已验证|实测|确实)(是|为|能|可以)"), "fact"),
]


def extract_from(text: str, source: str = "") -> list[dict]:
    """从一段结论里挑值得记的句子。宁缺毋滥。"""
    got = []
    for raw in re.split(r"[。\n；;]", text or ""):
        s = raw.strip()
        if len(s) < 8 or len(s) > 300:
            continue
        for pat, kind in _PAT:
            if pat.search(s):
                r = add_fact(s, kind=kind, source=source)
                if r:
                    got.append(r)
                break
    return got


# ---------------------------------------------------------------------------
# 导入（对应「数据导入」）
# ---------------------------------------------------------------------------

def import_from(path: str | Path) -> dict:
    """
    支持 .json / .jsonl / .md / .txt。
    WorkBuddy 导出的对话 JSON、纯文本笔记都能进来。
    """
    p = Path(str(path))
    if not p.is_file():
        return {"ok": False, "error": "文件不存在"}

    try:
        raw = p.read_text(encoding="utf-8", errors="ignore")
    except OSError as e:
        return {"ok": False, "error": str(e)}

    added = 0
    n = 0
    suf = p.suffix.lower()

    if suf == ".jsonl":
        for ln in raw.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                r = json.loads(ln)
            except ValueError:
                continue
            t = r.get("text") or r.get("content") or ""
            if t and add_fact(str(t), kind="import", source=p.name):
                added += 1
            n += 1

    elif suf == ".json":
        try:
            d = json.loads(raw)
        except ValueError:
            return {"ok": False, "error": "JSON 解析失败"}
        items = d if isinstance(d, list) else (
            d.get("messages") or d.get("facts") or d.get("data") or [])
        for it in items if isinstance(items, list) else []:
            if isinstance(it, dict):
                t = it.get("text") or it.get("content") or ""
                if isinstance(t, str) and t and add_fact(t[:400], kind="import",
                                                         source=p.name):
                    added += 1
            elif isinstance(it, str):
                if add_fact(it[:400], kind="import", source=p.name):
                    added += 1
            n += 1

    else:                                   # md / txt：按段落
        for para in re.split(r"\n\s*\n", raw):
            s = para.strip().replace("\n", " ")
            if len(s) < 10:
                continue
            n += 1
            if add_fact(s[:400], kind="import", source=p.name):
                added += 1

    return {"ok": True, "scanned": n, "added": added, "file": p.name}


# ---------------------------------------------------------------------------
# 维护
# ---------------------------------------------------------------------------

def stats() -> dict:
    u = user_get()
    return {
        "facts": len(facts()),
        "has_user": bool(u.get("call_me") or u.get("notes")),
        "projects": len(_read_json(_root() / "project.json", {})),
        "dir": str(_root()),
    }


def reset(scope: str = "facts") -> dict:
    r = _root()
    try:
        if scope == "facts":
            (r / "facts.jsonl").unlink(missing_ok=True)
        elif scope == "user":
            (r / "user.json").unlink(missing_ok=True)
        elif scope == "project":
            (r / "project.json").unlink(missing_ok=True)
        elif scope == "all":
            for f in r.glob("*.json*"):
                f.unlink(missing_ok=True)
        return {"ok": True, "scope": scope}
    except OSError as e:
        return {"ok": False, "error": str(e)}
