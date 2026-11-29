# -*- coding: utf-8 -*-
"""
rf.agent.auxmodel · 辅助任务模型

对应 WorkBuddy「模型 → 辅助任务模型」的原始机制：
    用于增强提示词、生成标题、会话摘要、记忆筛选等辅助任务，
    不影响主对话所用的模型。

配置在 settings.json 的 aux 段：
    model / base_url / api_key 留空的部分回退到主模型 llm 段。
任何异常都返回 None——辅助任务失败不能挡住主对话。
"""
from __future__ import annotations

import json
import urllib.request

from .. import config

MAX_TITLE = 40


def load_cfg() -> dict:
    """读辅助模型配置；未填的字段回退主模型。返回 {} 表示没有可用模型。"""
    try:
        raw = json.loads(config.CONFIG_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    main = raw.get("llm") or {}
    aux = raw.get("aux") or {}
    model = aux.get("model") or main.get("model") or ""
    base = aux.get("base_url") or main.get("base_url") or ""
    key = aux.get("api_key") or main.get("api_key") or ""
    if model and base and key:
        return {"model": model, "base_url": base, "api_key": key}
    return {}


def chat(prompt: str, timeout: float = 12.0, max_tokens: int = 64) -> str | None:
    """发一次辅助请求；失败返回 None，不抛异常。"""
    cfg = load_cfg()
    if not cfg:
        return None
    payload = {
        "model": cfg["model"],
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0,
        "max_tokens": max_tokens,
    }
    req = urllib.request.Request(
        cfg["base_url"].rstrip("/") + "/chat/completions",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {cfg['api_key']}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read().decode("utf-8"))
        return (d["choices"][0]["message"].get("content") or "").strip()
    except Exception:                                    # noqa: BLE001
        return None


def gen_title(text: str) -> str | None:
    """会话标题：拿首条用户消息让辅助模型起一个短标题。"""
    t = (text or "").strip().replace("\n", " ")[:500]
    if not t:
        return None
    out = chat(
        "给下面的任务起一个简短标题。只输出标题本身，不超过20个字，"
        "不要引号、不要解释、不要标点结尾。\n\n任务：" + t,
        timeout=10, max_tokens=48)
    if not out:
        return None
    out = out.strip().strip('"\'「」《》').split("\n")[0].strip()
    return out[:MAX_TITLE] if out else None


def gen_summary(text: str) -> str | None:
    """会话摘要：把一段对话压成一句话，供会话列表显示。"""
    t = (text or "").strip()[:2000]
    if not t:
        return None
    out = chat(
        "把下面的对话压成一句摘要，说清做了什么、结果如何。"
        "只输出摘要，不超过60个字。\n\n对话：" + t,
        timeout=12, max_tokens=96)
    return out[:120] if out else None


def pick_facts(question: str, candidates: list[dict]) -> list[dict] | None:
    """记忆筛选：从候选事实里挑和当前问题相关的。失败返回 None 由调用方回退。"""
    if not question or not candidates:
        return None
    lines = [f"{i}. {f.get('text', '')[:120]}" for i, f in enumerate(candidates)]
    out = chat(
        "下面是记住的事。选出与当前问题相关的条目编号。"
        "只输出编号，用英文逗号分隔；没有相关的就输出 none。\n\n"
        "问题：" + question[:300] + "\n\n记住的事：\n" + "\n".join(lines),
        timeout=10, max_tokens=64)
    if not out:
        return None
    if "none" in out.lower():
        return []
    import re
    idx = [int(x) for x in re.findall(r"\b\d+\b", out) if 0 <= int(x) < len(candidates)]
    return [candidates[i] for i in idx] if idx else None


def enhance(goal: str) -> str | None:
    """增强提示词：把口语化的目标补成更清楚的任务描述。"""
    g = (goal or "").strip()
    if not g:
        return None
    out = chat(
        "把下面的任务描述补写成更清晰、可执行的要求，保留原意，不要自行添加目标。"
        "只输出改写后的描述。\n\n原描述：" + g[:400],
        timeout=10, max_tokens=160)
    return out[:600] if out else None
