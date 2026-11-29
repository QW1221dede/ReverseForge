# -*- coding: utf-8 -*-
"""
============================================================================
 rf.agent.context · 上下文预算与压缩（默认 500K）
============================================================================

【为什么必须有这一层】
    行业里的 chat-completions 是**无状态**的：每次请求都要把
    「目标 + 全部历史 + 全部工具结果」整包重发。逆向任务里
    strings 一次就几万行、反汇编几十万行，三五轮就把窗口撑爆，
    然后要么报错、要么被服务端悄悄截断（表现就是模型"失忆"）。

    光加窗口没用——窗口越大每轮越贵。真正要的是：
    **该记的记住，能压的压掉，压不动的才丢。**

【三层结构】
    facts   关键发现，永不压缩（结论、找到的密钥、命中的校验点、目标路径清单）
    recent  最近 N 条完整观察（含工具返回的前若干行），保证连贯推理
    digest  更早历史的单行摘要（第几步、什么工具、成没成、结果首行）

【预算算法】
    每次请求前计算「渲染后的字符数」，超过 limit*0.8 就压缩：
      1) recent 从尾部砍到 N/2
      2) 砍下来的进 digest
      3) digest 自身超过 limit*0.25 时，合并同类工具的行
      4) 还超就只留最近 K 条 digest
    facts 永不参与压缩——否则模型会把自己刚发现的结论忘掉。

【单位说明】
    按**字符数**算，不按 token。中文 1 字≈1 token，英文 4 字符≈1 token，
    500K 字符对中文约 500K token、对英文约 125K token，都是够用的量级。
============================================================================
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


def _short(v: Any, n: int = 160) -> str:
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str)
    s = s.replace("\n", " ⏎ ")
    return s if len(s) <= n else s[:n] + "…"


@dataclass
class Observation:
    """一次工具调用的结果。"""
    step: int
    tool: str
    args: dict = field(default_factory=dict)
    ok: bool = True
    summary: str = ""          # 已压缩的可读结果（给模型看）
    raw_chars: int = 0         # 原始结果有多大
    elapsed: float = 0.0
    error: str = ""

    def digest(self) -> str:
        flag = "OK" if self.ok else "FAIL"
        head = _short(self.summary, 200)
        arg = _short(self.args, 90)
        return f"[{self.step}] {self.tool}({arg}) {flag} {head}"

    def render(self, max_chars: int = 6000) -> str:
        body = self.summary
        if len(body) > max_chars:
            body = body[:max_chars] + f"\n…（还有 {len(self.summary) - max_chars} 字未显示）"
        return f"[{self.step}] {self.tool}({_short(self.args, 120)})\n{body}"


class Context:
    """一份可压缩的会话上下文。"""

    def __init__(self, limit: int = 500_000, recent_keep: int = 8):
        self.limit = int(limit)
        self.recent_keep = int(recent_keep)

        self.goal: str = ""
        self.targets: list[str] = []
        self.type_hints: list[dict] = []
        self.facts: list[str] = []          # 永不压缩
        self.decisions: list[str] = []      # 走过的弯路，永不压缩
        self.recent: list[Observation] = []
        self.digest: list[str] = []
        self.step: int = 0
        self.compactions: int = 0

    # ---------------- 写入 ----------------
    def add(self, tool: str, args: dict, ok: bool, summary: str,
            raw_chars: int = 0, elapsed: float = 0.0, error: str = "") -> Observation:
        self.step += 1
        obs = Observation(self.step, tool, dict(args or {}), ok,
                          summary or "", raw_chars, elapsed, error)
        self.recent.append(obs)

        # 失败的步骤单独记一笔。这是「走过的弯路」——压缩时绝不丢，
        # 否则下一轮模型会重复试同一个死路（用户反馈里最致命的一条）。
        if not ok:
            why = (error or summary or "").strip().replace("\n", " ")[:90]
            line = f"✗ {tool}（{_short(args, 60)}）— {why or '失败'}"
            if line not in self.decisions:
                self.decisions.append(line)

        if len(self.recent) > self.recent_keep:
            self._spill()
        return obs

    def fact(self, text: str) -> None:
        """记一条关键结论（去重）。"""
        t = (text or "").strip()
        if t and t not in self.facts:
            self.facts.append(t)

    def _spill(self) -> None:
        """把最老的 recent 挤进 digest。"""
        while len(self.recent) > self.recent_keep:
            old = self.recent.pop(0)
            self.digest.append(old.digest())

    # ---------------- 尺寸 ----------------
    def _render_parts(self) -> tuple[str, str, str]:
        head = f"【目标】{self.goal}\n"
        if self.targets:
            head += "【目标文件】" + ", ".join(self.targets[:20]) + "\n"
        if self.type_hints:
            lines = []
            for h in self.type_hints[:12]:
                lines.append(f"- {h.get('path', '')}: {h.get('name', '')}"
                             f"（推荐 {h.get('tools', '')}）")
            head += "【类型判定】\n" + "\n".join(lines) + "\n"
        facts = ("【已确认的事实】\n" + "\n".join("- " + f for f in self.facts)
                 if self.facts else "")
        # 走过的弯路：压缩时永不丢，且明确告诉模型别重复
        dec = ("【已试过且失败的（不要重复）】\n" + "\n".join(self.decisions)
               if self.decisions else "")
        body = "\n\n".join(o.render() for o in self.recent)
        dg = ("【更早的执行摘要】\n" + "\n".join(self.digest)) if self.digest else ""
        mid = "\n\n".join(x for x in (facts, dec) if x)
        return head, mid, dg + "\n\n" + body

    def size(self) -> int:
        return sum(len(x) for x in self._render_parts())

    def stats(self) -> dict:
        return {
            "limit": self.limit,
            "used": self.size(),
            "pct": round(self.size() * 100.0 / max(1, self.limit), 1),
            "steps": self.step,
            "recent": len(self.recent),
            "digest": len(self.digest),
            "facts": len(self.facts),
            "decisions": len(self.decisions),
            "compactions": self.compactions,
        }

    # ---------------- 压缩 ----------------
    def should_compress(self) -> bool:
        return self.size() > int(self.limit * 0.8)

    def compress(self, force: bool = False) -> dict:
        """按三层策略压缩，直到低于 50% 预算或压无可压。"""
        before = self.size()
        if not force and before <= int(self.limit * 0.8):
            return {"changed": False, "before": before, "after": before}

        # 1) 最近观察砍半
        if len(self.recent) > 2:
            keep = max(2, self.recent_keep // 2)
            while len(self.recent) > keep:
                self.digest.append(self.recent.pop(0).digest())

        # 2) digest 超 25% 预算就合并同类
        if self._digest_chars() > int(self.limit * 0.25):
            self.digest = self._merge_digest(self.digest)

        # 3) 还超，只留最近 30 条 digest
        if self._digest_chars() > int(self.limit * 0.25):
            self.digest = self.digest[-30:]

        # 4) facts 也要有个上限，但保留最早的结论（那是最贵的）
        if len(self.facts) > 200:
            self.facts = self.facts[:120] + ["…（中间事实已省略）"] + self.facts[-40:]

        after = self.size()
        self.compactions += 1
        return {"changed": True, "before": before, "after": after,
                "saved": before - after}

    def _digest_chars(self) -> int:
        return sum(len(x) + 1 for x in self.digest)

    @staticmethod
    def _merge_digest(lines: list[str]) -> list[str]:
        """把同一工具的多条摘要并成一条，保留成败计数与最后一次结果。"""
        import re
        buckets: dict[str, dict] = {}
        order: list[str] = []
        for ln in lines:
            m = re.match(r"\[(\d+)\]\s+(\S+)\(", ln)
            key = m.group(2) if m else "其他"
            b = buckets.get(key)
            if b is None:
                buckets[key] = {"n": 1, "ok": ln.endswith("OK") or " OK " in ln,
                                "first": ln, "last": ln, "ids": [m.group(1) if m else "?"]}
                order.append(key)
            else:
                b["n"] += 1
                b["last"] = ln
                if m:
                    b["ids"].append(m.group(1))
        out = []
        for k in order:
            b = buckets[k]
            if b["n"] == 1:
                out.append(b["first"])
            else:
                span = f"{b['ids'][0]}-{b['ids'][-1]}" if len(b["ids"]) > 1 else b["ids"][0]
                tail = b["last"].split(")", 1)[-1].strip()
                out.append(f"[{span}] {k} ×{b['n']} 合并；最后一次：{_short(tail, 140)}")
        return out

    # ---------------- 给模型 ----------------
    def system_note(self, extra: str = "") -> str:
        """附在系统提示后面的预算状态，让模型知道自己还能干多少。"""
        s = self.stats()
        t = (f"【上下文预算】已用 {s['used']} / {s['limit']} 字符（{s['pct']}%），"
             f"已完成 {s['steps']} 步，压缩 {s['compactions']} 次。")
        if s["pct"] > 70:
            t += "接近上限，请优先给出结论而不是继续试探。"
        return t + ("\n" + extra if extra else "")

    def messages(self) -> list[dict]:
        head, facts, body = self._render_parts()
        content = head + ("\n\n" + facts if facts else "") + "\n\n" + body
        return [{"role": "user", "content": content}]
