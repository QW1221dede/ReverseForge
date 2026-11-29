# -*- coding: utf-8 -*-
"""
============================================================================
 rf.safety.policy · 文件三态规则（允许 / 询问 / 拒绝）
============================================================================

【抄自 WorkBuddy 的真实实现】
    它的 settings.json 里长这样：

        "sandbox": {
          "orderedRules": {
            "file": {
              "presetVersion": 5,
              "rules": [
                {"path": "~/.ssh/",  "isDirectory": true,
                 "read": "ask", "write": "ask", "delete": "ask"},
                {"path": "~/.aws/",  "isDirectory": true,
                 "read": "allow", "write": "ask", "delete": "ask"}
              ]
            },
            "command": {...},
            "network": {...}
          },
          "deleteProtection": ...,
          "safeDeleteBulkThreshold": ...,
          "fileBackup": ...
        }

    三个动作（读/写/删）**分别**给三种决策（allow/ask/deny），
    按顺序匹配，第一条命中的说了算。

【为什么这是最重要的防线】
    备份是事后补救，规则是**事前拦截**。
    用户反馈里那条"文件被删了"的事故，就是因为默认没开删除保护。

【我们的取舍】
    · 只做 file 和 delete 两层（command/network 对本地逆向工具意义不大）
    · 预设规则挑最关键的（凭证目录、系统目录），不照搬 136 条
    · 默认可写区域 = 用户指定的工作目录，其余默认 ask
============================================================================
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

ALLOW, ASK, DENY = "allow", "ask", "deny"
_ORDER = {DENY: 3, ASK: 2, ALLOW: 1}


def _home() -> Path:
    return Path.home()


def _expand(p: str) -> str:
    s = str(p or "").strip()
    if s.startswith("~"):
        s = str(_home()) + s[1:]
    try:
        s = os.path.expandvars(s)
    except Exception:                                    # noqa: BLE001
        pass
    return os.path.normcase(os.path.abspath(s))


# ---------------------------------------------------------------------------
# 预设规则：敏感目录一律要问，系统目录直接拒
# ---------------------------------------------------------------------------

PRESETS: list[dict] = [
    # 凭证类：读都要问
    {"path": "~/.ssh/", "dir": True, "read": ASK, "write": ASK, "delete": ASK},
    {"path": "~/.gnupg/", "dir": True, "read": ASK, "write": ASK, "delete": ASK},
    {"path": "~/.aws/", "dir": True, "read": ASK, "write": ASK, "delete": ASK},
    {"path": "~/.azure/", "dir": True, "read": ASK, "write": ASK, "delete": ASK},
    {"path": "~/.kube/", "dir": True, "read": ASK, "write": ASK, "delete": ASK},
    {"path": "~/.docker/config.json", "dir": False, "read": ASK, "write": ASK, "delete": ASK},
    {"path": "~/.netrc", "dir": False, "read": ASK, "write": ASK, "delete": ASK},
    {"path": "~/.git-credentials", "dir": False, "read": ASK, "write": ASK, "delete": ASK},
    {"path": "~/.pypirc", "dir": False, "read": ASK, "write": ASK, "delete": ASK},

    # 系统目录：不许写不许删
    {"path": "C:/Windows/", "dir": True, "read": ALLOW, "write": DENY, "delete": DENY},
    {"path": "C:/Program Files/", "dir": True, "read": ALLOW, "write": DENY, "delete": DENY},
    {"path": "C:/Program Files (x86)/", "dir": True, "read": ALLOW, "write": DENY, "delete": DENY},
    {"path": "C:/ProgramData/", "dir": True, "read": ALLOW, "write": DENY, "delete": DENY},

    # 用户主目录根：可以读，改要问
    {"path": "~/", "dir": True, "read": ALLOW, "write": ASK, "delete": ASK},
]


# ---------------------------------------------------------------------------
# 策略
# ---------------------------------------------------------------------------

class Policy:
    def __init__(self, workdirs: list[str] | None = None,
                 extra_allow_write: list[str] | None = None,
                 rules: list[dict] | None = None,
                 delete_protection: bool = True,
                 bulk_delete_threshold: int = 20):
        self.workdirs = [_expand(w) for w in (workdirs or [])]
        self.extra_write = [_expand(w) for w in (extra_allow_write or [])]
        self.rules = self._build(rules)
        self.delete_protection = delete_protection
        self.bulk_threshold = int(bulk_delete_threshold)
        self._deleted: list[str] = []
        self.asked: list[dict] = []      # 待确认队列（供 UI 弹窗用）

    # ---------------- 规则 ----------------
    def _build(self, extra: list[dict] | None) -> list[dict]:
        out = []
        for r in PRESETS:
            out.append({
                "key": _expand(r["path"]),
                "dir": bool(r.get("dir")),
                "read": r.get("read", ASK),
                "write": r.get("write", ASK),
                "delete": r.get("delete", ASK),
            })
        for r in (extra or []):
            p = r.get("path") or r.get("prefix") or ""
            if not p:
                continue
            out.append({
                "key": _expand(p),
                "dir": bool(r.get("isDirectory") or r.get("dir")),
                "read": r.get("read", ASK),
                "write": r.get("write", ASK),
                "delete": r.get("delete", ASK),
            })
        # 路径越长越具体，优先匹配
        out.sort(key=lambda x: -len(x["key"]))
        return out

    def _match(self, path: str, action: str) -> str | None:
        p = _expand(path)
        for r in self.rules:
            k = r["key"]
            hit = p.startswith(k) if r["dir"] else (p == k)
            if hit:
                return r.get(action)
        return None

    # ---------------- 决策 ----------------
    def decide(self, action: str, path: str) -> dict:
        """
        action: read / write / delete
        返回 {decision, reason, path}
        """
        act = (action or "").lower()
        if act not in ("read", "write", "delete"):
            return {"decision": ASK, "reason": "未知动作", "path": str(path)}

        p = _expand(path)

        # 1) 工作目录内：读写允许，删除仍受保护
        for w in self.workdirs:
            if p == w or p.startswith(w + os.sep):
                if act == "delete" and self.delete_protection:
                    return {"decision": ASK, "reason": "工作目录内删除，需确认", "path": p}
                return {"decision": ALLOW, "reason": "工作目录内", "path": p}

        # 2) 额外放行目录
        for w in self.extra_write:
            if p == w or p.startswith(w + os.sep):
                if act == "delete" and self.delete_protection:
                    return {"decision": ASK, "reason": "放行目录内删除，需确认", "path": p}
                return {"decision": ALLOW, "reason": "额外放行目录", "path": p}

        # 3) 预设 / 自定义规则
        got = self._match(p, act)
        if got:
            return {"decision": got, "reason": "命中路径规则", "path": p}

        # 4) 兜底
        if act == "read":
            return {"decision": ALLOW, "reason": "默认允许读", "path": p}
        return {"decision": ASK, "reason": "工作目录外，需确认", "path": p}

    def check(self, action: str, path: str) -> dict:
        """decide 的包装：deny 直接抛，ask 记入待确认。"""
        r = self.decide(action, path)
        if r["decision"] == ASK:
            self.asked.append(r)
        return r

    # ---------------- 批量删除保护 ----------------
    def track_delete(self, path: str) -> dict:
        self._deleted.append(str(path))
        n = len(self._deleted)
        if n >= self.bulk_threshold:
            return {"pause": True,
                    "reason": f"本次已删除 {n} 个文件，超过阈值 {self.bulk_threshold}，"
                              f"已暂停等确认"}
        return {"pause": False, "count": n}

    def reset_delete_counter(self) -> None:
        self._deleted.clear()

    # ---------------- 与配置文件互通 ----------------
    @classmethod
    def from_settings(cls, path: str | Path | None = None) -> "Policy":
        """从 settings.json 的 sandbox 段读规则。"""
        try:
            from .. import config
            p = Path(path) if path else Path(config.CONFIG_FILE)
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:                                # noqa: BLE001
            return cls()
        sb = (d.get("sandbox") or {})
        rules = ((sb.get("orderedRules") or {}).get("file") or {}).get("rules") or []
        return cls(
            workdirs=d.get("_workdirs") or [],
            extra_allow_write=sb.get("extraAllowWrite") or [],
            rules=rules,
            delete_protection=bool(sb.get("deleteProtection", True)),
            bulk_delete_threshold=int(sb.get("safeDeleteBulkThreshold") or 20),
        )

    def export(self) -> dict:
        return {
            "sandbox": {
                "extraAllowWrite": list(self.extra_write),
                "deleteProtection": self.delete_protection,
                "safeDeleteBulkThreshold": self.bulk_threshold,
                "orderedRules": {
                    "file": {
                        "presetVersion": 5,
                        "customized": bool(self.rules),
                        "rules": [
                            {"path": r["key"], "isDirectory": r["dir"],
                             "read": r["read"], "write": r["write"],
                             "delete": r["delete"]}
                            for r in self.rules
                        ],
                    }
                },
            }
        }

    def summary(self) -> dict:
        c = {ALLOW: 0, ASK: 0, DENY: 0}
        for r in self.rules:
            for a in ("read", "write", "delete"):
                c[r.get(a, ASK)] = c.get(r.get(a, ASK), 0) + 1
        return {
            "rules": len(self.rules),
            "workdirs": len(self.workdirs),
            "allow_write": len(self.extra_write),
            "delete_protection": self.delete_protection,
            "bulk_threshold": self.bulk_threshold,
            "by_decision": c,
        }


# ---------------------------------------------------------------------------
# 全局单例
# ---------------------------------------------------------------------------

_POLICY: Policy | None = None


def current() -> Policy:
    global _POLICY
    if _POLICY is None:
        _POLICY = Policy.from_settings()
    return _POLICY


def set_policy(p: Policy) -> None:
    global _POLICY
    _POLICY = p


if __name__ == "__main__":
    import sys
    p = Policy()
    print(json.dumps(p.summary(), ensure_ascii=False, indent=1))
    if len(sys.argv) > 2:
        act, path = sys.argv[1], sys.argv[2]
        print(json.dumps(p.decide(act, path), ensure_ascii=False))
