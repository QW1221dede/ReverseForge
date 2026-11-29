# -*- coding: utf-8 -*-
"""
============================================================================
 rf.safety.backup · 改动前备份 / 整轮回滚
============================================================================

【为什么要有】
    工具能改文件（打补丁、重打包、删验证行），一次改错就可能把用户的
    样本毁掉。WorkBuddy 的做法是：**每轮修改前自动备份，支持整轮回滚**。

    这套东西不是可选项。没有它，任何"允许写操作"都是拿用户文件赌。

【怎么做】
    每一轮任务开始时开一个 backup session（一个目录）：
        %APP_DIR%\\backups\\<轮次ID>\\
            manifest.json       改动清单
            files\\<hash>_<原名>  原文件副本

    工具写文件前调用 snapshot(path)，第一次碰到就先存副本。
    一轮结束（或用户点回滚）时，restore(session) 把这一轮改过的文件全部还原。

【关键约束】
    · 同一个文件一轮内只备份第一次（避免反复覆盖）
    · 备份失败就**拒绝写入**——宁可不动，也不能在没有退路的情况下改
    · 回滚只还原仍存在且内容变过的文件，不误删用户自己新增的
    · 超过 200 MB 的单文件跳过备份并告警（样本往往很大）
============================================================================
"""
from __future__ import annotations

import hashlib
import json
import shutil
import time
from pathlib import Path

MAX_FILE_MB = 200
MAX_FILES = 400


def _root() -> Path:
    # 同 memory：config.APP_DIR 不存在，except 兜底把备份甩到
    # Path.home()/"ReverseForge"。统一到 DATA_ROOT。
    from .. import config
    d = config.DATA_ROOT / "backups"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _sid() -> str:
    return time.strftime("%Y%m%d-%H%M%S", time.localtime()) + "-" + \
        format(int(time.time() * 1000) % 0xffff, "04x")


def _sha(p: Path) -> str:
    h = hashlib.sha1()
    try:
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()[:16]
    except OSError:
        return ""


class Session:
    """一轮任务 = 一个备份会话。"""

    def __init__(self, sid: str | None = None, note: str = ""):
        self.id = sid or _sid()
        self.dir = _root() / self.id
        self.files_dir = self.dir / "files"
        self.manifest = self.dir / "manifest.json"
        self.entries: dict[str, dict] = {}
        self.note = note
        self.errors: list[str] = []
        try:
            self.files_dir.mkdir(parents=True, exist_ok=True)
            self._load()
        except OSError as e:
            self.errors.append(f"备份目录创建失败：{e}")

    # ---------------- 读写清单 ----------------
    def _load(self) -> None:
        if not self.manifest.is_file():
            return
        try:
            d = json.loads(self.manifest.read_text(encoding="utf-8"))
            self.entries = {k: v for k, v in (d.get("entries") or {}).items()}
        except (OSError, ValueError):
            pass

    def _save(self) -> None:
        try:
            self.manifest.write_text(json.dumps({
                "id": self.id,
                "note": self.note,
                "created": time.time(),
                "entries": self.entries,
                "errors": self.errors,
            }, ensure_ascii=False, indent=1), encoding="utf-8")
        except OSError:
            pass

    # ---------------- 备份 ----------------
    def snapshot(self, path: str | Path) -> dict:
        """
        写文件前调用。返回 {ok, backed, reason}
        ok=False 时**调用方必须放弃写入**。
        """
        p = Path(str(path))
        key = str(p.resolve()) if p.exists() else str(p)

        if key in self.entries:
            return {"ok": True, "backed": False, "reason": "本轮已备份"}

        if not p.exists():
            # 新文件：记一笔"本轮新建"，回滚时删掉
            self.entries[key] = {"kind": "new", "at": time.time()}
            self._save()
            return {"ok": True, "backed": False, "reason": "本轮新建"}

        try:
            size_mb = p.stat().st_size / 1048576
        except OSError as e:
            return {"ok": False, "backed": False, "reason": f"读不到文件：{e}"}

        if size_mb > MAX_FILE_MB:
            self.errors.append(f"{p.name} 超过 {MAX_FILE_MB}MB，未备份")
            self._save()
            return {"ok": False, "backed": False,
                    "reason": f"文件 {size_mb:.0f}MB 超过备份上限 {MAX_FILE_MB}MB"}

        if len(self.entries) >= MAX_FILES:
            return {"ok": False, "backed": False,
                    "reason": f"本轮备份文件数已达上限 {MAX_FILES}"}

        dst = self.files_dir / f"{_sha(p)}_{p.name}"
        try:
            shutil.copy2(p, dst)
        except OSError as e:
            return {"ok": False, "backed": False, "reason": f"复制失败：{e}"}

        self.entries[key] = {
            "kind": "file",
            "backup": dst.name,
            "size": p.stat().st_size,
            "at": time.time(),
        }
        self._save()
        return {"ok": True, "backed": True, "reason": "已备份"}

    # ---------------- 回滚 ----------------
    def restore(self) -> dict:
        """把这一轮改过的文件全部还原。"""
        done, skipped, failed = [], [], []
        for path, info in list(self.entries.items()):
            p = Path(path)
            if info.get("kind") == "new":
                # 本轮新建的 → 删掉（进回收站更稳，但这里先直删并记录）
                if p.exists():
                    try:
                        p.unlink()
                        done.append(str(p))
                    except OSError as e:
                        failed.append(f"{p}: {e}")
                continue

            src = self.files_dir / info.get("backup", "")
            if not src.is_file():
                skipped.append(f"{p}（备份文件丢了）")
                continue
            try:
                p.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, p)
                done.append(str(p))
            except OSError as e:
                failed.append(f"{p}: {e}")

        return {"ok": not failed, "restored": done,
                "skipped": skipped, "failed": failed}

    # ---------------- 信息 ----------------
    def stats(self) -> dict:
        files = [v for v in self.entries.values() if v.get("kind") == "file"]
        total = sum(int(v.get("size") or 0) for v in files)
        return {
            "id": self.id,
            "dir": str(self.dir),
            "count": len(files),
            "new_count": sum(1 for v in self.entries.values()
                             if v.get("kind") == "new"),
            "size_mb": round(total / 1048576, 2),
            "errors": self.errors,
        }


# ---------------------------------------------------------------------------
# 当前会话（单线程 Agent 用全局，多线程由调用方自己持有）
# ---------------------------------------------------------------------------

_CUR: Session | None = None


def current() -> Session:
    global _CUR
    if _CUR is None:
        _CUR = Session()
    return _CUR


def new_round(note: str = "") -> Session:
    global _CUR
    _CUR = Session(note=note)
    return _CUR


def rollback_last() -> dict:
    """回滚最近一个会话。"""
    dirs = sorted([d for d in _root().iterdir() if d.is_dir()],
                  key=lambda d: d.stat().st_mtime, reverse=True)
    if not dirs:
        return {"ok": False, "error": "没有可回滚的会话"}
    s = Session(sid=dirs[0].name)
    return s.restore()


def listing(limit: int = 20) -> list[dict]:
    out = []
    for d in _root().iterdir():
        if not d.is_dir():
            continue
        m = d / "manifest.json"
        if not m.is_file():
            continue
        try:
            j = json.loads(m.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        ent = j.get("entries") or {}
        out.append({
            "id": j.get("id", d.name),
            "note": j.get("note", ""),
            "created": j.get("created", 0),
            "count": sum(1 for v in ent.values() if v.get("kind") == "file"),
        })
    out.sort(key=lambda x: -x["created"])
    return out[:limit]
