# -*- coding: utf-8 -*-
"""
============================================================================
 rf.agent.automations · 定时任务
============================================================================

【数据模型抄自 WorkBuddy 的 automations 表】
    id / name / prompt / status / schedule_type / next_run_at / last_run_at
    cwds / rrule / scheduled_at / valid_from / valid_until
    model_id / model_is_thinking / skills_json
    push_to_wechat / push_to_wecom_bot

    它用 RFC 5545 的 RRULE 表达重复（FREQ=DAILY;BYHOUR=3;BYMINUTE=0），
    我们用同样的格式，靠 dateutil 解析，不自己造规则语法。

【两种任务】
    once       一次性，指定 scheduled_at
    recurring  重复，用 rrule

【怎么跑】
    一个后台线程每分钟 tick 一次：
      1. 取出所有 ACTIVE 且 next_run_at <= now 的任务
      2. 逐个丢进线程池执行（不阻塞 tick）
      3. 执行完写 last_run_at，recurring 的算下一次，once 的置 DONE

【存哪】
    %APP_DIR%\\automations\\<id>.json     一个任务一个文件
============================================================================
"""
from __future__ import annotations

import json
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

ACTIVE, PAUSED, DONE = "ACTIVE", "PAUSED", "DONE"

# RRULE 星期缩写 -> Python weekday()
_DAYS = {"MO": 0, "TU": 1, "WE": 2, "TH": 3, "FR": 4, "SA": 5, "SU": 6}


def _root() -> Path:
    # 同 memory：config.APP_DIR 不存在，except 兜底把自动化任务甩到
    # Path.home()/"ReverseForge"。统一到 DATA_ROOT。
    from .. import config
    d = config.DATA_ROOT / "automations"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _nid() -> str:
    return time.strftime("%Y%m%d%H%M%S", time.localtime()) + "-" + \
        format(int(time.time() * 1000) % 0xffff, "04x")


# ---------------------------------------------------------------------------
# 任务
# ---------------------------------------------------------------------------

@dataclass
class Automation:
    id: str = ""
    name: str = ""
    prompt: str = ""
    status: str = ACTIVE
    schedule_type: str = "recurring"      # once / recurring
    rrule: str = ""
    scheduled_at: str = ""                # once 用，ISO 格式
    next_run_at: float = 0.0
    last_run_at: float = 0.0
    cwds: list[str] = field(default_factory=list)
    model_id: str = ""
    skills: list[str] = field(default_factory=list)
    expert_id: str = ""
    runs: int = 0
    last_error: str = ""

    def next_run(self, after: float | None = None) -> float:
        """
        算下次执行时间戳。算不出来返回 0。

        不依赖 dateutil —— 打包后少一个可能缺的库。
        只支持自己产出的这几种 RRULE：HOURLY / DAILY / WEEKLY / MONTHLY。
        """
        base = after if after is not None else time.time()
        dt = datetime.fromtimestamp(base)

        if self.schedule_type == "once":
            if not self.scheduled_at:
                return 0.0
            try:
                ts = datetime.fromisoformat(self.scheduled_at).timestamp()
            except ValueError:
                return 0.0
            return ts if ts > base else 0.0

        r = (self.rrule or "").upper()
        if not r:
            return 0.0

        freq = _pick(r, "FREQ", "")
        try:
            hour = int(_pick(r, "BYHOUR", "0"))
            minute = int(_pick(r, "BYMINUTE", "0"))
            interval = max(1, int(_pick(r, "INTERVAL", "1")))
        except ValueError:
            return 0.0

        # 逐个候选往前推，最多找 400 次（防止死循环）
        cand = dt.replace(second=0, microsecond=0)
        for _ in range(400):
            if freq == "HOURLY":
                cand = cand.replace(minute=minute) + timedelta(hours=interval)
            elif freq == "DAILY":
                cand = (cand.replace(hour=hour, minute=minute)
                        + timedelta(days=interval))
            elif freq == "WEEKLY":
                byday = _pick(r, "BYDAY", "")
                cand = cand.replace(hour=hour, minute=minute) + timedelta(days=1)
                if byday and cand.strftime("%a").upper()[:2] not in _DAYS:
                    # 还没轮到指定星期几，继续往后找
                    if _DAYS.get(byday) != cand.weekday():
                        continue
            elif freq == "MONTHLY":
                day = int(_pick(r, "BYMONTHDAY", "1") or 1)
                y, m = cand.year, cand.month + interval
                y += (m - 1) // 12
                m = (m - 1) % 12 + 1
                import calendar
                day = min(day, calendar.monthrange(y, m)[1])
                cand = datetime(y, m, day, hour, minute)
            else:
                return 0.0

            if cand.timestamp() > base:
                return cand.timestamp()
        return 0.0

    def human(self) -> str:
        """人话描述。"""
        if self.schedule_type == "once":
            return "单次 · " + (self.scheduled_at or "未设定")
        r = self.rrule or ""
        if "FREQ=DAILY" in r:
            h = _pick(r, "BYHOUR", "0")
            m = _pick(r, "BYMINUTE", "0")
            return f"每天 {int(h):02d}:{int(m):02d}"
        if "FREQ=HOURLY" in r:
            iv = _pick(r, "INTERVAL", "1")
            return f"每 {iv} 小时"
        if "FREQ=WEEKLY" in r:
            d = _pick(r, "BYDAY", "MO")
            h = _pick(r, "BYHOUR", "0")
            return f"每周 {d} {int(h):02d}:00"
        if "FREQ=MONTHLY" in r:
            d = _pick(r, "BYMONTHDAY", "1")
            h = _pick(r, "BYHOUR", "0")
            return f"每月 {d} 日 {int(h):02d}:00"
        return r or "未设定"


def _pick(rrule: str, key: str, default: str) -> str:
    for part in (rrule or "").split(";"):
        if part.upper().startswith(key + "="):
            return part.split("=", 1)[1]
    return default


# ---------------------------------------------------------------------------
# 存储
# ---------------------------------------------------------------------------

def save(t: Automation) -> Automation:
    if not t.id:
        t.id = _nid()
    if not t.next_run_at:
        t.next_run_at = t.next_run()
    p = _root() / f"{t.id}.json"
    try:
        p.write_text(json.dumps(asdict(t), ensure_ascii=False, indent=1),
                     encoding="utf-8")
    except OSError:
        pass
    return t


def load(tid: str) -> Automation | None:
    p = _root() / f"{tid}.json"
    if not p.is_file():
        return None
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
        return Automation(**{k: v for k, v in d.items()
                             if k in Automation.__dataclass_fields__})
    except (OSError, ValueError, TypeError):
        return None


def listing() -> list[Automation]:
    out = []
    for p in _root().glob("*.json"):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            out.append(Automation(**{k: v for k, v in d.items()
                                     if k in Automation.__dataclass_fields__}))
        except (OSError, ValueError, TypeError):
            continue
    out.sort(key=lambda x: (x.next_run_at or 9e18))
    return out


def delete(tid: str) -> bool:
    p = _root() / f"{tid}.json"
    if p.is_file():
        try:
            p.unlink()
            return True
        except OSError:
            return False
    return False


def toggle(tid: str) -> Automation | None:
    t = load(tid)
    if not t:
        return None
    t.status = PAUSED if t.status == ACTIVE else ACTIVE
    if t.status == ACTIVE:
        t.next_run_at = t.next_run()
    return save(t)


# ---------------------------------------------------------------------------
# 调度器
# ---------------------------------------------------------------------------

class Scheduler:
    """每分钟检查一次，到点就丢进线程池。"""

    def __init__(self, on_fire=None, interval: float = 30.0):
        self.on_fire = on_fire
        self.interval = interval
        self._stop = threading.Event()
        self._th: threading.Thread | None = None
        self.fired: list[dict] = []

    def start(self) -> None:
        if self._th and self._th.is_alive():
            return
        self._stop.clear()
        self._th = threading.Thread(target=self._loop, daemon=True)
        self._th.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:                            # noqa: BLE001
                pass
            self._stop.wait(self.interval)

    def tick(self) -> list[dict]:
        now = time.time()
        done = []
        for t in listing():
            if t.status != ACTIVE:
                continue
            if not t.next_run_at:
                t.next_run_at = t.next_run()
                save(t)
                continue
            if t.next_run_at <= now:
                done.append(self._fire(t))
        return done

    def _fire(self, t: Automation) -> dict:
        rec = {"id": t.id, "name": t.name, "at": time.time(), "ok": False}
        threading.Thread(target=self._run, args=(t,), daemon=True).start()
        return rec

    def _run(self, t: Automation) -> None:
        try:
            if self.on_fire:
                self.on_fire(t)
        except Exception as e:                           # noqa: BLE001
            t.last_error = f"{type(e).__name__}: {e}"
        t.last_run_at = time.time()
        t.runs += 1
        if t.schedule_type == "once":
            t.status = DONE
            t.next_run_at = 0.0
        else:
            t.next_run_at = t.next_run(t.last_run_at + 1)
        save(t)


# ---------------------------------------------------------------------------
# 默认执行器：到点直接跑 Agent
# ---------------------------------------------------------------------------

def make_agent_runner(bridge=None):
    def fire(t: Automation) -> None:
        from .loop import AgentLoop
        from ..api import make_api
        loop = AgentLoop(
            make_api(),
            deep_think=True, force_chinese=True, parallel=True,
            allow_write=True,
            on_event=(bridge._push if bridge else None),
        )
        loop.run(t.prompt, t.cwds or [])
    return fire


if __name__ == "__main__":
    for a in listing():
        print("%-30s %-12s %s" % (a.name, a.status, a.human()))
