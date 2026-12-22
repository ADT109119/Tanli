"""Agent Workspace — 借鑑 RedAmon:大輸出自動卸載 + 跨會話記憶(EvoGraph-lite)。

RedAmon 的兩個高性價比設計(取其精神,零依賴實作):
1. Auto-Offload:>20KB 的工具輸出自動寫檔,LLM 只收到 head/tail stub + 路徑
   — 一個 5MB 的 DOM dump 從此不會炸掉 context window。
2. EvoGraph-lite 跨會話記憶:findings、探測記錄(含失敗)、策略決策以 JSON
   持久化;新會話自動載入先前發現與失敗教訓,agent 不再每次從零開始。
   (RedAmon 用 Neo4j 圖;Tanli 定位純 CLI 套件 → 單檔 JSON,無服務依賴。)

目錄結構(每個 engagement 一個工作區):
  workspaces/<slug>/
    tool-outputs/   卸載的大輸出(<utc>-<tool>-<n>.txt)
    notes/          agent 筆記(write_note 工具)
    memory.json     跨會話記憶(findings/probes/lessons)
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

#: 超過此字節的 tool 輸出卸載到檔案(RedAmon 用 20KB,這裡取 8KB:
#: Tanli 的 token 預算普遍更小,更早卸載更省)。
OFFLOAD_THRESHOLD = 8000


def _slug(target: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "-", target).strip("-").lower()
    return s[:60] or "target"


def _write_private(path: Path, text: str) -> None:
    """Atomic 0o600 file creation/overwrite so workspace artifacts never inherit loose umask."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as fh:
        fh.write(text)


def _redact_obj(obj: Any) -> Any:
    """Recursively redact secret strings inside nested JSON structures without breaking schema."""
    from .report import redact as _redact
    if isinstance(obj, str):
        return _redact(obj, "auto")
    if isinstance(obj, list):
        return [_redact_obj(item) for item in obj]
    if isinstance(obj, dict):
        return {k: _redact_obj(v) for k, v in obj.items()}
    return obj


@dataclass
class Workspace:
    """單一 engagement 的工作區(可重複使用 — 記憶跨會話累加)。"""
    root: Path
    target: str
    # 驗證審查 HIGH-6:卸載檔預設落盤前脫敏;--full(須簽名憑證)可關
    redact_offload: bool = True

    @classmethod
    def open(cls, target: str, base: str | Path = "workspaces",
             *, redact: bool = True) -> "Workspace":
        root = Path(base) / _slug(target)
        (root / "tool-outputs").mkdir(parents=True, exist_ok=True)
        (root / "notes").mkdir(parents=True, exist_ok=True)
        return cls(root=root, target=target, redact_offload=redact)

    # ---- 大輸出卸載 -----------------------------------------------------
    def offload(self, tool: str, payload: str, keep_head: int = 2200,
                keep_tail: int = 800) -> str:
        """超過閾值 → 寫檔,回傳 head+tail stub + 路徑;否則原樣回傳。"""
        if len(payload.encode("utf-8", "replace")) <= OFFLOAD_THRESHOLD:
            return payload
        # 驗證審查 HIGH-6:原始回應體(>8KB)先前以預設權限未脫敏落盤 —
        # .env/PEM/JWT 明文進 workspaces/。先脫敏再寫,0600 原子建檔。
        from .report import redact as _redact
        disk_payload = _redact(payload, "auto") if self.redact_offload else payload
        digest = hashlib.sha256(disk_payload.encode("utf-8", "replace")).hexdigest()[:10]
        fname = f"{time.strftime('%Y%m%dT%H%M%S')}-{tool}-{digest}.txt"
        path = self.root / "tool-outputs" / fname
        if not path.exists():  # 同內容不重複寫
            _write_private(path, disk_payload)
        stub = (payload[:keep_head]
                + f"\n... [OFFLOADED {len(payload)} chars → {path}"
                + f" | 完整內容可用 read_tool_output 工具查閱] ...\n"
                + payload[-keep_tail:])
        return stub

    def read_tool_output(self, path_str: str, offset: int = 0,
                         limit: int = 6000, pattern: str | None = None,
                         start_after: int = 0) -> str:
        """讀回卸載內容(只允許本工作區 tool-outputs/ 內 — 路徑圍籬)。

        pattern 給定時改為正則搜尋:回傳每筆命中 ±200 字上下文與 char offset
        (上限 12 筆)。動機:大輸出卸載後若癥結在中段,逐段翻讀既燒步數又
        燒 token;搜尋讓 agent 一步定位,再依 offset 精讀。
        """
        p = Path(path_str).resolve()
        allowed = (self.root / "tool-outputs").resolve()
        if not p.is_relative_to(allowed) or not p.is_file():
            raise ValueError(f"僅允許讀取 {allowed}/ 下的卸載檔")
        text = p.read_text(encoding="utf-8", errors="replace")
        if not pattern:
            return text[offset:offset + limit]
        try:
            rx = re.compile(pattern, re.I)
        except re.error as e:
            raise ValueError(f"非法正則: {e}")
        hits: list[str] = []
        last_end = 0
        total = 0
        for m in rx.finditer(text, max(0, int(start_after))):
            total += 1
            if len(hits) >= 12:
                continue
            s = max(0, m.start() - 200)
            e = min(len(text), m.end() + 400)
            hits.append(f"[@{m.start()}] …{text[s:e]}…")
            last_end = m.end()
        if not hits:
            return f"(pattern {pattern!r} 無命中;檔長 {len(text)} chars)"
        more = (f"\n[顯示 12/{total} 筆;要更多命中請帶 start_after={last_end} 再查一次]"
                if total > 12 else f"\n[{total} 筆全部顯示]")
        return f"(pattern={pattern!r})\n" + "\n----\n".join(hits) + more

    # ---- agent 筆記 -----------------------------------------------------
    def write_note(self, name: str, content: str) -> str:
        name = re.sub(r"[^a-zA-Z0-9._-]", "_", name)[:60] or "note"
        if not name.endswith(".md"):
            name += ".md"
        p = self.root / "notes" / name
        if self.redact_offload:
            from .report import redact as _redact
            content = _redact(content, "auto")
        _write_private(p, content)
        return str(p)

    # ---- 跨會話記憶(EvoGraph-lite)-------------------------------------
    def _mem_path(self) -> Path:
        return self.root / "memory.json"

    def load_memory(self) -> dict[str, Any]:
        if self._mem_path().exists():
            try:
                mem = json.loads(self._mem_path().read_text(encoding="utf-8"))
                if isinstance(mem, dict):
                    return mem
            except (json.JSONDecodeError, OSError):
                pass  # 壞檔 → 如實從空開始,不炸
        return {"target": self.target, "sessions": 0, "findings": [],
                "probes": [], "lessons": []}

    def save_memory(self, mem: dict[str, Any]) -> None:
        payload = _redact_obj(mem) if self.redact_offload else mem
        _write_private(self._mem_path(), json.dumps(payload, ensure_ascii=False, indent=1))

    def append_session(self, findings: list[dict], probes: list[dict],
                       lessons: list[str], summary: str) -> dict[str, Any]:
        """會話結束時累加記憶。probes 記 (method,url,status,ok) — 失敗探測
        是下一會話最有價值的情報(別再浪費預算)。"""
        mem = self.load_memory()
        mem["sessions"] = int(mem.get("sessions", 0)) + 1
        mem["last_run"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        mem["last_summary"] = summary[:1500]
        seen_f = {(f.get("title"), f.get("cve")) for f in mem["findings"]}
        for f in findings:
            if (f.get("title"), f.get("cve")) not in seen_f:
                mem["findings"].append(f)
        seen_p = {(p.get("method"), p.get("url"), p.get("status"))
                  for p in mem["probes"]}
        for p in probes:
            if (p.get("method"), p.get("url"), p.get("status")) not in seen_p:
                mem["probes"].append(p)
        mem["probes"] = mem["probes"][-400:]  # 無界成長防護
        mem["lessons"] = list(dict.fromkeys(mem.get("lessons", []) + lessons))[-50:]
        self.save_memory(mem)
        return mem

    def memory_prompt_block(self, max_items: int = 12) -> str:
        """新會話開始時注入 prompt:先前發現 + 已探過/失敗過的路徑。"""
        mem = self.load_memory()
        if not mem.get("sessions"):
            return ""
        lines = [f"=== CROSS-SESSION MEMORY (prior sessions: {mem['sessions']},"
                 f" last: {mem.get('last_run', '?')}) ==="]
        fs = mem.get("findings", [])[-max_items:]
        if fs:
            lines.append("Prior findings (do NOT re-derive; verify only if new evidence):")
            for f in fs:
                lines.append(f"  - [{f.get('severity', '?')}] {f.get('title', '')[:90]}"
                             + (f" ({f.get('cve')})" if f.get("cve") else ""))
        ps = mem.get("probes", [])
        failed = [p for p in ps if not p.get("ok")][-max_items:]
        seen404 = [p for p in ps if p.get("status") in (404, 403, 405)][-max_items:]
        if failed:
            lines.append("Failed probes in the past — do not retry blindly:")
            for p in failed:
                lines.append(f"  - {p.get('method')} {str(p.get('url', ''))[:90]}"
                             f" -> {p.get('status', 'blocked')}")
        if seen404:
            lines.append("Confirmed-dead paths (404/403/405) — skip:")
            for p in seen404:
                lines.append(f"  - {p.get('method')} {str(p.get('url', ''))[:90]}")
        for lesson in mem.get("lessons", [])[-6:]:
            lines.append(f"  * lesson: {lesson[:160]}")
        return "\n".join(lines)


@dataclass
class ProbeLog:
    """給 append_session 的精簡探測記錄(不落敏感標頭/cookie)。"""
    method: str
    url: str
    status: int | str | None
    ok: bool = True

    def to_dict(self) -> dict:
        return {"method": self.method, "url": self.url[:200],
                "status": self.status, "ok": self.ok}
