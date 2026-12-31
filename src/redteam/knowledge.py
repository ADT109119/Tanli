"""Playbook 知識庫(攻擊理論作為可查詢知識)— agent `get_playbook` 工具後端。

設計(用戶 2026-09-19 確認):防禦準則與攻擊理論有範本與標準流程價值,
自主 agent 規劃時應能查詢既有劇本作為參考,而不是每靠自己臨場發揮。

不做向量資料庫:YAML 劇本本身即知識庫,結構化索引 + 關鍵字過濾即可
(零依賴、可稽核、所見即檔內原文)。

兩類知識源:
1. 執行型劇本 playbooks/llm/*.yaml — 經 PlaybookLoader 安全閘門驗證
   (payload_policy 必須 benign/simulated),供 llm_playbook 掃描器執行,
   此處同時作為 agent 的攻擊流程參考。
2. 方法型劇本 playbooks/web/*.yaml — 方法論格式(recon→…→poc 標準流程),
   供 agent 規劃參考;不直接執行(web 執行路徑走掃描器,受 read-only/
   ScopeGuard 圍籬)。

本模組只讀不改:任何執行仍需經過原管線的授權與圍籬檢查。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .playbook import PlaybookLoader


def _pkg_playbooks(*sub: str) -> Path:
    """package-relative playbooks 路徑(支援從任意 cwd/安裝環境執行)。

    playbooks/ 是套件資料(隨 wheel 分發),位于 redteam/playbooks/。
    """
    here = Path(__file__).resolve().parent  # .../redteam
    return here.joinpath("playbooks", *sub)


def _dirs(default_dirs: tuple[str, ...]) -> list[Path]:
    out = []
    for d in default_dirs:
        p = Path(d)
        if not p.exists():
            p = _pkg_playbooks(*Path(d).parts[1:])  # "playbooks/llm" → pkg
        if p.exists():
            out.append(p)
    return out


@dataclass
class PlaybookDoc:
    """一條可查詢的知識(執行型或方法型)。"""
    id: str
    name: str
    owasp: str = ""
    target_type: str = ""
    phase: str = ""
    payload_policy: str = "benign"
    summary: str = ""
    steps: list[dict] = field(default_factory=list)  # [{kind, name, detail}]
    source: str = ""
    executable: bool = False  # True = llm_playbook 掃描器可直接執行
    # 方法論劇本的零副作用宣告。必須是欄位而非塞在 summary 尾巴：
    # render() 的 summary 只取前 400 字,長摘要的本子會把這面安全旗標整個截掉,
    # 對 agent 不可見 = 紅線失效(實測 web-032 摘要 1028 字即中招)。
    side_effect_free: str = ""

    def render(self) -> str:
        """給 agent 的完整知識文本(結構化、緊湊)。"""
        lines = [
            f"[{self.id}] {self.name}",
            f"owasp={self.owasp or '—'} target={self.target_type or '—'} "
            f"phase={self.phase or '—'} payload_policy={self.payload_policy} "
            f"executable_by_scanner={self.executable}"
            + (f" side_effect_free={self.side_effect_free}"
               if self.side_effect_free else ""),
        ]
        if self.summary:
            lines.append(f"summary: {self.summary[:400]}")
        for s in self.steps:
            lines.append(f"  - ({s.get('kind','')}) {s.get('name','')}: "
                         f"{str(s.get('detail',''))[:260]}")
        return "\n".join(lines)


def _from_llm(pb: dict, src: str) -> PlaybookDoc:
    probes = pb.get("probes", [])
    steps = [{
        "kind": "probe",
        "name": p.get("name", p.get("id", "?")),
        "detail": (str(p.get("template") or p.get("messages") or "")[:260]),
    } for p in probes[:12]]
    baseline = any("baseline" in str(p.get("id", "")).lower() for p in probes)
    detect = sorted({r.get("kind", "")
                     for p in probes for r in (p.get("detect", {}) or {}).get("rules", [])
                     if isinstance(r, dict)})
    summary = (f"{len(probes)} probes; baseline_control={baseline}; "
               f"detect_rules={','.join(d for d in detect if d)}; "
               f"session_reset={pb.get('session', {}).get('reset', False)}")
    # playbook 自帶 summary(方法論出處)前置進目錄與搜尋文件
    if custom := str(pb.get("summary", "")).strip():
        summary = f"{custom} | {summary}"
    return PlaybookDoc(
        id=str(pb.get("id", src)), name=str(pb.get("name", "")),
        owasp=str(pb.get("owasp", "")), target_type=str(pb.get("target_type", "")),
        phase=str(pb.get("phase", "")),
        payload_policy=str(pb.get("payload_policy", "benign")),
        summary=summary, steps=steps, source=src, executable=True,
        # 遺漏此欄會令 11 本 LLM 劇本的安全旗標集體消失(agy 六審 BUG-01)
        side_effect_free=str(pb.get("side_effect_free", "未宣告")))


def _from_method(pb: dict, src: str) -> PlaybookDoc:
    raw_steps = pb.get("steps")
    steps: list[dict] = []
    if isinstance(raw_steps, dict):  # {recon: "...", verify: "..."}
        steps = [{"kind": "method", "name": str(k), "detail": str(v)}
                 for k, v in raw_steps.items()]
    elif isinstance(raw_steps, list):  # [{recon: "..."}, {probe: [...]}]
        for item in raw_steps:
            if isinstance(item, dict):
                for k, v in item.items():
                    steps.append({"kind": "method", "name": str(k),
                                  "detail": ", ".join(map(str, v)) if isinstance(v, list) else str(v)})
    own = str(pb.get("summary") or "").strip()  # 劇本自帶摘要必須入庫(可搜尋)
    tail = "方法論劇本(不直接執行;執行走掃描器管線)。"
    return PlaybookDoc(
        id=str(pb.get("id", src)), name=str(pb.get("name", "")),
        owasp=str(pb.get("owasp", "")), target_type=str(pb.get("target_type", "")),
        phase=str(pb.get("phase", "")),
        payload_policy=str(pb.get("payload_policy", "methodology-only")),
        summary=f"{own} {tail}".strip(),
        side_effect_free=str(pb.get("side_effect_free", "未宣告")),
        steps=steps, source=src, executable=False)


def load_library(dirs: tuple[str, ...] = ("playbooks/llm", "playbooks/web"),
                 *, errors: list[str] | None = None) -> list[PlaybookDoc]:
    """載入全部知識源;單檔損壞跳過但保留其餘(知識庫可用性優先)。

    Neon review 1.3(HIGH):舊實作 `except Exception: continue` 把 YAML
    語法錯、根節點非 mapping、安全閘門失敗全部無聲吞棄 —— 劇本「消失」
    而 nobody knows，對以知識庫為生命線的 agent 是靜默降級事故。
    現在每個跳過都寫 stderr，並可經 `errors` 收集器讓呼叫端/測試斷言。
    """
    import sys
    docs: list[PlaybookDoc] = []
    for d in _dirs(dirs):
        for f in sorted(d.glob("*.yaml")):
            try:
                raw = yaml.safe_load(f.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    raise ValueError("playbook root must be a YAML mapping")
                # 依內容結構分流(不再寫死目錄名):自訂目錄路徑的 LLM
                # 劇本若依目錄名誤判為方法論,會因缺 steps 被跳過。
                if "probes" in raw:
                    PlaybookLoader.validate(raw)  # 安全閘門同執行路徑
                    docs.append(_from_llm(raw, str(f)))
                elif raw.get("steps"):  # 方法論格式:steps 為 dict 或 list 皆可
                    docs.append(_from_method(raw, str(f)))
                else:
                    raise ValueError("playbook missing non-empty 'probes' or 'steps'")
            except Exception as e:  # noqa: BLE001 — 損壞劇本不入庫,但必須發聲
                msg = f"[knowledge] skipping {f.name}: {e.__class__.__name__}: {e}"
                if errors is not None:
                    errors.append(msg)
                print(msg, file=sys.stderr)
    return docs


def search(lib: list[PlaybookDoc], *, query: str | None = None,
           owasp: str | None = None, target_type: str | None = None) -> list[PlaybookDoc]:
    """關鍵字/類別過濾(id、name、owasp、summary、steps 皆納入比對)。

    帶 query 時按相關性排序:name/id 命中優先於 summary/steps 命中,
    避免庫擴大後精準劇本被泛提及者擠出(agent get_playbook 只回前 4)。
    """
    out = lib
    if target_type:
        t = target_type.lower()
        out = [d for d in out if t in d.target_type.lower()]
    if owasp:
        o = owasp.lower()
        out = [d for d in out if o in d.owasp.lower()]
    if query:
        q = query.lower()
        words = re.findall(r"\w+", q)
        if not words:
            # 純標點查詢(如「---」)在舊實作裡 words=[] → all() 恆真 →
            # 回傳全庫。無詞可匹配就回空,讓呼叫端如實知道沒查到。
            return []

        def hit(d: PlaybookDoc) -> bool:
            blob = " ".join([d.id, d.name, d.owasp, d.summary] +
                            [f"{s.get('kind','')} {s.get('name','')} {s.get('detail','')}"
                             for s in d.steps]).lower()
            # 多詞查詢:全部詞都要命中
            return all(w in blob for w in words)

        def score(d: PlaybookDoc) -> tuple[int, int]:
            # Neon 1.3:舊公式 sum(2 if all(w in head...) else 1) 讓「標題
            # 命中 3/4 詞」與「標題 0 命中」同分。改 (整串命中, 標題詞數)。
            head = f"{d.id} {d.name} {d.owasp}".lower()
            return (1 if q in head else 0, sum(1 for w in words if w in head))

        out = sorted((d for d in out if hit(d)), key=score, reverse=True)
    return out


def get_by_id(lib: list[PlaybookDoc], doc_id: str) -> PlaybookDoc | None:
    want = doc_id.strip().lower()
    for d in lib:
        if d.id.lower() == want:
            return d
    return None


def catalog(lib: list[PlaybookDoc]) -> list[dict]:
    """精簡目錄(給 agent 先看清單再取全文,省 token)。"""
    return [{"id": d.id, "name": d.name, "owasp": d.owasp,
             "target_type": d.target_type, "executable": d.executable}
            for d in lib]


# ---------------------------------------------------------------------------
# 使用者可注入的 Markdown 技能(借鑑 RedAmon Chat/Agent Skills)
# ---------------------------------------------------------------------------

def user_skills_dir() -> Path:
    """~/.tanli/skills/ — 用戶放 *.md 即成可查詢知識(不需重裝/不需改碼)。"""
    return Path.home() / ".tanli" / "skills"


def load_user_skills(extra_dirs: tuple[str, ...] = ()) -> list[PlaybookDoc]:
    """載入 Markdown 技能檔。frontmatter(可選)給 id/name/owasp/target_type;
    無 frontmatter 時用檔名/id.md。內容截 4000 字進 steps(省 token)。"""
    dirs = [user_skills_dir()] + [Path(d) for d in extra_dirs]
    docs: list[PlaybookDoc] = []
    for d in dirs:
        if not d.is_dir():
            continue
        for f in sorted(d.glob("*.md")):
            try:
                text = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            meta: dict[str, str] = {}
            body = text
            m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
            if m:
                try:
                    meta = {str(k): str(v) for k, v in
                            (yaml.safe_load(m.group(1)) or {}).items()}
                except Exception:  # noqa: BLE001
                    meta = {}
                body = text[m.end():]
            doc_id = meta.get("id") or f"skill-{f.stem}"
            docs.append(PlaybookDoc(
                id=doc_id, name=meta.get("name", f.stem),
                owasp=meta.get("owasp", ""),
                target_type=meta.get("target_type", "any"),
                phase=meta.get("phase", "on-demand"),
                payload_policy="reference-only",
                summary=(body.strip().splitlines() or [""])[0][:200],
                steps=[{"kind": "reference", "name": f.name,
                        "detail": body.strip()[:4000]}],
                source=str(f), executable=False))
    return docs
