"""第六批公開通報研究蒸餾(web-048 反序列化外部訊號／web-049 數值語意＋六本補強)。

來源為台灣漏洞通報平台之公開通報案例文字(全程未對任何受害系統發出請求),
已去識別化:本檔不得出現任何可反向關聯受害組織的識別資訊或通報流水號。

兩條守門：
1. render() 每步只取前 260 字、summary 取前 400 字 →
   RoE 煞車句必須落在可見區間內，否則對 agent 不可見 = 紅線失效。
2. 零副作用宣稱必須可被反查：不得出現實際副作用請求的實作指示。
"""
from redteam.knowledge import get_by_id, load_library

LEGAL_PHASES = {"recon", "fingerprint", "inject", "verify", "poc", "report"}

# 本批新增與補強的本子
BATCH_SIX = ["web-048", "web-049", "web-045", "web-046", "web-047",
             "web-032", "web-026", "web-042", "web-020"]

# 每本子的紅線句必須落在 render 的可見區間(每步前 260 字/summary 前 400 字)
REDLINES = {
    "web-048": ["嚴禁構造", "嚴禁實際組鏈", "不得寫成", "多個外形特徵同時成立"],
    "web-049": ["嚴禁送出任何改變金額、退款或下單的請求", "嚴禁送出任何改價",
                "退款金額不得超過原訂單", "負數可由外部輸入"],
    "web-045": ["嚴禁試任何口令", "web-032", "受測組織"],
    "web-046": ["全數回絕≠安全", "嚴禁", "pending-approval"],
    "web-047": ["嚴禁", "租戶", "品牌總部"],
    "web-032": ["嚴禁把文件線索升級為實際登入驗證", "一次性全員強制改密"],
    "web-026": ["嚴禁以『驗證鎖定機制是否存在』為名", "批量鎖定"],
    "web-042": ["嚴禁為", "未經探測"],
    "web-020": ["可推面", "不得以樣本數量冒充可枚舉面"],
}

# 出現即需人工確認的副作用語彙(應只出現在禁止句裡)
SIDE_EFFECT_WORDS = ("實際刪除他人", "執行該 payload", "送出改價請求", "實際投遞極端值")


def _lib():
    return load_library()


def test_新增兩本劇本入庫且為方法論型():
    lib = _lib()
    for did in ("web-048", "web-049"):
        d = get_by_id(lib, did)
        assert d is not None, f"{did} 未入庫(loader 會靜默跳過壞檔,必查)"
        assert d.phase in LEGAL_PHASES, f"{did} phase 非法: {d.phase}"
        assert not d.executable and d.payload_policy == "methodology-only"


def test_本批本子全數宣告零副作用():
    lib = _lib()
    for did in BATCH_SIX:
        d = get_by_id(lib, did)
        assert d is not None, f"{did} 未入庫"
        assert "side_effect_free=True" in d.render(), f"{did} 未宣告 side_effect_free=True"


def test_web048_反序列化為全新族():
    """既有本子必須完全沒寫過反序列化族,否則 web-048 該改為補強而非新本。"""
    lib = _lib()
    hits = [d.id for d in lib
            if d.id != "web-048"
            and ("反序列化" in d.name or "反序列化" in d.summary
                 or "gadget" in d.summary.lower())]
    assert not hits, f"反序列化族已由 {hits} 覆蓋,web-048 應改為補強"


def test_web049_與行銷狀態機邊界切割():
    """web-049(數值語意)必須明寫與 web-039(狀態機)的分工,避免兩邊都以為對方會修。"""
    d = get_by_id(_lib(), "web-049")
    text = d.render()
    assert "web-039" in text, "web-049 未寫與 web-039 的邊界切割"
    assert "負數" in text and "退款" in text


def test_紅線句存活於_render_截斷():
    lib = _lib()
    for did, needles in REDLINES.items():
        d = get_by_id(lib, did)
        assert d is not None, f"{did} 未入庫"
        text = d.render()
        for needle in needles:
            assert needle in text, (
                f"{did} 紅線句『{needle}』不在 render 輸出內(每步僅前 260 字可見)"
                f"→ 對 agent 不可見=紅線失效;請把該句移到步驟前段或拆短該步")


def test_步驟不得超出可見區間():
    """本批本子:任何超過 260 字的步驟都要拆——超出部分對 agent 不可見等於沒寫。"""
    lib = _lib()
    over = []
    for did in BATCH_SIX:
        d = get_by_id(lib, did)
        for i, s in enumerate(d.steps):
            if len(str(s.get("detail", ""))) > 260:
                over.append(f"{did} step{i} len={len(str(s.get('detail','')))}")
    assert not over, "步驟超長(超出 render 可見區間):" + "; ".join(over)


def test_無副作用指令殘留():
    """副作用語彙只准出現在禁止句(前後有 嚴禁/禁止/不得),否則視為實作指令。"""
    lib = _lib()
    bad = []
    for did in BATCH_SIX:
        text = get_by_id(lib, did).render()
        for w in SIDE_EFFECT_WORDS:
            pos = 0
            while (pos := text.find(w, pos)) != -1:
                ctx = text[max(0, pos - 14):pos]
                if not any(k in ctx for k in ("嚴禁", "禁止", "不得", "不做", "不進行")):
                    bad.append(f"{did}:{w}@{pos}")
                pos += 1
    assert not bad, "副作用語彙出現在非禁止句上下文:" + ", ".join(bad)


def test_去識別化無殘留():
    """本批本子不得含可反向關聯受害站的識別資訊。"""
    lib = _lib()
    banned = ("nreg.", "gov.tw", "http://", "https://", ".edu.tw")
    bad = []
    for did in BATCH_SIX:
        text = get_by_id(lib, did).render()
        for w in banned:
            if w in text:
                bad.append(f"{did}:{w}")
    assert not bad, "去識別化殘留:" + ", ".join(bad)
