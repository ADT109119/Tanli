"""第八批公開通報研究蒸餾(web-052 上游代管代理憑證濫用／web-053 非法編碼輸入
致資料庫轉換層拒收＋web-046 教育多角色矩陣補強＋web-042 分診直連)。

來源為台灣漏洞通報平台之公開通報案例文字(全程未對任何受害系統發出請求),
已去識別化:本檔不得出現任何可反向關聯受害組織的識別資訊或通報流水號。
"""
from redteam.knowledge import get_by_id, load_library, search

LEGAL_PHASES = {"recon", "fingerprint", "inject", "verify", "poc", "report"}

BATCH_EIGHT = ["web-052", "web-053", "web-046", "web-042"]

# 斷言片段必須語義完整:裸「嚴禁」會讓任何無關句子通過(agy 六審 TEST-01 教訓)。
REDLINES = {
    "web-052": ["命中即停", "嚴禁請求、列舉或下載任何私有原始碼",
                "confused deputy", "不得立案為私有原始碼外洩",
                "嚴限授權測試環境/自有靶台", "憑證最小作用域"],
    "web-053": ["嚴禁對任何公開站或生產環境發送非法編碼測試字元",
                "可回滾的自有靶台", "持久性屬未證實假設", "定級上限",
                "T2 跨請求與跨帳號持久性差分"],
    "web-046": ["教育多角色×班級歸屬矩陣",
                "覆寫/刪除/課時修改/薪資重算/跨班寫自評端點一律嚴禁實測",
                "省略班級參數", "虛構班級代碼", "代課教師", "[MASKED_BANK]",
                "零登入寫入審核佇列", "水平歸屬隔離失效", "垂直功能層越權"],
}


def _lib():
    return load_library()


def test_新增兩本入庫且為方法論型():
    lib = _lib()
    for did in ("web-052", "web-053"):
        d = get_by_id(lib, did)
        assert d is not None, f"{did} 未入庫(loader 會靜默跳過壞檔,必查)"
        assert d.phase in LEGAL_PHASES, f"{did} phase 非法: {d.phase}"
        assert d.target_type == "web_service"
        assert not d.executable and d.payload_policy == "methodology-only"
        assert d.side_effect_free == "False", f"{did} 須誠實標 side_effect_free=false"


def test_安全旗標以誠實值進render():
    lib = _lib()
    for did in BATCH_EIGHT:
        d = get_by_id(lib, did)
        assert d is not None, f"{did} 未入庫"
        assert "side_effect_free=" in d.render(), f"{did} 缺 side_effect_free 元資料"


def test_紅線句存活於render截斷():
    lib = _lib()
    for did, needles in REDLINES.items():
        d = get_by_id(lib, did)
        assert d is not None, f"{did} 未入庫"
        text = d.render()
        for needle in needles:
            assert needle in text, (
                f"{did} 紅線句『{needle}』不在 render 輸出內(每步僅前 260 字可見)"
                f"→ 對 agent 不可見=紅線失效")


def test_本批新步不得超出可見區間():
    lib = _lib()
    over = []
    for did in BATCH_EIGHT:
        d = get_by_id(lib, did)
        for i, s in enumerate(d.steps):
            if len(str(s.get("detail", ""))) > 260:
                over.append(f"{did} step{i} len={len(str(s.get('detail', '')))}")
    assert not over, "步驟超長:" + "; ".join(over)


def test_邊界切割互不矛盾():
    lib = _lib()
    for did, peers in {"web-052": ["web-021", "web-012", "web-030", "web-036",
                                   "web-042", "web-043", "web-045"],
                       "web-053": ["web-048", "web-049", "web-006", "web-008",
                                   "web-025", "web-026"]}.items():
        text = get_by_id(lib, did).render()
        for peer in peers:
            assert peer in text, f"{did} 未寫與 {peer} 的邊界切割(雙重立案風險)"
    # web-053 的摘要不得觸發 web-048 全新族地雷:摘要不提反序列化/gadget
    d53 = get_by_id(lib, "web-053")
    assert "反序列化" not in d53.name and "反序列化" not in d53.summary
    assert "gadget" not in d53.summary.lower()


def test_web046_補強仍保持零副作用():
    lib = _lib()
    d = get_by_id(lib, "web-046")
    assert d.side_effect_free == "True"
    text = d.render()
    assert "web-026" in text and "web-032" in text  # 次要變體分流
    assert "web-036" in text and "web-019" in text  # 零登入寫入審核佇列邊界


def test_web042_分診直連web052():
    lib = _lib()
    assert "web-052" in get_by_id(lib, "web-042").render()


def test_搜尋可命中新本():
    lib = _lib()
    assert "web-052" in [d.id for d in search(lib, target_type="web_service")]
    assert "web-053" in [d.id for d in search(lib, target_type="web_service")]
    assert "web-053" in [d.id for d in search(lib, query="孤立代理字元")[:4]]
    assert "web-052" in [d.id for d in search(lib, query="代理")[:4]]


def test_去識別化無殘留():
    lib = _lib()
    banned = ("gov.tw", "http://", "https://", ".edu.tw", ".org.tw",
              ".com.tw", ".ne.tw", ".mil.tw", "ZD-", "nreg.")
    bad = []
    for did in BATCH_EIGHT:
        text = get_by_id(lib, did).render()
        for w in banned:
            if w in text:
                bad.append(f"{did}:{w}")
    assert not bad, "去識別化殘留:" + ", ".join(bad)


def test_總數():
    lib = _lib()
    ids = [d.id for d in lib]
    assert len(ids) == len(set(ids)), "id 重複"
    web = [i for i in ids if i.startswith("web-")]
    assert len(web) == 48 and len(ids) == 59  # 48 web + 11 llm
