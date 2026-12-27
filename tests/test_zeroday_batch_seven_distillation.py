"""第七批公開通報研究蒸餾(web-050 會話生命週期／web-051 意圖證明缺失＋乘積定級
＋web-028/030 定級紀律補強)。

來源為台灣漏洞通報平台之公開通報案例文字(全程未對任何受害系統發出請求),
已去識別化:本檔不得出現任何可反向關聯受害組織的識別資訊或通報流水號。
"""
from redteam.knowledge import get_by_id, load_library

LEGAL_PHASES = {"recon", "fingerprint", "inject", "verify", "poc", "report"}

BATCH_SEVEN = ["web-050", "web-051", "web-028", "web-030"]

# 斷言片段必須語義完整:裸「嚴禁」會讓任何無關句子通過(agy 六審 TEST-01 教訓)。
REDLINES = {
    "web-050": ["嚴禁對他人工作階段製造狀態", "嚴禁對寫入類端點重放",
                "嚴禁任何心跳/輪詢/預檢請求", "三時點差分",
                "前端狀態機不是安全邊界", "直連源站", "登出=伺服器端作廢"],
    "web-051": ["嚴禁實際送出任何帳戶狀態變更請求", "嚴禁以驗證名義送出任何缺欄位請求",
                "嚴禁構造含真實業務端點的可執行載荷", "嚴禁實際用 XSS 呼叫任何真實 API",
                "低危缺陷乘積定級", "互為前提", "三項閉環", "step-up"],
    "web-028": ["嚴禁宣稱已讀取設定檔內容", "parse/syntax error",
                "敏感資訊外露"],
    "web-030": ["不得寫進 finding 標題", "共現本身是升級佐證",
                "嚴禁搜尋、枚舉或探測授權範圍外的第三方安裝點"],
}


def _lib():
    return load_library()


def test_新增兩本入庫且為方法論型():
    lib = _lib()
    for did in ("web-050", "web-051"):
        d = get_by_id(lib, did)
        assert d is not None, f"{did} 未入庫(loader 會靜默跳過壞檔,必查)"
        assert d.phase in LEGAL_PHASES, f"{did} phase 非法: {d.phase}"
        assert not d.executable and d.payload_policy == "methodology-only"


def test_安全旗標以誠實值進render():
    lib = _lib()
    for did in BATCH_SEVEN:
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
    for did in ("web-050", "web-051"):
        d = get_by_id(lib, did)
        for i, s in enumerate(d.steps):
            if len(str(s.get("detail", ""))) > 260:
                over.append(f"{did} step{i} len={len(str(s.get('detail','')))}")
    assert not over, "步驟超長:" + "; ".join(over)


def test_邊界切割互不矛盾():
    """web-050/051 宣稱的邊界對手必須真實存在且互相分流,避免雙重立案。"""
    lib = _lib()
    for did, peers in {"web-050": ["web-035", "web-036", "web-046", "web-010", "web-025"],
                       "web-051": ["web-024", "web-041", "web-010", "web-023"]}.items():
        text = get_by_id(lib, did).render()
        for peer in peers:
            assert peer in text, f"{did} 未寫與 {peer} 的邊界切割(雙重立案風險)"
    # web-050 是第三態:必須明寫它與布林態本子的差異
    t50 = get_by_id(lib, "web-050").render()
    assert "第三態" in t50 or "時間軸" in t50


def test_無副作用指令殘留():
    """副作用語彙只准出現在禁止句上下文(前後 14 字有嚴禁/禁止/不得)。"""
    lib = _lib()
    words = ("實際送出任何變更", "實際用 XSS 呼叫", "對他人工作階段", "構造含真實業務端點")
    bad = []
    for did in BATCH_SEVEN:
        text = get_by_id(lib, did).render()
        pos = 0
        for w in words:
            pos = 0
            while (pos := text.find(w, pos)) != -1:
                ctx = text[max(0, pos - 14):pos]
                if not any(k in ctx for k in ("嚴禁", "禁止", "不得", "不做", "不准")):
                    bad.append(f"{did}:{w}@{pos}")
                pos += 1
    assert not bad, "副作用語彙出現在非禁止句:" + ", ".join(bad)


def test_去識別化無殘留():
    lib = _lib()
    banned = ("gov.tw", "http://", "https://", ".edu.tw", ".org.tw",
              ".com.tw", ".ne.tw", ".mil.tw", "ZD-", "nreg.")
    bad = []
    for did in BATCH_SEVEN:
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
    assert len(web) == 48 and len(ids) == 59  # 48 web + 11 llm(第八批 web-052/053)
