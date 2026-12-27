"""side_effect_free 誠實性回歸(Neon M-2):步驟含真實狀態變更/外發通知/
觸發伺服器例外者,一律標 false——標 true 是對 agent 的 RoE 欺騙。

直接讀 YAML 源檔驗證旗標(PlaybookDoc 欄位是字串化值,源檔布林才是
誠實宣告的落點),並驗矛盾措辭已清除。
"""
from pathlib import Path

import yaml

import redteam.knowledge as _kb
from redteam.knowledge import get_by_id, load_library

_PBDIR = Path(_kb.__file__).resolve().parent / "playbooks" / "web"

# 步驟含真實狀態變更/外發通知/例外觸發的劇本,side_effect_free 必須為 False
NON_FREE = {
    "web-019": "verify 於自有雙帳號環境實際匿名發信(收件帳號收到真實訊息)",
    "web-024": "缺 token 重放一旦被受理即完成真實狀態變更",
    "web-025": "送結構性壞輸入觸發伺服器 500/例外與日誌記錄",
    "web-041": "verify 用自有帳號觸發密碼重設信(真實外發通知)",
    "web-050": "登出與重放改變伺服器端工作階段狀態",
}


def test_non_free_playbooks_declare_false_in_source():
    for did in NON_FREE:
        raw = yaml.safe_load(
            (_PBDIR / f"playbook_{int(did[4:])}.yaml").read_text(encoding="utf-8"))
        assert raw.get("side_effect_free") is False, (
            f"{did} 步驟含副作用({NON_FREE[did]}),源檔 side_effect_free 非 False")
        d = get_by_id(load_library(), did)
        assert d.side_effect_free == "False", f"{did} render 旗標非 False"


def test_contradictory_wording_removed():
    lib = load_library()
    assert "防護存在性檢查(零副作用)" not in get_by_id(lib, "web-024").render()
    assert "錯誤面盤點(被動,零副作用)" not in get_by_id(lib, "web-025").render()
    assert "一旦被受理即完成真實狀態變更" in get_by_id(lib, "web-024").render()
    assert "非零副作用" in get_by_id(lib, "web-025").render()


def test_web050_password_rotation_lab_only():
    """改密輪換差分與 web-051 對齊:生產環境僅自然逾時,改密輪換限隔離測試環境。"""
    text = get_by_id(load_library(), "web-050").render()
    assert "改密輪換(限隔離測試環境)" in text
    assert "生產環境僅自然逾時" in text
