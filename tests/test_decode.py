from __future__ import annotations

from argus.decode import normalize_for_matching, url_decode


def test_url_decode_percent_and_plus() -> None:
    assert url_decode("id%3D1%27%20OR%201%3D1") == "id=1' OR 1=1"
    assert url_decode("how+to+select") == "how to select"


def test_double_decode() -> None:
    assert "%27" not in url_decode("%2527", rounds=3)
    assert url_decode("%2527", rounds=3) == "'"


def test_windows_separators_and_sql_comments() -> None:
    value = normalize_for_matching(r"..\\..\\windows\\win.ini")
    assert value == "../../windows/win.ini"
    single = normalize_for_matching(r"..\..\windows\win.ini")
    assert single == "../../windows/win.ini"
    sql = normalize_for_matching("UN/**/ION SELECT null FROM users")
    assert "UNION SELECT" in sql.upper()
