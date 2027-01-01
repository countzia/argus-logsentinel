from __future__ import annotations

from argus.blocklist import ip_in_allowlist, is_internal_ip, suggest_blocks
from argus.pipeline import analyze_lines


def test_internal_addresses() -> None:
    assert is_internal_ip("192.168.1.10")
    assert is_internal_ip("10.0.0.8")
    assert is_internal_ip("127.0.0.1")
    assert is_internal_ip("100.64.1.2")
    assert is_internal_ip("not-an-ip")
    assert not is_internal_ip("203.0.113.45")
    assert not is_internal_ip("8.8.8.8")


def test_allowlist_cidr() -> None:
    assert ip_in_allowlist("198.51.100.12", ["198.51.100.0/24"])
    assert not ip_in_allowlist("203.0.113.45", ["198.51.100.0/24"])


def test_block_suggestions_skip_private_and_allowlisted(config, rules) -> None:
    log = "\n".join(
        [
            '192.168.1.20 - - [24/Aug/2026:10:16:05 +0000] "GET /x?id=1\' OR \'1\'=\'1 HTTP/1.1" 500 1 "-" "Mozilla/5.0"',
            '198.51.100.12 - - [24/Aug/2026:10:16:06 +0000] "GET /x?id=1\' OR \'1\'=\'1 HTTP/1.1" 500 1 "-" "Mozilla/5.0"',
            '203.0.113.45 - - [24/Aug/2026:10:16:07 +0000] "GET /x?id=1\' OR \'1\'=\'1 HTTP/1.1" 500 1 "-" "Mozilla/5.0"',
        ]
    )
    result = analyze_lines(
        log.splitlines(),
        log_type="web",
        config=config,
        rules=rules,
        allowlist=["198.51.100.12"],
    )
    suggested = {item.ip for item in result.block_suggestions}
    assert "192.168.1.20" not in suggested
    assert "198.51.100.12" not in suggested
    assert "203.0.113.45" in suggested
    remaining = {item.ip for item in suggest_blocks(result.incidents, ["203.0.113.45"], "high")}
    assert remaining == {"198.51.100.12"}
