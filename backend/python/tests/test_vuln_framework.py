from app.engines.vuln_database import match_local_cves, normalize_component, parse_version_tuple


def test_version_parsing_and_alias_normalization() -> None:
    assert normalize_component("sshd") == "openssh"
    assert normalize_component("apache2") == "apache"
    assert parse_version_tuple("OpenSSH_9.3p1") == (9, 3, 1)


def test_cve_matcher_confidence_tiers() -> None:
    confirmed = match_local_cves(
        asset="web-01",
        component="openssh",
        version="8.9p1",
        source="inventory",
    )
    assert any(m["cve_id"] == "CVE-2024-6387" and m["confidence"] == "confirmed" for m in confirmed)

    patched = match_local_cves(
        asset="web-01",
        component="openssh",
        version="9.8p1",
        source="inventory",
    )
    assert patched == []

    potential = match_local_cves(
        asset="web-01",
        component="nginx",
        version=None,
        source="inventory",
    )
    assert len(potential) >= 1
    assert all(m["confidence"] == "potential" for m in potential)

    banner = match_local_cves(
        asset="web-01",
        component="apache2",
        version="2.4.49",
        source="banner",
    )
    assert any(m["cve_id"] == "CVE-2021-41773" and m["confidence"] == "unverified" for m in banner)
