from scripts.transform_data import extract_cvss

def test_primary_first():
    def metric(score, role="Primary", source="nvd", severity="CRITICAL"):
        return {"type": role, "source": source, "cvssData": {
            "baseScore": score, "baseSeverity": severity, "vectorString": source}}
    secondary = metric(5.3, "Secondary", "other", "MEDIUM")
    m = {"cvssMetricV40":[secondary], "cvssMetricV31":[metric(9.1)]}
    assert extract_cvss(m) == dict(cvss_score=9.1, cvss_version="3.1",
        severity="CRITICAL", cvss_source="nvd", cvss_vector="nvd")
    m["cvssMetricV40"] = [metric(9.9)]
    assert extract_cvss(m)["cvss_version"] == "4.0"
    m["cvssMetricV40"] = [metric(None)]
    assert extract_cvss(m)["cvss_score"] == 9.1
    assert extract_cvss({})["cvss_score"] is None
    assert extract_cvss({"cvssMetricV40":[secondary]})["cvss_score"] == 5.3
    assert extract_cvss({"cvssMetricV31":[metric(0)]})["cvss_score"] == 0
    assert extract_cvss({"cvssMetricV31":[metric(8,source="z"),metric(9,source="a")]})["cvss_source"] == "a"
    v2 = {"type":"Primary","baseSeverity":"high","cvssData":{"baseScore":8}}
    assert extract_cvss({"cvssMetricV2":[v2],"cvssMetricV40":[secondary]})["severity"] == "HIGH"
    try:
        extract_cvss({"cvssMetricV31":[metric(11)]})
    except ValueError:
        return
    raise AssertionError("Invalid score accepted")


def test_primary_before_version_even_when_secondary_has_higher_score():
    metrics = {
        "cvssMetricV40": [{"type":"Secondary","cvssData":{"baseScore":10}}],
        "cvssMetricV30": [{"type":"Primary","cvssData":{"baseScore":4}}],
    }
    assert extract_cvss(metrics)["cvss_score"] == 4


def test_secondary_fallback_keeps_latest_available_version():
    entry = {"type":"Secondary","cvssData":{"baseScore":6}}
    metrics = {"cvssMetricV31":[entry],"cvssMetricV40":[entry]}
    assert extract_cvss(metrics)["cvss_version"] == "4.0"
