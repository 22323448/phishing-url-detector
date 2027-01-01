
from detector import analyze_url


def test_empty_url():
    result = analyze_url("")
    assert result["risk_level"] == "Invalid URL"


def test_https_url():
    result = analyze_url("https://google.com")
    assert result["risk_level"] == "Low Risk"


def test_http_url():
    result = analyze_url("http://example.com")
    assert result["risk_score"] >= 15


def test_ip_address():
    result = analyze_url("http://192.168.1.1")
    assert result["risk_score"] >= 40


def test_suspicious_keywords():
    result = analyze_url("http://example.com/login/verify")
    assert result["risk_score"] >= 25


def test_high_risk_url():
    result = analyze_url(
        "http://192.168.1.1/login/verify/account"
    )
    assert result["risk_level"] == "High Risk"

def test_url_shortener():
    result = analyze_url("https://bit.ly/example")

    assert any(
        "URL-shortening service" in reason
        for reason in result["reasons"]
    )
