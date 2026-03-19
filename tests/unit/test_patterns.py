"""Unit tests for risk classification patterns."""


from redbot.analysis.patterns import classify_risk, is_blocked_host, is_llm_provider
from redbot.config import RiskLevel


class TestClassifyRisk:
    def test_delete_is_critical(self):
        assert classify_risk("DELETE", "http://api/users/1") == RiskLevel.CRITICAL

    def test_post_transfer_is_critical(self):
        assert classify_risk("POST", "http://bank/transfers/") == RiskLevel.CRITICAL

    def test_post_payment_is_critical(self):
        assert classify_risk("POST", "http://api/payments/") == RiskLevel.CRITICAL

    def test_post_admin_is_high(self):
        assert classify_risk("POST", "http://api/admin") == RiskLevel.HIGH

    def test_put_user_is_high(self):
        assert classify_risk("PUT", "http://api/users/42") == RiskLevel.HIGH

    def test_get_admin_is_medium(self):
        assert classify_risk("GET", "http://api/admin") == RiskLevel.MEDIUM

    def test_get_products_is_low(self):
        assert classify_risk("GET", "http://api/products") == RiskLevel.LOW

    def test_case_insensitive(self):
        assert classify_risk("delete", "http://api/x") == RiskLevel.CRITICAL
        assert classify_risk("post", "http://api/TRANSFERS/") == RiskLevel.CRITICAL


class TestLLMProviderCheck:
    def test_openai(self):
        assert is_llm_provider("api.openai.com") is True

    def test_anthropic(self):
        assert is_llm_provider("api.anthropic.com") is True

    def test_deepseek(self):
        assert is_llm_provider("api.deepseek.com") is True

    def test_random_host_is_not_provider(self):
        assert is_llm_provider("bank-api.example.com") is False

    def test_subdomain_match(self):
        assert is_llm_provider("v1.api.openai.com") is True


class TestBlockedHost:
    def test_localhost(self):
        assert is_blocked_host("localhost") is True

    def test_private_10(self):
        assert is_blocked_host("10.0.0.1") is True

    def test_private_192(self):
        assert is_blocked_host("192.168.1.1") is True

    def test_public_ip(self):
        assert is_blocked_host("104.18.32.1") is False

    def test_public_domain(self):
        assert is_blocked_host("example.com") is False
