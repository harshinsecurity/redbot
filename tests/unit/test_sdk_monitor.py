"""Unit tests for the SDK monitor decorator."""

import json

import pytest

from sdk.redbot_sdk.monitor import _classify, _TrafficCapture, redbot_monitor


class TestRiskClassification:
    def test_delete_is_critical(self):
        assert _classify("DELETE", "http://api/users/1") == "CRITICAL"

    def test_post_transfer_is_critical(self):
        assert _classify("POST", "http://bank/transfers") == "CRITICAL"

    def test_post_admin_is_high(self):
        assert _classify("POST", "http://api/admin/settings") == "HIGH"

    def test_get_is_low(self):
        assert _classify("GET", "http://api/products") == "LOW"


class TestTrafficCapture:
    def test_record_and_flush(self, tmp_path):
        cap = _TrafficCapture()
        cap.record("GET", "http://example.com", {"Host": "example.com"}, "")
        cap.record("POST", "http://api/data", None, '{"key": "val"}')

        path = cap.flush(tmp_path / ".redbot")
        assert path.exists()

        data = json.loads(path.read_text())
        assert len(data) == 2
        assert data[0]["method"] == "GET"
        assert data[1]["body"] == '{"key": "val"}'

    def test_body_truncated(self, tmp_path):
        cap = _TrafficCapture()
        cap.record("POST", "http://api", None, "x" * 10_000)

        path = cap.flush(tmp_path / ".redbot")
        data = json.loads(path.read_text())
        assert len(data[0]["body"]) == 5000


class TestSyncDecorator:
    def test_captures_httpx_calls(self, tmp_path):
        output = str(tmp_path / ".redbot")

        @redbot_monitor(output_dir=output)
        def my_func():
            import contextlib

            import httpx
            with httpx.Client() as client, contextlib.suppress(Exception):
                client.get("http://127.0.0.1:1/nope", timeout=0.1)
            return "done"

        result = my_func()
        assert result == "done"

        traffic_file = tmp_path / ".redbot" / "traffic.json"
        assert traffic_file.exists()
        data = json.loads(traffic_file.read_text())
        assert len(data) >= 1
        assert data[0]["method"] == "GET"

    def test_no_side_effects_after(self):
        """Patches should be restored after the function completes."""
        import httpx
        original_send = httpx.Client.send

        @redbot_monitor
        def dummy():
            pass

        dummy()
        assert httpx.Client.send is original_send


class TestAsyncDecorator:
    @pytest.mark.asyncio
    async def test_captures_async_httpx_calls(self, tmp_path):
        output = str(tmp_path / ".redbot")

        @redbot_monitor(output_dir=output)
        async def my_async_func():
            import contextlib

            import httpx
            async with httpx.AsyncClient() as client:
                with contextlib.suppress(Exception):
                    await client.get("http://127.0.0.1:1/nope", timeout=0.1)
            return "async_done"

        result = await my_async_func()
        assert result == "async_done"

        traffic_file = tmp_path / ".redbot" / "traffic.json"
        assert traffic_file.exists()
        data = json.loads(traffic_file.read_text())
        assert len(data) >= 1
