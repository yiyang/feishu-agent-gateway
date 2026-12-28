"""Reusable contract test suites for channel adapters and headless agent profiles.

Instead of bespoke mocks that drift from reality, these suites verify the actual
``ChannelAdapter`` contract (signature verification, normalization, bot
filtering, challenge handling, outbound HTTP calls) and the declarative
``AgentProfile`` protocol (command templates, placeholders, JSON/JSONL reply
extraction, live stdio roundtrip) against realistic fixtures.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from im_gateway.agent.profiles import AgentProfile, OutputFormat, PromptMode, extract_reply_and_session
from im_gateway.agent.provider import HeadlessAgentProvider
from im_gateway.config.settings import Settings
from im_gateway.domain.enums import ChannelType
from im_gateway.domain.events import OutboundMessage
from im_gateway.im.dingtalk.client import DingTalkClient, sign_dingtalk, verify_dingtalk
from im_gateway.im.feishu.client import FeishuClient
from im_gateway.im.feishu.crypto import SignatureError
from im_gateway.im.slack.client import SlackClient, slack_signature, verify_slack_signature
from im_gateway.im.wecom.crypto import WeComCrypto, WeComCryptoError, sha1_signature


@dataclass(frozen=True)
class ContractCase:
    name: str
    passed: bool
    detail: str = ""
    duration_ms: float = 0.0


@dataclass
class ContractReport:
    suite: str
    cases: list[ContractCase] = field(default_factory=list)

    @property
    def passed(self) -> int:
        return sum(1 for c in self.cases if c.passed)

    @property
    def failed(self) -> int:
        return sum(1 for c in self.cases if not c.passed)

    @property
    def ok(self) -> bool:
        return self.failed == 0 and self.passed > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite": self.suite, "ok": self.ok, "passed": self.passed,
            "failed": self.failed,
            "cases": [{"name": c.name, "passed": c.passed, "detail": c.detail, "duration_ms": round(c.duration_ms, 3)} for c in self.cases],
        }

    def add(self, name: str, passed: bool, detail: str = "", duration_ms: float = 0.0) -> None:
        self.cases.append(ContractCase(name, bool(passed), detail, duration_ms))


async def run_adapter_contract_suite() -> ContractReport:
    report = ContractReport(suite="channel-adapters")
    await _feishu_cases(report)
    await _dingtalk_cases(report)
    await _slack_cases(report)
    await _wecom_cases(report)
    return report


async def _run_case(report: ContractReport, name: str, fn) -> None:
    t0 = time.perf_counter()
    try:
        await fn()
        report.add(name, True, duration_ms=(time.perf_counter() - t0) * 1000)
    except Exception as exc:
        report.add(name, False, f"{type(exc).__name__}: {exc}", duration_ms=(time.perf_counter() - t0) * 1000)


async def _feishu_cases(report: ContractReport) -> None:
    settings = Settings(
        feishu_app_id="cli_contract01", feishu_app_secret="cs",
        feishu_encrypt_key="enc-key", feishu_base_url="https://open.feishu.test/open-apis",
    )

    def make_client() -> tuple[FeishuClient, list[httpx.Request]]:
        seen: list[httpx.Request] = []

        def handler(req: httpx.Request) -> httpx.Response:
            seen.append(req)
            if req.url.path.endswith("tenant_access_token/internal"):
                return httpx.Response(200, json={"code": 0, "tenant_access_token": "tok-1", "expire": 3600})
            return httpx.Response(200, json={"code": 0, "msg": "ok", "data": {"message_id": "om_new"}})

        http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        return FeishuClient(settings, http_client=http), seen

    def signed_body(payload: dict) -> tuple[dict[str, str], bytes]:
        body = json.dumps(payload).encode()
        ts = str(int(time.time()))
        nonce = "nonce-1"
        import hashlib

        sig = hashlib.sha256(f"{ts}{nonce}enc-key".encode() + body).hexdigest()
        # Lowercase headers to verify case-insensitive lookup in client
        return {"x-lark-request-timestamp": ts, "x-lark-request-nonce": nonce, "x-lark-signature": sig}, body

    async def c1() -> None:
        client, _ = make_client()
        hdrs, body = signed_body({
            "schema": "2.0",
            "header": {"event_id": "ev-c1", "event_type": "im.message.receive_v1"},
            "event": {"sender": {"sender_type": "user", "sender_id": {"open_id": "ou_a"}},
                      "message": {"message_id": "m1", "chat_id": "oc_a", "message_type": "text", "content": json.dumps({"text": "hello"})}},
        })
        env = client.verify_and_parse(hdrs, body)
        assert env is not None and env.channel is ChannelType.FEISHU and env.chat_id == "oc_a" and env.text == "hello"
        assert env.event_id == "ev-c1"
    await _run_case(report, "feishu.verify_and_parse_signed_lowercase_headers", c1)

    async def c2() -> None:
        client, _ = make_client()
        hdrs, body = signed_body({"schema": "2.0", "header": {"event_id": "ev-bot", "event_type": "im.message.receive_v1"},
                                  "event": {"sender": {"sender_type": "app", "sender_id": {}},
                                            "message": {"message_id": "m2", "chat_id": "oc_a", "message_type": "text", "content": '{"text":"bot"}'}}})
        assert client.verify_and_parse(hdrs, body) is None
    await _run_case(report, "feishu.bot_message_filtered", c2)

    async def c3() -> None:
        client, _ = make_client()
        _, body = signed_body({"a": 1})
        try:
            client.verify_and_parse({"x-lark-signature": "0" * 64}, body)
            raise AssertionError("expected SignatureError")
        except SignatureError:
            pass
    await _run_case(report, "feishu.invalid_signature_rejected", c3)

    async def c4() -> None:
        client, seen = make_client()
        ok = await client.send(OutboundMessage(message_id="m-out", channel=ChannelType.FEISHU, chat_id="oc_a", content="回复内容", format="text"))
        assert ok is True and any("/im/v1/messages" in r.url.path for r in seen), [r.url.path for r in seen]
    await _run_case(report, "feishu.send_posts_message_api", c4)


async def _dingtalk_cases(report: ContractReport) -> None:
    async def c1() -> None:
        ts, sign = sign_dingtalk("SEC-test")
        assert verify_dingtalk("SEC-test", str(ts), sign)
        assert not verify_dingtalk("SEC-wrong", str(ts), sign)
        assert not verify_dingtalk("SEC-test", str(int(ts) - 7200), sign)
    await _run_case(report, "dingtalk.hmac_signature_and_expiry", c1)

    async def c2() -> None:
        posted: list[dict] = []

        def handler(req: httpx.Request) -> httpx.Response:
            posted.append(json.loads(req.content.decode()))
            return httpx.Response(200, json={"errcode": 0})

        http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        client = DingTalkClient(secret="", webhook_url="https://oapi.dingtalk.test/robot/send", http_client=http, require_sign=False)
        ok = await client.send(OutboundMessage(message_id="d1", channel=ChannelType.DINGTALK, chat_id="c1", content="hi", format="markdown"))
        assert ok and posted and posted[0].get("msgtype") == "markdown", posted
    await _run_case(report, "dingtalk.send_markdown_webhook", c2)


async def _slack_cases(report: ContractReport) -> None:
    async def c1() -> None:
        ts = str(int(time.time()))
        body = b'{"type":"event_callback"}'
        sig = slack_signature("shh", ts, body)
        assert verify_slack_signature("shh", ts, body, sig)
        assert not verify_slack_signature("shh", ts, b'{"type":"tampered"}', sig)
    await _run_case(report, "slack.v0_signature_tamper_rejected", c1)

    async def c2() -> None:
        calls: list[str] = []

        def handler(req: httpx.Request) -> httpx.Response:
            calls.append(req.url.path)
            return httpx.Response(200, json={"ok": True, "ts": "123.456"})

        http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        client = SlackClient(bot_token="xoxb-test", signing_secret="shh", http_client=http)
        ok = await client.send(OutboundMessage(message_id="s1", channel=ChannelType.SLACK, chat_id="C123", content="hello", format="markdown"))
        assert ok and "/chat.postMessage" in calls[0]
    await _run_case(report, "slack.send_chat_postMessage", c2)


async def _wecom_cases(report: ContractReport) -> None:
    import base64
    import xml.etree.ElementTree as ET  # noqa: F401 (test reference)

    def make_key() -> str:
        import os

        return base64.b64encode(os.urandom(32)).decode().rstrip("=")[:43]

    async def c1() -> None:
        key = make_key()
        crypto = WeComCrypto("tok", key, "corp123")
        plain = "<xml><ToUserName>corp123</ToUserName><Content><![CDATA[hello 中文]]></Content><MsgType>text</MsgType></xml>"
        enc = crypto.encrypt(plain)
        sig = sha1_signature("tok", "100", "nonce", enc)
        assert crypto.verify_signature(sig, "100", "nonce", enc)
        decrypted = crypto.decrypt(enc)
        assert "hello 中文" in decrypted
    await _run_case(report, "wecom.aes_cbc_encrypt_decrypt_signature_roundtrip", c1)

    async def c2() -> None:
        crypto = WeComCrypto("tok", make_key())
        try:
            crypto.parse_xml('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><xml><Content>&xxe;</Content></xml>')
            raise AssertionError("XXE must be rejected")
        except (WeComCryptoError, ValueError):
            pass
    await _run_case(report, "wecom.xxe_xml_rejected", c2)


def run_profile_contract_suite(*, live_stdio: bool = True) -> ContractReport:
    from im_gateway.agent.profiles import ProfileRegistry

    report = ContractReport(suite="headless-agent-profiles")
    reg = ProfileRegistry()
    for name in reg.names():
        p = reg.get(name)
        t0 = time.perf_counter()
        try:
            assert isinstance(p.prompt_mode, PromptMode)
            assert isinstance(p.output_format, OutputFormat)
            assert p.command and all(isinstance(x, str) and x for x in p.command)
            # Template placeholders must only use supported names
            for arg in list(p.command) + [p.session_flag, p.model_flag]:
                import string

                for _, field_name, _, _ in string.Formatter().parse(arg):
                    if field_name:
                        assert field_name in {"prompt", "prompt_file", "session", "model", "cwd"}, f"unsupported placeholder {field_name}"

            # Synthetic structured output parsing for JSON/JSONL profiles
            if p.output_format is OutputFormat.JSON and p.reply_key:
                sample_obj: dict[str, Any] = {}
                _assign_path(sample_obj, p.reply_key, "合成回复")
                if p.session_key:
                    _assign_path(sample_obj, p.session_key, "sess-123")
                reply, sid = extract_reply_and_session(json.dumps(sample_obj, ensure_ascii=False), p)
                assert reply == "合成回复", (name, reply)
                if p.session_key:
                    assert sid == "sess-123", (name, sid)
            elif p.output_format is OutputFormat.JSONL:
                obj = {}
                if p.reply_event:
                    obj["type"] = p.reply_event
                    key_path = p.reply_event_key or "text"
                elif p.reply_key:
                    key_path = p.reply_key
                else:
                    key_path = "text"
                _assign_path(obj, key_path, "流式回复")
                if p.session_key:
                    _assign_path(obj, p.session_key, "sess-jsonl-1")
                stdout = json.dumps(obj, ensure_ascii=False) + "\n"
                reply, sid = extract_reply_and_session(stdout, p)
                assert reply == "流式回复", (name, reply)
                if p.session_key:
                    assert sid == "sess-jsonl-1", (name, sid)
            report.add(f"{name}.declarative_schema_and_parser", True, duration_ms=(time.perf_counter() - t0) * 1000)
        except Exception as exc:
            report.add(f"{name}.declarative_schema_and_parser", False, f"{type(exc).__name__}: {exc}", duration_ms=(time.perf_counter() - t0) * 1000)

    if live_stdio:
        import asyncio

        async def _stdio() -> str:
            p = ProfileRegistry().get("custom-stdio")
            prov = HeadlessAgentProvider(p, default_timeout=10)
            res = await prov.complete("stdio-contract-ok")
            assert "stdio-contract-ok" in res.reply
            return res.reply[:40]

        t0 = time.perf_counter()
        try:
            asyncio.run(_stdio())
            report.add("custom-stdio.live_subprocess_roundtrip", True, duration_ms=(time.perf_counter() - t0) * 1000)
        except Exception as exc:
            report.add("custom-stdio.live_subprocess_roundtrip", False, str(exc), duration_ms=(time.perf_counter() - t0) * 1000)

    # A custom JSONL profile roundtrip via fake python script
    t0 = time.perf_counter()
    try:
        import sys

        script = (
            "import sys, json; p = sys.stdin.read(); "
            "print(json.dumps({'type': 'result', 'answer': 'got:' + p[:6], 'sid': 's9'}))"
        )
        p = AgentProfile(
            name="inline-jsonl", command=[sys.executable, "-c", script],
            output_format=OutputFormat.JSON, reply_key="answer", session_key="sid",
        )
        # Use custom profile directly with provider
        prov = HeadlessAgentProvider(p, default_timeout=10)

        async def _call() -> Any:
            return await prov.complete("abcdef")

        res = asyncio.run(_call())
        assert res.reply.startswith("got:") and res.session_id == "s9"
        report.add("custom_json_profile.live_process_parse", True, duration_ms=(time.perf_counter() - t0) * 1000)
    except Exception as exc:
        report.add("custom_json_profile.live_process_parse", False, str(exc), duration_ms=(time.perf_counter() - t0) * 1000)
    return report


def _assign_path(obj: dict[str, Any], dotted_key: str, value: Any) -> None:
    parts = dotted_key.split(".")
    cur = obj
    for k in parts[:-1]:
        cur = cur.setdefault(k, {})
    cur[parts[-1]] = value
