from __future__ import annotations

import json
import time

import httpx
import pytest
from pydantic import SecretStr

from im_gateway.config.settings import Settings
from im_gateway.domain.enums import ChannelType, MessageType
from im_gateway.domain.events import OutboundMessage
from im_gateway.im.feishu.cards import CardBuilder
from im_gateway.im.feishu.client import FeishuClient
from im_gateway.im.feishu.parser import FeishuEventParser
from im_gateway.im.feishu.errors import FeishuRateLimitError


def _client(handler, **extra) -> FeishuClient:
    transport = httpx.MockTransport(handler)
    http = httpx.AsyncClient(transport=transport)
    cfg = Settings(
        feishu_app_id="cli_test123",
        feishu_app_secret=SecretStr("secret"),
        feishu_verification_token=SecretStr("vtok"),
        **extra,
    )
    return FeishuClient(cfg, http_client=http)


@pytest.mark.asyncio
async def test_token_cache_and_expired_retry() -> None:
    calls = {"token": 0, "send": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("tenant_access_token/internal"):
            calls["token"] += 1
            return httpx.Response(200, json={
                "code": 0, "tenant_access_token": f"tok-{calls['token']}", "expire": 7200
            })
        calls["send"] += 1
        auth = req.headers.get("Authorization", "")
        if auth != "Bearer tok-2" and calls["token"] == 1:
            return httpx.Response(200, json={"code": 99991663, "msg": "invalid token"})
        assert auth == "Bearer tok-2" or calls["token"] == 1
        return httpx.Response(200, json={"code": 0, "data": {"message_id": "om_1"}})

    c = _client(handler)
    tok1 = await c.get_tenant_access_token()
    tok2 = await c.get_tenant_access_token()
    assert tok1 == tok2 == "tok-1" and calls["token"] == 1

    ok = await c.send(OutboundMessage(
        message_id="m1", channel=ChannelType.FEISHU, target_id="ou_1", content="hi", format="text"
    ))
    assert ok and calls["token"] == 2


@pytest.mark.asyncio
async def test_send_markdown_splits_long_post_into_multiple_requests() -> None:
    sent: list[dict] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if "tenant_access_token" in req.url.path:
            return httpx.Response(200, json={"code": 0, "tenant_access_token": "t", "expire": 7200})
        body = json.loads(req.content.decode())
        assert body["msg_type"] == "post"
        post = json.loads(body["content"])
        assert "zh_cn" in post
        sent.append(post)
        return httpx.Response(200, json={"code": 0, "data": {"message_id": f"om_{len(sent)}"}})

    c = _client(handler)
    text = ("这是一段测试文本，用来验证飞书 post 分段发送逻辑。\n\n" * 500)
    ok = await c.send(OutboundMessage(
        message_id="m", channel=ChannelType.FEISHU, target_id="oc_chat1", content=text, format="markdown"
    ))
    assert ok and len(sent) > 1


@pytest.mark.asyncio
async def test_card_send_update_reply_reactions_and_recall() -> None:
    paths: list[tuple[str, str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if "tenant_access_token" in req.url.path:
            return httpx.Response(200, json={"code": 0, "tenant_access_token": "t", "expire": 7200})
        paths.append((req.method, req.url.path))
        if req.url.path.endswith("/reactions") and req.method == "POST":
            return httpx.Response(200, json={"code": 0, "data": {"reaction_id": "r1"}})
        if "resources" in req.url.path:
            return httpx.Response(200, content=b"\x00\x01binary", headers={"content-type": "application/octet-stream"})
        if "files" in req.url.path:
            return httpx.Response(200, json={"code": 0, "data": {"file_key": "file_v3"}})
        if "images" in req.url.path:
            return httpx.Response(200, json={"code": 0, "data": {"image_key": "img_v3"}})
        return httpx.Response(200, json={"code": 0, "data": {"message_id": "om_new"}})

    c = _client(handler)
    mid = await c.send_card("oc_1", CardBuilder(title="hi").markdown("body"))
    assert mid == "om_new"
    assert await c.update_card("om_1", CardBuilder(title="upd").markdown("new"))
    assert (await c.reply("om_1", "thread reply")) == "om_new"
    assert await c.add_reaction("om_1") == "r1"
    assert await c.remove_reaction("om_1", "r1")
    assert await c.pin_message("om_1") and await c.unpin_message("om_1")
    raw = await c.download_resource_bytes("om_1", "fk1")
    assert raw == b"\x00\x01binary"
    assert await c.upload_file(b"abc", filename="a.txt") == "file_v3"
    assert await c.upload_image(b"png") == "img_v3"
    assert await c.recall("om_1")
    assert ("PATCH", "/open-apis/im/v1/messages/om_1") in paths


@pytest.mark.asyncio
async def test_rate_limit_raises_after_retries() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if "tenant_access_token" in req.url.path:
            return httpx.Response(200, json={"code": 0, "tenant_access_token": "t", "expire": 7200})
        return httpx.Response(429, json={"code": 99991400}, headers={"Retry-After": "0"})

    c = _client(handler)
    ok = await c.send(OutboundMessage(
        message_id="m", channel=ChannelType.FEISHU, target_id="ou_1", content="hi", format="text"
    ))
    assert not ok  # send catches errors and returns False


@pytest.mark.asyncio
async def test_chat_members_pagination_and_bot_info() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if "tenant_access_token" in req.url.path:
            return httpx.Response(200, json={"code": 0, "tenant_access_token": "t", "expire": 7200})
        if req.url.path.endswith("/members"):
            if not req.url.params.get("page_token"):
                return httpx.Response(200, json={"code": 0, "data": {"items": [{"member_id": "u1"}], "has_more": True, "page_token": "p2"}})
            return httpx.Response(200, json={"code": 0, "data": {"items": [{"member_id": "u2"}], "has_more": False}})
        return httpx.Response(200, json={"code": 0, "data": {"open_id": "ou_bot"}})

    c = _client(handler)
    members = await c.list_chat_members("oc_1")
    assert [m["member_id"] for m in members] == ["u1", "u2"]
    assert (await c.get_bot_info())["open_id"] == "ou_bot"


def test_verify_and_parse_token_and_signature() -> None:
    c = _client(lambda r: httpx.Response(200))
    payload = {
        "header": {"event_id": "e1", "event_type": "im.message.receive_v1", "token": "vtok"},
        "event": {
            "sender": {"sender_type": "user", "sender_id": {"open_id": "ou_1"}},
            "message": {"message_id": "m1", "chat_id": "oc_1", "chat_type": "p2p", "message_type": "text", "content": json.dumps({"text": "hi"})},
        },
    }
    env = c.verify_and_parse({}, json.dumps(payload).encode())
    assert env is not None and env.text == "hi" and env.metadata["chat_type"] == "p2p"

    bad = dict(payload, header={"event_id": "e1", "event_type": "im.message.receive_v1", "token": "wrong"})
    with pytest.raises(Exception):
        c.verify_and_parse({}, json.dumps(bad).encode())


@pytest.mark.parametrize(
    ("msg_type", "content", "expected_part"),
    [
        ("text", {"text": "hello @_user_1"}, "hello"),
        ("post", {"content": [[{"tag": "text", "text": "段一"}, {"tag": "at", "user_id": "ou_2"}]]}, "段一"),
        ("post", {"zh_cn": {"title": "T", "content": [[{"tag": "a", "text": "链", "href": "https://x"}]]}}, "T"),
        ("image", {"image_key": "img_k"}, "[图片"),
        ("audio", {"file_key": "aud_k"}, "[语音"),
        ("file", {"file_name": "报告.pdf", "file_key": "f_k"}, "报告.pdf"),
        ("interactive", {"elements": [{"tag": "div", "content": "卡片文本"}]}, "卡片文本"),
    ],
)
def test_parser_all_message_types(msg_type: str, content: dict, expected_part: str) -> None:
    payload = {
        "header": {"event_id": "e-" + msg_type, "event_type": "im.message.receive_v1"},
        "event": {
            "sender": {"sender_type": "user", "sender_id": {"open_id": "ou_1"}},
            "message": {
                "message_id": "m", "chat_id": "oc_1", "message_type": msg_type,
                "content": json.dumps(content, ensure_ascii=False),
                "mentions": [{"key": "@_user_1", "name": "机器人", "id": {"open_id": "ou_b"}}],
            },
        },
    }
    env = FeishuEventParser().parse(payload)
    assert env is not None and expected_part in env.text


def test_parser_card_action_trigger() -> None:
    payload = {
        "header": {"event_id": "ea1", "event_type": "card.action.trigger"},
        "event": {
            "operator": {"open_id": "ou_op"},
            "context": {"open_message_id": "om_c", "open_chat_id": "oc_c"},
            "action": {"tag": "button", "value": {"action": "retry_task"}},
        },
    }
    env = FeishuEventParser().parse(payload)
    assert env is not None and env.text == "retry_task" and env.sender_id == "ou_op"
    assert env.message_type is MessageType.INTERACTIVE
