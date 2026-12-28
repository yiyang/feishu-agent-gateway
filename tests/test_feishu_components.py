from __future__ import annotations

import json

import pytest

from im_gateway.im.feishu.cards import Button, CardBuilder, CardValidationError, SelectOption, action_menu_card
from im_gateway.im.feishu.chunking import _is_fence, split_markdown
from im_gateway.im.feishu.errors import (
    FEISHU_ERROR_CATALOG,
    FeishuAuthError,
    FeishuNotFoundError,
    FeishuPermissionError,
    FeishuRateLimitError,
    classify_code,
)
from im_gateway.im.feishu.richtext import markdown_to_post, post_plain_text


def test_card_builder_full_elements() -> None:
    cb = (
        CardBuilder(title="任务看板", subtitle="实时", template="indigo")
        .markdown("**完成率** 92%")
        .divider()
        .columns([(1, "左列"), (2, "右列")])
        .table(["名称", "状态"], [["A", "OK"], ["B", "FAIL"]])
        .collapsible("详情", "更多内容", expanded=True)
        .input_field("reason", "填写原因", required=True)
        .select_menu("env", "选择环境", [SelectOption("生产", "prod"), SelectOption("预发", "staging")])
        .button_group([Button("重试", value={"action": "retry"}), Button("忽略", style="danger")])
        .note("由 im-gateway 发送")
    )
    card = cb.build()
    assert card["schema"] == "2.0"
    assert card["header"]["title"]["content"] == "任务看板"
    tags = [e["tag"] for e in card["body"]["elements"]]
    assert "table" in tags and "collapsible_panel" in tags and "action" in tags
    assert json.loads(cb.to_json())["header"]["template"] == "indigo"
    assert cb.byte_size() > 500


@pytest.mark.parametrize(
    "kwargs",
    [
        {"template": "not-a-color"},
    ],
)
def test_card_invalid_template(kwargs: dict) -> None:
    with pytest.raises(CardValidationError):
        CardBuilder(**kwargs)


def test_card_validation_errors() -> None:
    with pytest.raises(CardValidationError):
        CardBuilder().markdown("")
    with pytest.raises(CardValidationError):
        CardBuilder().table(["a"], [["x", "y"]])
    with pytest.raises(CardValidationError):
        CardBuilder().button_group([Button(str(i)) for i in range(6)])
    with pytest.raises(CardValidationError):
        CardBuilder().input_field("", "placeholder")


def test_action_menu_card_helper() -> None:
    card = action_menu_card("确认", [("重跑", "retry", "primary")]).build()
    actions = [e for e in card["body"]["elements"] if e["tag"] == "action"][0]
    assert actions["actions"][0]["behaviors"][0]["value"] == {"action": "retry"}


@pytest.mark.parametrize(
    ("md", "expected"),
    [
        ("你好 **世界**", "你好 世界"),
        ("[链接](https://example.com)", "链接"),
        ("<at user_id=\"ou_123\">张三</at> 在吗", "@ou_123 在吗"),
        ("# 标题\n\n- 第一项\n- 第二项", "标题\n• 第一项\n• 第二项"),
        ("```python\nprint(1)\n```", "print(1)"),
    ],
)
def test_markdown_to_post_plain_text_roundtrip(md: str, expected: str) -> None:
    post = markdown_to_post(md, title="")
    body = post["post"]["zh_cn"]
    plain = post_plain_text(body)
    assert expected in plain


def test_post_plain_text_multiple_locales_and_at() -> None:
    post = {
        "zh_cn": {
            "title": "公告",
            "content": [
                [{"tag": "text", "text": "大家好"}, {"tag": "at", "user_id": "ou_9"}],
                [{"tag": "img", "image_key": "img_v2"}],
            ],
        }
    }
    s = post_plain_text(post, "zh_cn")
    assert s.startswith("公告") and "@ou_9" in s and "[图片]" in s


@pytest.mark.parametrize("max_chars", [150, 300, 800, 3000])
@pytest.mark.parametrize("length", [50, 1200, 9000])
def test_split_markdown_respects_limit(max_chars: int, length: int) -> None:
    text = ("这是一段普通的中文段落，用来测试分段逻辑是否稳定。\n\n" * (length // 25 + 2))[:length]
    res = split_markdown(text, max_chars=max_chars)
    assert len(res.chunks) >= 1
    assert all(len(c) <= max_chars + 30 for c in res.chunks)
    if not res.truncated:
        # Joining non-overlapping pieces should preserve substantial content
        joined = "".join(res.chunks)
        assert len(joined.replace("\n", "").replace(" ", "")) >= len(text) * 0.85


def test_split_markdown_keeps_code_fences_balanced() -> None:
    code = "```python\n" + "\n".join(f"def func_{i}():\n    return {i}  # comment padding line" for i in range(60)) + "\n```"
    res = split_markdown(code, max_chars=400)
    assert len(res.chunks) > 1
    for chunk in res.chunks:
        opens = sum(1 for line in chunk.splitlines() if _is_fence(line))
        assert opens % 2 == 0, f"unbalanced code fence in chunk: {chunk[:100]}"


def test_split_markdown_truncates_at_max_chunks() -> None:
    text = "长文本段落。\n\n" * 5000
    res = split_markdown(text, max_chars=200, max_chunks=5)
    assert len(res.chunks) == 5 and res.truncated
    assert "截断" in res.chunks[-1]


@pytest.mark.parametrize(
    ("code", "cls", "retryable"),
    [
        (99991663, FeishuAuthError, True),
        (99991664, FeishuAuthError, True),
        (99991400, FeishuRateLimitError, True),
        (230002, FeishuPermissionError, False),
        (230011, FeishuNotFoundError, False),
        (230020, Exception, False),
        (230025, Exception, False),
    ],
)
def test_feishu_error_classification(code: int, cls: type[Exception], retryable: bool) -> None:
    err = classify_code(code, "detail")
    assert isinstance(err, cls)
    if cls is not Exception:
        assert err.retryable is retryable


def test_error_catalog_complete() -> None:
    assert len(FEISHU_ERROR_CATALOG) >= 25
    for code, info in FEISHU_ERROR_CATALOG.items():
        assert info.code == code and info.category and info.meaning
