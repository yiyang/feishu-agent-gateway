"""Tool protocol, JSON Schema validation, sandboxed built-in tools and loop.

Headless agents (coding CLIs) may also expose MCP, but an IM gateway needs
gateway-level tools that work identically across ALL profiles (e.g. reminder
creation, memory lookup, safe calculation). Tool calls are embedded in model
text using a standard fenced block or JSON envelope, validated against
JSON Schema, executed under timeout and permission policy, and fed back.
"""

from __future__ import annotations

import ast
import json
import math
import operator
import re
import urllib.parse
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Awaitable, Callable

import httpx


class ToolValidationError(ValueError):
    pass


def validate_json_schema(value: Any, schema: dict[str, Any], *, path: str = "$") -> list[str]:
    """Validate value against a practical JSON Schema subset.

    Supports: type (string/number/integer/boolean/object/array/null), required,
    properties, additionalProperties(bool), items, enum, minimum, maximum,
    minLength, maxLength, pattern, minItems, maxItems.
    """
    errors: list[str] = []
    stype = schema.get("type")
    if stype:
        ok = True
        if stype == "string":
            ok = isinstance(value, str)
        elif stype == "integer":
            ok = isinstance(value, int) and not isinstance(value, bool)
        elif stype == "number":
            ok = isinstance(value, (int, float)) and not isinstance(value, bool)
        elif stype == "boolean":
            ok = isinstance(value, bool)
        elif stype == "object":
            ok = isinstance(value, dict)
        elif stype == "array":
            ok = isinstance(value, list)
        elif stype == "null":
            ok = value is None
        if not ok:
            errors.append(f"{path}: expected type {stype}, got {type(value).__name__}")
            return errors

    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: value {value!r} not in enum {schema['enum']}")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: {value} < minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: {value} > maximum {schema['maximum']}")

    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: string shorter than minLength {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: string longer than maxLength {schema['maxLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{path}: string does not match pattern {schema['pattern']}")

    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: fewer than {schema['minItems']} items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path}: more than {schema['maxItems']} items")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for i, item in enumerate(value):
                errors.extend(validate_json_schema(item, item_schema, path=f"{path}[{i}]"))

    if isinstance(value, dict):
        for req in schema.get("required", []):
            if req not in value:
                errors.append(f"{path}: missing required property '{req}'")
        props = schema.get("properties", {})
        for k, v in value.items():
            if k in props:
                errors.extend(validate_json_schema(v, props[k], path=f"{path}.{k}"))
            elif schema.get("additionalProperties") is False:
                errors.append(f"{path}: unexpected additional property '{k}'")
    return errors


# ---- Safe arithmetic expression evaluator (AST whitelist) ----------------

_ALLOWED_BINOPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod, ast.Pow: operator.pow,
}
_ALLOWED_UNARY = {ast.UAdd: operator.pos, ast.USub: operator.neg}
_ALLOWED_FUNCS = {
    "sqrt": math.sqrt, "sin": math.sin, "cos": math.cos, "tan": math.tan,
    "log": math.log, "log10": math.log10, "exp": math.exp, "abs": abs,
    "round": round, "floor": math.floor, "ceil": math.ceil, "min": min, "max": max,
}
_ALLOWED_CONST = {"pi": math.pi, "e": math.e}


def safe_eval_math(expression: str) -> float | int:
    """Evaluate arithmetic safely without eval() or builtins."""
    if len(expression) > 200:
        raise ValueError("expression too long")
    tree = ast.parse(expression, mode="eval")

    def _walk(node: ast.AST) -> float | int:
        if isinstance(node, ast.Expression):
            return _walk(node.body)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
                return node.value
            raise ValueError("only numeric constants allowed")
        if isinstance(node, ast.BinOp) and type(node.op) in _ALLOWED_BINOPS:
            left, right = _walk(node.left), _walk(node.right)
            if isinstance(node.op, ast.Pow) and abs(right) > 100:
                raise ValueError("exponent too large")
            return _ALLOWED_BINOPS[type(node.op)](left, right)
        if isinstance(node, ast.UnaryOp) and type(node.op) in _ALLOWED_UNARY:
            return _ALLOWED_UNARY[type(node.op)](_walk(node.operand))
        if isinstance(node, ast.Name) and node.id in _ALLOWED_CONST:
            return _ALLOWED_CONST[node.id]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _ALLOWED_FUNCS:
            if node.keywords:
                raise ValueError("keyword args not supported")
            args = [_walk(a) for a in node.args]
            return _ALLOWED_FUNCS[node.func.id](*args)
        raise ValueError(f"disallowed syntax: {type(node).__name__}")

    return _walk(tree)


# ---- Tool definitions & registry -----------------------------------------

ToolHandler = Callable[[dict[str, Any]], Awaitable[Any]]


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]
    handler: ToolHandler
    permission: str = "tool:use"
    max_result_chars: int = 4000
    timeout_seconds: float = 10.0


@dataclass
class ToolResult:
    name: str
    ok: bool
    content: str
    error: str = ""


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        if not spec.name.replace("_", "").isalnum():
            raise ValueError(f"invalid tool name: {spec.name}")
        self._tools[spec.name] = spec

    def get(self, name: str) -> ToolSpec | None:
        return self._tools.get(name)

    def names(self) -> list[str]:
        return sorted(self._tools)

    def to_prompt_block(self, allowed: set[str] | None = None) -> str:
        lines = [
            "你可以使用以下网关工具。当需要调用工具时，在回复中输出一个 JSON 代码块：",
            '```json\n{"tool_calls": [{"name": "工具名", "arguments": {...}}]}\n```',
            "工具执行结果会返回给你继续回答；不需要工具时直接正常回答。\n",
        ]
        for name in self.names():
            if allowed is not None and name not in allowed:
                continue
            s = self._tools[name]
            schema_s = json.dumps(s.parameters, ensure_ascii=False, separators=(",", ":"))
            lines.append(f"- {s.name}: {s.description} 参数 JSON Schema: {schema_s}")
        return "\n".join(lines)

    async def execute(self, name: str, arguments: dict[str, Any]) -> ToolResult:
        import asyncio

        spec = self._tools.get(name)
        if spec is None:
            return ToolResult(name, False, "", f"unknown tool '{name}'")
        if not isinstance(arguments, dict):
            return ToolResult(name, False, "", "arguments must be a JSON object")
        errs = validate_json_schema(arguments, spec.parameters)
        if errs:
            return ToolResult(name, False, "", "; ".join(errs[:5]))
        try:
            result = await asyncio.wait_for(spec.handler(arguments), timeout=spec.timeout_seconds)
            text = result if isinstance(result, str) else json.dumps(result, ensure_ascii=False, default=str)
            return ToolResult(name, True, text[: spec.max_result_chars])
        except TimeoutError:
            return ToolResult(name, False, "", f"tool timed out after {spec.timeout_seconds}s")
        except Exception as exc:
            return ToolResult(name, False, "", f"{type(exc).__name__}: {exc}")


@dataclass
class ParsedToolCall:
    name: str
    arguments: dict[str, Any]


def extract_tool_calls(text: str) -> tuple[str, list[ParsedToolCall]]:
    """Extract tool calls from model text; return (clean_reply_without_blocks, calls)."""
    calls: list[ParsedToolCall] = []

    # 1. ```json { "tool_calls": [...] } ```
    fence_re = re.compile(r"```(?:json)?\s*\n([\s\S]*?)\n?```")

    def _strip_fence(m: re.Match[str]) -> str:
        body = m.group(1).strip()
        parsed = _try_parse_tool_block(body)
        if parsed is None:
            return m.group(0)
        calls.extend(parsed)
        return ""

    clean = fence_re.sub(_strip_fence, text)

    # 2. <tool_call>{...}</tool_call>
    tc_re = re.compile(r"<tool_call>\s*([\s\S]*?)\s*</tool_call>")

    def _strip_tc(m: re.Match[str]) -> str:
        parsed = _try_parse_tool_block(m.group(1).strip())
        if parsed is None:
            return m.group(0)
        calls.extend(parsed)
        return ""

    clean = tc_re.sub(_strip_tc, clean)
    clean = re.sub(r"\n{3,}", "\n\n", clean).strip()
    return clean, calls


def _try_parse_tool_block(body: str) -> list[ParsedToolCall] | None:
    try:
        obj = json.loads(body)
    except json.JSONDecodeError:
        return None
    out: list[ParsedToolCall] = []
    if isinstance(obj, dict) and isinstance(obj.get("tool_calls"), list):
        for item in obj["tool_calls"]:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                args = item.get("arguments", {})
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except json.JSONDecodeError:
                        args = {}
                out.append(ParsedToolCall(item["name"], args if isinstance(args, dict) else {}))
        return out or None
    if isinstance(obj, dict) and "tool" in obj and isinstance(obj["tool"], str):
        args = obj.get("arguments", obj.get("args", {}))
        if isinstance(args, dict):
            out.append(ParsedToolCall(obj["tool"], args))
            return out
    return None


async def run_tool_loop(
    *,
    initial_prompt: str,
    tool_block: str,
    tools: ToolRegistry,
    complete_fn: Callable[[str], Awaitable[str]],
    max_rounds: int = 3,
    allowed_tools: set[str] | None = None,
) -> tuple[str, list[ToolResult]]:
    """Run prompt -> model -> tools -> model loop until final text answer."""
    history = [f"{initial_prompt}\n\n{tool_block}"]
    all_results: list[ToolResult] = []
    last_reply = ""
    for _ in range(max(1, max_rounds)):
        prompt = "\n\n".join(history)
        reply = await complete_fn(prompt)
        last_reply = reply
        clean, calls = extract_tool_calls(reply)
        if not calls:
            return clean or reply, all_results
        results: list[ToolResult] = []
        for c in calls[:5]:  # cap tool fan-out per round
            if allowed_tools is not None and c.name not in allowed_tools:
                results.append(ToolResult(c.name, False, "", f"tool '{c.name}' is not allowed in this context"))
            else:
                results.append(await tools.execute(c.name, c.arguments))
        all_results.extend(results)
        tr_block = "\n".join(
            f"[工具 {r.name} 结果] ({'成功' if r.ok else '失败'}) {r.content if r.ok else r.error}"
            for r in results
        )
        history.append(f"助手（工具调用）：\n{reply}\n\n工具返回：\n{tr_block}\n\n请基于工具结果继续回答用户（若无需再调用工具则直接给出最终答案）：")
    clean, _ = extract_tool_calls(last_reply)
    return clean or last_reply, all_results


# ---- Built-in safe tools --------------------------------------------------

def build_default_tools(
    *,
    memory_search_fn: Callable[[str], Any] | None = None,
    reminder_fn: Callable[[str, str], Any] | None = None,
    allowed_http_hosts: tuple[str, ...] = (),
) -> ToolRegistry:
    reg = ToolRegistry()

    async def _calc(args: dict[str, Any]) -> str:
        val = safe_eval_math(args["expression"])
        return str(round(val, 10) if isinstance(val, float) else val)

    reg.register(ToolSpec(
        name="calculator",
        description="精确计算数学表达式（支持加减乘除、乘方、sqrt、log、sin、cos 等）",
        parameters={
            "type": "object",
            "properties": {"expression": {"type": "string", "maxLength": 200}},
            "required": ["expression"],
        },
        handler=_calc,
        permission="tool:calc",
    ))

    async def _now(args: dict[str, Any]) -> str:
        dt = datetime.now(UTC)
        tz_name = args.get("timezone", "Asia/Shanghai")
        try:
            from zoneinfo import ZoneInfo

            dt = dt.astimezone(ZoneInfo(tz_name))
        except Exception:
            pass
        return dt.strftime(f"{tz_name}: %Y-%m-%d %H:%M:%S %A")

    reg.register(ToolSpec(
        name="current_time",
        description="获取当前日期和时间（支持 IANA 时区名，如 Asia/Shanghai）",
        parameters={
            "type": "object",
            "properties": {"timezone": {"type": "string", "maxLength": 64}},
        },
        handler=_now,
        permission="tool:time",
    ))

    async def _text_stats(args: dict[str, Any]) -> dict[str, Any]:
        t = args["text"]
        return {
            "chars": len(t),
            "chars_no_space": len(t.replace(" ", "").replace("\n", "")),
            "lines": t.count("\n") + 1 if t else 0,
            "sentences": len([s for s in re.split(r"[。！？!?\.]", t) if s.strip()]),
            "cjk_chars": len(re.findall(r"[一-鿿]", t)),
        }

    reg.register(ToolSpec(
        name="text_stats",
        description="统计文本的字数、汉字数、行数与句数",
        parameters={"type": "object", "properties": {"text": {"type": "string", "maxLength": 20000}}, "required": ["text"]},
        handler=_text_stats,
        permission="tool:text",
    ))

    if allowed_http_hosts:
        async def _http_get(args: dict[str, Any]) -> str:
            url = args["url"]
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme != "https" or parsed.hostname not in allowed_http_hosts:
                raise PermissionError(f"URL host not in allowlist {allowed_http_hosts}")
            async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
                resp = await client.get(url)
                return f"HTTP {resp.status_code}\n" + resp.text[:3500]

        reg.register(ToolSpec(
            name="http_fetch",
            description=f"获取允许域名（{', '.join(allowed_http_hosts)}）的 HTTPS 网页内容",
            parameters={"type": "object", "properties": {"url": {"type": "string", "pattern": "^https://"}}, "required": ["url"]},
            handler=_http_get,
            permission="tool:http",
            timeout_seconds=10.0,
        ))

    if memory_search_fn is not None:
        async def _mem(args: dict[str, Any]) -> Any:
            return memory_search_fn(args["query"])

        reg.register(ToolSpec(
            name="memory_search",
            description="检索当前用户的长期记忆",
            parameters={"type": "object", "properties": {"query": {"type": "string", "maxLength": 200}}, "required": ["query"]},
            handler=_mem,
            permission="memory:read",
        ))

    if reminder_fn is not None:
        async def _rem(args: dict[str, Any]) -> Any:
            return reminder_fn(args["when"], args["text"])

        reg.register(ToolSpec(
            name="create_reminder",
            description="为用户创建定时提醒，when 支持如 10m、2h、30s、HH:MM 或 ISO 时间",
            parameters={
                "type": "object",
                "properties": {
                    "when": {"type": "string", "maxLength": 64},
                    "text": {"type": "string", "maxLength": 300},
                },
                "required": ["when", "text"],
            },
            handler=_rem,
            permission="reminder:create",
        ))

    return reg
