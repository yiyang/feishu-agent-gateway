"""Built-in self-contained plugins installable into a plugin directory.

Each built-in is real standalone plugin source that passes ``check_source``
and can run either in-process (``PluginLoader``) or isolated subprocesses
(``SandboxedPluginLoader``).
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from im_gateway.plugins.classic_quotes import CLASSIC_QUOTES


_JINSHENTAN_MAIN = '''
from im_gateway.plugins.sdk import PluginBase
import hashlib

_OPENERS = [
    "此一机锋，不在字面，全在骨力。",
    "读者于此处只作平常看，殊不知正是作者用血泪处。",
    "笔底有千钧，出口却只用三分力，妙极。",
    "此话若轻轻放过，便辜负了作者一段精神。",
    "句句是刀，刀刀见血，然而看他又似闲闲说来。",
    "古人论文有‘东海扬波’之评，此语差近之。",
]

_CLOSERS = [
    "天下文章本无二理，只是多了一层诚意。",
    "若问妙处何在？妙在不直说。",
    "由此观之，聪明人多，肯下笨功夫者少。",
    "看文要看出精神来，不可只看字面热闹。",
    "此一着若无人道破，千古都被瞒过。",
    "留得三分不说尽，方是文章有余味处。",
]

_TOPICS = [
    ("荒唐", "世人笑其荒唐，岂知荒唐处正是冷眼观世之语。"),
    ("算法", "以算法裁度文章，譬如以衡器称量春风，非不精也，奈无味何。"),
    ("模型", "模型不过代笔之仆，主脑不清，仆虽巧亦徒然。"),
    ("写", "文字最欺不得人，笔下苟且处，读者一眼便看穿。"),
    ("人", "人字两笔，一撇是自己，一捺是众人；只顾一撇者，立不住。"),
]

class JinShentanPlugin(PluginBase):
    @property
    def name(self): return "jinshentan"

    def can_handle(self, event):
        t = (event.text or "").strip()
        return t.startswith("/jinshentan") or t.startswith("金圣叹")

    def handle(self, event, ctx):
        t = (event.text or "").strip()
        for prefix in ("/jinshentan", "金圣叹"):
            if t.startswith(prefix):
                t = t[len(prefix):].strip(" :：，,")
                break
        if not t:
            return "【金圣叹曰】拿一段文字来，我与你批个明白。可发 `/jinshentan <你的话或文字>`。"
        digest = hashlib.md5(t.encode("utf-8")).digest()
        opener = _OPENERS[digest[0] % len(_OPENERS)]
        closer = _CLOSERS[digest[1] % len(_CLOSERS)]
        topic_line = ""
        for kw, line in _TOPICS:
            if kw in t:
                topic_line = line
                break
        body = t[:60] + ("…" if len(t) > 60 else "")
        reply = f"**金圣叹批：**\\n> {body}\\n\\n{opener}{topic_line}{closer}"
        ctx.emit_reply(reply)
        return reply
'''


_CLASSIC_QUOTES_MAIN = (
    "from im_gateway.plugins.sdk import PluginBase\n"
    "import hashlib\n\n"
    "QUOTES = " + repr(CLASSIC_QUOTES[:120]) + "\n\n"
    + '''class ClassicQuotesPlugin(PluginBase):
    @property
    def name(self): return "classic-quotes"

    def can_handle(self, event):
        t = (event.text or "").strip()
        return t.startswith("/quote") or t in ("名言", "每日名言", "来句名言")

    def handle(self, event, ctx):
        t = (event.text or "").strip()
        seed = int(hashlib.sha256(t.encode("utf-8")).hexdigest()[:8], 16)
        quote, author, source = QUOTES[seed % len(QUOTES)]
        if t.startswith("/quote") and len(t) > 6:
            kw = t[6:].strip()
            matches = [q for q in QUOTES if kw in q[0] or kw in q[1]]
            if matches:
                quote, author, source = matches[0]
        reply = f"「{quote}」\\n\\n—— {author}《{source}》"
        ctx.emit_reply(reply)
        return reply
'''
)


_KEYWORD_AUTOREPLY_MAIN = '''from im_gateway.plugins.sdk import PluginBase

DEFAULT_RULES = [
    {"keyword": "在吗", "reply": "在的。有事直接说，不用寒暄。"},
    {"keyword": "你好", "reply": "你好！有什么我可以帮你的？发送 /help 查看可用能力。"},
    {"keyword": "谢谢", "reply": "不客气。"},
]

class KeywordReplyPlugin(PluginBase):
    def __init__(self):
        self._rules_cache = None
    @property
    def name(self): return "keyword-autoreply"

    def _rules(self, ctx):
        rules = ctx.storage.get("rules")
        return rules if isinstance(rules, list) else DEFAULT_RULES

    def can_handle(self, event):
        t = (event.text or "").strip()
        if not t: return False
        rules = self._rules_cache or DEFAULT_RULES
        return any(isinstance(r, dict) and r.get("keyword") and r["keyword"] in t for r in rules)

    def on_load(self, ctx):
        self._rules_cache = ctx.storage.get("rules") if isinstance(ctx.storage.get("rules"), list) else DEFAULT_RULES

    def handle(self, event, ctx):
        t = (event.text or "").strip()
        for rule in self._rules(ctx):
            if isinstance(rule, dict) and rule.get("keyword") and rule["keyword"] in t:
                reply = str(rule.get("reply", ""))
                if reply:
                    return reply
        return None
'''


_TEXT_TOOLBOX_MAIN = '''from im_gateway.plugins.sdk import PluginBase
import base64
import hashlib
import uuid

class TextToolboxPlugin(PluginBase):
    @property
    def name(self): return "text-toolbox"

    def can_handle(self, event):
        t = (event.text or "").strip()
        return any(t.startswith(p) for p in ("/hash", "/base64", "/unbase64", "/uuid"))

    def handle(self, event, ctx):
        t = (event.text or "").strip()
        parts = t.split(maxsplit=2)
        cmd = parts[0].lower()
        if cmd == "/uuid":
            return str(uuid.uuid4())
        if cmd in ("/base64", "/unbase64"):
            data = parts[1] if len(parts) > 1 else ""
            if not data:
                return f"用法：`{cmd} <文本>`"
            try:
                if cmd == "/base64":
                    return base64.b64encode(data.encode("utf-8")).decode("ascii")
                pad = "=" * (-len(data) % 4)
                return base64.b64decode(data + pad).decode("utf-8")
            except Exception as exc:
                return f"Base64 转换失败：{exc}"
        if cmd == "/hash":
            algo = parts[1].lower() if len(parts) > 1 else "sha256"
            text = parts[2] if len(parts) > 2 else ""
            if not text:
                return "用法：`/hash [sha256|sha1|md5] <文本>`"
            if algo not in ("sha256", "sha1", "md5", "sha512"):
                return "支持的算法：sha256, sha1, md5, sha512"
            h = hashlib.new(algo, text.encode("utf-8")).hexdigest()
            return f"`{algo}`\\n`{h}`"
        return None
'''


_SENSITIVE_GUARD_MAIN = '''from im_gateway.plugins.sdk import PluginBase

DEFAULT_BANNED = ["代开发票", "枪支出售", "赌博平台", "银行卡洗钱"]

class SensitiveGuardPlugin(PluginBase):
    def __init__(self):
        self.rules = {}

    @property
    def name(self): return "sensitive-guard"

    def on_load(self, ctx):
        self.rules = ctx.storage.get("config") or {}

    def can_handle(self, event):
        t = (event.text or "")
        banned = self.rules.get("banned_words") or DEFAULT_BANNED
        return any(w in t for w in banned if w)

    def handle(self, event, ctx):
        return "抱歉，该消息触发了安全合规过滤规则，无法处理。"
'''


_HEALTH_ECHO_MAIN = '''from im_gateway.plugins.sdk import PluginBase

class HealthEchoPlugin(PluginBase):
    @property
    def name(self): return "health-echo"

    def can_handle(self, event):
        t = (event.text or "").strip()
        return t in ("ping", "/ping") or t.startswith("/echo")

    def handle(self, event, ctx):
        t = (event.text or "").strip()
        if t in ("ping", "/ping"):
            return "pong 🏓 (gateway alive)"
        parts = t.split(maxsplit=1)
        return parts[1] if len(parts) > 1 else "echo"
'''


_LOCAL_SUMMARY_MAIN = '''from im_gateway.plugins.sdk import PluginBase

class LocalSummaryPlugin(PluginBase):
    @property
    def name(self): return "local-summary"

    def can_handle(self, event):
        t = (event.text or "").strip()
        return t.startswith("/summary") or t.startswith("总结一下：")

    def handle(self, event, ctx):
        t = (event.text or "").strip()
        for p in ("/summary", "总结一下："):
            if t.startswith(p):
                t = t[len(p):].strip(" :：")
                break
        if len(t) < 20:
            return "文本太短，不需要摘要。把长文发给我并加 `/summary` 前缀即可本地提取要点。"
        sentences = [s.strip() for s in t.replace("\\n", "。").split("。") if s.strip()]
        scored = []
        for idx, s in enumerate(sentences):
            # Position prior (lead bias) + numeric info density + length balance
            pos_w = 1.3 if idx == 0 else (1.1 if idx < len(sentences) * 0.3 else 0.9)
            digits = sum(ch.isdigit() for ch in s)
            len_w = 1.0 if 15 <= len(s) <= 120 else 0.7
            scored.append((pos_w * len_w + min(digits, 10) * 0.05, idx, s))
        scored.sort(key=lambda x: -x[0])
        top = sorted(scored[:3], key=lambda x: x[1])
        bullets = "\\n".join(f"{i+1}. {s}。" for i, (_, _, s) in enumerate(top))
        return f"**本地要点摘要（共 {len(sentences)} 句，提取前 {len(top)} 句）**\\n\\n{bullets}"
'''


_MATH_HELPER_MAIN = '''from im_gateway.plugins.sdk import PluginBase

def _tokenize(expr):
    tokens, i, n = [], 0, len(expr)
    while i < n:
        ch = expr[i]
        if ch in " \\t\\r\\n":
            i += 1
            continue
        if ch.isdigit() or (ch == "." and i + 1 < n and expr[i + 1].isdigit()):
            j = i
            while j < n and (expr[j].isdigit() or expr[j] == "."):
                j += 1
            if j < n and expr[j] in "eE":
                j += 1
                if j < n and expr[j] in "+-":
                    j += 1
                while j < n and expr[j].isdigit():
                    j += 1
            tokens.append(("num", float(expr[i:j])))
            i = j
            continue
        if ch in "+-*/%()":
            op = ch
            if (ch == "*" or ch == "/") and i + 1 < n and expr[i + 1] == ch:
                op = ch * 2
                i += 1
            tokens.append(("op", op))
            i += 1
            continue
        raise ValueError("bad char")
    return tokens

def _calc(expr):
    toks = _tokenize(expr)
    pos = [0]
    def peek():
        return toks[pos[0]][1] if pos[0] < len(toks) else None
    def eat():
        t = toks[pos[0]][1]
        pos[0] += 1
        return t
    def primary():
        if peek() == "(":
            eat()
            v = expr_add()
            if peek() != ")":
                raise ValueError("missing )")
            eat()
            return v
        if pos[0] < len(toks) and toks[pos[0]][0] == "num":
            return eat()
        raise ValueError("expected number")
    def unary():
        t = peek()
        if t == "-":
            eat()
            return -unary()
        if t == "+":
            eat()
            return unary()
        return primary()
    def power():
        base = unary()
        if peek() == "**":
            eat()
            exp = power()
            if abs(exp) > 64:
                raise ValueError("exponent too large")
            return base ** exp
        return base
    def term():
        v = power()
        while peek() in ("*", "/", "//", "%"):
            op = eat()
            r = power()
            if op == "*": v = v * r
            elif op == "/": v = v / r
            elif op == "//": v = v // r
            else: v = v % r
        return v
    def expr_add():
        v = term()
        while peek() in ("+", "-"):
            op = eat()
            r = term()
            v = v + r if op == "+" else v - r
        return v
    result = expr_add()
    if pos[0] != len(toks):
        raise ValueError("trailing tokens")
    return result

class MathHelperPlugin(PluginBase):
    @property
    def name(self): return "math-helper"

    def can_handle(self, event):
        t = (event.text or "").strip()
        return t.startswith("/calc") or t.startswith("计算：") or t.startswith("计算 ")

    def handle(self, event, ctx):
        t = (event.text or "").strip()
        for p in ("/calc", "计算：", "计算 "):
            if t.startswith(p):
                t = t[len(p):].strip()
                break
        expr = t.replace("×", "*").replace("÷", "/").replace("−", "-")
        if len(expr) > 200:
            return "算式太长（上限 200 字符）"
        try:
            val = _calc(expr)
            if isinstance(val, float):
                if abs(val) > 1e100: raise ValueError("overflow")
                val = round(val, 8)
            return f"`{t}` = **{val}**"
        except Exception:
            return "无法识别该算式（支持 + - * / // % ** 与括号）"
'''


BUILTIN_PLUGINS: dict[str, dict[str, str]] = {
    "jinshentan": {
        "main.py": _JINSHENTAN_MAIN,
        "manifest": yaml.safe_dump({
            "name": "jinshentan",
            "version": "1.0.0",
            "description": "金圣叹犀利短评（金圣叹人设外延）",
            "permissions": ["message:send"],
            "triggers": ["/jinshentan", "金圣叹"],
            "enabled": True,
        }, allow_unicode=True),
    },
    "classic-quotes": {
        "main.py": _CLASSIC_QUOTES_MAIN,
        "manifest": yaml.safe_dump({
            "name": "classic-quotes",
            "version": "1.0.0",
            "description": "中华经典名言/名句检索与随机推荐",
            "permissions": ["message:send"],
            "triggers": ["/quote", "名言"],
            "enabled": True,
        }, allow_unicode=True),
    },
    "keyword-autoreply": {
        "main.py": _KEYWORD_AUTOREPLY_MAIN,
        "manifest": yaml.safe_dump({
            "name": "keyword-autoreply",
            "version": "1.0.0",
            "description": "关键词自动回复规则",
            "permissions": ["message:send", "storage:rw"],
            "enabled": True,
        }, allow_unicode=True),
    },
    "text-toolbox": {
        "main.py": _TEXT_TOOLBOX_MAIN,
        "manifest": yaml.safe_dump({
            "name": "text-toolbox",
            "version": "1.0.0",
            "description": "哈希/Base64/UUID 小工具",
            "permissions": ["message:send"],
            "enabled": True,
        }, allow_unicode=True),
    },
    "sensitive-guard": {
        "main.py": _SENSITIVE_GUARD_MAIN,
        "manifest": yaml.safe_dump({
            "name": "sensitive-guard",
            "version": "1.0.0",
            "description": "敏感词合规护栏",
            "permissions": ["message:send"],
            "enabled": False,
        }, allow_unicode=True),
    },
    "health-echo": {
        "main.py": _HEALTH_ECHO_MAIN,
        "manifest": yaml.safe_dump({
            "name": "health-echo",
            "version": "1.0.0",
            "description": "ping/pong 探活与回声插件",
            "permissions": ["message:send"],
            "enabled": True,
        }, allow_unicode=True),
    },
    "local-summary": {
        "main.py": _LOCAL_SUMMARY_MAIN,
        "manifest": yaml.safe_dump({
            "name": "local-summary",
            "version": "1.0.0",
            "description": "纯本地无模型文本要点摘要",
            "permissions": ["message:send"],
            "enabled": True,
        }, allow_unicode=True),
    },
    "math-helper": {
        "main.py": _MATH_HELPER_MAIN,
        "manifest": yaml.safe_dump({
            "name": "math-helper",
            "version": "1.0.0",
            "description": "安全四则运算计算器",
            "permissions": ["message:send"],
            "enabled": True,
        }, allow_unicode=True),
    },
}


def install_builtin_plugins(
    target_dir: Path, *, only: list[str] | None = None, enable_disabled: bool = False
) -> list[str]:
    target_dir = Path(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    installed: list[str] = []
    for name, bundle in BUILTIN_PLUGINS.items():
        if only is not None and name not in only:
            continue
        folder = target_dir / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "main.py").write_text(bundle["main.py"].strip() + "\n", encoding="utf-8")
        manifest_text = bundle["manifest"]
        if enable_disabled and "enabled: false" in manifest_text:
            manifest_text = manifest_text.replace("enabled: false", "enabled: true")
        (folder / "plugin.yaml").write_text(manifest_text, encoding="utf-8")
        installed.append(name)
    return sorted(installed)
