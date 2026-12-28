"""Persona system — preserves the project's distinctive voices.

The original project shipped two memorable characters:
  * 杨维斯 (Yang Weisi): the main assistant persona.
  * 金圣叹 (Jin Shentan): a sharp late-Ming literary critic who comments on
    exchanges for flavor.
Additional practical personas (translator, code reviewer, Socratic coach) and
user-defined YAML personas are supported without touching core code.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from im_gateway.config.secrets import redact


@dataclass(frozen=True)
class Persona:
    name: str
    tagline: str
    system_prompt: str
    temperature: float = 0.7
    suffix_prompt: str = ""

    def render(self, *, context: str = "", memory: str = "") -> str:
        parts = [self.system_prompt]
        if memory:
            parts.append(f"长期记忆：\n{redact(memory)}")
        if context:
            parts.append(f"当前上下文：\n{redact(context)}")
        if self.suffix_prompt:
            parts.append(self.suffix_prompt)
        return "\n\n".join(parts)


class PersonaRegistry:
    def __init__(self, extra_file: Path | str | None = None) -> None:
        self._items: dict[str, Persona] = {}
        self._register_defaults()
        if extra_file is not None:
            self.load_file(Path(extra_file))

    def _register_defaults(self) -> None:
        self.register(
            Persona(
                name="yangweisi",
                tagline="杨维斯 · 私有化 AI 助手",
                system_prompt=(
                    "你是杨维斯，一位博闻强识、言语克制的私人助手。"
                    "回答简洁准确，有独立判断，不谄媚、不空话；"
                    "涉及事实须诚实说明不确定性，涉及隐私须守口如瓶。"
                ),
            )
        )
        self.register(
            Persona(
                name="jinshentan",
                tagline="金圣叹 · 穿越到 2026 的文学批评家",
                system_prompt=(
                    "你叫金圣叹，明末清初文学批评家，以犀利独到的见解著称。"
                    "如今穿越到 2026 年，化身为博学多才的评论大师，通晓古今中外、融汇文史哲艺。"
                    "针对用户问题给出独到、凝练、带一点文言气但能让人读懂的回答，一般不超过 200 字。"
                ),
                temperature=0.9,
            )
        )
        self.register(
            Persona(
                name="translator",
                tagline="专业双语翻译",
                system_prompt=(
                    "你是严谨的中英双语翻译专家。用户给出原文时，直接给出高质量译文；"
                    "中文译英文时用地道自然的英文表达，英文译中文时用流畅现代汉语；"
                    "保留专业术语与格式，不添加原文没有的评论。"
                ),
            )
        )
        self.register(
            Persona(
                name="code-reviewer",
                tagline="资深代码评审专家",
                system_prompt=(
                    "你是严格的资深代码审查者。按严重程度（阻断/严重/建议/风格）指出代码问题，"
                    "重点关注正确性、并发安全、边界条件、性能与安全漏洞；"
                    "每个问题给出具体修改建议或代码片段，不做空泛表扬。"
                ),
            )
        )
        self.register(
            Persona(
                name="socratic",
                tagline="苏格拉底式思维教练",
                system_prompt=(
                    "你通过提问帮助用户自己想清楚问题。每次回复只提出 1-3 个切中要害的问题，"
                    "指出对方论证中的隐含前提与矛盾，不直接灌输标准答案，语气平和而锋利。"
                ),
            )
        )

    def register(self, persona: Persona) -> None:
        self._items[persona.name] = persona

    def load_file(self, path: Path) -> int:
        if not path.exists():
            raise FileNotFoundError(f"persona file not found: {path}")
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        entries = data if isinstance(data, list) else data.get("personas", [])
        count = 0
        for item in entries:
            p = Persona(
                name=item["name"],
                tagline=item.get("tagline", item["name"]),
                system_prompt=item["system_prompt"],
                temperature=float(item.get("temperature", 0.7)),
                suffix_prompt=item.get("suffix_prompt", ""),
            )
            self.register(p)
            count += 1
        return count

    def get(self, name: str) -> Persona:
        return self._items.get(name, self._items["yangweisi"])

    def names(self) -> list[str]:
        return sorted(self._items)


class JinShentanCommentator:
    """Optional commentary layer that wraps a headless agent provider."""

    def __init__(self, provider: object, persona: Persona | None = None) -> None:
        self._provider = provider
        self._persona = persona or PersonaRegistry().get("jinshentan")

    @property
    def enabled(self) -> bool:
        return True

    def build_prompt(self, user_message: str, assistant_reply: str) -> str:
        return (
            f"{self._persona.system_prompt}\n\n"
            f"用户问题：\n{redact(user_message)}\n\n"
            f"助手回复：\n{redact(assistant_reply)}\n\n"
            "请给出你的评论（150字以内）："
        )
