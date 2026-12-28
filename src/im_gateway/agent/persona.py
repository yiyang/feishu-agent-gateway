"""Persona system — preserves the project's distinctive voices.

The original project shipped two memorable characters:
  * 杨维斯 (Yang Weisi): the main assistant persona.
  * 金圣叹 (Jin Shentan): a sharp late-Ming literary critic who comments on
    exchanges for flavor.
Both are modeled here as first-class, configurable personas rather than being
buried inside prompt strings.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from im_gateway.config.secrets import redact


@dataclass(frozen=True)
class Persona:
    name: str
    tagline: str
    system_prompt: str
    temperature: float = 0.7

    def render(self, *, context: str = "", memory: str = "") -> str:
        parts = [self.system_prompt]
        if memory:
            parts.append(f"长期记忆：\n{redact(memory)}")
        if context:
            parts.append(f"当前上下文：\n{redact(context)}")
        return "\n\n".join(parts)


class PersonaRegistry:
    def __init__(self) -> None:
        self._items: dict[str, Persona] = {}
        self._register_defaults()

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
                    "针对用户问题与助手回复，给出一段短评：或点评机锋，或补足掌故，"
                    "文风凝练带一点文言气，但须让人读懂，不超过 150 字。"
                ),
                temperature=0.9,
            )
        )

    def register(self, persona: Persona) -> None:
        self._items[persona.name] = persona

    def get(self, name: str) -> Persona:
        return self._items.get(name, self._items["yangweisi"])

    def names(self) -> list[str]:
        return sorted(self._items)


class JinShentanCommentator:
    """Optional commentary layer that wraps a headless agent provider."""

    def __init__(self, provider: object, persona: Persona) -> None:
        self._provider = provider
        self._persona = persona

    @property
    def enabled(self) -> bool:
        return True

    def build_prompt(self, user_message: str, assistant_reply: str) -> str:
        return (
            f"{self._persona.system_prompt}\n\n"
            f"用户问题：\n{redact(user_message)}\n\n"
            f"助手回复：\n{redact(assistant_reply)}\n\n"
            "请给出你的评论："
        )
