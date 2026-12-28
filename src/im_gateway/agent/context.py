"""Multi-layer context assembly, token budgeting and rolling compaction."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from im_gateway.agent.memory import MemoryManager
from im_gateway.agent.persona import PersonaRegistry
from im_gateway.agent.tokenizer import estimate_tokens, split_sentences
from im_gateway.domain.messages import ChatMessage
from im_gateway.domain.sessions import Session


@dataclass
class BudgetPlan:
    total_tokens: int
    system_tokens: int = 0
    memory_tokens: int = 0
    summary_tokens: int = 0
    history_tokens: int = 0
    dropped_messages: int = 0


@dataclass
class AssembledContext:
    prompt: str
    plan: BudgetPlan
    used_history_messages: list[ChatMessage] = field(default_factory=list)


class ContextManager:
    """Builds the prompt from persona, memory, summary, history and user turn.

    Priority of retention when over budget:
        system/persona > pinned instructions > current user message >
        long-term memory > recent history > summary > older history
    """

    def __init__(
        self,
        *,
        personas: PersonaRegistry | None = None,
        memory_manager: MemoryManager | None = None,
        max_tokens: int = 80000,
        reserve_reply_tokens: int = 2000,
        history_keep_turns: int = 20,
    ) -> None:
        self.personas = personas or PersonaRegistry()
        self.memory_manager = memory_manager
        self.max_tokens = max_tokens
        self.reserve_reply_tokens = reserve_reply_tokens
        self.history_keep_turns = history_keep_turns

    def assemble(
        self,
        session: Session,
        user_text: str,
        *,
        extra_system: str = "",
        subject_id: str = "",
    ) -> AssembledContext:
        budget = self.max_tokens - self.reserve_reply_tokens
        persona = self.personas.get(session.context.persona)
        system_block = persona.render()
        if extra_system or session.context.system_prompt:
            system_block += "\n\n" + (extra_system or session.context.system_prompt)

        plan = BudgetPlan(total_tokens=budget)
        sys_tokens = estimate_tokens(system_block)
        plan.system_tokens = sys_tokens
        remaining = max(500, budget - sys_tokens)

        # 1. Long-term memory recall (allocate up to 10% of budget)
        mem_block = ""
        mem_tokens = 0
        if self.memory_manager is not None:
            sid = subject_id or session.chat_id
            hits = self.memory_manager.recall(
                scope="user", subject_id=sid, query=user_text, top_k=6
            )
            mem_block = self.memory_manager.format_context_block(hits)
            mem_tokens = min(estimate_tokens(mem_block), int(budget * 0.15))
            if mem_tokens < estimate_tokens(mem_block) and mem_block:
                mem_block = mem_block[: max(200, mem_tokens * 2)]
                mem_tokens = estimate_tokens(mem_block)
        plan.memory_tokens = mem_tokens
        remaining -= mem_tokens

        # 2. Rolling summary
        summary = session.context.summary
        sum_tokens = min(estimate_tokens(summary), int(budget * 0.15)) if summary else 0
        plan.summary_tokens = sum_tokens
        remaining -= sum_tokens

        # 3. User turn
        user_block = f"用户：{user_text}"
        user_tokens = estimate_tokens(user_block)
        remaining -= user_tokens

        # 4. Recent history (most recent turns first)
        history = session.messages[-self.history_keep_turns * 2 :]
        chosen: list[ChatMessage] = []
        hist_tokens = 0
        def _text_of(m: Any) -> str:
            if hasattr(m, "plain_text"):
                return str(m.plain_text)
            return str(getattr(m, "content", ""))

        for msg in reversed(history):
            content = _text_of(msg)
            role = str(getattr(msg, "role", "user"))
            label = "用户" if role == "user" else "助手"
            line = f"{label}：{content}"
            t = estimate_tokens(line)
            if hist_tokens + t <= remaining:
                chosen.append(msg)
                hist_tokens += t + 2
            else:
                break
        chosen.reverse()
        plan.history_tokens = hist_tokens
        plan.dropped_messages = len(history) - len(chosen)

        parts: list[str] = [system_block]
        if mem_block:
            parts.append(mem_block)
        if summary:
            # Trim summary text proportionally if estimated tokens exceeded cap
            if estimate_tokens(summary) > sum_tokens and sum_tokens > 50:
                summary = summary[: sum_tokens * 2]
            parts.append(f"前文摘要：\n{summary}")
        if chosen:
            lines = []
            for m in chosen:
                role = str(getattr(m, "role", "user"))
                content = _text_of(m)
                lines.append(("用户：" if role == "user" else "助手：") + content)
            parts.append("近期对话：\n" + "\n".join(lines))
        parts.append(user_block)
        parts.append("请回复：")

        return AssembledContext(prompt="\n\n".join(parts), plan=plan, used_history_messages=chosen)

    def compact_if_needed(self, session: Session, *, threshold_messages: int = 40) -> bool:
        """Fold older messages into rolling summary using extractive compression.

        Returns True if compaction happened. Uses a deterministic extractive
        summarizer (first/last key sentences per turn) so it never requires an
        extra LLM call that could itself fail or loop.
        """
        if len(session.messages) < threshold_messages:
            return False
        cutoff = max(1, len(session.messages) - self.history_keep_turns)
        old = session.messages[:cutoff]
        session.messages = session.messages[cutoff:]

        bullets: list[str] = []
        for m in old:
            role = str(getattr(m, "role", "user"))
            text = str(m.plain_text) if hasattr(m, "plain_text") else str(getattr(m, "content", ""))
            content = text.replace("\n", " ")
            sents = split_sentences(content)
            snippet = (sents[0] if sents else content)[:80]
            if len(content) > 80:
                snippet += "…"
            tag = "问" if role == "user" else "答"
            bullets.append(f"[{tag}] {snippet}")

        prior = session.context.summary + "\n" if session.context.summary else ""
        merged = prior + "\n".join(bullets[-24:])
        # Bound summary size
        if estimate_tokens(merged) > int(self.max_tokens * 0.12):
            merged = merged[-int(self.max_tokens * 0.25):]
        session.context.summary = merged.strip()
        session.touch()
        return True
