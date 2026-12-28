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
    truncated_messages: int = 0


def truncate_to_tokens(text: str, max_tokens: int, *, keep_tail: bool = False, marker: str = "…") -> str:
    """Trim text to fit a real ``estimate_tokens`` budget via binary search.

    Unlike ``text[:tokens * 2]`` slicing (which over-allocates CJK text by up to
    2x), this respects the estimator directly and never returns over-budget text.
    ``keep_tail=True`` preserves the most recent lines/characters (for summaries).
    """
    if max_tokens <= 0 or not text:
        return ""
    if estimate_tokens(text) <= max_tokens:
        return text

    def _render(n: int) -> str:
        if n <= 0:
            return ""
        piece = text[-n:] if keep_tail else text[:n]
        return (piece + marker) if not keep_tail else (marker + piece)

    lo, hi = 0, len(text)
    best = ""
    while lo <= hi:
        mid = (lo + hi) // 2
        cand = _render(mid)
        if estimate_tokens(cand) <= max_tokens:
            best = cand
            lo = mid + 1
        else:
            hi = mid - 1
    # Linear guard against non-strict monotonicity edge cases of token estimator
    while best and estimate_tokens(best) > max_tokens:
        n = max(0, len(best) - max(4, len(best) // 10))
        best = _render(n)
    return best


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
            mem_cap = max(60, int(budget * 0.15))
            mem_block = truncate_to_tokens(mem_block, mem_cap)
            mem_tokens = estimate_tokens(mem_block)
        plan.memory_tokens = mem_tokens
        remaining -= mem_tokens

        # 2. Rolling summary (token-accurate budget, keep most recent summary lines)
        summary = session.context.summary
        sum_cap = max(60, int(budget * 0.15))
        if summary and estimate_tokens(summary) > sum_cap:
            summary = truncate_to_tokens(summary, sum_cap, keep_tail=True)
        sum_tokens = estimate_tokens(summary) if summary else 0
        plan.summary_tokens = sum_tokens
        remaining -= sum_tokens

        # 3. User turn
        user_block = f"用户：{user_text}"
        user_tokens = estimate_tokens(user_block)
        remaining = max(0, remaining - user_tokens)

        # 4. Recent history (most recent turns first). A single oversized message
        # must NOT abort scanning of all older smaller messages: skip what cannot
        # fit, and include at most one token-truncated message from the newest turn.
        history = session.messages[-self.history_keep_turns * 2 :]
        chosen: list[ChatMessage] = []
        chosen_texts: list[str] = []
        hist_tokens = 0
        truncated_count = 0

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
            if hist_tokens + t + 2 <= remaining:
                chosen.append(msg)
                chosen_texts.append(line)
                hist_tokens += t + 2
                continue
            avail = remaining - hist_tokens - 4
            if truncated_count == 0 and not chosen and avail >= 80:
                trimmed = truncate_to_tokens(content, avail, keep_tail=False, marker="…[截断]")
                new_line = f"{label}：{trimmed}"
                nt = estimate_tokens(new_line)
                if trimmed and nt + hist_tokens <= remaining:
                    proxy = ChatMessage.from_text(
                        str(getattr(msg, "message_id", "") or "trimmed"), role, trimmed
                    )
                    chosen.append(proxy)
                    chosen_texts.append(new_line)
                    hist_tokens += nt + 2
                    truncated_count += 1
            # Continue scanning older messages rather than breaking out early

        chosen.reverse()
        chosen_texts.reverse()
        plan.history_tokens = hist_tokens
        plan.dropped_messages = len(history) - len(chosen)
        plan.truncated_messages = truncated_count

        parts: list[str] = [system_block]
        if mem_block:
            parts.append(mem_block)
        if summary:
            parts.append(f"前文摘要：\n{summary}")
        if chosen_texts:
            parts.append("近期对话：\n" + "\n".join(chosen_texts))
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
        # Hysteresis: retain at most 75% of the trigger threshold (and within the
        # history_keep_turns window) so compaction does not re-trigger every turn.
        keep_messages = min(max(2, self.history_keep_turns * 2), max(2, int(threshold_messages * 0.75)))
        cutoff = max(1, len(session.messages) - keep_messages)
        # Align cutoff forward to a user message so the retained window never
        # starts with an orphaned assistant reply. If that would fold everything,
        # fall back to the last user message boundary (leaving at least 1 message).
        n = len(session.messages)
        probe = cutoff
        while probe < n - 1 and str(getattr(session.messages[probe], "role", "")) != "user":
            probe += 1
        if probe < n - 1:
            cutoff = probe
        elif str(getattr(session.messages[cutoff], "role", "")) != "user":
            last_user = max(
                (i for i in range(1, n - 1) if str(getattr(session.messages[i], "role", "")) == "user"),
                default=1,
            )
            cutoff = last_user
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
        # Bound summary by real token budget (not char slice), keeping recent lines
        sum_budget = max(200, int(self.max_tokens * 0.12))
        merged = truncate_to_tokens(merged, sum_budget, keep_tail=True)
        if merged.startswith("…") and "\n" in merged[1:]:
            nl = merged.find("\n", 1)
            if nl <= len(merged) // 2:
                merged = "…\n" + merged[nl + 1:]
        session.context.summary = merged.strip()
        session.touch()
        return True
