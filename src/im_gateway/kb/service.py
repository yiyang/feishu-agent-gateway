"""Knowledge Base service: ingestion, ACL, hybrid search and citation hygiene."""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

from im_gateway.domain.events import EventEnvelope
from im_gateway.kb.chunking import ChunkConfig, chunk_document
from im_gateway.kb.embeddings import EmbeddingProvider, make_embedding_provider_from_settings, pack_embedding
from im_gateway.kb.repository import KnowledgeRepository
from im_gateway.kb.retrieval import (
    HybridRanker,
    RankedCandidate,
    format_knowledge_context,
    format_source_footer,
    tokenize_kb,
    verify_and_strip_invalid_citations,
)
from im_gateway.media.documents import DocumentExtractError, extract_document


class KnowledgeBaseError(Exception):
    """User-facing domain error with HTTP-friendly status code."""

    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


class KnowledgeBaseService:
    """Coordinates chunking, embeddings, repository persistence and retrieval."""

    def __init__(
        self,
        repo: Any,
        *,
        settings: Any = None,
        embedder: EmbeddingProvider | None = None,
        threat_scanner: Any = None,
        ranker: HybridRanker | None = None,
        default_chunk_chars: int = 700,
        default_chunk_overlap: int = 100,
        max_document_chars: int = 500_000,
        default_top_k: int = 4,
        max_context_chars: int = 4500,
        auto_threat_scan: bool = True,
        default_visibility: str = "private",
    ) -> None:
        self.kb_repo = KnowledgeRepository(repo)
        self.embedder = embedder or make_embedding_provider_from_settings(settings)
        self.threat_scanner = threat_scanner
        self.ranker = ranker or HybridRanker()
        self.default_chunk_chars = default_chunk_chars
        self.default_chunk_overlap = default_chunk_overlap
        self.max_document_chars = max(1000, int(max_document_chars))
        self.default_top_k = max(1, int(default_top_k))
        self.max_context_chars = max(500, int(max_context_chars))
        self.auto_threat_scan = auto_threat_scan
        self.default_visibility = default_visibility

    # ---- Collection management ----------------------------------------------

    def create_collection(
        self,
        *,
        name: str,
        title: str = "",
        description: str = "",
        visibility: str | None = None,
        owner_id: str = "",
        acl: dict[str, Any] | None = None,
        chunk_chars: int | None = None,
        chunk_overlap: int | None = None,
        sender_id: str = "",
        is_admin: bool = False,
    ) -> dict[str, Any]:
        if not is_admin and visibility and visibility != "private" and visibility != "public":
            # Chat users may create private or public personal KBs; scoped ACLs are operator-managed
            visibility = "private"
        owner = owner_id or sender_id
        try:
            return self.kb_repo.create_collection(
                name=name, title=title or name, description=description,
                visibility=visibility or self.default_visibility, owner_id=owner,
                acl=acl, chunk_chars=chunk_chars or self.default_chunk_chars,
                chunk_overlap=chunk_overlap if chunk_overlap is not None else self.default_chunk_overlap,
            )
        except ValueError as exc:
            raise KnowledgeBaseError(str(exc), status_code=400) from exc

    def _resolve_readable_collection(
        self, collection_ref: str, *, sender_id: str = "", chat_id: str = "", roles: Any = (), is_admin: bool = False
    ) -> dict[str, Any]:
        col = self.kb_repo.get_collection(collection_ref)
        if col is None:
            raise KnowledgeBaseError(f"知识库不存在：{collection_ref}", status_code=404)
        if not is_admin and not self.kb_repo.can_read(col, sender_id=sender_id, chat_id=chat_id, roles=roles):
            # Do not leak private collection contents; respond with a uniform access message
            raise KnowledgeBaseError("你无权访问该知识库或知识库已停用", status_code=403)
        return col

    def _resolve_writable_collection(
        self, collection_ref: str, *, sender_id: str = "", is_admin: bool = False
    ) -> dict[str, Any]:
        col = self.kb_repo.get_collection(collection_ref)
        if col is None:
            raise KnowledgeBaseError(f"知识库不存在：{collection_ref}", status_code=404)
        if not self.kb_repo.can_write(col, sender_id=sender_id, is_admin=is_admin):
            raise KnowledgeBaseError("没有向该知识库写入的权限（仅所有者、编辑者或管理员可写入）", status_code=403)
        return col

    # ---- Ingestion ---------------------------------------------------------------

    def ingest_text(
        self,
        *,
        collection_ref: str,
        title: str,
        text: str,
        source_ref: str = "",
        tags: list[str] | None = None,
        sender_id: str = "",
        roles: Any = (),
        is_admin: bool = False,
        doc_id: str | None = None,
        mime: str = "text/plain",
        kind: str = "text",
        chunk_chars: int | None = None,
        chunk_overlap: int | None = None,
    ) -> dict[str, Any]:
        col = self._resolve_writable_collection(collection_ref, sender_id=sender_id, is_admin=is_admin)
        if not (text or "").strip():
            raise KnowledgeBaseError("知识库文本内容不能为空")
        if len(text) > self.max_document_chars:
            raise KnowledgeBaseError(
                f"文档过长（{len(text)} 字符），超过单文档上限 {self.max_document_chars} 字符，请拆分后导入"
            )
        cc = int(chunk_chars or col["chunk_chars"] or self.default_chunk_chars)
        co = int(chunk_overlap if chunk_overlap is not None else col["chunk_overlap"])
        try:
            cfg = ChunkConfig(max_chars=cc, overlap=co)
        except ValueError as exc:
            raise KnowledgeBaseError(f"分块参数错误：{exc}") from exc
        pieces = chunk_document(text, config=cfg)
        if not pieces:
            raise KnowledgeBaseError("文档未切分出有效内容块（可能全为空白字符）")

        # Batch embed (heading + body gives context-aware vectors)
        embed_inputs = [(p.heading + "\n" if p.heading else "") + p.text for p in pieces]
        try:
            vectors = self.embedder.embed(embed_inputs)
        except Exception as exc:
            raise KnowledgeBaseError(f"嵌入向量生成失败：{type(exc).__name__}: {exc}", status_code=502) from exc
        if len(vectors) != len(pieces):
            raise KnowledgeBaseError("嵌入向量数量与分块数量不一致", status_code=502)

        ingest_fp = hashlib.sha256(f"{cc}:{co}:{text}".encode("utf-8")).hexdigest()
        chunk_rows = []
        for p, vec in zip(pieces, vectors):
            kw_text = f"{p.heading} {p.text}" if p.heading else p.text
            keywords = " ".join(tokenize_kb(kw_text))
            meta = dict(p.metadata)
            if p.heading:
                meta["breadcrumb"] = p.heading
            chunk_rows.append({
                "chunk_index": p.index, "heading": p.heading, "text": p.text,
                "keywords": keywords, "start_char": p.start_char, "end_char": p.end_char,
                "token_estimate": p.token_estimate, "embedding": pack_embedding(vec), "metadata": meta,
            })

        doc_row, action = self.kb_repo.save_document_and_chunks(
            collection=col, doc_id=doc_id, source_ref=source_ref,
            title=(title or "未命名文档").strip()[:200], mime=mime or "text/plain", kind=kind or "text",
            content_sha256=ingest_fp, size_chars=len(text), tags=list(tags or []),
            created_by=sender_id, chunks=chunk_rows, status="ready",
        )
        return {
            "ok": True, "action": action, "doc_id": doc_row["doc_id"],
            "collection_id": col["collection_id"], "collection": col["name"],
            "title": doc_row["title"], "chunks": len(chunk_rows), "chars": len(text),
            "embedder": getattr(self.embedder, "name", type(self.embedder).__name__),
        }

    def ingest_bytes(
        self,
        *,
        collection_ref: str,
        data: bytes,
        filename: str,
        title: str = "",
        source_ref: str = "",
        tags: list[str] | None = None,
        sender_id: str = "",
        is_admin: bool = False,
    ) -> dict[str, Any]:
        try:
            ed = extract_document(data, filename)
        except DocumentExtractError as exc:
            raise KnowledgeBaseError(f"文档解析失败：{exc}", status_code=422) from exc
        if not (ed.text or "").strip():
            raise KnowledgeBaseError("文档未提取到可索引文本（可能是扫描件或空文件）", status_code=422)
        out = self.ingest_text(
            collection_ref=collection_ref, title=title or filename, text=ed.text,
            source_ref=source_ref or filename, tags=tags, sender_id=sender_id, is_admin=is_admin,
            mime=ed.mime, kind=ed.kind,
        )
        out["document_kind"] = ed.kind
        out["document_truncated"] = ed.truncated
        return out

    def delete_document(
        self, doc_ref: str, *, sender_id: str = "", is_admin: bool = False
    ) -> dict[str, Any]:
        doc = self.kb_repo.get_document(doc_ref)
        if doc is None:
            raise KnowledgeBaseError(f"文档不存在：{doc_ref}", status_code=404)
        col = self.kb_repo.get_collection(doc["collection_id"])
        if not is_admin and not self.kb_repo.can_write(col or {}, sender_id=sender_id):
            raise KnowledgeBaseError("没有删除该文档的权限", status_code=403)
        self.kb_repo.delete_document(doc["doc_id"])
        return {"ok": True, "deleted_doc_id": doc["doc_id"], "title": doc["title"]}

    # ---- Retrieval -----------------------------------------------------------------

    def search(
        self,
        query: str,
        *,
        sender_id: str = "",
        chat_id: str = "",
        roles: Any = (),
        collection_refs: list[str] | None = None,
        top_k: int | None = None,
        mmr: bool = True,
        max_context_chars: int | None = None,
        record_citations: bool = True,
        event_id: str = "",
        include_all: bool = False,
    ) -> dict[str, Any]:
        q = (query or "").strip()
        if not q:
            return self._empty_result(q)
        if include_all:
            accessible = self.kb_repo.list_collections(enabled_only=True, limit=500)
        else:
            accessible = self.kb_repo.accessible_collections(
                sender_id=sender_id, chat_id=chat_id, roles=roles
            )
        accessible_ids = {c["collection_id"] for c in accessible}
        allowed: list[str] = []
        if collection_refs:
            for ref in collection_refs:
                col = self.kb_repo.get_collection(ref)
                if col is not None and col["collection_id"] in accessible_ids and col["collection_id"] not in allowed:
                    allowed.append(col["collection_id"])
            # Never reveal names of collections user cannot access; just report how many allowed collections searched
        else:
            allowed = [c["collection_id"] for c in accessible]

        if not allowed:
            return self._empty_result(q, collections_searched=0)

        terms = tokenize_kb(q)
        candidates = self.kb_repo.fetch_candidate_chunks(allowed, terms)
        if not candidates:
            return self._empty_result(q, collections_searched=len(allowed))

        try:
            q_vec = self.embedder.embed([q])[0]
        except Exception:
            # Vector backend outage must not break lexical BM25 retrieval
            q_vec = []
        titles = self.kb_repo.doc_title_map([str(c.get("doc_id", "")) for c in candidates])
        ranked = self.ranker.rank(
            q, candidates, q_vec, top_k=max(1, min(20, int(top_k or self.default_top_k))),
            mmr=mmr, doc_titles=titles,
        )
        if not ranked:
            return self._empty_result(q, collections_searched=len(allowed))

        context, kept, blocked = format_knowledge_context(
            ranked,
            max_chars=int(max_context_chars or self.max_context_chars),
            threat_scanner=self.threat_scanner if self.auto_threat_scan else None,
        )
        # Resolve collection names for citation audit (only IDs already accessible)
        col_names = {c["collection_id"]: c["name"] for c in accessible if c["collection_id"] in set(allowed)}
        citation_rows: list[dict[str, Any]] = []
        hit_items: list[dict[str, Any]] = []
        for h in kept:
            cit_id = uuid.uuid4().hex
            citation_rows.append({
                "citation_id": cit_id, "event_id": event_id, "chat_id": chat_id,
                "sender_id": sender_id, "collection_id": h.chunk["collection_id"],
                "doc_id": h.chunk["doc_id"], "chunk_id": h.chunk["chunk_id"],
                "label": h.label, "score": h.final_score,
            })
            hit_items.append({
                "label": h.label, "citation_id": cit_id,
                "collection_id": h.chunk["collection_id"],
                "collection": col_names.get(h.chunk["collection_id"], ""),
                "doc_id": h.chunk["doc_id"], "title": h.doc_title or "未命名文档",
                "heading": h.chunk.get("heading", ""), "text": h.chunk.get("text", ""),
                "snippet": h.chunk.get("text", "")[:300],
                "start_char": h.chunk.get("start_char", 0), "end_char": h.chunk.get("end_char", 0),
                "score": round(h.final_score, 4), "bm25": h.bm25_raw, "cosine": h.cosine,
            })
        if record_citations:
            self.kb_repo.record_citations(citation_rows)
        return {
            "query": q, "count": len(hit_items), "hits": hit_items, "context": context,
            "source_footer": format_source_footer(kept), "blocked_chunks": blocked,
            "collections_searched": len(allowed),
        }

    @staticmethod
    def _empty_result(query: str, *, collections_searched: int = 0) -> dict[str, Any]:
        return {
            "query": query, "count": 0, "hits": [], "context": "", "source_footer": "",
            "blocked_chunks": 0, "collections_searched": collections_searched,
        }

    @staticmethod
    def clean_answer_citations(answer: str, search_result: dict[str, Any]) -> tuple[str, int]:
        labels = {h["label"] for h in search_result.get("hits", [])}
        pseudo = [RankedCandidate(chunk={}, label=lbl) for lbl in labels]
        return verify_and_strip_invalid_citations(answer, pseudo)

    # ---- Chat slash command --------------------------------------------------------

    def handle_slash(self, raw_args: str, event: EventEnvelope) -> str:
        text = (raw_args or "").strip()
        if not text or text.lower() in ("help", "帮助", "?"):
            return (
                "**知识库命令**\n"
                "- `/kb list`：查看你有权限访问的知识库\n"
                "- `/kb new <名称> [显示标题]`：创建个人知识库（默认仅自己可见）\n"
                "- `/kb add <名称> <文本内容>`：把文本写入你创建的知识库（同名重复添加同内容会自动去重）\n"
                "- `/kb docs <名称>`：查看知识库文档列表\n"
                "- `/kb search [名称] <问题>`：在指定或全部可访问知识库中检索资料\n"
                "- `/kb del <文档ID前6位以上>`：删除你知识库中的文档"
            )
        parts = text.split(maxsplit=2)
        sub = parts[0].lower()
        sid = event.sender_id

        if sub == "list":
            cols = self.kb_repo.accessible_collections(sender_id=sid, chat_id=event.chat_id)
            if not cols:
                return "当前没有你可以访问的知识库。可用 `/kb new 名称` 创建个人知识库。"
            lines = [f"可访问的知识库（{len(cols)} 个）："]
            for c in cols:
                tag = {"public": "公开", "private": "私有", "scoped": "授权范围"}.get(c["visibility"], c["visibility"])
                lines.append(f"- `{c['name']}`（{c['title']}，{tag}，文档 {c['doc_count']}，分块 {c['chunk_count']}）")
            return "\n".join(lines)

        if sub == "new":
            if len(parts) < 2:
                return "用法：`/kb new <名称> [显示标题]`（名称用字母数字或短横线，不含空格）"
            name = parts[1]
            title = parts[2] if len(parts) > 2 else name
            try:
                col = self.create_collection(
                    name=name, title=title, owner_id=sid, sender_id=sid, is_admin=False,
                )
            except KnowledgeBaseError as exc:
                return f"创建失败：{exc}"
            return f"已创建个人知识库 `{col['name']}`（{col['title']}）。用 `/kb add {col['name']} 要记录的资料内容` 写入内容。"

        if sub == "add":
            if len(parts) < 3 or not parts[2].strip():
                return "用法：`/kb add <名称> <要写入的知识文本>`"
            try:
                res = self.ingest_text(
                    collection_ref=parts[1], title=f"{parts[1]} 聊天记录入库", text=parts[2],
                    source_ref=f"slash-{uuid.uuid4().hex[:12]}", sender_id=sid, is_admin=False,
                )
            except KnowledgeBaseError as exc:
                return f"写入失败：{exc}"
            return f"已写入知识库 `{res['collection']}`：新增 {res['chunks']} 个分块（文档 `{res['doc_id'][:8]}`）。"

        if sub == "docs":
            if len(parts) < 2:
                return "用法：`/kb docs <名称>`"
            try:
                col = self._resolve_readable_collection(parts[1], sender_id=sid, chat_id=event.chat_id)
            except KnowledgeBaseError as exc:
                return str(exc)
            docs = self.kb_repo.list_documents(collection_id=col["collection_id"], limit=15)
            if not docs["items"]:
                return f"知识库 `{col['name']}` 暂无文档。"
            lines = [f"知识库 `{col['name']}` 文档（共 {docs['total']} 篇，显示前 {len(docs['items'])}）："]
            for d in docs["items"]:
                lines.append(f"- `{d['doc_id'][:8]}` 《{d['title']}》（{d['chunk_count']} 块 / {d['size_chars']} 字，{d['status']}）")
            return "\n".join(lines)

        if sub == "search":
            if len(parts) < 2:
                return "用法：`/kb search [知识库名称] <检索问题>`"
            refs: list[str] | None = None
            query = ""
            if len(parts) >= 3:
                cand_col = self.kb_repo.get_collection(parts[1])
                # If 2nd token is an existing collection name, search inside it; else treat parts[1..] as query
                if cand_col is not None and cand_col["collection_id"] in {
                    c["collection_id"] for c in self.kb_repo.accessible_collections(sender_id=sid, chat_id=event.chat_id)
                }:
                    refs, query = [parts[1]], parts[2]
                else:
                    query = text[len(parts[0]):].strip()
            else:
                query = parts[1]
            res = self.search(
                query, sender_id=sid, chat_id=event.chat_id, collection_refs=refs, top_k=3,
                event_id=event.event_id,
            )
            if res["count"] == 0:
                return f"在可访问的知识库中未找到与「{query}」相关的资料。"
            lines = [f"检索「{query}」找到 {res['count']} 条相关资料：", ""]
            for h in res["hits"]:
                sec = f" › {h['heading']}" if h["heading"] else ""
                lines.append(f"{h['label']} 《{h['title']}》{sec}（相关度 {h['score']:.2f}）\n{h['snippet']}")
            return "\n\n".join(lines)

        if sub in ("del", "delete"):
            if len(parts) < 2:
                return "用法：`/kb del <文档ID前6位以上>`"
            try:
                res = self.delete_document(parts[1], sender_id=sid, is_admin=False)
            except KnowledgeBaseError as exc:
                return f"删除失败：{exc}"
            return f"已删除文档《{res['title']}》（`{res['deleted_doc_id'][:8]}`）及其全部分块。"

        return f"未知的 `/kb` 子命令 `{sub}`。发送 `/kb help` 查看用法。"
