"""Feishu interactive card builder (schema 2.0 & legacy 1.0 compatibility).

Provides typed component builders with validation so bots never emit malformed
card JSON. Includes markdown text, dividers, columns, tables (simplified via
markdown), buttons, overflow menus, select menus, input fields, collapsible
panels and streaming text elements.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Literal

ColorName = Literal[
    "blue", "wathet", "turquoise", "green", "yellow", "orange",
    "red", "carmine", "violet", "purple", "indigo", "grey", "default",
]

ELEMENT_TAG_MAX = 100


class CardValidationError(ValueError):
    pass


def _validate_text(text: str, limit: int = 3000) -> None:
    if not text:
        raise CardValidationError("card text must not be empty")
    if len(text) > limit:
        raise CardValidationError(f"card text exceeds {limit} chars ({len(text)})")


@dataclass
class Button:
    text: str
    action_type: str = "callback"  # callback | url | multi_url | form_submit
    value: dict[str, Any] | None = None
    url: str = ""
    style: str = "default"  # default | primary | danger
    disabled: bool = False
    confirm: tuple[str, str] | None = None  # (title, text)

    def to_dict(self) -> dict[str, Any]:
        _validate_text(self.text, 100)
        btn: dict[str, Any] = {
            "tag": "button",
            "text": {"tag": "plain_text", "content": self.text},
            "type": self.style,
        }
        if self.disabled:
            btn["disabled"] = True
        behaviors: list[dict[str, Any]] = []
        if self.action_type == "url" and self.url:
            behaviors.append({"type": "open_url", "default_url": self.url})
        elif self.value is not None:
            behaviors.append({"type": "callback", "value": self.value})
        if behaviors:
            btn["behaviors"] = behaviors
        if self.confirm:
            btn["confirm"] = {
                "title": {"tag": "plain_text", "content": self.confirm[0]},
                "text": {"tag": "plain_text", "content": self.confirm[1]},
            }
        return btn


@dataclass
class SelectOption:
    text: str
    value: str

    def to_dict(self) -> dict[str, Any]:
        return {"text": {"tag": "plain_text", "content": self.text}, "value": self.value}


class CardBuilder:
    """Fluent builder for Feishu card JSON schema 2.0."""

    def __init__(
        self,
        *,
        title: str = "",
        subtitle: str = "",
        template: str = "blue",
        header_icon: str = "",
        enable_forward: bool = True,
        update_multi: bool = True,
        schema_version: str = "2.0",
    ) -> None:
        if template not in ("blue", "wathet", "turquoise", "green", "yellow", "orange",
                            "red", "carmine", "violet", "purple", "indigo", "grey", "default"):
            raise CardValidationError(f"unknown header template color: {template}")
        self.title = title
        self.subtitle = subtitle
        self.template = template
        self.header_icon = header_icon
        self.enable_forward = enable_forward
        self.update_multi = update_multi
        self.schema_version = schema_version
        self.elements: list[dict[str, Any]] = []
        self.actions: list[Button | dict[str, Any]] = []
        self._action_tag_names: list[str] = []

    # ---- structural elements --------------------------------------------
    def markdown(self, content: str, *, text_size: str = "normal", max_lines: int | None = None) -> CardBuilder:
        _validate_text(content, 30000)
        el: dict[str, Any] = {
            "tag": "markdown",
            "content": content,
            "text_size": text_size,
        }
        if max_lines is not None and max_lines > 0:
            el["max_lines"] = max_lines
        self.elements.append(el)
        return self

    def text(self, content: str, *, color: ColorName = "default", bold: bool = False) -> CardBuilder:
        _validate_text(content)
        el: dict[str, Any] = {
            "tag": "div",
            "text": {"tag": "plain_text", "content": content},
            "text_color": color,
        }
        if bold:
            el["text"] = {"tag": "lark_md", "content": f"**{content}**"}
        self.elements.append(el)
        return self

    def divider(self) -> CardBuilder:
        self.elements.append({"tag": "hr"})
        return self

    def note(self, text: str, *, icon: str = "info_outlined") -> CardBuilder:
        _validate_text(text)
        self.elements.append({
            "tag": "markdown",
            "content": f"<font color='grey'>{text}</font>",
            "text_size": "notation",
            "icon": {"tag": "standard_icon", "token": icon} if icon else None,
        })
        # Clean None icon
        self.elements[-1] = {k: v for k, v in self.elements[-1].items() if v is not None}
        return self

    def columns(self, columns: list[tuple[int, str]], *, flex_mode: str = "bisect") -> CardBuilder:
        """Create a multi-column layout. ``columns`` is [(weight, markdown), ...]."""
        if not columns:
            raise CardValidationError("columns cannot be empty")
        col_els = []
        for weight, content in columns:
            if weight <= 0:
                raise CardValidationError("column weight must be positive")
            col_els.append({
                "tag": "column",
                "width": "weighted",
                "weight": weight,
                "vertical_align": "top",
                "elements": [{"tag": "markdown", "content": content}],
            })
        self.elements.append({
            "tag": "column_set",
            "flex_mode": flex_mode,
            "columns": col_els,
        })
        return self

    def table(self, headers: list[str], rows: list[list[str]], *, page_size: int = 10) -> CardBuilder:
        if not headers or len(headers) > 10:
            raise CardValidationError("table needs 1..10 headers")
        cols = [{"name": f"c{i}", "display_name": h, "data_type": "text", "width": "auto"}
                for i, h in enumerate(headers)]
        data = []
        for row in rows:
            if len(row) != len(headers):
                raise CardValidationError("row length must match headers length")
            data.append({f"c{i}": cell for i, cell in enumerate(row)})
        self.elements.append({
            "tag": "table",
            "page_size": page_size,
            "row_height": "low",
            "header_style": {"text_align": "left", "text_size": "normal", "background_style": "grey"},
            "columns": cols,
            "rows": data,
        })
        return self

    def collapsible(self, title: str, markdown_body: str, *, expanded: bool = False) -> CardBuilder:
        self.elements.append({
            "tag": "collapsible_panel",
            "expanded": expanded,
            "header": {
                "title": {"tag": "plain_text", "content": title},
                "vertical_align": "center",
            },
            "border": {"color": "grey", "corner_radius": "5px"},
            "elements": [{"tag": "markdown", "content": markdown_body}],
        })
        return self

    # ---- interactive inputs ---------------------------------------------
    def button_group(self, buttons: list[Button], *, layout: str = "default") -> CardBuilder:
        if not buttons:
            raise CardValidationError("button group cannot be empty")
        if len(buttons) > 5 and layout == "default":
            raise CardValidationError("at most 5 buttons in default horizontal layout")
        self.elements.append({
            "tag": "action",
            "layout": layout,
            "actions": [b.to_dict() if isinstance(b, Button) else b for b in buttons],
        })
        return self

    def add_button(self, button: Button) -> CardBuilder:
        self.actions.append(button)
        return self

    def input_field(self, name: str, placeholder: str, *, default: str = "", required: bool = False) -> CardBuilder:
        if not name or len(name) > 100:
            raise CardValidationError("input name is required and <= 100 chars")
        el: dict[str, Any] = {
            "tag": "input",
            "name": name,
            "placeholder": {"tag": "plain_text", "content": placeholder},
            "required": required,
        }
        if default:
            el["default_value"] = default[:2000]
        self.elements.append(el)
        self._action_tag_names.append(name)
        return self

    def select_menu(self, name: str, placeholder: str, options: list[SelectOption], *, multi: bool = False) -> CardBuilder:
        if not options or len(options) > 100:
            raise CardValidationError("select menu requires 1..100 options")
        self.elements.append({
            "tag": "multi_select_static" if multi else "select_static",
            "name": name,
            "placeholder": {"tag": "plain_text", "content": placeholder},
            "options": [o.to_dict() for o in options],
        })
        self._action_tag_names.append(name)
        return self

    # ---- build & serialize ----------------------------------------------
    def build(self) -> dict[str, Any]:
        if self.actions and not any(e.get("tag") == "action" for e in self.elements):
            self.button_group(self.actions)
            self.actions = []
        header: dict[str, Any] = {
            "title": {"tag": "plain_text", "content": self.title or " "},
            "template": self.template,
        }
        if self.subtitle:
            header["subtitle"] = {"tag": "plain_text", "content": self.subtitle}
        body: dict[str, Any] = {
            "direction": "vertical",
            "padding": "12px 12px 12px 12px",
            "elements": self.elements or [{"tag": "markdown", "content": "(empty)"}],
        }
        return {
            "schema": self.schema_version,
            "config": {
                "update_multi": self.update_multi,
                "enable_forward": self.enable_forward,
                "width_mode": "fill",
            },
            "header": header,
            "body": body,
        }

    def to_json(self) -> str:
        return json.dumps(self.build(), ensure_ascii=False, separators=(",", ":"))

    def byte_size(self) -> int:
        return len(self.to_json().encode("utf-8"))

    @classmethod
    def reply_markdown(cls, title: str, content: str, *, template: str = "blue") -> CardBuilder:
        return cls(title=title, template=template).markdown(content)


def action_menu_card(
    title: str,
    options: list[tuple[str, str, str]],
    *,
    subtitle: str = "",
) -> CardBuilder:
    """Shortcut: build a card with callback buttons ``(label, action_key, style)``."""
    cb = CardBuilder(title=title, subtitle=subtitle, template="turquoise")
    buttons = [
        Button(text=label, value={"action": key}, style=style if style in ("default", "primary", "danger") else "default")
        for label, key, style in options
    ]
    cb.button_group(buttons, layout="flow" if len(buttons) > 3 else "default")
    return cb
