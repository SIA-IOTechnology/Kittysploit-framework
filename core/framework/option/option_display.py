#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Format module options for CLI tables (``use``, ``show options``)."""

from __future__ import annotations

from typing import Any, Iterable, Optional

from core.framework.option.option_choice import OptChoice


def format_choice_display_labels(choices: Optional[Iterable[Any]]) -> str:
    labels = []
    for choice in choices or []:
        if choice == "":
            labels.append("(empty/disabled)")
        else:
            labels.append(str(choice))
    return ", ".join(labels)


def decorate_option_description(option_descriptor: Any, description: str) -> str:
    desc_text = str(description or "")
    if isinstance(option_descriptor, OptChoice) and getattr(option_descriptor, "choices", None):
        valid = format_choice_display_labels(option_descriptor.choices)
        if valid:
            suffix = f"Valid: {valid}"
            desc_text = f"{desc_text} | {suffix}" if desc_text else suffix
    return desc_text


def format_option_current_value(option_descriptor: Any, current_value: Any) -> str:
    if current_value is None:
        return ""
    if isinstance(current_value, bool):
        return str(current_value)
    if current_value == "":
        if isinstance(option_descriptor, OptChoice) and "" in (option_descriptor.choices or []):
            return "(empty/disabled)"
        return ""
    return str(current_value)