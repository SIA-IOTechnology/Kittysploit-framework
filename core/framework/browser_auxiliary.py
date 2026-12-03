#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Deprecated import path — modules live under ``post/browser/{gather,manage,...}``.

Use::

    class Module(Post, BrowserSessionMixin):
        ...
"""

from core.framework.post import Post
from lib.post.browser.session import BrowserSessionMixin


class BrowserAuxiliary(Post, BrowserSessionMixin):
    """Backward-compatible alias (TYPE_MODULE=post)."""

    TYPE_MODULE = "post"