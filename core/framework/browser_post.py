#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Backward-compatible alias — prefer ``Post`` + :class:`lib.post.browser.BrowserSessionMixin`."""

from core.framework.post import Post
from lib.post.browser.session import BrowserSessionMixin


class BrowserPost(Post, BrowserSessionMixin):
    """
    Convenience base class (TYPE_MODULE=post).

    New modules should use::

        class Module(Post, BrowserSessionMixin):
            ...
    """

    TYPE_MODULE = "post"