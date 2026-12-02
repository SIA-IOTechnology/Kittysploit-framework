#!/usr/bin/env python3
# -*- coding: utf-8 -*-

class KittyException(Exception):
    def __init__(self, msg: str = ""):
        super(KittyException, self).__init__(msg)


class UserFacingCommandError(KittyException):
    """Expected command failure with a message already suitable for the operator (no generic CLI banner)."""

class OptionValidationError(KittyException):
    pass

class StopThreadPoolExecutor(KittyException):
    pass

class WasNotFoundException(KittyException):
    pass

class MaxLengthException(KittyException):
    pass
