from collections import defaultdict
from typing import Any, Awaitable, Callable

type Hook = Callable[..., Awaitable[Any]]


class HookRegistry:
    """Decorators to run your async functions on auth events"""

    def __init__(self):
        self._hooks: dict[str, list[Hook]] = defaultdict(list)

    def _register(self, event: str, fn: Hook) -> Hook:
        self._hooks[event].append(fn)
        return fn

    def before_login(self, fn: Hook) -> Hook:
        """(provider name, credentials), raise TooManyRequests to limit attempts.

        Two-factor codes are checked as provider "totp" with the user id as login.
        """
        return self._register("before_login", fn)

    def on_login_failed(self, fn: Hook) -> Hook:
        """(provider name, credentials, error).

        Do not write to the request's database session here, it is rolled back.
        """
        return self._register("on_login_failed", fn)

    def on_login(self, fn: Hook) -> Hook:
        """(tokens, user, identity or None, session or None)"""
        return self._register("on_login", fn)

    def on_logout(self, fn: Hook) -> Hook:
        """(token payload)"""
        return self._register("on_logout", fn)

    def on_refresh(self, fn: Hook) -> Hook:
        """(tokens)"""
        return self._register("on_refresh", fn)

    def on_register(self, fn: Hook) -> Hook:
        """(user, identity or None)"""
        return self._register("on_register", fn)

    def on_security_context(self, fn: Hook) -> Hook:
        """(security context), on every authenticated request"""
        return self._register("on_security_context", fn)

    def on_verification_requested(self, fn: Hook) -> Hook:
        """(user, token), send the token to the user"""
        return self._register("on_verification_requested", fn)

    def on_verified(self, fn: Hook) -> Hook:
        """(user)"""
        return self._register("on_verified", fn)

    def on_password_reset_requested(self, fn: Hook) -> Hook:
        """(user, token), send the token to the user"""
        return self._register("on_password_reset_requested", fn)

    def on_password_reset(self, fn: Hook) -> Hook:
        """(user)"""
        return self._register("on_password_reset", fn)

    async def emit(self, event: str, /, *args) -> None:
        for hook in self._hooks.get(event, ()):
            await hook(*args)
