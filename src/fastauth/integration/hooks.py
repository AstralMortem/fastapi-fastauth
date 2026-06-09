from collections import defaultdict
from typing import Callable, Awaitable
from ..core.entities import IdentityT
from ..core.token import IssuedTokens, TokenPayload
from ..core.context import SecurityContext

type LoginHook[UserT, SessionT] = Callable[
    [IssuedTokens, UserT, IdentityT, SessionT | None], Awaitable[None]
]
type LogoutHook = Callable[[TokenPayload], Awaitable[None]]
type RefreshHook = Callable[[IssuedTokens], Awaitable[None]]
type RegisterHook[UserT] = Callable[[UserT, IdentityT], Awaitable[None]]
type ContextHook = Callable[[SecurityContext], Awaitable[None]]

class HookRegistry:

    def __init__(self):
        self._hooks = defaultdict(list)

    def _register(self, event: str, fn: Callable):
        self._hooks[event].append(fn)
        return fn

    def on_login(self, fn: LoginHook) -> LoginHook:
        return self._register("on_login", fn)
    
    def on_logout(self, fn: LogoutHook) -> LogoutHook:
        return self._register("on_logout", fn)
    def on_refresh(self, fn: RefreshHook) -> RefreshHook:
        return self._register("on_refresh", fn)
    def on_register(self, fn: RegisterHook) -> RegisterHook:
        return self._register("on_register", fn)
    def on_security_context(self, fn: ContextHook) -> ContextHook:
        return self._register("on_security_context", fn)

    async def emit(self, event: str, /, *args, **kwargs) -> None:
        for hook in self._hooks.get(event, ()):
            await hook(*args, **kwargs)
