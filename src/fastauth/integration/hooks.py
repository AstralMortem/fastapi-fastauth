from typing import Callable, Awaitable
from ..core.entities import IdentityT
from ..core.token import IssuedTokens, TokenPayload

type LoginHook[UserT, SessionT] = Callable[
    [IssuedTokens, UserT, IdentityT, SessionT | None], Awaitable[None]
]
type LogoutHook = Callable[[TokenPayload], Awaitable[None]]
type RefreshHook = Callable[[IssuedTokens], Awaitable[None]]
type RegisterHook[UserT] = Callable[[UserT, IdentityT], Awaitable[None]]


class HookRegistry:
    def on_login(self, fn: LoginHook) -> LoginHook: ...  # decorator
    def on_logout(self, fn: LogoutHook) -> LogoutHook: ...
    def on_refresh(self, fn: RefreshHook) -> RefreshHook: ...
    def on_register(self, fn: RegisterHook) -> RegisterHook: ...

    async def emit(self, event: str, /, *args, **kwargs) -> None:
        if not hasattr(self, event):
            raise ValueError(f"FastAuth HookRegistry does not have {event} hook")
        await getattr(self, event)(*args, **kwargs)
