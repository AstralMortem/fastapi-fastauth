from functools import wraps
from inspect import Parameter, isawaitable, signature
from typing import (
    AsyncGenerator,
    AsyncIterator,
    Callable,
    Coroutine,
    Generator,
    TypeVar,
    ParamSpec,
)

RETURN_TYPE = TypeVar("RETURN_TYPE")
P = ParamSpec("P")

DependencyCallable = Callable[
    P,
    RETURN_TYPE
    | Coroutine[None, None, RETURN_TYPE]
    | AsyncGenerator[RETURN_TYPE, None]
    | Generator[RETURN_TYPE, None, None]
    | AsyncIterator[RETURN_TYPE],
]


def inject_signature(
    dependency: Callable,
    annotation: type,
    instance: object,
):
    sig = signature(dependency)

    modified = []

    for param in sig.parameters.values():
        if param.annotation is annotation:
            param = param.replace(default=instance)

        modified.append(param)

    positional = []
    positional_default = []
    keyword_only = []
    var_positional = None
    var_keyword = None

    for param in modified:
        if param.kind is Parameter.VAR_POSITIONAL:
            var_positional = param

        elif param.kind is Parameter.VAR_KEYWORD:
            var_keyword = param

        elif param.kind is Parameter.KEYWORD_ONLY:
            keyword_only.append(param)

        elif param.default is Parameter.empty:
            positional.append(param)

        else:
            positional_default.append(param)

    params = [
        *positional,
        *positional_default,
    ]

    if var_positional:
        params.append(var_positional)

    params.extend(keyword_only)

    if var_keyword:
        params.append(var_keyword)

    new_sig = sig.replace(parameters=params)

    @wraps(dependency)
    async def wrapper(*args, **kwargs):
        result = dependency(*args, **kwargs)
        return await result if isawaitable(result) else result

    wrapper.__signature__ = new_sig
    return wrapper
