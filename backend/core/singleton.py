from functools import wraps
from threading import RLock
from typing import Callable, TypeVar

T = TypeVar("T")


def singleton(factory: Callable[[], T]) -> Callable[[], T]:
    """Build the object on first use and share it, even when threads race for it."""
    lock = RLock()
    instances: list[T] = []

    @wraps(factory)
    def provider() -> T:
        with lock:
            if not instances:
                instances.append(factory())
            return instances[0]

    provider.reset = instances.clear
    return provider
