"""The native part of the plugin: private to the package (``_connector.py`` is its one caller)."""

from typing import Final

BUSY: Final[int]
INVALID: Final[int]
CLOSED: Final[int]
NO_MEMORY: Final[int]
LISTENER_CLOSED: Final[int]
NO_TLS: Final[int]
INTERFACE: Final[str]

def attach(connector_host: object, wake_fd: bool, /) -> object: ...
def connect(
    handle: object,
    host: str,
    port: int,
    timeout_ms: int,
    token: bytes,
    aes_key: bytes,
    aes_iv: bytes,
    protocol_version: int,
    /,
) -> int: ...
def disconnect(handle: object, attempt: int, /) -> int: ...
def set_access_list(handle: object, action: int, networks: bytes, /) -> int: ...
def state(handle: object, /) -> tuple[int, int, int, int, int, int]: ...
def counters(handle: object, /) -> tuple[int, int, int, int, int, int, int, int]: ...
def wait(handle: object, serial: int, timeout_ms: int, interruptible: bool, /) -> bool: ...
def fileno(handle: object, /) -> int: ...
def close(handle: object, /) -> None: ...
