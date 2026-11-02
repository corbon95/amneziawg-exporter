"""Immutable data exchanged between collection and Prometheus rendering."""
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Mapping


class ErrorCode(str, Enum):
    COMMAND_NOT_FOUND = 'command_not_found'
    COMMAND_PERMISSION = 'command_permission'
    COMMAND_TIMEOUT = 'command_timeout'
    COMMAND_FAILED = 'command_failed'
    COMMAND_IO = 'command_io'
    DUMP_ENCODING = 'dump_encoding'
    DUMP_FORMAT = 'dump_format'
    INTERFACE_ABSENT = 'interface_absent'
    NAMES_UNREADABLE = 'names_unreadable'
    NAMES_FORMAT = 'names_format'
    TEXTFILE_WRITE = 'textfile_write'


class CollectionError(Exception):
    """Only controlled diagnostics belong here, never command output or file data."""
    def __init__(self, code: ErrorCode, *, line: int | None = None, exit_code: int | None = None):
        self.code, self.line, self.exit_code = code, line, exit_code
        detail = f' line={line}' if line is not None else ''
        detail += f' exit_code={exit_code}' if exit_code is not None else ''
        super().__init__(code.value + detail)


@dataclass(frozen=True)
class Peer:
    interface: str
    public_key: str
    allowed_ips: tuple[str, ...]
    handshake: int
    received: int
    sent: int


@dataclass(frozen=True)
class Snapshot:
    peers: tuple[Peer, ...] = ()
    names: Mapping[str, str] = field(default_factory=dict)
    data_ok: bool = False
    names_ok: bool = False
    last_success: float = 0
    data_error: ErrorCode | None = None
    names_error: ErrorCode | None = None

    def __post_init__(self):
        # Frozen dataclasses alone do not freeze dictionaries supplied by callers.
        object.__setattr__(self, 'peers', tuple(self.peers))
        object.__setattr__(self, 'names', MappingProxyType(dict(self.names)))
