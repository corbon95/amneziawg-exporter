"""Read-only AWG execution and format-specific parsing. No metric side effects."""
import base64
import ipaddress
import json
from pathlib import Path
import re
import subprocess

from .config import Config, INTERFACE
from .models import CollectionError, ErrorCode, Peer


def valid_key(value: str) -> bool:
    try:
        return len(base64.b64decode(value, validate=True)) == 32
    except (ValueError, TypeError):
        return False


def _header(fields: list[str], line: int) -> None:
    # Both WG and AWG have private key, public key, port, ...extras..., fwmark.
    # The command's target determines the prefix; header length does not.
    try:
        if (len(fields) < 4 or
                not all(key == '(none)' or valid_key(key) for key in fields[:2]) or
                not fields[2].isdecimal() or not 0 <= int(fields[2]) <= 65535 or
                not re.fullmatch(r'off|0x[0-9a-fA-F]+', fields[-1])):
            raise ValueError
    except ValueError:
        raise CollectionError(ErrorCode.DUMP_FORMAT, line=line) from None


def _peer(fields: list[str], interface: str, line: int) -> Peer:
    if len(fields) != 8 or not valid_key(fields[0]):
        raise CollectionError(ErrorCode.DUMP_FORMAT, line=line)
    try:
        if not all(fields[index].isdecimal() for index in (4, 5, 6)):
            raise ValueError
        handshake, received, sent = (int(fields[index]) for index in (4, 5, 6))
        addresses = () if fields[3] == '(none)' else tuple(fields[3].split(','))
        for address in addresses:
            ipaddress.ip_network(address, strict=False)
        if not re.fullmatch(r'off|[0-9]+(?:-[0-9]+)?', fields[7]):
            raise ValueError
    except ValueError:
        raise CollectionError(ErrorCode.DUMP_FORMAT, line=line) from None
    # PSK and remote endpoint are deliberately never retained.
    return Peer(interface, fields[0], addresses, handshake, received, sent)


def parse_dump(text: str, target: str) -> tuple[Peer, ...]:
    """Parse a known `show all dump` or `show <interface> dump` layout.

    Selected: first row is the header, remaining rows have eight peer fields.
    All: interface-prefixed blocks, each starting with a header for a new name.
    """
    peers: list[Peer] = []
    interfaces: set[str] = set()
    identities: set[tuple[str, str]] = set()
    current: str | None = None
    for number, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        fields = raw.split('\t')
        if target != 'all':
            if current is None:
                _header(fields, number)
                current = target
                interfaces.add(target)
                continue
            interface = target
        else:
            interface, fields = fields[0], fields[1:]
            if not INTERFACE.fullmatch(interface) or interface == 'all':
                raise CollectionError(ErrorCode.DUMP_FORMAT, line=number)
            if interface != current:
                if interface in interfaces:
                    raise CollectionError(ErrorCode.DUMP_FORMAT, line=number)
                _header(fields, number)
                interfaces.add(interface)
                current = interface
                continue
        peer = _peer(fields, interface, number)
        identity = (peer.interface, peer.public_key)
        if identity in identities:
            raise CollectionError(ErrorCode.DUMP_FORMAT, line=number)
        identities.add(identity)
        peers.append(peer)
    if not interfaces:
        raise CollectionError(ErrorCode.INTERFACE_ABSENT)
    return tuple(peers)


class AwgReader:
    def __init__(self, config: Config):
        self.config = config

    def collect(self) -> tuple[Peer, ...]:
        try:
            result = subprocess.run(
                self.config.command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                encoding='utf-8', check=False, timeout=self.config.timeout,
            )
        except FileNotFoundError:
            raise CollectionError(ErrorCode.COMMAND_NOT_FOUND) from None
        except PermissionError:
            raise CollectionError(ErrorCode.COMMAND_PERMISSION) from None
        except subprocess.TimeoutExpired:
            raise CollectionError(ErrorCode.COMMAND_TIMEOUT) from None
        except UnicodeError:
            raise CollectionError(ErrorCode.DUMP_ENCODING) from None
        except OSError:
            raise CollectionError(ErrorCode.COMMAND_IO) from None
        if result.returncode:
            raise CollectionError(ErrorCode.COMMAND_FAILED, exit_code=result.returncode)
        return parse_dump(result.stdout, self.config.interface)


def _read(path: str) -> str:
    try:
        return Path(path).read_text(encoding='utf-8')
    except OSError:
        raise CollectionError(ErrorCode.NAMES_UNREADABLE) from None
    except UnicodeError:
        raise CollectionError(ErrorCode.NAMES_FORMAT) from None


def read_config_names(text: str) -> dict[str, str]:
    """Read explicit friendly_name comments; allow inline section/key comments."""
    names: dict[str, str] = {}
    identities: set[str] = set()
    in_peer, name, key = False, None, None

    def finish_peer():
        if not in_peer or key is None:
            return
        if not valid_key(key) or key in identities:
            raise CollectionError(ErrorCode.NAMES_FORMAT)
        identities.add(key)
        if name:
            names[key] = name

    for raw in text.splitlines():
        line = raw.strip()
        friendly = re.fullmatch(r'#\s*friendly_name\s*=\s*(.+)', line)
        if in_peer and friendly:
            name = friendly[1].strip()
            continue
        line = line.split('#', 1)[0].strip()
        if line.startswith('['):
            finish_peer()
            in_peer, name, key = line == '[Peer]', None, None
        elif in_peer:
            field, separator, value = line.partition('=')
            if separator and field.strip() == 'PublicKey':
                if key is not None:
                    raise CollectionError(ErrorCode.NAMES_FORMAT)
                key = value.strip()
    finish_peer()
    return names


def read_table_names(text: str) -> dict[str, str]:
    try:
        clients = json.loads(text)
        if not isinstance(clients, list):
            raise ValueError
        names = {}
        for client in clients:
            key, name = client['clientId'], client['userData']['clientName']
            if not valid_key(key) or not isinstance(name, str) or not name.strip() or key in names:
                raise ValueError
            names[key] = name
        return names
    except (ValueError, TypeError, KeyError):
        raise CollectionError(ErrorCode.NAMES_FORMAT) from None


class NameResolver:
    def __init__(self, config: Config):
        self.config = config

    def resolve(self) -> dict[str, str]:
        if self.config.config_file:
            return read_config_names(_read(self.config.config_file))
        if self.config.clients_table_enabled:
            return read_table_names(_read(self.config.clients_table_file))
        return {}
