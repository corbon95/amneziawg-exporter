"""Configuration is parsed and validated once, before any collection starts."""
from dataclasses import dataclass
import ipaddress
import logging
import re
import shlex

from decouple import Config as EnvConfig, RepositoryEmpty, RepositoryEnv

LOG = logging.getLogger('amneziawg-exporter')
INTERFACE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}')


class ConfigError(Exception):
    """Diagnostics name the setting but never echo its potentially sensitive value."""


def as_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value).lower().strip()
    if text not in ('true', 'false', '1', '0', 'yes', 'no', 'on', 'off'):
        raise ValueError('expected boolean')
    return text in ('true', '1', 'yes', 'on')


@dataclass(frozen=True)
class Config:
    binary: str = 'awg'
    interface: str = 'all'
    mode: str = 'http'
    interval: int = 30
    timeout: int = 10
    address: str = '127.0.0.1'
    port: int = 9351
    metrics_file: str = '/tmp/prometheus/awg.prom'
    config_file: str = ''
    clients_table_enabled: bool = False
    clients_table_file: str = './clientsTable1'
    metrics_prefix: str = 'awg'

    def __post_init__(self):
        if self.metrics_prefix not in ('awg', 'wireguard'):
            raise ConfigError('AWG_EXPORTER_METRICS_PREFIX: expected awg or wireguard')
        if not isinstance(self.binary, str) or not self.binary or any(c in self.binary for c in '\0\r\n'):
            raise ConfigError('AWG_EXPORTER_BINARY: expected an executable path')
        if not isinstance(self.interface, str) or not INTERFACE.fullmatch(self.interface):
            raise ConfigError('AWG_EXPORTER_INTERFACE: expected all or a Linux interface name')
        if self.mode not in ('http', 'metricsfile', 'oneshot'):
            raise ConfigError('AWG_EXPORTER_OPS_MODE: expected http, metricsfile or oneshot')
        for setting, value, maximum in (
            ('AWG_EXPORTER_SCRAPE_INTERVAL', self.interval, None),
            ('AWG_EXPORTER_COMMAND_TIMEOUT', self.timeout, None),
            ('AWG_EXPORTER_HTTP_PORT', self.port, 65535),
        ):
            if type(value) is not int or value < 1 or (maximum and value > maximum):
                raise ConfigError(f'{setting}: expected a positive integer' + (' <= 65535' if maximum else ''))
        try:
            ipaddress.ip_address(self.address)
        except (ValueError, TypeError):
            raise ConfigError('AWG_EXPORTER_LISTEN_ADDR: expected an IP address') from None
        if type(self.clients_table_enabled) is not bool:
            raise ConfigError('AWG_EXPORTER_CLIENTS_TABLE_ENABLED: expected boolean')
        for setting, path in (('AWG_EXPORTER_METRICS_FILE', self.metrics_file),
                              ('AWG_EXPORTER_CONFIG_FILE', self.config_file),
                              ('AWG_EXPORTER_CLIENTS_TABLE_FILE', self.clients_table_file)):
            if not isinstance(path, str) or any(c in path for c in '\0\r\n'):
                raise ConfigError(f'{setting}: invalid path')
        if self.mode != 'http' and not self.metrics_file:
            raise ConfigError('AWG_EXPORTER_METRICS_FILE: path is required in textfile modes')
        if self.clients_table_enabled and not self.config_file and not self.clients_table_file:
            raise ConfigError('AWG_EXPORTER_CLIENTS_TABLE_FILE: path is required')

    @property
    def command(self) -> tuple[str, ...]:
        return self.binary, 'show', self.interface, 'dump'


def load_config(envfile: str | None = None) -> Config:
    try:
        env = EnvConfig(RepositoryEnv(envfile) if envfile else RepositoryEmpty())
    except (OSError, UnicodeError, ValueError):
        raise ConfigError('--envfile: cannot read configuration') from None

    def read(key, default, cast=str):
        try:
            return env(key, default=default, cast=cast)
        except (ValueError, TypeError):
            raise ConfigError(f'{key}: invalid setting type') from None

    binary = read('AWG_EXPORTER_BINARY', '')
    interface = read('AWG_EXPORTER_INTERFACE', '')
    legacy = read('AWG_EXPORTER_AWG_SHOW_EXEC', '')
    if legacy:
        try:
            command = shlex.split(legacy)
        except ValueError:
            raise ConfigError('AWG_EXPORTER_AWG_SHOW_EXEC: invalid quoting') from None
        if len(command) != 4 or command[1] != 'show' or command[3] != 'dump':
            raise ConfigError('AWG_EXPORTER_AWG_SHOW_EXEC: expected <binary> show <interface|all> dump')
        if (binary and binary != command[0]) or (interface and interface != command[2]):
            raise ConfigError('AWG_EXPORTER_AWG_SHOW_EXEC: conflicts with binary/interface settings')
        binary, interface = command[0], command[2]
        LOG.warning('AWG_EXPORTER_AWG_SHOW_EXEC is deprecated; use AWG_EXPORTER_BINARY and AWG_EXPORTER_INTERFACE')
    return Config(
        binary=binary or 'awg', interface=interface or 'all',
        mode=read('AWG_EXPORTER_OPS_MODE', 'http'),
        interval=read('AWG_EXPORTER_SCRAPE_INTERVAL', 30, int),
        timeout=read('AWG_EXPORTER_COMMAND_TIMEOUT', 10, int),
        address=read('AWG_EXPORTER_LISTEN_ADDR', '127.0.0.1'),
        port=read('AWG_EXPORTER_HTTP_PORT', 9351, int),
        metrics_file=read('AWG_EXPORTER_METRICS_FILE', '/tmp/prometheus/awg.prom'),
        config_file=read('AWG_EXPORTER_CONFIG_FILE', ''),
        clients_table_enabled=read('AWG_EXPORTER_CLIENTS_TABLE_ENABLED', False, as_bool),
        clients_table_file=read('AWG_EXPORTER_CLIENTS_TABLE_FILE', './clientsTable1'),
        metrics_prefix=read('AWG_EXPORTER_METRICS_PREFIX', 'awg'),
    )
