"""Application orchestration; expected collection errors stay distinct from bugs."""
import argparse
import logging
import math
import signal
import sys
import time
import traceback

from prometheus_client import CollectorRegistry, start_http_server, write_to_textfile

from .config import Config, ConfigError, load_config
from .metrics import MetricsCollector
from .models import CollectionError, ErrorCode, Snapshot
from .source import AwgReader, NameResolver

LOG = logging.getLogger('amneziawg-exporter')


class Exporter:
    def __init__(self, config: Config):
        self.config = config
        self.reader = AwgReader(config)
        self.names = NameResolver(config)
        self.collector = MetricsCollector(config.metrics_prefix)
        self.registry = CollectorRegistry()
        self.registry.register(self.collector)

    def update(self) -> bool:
        try:
            peers = self.reader.collect()
        except CollectionError as error:
            LOG.error('VPN collection failed: %s', error)
            self.collector.publish(Snapshot(last_success=self.collector.snapshot.last_success, data_error=error.code))
            return False
        try:
            names, names_ok, names_error = self.names.resolve(), True, None
        except CollectionError as error:
            LOG.warning('Peer names unavailable: %s; exporting public identities', error)
            names, names_ok, names_error = {}, False, error.code
        self.collector.publish(Snapshot(peers=peers, names=names, data_ok=True, names_ok=names_ok,
                                        last_success=time.time(), names_error=names_error))
        return True

    def write_metrics(self) -> None:
        try:
            write_to_textfile(self.config.metrics_file, self.registry)
        except OSError:
            raise CollectionError(ErrorCode.TEXTFILE_WRITE) from None

    def restore_last_success(self) -> None:
        """Recover only the timestamp from our atomically published textfile.

        Peer data, names and the old success status must never be restored: a
        new process has not collected anything yet. The existing output file
        already persists across oneshots, restarts and source release changes.
        """
        try:
            with open(self.config.metrics_file, encoding='utf-8') as stream:
                for line in stream:
                    fields = line.split()
                    if not fields or fields[0] != f'{self.config.metrics_prefix}_last_success_timestamp_seconds':
                        continue
                    if len(fields) != 2:
                        raise ValueError
                    timestamp = float(fields[1])
                    if not math.isfinite(timestamp) or timestamp < 0:
                        raise ValueError
                    self.collector.publish(Snapshot(last_success=timestamp))
                    return
        except FileNotFoundError:
            pass  # First installation: no successful collection yet.
        except OSError:
            LOG.warning('Cannot restore last success: last_success_unreadable')
        except (UnicodeError, ValueError):
            LOG.warning('Cannot restore last success: last_success_invalid')

    def run(self) -> int:
        if self.config.mode == 'http':
            start_http_server(self.config.port, addr=self.config.address, registry=self.registry)
        else:
            self.restore_last_success()
        while True:
            success = self.update()
            if self.config.mode != 'http':
                self.write_metrics()
            if self.config.mode == 'oneshot':
                return 0 if success else 1
            time.sleep(self.config.interval)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    parser = argparse.ArgumentParser(description='Read-only WireGuard / AmneziaWG Prometheus exporter')
    parser.add_argument('--envfile', help='Path to config.env')
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
    try:
        return Exporter(load_config(args.envfile)).run()
    except (ConfigError, CollectionError) as error:
        LOG.error('Exporter stopped: %s', error)
        return 1
    except Exception as error:
        # Report programmer errors and their code locations without exception text,
        # source lines or local variables that could include key/config material.
        frames = ' -> '.join(f'{frame.name}:{frame.lineno}' for frame in traceback.extract_tb(error.__traceback__))
        LOG.error('Unexpected exporter error: %s; stack=%s', type(error).__name__, frames)
        return 1
