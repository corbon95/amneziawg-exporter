"""Prometheus rendering of a complete immutable snapshot."""
import threading

from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

from .models import Snapshot


class MetricsCollector:
    def __init__(self, metrics_prefix: str = 'awg'):
        self.metrics_prefix = metrics_prefix
        self._lock = threading.Lock()
        self._snapshot = Snapshot()

    @property
    def snapshot(self) -> Snapshot:
        with self._lock:
            return self._snapshot

    def publish(self, snapshot: Snapshot) -> None:
        with self._lock:
            self._snapshot = snapshot

    def collect(self):
        snapshot = self.snapshot
        prefix = self.metrics_prefix
        yield GaugeMetricFamily(f'{prefix}_status', 'Last VPN data collection succeeded (1/0)', value=int(snapshot.data_ok))
        yield GaugeMetricFamily(f'{prefix}_names_status', 'Peer name source available or disabled (1/0)', value=int(snapshot.names_ok))
        yield GaugeMetricFamily(f'{prefix}_last_success_timestamp_seconds', 'Unix time of last successful VPN data collection', value=snapshot.last_success)
        for name, error in (('collection_error', snapshot.data_error), ('names_error', snapshot.names_error)):
            family = GaugeMetricFamily(f'{prefix}_{name}', 'Current failure category; none=0 means no reported error', labels=['reason'])
            family.add_metric([error.value if error else 'none'], int(error is not None))
            yield family

        labels = ['interface', 'peer']
        handshake = GaugeMetricFamily(f'{prefix}_latest_handshake_seconds', 'Unix time of last handshake (0 if never)', labels=labels)
        rx = CounterMetricFamily(f'{prefix}_received_bytes_total', 'Bytes received by server (client upload)', labels=labels)
        tx = CounterMetricFamily(f'{prefix}_sent_bytes_total', 'Bytes sent by server (client download)', labels=labels)
        info = GaugeMetricFamily(f'{prefix}_peer_info', 'Current peer name and VPN addresses', labels=labels + ['client_name', 'allowed_ips'])
        # Compatibility aliases retain their original name label; new counters do not.
        legacy = (
            GaugeMetricFamily('awg_received_bytes', 'Legacy bytes received by server', labels=labels + ['client_name']),
            GaugeMetricFamily('awg_sent_bytes', 'Legacy bytes sent by server', labels=labels + ['client_name']),
        ) if prefix == 'awg' else ()
        for peer in snapshot.peers:
            identity = [peer.interface, peer.public_key]
            name = snapshot.names.get(peer.public_key, 'unidentified')
            handshake.add_metric(identity, peer.handshake)
            rx.add_metric(identity, peer.received)
            tx.add_metric(identity, peer.sent)
            info.add_metric(identity + [name, ','.join(peer.allowed_ips)], 1)
            for family, value in zip(legacy, (peer.received, peer.sent)):
                family.add_metric(identity + [name], value)
        yield from (handshake, rx, tx, info, *legacy)
