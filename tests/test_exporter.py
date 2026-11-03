"""Behavior checks using synthetic keys; no VPN server is contacted."""
import base64
from dataclasses import FrozenInstanceError
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from prometheus_client import generate_latest
from prometheus_client.parser import text_string_to_metric_families

SRC = Path(__file__).resolve().parents[1] / 'src'
sys.path.insert(0, str(SRC))
from awg_exporter.app import Exporter, main
from awg_exporter.config import Config, ConfigError, load_config
from awg_exporter.metrics import MetricsCollector
from awg_exporter.models import CollectionError, ErrorCode, Peer, Snapshot
from awg_exporter.source import AwgReader, NameResolver, parse_dump, read_config_names, read_table_names

KEY = base64.b64encode(bytes(range(32))).decode()
OTHER = base64.b64encode(bytes(reversed(range(32)))).decode()
SECRET = base64.b64encode(b'secret-material-for-tests-only!!').decode()
LOG = 'amneziawg-exporter'


def header(interface='awg0', extended=True):
    fields = [SECRET, OTHER, '443'] + (['0'] * 25 if extended else []) + ['off']
    return '\t'.join(([interface] if interface is not None else []) + fields)


def peer(interface='awg0', key=KEY, rx=12345, tx=67890, handshake=1700000000):
    fields = list(map(str, [key, SECRET, '192.0.2.1:1234', '10.66.66.2/32', handshake, rx, tx, 25]))
    return '\t'.join(([interface] if interface is not None else []) + fields)


def sample(name='phone', rx=12345):
    return Snapshot(peers=(Peer('awg0', KEY, ('10.66.66.2/32',), 1700000000, rx, 67890),),
                    names={KEY: name}, data_ok=True, names_ok=True, last_success=1700000001)


def samples(text, metric):
    return [sample for family in text_string_to_metric_families(text) for sample in family.samples
            if sample.name == metric]


class ConfigTests(unittest.TestCase):
    def test_constructs_only_show_dump_arguments(self):
        self.assertEqual(Config(binary='/path with spaces/awg', interface='awg0').command,
                         ('/path with spaces/awg', 'show', 'awg0', 'dump'))

    def test_config_is_frozen(self):
        with self.assertRaises(FrozenInstanceError):
            Config().timeout = 5

    def test_wireguard_selection_is_explicit_and_defaults_stay_awg(self):
        self.assertEqual(Config().metrics_prefix, 'awg')
        with patch.dict(os.environ, {'AWG_EXPORTER_BINARY': '/usr/bin/wg',
                                    'AWG_EXPORTER_INTERFACE': 'wg-server',
                                    'AWG_EXPORTER_METRICS_PREFIX': 'wireguard'}, clear=True):
            config = load_config()
        self.assertEqual(config.command, ('/usr/bin/wg', 'show', 'wg-server', 'dump'))
        self.assertEqual(config.metrics_prefix, 'wireguard')
        with self.assertRaises(ConfigError):
            Config(metrics_prefix='other')

    def test_environment_is_typed_and_false_is_false(self):
        with patch.dict(os.environ, {'AWG_EXPORTER_CLIENTS_TABLE_ENABLED': 'false',
                                    'AWG_EXPORTER_COMMAND_TIMEOUT': '4'}, clear=True):
            config = load_config()
        self.assertFalse(config.clients_table_enabled)
        self.assertEqual(config.timeout, 4)

    def test_envfile_and_environment_precedence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'env'
            path.write_text('AWG_EXPORTER_COMMAND_TIMEOUT=7\nAWG_EXPORTER_INTERFACE=awg0\n')
            with patch.dict(os.environ, {'AWG_EXPORTER_COMMAND_TIMEOUT': '3'}, clear=True):
                config = load_config(str(path))
            self.assertEqual((config.timeout, config.interface), (3, 'awg0'))

    def test_invalid_config_fails_before_execution_without_echoing_values(self):
        for changes in ({'timeout': 0}, {'interval': -1}, {'port': 65536}, {'port': True},
                        {'mode': SECRET}, {'interface': SECRET}, {'address': SECRET},
                        {'clients_table_enabled': 'false'}, {'mode': 'oneshot', 'metrics_file': ''}):
            with self.subTest(changes=tuple(changes)), self.assertRaises(ConfigError) as caught:
                Config(**changes)
            self.assertNotIn(SECRET, str(caught.exception))

    def test_invalid_environment_type_is_safe(self):
        with patch.dict(os.environ, {'AWG_EXPORTER_COMMAND_TIMEOUT': SECRET}, clear=True):
            with self.assertRaises(ConfigError) as caught:
                load_config()
        self.assertIn('AWG_EXPORTER_COMMAND_TIMEOUT', str(caught.exception))
        self.assertNotIn(SECRET, str(caught.exception))

    def test_legacy_command_is_explicit_and_warns(self):
        with patch.dict(os.environ, {'AWG_EXPORTER_AWG_SHOW_EXEC': '/usr/bin/awg show awg0 dump'}, clear=True):
            with self.assertLogs(LOG, level='WARNING'):
                config = load_config()
        self.assertEqual(config.command, ('/usr/bin/awg', 'show', 'awg0', 'dump'))

    def test_legacy_conflicts_and_non_dump_commands_are_rejected(self):
        for values in ({'AWG_EXPORTER_AWG_SHOW_EXEC': 'awg set awg0 private-key /secret'},
                       {'AWG_EXPORTER_AWG_SHOW_EXEC': 'awg show awg0 private-key'},
                       {'AWG_EXPORTER_AWG_SHOW_EXEC': 'awg show all dump', 'AWG_EXPORTER_INTERFACE': 'awg0'}):
            with patch.dict(os.environ, values, clear=True), self.assertRaises(ConfigError):
                load_config()


class ParserTests(unittest.TestCase):
    def test_selected_wg_and_extended_awg_headers(self):
        for extended in (False, True):
            data = parse_dump(header(None, extended) + '\n' + peer(None), 'awg0')
            self.assertEqual((data[0].received, data[0].sent), (12345, 67890))

    def test_empty_healthy_interface(self):
        self.assertEqual(parse_dump(header(None), 'awg0'), ())

    def test_all_interfaces_support_same_public_key(self):
        text = '\n'.join([header(), peer(), header('awg1'), peer('awg1')])
        self.assertEqual([row.interface for row in parse_dump(text, 'all')], ['awg0', 'awg1'])

    def test_selected_mode_does_not_guess_all_mode(self):
        with self.assertRaises(CollectionError):
            parse_dump(header() + '\n' + peer(), 'awg0')

    def test_empty_is_absent_not_a_success(self):
        with self.assertRaises(CollectionError) as caught:
            parse_dump('', 'awg0')
        self.assertEqual(caught.exception.code, ErrorCode.INTERFACE_ABSENT)

    def test_invalid_rows_fail_the_whole_snapshot(self):
        for row in (peer(None, rx=-1), peer(None, handshake='bad'), peer(None, key='invalid'),
                    '\t'.join(['bad'] * 7), peer(None) + '\n' + peer(None)):
            with self.subTest(length=len(row)), self.assertRaises(CollectionError) as caught:
                parse_dump(header(None) + '\n' + row, 'awg0')
            self.assertEqual(caught.exception.code, ErrorCode.DUMP_FORMAT)
            self.assertNotIn(SECRET, str(caught.exception))

    def test_missing_truncated_and_repeated_headers_are_errors(self):
        for text in (peer(), header() + '\n' + header(), header().rsplit('\t', 1)[0],
                     header() + '\n' + header('awg1') + '\n' + peer()):
            with self.subTest(length=len(text)), self.assertRaises(CollectionError):
                parse_dump(text, 'all')

    def test_no_private_material_in_peer_model(self):
        data = parse_dump(header(None) + '\n' + peer(None), 'awg0')
        self.assertNotIn(SECRET, repr(data))
        self.assertNotIn('192.0.2.1', repr(data))
        self.assertEqual(data[0].allowed_ips, ('10.66.66.2/32',))


class SourceTests(unittest.TestCase):
    def test_distinct_command_failure_categories(self):
        for error, code in ((FileNotFoundError(SECRET), ErrorCode.COMMAND_NOT_FOUND),
                            (PermissionError(SECRET), ErrorCode.COMMAND_PERMISSION),
                            (subprocess.TimeoutExpired(SECRET, 1), ErrorCode.COMMAND_TIMEOUT),
                            (OSError(SECRET), ErrorCode.COMMAND_IO)):
            with self.subTest(code=code), patch('awg_exporter.source.subprocess.run', side_effect=error):
                with self.assertRaises(CollectionError) as caught:
                    AwgReader(Config()).collect()
            self.assertEqual(caught.exception.code, code)
            self.assertNotIn(SECRET, str(caught.exception))

    def test_nonzero_exit_does_not_log_stdout_or_stderr(self):
        result = subprocess.CompletedProcess([], 2, stdout=SECRET, stderr=SECRET)
        with patch('awg_exporter.source.subprocess.run', return_value=result):
            with self.assertRaises(CollectionError) as caught:
                AwgReader(Config()).collect()
        self.assertEqual(str(caught.exception), 'command_failed exit_code=2')

    def test_config_names_handle_comments_and_field_order(self):
        text = (f'[Interface]\nPrivateKey={SECRET}\n[Peer] # phone\n'
                f'PublicKey = {KEY} # public identity\n# friendly_name = phone "quoted" \\ name\n'
                f'PresharedKey={SECRET}\n[Peer]\nPublicKey={OTHER}\n')
        self.assertEqual(read_config_names(text), {KEY: 'phone "quoted" \\ name'})

    def test_invalid_or_duplicate_names_identity_is_reported(self):
        for text in (f'[Peer]\nPublicKey=bad\n',
                     f'[Peer]\nPublicKey={KEY}\n[Peer]\nPublicKey={KEY}\n'):
            with self.assertRaises(CollectionError) as caught:
                read_config_names(text)
            self.assertEqual(caught.exception.code, ErrorCode.NAMES_FORMAT)

    def test_legacy_json_names_are_validated(self):
        import json
        text = json.dumps([{'clientId': KEY, 'userData': {'clientName': 'laptop'}}])
        self.assertEqual(read_table_names(text), {KEY: 'laptop'})
        for bad in ('{}', '[{}]', '[null]', SECRET):
            with self.assertRaises(CollectionError):
                read_table_names(bad)

    def test_disabled_names_need_no_file(self):
        self.assertEqual(NameResolver(Config()).resolve(), {})


class MetricsTests(unittest.TestCase):
    def setUp(self):
        self.subject = Exporter(Config())

    def render(self, snapshot):
        self.subject.collector.publish(snapshot)
        return generate_latest(self.subject.registry).decode()

    def test_renaming_preserves_counter_and_handshake_series(self):
        before, after = self.render(sample('phone')), self.render(sample('renamed', rx=12400))
        for metric in ('awg_received_bytes_total', 'awg_sent_bytes_total', 'awg_latest_handshake_seconds'):
            self.assertEqual(samples(before, metric)[0].labels, samples(after, metric)[0].labels)
            self.assertEqual(set(samples(after, metric)[0].labels), {'interface', 'peer'})
        self.assertEqual(samples(after, 'awg_peer_info')[0].labels['client_name'], 'renamed')
        self.assertNotIn('phone', after)

    def test_counters_types_and_secret_exclusion(self):
        text = self.render(sample())
        self.assertIn('# TYPE awg_received_bytes_total counter', text)
        self.assertEqual(samples(text, 'awg_received_bytes_total')[0].value, 12345)
        self.assertNotIn(SECRET, text)
        self.assertNotIn('192.0.2.1', text)

    def test_removed_peers_and_counter_resets_are_not_accumulated(self):
        self.render(sample())
        text = self.render(sample(rx=5))
        self.assertEqual(samples(text, 'awg_received_bytes_total')[0].value, 5)
        text = self.render(Snapshot(data_ok=True, names_ok=True))
        self.assertNotIn(KEY, text)
        self.assertEqual(samples(text, 'awg_status')[0].value, 1)

    def test_snapshot_copies_and_freezes_mutable_input(self):
        names = {KEY: 'phone'}
        snapshot = Snapshot(names=names)
        names[KEY] = 'changed'
        self.assertEqual(snapshot.names[KEY], 'phone')
        with self.assertRaises(TypeError):
            snapshot.names[KEY] = 'changed'

    def test_metadata_escaping(self):
        text = self.render(sample('phone "quoted" \\ name\nline'))
        self.assertEqual(samples(text, 'awg_peer_info')[0].labels['client_name'], 'phone "quoted" \\ name\nline')

    def test_protocol_namespaces_are_independent_with_the_same_identity_contract(self):
        for prefix in ('awg', 'wireguard'):
            subject = Exporter(Config(metrics_prefix=prefix))
            subject.collector.publish(sample())
            text = generate_latest(subject.registry).decode()
            self.assertIn(f'# TYPE {prefix}_received_bytes_total counter', text)
            self.assertEqual(samples(text, f'{prefix}_received_bytes_total')[0].value, 12345)
            self.assertEqual(samples(text, f'{prefix}_peer_info')[0].labels['client_name'], 'phone')
            other = 'awg' if prefix == 'wireguard' else 'wireguard'
            self.assertFalse(any(row.name.startswith(other + '_')
                                 for family in text_string_to_metric_families(text) for row in family.samples))
            self.assertEqual(set(samples(text, f'{prefix}_sent_bytes_total')[0].labels), {'interface', 'peer'})


class ApplicationTests(unittest.TestCase):
    def setUp(self):
        self.subject = Exporter(Config(interface='awg0'))
        self.data = parse_dump(header(None) + '\n' + peer(None), 'awg0')

    def text(self):
        return generate_latest(self.subject.registry).decode()

    def test_names_failure_preserves_counters_and_reports_separate_status(self):
        error = CollectionError(ErrorCode.NAMES_UNREADABLE)
        with patch.object(self.subject.reader, 'collect', return_value=self.data):
            with patch.object(self.subject.names, 'resolve', side_effect=error), self.assertLogs(LOG, level='WARNING'):
                self.assertTrue(self.subject.update())
        text = self.text()
        self.assertEqual(samples(text, 'awg_received_bytes_total')[0].value, 12345)
        self.assertEqual(samples(text, 'awg_status')[0].value, 1)
        self.assertEqual(samples(text, 'awg_names_status')[0].value, 0)
        self.assertEqual(samples(text, 'awg_names_error')[0].labels['reason'], 'names_unreadable')
        self.assertEqual(samples(text, 'awg_peer_info')[0].labels['client_name'], 'unidentified')

    def test_source_failure_clears_peers_and_retains_last_success(self):
        self.subject.collector.publish(sample())
        with patch.object(self.subject.reader, 'collect', side_effect=CollectionError(ErrorCode.COMMAND_TIMEOUT)):
            with self.assertLogs(LOG, level='ERROR') as logs:
                self.assertFalse(self.subject.update())
        self.assertIn('command_timeout', '\n'.join(logs.output))
        self.assertNotIn(KEY, self.text())
        self.assertEqual(self.subject.collector.snapshot.last_success, 1700000001)
        self.assertFalse(self.subject.collector.snapshot.data_ok)

    def test_programmer_errors_are_not_treated_as_collection_failures(self):
        with patch.object(self.subject.reader, 'collect', side_effect=TypeError(SECRET)):
            with self.assertRaises(TypeError):
                self.subject.update()

    def test_cli_reports_bug_locations_without_error_text(self):
        with patch.object(sys, 'argv', ['exporter']), patch('awg_exporter.app.load_config', return_value=Config()):
            with patch('awg_exporter.app.Exporter.run', side_effect=TypeError(SECRET)):
                with self.assertLogs(LOG, level='ERROR') as logs:
                    self.assertEqual(main(), 1)
        text = '\n'.join(logs.output)
        self.assertIn('Unexpected exporter error: TypeError', text)
        self.assertIn('stack=', text)
        self.assertNotIn(SECRET, text)

    def test_failed_oneshot_writes_failure_snapshot_and_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'awg.prom'
            self.subject = Exporter(Config(mode='oneshot', metrics_file=str(path)))
            with patch.object(self.subject.reader, 'collect', side_effect=CollectionError(ErrorCode.COMMAND_TIMEOUT)):
                with self.assertLogs(LOG, level='ERROR'):
                    self.assertEqual(self.subject.run(), 1)
            self.assertEqual(samples(path.read_text(), 'awg_status')[0].value, 0)
            self.assertEqual(samples(path.read_text(), 'awg_last_success_timestamp_seconds')[0].value, 0)
            self.assertEqual(list(Path(directory).iterdir()), [path])

    def test_restore_recovers_timestamp_without_old_peers_or_status(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'awg.prom'
            path.write_text(self.text_from_snapshot(sample()))
            subject = Exporter(Config(mode='oneshot', metrics_file=str(path)))
            subject.restore_last_success()
            snapshot = subject.collector.snapshot
            self.assertEqual(snapshot.last_success, 1700000001)
            self.assertEqual(snapshot.peers, ())
            self.assertEqual(dict(snapshot.names), {})
            self.assertFalse(snapshot.data_ok)

    def text_from_snapshot(self, snapshot):
        self.subject.collector.publish(snapshot)
        return self.text()

    def test_invalid_persisted_timestamps_warn_without_leaking_data(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'awg.prom'
            for value in ('NaN', 'inf', '-1', SECRET, '123 456'):
                path.write_text(f'awg_last_success_timestamp_seconds {value}\n')
                subject = Exporter(Config(mode='oneshot', metrics_file=str(path)))
                with self.subTest(value_length=len(value)), self.assertLogs(LOG, level='WARNING') as logs:
                    subject.restore_last_success()
                self.assertEqual(subject.collector.snapshot.last_success, 0)
                self.assertIn('last_success_invalid', '\n'.join(logs.output))
                self.assertNotIn(SECRET, '\n'.join(logs.output))

    def test_unreadable_history_does_not_prevent_collection(self):
        with patch('builtins.open', side_effect=PermissionError(SECRET)):
            with self.assertLogs(LOG, level='WARNING') as logs:
                self.subject.restore_last_success()
        self.assertIn('last_success_unreadable', '\n'.join(logs.output))
        self.assertNotIn(SECRET, '\n'.join(logs.output))
        with patch.object(self.subject.reader, 'collect', return_value=self.data):
            self.assertTrue(self.subject.update())

    def test_older_textfile_without_timestamp_starts_with_unknown_history(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'awg.prom'
            path.write_text('awg_status 1\n')
            subject = Exporter(Config(mode='oneshot', metrics_file=str(path)))
            subject.restore_last_success()
            self.assertEqual(subject.collector.snapshot.last_success, 0)
            self.assertFalse(subject.collector.snapshot.data_ok)

    def test_success_failure_failure_recovery_across_real_processes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary, marker, env, output = (root / name for name in ('awg', 'mode', 'env', 'awg.prom'))
            binary.write_text('#!' + sys.executable + '\nimport sys\nfrom pathlib import Path\n'
                              f'if Path({str(marker)!r}).read_text() == "fail":\n'
                              f'    print({SECRET!r}, file=sys.stderr)\n    sys.exit(2)\n'
                              'print(' + repr(header(None) + '\n' + peer(None)) + ')\n')
            binary.chmod(0o755)
            env.write_text(f'AWG_EXPORTER_OPS_MODE=oneshot\nAWG_EXPORTER_BINARY={binary}\n'
                           f'AWG_EXPORTER_INTERFACE=awg0\nAWG_EXPORTER_METRICS_FILE={output}\n')
            environment = {key: value for key, value in os.environ.items()
                           if not key.startswith(('AWG_EXPORTER_', 'PYTHONPATH'))}
            timestamps = []
            for mode in ('ok', 'fail', 'fail', 'ok'):
                marker.write_text(mode)
                result = subprocess.run([sys.executable, str(SRC / 'exporter.py'), '--envfile', str(env)],
                                        env=environment, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 1 if mode == 'fail' else 0, result.stderr)
                text = output.read_text()
                self.assertEqual(samples(text, 'awg_status')[0].value, int(mode == 'ok'))
                timestamps.append(samples(text, 'awg_last_success_timestamp_seconds')[0].value)
                if mode == 'fail':
                    self.assertFalse(samples(text, 'awg_received_bytes_total'))
                self.assertNotIn(SECRET, text + result.stdout + result.stderr)
            self.assertGreater(timestamps[0], 0)
            self.assertEqual(timestamps[:3], [timestamps[0]] * 3)
            self.assertGreater(timestamps[3], timestamps[0])

    def test_textfile_failure_has_distinct_diagnostic(self):
        with patch('awg_exporter.app.write_to_textfile', side_effect=OSError(SECRET)):
            with self.assertRaises(CollectionError) as caught:
                self.subject.write_metrics()
        self.assertEqual(str(caught.exception), 'textfile_write')

    def test_wireguard_cli_names_and_failed_oneshot_restore_own_timestamp(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary, config, env, output = (root / name for name in ('wg', 'wg-server.conf', 'env', 'wireguard.prom'))
            binary.write_text('#!' + sys.executable + '\nimport sys\n'
                              'assert sys.argv[1:] == ["show", "wg-server", "dump"]\n'
                              'print(' + repr(header(None, extended=False) + '\n' + peer(None)) + ')\n')
            binary.chmod(0o755)
            # Current WireGuard template: the only name comment is inside [Peer].
            config.write_text(f'[Interface]\nPrivateKey={SECRET}\n\n[Peer]\n'
                              f'# friendly_name = phone\nPublicKey={KEY}\nAllowedIPs=10.66.66.2/32\n')
            env.write_text(f'AWG_EXPORTER_OPS_MODE=oneshot\nAWG_EXPORTER_BINARY={binary}\n'
                           f'AWG_EXPORTER_INTERFACE=wg-server\nAWG_EXPORTER_CONFIG_FILE={config}\n'
                           f'AWG_EXPORTER_METRICS_PREFIX=wireguard\nAWG_EXPORTER_METRICS_FILE={output}\n')
            environment = {key: value for key, value in os.environ.items()
                           if not key.startswith(('AWG_EXPORTER_', 'PYTHONPATH'))}
            command = [sys.executable, str(SRC / 'exporter.py'), '--envfile', str(env)]
            result = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            text = output.read_text()
            self.assertEqual(samples(text, 'wireguard_peer_info')[0].labels['client_name'], 'phone')
            self.assertEqual(samples(text, 'wireguard_names_status')[0].value, 1)
            self.assertEqual(samples(text, 'wireguard_received_bytes_total')[0].value, 12345)
            timestamp = samples(text, 'wireguard_last_success_timestamp_seconds')[0].value
            self.assertGreater(timestamp, 0)
            self.assertNotIn('awg_', text)
            binary.write_text('#!' + sys.executable + '\nimport sys\nsys.exit(2)\n')
            for _ in range(2):
                result = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 1, result.stderr)
                text = output.read_text()
                self.assertEqual(samples(text, 'wireguard_status')[0].value, 0)
                self.assertFalse(samples(text, 'wireguard_received_bytes_total'))
                self.assertEqual(samples(text, 'wireguard_last_success_timestamp_seconds')[0].value, timestamp)
                self.assertNotIn(SECRET, text + result.stdout + result.stderr)

    def test_continuous_http_and_file_modes_collect_once_per_interval(self):
        for mode in ('http', 'metricsfile'):
            subject = Exporter(Config(mode=mode, interval=7))
            with patch.object(subject, 'update', return_value=True) as update:
                with patch.object(subject, 'write_metrics') as write:
                    with patch('awg_exporter.app.start_http_server') as serve:
                        with patch.object(subject, 'restore_last_success') as restore:
                            with patch('awg_exporter.app.time.sleep', side_effect=InterruptedError) as sleep:
                                with self.assertRaises(InterruptedError):
                                    subject.run()
            update.assert_called_once()
            sleep.assert_called_once_with(7)
            self.assertEqual(write.call_count, int(mode == 'metricsfile'))
            self.assertEqual(serve.call_count, int(mode == 'http'))
            self.assertEqual(restore.call_count, int(mode == 'metricsfile'))

    def test_staged_package_cli_uses_structured_arguments_and_degrades_names(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Mimic the Ansible release layout, not imports from the development tree.
            shutil.copytree(SRC, root / 'release', ignore=shutil.ignore_patterns('__pycache__'))
            binary = root / 'awg'
            binary.write_text('#!' + sys.executable + '\nimport sys\n'
                              'assert sys.argv[1:] == ["show", "awg0", "dump"]\n'
                              'print(' + repr(header(None) + '\n' + peer(None)) + ')\n')
            binary.chmod(0o755)
            env = root / 'env'
            output = root / 'awg.prom'
            env.write_text(f'AWG_EXPORTER_OPS_MODE=oneshot\nAWG_EXPORTER_BINARY={binary}\n'
                           f'AWG_EXPORTER_INTERFACE=awg0\nAWG_EXPORTER_CONFIG_FILE={root}/missing\n'
                           f'AWG_EXPORTER_METRICS_FILE={output}\n')
            environment = {key: value for key, value in os.environ.items() if not key.startswith(('AWG_EXPORTER_', 'PYTHONPATH'))}
            (root / 'bin').mkdir()
            executable = root / 'bin/amneziawg-exporter'
            executable.symlink_to('../release/exporter.py')
            result = subprocess.run([sys.executable, str(executable), '--envfile', str(env)],
                                    env=environment, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('names_unreadable', result.stderr)
            self.assertEqual(samples(output.read_text(), 'awg_status')[0].value, 1)
            self.assertNotIn(SECRET, result.stdout + result.stderr + output.read_text())


if __name__ == '__main__':
    unittest.main()
