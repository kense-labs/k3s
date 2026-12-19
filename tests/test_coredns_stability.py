"""Probe contract tests; these do not exercise live DNS traffic."""
from contextlib import redirect_stdout
import hashlib
import io
from pathlib import Path
import subprocess
import tempfile
import json
import unittest
from unittest.mock import patch

import probe_coredns as probe


class StabilityTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.node = {'metadata': {'name': 'node', 'uid': 'abc'},
                     'status': {'addresses': [{'type': 'InternalIP', 'address': '127.0.0.1'}]}}
        tag = hashlib.sha256(b'3-abcsame').hexdigest()
        self.snapshot = self.root/('.k3s-configmap-' + tag)/'snapshot'
        (self.snapshot/'custom').mkdir(parents=True)
        (self.snapshot/'Corefile').write_bytes(b'config\n')
        (self.snapshot/'NodeHosts').write_text('127.0.0.1 node\n')

    def snapshots(self, verb, resource, *args):
        self.assertEqual(verb, 'get')
        return json.dumps({
            'deployment': {'spec': {'replicas': 1}, 'status': {'readyReplicas': 1}},
            'pods': {'items': [{'metadata': {'uid': 'same'}, 'spec': {'nodeName': 'node'}, 'status': {
                'phase': 'Running', 'podIP': '10.88.0.2',
                'conditions': [{'type': 'Ready', 'status': 'True'}],
                'containerStatuses': [{'restartCount': 0}],
            }}]},
            'endpoints': {'subsets': [{
                'addresses': [{'ip': '10.88.0.2', 'targetRef': {'uid': self.target}}],
                'ports': [{'port': n, 'protocol': proto} for n, proto in
                          [(53, 'UDP'), (53, 'TCP'), (9153, 'TCP')]],
            }]},
        }[resource])

    def check(self, exits=(), target='same'):
        self.target = target
        intervals = [[], [], exits, [], [], []]
        with patch.object(probe, 'sample_exits', side_effect=intervals) as sample, redirect_stdout(io.StringIO()):
            probe.check_stability(self.root, self.snapshots, self.node, b'config\n')
            self.assertEqual(sample.call_count, 6)

    def test_independent_traffic_checks(self):
        calls = []
        def ctl(*args):
            if args[0] == 'run':
                calls.append(args[1])
                return ''
            if args[0] == 'wait':
                self.assertEqual(args[2], 'pod/'+calls[-1])
                return ''
            self.assertEqual(args[:5], ('exec',calls[-1],'--','python','-c'))
            compile(args[5], '<client>', 'exec')
            calls.append(args[6:])
            if args[6:] == ('UDP',):
                raise subprocess.CalledProcessError(1, args)
            return 'DNS OK SOCK_STREAM\n' if args[6:] else 'missing metrics\n'
        with redirect_stdout(io.StringIO()), self.assertRaisesRegex(
                AssertionError, '^53/UDP: CalledProcessError; 9153/TCP: missing CoreDNS metrics OK$'):
            probe.check_traffic(ctl)
        self.assertEqual(calls, ['dns-client-53-udp', ('UDP',), 'dns-client-53-tcp', ('TCP',),
                                 'dns-client-9153-tcp', ()])

    def test_client_start_failure_does_not_skip_other_clients(self):
        executed = []
        def ctl(*args):
            if args[:2] == ('run','dns-client-53-udp'):
                raise subprocess.CalledProcessError(1, args)
            if args[0] == 'exec':
                executed.append(args[1])
                return 'DNS OK SOCK_STREAM' if args[1] == 'dns-client-53-tcp' else 'CoreDNS metrics OK'
        with redirect_stdout(io.StringIO()), self.assertRaisesRegex(AssertionError, '^53/UDP: CalledProcessError$'):
            probe.check_traffic(ctl)
        self.assertEqual(executed, ['dns-client-53-tcp','dns-client-9153-tcp'])

    def test_healthy(self):
        self.check()

    def test_exit_between_healthy_snapshots(self):
        for reason in ('139', '137 OOMKilled'):
            with self.subTest(reason=reason), self.assertRaisesRegex(AssertionError, r'samples: \[3\]$'):
                self.check([reason])

    def test_wrong_corefile(self):
        (self.snapshot/'Corefile').write_bytes(b'stale\n')
        with self.assertRaisesRegex(AssertionError, r'samples: \[1, 2, 3, 4, 5, 6\]$'):
            self.check()

    def test_reused_ip(self):
        with self.assertRaisesRegex(AssertionError, r'samples: \[1, 2, 3, 4, 5, 6\]$'):
            self.check(target='retired')


if __name__ == '__main__':
    unittest.main()
