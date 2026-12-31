from io import StringIO
import json
from types import SimpleNamespace
import unittest

from trace_rotation import instrument, prefer_last_leader
from rotation_summary import summarize


class TestRotation(unittest.TestCase):
    def test_discovery_rechecks_role_and_fails_over(self):
        calls = []
        leader = 3

        def request(server, path):
            self.assertEqual(path, '/_k3s/raft/status')
            calls.append(server)
            if server == 3 and leader != 3:
                raise TimeoutError
            return {'role': 'leader' if server == leader else 'follower'}

        driver = SimpleNamespace(SERVERS=(1, 2, 3), request=request)
        prefer_last_leader(driver)
        self.assertEqual(driver.leader_server(), 3)
        self.assertEqual(driver.leader_server(), 3)
        leader = 2
        self.assertEqual(driver.leader_server(), 2)
        self.assertEqual(calls, [1, 2, 3, 3, 3, 1, 2])
        self.assertEqual(driver.SERVERS, (1, 2, 3))
        leader = None
        with self.assertRaises(RuntimeError):
            driver.leader_server()

    def test_only_completed_rotations(self):
        def noop(*args):
            return True

        driver = SimpleNamespace(request=noop, delete=noop, launch=noop,
                                 wait_pod_absent=noop, verify=noop)
        trace = StringIO()
        instrument(driver, trace)
        driver.launch(None, 'initial', 'cp')
        driver.verify()
        driver.delete(None, 'initial')
        driver.wait_pod_absent('initial')
        driver.launch(None, 'replacement', 'cp')
        driver.request(None, '/pods')
        driver.verify()
        driver.delete(None, 'replacement')
        report = summarize([json.loads(line) for line in trace.getvalue().splitlines()])
        self.assertEqual(report['cycles'], 1)
        self.assertEqual(report['slowest']['requests'], {'/pods': 1})
        self.assertEqual(report['slowest']['victim'], 'initial')


if __name__ == '__main__':
    unittest.main()
