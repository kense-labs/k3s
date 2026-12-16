import unittest
from basics_monitor import check


def node(role, ip, ready="True", runtime="krun://2"):
    return {"metadata":{"name":role+"-0-case"},
            "status":{"nodeInfo":{"containerRuntimeVersion":runtime},
                      "conditions":[{"type":"Ready","status":ready}],
                      "addresses":[{"type":"InternalIP","address":ip}]}}


class BasicsMonitorTests(unittest.TestCase):
    def test_requires_exact_ready_pair(self):
        a, b = "192.0.2.1", "192.0.2.2"
        server, agent = node("server",a), node("agent",b)
        self.assertEqual(set(check([agent,server],"case")), {"agent-0-case","server-0-case"})
        for bad in ([agent], [agent,server,server], [server,node("agent",a)],
                    [server,node("other",b)], [server,node("agent",b,"False")],
                    [server,node("agent",b,runtime="other://2")]):
            with self.subTest(items=bad):
                self.assertIsNone(check(bad,"case"))
