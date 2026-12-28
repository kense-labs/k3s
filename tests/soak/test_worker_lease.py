import unittest

from check_worker_lease import validate


class LeaseJournal(unittest.TestCase):
    def test_invocation(self):
        join = "k3s agent joined https://cp:6443 node=worker krun=/test"
        retry = "k3s agent: heartbeat status=0 elapsed_ms=250 expired=false"
        self.assertEqual(validate([join, retry], "worker"), 1)
        for lines in ([], [retry], [join, join], [join.replace("worker", "worker-2")],
                      [join, "k3s agent: heartbeat status=200 elapsed_ms=16048 expired=true"],
                      [join, "k3s agent: node lease lost >20s; self-fenced local sandboxes"]):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                validate(lines, "worker")


if __name__ == "__main__":
    unittest.main()
