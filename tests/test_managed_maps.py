"""Validate memory classification without inferring allocator ownership."""
import unittest

from bench_managed_maps import summarize


class MapsTest(unittest.TestCase):
    def test_grouping(self):
        lines = [
            "100000-900000 rw-p 00000000 00:00 0",
            "Rss: 800 kB",
            "AnonHugePages: 0 kB",
            "900000-b00000 r-xp 00000000 08:01 100 /tmp/fixture",
            "Rss: 256 kB",
            "c00000-e00000 rw-p 00000000 00:00 0",
            "Rss: 2048 kB",
            "AnonHugePages: 2048 kB",
            "e00000-e10000 rw-p 00000000 00:00 0",
            "Rss: 8 kB",
            "e10000-e20000 rw-p 00000000 00:00 0",
            "Rss: 16 kB",
        ]
        data = summarize(lines)
        self.assertEqual(data["rssKiB"],3128)
        self.assertEqual(data["residentKiB"]["file"],256)
        self.assertEqual(data["residentKiB"]["anonymous8192KiB"],800)
        self.assertEqual(data["anonHugeKiB"],2048)
        self.assertEqual(data["largestAnonymousGroupsKiB"],[(64,24)])

    def test_incomplete(self):
        header = "100000-900000 rw-p 00000000 00:00 0"
        for rows in [[],[header],[header,header],["Rss: 4 kB"],[header,"Rss: 4 B"]]:
            with self.subTest(rows=rows):
                self.assertRaises(ValueError,summarize,rows)


if __name__ == "__main__":
    unittest.main()
