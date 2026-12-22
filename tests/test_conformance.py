import unittest
import xml.etree.ElementTree as ET

from check_conformance import check_xml, inventory


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.root = ET.Element("testsuites", failures="0", errors="0")
        self.suite = ET.SubElement(self.root, "testsuite", name="Kubernetes e2e suite",
                                   failures="0", errors="0")
        props = ET.SubElement(self.suite, "properties")
        self.props = {}
        for name, value in dict(DryRun="false", SuiteSucceeded="true", FlakeAttempts="0",
                                SuiteHasProgrammaticFocus="false", FocusStrings=r"\[Conformance\]",
                                SkipStrings="", SkipFiles="", FocusFiles="", LabelFilter="").items():
            self.props[name] = ET.SubElement(props, "property", name=name, value=value)
        for name in inventory():
            self.case = ET.SubElement(self.suite, "testcase", name="[It] " + name,
                                      status="passed", time="0.1")

    def test_complete_fixture(self):
        check_xml(self.root)

    def test_missing(self):
        self.suite.remove(self.case)
        self.assertRaises(ValueError, check_xml, self.root)

    def test_duplicate(self):
        self.suite.append(self.case)
        self.assertRaises(ValueError, check_xml, self.root)

    def test_skipped_or_failed(self):
        for tag in ("skipped", "failure", "error"):
            child = ET.SubElement(self.case, tag)
            self.assertRaises(ValueError, check_xml, self.root)
            self.case.remove(child)

    def test_filtered_or_simulated(self):
        for key, value in (("DryRun", "true"), ("SkipStrings", "Serial"), ("FlakeAttempts", "2")):
            prop = self.props[key]
            old = prop.get("value")
            prop.set("value", value)
            self.assertRaises(ValueError, check_xml, self.root)
            prop.set("value", old)


if __name__ == "__main__":
    unittest.main()
