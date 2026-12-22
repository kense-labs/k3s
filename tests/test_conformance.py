import unittest
import xml.etree.ElementTree as ET

from check_conformance import check_xml, inventory, ginkgo_labels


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

    def json_suite(self):
        reports = []
        for case in self.suite.findall("testcase"):
            name = case.get("name").removeprefix("[It] ")
            container, leaf = name.split(" ", 1)
            reports.append(dict(LeafNodeType="It", ContainerHierarchyTexts=[container],
                                LeafNodeText=leaf, ContainerHierarchyLabels=[["sig-test"], None],
                                LeafNodeLabels=["sig-test", "Conformance"], State="passed",
                                NumAttempts=1, MaxFlakeAttempts=0, RunTime=100000000))
            case.set("name", f"[It] {name} [sig-test, Conformance]")
        for i in range(2744):
            case = ET.SubElement(self.suite, "testcase", name=f"[It] {i}", status="skipped")
            ET.SubElement(case, "skipped")
        reports.extend(dict(LeafNodeType="It", ContainerHierarchyTexts=[], LeafNodeText=str(i),
                            State="skipped", NumAttempts=0) for i in range(2744))
        return dict(SuiteDescription="Kubernetes e2e suite", SuiteSucceeded=True,
                    SuiteHasProgrammaticFocus=False, SpecReports=reports,
                    PreRunStats=dict(TotalSpecs=3206, SpecsThatWillRun=462),
                    SuiteConfig=dict(FocusStrings=[r"\[Conformance\]"], FocusFiles=None,
                                     SkipFiles=None, SkipStrings=None, LabelFilter="",
                                     DryRun=False, FlakeAttempts=0))

    def test_ginkgo_inherited_labels(self):
        labels = ginkgo_labels([self.json_suite()])
        check_xml(self.root, labels)
        skipped = self.suite.findall("testcase")[-1]
        skipped.set("status", "passed")
        self.assertRaises(ValueError, check_xml, self.root, labels)
        skipped.set("status", "skipped")
        self.case.set("name", self.case.get("name") + " [other]")
        self.assertRaises(ValueError, check_xml, self.root, labels)

    def test_json_rejects_incomplete_or_retried_runs(self):
        suite = self.json_suite()
        reports = suite["SpecReports"]
        self.assertRaises(ValueError, ginkgo_labels, [suite, suite])
        for target, key, value in ((suite, "SuiteSucceeded", False),
                                   (suite["SuiteConfig"], "SkipStrings", ["Serial"]),
                                   (reports[0], "State", "failed"), (reports[0], "RunTime", 0),
                                   (reports[0], "NumAttempts", 2), (reports[0], "State", "skipped"),
                                   (reports[-1], "State", "passed")):
            old = target[key]
            target[key] = value
            self.assertRaises(ValueError, ginkgo_labels, [suite])
            target[key] = old
        reports.pop()
        self.assertRaises(ValueError, ginkgo_labels, [suite])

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
