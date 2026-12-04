import tempfile
import unittest
from pathlib import Path

from cis_audit import metrics, read_results, render

SAMPLE = Path(__file__).resolve().parent.parent / "examples" / "sample.xml"


class ReportTests(unittest.TestCase):
    def read_xml(self, xml, result_id=None):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.xml"
            path.write_bytes(xml)
            return read_results(path, result_id)

    def test_scanner_score_and_result_coverage(self):
        report = read_results(SAMPLE, None)
        summary = metrics(report["findings"])
        self.assertEqual(report["scores"][0]["value"], "50")
        self.assertEqual(summary["pass_rate"], 50)
        self.assertEqual(summary["coverage"], 66.7)
        self.assertEqual(summary["unresolved"], 1)

    def test_arf_embedded_benchmark(self):
        report = self.read_xml(b"<arf>" + SAMPLE.read_bytes().split(b"\n", 1)[1] + b"</arf>")
        self.assertEqual(report["benchmark"], "Example server baseline")

    def test_utf16_and_unsafe_markup(self):
        xml = SAMPLE.read_text(encoding="utf-8").split("\n", 1)[1]
        self.assertEqual(self.read_xml(xml.encode("utf-16"))["target"], "example-server")
        with self.assertRaisesRegex(ValueError, "DTDs"):
            self.read_xml(('<!DOCTYPE Benchmark>' + xml).encode("utf-16"))

    def test_multiple_results_are_ambiguous(self):
        xml = SAMPLE.read_bytes().split(b"\n", 1)[1]
        second = xml.replace(b"testresult_demo", b"testresult_other")
        with self.assertRaisesRegex(ValueError, "found 2"):
            self.read_xml(b"<arf>" + xml + second + b"</arf>")
        report = self.read_xml(b"<arf>" + xml + second + b"</arf>",
                               "xccdf_example_testresult_other")
        self.assertEqual(report["result_id"], "xccdf_example_testresult_other")

    def test_output_escapes_markup(self):
        report = read_results(SAMPLE, None)
        report["target"] = "<img src=x onerror=alert(1)>"
        report["summary"] = metrics(report["findings"])
        page = render(report)
        self.assertNotIn(report["target"], page)
        self.assertIn("&lt;img", page)


if __name__ == "__main__":
    unittest.main()
