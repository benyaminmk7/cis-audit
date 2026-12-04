import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import benchmark_review as br


BODY = """1.1 Synthetic <control> (Automated)
Profile Applicability:
• Level 1
Description:
Example
Audit:
Read evidence
\fRemediation:
Review changes
Impact:
Example
"""


class ReviewTests(unittest.TestCase):
    def test_extract_pages_and_duplicate(self):
        rule, = br.extract(BODY)
        self.assertEqual(rule['sections'], dict(Audit=1, Remediation=2, Impact=2))
        self.assertEqual(rule['profiles'], ['Level 1'])
        with self.assertRaises(ValueError):
            br.extract(BODY + '\f' + BODY)

    def test_report_scoping_and_escaping(self):
        with tempfile.TemporaryDirectory() as tmp:
            pdf = Path(tmp) / 'Example.pdf'
            pdf.write_bytes(b'example')
            out = pdf.with_suffix('.html')
            rules = br.extract(BODY)
            with self.assertRaises(ValueError):
                br.write_review(pdf, rules, 'host', ['Level 2'], {}, out)
            br.write_review(pdf, rules, '<host>', ['Level 1'], {}, out)
            source = out.read_text(encoding='utf-8')
            self.assertIn('Synthetic &lt;control&gt;', source)
            self.assertIn('&lt;host&gt;', source)
            self.assertIn('#page=2', source)
            with self.assertRaises(FileExistsError):
                br.write_review(pdf, rules, 'host', ['Level 1'], {}, out)

    def test_exact_versus_restrictive(self):
        import json
        packs = json.loads((br.BASE / 'linux_file_rules.json').read_text())
        version = next(k for k, v in packs.items() if v['os'] == ['debian'])
        info = os.stat_result((0o100600, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        original = Path.read_text
        def read(path, *args, **kwargs):
            if path == Path('/etc/os-release'):
                return 'ID=debian\nVERSION_ID="9"\n'
            return original(path, *args, **kwargs)
        with patch.object(Path, 'read_text', read), patch('platform.system', return_value='Linux'), patch('os.lstat', return_value=info):
            found = br.local_metadata(version)
        self.assertEqual(found['6.1.5'][0], 'Fail')
        self.assertEqual(found['6.1.8'][0], 'Pass')
