from datetime import date
import unittest
from gate import evaluate

REPORT={'Results':[{'Target':'example-image','Vulnerabilities':[{'VulnerabilityID':'EXAMPLE-1','PkgName':'example','InstalledVersion':'1','Severity':'HIGH'}]}]}


class ReleaseTests(unittest.TestCase):
    def test_high_finding_blocks(self):
        self.assertFalse(evaluate(REPORT,[],date(2026,12,3))['passed'])

    def test_exception_expires(self):
        exception={'id':'EXAMPLE-1','package':'example','version':'1','expires':'2026-12-03','owner':'demo','reason':'test fixture'}
        self.assertTrue(evaluate(REPORT,[exception],date(2026,12,3))['passed'])
        self.assertFalse(evaluate(REPORT,[exception],date(2026,12,4))['passed'])

    def test_exception_cannot_hide_another_version(self):
        exception={'id':'EXAMPLE-1','package':'example','version':'2','expires':'2026-12-30','owner':'demo','reason':'test fixture'}
        self.assertFalse(evaluate(REPORT,[exception],date(2026,12,3))['passed'])

    def test_malformed_report_does_not_pass(self):
        for report in [{}, {'Results': [{'Vulnerabilities': [{'PkgName': 'missing-severity'}]}]}]:
            with self.subTest(report=report), self.assertRaises(ValueError):
                evaluate(report, [], date(2026,12,3))

    def test_high_misconfiguration_blocks_release(self):
        report = {'Results': [{'Target': 'Dockerfile', 'Misconfigurations': [{'ID': 'DEMO-ROOT', 'Severity': 'HIGH', 'Title': 'Root user'}]}]}
        self.assertFalse(evaluate(report, [], date(2026,12,3))['passed'])
