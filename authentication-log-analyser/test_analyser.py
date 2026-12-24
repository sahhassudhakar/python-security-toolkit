import unittest
import tempfile
from pathlib import Path
from analyser import analyse_logs


class TestLogAnalyser(unittest.TestCase):
    def analyse_sample(self, logs):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'test_logs.txt'
            path.write_text(logs, encoding='utf-8')
            return analyse_logs(path)

    def test_normal_login(self):
        report = self.analyse_sample('2026-12-24 10:00:00 SUCCESS admin 192.0.2.10')
        self.assertIn('Successful logins: 1', report)
        self.assertIn('Total alerts: 0', report)

    def test_brute_force(self):
        logs = '2026-12-24 10:00:00 FAILED admin 203.0.113.42\n' * 5
        report = self.analyse_sample(logs)
        self.assertIn('Potential brute-force activity', report)
        self.assertIn('Total alerts: 1', report)

    def test_potential_compromise(self):
        logs = '2026-12-24 10:00:00 FAILED admin 203.0.113.42\n' * 5
        logs += '2026-12-24 10:01:00 SUCCESS admin 203.0.113.42'
        report = self.analyse_sample(logs)
        self.assertIn('[HIGH]', report)
        self.assertIn('Total alerts: 2', report)

    def test_password_spraying(self):
        logs = '\n'.join(f'2026-12-24 10:00:00 FAILED {user} 203.0.113.42'
                         for user in ['alice', 'bob', 'charlie'])
        report = self.analyse_sample(logs)
        self.assertIn('Potential password spraying', report)

    def test_malformed_log(self):
        report = self.analyse_sample('INVALID LOG ENTRY')
        self.assertIn('Malformed entries: 1', report)
        self.assertIn('Total login attempts: 0', report)

    def test_empty_file(self):
        report = self.analyse_sample('')
        self.assertIn('Total login attempts: 0', report)
        self.assertIn('Failure rate: 0.00%', report)

    def test_different_username(self):
        logs = '2026-12-24 10:00:00 FAILED admin 203.0.113.42\n' * 5
        logs += '2026-12-24 10:01:00 SUCCESS alice 203.0.113.42'
        self.assertNotIn('[HIGH]', self.analyse_sample(logs))

    def test_success_resets_streak(self):
        logs = '2026-12-24 10:00:00 FAILED admin 203.0.113.42\n' * 3
        logs += '2026-12-24 10:01:00 SUCCESS admin 203.0.113.42\n'
        logs += '2026-12-24 10:02:00 FAILED admin 203.0.113.42\n' * 2
        logs += '2026-12-24 10:03:00 SUCCESS admin 203.0.113.42'
        self.assertNotIn('[HIGH]', self.analyse_sample(logs))


if __name__ == '__main__':
    unittest.main()
