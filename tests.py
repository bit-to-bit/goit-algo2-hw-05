import json
import os
import tempfile
import unittest

from main1 import BloomFilter, check_password_uniqueness
from main2 import count_unique_exact, count_unique_hyperloglog, load_ip_addresses


class TestBloomFilter(unittest.TestCase):
    def setUp(self):
        self.bloom = BloomFilter(size=1000, num_hashes=3)

    def test_add_and_contains(self):
        self.bloom.add("secret")
        self.assertTrue(self.bloom.contains("secret"))

    def test_not_contains(self):
        self.assertFalse(self.bloom.contains("notadded"))

    def test_empty_string(self):
        self.bloom.add("")
        self.assertFalse(self.bloom.contains(""))

    def test_none_value(self):
        self.bloom.add(None)
        self.assertFalse(self.bloom.contains(None))

    def test_multiple_items(self):
        items = ["alpha", "beta", "gamma"]
        for item in items:
            self.bloom.add(item)
        for item in items:
            self.assertTrue(self.bloom.contains(item))

    def test_non_string_not_added(self):
        self.bloom.add(12345)
        self.assertFalse(self.bloom.contains(12345))

    def test_different_num_hashes(self):
        bf = BloomFilter(size=500, num_hashes=5)
        bf.add("test")
        self.assertTrue(bf.contains("test"))
        self.assertFalse(bf.contains("other"))


class TestCheckPasswordUniqueness(unittest.TestCase):
    def setUp(self):
        self.bloom = BloomFilter(size=1000, num_hashes=3)
        existing = ["password123", "admin123", "qwerty123"]
        for p in existing:
            self.bloom.add(p)

    def test_already_used_password(self):
        results = check_password_uniqueness(self.bloom, ["password123"])
        self.assertEqual(results["password123"], "вже використаний")

    def test_unique_password(self):
        results = check_password_uniqueness(self.bloom, ["brandnew"])
        self.assertEqual(results["brandnew"], "унікальний")

    def test_empty_list(self):
        results = check_password_uniqueness(self.bloom, [])
        self.assertEqual(results, {})

    def test_mixed_passwords(self):
        results = check_password_uniqueness(self.bloom, ["admin123", "newone"])
        self.assertEqual(results["admin123"], "вже використаний")
        self.assertEqual(results["newone"], "унікальний")

    def test_example_from_task(self):
        bloom = BloomFilter(size=1000, num_hashes=3)
        for p in ["password123", "admin123", "qwerty123"]:
            bloom.add(p)
        results = check_password_uniqueness(bloom, ["password123", "newpassword", "admin123", "guest"])
        self.assertEqual(results["password123"], "вже використаний")
        self.assertEqual(results["newpassword"], "унікальний")
        self.assertEqual(results["admin123"], "вже використаний")
        self.assertEqual(results["guest"], "унікальний")

    def test_unique_password_added_to_filter(self):
        bloom = BloomFilter(size=1000, num_hashes=3)
        results = check_password_uniqueness(bloom, ["fresh1", "fresh1"])
        self.assertEqual(results["fresh1"], "вже використаний")

    def test_none_in_list(self):
        results = check_password_uniqueness(self.bloom, [None])
        self.assertIn(None, results)

    def test_empty_string_in_list(self):
        results = check_password_uniqueness(self.bloom, [""])
        self.assertIn("", results)


class TestLoadIpAddresses(unittest.TestCase):
    def _make_temp_log(self, lines):
        tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False, encoding="utf-8")
        for line in lines:
            tmp.write(line + "\n")
        tmp.close()
        return tmp.name

    def test_valid_lines_parsed(self):
        lines = [
            json.dumps({"remote_addr": "1.2.3.4"}),
            json.dumps({"remote_addr": "5.6.7.8"}),
        ]
        path = self._make_temp_log(lines)
        try:
            result = load_ip_addresses(path)
            self.assertEqual(result, ["1.2.3.4", "5.6.7.8"])
        finally:
            os.unlink(path)

    def test_invalid_json_skipped(self):
        lines = [
            json.dumps({"remote_addr": "1.1.1.1"}),
            "not a json line {{{{",
            json.dumps({"remote_addr": "2.2.2.2"}),
        ]
        path = self._make_temp_log(lines)
        try:
            result = load_ip_addresses(path)
            self.assertEqual(result, ["1.1.1.1", "2.2.2.2"])
        finally:
            os.unlink(path)

    def test_missing_remote_addr_skipped(self):
        lines = [
            json.dumps({"other_field": "value"}),
            json.dumps({"remote_addr": "3.3.3.3"}),
        ]
        path = self._make_temp_log(lines)
        try:
            result = load_ip_addresses(path)
            self.assertEqual(result, ["3.3.3.3"])
        finally:
            os.unlink(path)

    def test_empty_file(self):
        path = self._make_temp_log([])
        try:
            result = load_ip_addresses(path)
            self.assertEqual(result, [])
        finally:
            os.unlink(path)


class TestCountUnique(unittest.TestCase):
    def setUp(self):
        self.ip_list = ["1.1.1.1", "2.2.2.2", "1.1.1.1", "3.3.3.3", "2.2.2.2"]

    def test_exact_count(self):
        count, elapsed = count_unique_exact(self.ip_list)
        self.assertEqual(count, 3)
        self.assertGreaterEqual(elapsed, 0)

    def test_exact_count_all_unique(self):
        ips = ["1.0.0.1", "1.0.0.2", "1.0.0.3"]
        count, _ = count_unique_exact(ips)
        self.assertEqual(count, 3)

    def test_exact_count_empty(self):
        count, _ = count_unique_exact([])
        self.assertEqual(count, 0)

    def test_hyperloglog_approximate(self):
        large_list = [f"192.168.{i // 256}.{i % 256}" for i in range(1000)]
        exact_count, _ = count_unique_exact(large_list)
        hll_count, elapsed = count_unique_hyperloglog(large_list)
        self.assertGreaterEqual(elapsed, 0)
        self.assertAlmostEqual(hll_count, exact_count, delta=exact_count * 0.05)

    def test_hyperloglog_empty(self):
        count, _ = count_unique_hyperloglog([])
        self.assertEqual(count, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
