import unittest
from src.core import normalize, process

class TestCore(unittest.TestCase):
    def test_normalize_basic(self):
        self.assertEqual(normalize([0, 5, 10]), [0.0, 0.5, 1.0])

    def test_normalize_equal_values_edge_case(self):
        self.assertEqual(normalize([7, 7, 7]), [0.5, 0.5, 0.5])

    def test_normalize_empty_rejected(self):
        with self.assertRaises(Exception):
            normalize([])

    def test_process_shape(self):
        r = process([1, 2, 3])
        self.assertEqual(r["count"], 3)
        self.assertEqual(len(r["normalized"]), 3)
