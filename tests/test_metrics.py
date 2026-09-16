import unittest
from src.metrics import accuracy, precision_recall_f1, mae, rmse

class TestMetrics(unittest.TestCase):
    def test_accuracy(self):
        self.assertEqual(accuracy([1,0,1,1], [1,0,0,1]), 0.75)

    def test_perfect_classification(self):
        m = precision_recall_f1([1,1,0], [1,1,0], positive=1)
        self.assertEqual(m, {"precision": 1.0, "recall": 1.0, "f1": 1.0})

    def test_regression(self):
        self.assertAlmostEqual(mae([2,3,4],[2,3,5]), 1/3)
        self.assertAlmostEqual(rmse([2,3],[2,5])**2, 2.0)

    def test_length_mismatch(self):
        with self.assertRaises(ValueError):
            accuracy([1], [1, 2])
