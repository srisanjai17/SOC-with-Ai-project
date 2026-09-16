import unittest
from src.validation import (ValidationError, require_not_empty, require_number,
                            require_range, require_list_of_numbers)

class TestValidation(unittest.TestCase):
    def test_empty_rejected(self):
        with self.assertRaises(ValidationError):
            require_not_empty([], "items")

    def test_bool_not_number(self):
        with self.assertRaises(ValidationError):
            require_number(True)

    def test_range(self):
        self.assertEqual(require_range(5, 0, 10), 5)
        with self.assertRaises(ValidationError):
            require_range(11, 0, 10)

    def test_list_of_numbers(self):
        self.assertEqual(require_list_of_numbers([1, 2.5, 3]), [1, 2.5, 3])
        with self.assertRaises(ValidationError):
            require_list_of_numbers([1, "x"])
