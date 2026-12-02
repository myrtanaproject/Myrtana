"""Quick variant of the deterministic wire fuzzing (200 inputs per function).

Run from crypto\\v2:  python -m unittest test_fuzz_wire -v
The full run is only through the script:  python -B fuzz_wire.py
"""

import unittest

import fuzz_wire

QUICK_INPUTS = 200


class QuickFuzz(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = fuzz_wire.run(QUICK_INPUTS)

    def test_all_functions_covered(self):
        self.assertEqual(len(self.results), len(fuzz_wire.TARGETS))
        for r in self.results:
            self.assertEqual(r["inputs"], QUICK_INPUTS, r["name"])

    def test_no_unexpected_exceptions(self):
        bad = [(r["name"], u) for r in self.results for u in r["unexpected"]]
        self.assertEqual(bad, [])

    def test_no_slow_inputs_or_memory_growth(self):
        self.assertEqual(fuzz_wire.failures(self.results), [])

    def test_valid_packets_are_accepted(self):
        for r in self.results:
            self.assertGreater(r["accepted"], 0, r["name"])


if __name__ == "__main__":
    unittest.main()
