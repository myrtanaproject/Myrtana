"""Run the separate network test set (modules nettest_*.py that need a real Tor binary).

These modules are kept out of the full run (`-m unittest discover -p "test_*.py"`).
Run from anywhere with the venv Python:
    $env:MYRTANA_TOR_PATH='C:\\...\\tor.exe'; .venv\\Scripts\\python.exe run_net_tests.py
Extra arguments (for example -v) are passed through to unittest.
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

if __name__ == "__main__":
    os.chdir(HERE)
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    unittest.main(module=None,
                  argv=[sys.argv[0], "discover", "-s", HERE, "-t", HERE, "-p", "nettest_*.py"]
                  + sys.argv[1:])
