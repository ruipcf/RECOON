"""
Top-level conftest: adds backend package to sys.path for unit tests.
"""

import sys
import os

# Allow unit tests to import from backend/app
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
