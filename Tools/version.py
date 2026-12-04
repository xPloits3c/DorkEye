"""
DorkEye - single source of truth for version numbers.

Every module that shows a version imports it from here, so a release is a
one-line change in this file instead of a hunt through the codebase.
"""
__version__ = "5.2"

# The agents pipeline (Tools/dorkeye_agents.py) carries its own version.
AGENTS_VERSION = "3.1"
