"""The installed package's version: pyproject.toml is its only source."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("mtawaf")
except PackageNotFoundError:  # running from a source tree that was never installed
    __version__ = "0+unknown"
