"""EPSS Desk: rank vulnerabilities by exploitation likelihood, KEV status and CVSS."""

import logging as _logging

__version__ = "1.2.0"

# Library users get no output unless they configure logging. The app configures it in setup_logging().
_logging.getLogger("epss_desk").addHandler(_logging.NullHandler())
