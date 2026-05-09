#!/usr/bin/env python3
"""
SecretGuard — legacy entry point. Redirects to new package.
"""
import sys
from secretguard.cli import main

sys.exit(main())
