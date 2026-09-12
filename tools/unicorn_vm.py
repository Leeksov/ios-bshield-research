#!/usr/bin/env python3
"""Compatibility CLI for authenticated BShield recovery.

The old permissive 'VM' harness was superseded after its vector ABI bug was
identified. Use --output DIR; see bshield_recover.py for the checked workflow.
"""
from bshield_recover import main

if __name__ == '__main__':
    main()
