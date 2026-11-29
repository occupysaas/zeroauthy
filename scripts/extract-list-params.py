#!/usr/bin/env python3
"""Freeze the documented query parameters of Auth0's Management API GET
operations (Plan 38d's list-parameter audit).

Usage: python3 -I scripts/extract-list-params.py management-api-oas.json > internal/mgmt/testdata/auth0-list-params.json

The input is Auth0's published Management OpenAPI; the output maps each
path (with {} for path parameters) to its sorted query parameter names,
for every GET operation that has query parameters.
"""
import hashlib
import json
import re
import sys

raw = open(sys.argv[1], 'rb').read()
doc = json.loads(raw)
routes = {}
for path, ops in doc['paths'].items():
    op = ops.get('get')
    if not isinstance(op, dict):
        continue
    names = sorted({p['name'] for p in op.get('parameters', []) if p.get('in') == 'query'})
    if names:
        routes[re.sub(r'\{[^}]+\}', '{}', path)] = names
json.dump({'source': 'https://auth0.com/docs/oas/management/v2/management-api-oas.json',
           'sha256': hashlib.sha256(raw).hexdigest(), 'routes': dict(sorted(routes.items()))},
          sys.stdout, indent=1, sort_keys=False)
sys.stdout.write('\n')
