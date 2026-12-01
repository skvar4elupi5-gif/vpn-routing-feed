"""Single-object policy release format, shared by publisher and verifier."""
import base64
import hashlib
import json
import re
import time

from baseline import enc, policy, require, validate_domain

MAX_WIRE = 7_000_000


def pack(manifest, signature):
    return enc(dict(format=1, manifest=base64.b64encode(manifest).decode('ascii'),
                    signature=base64.b64encode(signature).decode('ascii')))


def unpack(wire):
    require(len(wire) <= MAX_WIRE, 'FEED_TOO_LARGE')
    obj = json.loads(wire)
    require(set(obj) == {'format', 'manifest', 'signature'} and obj['format'] == 1, 'FEED_FORMAT')
    manifest = base64.b64decode(obj['manifest'], validate=True)
    signature = base64.b64decode(obj['signature'], validate=True)
    require(0 < len(manifest) <= 5_000_000 and 0 < len(signature) <= 16384, 'FEED_SIZE')
    return manifest, signature


def verify_release(wire, verify, previous=None, now=None):
    raw, signature = unpack(wire)
    verify(raw, signature)
    data = json.loads(raw)
    now = time.time() if now is None else now
    require({'serial', 'expires', 'policy'} <= set(data) <=
            {'serial', 'expires', 'policy', 'domain_overrides', 'upstream'}, 'FEED_MANIFEST_FIELDS')
    domain_overrides(data)
    sources = data.get('upstream', {})
    require(isinstance(sources, dict) and len(sources) <= 3, 'FEED_UPSTREAM_FORMAT')
    for item in sources.values():
        require(isinstance(item, dict) and set(item) == {'sha', 'time'} and
                re.fullmatch('[a-f0-9]{40}', item['sha']) and type(item['time']) is int,
                'FEED_UPSTREAM_FORMAT')
    require(type(data['serial']) is int and data['serial'] > 0 and
            type(data['expires']) is int and now < data['expires'] <= now+30*86400,
            'FEED_INVALID_METADATA')
    policy(data['policy'])
    if previous is not None:
        old_serial = json.loads(previous)['serial']
        require(data['serial'] >= old_serial, 'FEED_DOWNGRADE')
        require(data['serial'] != old_serial or raw == previous, 'FEED_SERIAL_REUSED')
    return raw


def verify_key(raw_key, expected_hash):
    require(hashlib.sha256(raw_key).hexdigest() == expected_hash,
            'FEED_PUBLIC_KEY_PIN_MISMATCH')

def domain_overrides(manifest):
    rules = manifest.get('domain_overrides', {})
    require(isinstance(rules, dict) and len(rules) <= 10000, 'FEED_OVERRIDES_INVALID')
    controls = {'api.ipify.org': 'fi', 'api64.ipify.org': 'direct'}
    for name, route in rules.items():
        validate_domain(name)
        require(route in ('fi', 'direct'), 'FEED_OVERRIDE_ROUTE')
        for host, control in controls.items():
            matches = host == name[5:] if name.startswith('full:') else host == name or host.endswith('.' + name)
            require(not matches or route == control, 'FEED_OVERRIDE_CONTROL')
    return rules

