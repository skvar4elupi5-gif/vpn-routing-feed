"""Build and atomically publish Stage 037 policy on a separate Linux host."""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import tempfile
import time
import urllib.request
from bisect import bisect_left
from datetime import datetime, timezone
from pathlib import Path

import geodata
from baseline import PRIVATE4, enc, policy, require, validate_domain
from feed_release import MAX_WIRE, domain_overrides, pack, verify_release

COMBINED = 'runetfreedom/russia-v2ray-rules-dat'
GEOSITE = 'runetfreedom/russia-blocked-geosite'
GEOIP = 'runetfreedom/russia-blocked-geoip'
LIMIT = 128 * 1024 * 1024


def fetch(url, limit):
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request(url, headers={'User-Agent': 'vpn-stage037-publisher'})
    with opener.open(request, timeout=30) as response:
        payload = response.read(limit + 1)
    require(0 < len(payload) <= limit, 'UPSTREAM_PAYLOAD_SIZE')
    return payload


def release_ref(repo, now):
    ref = json.loads(fetch(f'https://api.github.com/repos/{repo}/commits/release', 256000))
    commit = ref['sha']
    require(re.fullmatch('[a-f0-9]{40}', commit), 'UPSTREAM_BAD_COMMIT')
    timestamp = int(datetime.strptime(ref['commit']['committer']['date'],
                                     '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc).timestamp())
    require(now - 36 * 3600 <= timestamp <= now + 600, 'UPSTREAM_STALE_OR_FUTURE')
    return {'sha': commit, 'time': timestamp}

def asset(repo, commit, file):
    base = f'https://raw.githubusercontent.com/{repo}/{commit}/{file}'
    checksum = fetch(base + '.sha256sum', 4096).decode('ascii').strip()
    match = re.fullmatch(r'([A-Fa-f0-9]{64})(?:[ \t]+\*?([^\r\n]+))?', checksum)
    require(match and match[2] in (None, file, './' + file), 'UPSTREAM_BAD_CHECKSUM_FILE')
    raw = fetch(base, LIMIT)
    require(hashlib.sha256(raw).hexdigest() == match[1].lower(), 'UPSTREAM_CHECKSUM_MISMATCH')
    return raw


def upstream(mode, now):
    require(mode in ('combined', 'split'), 'SOURCE_MODE')
    site_repo, ip_repo = (COMBINED, COMBINED) if mode == 'combined' else (GEOSITE, GEOIP)
    refs = {repo: release_ref(repo, now) for repo in sorted({site_repo, ip_repo})}
    return (asset(site_repo, refs[site_repo]['sha'], 'geosite.dat'),
            asset(ip_repo, refs[ip_repo]['sha'], 'geoip.dat'), refs)

def ipv4(items):
    output = list(ipaddress.collapse_addresses(ipaddress.IPv4Network(item) for item in items))
    for item in output:
        require(item.is_global and not any(item.overlaps(net) for net in PRIVATE4),
                'UNSAFE_IPV4_OVERRIDE')
    return output


def subtract(items, excluded):
    cuts = [(int(n.network_address), int(n.broadcast_address))
            for n in ipaddress.collapse_addresses(excluded)]
    ends = [end for _, end in cuts]
    remaining = []
    for item in ipaddress.collapse_addresses(items):
        start, last = int(item.network_address), int(item.broadcast_address)
        index = bisect_left(ends, start)
        while index < len(cuts) and cuts[index][0] <= last:
            left, right = cuts[index]
            if left > start:
                remaining.extend(ipaddress.summarize_address_range(
                    ipaddress.IPv4Address(start), ipaddress.IPv4Address(left - 1)))
            start = max(start, right + 1)
            index += 1
        if start <= last:
            remaining.extend(ipaddress.summarize_address_range(
                ipaddress.IPv4Address(start), ipaddress.IPv4Address(last)))
    return remaining


def prune(items, preserve=()):
    output = set(preserve)
    for rule in sorted(items, key=lambda rule: (rule.count('.'), rule.startswith('full:'), rule)):
        name = rule[5:] if rule.startswith('full:') else rule
        labels = name.split('.')
        if not any('.'.join(labels[i:]) in output for i in range(len(labels) - 1)):
            output.add(rule)
    return output


def build(seed, config, geosite, geoip):
    policy(seed)
    extra = config['dlc_fi_categories']
    require(isinstance(extra, list) and all(x in ('telegram', 'youtube', 'instagram', 'whatsapp',
                                                'discord', 'openai') for x in extra),
            'DLC_CATEGORY_NOT_ALLOWED')
    sites = geodata.domains(geosite, {'ru-blocked', 'ru-available-only-inside', *extra})
    ips = geodata.networks(geoip, {'ru-blocked-community', 're-filter', 'yandex'})
    fi = prune(set(seed['fi_domains']) | set().union(*(sites[x] for x in ['ru-blocked', *extra])),
               ('api.ipify.org',))
    controls = {'yandex.ru', 'www.yandex.ru', 'api64.ipify.org'}
    ru = prune((set(seed['direct_domains']) | sites['ru-available-only-inside']) - fi, controls)
    exceptions = dict(config['domain_overrides'])
    for host, route in {'api.ipify.org': 'fi', 'api64.ipify.org': 'direct'}.items():
        name = 'full:' + host
        require(exceptions.get(name, route) == route, 'FEED_OVERRIDE_CONTROL')
        exceptions[name] = route
    domain_overrides({'domain_overrides': exceptions})

    ru_add = ipv4(config['direct_ipv4_overrides'])
    fi_add = ipv4(config['fi_ipv4_overrides'])
    require(subtract(ru_add, fi_add) == ru_add, 'IP_OVERRIDE_OVERLAP')
    def usable(items):
        return [n for n in items if n.is_global and not any(n.overlaps(net) for net in PRIVATE4)]
    fi_ipv4 = subtract(usable(ips['ru-blocked-community'] | ips['re-filter']) +
                       ipv4(seed['fi_ipv4']) + fi_add, ru_add)
    ru_ipv4 = list(ipaddress.collapse_addresses(
        subtract(usable(ips['yandex']) + ipv4(seed['direct_ipv4']), fi_ipv4) + ru_add))
    forbidden = [ipaddress.IPv4Network(x) for x in config.get('publication_denied_ipv4', [])]
    ru_ipv4, fi_ipv4 = subtract(ru_ipv4, forbidden), subtract(fi_ipv4, forbidden)
    secret_pattern = config.get('publication_secret_pattern')
    if secret_pattern:
        ru = {rule for rule in ru if not secret_pattern.search(rule.encode())}
        fi = {rule for rule in fi if not secret_pattern.search(rule.encode())}
    out = dict(direct_domains=sorted(ru), fi_domains=sorted(fi),
               direct_ipv4=list(map(str, ru_ipv4)), fi_ipv4=list(map(str, fi_ipv4)))
    require(all(out.values()), 'EMPTY_COMPILED_POLICY')
    require(max(sum(n.num_addresses for n in group) for group in (ru_ipv4, fi_ipv4)) <= 2**26,
            'POLICY_IP_COVERAGE_TOO_BROAD')
    return policy(out), exceptions


def validate_delta(previous, current, max_delta):
    require(type(max_delta) is int and 1 <= max_delta <= 100, 'BAD_DELTA_THRESHOLD')
    for key, values in current.items():
        new = set(values)
        if previous is None:
            continue
        old = set(previous[key])
        require(len(old ^ new) * 100 <= max_delta * max(1, len(old)), 'POLICY_DELTA_EXCEEDED:' + key)
        if key.endswith('ipv4'):
            def coverage(items):
                return sum(n.num_addresses for n in ipaddress.collapse_addresses(map(ipaddress.IPv4Network, items)))
            span = coverage(old)
            require(abs(coverage(new) - span) * 100 <= max_delta * max(1, span),
                    'IP_COVERAGE_DELTA_EXCEEDED:' + key)


def atomic_publish(path, wire):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        temporary = Path(out.name)
        try:
            out.write(wire)
            out.flush()
            if os.name == 'posix':
                os.fchmod(out.fileno(), 0o644)
            os.fsync(out.fileno())
            out.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
    if os.name == 'posix':
        fd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

def refresh(config, seed, destination, sign, verify, now):
    previous = None
    if destination.exists():
        from feed_release import unpack
        current = destination.read_bytes()
        last, sig = unpack(current)
        verify(last, sig)
        previous = json.loads(last)
    geosite, geoip, refs = upstream(config['source_mode'], now)
    for repo, ref in refs.items():
        old = (previous or {}).get('upstream', {}).get(repo)
        require(old is None or ref['time'] >= old['time'], 'UPSTREAM_COMMIT_REPLAY')
    new, exceptions = build(seed, config, geosite, geoip)
    validate_delta(previous['policy'] if previous else None, new, config['max_delta_percent'])
    if (previous and previous['policy'] == new and previous.get('domain_overrides') == exceptions
            and previous['expires'] - now > 2 * 86400):
        return 'UNCHANGED'
    first = config['initial_serial']
    require(type(first) is int and first > 0, 'BAD_INITIAL_SERIAL')
    serial = previous['serial'] + 1 if previous else first
    raw = enc(dict(serial=serial, expires=now + 7 * 86400, policy=new, domain_overrides=exceptions, upstream=refs))
    wire = pack(raw, sign(raw))
    require(len(wire) <= MAX_WIRE, 'SIGNED_FEED_TOO_LARGE')
    verify_release(wire, verify, now=now)
    atomic_publish(destination, wire)
    return 'PUBLISHED serial=' + str(serial)


def main():
    import fcntl
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    parser = argparse.ArgumentParser()
    parser.add_argument('config', type=Path)
    parser.add_argument('seed', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    credential = Path(os.environ['CREDENTIALS_DIRECTORY'])
    key = serialization.load_pem_private_key((credential / 'feed-rsa').read_bytes(), None)
    require(isinstance(key, rsa.RSAPrivateKey) and key.key_size >= 3072, 'SIGNING_KEY_TYPE')
    pad, algorithm = padding.PKCS1v15(), hashes.SHA256()
    pub = key.public_key()
    config = json.loads(args.config.read_bytes())
    seed = json.loads(args.seed.read_bytes())
    fd = os.open(args.output.parent / '.publisher.lock', os.O_CREAT | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        print(refresh(config, seed, args.output, lambda raw: key.sign(raw, pad, algorithm),
                      lambda raw, sig: pub.verify(sig, raw, pad, algorithm), int(time.time())))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        raise SystemExit('PUBLISHER_FAILED:' + (str(error) if type(error) is RuntimeError else type(error).__name__))





