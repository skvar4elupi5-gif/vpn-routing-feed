"""Publish the previously validated Stage 037 envelope as an immutable release."""
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

from baseline import require
from feed_publisher import fetch, refresh
from feed_release import MAX_WIRE, unpack, verify_key, verify_release

ASSET = 'release.json'
GPL = '3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986'
MIT = 'b9d84a22870d3f21c91a4c6e410c9cc51d00902f5233ad0c84011479244bf7d2'
SOURCES = {
    'runetfreedom/russia-v2ray-rules-dat': ('main', GPL),
    'runetfreedom/russia-blocked-geosite': ('main', GPL),
    'runetfreedom/russia-blocked-geoip': ('main', GPL),
    'v2fly/domain-list-community': ('master', MIT),
}
APPROVAL = 'reviewed-gpl3-mit-v1'
SECRET_PATTERN = re.compile(rb'-----BEGIN |gh[pousr]_[A-Za-z0-9]{20,}|github_pat_|'
                            rb'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
                            re.IGNORECASE)


def verify_licenses(approval):
    require(approval == APPROVAL, 'LICENSE_REVIEW_REQUIRED')
    for repo, (branch, digest) in SOURCES.items():
        content = fetch(f'https://raw.githubusercontent.com/{repo}/{branch}/LICENSE', 100000)
        require(hashlib.sha256(content).hexdigest() == digest, 'UPSTREAM_LICENSE_CHANGED')


def exclusions(raw):
    items = raw.split()
    require(len(items) == 2, 'TWO_VPS_ADDRESSES_REQUIRED')
    ips = {ipaddress.IPv4Address(x) for x in items}
    require(len(ips) == 2 and all(x.is_global for x in ips), 'PUBLICATION_DENY_LIST_INVALID')
    return ips


def assert_public(wire, forbidden):
    raw, _ = unpack(wire)
    policy = json.loads(raw)['policy']
    for ip in forbidden:
        require(str(ip).encode() not in raw, 'PUBLISH_SENSITIVE_IPV4')
        for field in ('direct_ipv4', 'fi_ipv4'):
            require(not any(ip in ipaddress.IPv4Network(cidr) for cidr in policy[field]),
                    'PUBLISH_SENSITIVE_IPV4_COVERAGE')
    require(not SECRET_PATTERN.search(raw), 'PUBLISH_SECRET_PATTERN')


def process(args, data=None, allowed=(0,)):
    result = subprocess.run(args, input=data, capture_output=True, timeout=90)
    require(result.returncode in allowed, 'COMMAND_FAILED:' + args[0])
    return result


class Releases:
    def __init__(self, repo):
        require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}/vpn-routing-feed', repo),
                'PUBLICATION_REPOSITORY_INVALID')
        self.repo = repo

    def latest(self):
        # A failed lookup must not be interpreted as an empty release history.
        # The authenticated list returns 200 with [] for an empty repository.
        result = process(['gh', 'api', f'repos/{self.repo}/releases?per_page=100', '--paginate', '--slurp'])
        rows = [item for page in json.loads(result.stdout) for item in page]
        published = [r for r in rows if not r['draft'] and not r['prerelease']]
        if not published:
            return None
        current = json.loads(process(['gh', 'api', f'repos/{self.repo}/releases/latest']).stdout)
        def number(tag):
            require(bool(re.fullmatch(r'feed-[0-9]+-[0-9]+-[0-9]+', tag)), 'RELEASE_CHANNEL_UNEXPECTED')
            return int(tag.split('-')[1])
        ordered = [number(r['tag_name']) for r in published]
        require(len(ordered) == len(set(ordered)), 'RELEASE_SERIAL_DUPLICATE')
        require(number(current['tag_name']) == max(ordered) and current['immutable'],
                'RELEASE_LATEST_DRIFT_OR_MUTABLE')
        return current

    def download(self, tag, target):
        process(['gh', 'release', 'download', tag, '--repo', self.repo,
                 '--pattern', ASSET, '--output', str(target)])
        require(target.stat().st_size <= MAX_WIRE, 'RELEASE_DOWNLOAD_TOO_LARGE')
        return target.read_bytes()

    def draft(self, tag, commit, file):
        process(['gh', 'release', 'create', tag, str(file), '--repo', self.repo, '--draft',
                 '--target', commit, '--title', tag, '--notes-file', 'RELEASE-NOTICES.md'])
        response = process(['gh', 'release', 'view', tag, '--repo', self.repo,
                            '--json', 'isDraft,assets'])
        info = json.loads(response.stdout)
        require(info['isDraft'] and len(info['assets']) == 1 and
                info['assets'][0]['name'] == ASSET and
                info['assets'][0]['size'] == file.stat().st_size,
                'DRAFT_METADATA_INVALID')

    def publish(self, tag):
        process(['gh', 'release', 'edit', tag, '--repo', self.repo, '--draft=false', '--latest'])


def reconcile(api, config, seed, sign, verify, forbidden, commit, run, attempt, now, temp):
    current = api.latest()
    output = temp / ASSET
    previous = previous_raw = None
    if current:
        wire = api.download(current['tag_name'], output)
        raw, sig = unpack(wire)
        verify(raw, sig)
        previous_raw = raw
        previous = json.loads(raw)
        require(previous['serial'] == int(current['tag_name'].split('-')[1]), 'RELEASE_SERIAL_TAG_MISMATCH')
    config = dict(config, publication_denied_ipv4=[str(ip) + '/32' for ip in forbidden],
                  publication_secret_pattern=SECRET_PATTERN)
    result = refresh(config, seed, output, sign, verify, now)
    wire = output.read_bytes()
    assert_public(wire, forbidden)
    if result == 'UNCHANGED':
        return result
    raw = verify_release(wire, verify, previous_raw, now)
    serial = json.loads(raw)['serial']
    require(previous is None or serial == previous['serial'] + 1, 'PUBLICATION_SERIAL_SEQUENCE')
    tag = f'feed-{serial}-{run}-{attempt}'
    api.draft(tag, commit, output)
    require(api.download(tag, temp / 'draft-download') == wire, 'DRAFT_BYTES_MISMATCH')
    latest = api.latest()
    require((latest or {}).get('id') == (current or {}).get('id'), 'PUBLICATION_CONCURRENT_CHANGE')
    api.publish(tag)
    for wait in (0, 2, 4, 8):
        if wait:
            time.sleep(wait)
        if (api.latest() or {}).get('tag_name') == tag:
            return result
    raise RuntimeError('PUBLICATION_NOT_LATEST')


def main():
    key = os.environ.pop('FEED_RSA_PEM').encode()
    forbidden = exclusions(os.environ.pop('FEED_DENY_IPV4'))
    pin = os.environ['FEED_PIN']
    verify_licenses(os.environ.get('FEED_LICENSE_APPROVED'))
    env_repo = os.environ['GITHUB_REPOSITORY']
    commit = os.environ['GITHUB_SHA']
    run, attempt = os.environ['GITHUB_RUN_ID'], os.environ['GITHUB_RUN_ATTEMPT']
    require(re.fullmatch('[a-f0-9]{40}', commit) and run.isdecimal() and attempt.isdecimal(),
            'WORKFLOW_CONTEXT_INVALID')
    public = process(['openssl', 'pkey', '-pubout'], key).stdout
    verify_key(public, pin)
    header = process(['openssl', 'rsa', '-pubin', '-text', '-noout'], public).stdout.splitlines()[0]
    bits = re.search(rb'\(([0-9]+) bit\)', header)
    require(bits and int(bits[1]) >= 3072, 'WEAK_OR_INVALID_SIGNING_KEY')
    config = json.loads(Path('publisher.example.json').read_bytes())
    seed = json.loads(Path('policy.reviewed-bootstrap.json').read_bytes())
    with tempfile.TemporaryDirectory() as name:
        temp = Path(name)
        pub, body, signature = [temp / item for item in ('pub.pem', 'body.json', 'signature')]
        pub.write_bytes(public)
        def sign(raw):
            body.write_bytes(raw)
            return process(['openssl', 'dgst', '-sha256', '-sign', '/dev/stdin', str(body)], key).stdout
        def verify(raw, sig):
            body.write_bytes(raw)
            signature.write_bytes(sig)
            process(['openssl', 'dgst', '-sha256', '-verify', str(pub),
                     '-signature', str(signature), str(body)])
        print(reconcile(Releases(env_repo), config, seed, sign, verify, forbidden,
                        commit, run, attempt, int(time.time()), temp))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        raise SystemExit('GITHUB_PUBLISH_FAILED:' + (str(error) if type(error) is RuntimeError
                                                     else type(error).__name__))


