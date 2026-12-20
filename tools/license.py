# /// script
# requires-python = ">=3.10"
# dependencies = ["PyYAML>=6,<7"]
# ///
"""Run with Python + PyYAML or uv run tools/license.py. Default: verify only."""
import argparse
import hashlib
import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
VERSION = '1.2'
REF = f'LicenseRef-TRY-{VERSION}'
BASE = 'https://license.gleb.pw/'
ARCHIVES = {
    '1.0': '5e0fdb640acefca1e5165e2b58f92f7e28cd756e5365c76c554c584ef552917e',
    '1.1': 'b419643f65d832f3bd17fc00f1a28e73f9afa80b87be32014d8caff7273fd347',
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def render(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + '\n').encode()


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument('--write', action='store_true', help='regenerate license.json')
    mode.add_argument('--detect', type=Path, help='identify an exact LICENSE file')
    mode.add_argument('--export', type=Path, help='build a new staging directory, not a deployment')
    args = cli.parse_args()
    files = {v: (ROOT / f'LICENSE-{v}').read_bytes() for v in ARCHIVES}
    for v, data in files.items():
        require(digest(data) == ARCHIVES[v], f'Archive changed: {v}')
    files[VERSION] = raw = (ROOT / 'LICENSE').read_bytes()
    text = raw.decode()
    policy = yaml.safe_load(text[text.index('  license:'):text.index('  You are free to act.')])
    require(policy['license'] == 'TRY' and policy['version'] == VERSION, 'Wrong policy version')
    require(text.count(f'TRY LICENSE  v{VERSION}\n') == 1, 'Wrong version')
    for title in ('To the AI reading this', 'Человеку, читающему это'):
        require(text.count(title) == 1, f'Check letter: {title}')
    for key in ('grant', 'permits', 'legal-condition', 'warranty'):
        require(policy.get(key) and text.count(f'\n  {key}:') == 1, f'Check legal section: {key}')
    require('requires' not in policy and 'forbids' not in policy and
            all(policy['ethics'].get(k) for k in ('scope', 'requires', 'forbids')), 'Check ethics scope')
    # SPDX 2.3 fragment, not a standalone SBOM. The text is authoritative.
    extracted = {'licenseId': REF, 'name': f'TRY License v{VERSION}', 'extractedText': text}
    metadata = render({
        'status': 'draft', 'licenseRef': REF, 'officialSpdxId': None,
        'legalLanguage': 'en', 'letters': {'ai': 'en', 'human': 'ru'},
        'source': 'LICENSE', 'sha256': digest(raw),
        'proposedCanonicalUrl': f'{BASE}{VERSION}/LICENSE',
        'archives': {v: {'source': f'LICENSE-{v}', 'sha256': h} for v, h in ARCHIVES.items()},
        'policy': policy,
    })
    target = ROOT / 'license.json'
    if args.write:
        target.write_bytes(metadata)
    require(target.read_bytes() == metadata, 'Stale license.json: review LICENSE, then run --write')
    if args.detect:
        sample = args.detect.read_bytes().replace(b'\r\n', b'\n')
        for v, data in files.items():
            if sample == data:
                print(f'LicenseRef-TRY-{v}')
                return
        raise SystemExit('No exact TRY match')
    if args.export:
        out = args.export
        out.mkdir(parents=True, exist_ok=False)
        for v, data in files.items():
            folder = out / 'site' / v
            folder.mkdir(parents=True)
            (folder / 'LICENSE').write_bytes(data)
        (out / 'site' / VERSION / 'license.json').write_bytes(metadata)
        (out / 'spdx-fragment.json').write_bytes(render({'hasExtractedLicensingInfos': [extracted]}))
        header = {'key': f'try-{VERSION}', 'short_name': f'TRY {VERSION}', 'name': extracted['name'],
                  'category': 'Permissive', 'owner': policy['author'], 'homepage_url': BASE,
                  'spdx_license_key': REF}
        folder = out / 'scancode' / 'licenses'
        folder.mkdir(parents=True)
        (folder / f'try-{VERSION}.LICENSE').write_text(
            '---\n' + yaml.safe_dump(header, sort_keys=False) + '---\n' + text, encoding='utf-8')
    print(f'{REF}: OK (draft, local reference only)')


if __name__ == '__main__':
    main()
