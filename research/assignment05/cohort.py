"""Prepare a score-blind, matched challenge from the public LNU-Phish snippet."""
import argparse
import base64
import gzip
import hashlib
import json
from collections import Counter
from itertools import combinations, product
from math import log1p
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZipFile

import pyzipper

from phishing_url.url_cleaning import clean_url, registered_domain
from research.full_model_v2.features import FEATURES, dom_features, url_features, vector, visual_features
from research.full_model_v2.prepare import SCHEMA, image_hash
from research.submission_v3.challenge import historical_exclusions, stratum, structure

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = '3616076b2518181b615a9a8e4fe5721c3bc8cd4683b1c3e28de519c7f838054b'
DEVELOPMENT = '65e7e2f5afb48837ec800baeba154173011ce25cf26a1fff1f1c17c6afc6ca3f'
LOCKED = '94ecb5c3414ae2e7ddd0d67590c576b2e8290804089363fb34b83dd5bfcb3f54'
SNIPPET = '9228db6d8ce2ffb9870ba3425003c8d79392b1ee416295bea1122709311986b0'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check(data, expected):
    if digest(data) != expected:
        raise ValueError('Input digest mismatch')
    return data


def read_rows(data):
    return [json.loads(line) for line in data.splitlines() if line.strip()]


def keys(row):
    domains = {digest(row[k].lower().encode()) for k in ('domain', 'submitted_domain') if row.get(k)}
    return domains | {row[k] for k in ('html_sha256', 'template_sha256', 'image_sha256') if row.get(k)}


def archive_keys(rows, study_dir):
    known = set().union(*(keys(r) for r in rows))
    near = {r['near_image_hash'] for r in rows if r.get('near_image_hash') is not None}
    domains, content = set(), set()
    historical_exclusions(ROOT, domains, content)
    known.update(domains | content)
    for f in (ROOT / 'research').glob('*/*request.json'):
        packet = json.loads(f.read_text())
        if 'fingerprints_gzip_b64' in packet:
            data = json.loads(gzip.decompress(base64.b64decode(packet['fingerprints_gzip_b64'])))
            for k in ('domains', 'content', 'templates'):
                known.update(data.get(k, []))
            near.update(int(v) for v in data.get('images', []) if v is not None)
    for stem in ('Login_False_Positive', 'Simple_Page', 'Unseen_Domain'):
        archive, = study_dir.rglob('A04_' + stem + '*.zip')
        with ZipFile(archive) as z:
            for name in z.namelist():
                if name.startswith('data/') and name.endswith('design.jsonl'):
                    for r in read_rows(z.read(name)):
                        known.update(r[k] for k in ('domain','domain_sha256','group','image') if r.get(k))
    return known, near


def candidate(record, image, url, missing_scheme):
    html = record['HTML']
    dom = dom_features(html, url)
    url_values = url_features(url)
    if missing_scheme:
        # The publisher retained only a host. Keep features invariant to scheme.
        https = url_features('https://' + url.removeprefix('http://'))
        url_values = {k: v if v == https[k] else None for k, v in url_values.items()}
    domain = registered_domain(url)
    if not domain or not dom['tag_count']:
        raise ValueError('missing_domain_or_markup')
    return dict(schema=SCHEMA, id=digest((record['websource'] + '/' + record['screenshot']).encode()),
                domain=domain, submitted_domain=domain, group=digest(domain.encode()), label=int(record['label']=='mal'),
                label_source=record['websource'], partition='challenge', html_sha256=digest(html.encode()),
                image_sha256=digest(image), near_image_hash=image_hash(image), template_sha256=structure(html)[0],
                features={'dom':vector('dom',dom), 'url':[url_values[k] for k in FEATURES['url']],
                          'visual':vector('visual',visual_features(image)), 'http':[None]*len(FEATURES['http'])},
                form='password' if dom['password_input_count'] else 'other form' if dom['form_count'] else 'no form',
                tags=int(dom['tag_count']), band=stratum(dom['tag_count']), scheme_missing=missing_scheme,
                provenance={'inner_page':urlsplit(url).path not in ('','/')})


def independent(rows, known, near):
    # Components include links through rejected candidates with usable evidence.
    edges = {i: set() for i in range(len(rows))}
    for i, j in combinations(edges, 2):
        a, b = rows[i], rows[j]
        if keys(a) & keys(b) or (a['near_image_hash'] ^ b['near_image_hash']).bit_count() <= 4:
            edges[i].add(j)
            edges[j].add(i)
    keep = []
    while edges:
        stack, component = [next(iter(edges))], []
        while stack:
            i = stack.pop()
            if i in edges:
                component.append(rows[i])
                stack.extend(edges.pop(i))
        if len({r['label'] for r in component}) > 1:
            continue
        if any(keys(r) & known or any((r['near_image_hash'] ^ h).bit_count() <= 4 for h in near) for r in component):
            continue
        keep.append(min(component, key=lambda r:r['id']))
    return keep


def pair(rows):
    pairs = []
    for a, b in product([r for r in rows if not r['label']], [r for r in rows if r['label']]):
        if (a['form'], a['band']) == (b['form'], b['band']):
            pairs.append((abs(log1p(a['tags'])-log1p(b['tags'])), a['id'], b['id']))
    lookup = {r['id']:r for r in rows}
    chosen = []
    for _, a, b in sorted(pairs):
        if a in lookup and b in lookup:
            pair_id = f'pair-{len(chosen)//2+1:02d}'
            chosen.extend(dict(lookup.pop(k), pair=pair_id) for k in (a,b))
        if len(chosen) == 40:
            break
    return chosen


def prepare(a04, original, snippet, studies, out):
    dev = read_rows(check((a04/'core/cohort/development.jsonl').read_bytes(), DEVELOPMENT))
    with ZipFile(original) as z:
        locked = check(z.read('cohort/locked_test/test.jsonl'), LOCKED)
    test = read_rows(locked)
    if {r['group'] for r in test} & {r['group'] for r in dev}:
        raise ValueError('Locked group overlap')
    known, near = archive_keys(dev + test, studies)
    check(snippet.read_bytes(), SNIPPET)
    rows, counts = [], Counter()
    with pyzipper.AESZipFile(snippet) as z:
        z.setpassword(b'dsail')
        for name in sorted(z.namelist()):
            if not name.endswith('.json') or name.endswith('_features.json'):
                continue
            for record in json.loads(z.read(name)):
                counts['source'] += 1
                if record['redirects'] or record.get('status_code') != 200:
                    counts['redirect_without_final_identity_or_non_200'] += 1
                    continue
                raw = record['URL']
                missing_scheme = '://' not in raw
                try:
                    url = clean_url('http://' + raw if missing_scheme else raw)
                    image = z.read(str(Path(name).parent/'screenshots'/record['screenshot']))
                    rows.append(candidate(record, image, url, missing_scheme))
                except (ValueError, OSError, KeyError) as exc:
                    counts['ineligible_' + type(exc).__name__] += 1
    unique = independent(rows, known, near)
    matched = pair(unique)
    if not matched:
        raise ValueError('No eligible matched pairs')
    out.mkdir(parents=True, exist_ok=False)
    (out/'locked.jsonl').write_bytes(locked)
    payload = ''.join(json.dumps(r, allow_nan=False)+'\n' for r in matched).encode()
    (out/'challenge.jsonl').write_bytes(payload)
    receipt = dict(counts, extracted=len(rows), independent_candidates=len(unique), matched=len(matched),
                   challenge_sha256=digest(payload), locked_sha256=LOCKED, input_archive_sha256=SNIPPET,
                   reference_key_count=len(known - {None}), reference_near_hash_count=len(near),
                   historical_scope='available fingerprints; unknown campaigns and unarchived historical keys unresolved')
    (out/'cohort_receipt.json').write_text(json.dumps(receipt, indent=2)+'\n')


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    for k in ('a04','original','snippet','studies','out'):
        p.add_argument('--'+k, required=True, type=Path)
    prepare(**vars(p.parse_args()))
