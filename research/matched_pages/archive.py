"""Collect complete observations from previously indexed public scan IDs."""
import hashlib
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from phishing_url.url_cleaning import registered_domain
from research.full_model_v1.acquire import source_label
from research.urlscan_v1.client import CaptureError, Client, scan_id
from research.urlscan_v1.secure_store import seal_directory
from research.submission_v3.challenge import structure

def recover_previous_domains(queue, root, client, counts):
    for item in queue:
        uid = scan_id(item['scan'])
        try:
            payload = client.get('/api/v1/result/' + uid + '/').body
            record = json.loads(payload)
            task = record['task']
            if task.get('uuid') != uid or task.get('visibility') != 'public':
                counts['invalid'] += 1
                continue
            hashes = []
            for url in (task['url'], record['page']['url']):
                domain = registered_domain(url)
                if not domain:
                    break
                hashes.append(hashlib.sha256(domain.encode()).hexdigest())
            if len(hashes) == 2:
                with (root / 'domain_hashes.jsonl').open('a') as handle:
                    handle.write(json.dumps({'scan': uid, 'domain_hashes': hashes}) + '\n')
                counts['resolved'] += 1
        except CaptureError as exc:
            counts[exc.code] += 1
            if exc.status in (401, 403, 429) or exc.code == 'request_budget_exhausted':
                break
        except (KeyError, ValueError, UnicodeError):
            counts['invalid'] += 1


def collect(output):
    root = output / 'raw'
    root.mkdir(parents=True)
    queue = json.loads(Path('research/matched_pages/queue.json').read_text())
    client = Client(os.environ['URLSCAN_API_KEY'], request_limit=120, interval=.42, attempts=1)
    counts = Counter()
    deadline = time.monotonic() + 450
    total_bytes = 0
    try:
        if queue and queue[0].get('topic') == 'history_domains':
            recover_previous_domains(queue, root, client, counts)
            return
        for item in queue:
            if time.monotonic() >= deadline:
                counts['time_bound'] = 1
                break
            uid = scan_id(item['scan'])
            label = item['label']
            counts['attempts'] += 1
            try:
                evidence = client.get('/api/v1/result/' + uid + '/').body
                record = json.loads(evidence)
                task, page = record['task'], record['page']
                if task.get('uuid') != uid or task.get('visibility') != 'public' or int(page.get('status',0)) != 200:
                    continue
                if not record.get('data', {}).get('requests'):
                    continue
                domain = registered_domain(page['url'])
                if label:
                    report_host = item.get('report_host')
                    if report_host:
                        if urlsplit(page['url']).hostname != report_host or urlsplit(task['url']).hostname != report_host:
                            counts['report_host_mismatch'] += 1
                            continue
                    elif task.get('source') not in ('openphish','phishtank'):
                        continue
                else:
                    if domain != item['final_domain'] or domain != registered_domain(task['url']):
                        continue
                    if any(v.get('malicious') for v in record.get('verdicts',{}).values() if isinstance(v,dict)):
                        continue
                markup = client.get('/dom/' + uid + '/').body
                if not 100 < len(markup) < 2_000_000:
                    continue
                tags = structure(markup.decode('utf-8-sig'))[1]
                if not 5 <= tags <= (600 if item['topic']=='login' else 199):
                    continue
                pixels = client.get('/screenshots/' + uid + '.png').body
                if not pixels.startswith(b'\x89PNG'):
                    continue
                total_bytes += len(markup) + len(pixels) + len(evidence)
                if total_bytes > 390_000_000:
                    counts['size_bound'] = 1
                    break
                folder = root / uid
                folder.mkdir()
                if item.get('report'):
                    (folder/'external_report.txt').write_text(item['report'])
                if label and source_label(record, 1) != 1:
                    (folder/'corroboration_pending.txt').write_text('Feed attribution only. External adjudication required.')
                    counts['feed_only'] += 1
                for name,data in [('result.json',evidence),('dom.txt',markup),('shot.png',pixels)]:
                    (folder / name).write_bytes(data)
                (folder/'label.txt').write_text(str(label))
                (folder/'topic.txt').write_text(item['topic'])
                counts['complete_'+str(label)] += 1
            except CaptureError as exc:
                counts[exc.code] += 1
                if exc.status in (401,403,429) or exc.code == 'request_budget_exhausted':
                    break
            except (KeyError,ValueError,UnicodeError):
                counts['malformed'] += 1
    finally:
        counts['requests'] = client.requests
        (root/'receipt.json').write_text(json.dumps(counts))
        print(json.dumps(counts))
        seal_directory(root, output/'matched.enc', Path('research/matched_pages/public.pem'))
if __name__ == '__main__':
    collect(Path(sys.argv[1]))
