"""Read-only bhv/rown and aggregate-cause measurement; no policy changes."""
import argparse
import collections
import gzip
import json
import math
import re
from pathlib import Path


def measure(paths, since, until):
    counts = collections.Counter()
    groups = collections.defaultdict(collections.Counter)
    for path in dict.fromkeys(Path(p).resolve() for p in paths):
        opener = gzip.open if path.suffix == '.gz' else open
        with opener(path, 'rt', encoding='utf-8', errors='replace') as stream:
            for line in stream:
                # Select only global scalar fields, never nested evidence fields.
                fields = dict(re.findall(r'(?:^|\s)(ts|bhv|rown|pxagg|dgcause|class)=([^\s]+)', line))
                try:
                    ts = float(fields['ts'])
                except (KeyError, ValueError):
                    counts['missing_timestamp'] += 1
                    continue
                if not math.isfinite(ts) or not since <= ts < until:
                    continue
                counts['rows'] += 1
                if fields.get('pxagg') == 'true':
                    groups['aggregate_causes'][fields.get('dgcause', 'missing')] += 1
                try:
                    bhv, own = float(fields['bhv']), float(fields['rown'])
                    if not (math.isfinite(bhv) and math.isfinite(own)):
                        raise ValueError()
                except (KeyError, ValueError):
                    counts['missing_or_invalid_bhv_rown'] += 1
                    continue
                cohort = 'rown_positive' if own > 0 else 'rown_zero_or_negative'
                groups[cohort]['rows'] += 1
                if bhv > 0:
                    groups[cohort]['bhv_positive'] += 1
                    groups[cohort + '_positive_by_class'][fields.get('class', 'missing')] += 1
    return {'window': {'since_inclusive': since, 'until_exclusive': until},
            'counts': dict(counts), 'groups': {k: dict(v) for k, v in groups.items()},
            'note': 'Counts are log rows, not unique users. rown>0 is a cohort, not proof of a human. Supply non-overlapping logs.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--since', type=float, required=True, help='epoch seconds, inclusive')
    parser.add_argument('--until', type=float, required=True, help='epoch seconds, exclusive')
    parser.add_argument('logs', nargs='+')
    args = parser.parse_args()
    if not math.isfinite(args.since) or not math.isfinite(args.until) or args.until <= args.since:
        parser.error('require a finite nonempty time window')
    print(json.dumps(measure(args.logs, args.since, args.until), ensure_ascii=False, indent=2))
