"""Read-only bhv/rown and aggregate-cause measurement; no policy changes.

behavior: only rows where the behavior layer can have run are counted
(classes that do not skip it, no trusted exit, engine produced `eff`).
`bhv=0.0` is the ctx default, so counting every row would dilute the
cohort that most often takes the verified-cookie exit (rown>0).

The decision axis is the counterfactual flip: a row whose `eff` is below a
threshold but would reach it with `weight * bhv * mult` added.  This is a
screening estimate: engine caps/floors are applied to the logged `eff` only.
richness >= the auth_session_cap tier is reported separately because the
engine holds that cohort at monitor regardless of score.
"""
import argparse
import collections
import gzip
import json
import math
import re
from pathlib import Path

KEYS = ('ts', 'domain', 'class', 'eff', 'mult', 'richness', 'rown', 'reason',
        'bhv', 'pxagg', 'dgcause', 'dgttn')
FIELD = re.compile(r'(?:^|\s)(' + '|'.join(KEYS) + r')=([^\s]+)')
# Classes whose skip_layers do not include behavior (core/req_classifier.lua).
BEHAVIOR_CLASSES = {'navigation', 'interaction', 'auth_endpoint', 'unknown'}
TRUSTED_EXIT = re.compile(r'^(verified_human|ip_whitelist|whitelisted|good_bot_)')


def fields_of(line):
    out = {}
    for k, v in FIELD.findall(line):
        out.setdefault(k, v)  # first occurrence: the global column, not a nested one
    return out


def num(v):
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if math.isfinite(x) else None


def occupancy_bucket(v):
    try:
        n, limit = (float(x) for x in v.split('/', 1))
    except (AttributeError, ValueError):
        return None
    if not (math.isfinite(n) and math.isfinite(limit)) or limit <= 0:
        return None
    r = n / limit
    for edge, name in ((0.25, '<25%'), (0.5, '25-50%'), (0.75, '50-75%'), (1.0, '75-100%')):
        if r < edge or (edge == 1.0 and r <= 1.0):
            return name
    return '>100%'


def cohort_of(rown, richness, cap):
    if rown is None:
        return 'rown_unknown'
    if rown <= 0:
        return 'rown_zero'
    return 'rown_positive_capped' if richness is not None and richness >= cap else 'rown_positive'


def measure(paths, since, until, weight=20.0, challenge=55.0, block=80.0, cap=0.5):
    counts = collections.Counter()
    groups = collections.defaultdict(collections.Counter)
    for path in dict.fromkeys(Path(p).resolve() for p in paths):
        opener = gzip.open if path.suffix == '.gz' else open
        with opener(path, 'rt', encoding='utf-8', errors='replace') as stream:
            for line in stream:
                f = fields_of(line)
                ts = num(f.get('ts'))
                if ts is None:
                    counts['missing_timestamp'] += 1
                    continue
                if not since <= ts < until:
                    continue
                counts['rows'] += 1

                if 'dgcause' in f:
                    side = 'aggregate' if f.get('pxagg') == 'true' else 'direct'
                    groups[side + '_causes'][f['dgcause']] += 1
                    b = occupancy_bucket(f.get('dgttn'))
                    if b:
                        groups[side + '_total_occupancy'][b] += 1

                bhv = num(f.get('bhv'))
                if bhv is None:
                    counts['missing_or_invalid_bhv'] += 1
                    continue
                if f.get('class') not in BEHAVIOR_CLASSES:
                    counts['behavior_not_run_class'] += 1
                    continue
                if TRUSTED_EXIT.match(f.get('reason', '')):
                    counts['behavior_not_run_trusted_exit'] += 1
                    continue
                eff = num(f.get('eff'))
                if eff is None:
                    counts['behavior_not_scored_eff_missing'] += 1
                    continue
                mult = num(f.get('mult'))
                mult = 1.0 if mult is None else mult
                cohort = cohort_of(num(f.get('rown')), num(f.get('richness')), cap)
                g = groups[cohort]
                g['eligible_rows'] += 1
                if bhv <= 0:
                    continue
                g['bhv_positive'] += 1
                groups[cohort + '_bhv_positive_by_class'][f.get('class', 'missing')] += 1
                added = weight * bhv * mult
                flip = ('to_block' if eff < block <= eff + added else
                        'to_challenge' if eff < challenge <= eff + added else None)
                if flip:
                    g[flip] += 1
                    if cohort == 'rown_positive':
                        groups['rown_positive_flips_by_domain_class'][
                            f.get('domain', 'missing') + ' ' + f.get('class', 'missing')] += 1
    return {'window': {'since_inclusive': since, 'until_exclusive': until},
            'assumptions': {'weight': weight, 'challenge': challenge, 'block': block,
                            'auth_session_cap_richness': cap},
            'counts': dict(counts), 'groups': {k: dict(v) for k, v in groups.items()},
            'note': 'Counts are log rows, not unique users. rown>0 is a cohort, not proof of a human. '
                    'Flips are screening estimates (eff + weight*bhv*mult); trust caps other than '
                    'auth_session_cap are not visible in the log. Supply non-overlapping logs.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--since', type=float, required=True, help='epoch seconds, inclusive')
    parser.add_argument('--until', type=float, required=True, help='epoch seconds, exclusive')
    parser.add_argument('--weight', type=float, default=20.0, help='candidate behavior_score weight')
    parser.add_argument('logs', nargs='+')
    args = parser.parse_args()
    if not all(math.isfinite(x) for x in (args.since, args.until, args.weight)) or args.until <= args.since:
        parser.error('require a finite nonempty time window and finite weight')
    print(json.dumps(measure(args.logs, args.since, args.until, args.weight), ensure_ascii=False, indent=2))
