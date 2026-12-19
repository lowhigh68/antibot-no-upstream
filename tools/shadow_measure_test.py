import gzip
import tempfile
from pathlib import Path
from shadow_measure import measure

LINES = [
    # rown>0, uncapped: 50 + 20*0.48*1 = 59.6 -> to_challenge
    'ts=100 domain=a.vn class=interaction eff=50.0 mult=1.0 richness=0.30 rown=0.20 reason=- bhv=0.48',
    # same, capped by auth_session_cap (richness>=0.5)
    'ts=100 domain=a.vn class=navigation eff=50.0 mult=1.0 richness=0.80 rown=0.80 reason=- bhv=0.48',
    # rown=0: 75 + 9.6 = 84.6 -> to_block
    'ts=101 domain=b.vn class=navigation eff=75.0 mult=1.0 richness=0.00 rown=0.00 reason=- bhv=0.48',
    # dampened: 50 + 20*0.48*0.5 = 54.8 -> no flip, still bhv_positive
    'ts=101 domain=b.vn class=unknown eff=50.0 mult=0.5 richness=0.00 rown=0.00 reason=- bhv=0.48',
    # eligible, bhv=0 -> denominator only
    'ts=101 domain=b.vn class=navigation eff=10.0 mult=1.0 richness=0.00 rown=0.00 reason=- bhv=0.0',
    # behavior never ran: class skips it / trusted exit / engine did not score
    'ts=102 domain=a.vn class=resource eff=5.0 mult=0.2 richness=0.80 rown=0.80 reason=- bhv=0.0',
    'ts=102 domain=a.vn class=navigation eff=- mult=1.0 richness=0.80 rown=0.80 reason=verified_human bhv=0.0',
    'ts=102 domain=a.vn class=navigation eff=0.0 mult=1.0 richness=0.00 rown=- reason=good_bot_asn_lite bhv=0.0',
    'ts=102 domain=a.vn class=navigation eff=- mult=1.0 richness=0.00 rown=0.00 reason=- bhv=0.0',
    # first occurrence wins over a later nested key
    'ts=103 domain=c.vn class=navigation eff=50.0 mult=1.0 richness=0.10 rown=0.10 reason=- bhv=0.48 x class=resource eff=0',
    # capacity: aggregate near the docroot total, direct low
    'ts=103 domain=c.vn class=resource pxagg=true dgcause=tenant_total_concurrency dgttn=38/40',
    'ts=103 domain=c.vn class=resource dgcause=- dgttn=5/40',
    'ts=99 bhv=1 rown=1',          # outside window
    'domain=x bhv=0.48 rown=1',    # no timestamp
]

with tempfile.TemporaryDirectory() as d:
    p = Path(d) / 'sample.log'
    p.write_text('\n'.join(LINES) + '\n')
    r = measure([p, p], 100, 104)
    c, g = r['counts'], r['groups']
    checks = [
        (c['rows'] == 12, 'window and file dedupe'),
        (c['missing_timestamp'] == 1, 'missing ts counted'),
        (c['behavior_not_run_class'] == 1, 'resource excluded'),
        (c['behavior_not_run_trusted_exit'] == 2, 'verified_human + good_bot excluded'),
        (c['behavior_not_scored_eff_missing'] == 1, 'eff=- excluded'),
        (g['rown_positive']['eligible_rows'] == 2, 'first-occurrence class kept the row'),
        (g['rown_positive']['to_challenge'] == 2, 'uncapped rown>0 flips'),
        (g['rown_positive_capped'].get('to_challenge') == 1, 'capped cohort split out'),
        (g['rown_zero']['eligible_rows'] == 3, 'rown=0 denominator'),
        (g['rown_zero']['bhv_positive'] == 2, 'rown=0 bhv>0'),
        (g['rown_zero']['to_block'] == 1, 'block flip'),
        (g['rown_zero'].get('to_challenge') is None, 'mult dampens below threshold'),
        (g['rown_positive_flips_by_domain_class'] == {'a.vn interaction': 1, 'c.vn navigation': 1},
         'counter-example locations'),
        (g['aggregate_causes'] == {'tenant_total_concurrency': 1}, 'aggregate cause'),
        (g['aggregate_total_occupancy'] == {'75-100%': 1}, 'aggregate occupancy'),
        (g['direct_total_occupancy'] == {'<25%': 1}, 'direct occupancy'),
    ]
    z = Path(d) / 'sample.log.gz'
    with gzip.open(z, 'wt') as f:
        f.write(p.read_text())
    checks.append((measure([z], 100, 104) == r, 'gzip parity'))
    checks.append((measure([p], 100, 104, weight=0)['groups']['rown_positive'].get('to_challenge') is None,
                   'weight 0 never flips'))
    bad = [name for ok, name in checks if not ok]
    if bad:
        raise SystemExit('FAIL: ' + '; '.join(bad))
print('shadow_measure: %d checks passed; fixture only, not production data' % len(checks))
