import gzip
import tempfile
from pathlib import Path
from shadow_measure import measure

with tempfile.TemporaryDirectory() as d:
    p = Path(d) / 'sample.log'
    p.write_text('ts=100 bhv=0.48 rown=0.8 class=interaction pxagg=true dgcause=tenant_total\nts=101 bhv=- rown=-\nts=99 bhv=1 rown=1\nts=102 bhv=nan rown=1\n')
    result = measure([p, p], 100, 103)
    assert result['counts']['rows'] == 3
    assert result['counts']['missing_or_invalid_bhv_rown'] == 2
    assert result['groups']['rown_positive']['bhv_positive'] == 1
    assert result['groups']['aggregate_causes']['tenant_total'] == 1
    z = Path(d) / 'sample.log.gz'
    with gzip.open(z, 'wt') as f:
        f.write(p.read_text())
    assert measure([z], 100, 103) == result
print('shadow_measure: 5 checks passed; fixture only, not production data')
