"""Runs only the portable A06 reference contract against shared synthetic data."""
import json
from pathlib import Path
from ProtocolReference import parse

def val(f,key):
    if key in f:return f[key]
    r=f.get(key+'_repeat')
    return r['prefix']+r['char']*r['count']+r['suffix'] if r else ''

def main():
    fixtures=json.loads(Path(__file__).with_name('ProtocolFixtures.json').read_text(encoding='utf-8'))
    for f in fixtures:
        actual=parse(val(f,'stdout'),val(f,'stderr'),f.get('exit_code',0),f.get('stderr_truncated',False))
        expected=(f['complete'],f['reason'],f['rows'],f.get('progress_only',False))
        got=(actual.complete,actual.reason,len(actual.rows),actual.progress_only)
        assert expected==got,(f['id'],expected,got)
        if 'must_not_contain' in f:assert f['must_not_contain'] not in repr(actual),f['id']
        print('PASS',f['id'])
    print(f'REFERENCE_PASS {len(fixtures)}/{len(fixtures)}; not a CLR runtime test')
if __name__=='__main__':main()
