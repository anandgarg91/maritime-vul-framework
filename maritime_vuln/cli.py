"""Offline protocol-specific traffic and schema reports."""
import argparse
import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
import yaml
from jsonschema.exceptions import SchemaError
from .formats import document, identify, inventory, records, validator
from .quality import rate, screen

ROOT=Path(__file__).resolve().parents[1]
PROTOCOLS=("nmea0183","nmea2000","signalk")
SCOPE={
    "nmea0183":"XOR checksum, length and selected explicit fixed-field constraints. Unmapped or repeating layouts receive envelope checks only.",
    "nmea2000":"CAN or decoded CSV envelope checks only. No PGN payload semantics or on-wire CRC verification.",
    "signalk":"Signal K Delta Draft 4 structural checks. NMEA2000 source tags describe provenance, not raw frames."
}


def render(report):
    r=report
    estimate=r["issue_rate"]
    stats=r["size_screen"]
    lines=[f'# {r["protocol"]} | {r["status"]}',SCOPE[r["protocol"]],
           f'Observed formats: {r["observed"]}',
           f'Records: {r["records"]} | checked: {r["checked"]} | skipped: {r["skipped"]}',
           f'Flagged by rules: {r["with_issues"]} | clear on applied checks: {r["clear"]} | envelope-only 0183: {r["limited_0183"]}']
    if estimate:
        lo,hi=estimate['wilson']
        lines.append(f'Observed issue share: {estimate["estimate"]:.2%}. {estimate["level"]:.1%} Wilson interval: {lo:.2%} to {hi:.2%}.')
    if stats["threshold"] is not None:
        lines.append(f'Length screen: median {stats["median_bytes"]} bytes. Calibration threshold {stats["threshold"]} bytes absolute deviation. {stats["flagged"]} of {stats["test"]} held-out records above threshold.')
    else:
        lines.append('Length screen unavailable: '+stats["status"]+'.')
    if r["skipped"]:
        lines.append('Excluded records are listed in records.csv. Check the capture format before interpreting the report.')
    lines+=['## Rule counts']+[f'- {key}: {val}' for key,val in r['rules'].items()]
    lines+=['## Evidence']+[f'- {key}: {val["name"]} (SHA-256 {val["sha256"]})' for key,val in r['inputs'].items()]
    lines+=['Source inventory only. No implementation was executed. These are data quality measurements. Statistical flags alone do not indicate violations. Serial dependence may narrow the apparent uncertainty.']
    return '\n\n'.join(lines)+'\n'


def audit(p, paths, args):
    s=document(paths["spec"])
    validate=validator(p,s)
    info=inventory(paths["code"])
    rows=[]
    matched=[]
    counts=Counter()
    for i,line in records(paths["traffic"]):
        fmt,payload=identify(line)
        row=dict(record=i,observed=fmt,bytes=len(payload.encode()),status="skipped")
        rows.append(row)
        if fmt!=p:
            continue
        errors,kind,covered=validate(payload)
        row.update(kind=kind,status="issue" if errors else "clear",
                   limited=p=="nmea0183" and not covered,issues=" | ".join(errors))
        counts.update(set(errors))
        matched.append(row)
    n=len(matched)
    k=sum(row['status']=='issue' for row in matched)
    status=("EMPTY" if not rows else "INPUT_MISMATCH" if not n else
            "PARTIAL" if n<len(rows) else "COMPLETED")
    inputs={key:dict(name=f.name,sha256=hashlib.sha256(f.read_bytes()).hexdigest()) for key,f in paths.items()}
    group_counts=defaultdict(Counter)
    for row in matched:
        group_counts[row["kind"]][row["status"]]+=1
    group_rates={g:rate(c["issue"],sum(c.values()),args.level) for g,c in group_counts.items()}
    report=dict(group_issue_rates=group_rates,protocol=p,scope=SCOPE[p],status=status,inputs=inputs,source_inventory=info,
                records=len(rows),checked=n,skipped=len(rows)-n,with_issues=k,clear=n-k,
                limited_0183=sum(r["limited"] for r in matched),
                observed=dict(Counter(r["observed"] for r in rows)),
                groups=dict(Counter(r["kind"] for r in matched)),
                rules=dict(sorted(counts.items())),issue_rate=rate(k,n,args.level),
                size_screen=screen(matched,args.alpha) if n else dict(status="no matching records",threshold=None))
    folder=args.out/p
    folder.mkdir(parents=True,exist_ok=True)
    (folder/"report.json").write_text(json.dumps(report,indent=2,allow_nan=False)+'\n',encoding='utf8')
    (folder/"report.md").write_text(render(report),encoding='utf8')
    with (folder/"records.csv").open('w',newline='',encoding='utf8') as out:
        w=csv.DictWriter(out,fieldnames='record observed kind bytes status limited issues split deviation tail_p empirical_percentile size_flag'.split())
        w.writeheader()
        for row in rows:
            w.writerow({k: ("'"+v if isinstance(v,str) and v.startswith(("=", "+", "-", "@")) else v) for k,v in row.items()})
    print(f'{p}: {status} | {n}/{len(rows)} checked, {k} with issues | {folder}')
    return status


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=['run'],nargs='?',default='run')
    parser.add_argument('--protocol',choices=(*PROTOCOLS,'all'),default='all')
    parser.add_argument('--config',type=Path,default=ROOT/'config/default_config.yaml')
    parser.add_argument('--data-dir',type=Path,default=ROOT/'data')
    for key in ['spec','traffic','code']:
        parser.add_argument('--'+key,type=Path)
    parser.add_argument('--out',type=Path,default=Path('output'))
    parser.add_argument('--alpha',type=float,default=.05,help='Target upper tail fraction for size deviation')
    parser.add_argument('--level',type=float,default=.95,help='Wilson interval confidence level')
    parser.add_argument('--strict',action='store_true',help='Exit 3 if any empty, partial or mismatched input')
    a=parser.parse_args(argv)
    if not 0<a.alpha<1 or not 0<a.level<1 or (1+a.level)/2>=1:
        parser.error('Use probabilities strictly between zero and one')
    keys=('spec','code','traffic')
    if a.protocol=='all' and any(getattr(a,k) for k in keys):
        parser.error('File overrides require a single protocol')
    try:
        cfg=document(a.config)
        if not isinstance(cfg,dict):
            raise ValueError("Expected protocol configuration mapping")
    except (ValueError,OSError,yaml.YAMLError) as e:
        parser.error(str(e))
    code=0
    for p in PROTOCOLS if a.protocol=='all' else [a.protocol]:
        try:
            paths={k:getattr(a,k) or a.data_dir/cfg[p][k] for k in keys}
            status=audit(p,paths,a)
            if a.strict and status!='COMPLETED' and not code:
                code=3
        except (ValueError,TypeError,KeyError,OSError,SyntaxError,SchemaError,yaml.YAMLError) as e:
            print(f'{p}: ERROR {e}',file=sys.stderr)
            code=2
    return code

if __name__=='__main__':
    sys.exit(main())
