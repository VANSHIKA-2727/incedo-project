"""Five local preliminary runs; timing is emitted by the C monotonic clock.
Use the optimized inspector built by verify_full_analytics.sh.
"""
import json
from pathlib import Path
import statistics
import subprocess

runs=[]
for _ in range(5):
    result=subprocess.run(['./build/analytics_inspect','data/dropped_call_records.csv'],
                          check=True,capture_output=True,text=True)
    timing=next(line for line in result.stdout.splitlines() if line.startswith('T\t'))
    runs.append(list(map(float,timing.split('\t')[1:])))
report={'runs':5,'units':'seconds','optimization':'-O2, no sanitizer',
        'timer':'CLOCK_MONOTONIC in C, output and cleanup excluded',
        'columns':['import_validation','analytics','combined'],
        'samples':runs,'median':[statistics.median(row[i] for row in runs) for i in range(3)]}
Path('build/phase4_timings.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
