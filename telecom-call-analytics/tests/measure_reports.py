"""Optional local reporting measurements; no benchmark runs in regression tests."""
import json
from pathlib import Path
import statistics
import subprocess
import tempfile
import time
subprocess.run(['make','build/libcallanalytics.a'],check=True)
subprocess.run(['clang','-std=c11','-Wall','-Wextra','-Wpedantic','-Werror','-O2','-Iinclude',
                'examples/measure_reports.c','build/libcallanalytics.a','-lm','-o','build/measure_reports'],check=True)
samples=[];sink=[]
for mode,dest in [([],samples),(['--sink'],sink)]:
    for _ in range(3):
        p=subprocess.run(['build/measure_reports',*mode],check=True,capture_output=True,text=True)
        dest.append(list(map(float,p.stdout.strip().split(','))))
report={'runs_per_mode':3,'units':'seconds','compiler':'Apple Clang 21.0.0','optimization':'-O2, no sanitizer',
        'timer':'CLOCK_MONOTONIC','columns':['import_validation','analytics','terminal','json','csv_set','cleanup','combined'],
        'method':'tmpfile outputs: includes creation, stdio serialization, fflush, fclose and temporary deletion; combined also frees collection/summary. No publication/link cost. JSON sink comparison uses /dev/null.',
        'samples':samples,'median':[statistics.median(row[i] for row in samples) for i in range(7)],
        'json_sink_samples':[row[3] for row in sink],'json_sink_median':statistics.median(row[3] for row in sink)}
cli_samples=[]
with tempfile.TemporaryDirectory(prefix='phase5-cli-timing-',dir='build') as temp:
    for run in range(3):
        directory=Path(temp)/f'run-{run}'
        start=time.monotonic()
        result=subprocess.run(['build/call_analytics','--input','data/dropped_call_records.csv',
                               '--format','all','--output-dir',str(directory)],capture_output=True,check=True)
        cli_samples.append(time.monotonic()-start)
        assert not result.stdout and not result.stderr
        assert len(list(directory.iterdir()))==14
report['production_cli_samples']=cli_samples
report['production_cli_median']=statistics.median(cli_samples)
report['production_cli_method']='3 fresh-process --format all runs to fresh directories; Python time.monotonic; includes process startup, publication, flushing, closing and pipeline cleanup; deleting completed benchmark directories is outside the interval'
Path('build/phase5_timings.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
