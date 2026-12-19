"""Optional local synthetic benchmark. No monitoring, probes, AI or persistent data.

Run from this project: .venv/bin/python tests/benchmark_detection.py
The timer covers detect_anomalies, including validation/loading, not preprocessing.
"""
import argparse
import csv
from datetime import datetime,timedelta,timezone
import json
from pathlib import Path
import statistics
import sys
import tempfile
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from backend import preprocessing as p,analytics as a,anomaly_detection as d

def benchmark(rows=10000,repetitions=3):
    if rows not in (100,1000,10000,50000) or not 1<=repetitions<=10:raise ValueError('Unsupported benchmark size/repetitions')
    with tempfile.TemporaryDirectory(prefix='network-detection-bench-') as directory:
        root=Path(directory).resolve();source=root/'synthetic.csv'
        with source.open('w',newline='') as file:
            writer=csv.writer(file);writer.writerow(['schema_version','dataset_kind','host_id','session_id','interface_name','data_source','timestamp_utc','rx_throughput_mbps','tx_throughput_mbps','cpu_percent','memory_percent'])
            for i in range(rows):writer.writerow(['historical-1.0','metrics','synthetic-host','synthetic-session','synthetic0','synthetic',(datetime(2026,1,1,tzinfo=timezone.utc)+timedelta(seconds=i*5)).isoformat(),1+(i%5)*.01,.5+(i%7)*.01,20+(i%5),30+(i%5)])
        paths=p.export_processed(p.process_dataset(source),root/'processed',root/'reports')
        analytical=a.export_analytics(a.analyze_dataset(paths['processed_csv'],paths['data_quality_json']),root/'reports');times=[]
        for _ in range(repetitions):
            start=time.perf_counter();report=d.detect_anomalies(paths['processed_csv'],paths['data_quality_json'],analytics_report=analytical);times.append(time.perf_counter()-start)
        return {'source':'synthetic metric-only','rows':rows,'repetitions':repetitions,'seconds':times,'minimum':min(times),'median':statistics.median(times),'maximum':max(times),'events':report['summary']['total_events'],'boundary':'detection including fresh processed-file validation/loading; OS caches not flushed'}

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--rows',type=int,choices=(100,1000,10000,50000),default=10000);parser.add_argument('--repetitions',type=int,choices=range(1,11),default=3);args=parser.parse_args()
    print(json.dumps(benchmark(args.rows,args.repetitions),indent=2))
