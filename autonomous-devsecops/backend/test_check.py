"""Run tests with safe failure locations, never raw assertion values or test output."""
import argparse
from contextlib import redirect_stderr,redirect_stdout
import io
import json
from pathlib import Path
import time
import traceback
import unittest

ROOT=Path(__file__).resolve().parents[1]

class SafeResult(unittest.TestResult):
    def __init__(self):
        super().__init__();self.diagnostics=[]
    def record(self,test,error,kind):
        frames=[]
        for frame in traceback.extract_tb(error[2]):
            path=Path(frame.filename)
            try:relative=path.resolve().relative_to(ROOT)
            except ValueError:continue
            frames.append({'file':relative.as_posix(),'line':frame.lineno,'function':frame.name})
        self.diagnostics.append({'test':test.id(),'outcome':kind,'exception':error[0].__name__,'frames':frames[-8:]})
    def addSubTest(self,test,subtest,error):
        if error is not None:self.record(test,error,'subtest_failure')
        super().addSubTest(test,subtest,error)
    def addFailure(self,test,error):
        self.record(test,error,'failure');super().addFailure(test,error)
    def addError(self,test,error):
        self.record(test,error,'error');super().addError(test,error)

def run():
    start=time.monotonic();result=SafeResult()
    # Discovery and tests may print synthetic credentials; none enter the artifact.
    with redirect_stdout(io.StringIO()),redirect_stderr(io.StringIO()):
        suite=unittest.defaultTestLoader.discover(str(ROOT/'tests'))
        suite.run(result)
    return {'passed':result.wasSuccessful(),'tests':result.testsRun,'skipped':len(result.skipped),
            'seconds':round(time.monotonic()-start,3),'diagnostics':result.diagnostics}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--output',required=True);args=parser.parse_args()
    report=run();path=Path(args.output);path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(report,indent=2));path.chmod(0o600)
    print(f"Tests: {report['tests']}; passed: {report['passed']}; skipped: {report['skipped']}")
    for failure in report['diagnostics']:print(json.dumps(failure))
    return 0 if report['passed'] else 1

if __name__=='__main__':raise SystemExit(main())
