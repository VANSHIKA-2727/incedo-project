"""Run the existing CLI without a shell; own and remove its temporary report."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


class EngineError(RuntimeError):
    """Safe diagnostic: never contains raw CSV values or captured C stderr."""


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


@contextmanager
def analytics_report(input_path, dataset_type='dropped-only', complete=False,
                     timeout=120, executable=None, report_formats='json'):
    """Yield (temporary JSON path, provenance); caller must consume inside context.

    C exit 6 means usable results with import quality diagnostics. Other nonzero
    exits fail closed. No original records or C diagnostics leave this module.
    """
    source = Path(input_path).expanduser().resolve()
    binary = Path(executable or ROOT / 'build/call_analytics').resolve()
    if not source.is_file():
        raise EngineError('Input CSV is missing or is not a regular file.')
    if report_formats not in ('json', 'all'):
        raise EngineError('Unsupported report formats.')
    if dataset_type not in ('dropped-only', 'synthetic-attempts'):
        raise EngineError('Unsupported dataset type.')
    if complete and dataset_type != 'synthetic-attempts':
        raise EngineError('Complete attempts requires synthetic-attempts mode.')
    if not 0 < timeout <= 3600:
        raise EngineError('Engine timeout must be between 0 and 3600 seconds.')
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise EngineError('C executable unavailable; run make in the project directory.')
    try:
        before = digest(source)
        with tempfile.TemporaryDirectory(prefix='telecom-evidence-') as directory:
            report = Path(directory) / ('analytics.json' if report_formats == 'json' else 'exports/analysis.json')
            destination = ['--output', str(report)] if report_formats == 'json' else [
                '--output-dir', str(report.parent)]
            command = [str(binary), '--input', str(source), '--format', report_formats,
                       *destination, '--dataset-type', dataset_type]
            if complete:
                command.append('--complete-attempts')
            # The CLI normally writes nothing to stdout with --output. Temporary
            # sinks also bound Python memory if an erroneous binary is verbose.
            with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
                result = subprocess.run(command, stdout=stdout, stderr=stderr,
                                        timeout=timeout, check=False)
            if result.returncode not in (0, 6) or not report.is_file():
                if result.returncode == 3:
                    raise EngineError('CSV import failed. Check required headers, encoding and dataset mode.')
                raise EngineError('C analytics execution failed; no investigation generated.')
            if before != digest(source):
                raise EngineError('Input changed during analysis; evidence rejected.')
            yield report, {'source_sha256': before, 'engine_sha256': digest(binary),
                           'c_report_sha256': digest(report), 'c_exit_code': result.returncode}
    except subprocess.TimeoutExpired:
        raise EngineError('C analytics execution timed out.') from None
    except OSError:
        raise EngineError('Cannot read input or execute the C engine.') from None
