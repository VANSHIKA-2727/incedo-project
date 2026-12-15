"""Bounded static project metadata. No imports, installs, subprocesses or source output.

Directory-descriptor traversal and O_NOFOLLOW keep child symlinks out of the
selected tree. Special files and multiply-linked files are not read. Designed
for local, authorized trees, not an OS sandbox for hostile concurrent writers.
"""
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
import tomllib

EXCLUDED = {'.git', '.venv', 'venv', 'node_modules', '__pycache__', 'build', 'dist',
            '.cache', '.state', 'ci-artifacts', '.pytest_cache', '.mypy_cache', '.tox', '.aws', '.ssh', 'reports', 'workspaces'}
LANGUAGES = {'.py':'Python', '.js':'JavaScript', '.jsx':'JavaScript', '.mjs':'JavaScript',
             '.ts':'TypeScript', '.tsx':'TypeScript', '.java':'Java', '.c':'C', '.h':'C/C++',
             '.cc':'C++', '.cpp':'C++', '.cxx':'C++', '.hpp':'C++'}
FRAMEWORKS = {'streamlit':'Streamlit', 'flask':'Flask', 'django':'Django', 'fastapi':'FastAPI',
              'express':'Express', 'react':'React', 'next':'Next.js'}
MANIFESTS = {'requirements.txt':'Python/pip', 'pyproject.toml':'Python', 'package.json':'npm',
             'pom.xml':'Maven', 'build.gradle':'Gradle', 'build.gradle.kts':'Gradle'}


@dataclass(frozen=True)
class InspectionLimits:
    max_files: int = 2000
    max_file_bytes: int = 256 * 1024
    max_total_read_bytes: int = 2 * 1024 * 1024
    max_entries: int = 10000
    max_depth: int = 20
    timeout_seconds: int = 15

    def __post_init__(self):
        if any(type(v) is not int or v <= 0 for v in vars(self).values()):
            raise ValueError('Inspection limits must be positive integers')


def credential_file(name):
    lower = name.lower()
    return (lower.startswith('.env') or lower.endswith(('.pem', '.key', '.p12', '.pfx', '.sqlite3')) or
            any(word in lower for word in ('secret', 'credential', 'password', 'token')) or
            lower in ('id_rsa', 'id_ed25519', '.netrc', '.npmrc', '.pypirc'))


def validate_project(project):
    """Caller authorizes this local directory; returns its canonical Path."""
    try:
        path = Path(project).expanduser().resolve(strict=True)
        if not path.is_dir():
            raise ValueError('Selected project must be a directory')
        return path
    except (OSError, RuntimeError) as exc:
        raise ValueError('Project directory is missing or inaccessible') from exc


def inspect_project(project, limits=None):
    """Return JSON-compatible relative-path metadata; never execute inspected code.

    A partial report records limits and access failures instead of inventing a
    clean result. Only recognized manifests are read, with bounded byte budgets.
    No manifest values or raw source text are copied into the report.
    """
    root = validate_project(project)
    limits = limits or InspectionLimits()
    if not isinstance(limits, InspectionLimits):
        raise ValueError('Use InspectionLimits for inspection limits')
    result = {'schema_version':'1.0', 'project_id':'project_'+hashlib.sha256(os.fsencode(root)).hexdigest()[:24],
              'project_name':root.name, 'languages':[], 'source_files':[], 'framework_indicators':[],
              'dependency_manifests':[], 'deployment_configs':[], 'ci_cd_configs':[], 'test_files':[],
              'configuration_files':[], 'warnings':[], 'skipped':[], 'status':'complete',
              'counts':{'files_inspected':0,'entries_seen':0,'manifest_bytes_read':0,'skipped_entries':0},
              'recommended_checks':[], 'limits':vars(limits).copy()}
    start = time.monotonic()
    languages = set()
    stopped = False

    def skip(path, reason, warning=False):
        result['counts']['skipped_entries'] += 1
        if len(result['skipped']) < 200:
            result['skipped'].append({'path':path, 'reason':reason})
        if warning:
            result['status'] = 'partial'
            if reason not in result['warnings']:
                result['warnings'].append(reason)

    def indicators(path, ecosystem, text):
        names = []
        try:
            if path.name == 'package.json':
                value = json.loads(text)
                if not isinstance(value, dict):
                    raise ValueError
                for group in ('dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'):
                    dependencies = value.get(group, {})
                    if not isinstance(dependencies, dict):
                        raise ValueError
                    names.extend(dependencies)
            elif path.name == 'pyproject.toml':
                value = tomllib.loads(text)
                dependencies = value.get('project', {}).get('dependencies', [])
                if not isinstance(dependencies, list) or not all(isinstance(s,str) for s in dependencies):
                    raise ValueError
                names.extend(re.split(r'[\s\[<>=!~;]',s.strip(),maxsplit=1)[0] for s in dependencies)
                poetry = value.get('tool', {}).get('poetry', {}).get('dependencies', {})
                if not isinstance(poetry, dict):
                    raise ValueError
                names.extend(poetry)
                if value.get('project', {}).get('dynamic'):
                    skip(str(path),'dynamic_manifest_fields_not_evaluated',True)
            elif path.name == 'requirements.txt':
                for line in text.splitlines():
                    line=line.strip()
                    if not line or line.startswith('#'):
                        continue
                    if re.match(r'^[A-Za-z0-9][A-Za-z0-9._-]*(?:[\s\[<>=!~;]|$)',line):
                        names.append(re.split(r'[\s\[<>=!~;]',line,maxsplit=1)[0])
                    else:
                        skip(str(path),'requirement_directives_or_urls_not_resolved',True)
            else:
                # Only fixed literal indicators; no XML entity expansion or Gradle evaluation.
                if re.search(r'\borg\.springframework(?:\.boot)?\b', text):
                    result['framework_indicators'].append({'name':'Spring','path':str(path),
                        'basis':'static_manifest_text','confidence':'inferred'})
        except (ValueError, TypeError, AttributeError, RecursionError):
            skip(str(path),'malformed_or_unsupported_manifest',True)
            return
        for name in sorted({n.lower() for n in names if isinstance(n,str)} & FRAMEWORKS.keys()):
            result['framework_indicators'].append({'name':FRAMEWORKS[name],'path':str(path),
                'basis':'declared_dependency','confidence':'indicator_only'})

    def walk(fd, relative, depth):
        nonlocal stopped
        try:
            with os.scandir(fd) as entries:
                for entry in entries:
                    if stopped:
                        break
                    path = relative / entry.name
                    rel = path.as_posix()
                    if time.monotonic()-start > limits.timeout_seconds:
                        skip(rel,'inspection_timeout',True);stopped=True;break
                    result['counts']['entries_seen'] += 1
                    if result['counts']['entries_seen'] > limits.max_entries:
                        skip(rel,'entry_count_limit',True);stopped=True;break
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if stat.S_ISLNK(info.st_mode):
                            skip(rel,'symbolic_link');continue
                        if credential_file(entry.name):
                            skip(rel,'credential_or_private_file');continue
                        if stat.S_ISDIR(info.st_mode):
                            if entry.name in EXCLUDED:
                                skip(rel,'excluded_directory');continue
                            if depth >= limits.max_depth:
                                skip(rel,'directory_depth_limit',True);continue
                            child = os.open(entry.name, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW, dir_fd=fd)
                            try:
                                walk(child,path,depth+1)
                            finally:
                                os.close(child)
                            continue
                        if not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
                            skip(rel,'special_or_multiply_linked_file');continue
                        if result['counts']['files_inspected'] >= limits.max_files:
                            skip(rel,'file_count_limit',True);stopped=True;break
                        result['counts']['files_inspected'] += 1
                        if info.st_size > limits.max_file_bytes:
                            skip(rel,'file_size_limit',True);continue
                        suffix = path.suffix.lower()
                        if suffix in LANGUAGES:
                            languages.add(LANGUAGES[suffix]);result['source_files'].append(rel)
                        if (entry.name.startswith('test_') or entry.name.endswith(('_test.py','.test.js','.test.ts','.spec.js','.spec.ts')) or
                                any(part in ('tests','test','__tests__') for part in path.parts[:-1])):
                            result['test_files'].append(rel)
                        if entry.name == 'Dockerfile' or entry.name.startswith('Dockerfile.'):
                            result['deployment_configs'].append({'type':'Dockerfile','path':rel})
                        if entry.name in ('compose.yml','compose.yaml','docker-compose.yml','docker-compose.yaml'):
                            result['deployment_configs'].append({'type':'Docker Compose','path':rel})
                        if (len(path.parts)>=3 and path.parts[-3:-1]==('.github','workflows') and suffix in ('.yml','.yaml')):
                            result['ci_cd_configs'].append({'type':'GitHub Actions','path':rel})
                        if entry.name == 'Jenkinsfile':
                            result['ci_cd_configs'].append({'type':'Jenkins','path':rel})
                        if suffix in ('.toml','.ini','.cfg','.yaml','.yml') or entry.name in ('tsconfig.json','config.json','.eslintrc.json'):
                            result['configuration_files'].append(rel)
                        if entry.name not in MANIFESTS:
                            continue
                        ecosystem = MANIFESTS[entry.name]
                        result['dependency_manifests'].append({'path':rel,'ecosystem':ecosystem})
                        if result['counts']['manifest_bytes_read'] + info.st_size > limits.max_total_read_bytes:
                            skip(rel,'manifest_read_budget',True);continue
                        read_fd = os.open(entry.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
                        try:
                            current = os.fstat(read_fd)
                            if (not stat.S_ISREG(current.st_mode) or current.st_nlink != 1 or
                                    (current.st_dev,current.st_ino)!=(info.st_dev,info.st_ino)):
                                skip(rel,'file_changed_during_inspection',True);continue
                            budget = min(limits.max_file_bytes, limits.max_total_read_bytes-result['counts']['manifest_bytes_read'])
                            with os.fdopen(os.dup(read_fd),'rb') as stream:
                                raw = stream.read(budget+1)
                            result['counts']['manifest_bytes_read'] += len(raw)
                            if len(raw)>budget:
                                skip(rel,'manifest_read_budget',True);continue
                            indicators(path,ecosystem,raw.decode('utf-8'))
                        finally:
                            os.close(read_fd)
                    except (OSError, UnicodeError):
                        skip(rel,'inaccessible_or_invalid_encoding',True)
        except OSError:
            skip(relative.as_posix(),'inaccessible_directory',True)

    try:
        root_fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    except OSError as exc:
        raise ValueError('Project directory is inaccessible') from exc
    try:
        walk(root_fd,Path(),0)
    finally:
        os.close(root_fd)
    result['languages']=sorted(languages)
    for key in ('source_files','test_files','configuration_files'):
        result[key].sort()
    for key in ('framework_indicators','dependency_manifests','deployment_configs','ci_cd_configs','skipped'):
        result[key].sort(key=lambda x:(x['path'],str(x)))
    checks=[]
    if result['source_files']:checks.extend(['source_security_review','test_discovery'])
    if result['dependency_manifests']:checks.append('dependency_vulnerability_review')
    checks.append('secret_detection_with_redaction')
    if result['deployment_configs']:checks.extend(['container_configuration_review','approved_demo_deployment_and_health_checks'])
    if result['ci_cd_configs']:checks.append('ci_cd_configuration_review')
    result['recommended_checks']=checks
    result['recommendation_basis']='Deterministic file indicators; no checks executed and no vulnerabilities asserted.'
    return result


def save_report(report, output_dir='reports'):
    """Create a unique report; never overwrite. Output is local evidence, not AI input."""
    directory=Path(output_dir)
    directory.mkdir(parents=True,exist_ok=True)
    fd,name=tempfile.mkstemp(prefix='inspection-',suffix='.json',dir=directory)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as stream:
            json.dump(report,stream,indent=2,ensure_ascii=True,allow_nan=False)
            stream.write('\n')
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
    return Path(name)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project',required=True,help='Authorized local project directory; static inspection only')
    parser.add_argument('--output-dir',default='reports')
    args=parser.parse_args(argv)
    try:
        report=inspect_project(args.project)
        path=save_report(report,args.output_dir)
    except (ValueError,OSError):
        print('Inspection failed: check project directory and report output access.',file=sys.stderr)
        return 2
    print(f"Status: {report['status']}; files: {report['counts']['files_inspected']}; "
          f"languages: {', '.join(report['languages']) or 'none detected'}")
    print('Framework indicators: '+(', '.join(sorted({f['name'] for f in report['framework_indicators']})) or 'none detected'))
    print('Report: '+str(path))
    return 0 if report['status']=='complete' else 1


if __name__=='__main__':
    raise SystemExit(main())
