"""Small shared finding schema. Source snippets and detected secret values never leave normalization."""
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
from urllib.parse import urlsplit

TOKEN=re.compile(r'(?:sk-(?:proj-)?[A-Za-z0-9_-]{12,}|gsk_[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,}|AKIA[A-Z0-9]{16}|DEVSECOPS_TEST_ONLY_[A-F0-9]{32}|[A-Za-z0-9_+/-]{40,}=*)')


def safe_text(value, maximum=600, secrets=()):
    if not isinstance(value,str):return None
    value=value[:maximum*4]
    for secret in secrets:
        if isinstance(secret,str) and len(secret)>=4 and secret not in ('REDACTED','***'):
            value=value.replace(secret,'[REDACTED]')
    value=TOKEN.sub('[REDACTED]',value)
    value=re.sub(r"(?i)([\"']?(?:password|api[_-]?key|token|secret)[\"']?\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)",r'\1[REDACTED]',value)
    value=re.sub(r'(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s,;]+',r'\1[REDACTED]',value)
    value=re.sub(r'(?i)(https?://)[^/@\s]+:[^/@\s]+@',r'\1[REDACTED]@',value)
    return ''.join(c if c>=' ' and c!='\x7f' else ' ' for c in value)[:maximum]



def safe_metadata(value, key=None):
    """Also redact token-like filenames/project names in coverage and inspector metadata."""
    if isinstance(value,dict):
        return {k:safe_metadata(v,k) for k,v in value.items()}
    if isinstance(value,list):
        return [safe_metadata(v,key) for v in value]
    if isinstance(value,str) and key not in ('project_id','sha256'):
        return safe_text(value,1000)
    return value


def relative_path(value, target):
    if not isinstance(value,str) or '\\' in value or '\x00' in value:raise ValueError('Invalid scanner path')
    path=Path(value)
    if path.is_absolute():
        try:path=path.relative_to(target)
        except ValueError:raise ValueError('Scanner path escaped project') from None
    clean=PurePosixPath(str(path))
    if '..' in clean.parts or not clean.parts or clean.is_absolute():raise ValueError('Invalid scanner path')
    if not (target/str(clean)).is_file():raise ValueError('Scanner path not in snapshot')
    return safe_text(clean.as_posix(),maximum=500)


def line(value):
    return value if type(value) is int and value>0 else None


def references(values):
    result=[]
    if not isinstance(values,list):return result
    for value in values[:20]:
        if not isinstance(value,str) or len(value)>500:continue
        url=urlsplit(value)
        if url.scheme=='https' and url.hostname and not url.username and not url.password and not url.query and not url.fragment:
            if safe_text(value,500)==value:result.append(value)
    return result


@dataclass
class SecurityFinding:
    finding_id: str
    tool: str
    tool_version: str | None
    category: str
    title: str
    description: str
    severity: str
    original_severity: str | None
    rule_id: str | None
    vulnerability_id: str | None
    file_path: str | None
    start_line: int | None
    end_line: int | None
    package_name: str | None
    affected_version: str | None
    fixed_version: str | None
    sanitized_evidence: str
    remediation_guidance: str
    references: list
    verification_status: str = 'scanner_reported_unverified'


def finding(project_id,tool,version,category,path,*,rule=None,vulnerability=None,severity=None,
            start=None,end=None,package=None,affected=None,fixed=None,title=None,description=None,remediation=None,refs=None,secrets=()):
    original=safe_text(severity,40,secrets)
    normalized={'ERROR':'high','WARNING':'medium','INFO':'low','CRITICAL':'critical','HIGH':'high',
                'MEDIUM':'medium','LOW':'low','UNKNOWN':'unknown'}.get((original or '').upper(),'unknown')
    label={'sast':'Static source-code pattern requires review',
           'dependency':'Known dependency advisory reported',
           'configuration':'Deployment configuration requires review',
           'secret':'Potential secret exposure; validity not checked'}[category]
    guidance={'sast':'Review data flow and use bound SQL parameters or avoid dynamic code evaluation as applicable.',
              'dependency':'Review the scanner-reported fixed version and compatibility; test an approved dependency update.',
              'configuration':'Review the referenced control; prefer a non-root runtime and an appropriate health check.',
              'secret':'Do not validate this value online. Remove exposed values and rotate real credentials through an approved process.'}[category]
    path=safe_text(path,500,secrets)
    fields={'tool':tool,'category':category,'rule':safe_text(rule,200,secrets),'vulnerability':safe_text(vulnerability,200,secrets),
            'path':path,'start':line(start),'end':line(end),'package':safe_text(package,160,secrets),
            'affected':safe_text(affected,120,secrets)}
    key='finding_'+hashlib.sha256((project_id+json.dumps(fields,sort_keys=True)).encode()).hexdigest()[:32]
    return asdict(SecurityFinding(key,tool,version,category,safe_text(title,250,secrets) or label,safe_text(description,600,secrets) or label,
        normalized,original,fields['rule'],fields['vulnerability'],path,fields['start'],fields['end'],
        fields['package'],fields['affected'],safe_text(fixed,120,secrets),
        'Scanner rule/advisory and location only; source excerpts and secret values omitted.',safe_text(remediation,600,secrets) or guidance,references(refs)))
