"""Small operational evidence records, distinct from security findings."""
from datetime import datetime, timezone
import copy
import hashlib
import json
from operations.docker_runtime import PROJECT_ID


def evidence(kind,source,container_id,data,*,status='completed',reason=None,timestamp=None):
    record={'evidence_type':kind,'source':source,'timestamp':timestamp or datetime.now(timezone.utc).isoformat(),
            'project_id':PROJECT_ID,'container_id':container_id,'data':copy.deepcopy(data),'collection_status':status,'reason':reason}
    record['evidence_id']='evidence_'+hashlib.sha256(json.dumps(record,sort_keys=True,allow_nan=False).encode()).hexdigest()[:32]
    return record
