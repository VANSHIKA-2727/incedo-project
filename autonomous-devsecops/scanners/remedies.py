"""Review guidance only; never applies code or validates detected credentials."""
RULE_REMEDIES={
 'c-cpp-use-after-free':'Establish a single owner. Stop dereferencing storage after free; remove dangling aliases and allocate valid storage before reuse. Clearing the owner does not clear its aliases.',
 'cpp-use-after-delete':'Prefer std::unique_ptr and standard containers. Remove accesses through released pointers and aliases; use valid ownership and lifetimes instead of manual delete.',
 'c-cpp-double-free':'Release each allocation once through a single cleanup path. Clear the owning pointer after release and audit aliases; free(NULL) alone does not repair dangling aliases.',
 'cpp-double-delete':'Use RAII with one owning smart pointer. Remove duplicate delete paths and audit aliases; use the correct array ownership type for arrays.',
 'c-cpp-constant-array-out-of-bounds':'Check 0 <= index and index < capacity before access. In C++ prefer std::array/std::vector with checked at() where appropriate. Keep buffer lengths with their storage.',
 'c-cpp-unbounded-string-copy':'Check destination capacity and source length, including the null terminator. Prefer snprintf with checked truncation results or std::string; strncpy alone is not a complete fix.',
 'c-cpp-unsafe-gets':'Replace gets with fgets(buffer, sizeof buffer, stream). Check its return value and handle truncated input and trailing newlines.',
 'python-sql-string-concat':'Bind SQL values with the database driver parameter API. Never concatenate untrusted input into a query. Test hostile input without executing it as SQL.',
 'javascript-dynamic-eval':'Remove eval for untrusted data. Use JSON.parse for JSON and a fixed allowlist of operations; validate inputs.'}

def remedy(item):
    rule=item.get('rule_id') or ''
    for name,text in RULE_REMEDIES.items():
        if rule==name or rule.endswith('.'+name):return text
    category=item.get('category')
    if category=='secret':return 'Determine whether this is a synthetic test value or a real credential. If real and exposed, revoke/rotate it, remove it from source and history, and use an ignored secret store. Never validate it online.'
    if category=='dependency':return 'Review '+('the reported fixed version '+str(item['fixed_version']) if item.get('fixed_version') else 'the advisory for a supported fixed release')+'. Check compatibility, update the lockfile, run tests and rescan. Do not invent a fixed version.'
    if category=='configuration':return 'Review the reported control and deployment context. Apply the smallest suitable configuration change, test readiness and rescan before release.'
    return item.get('remediation_guidance') or item.get('recommended_action') or 'Confirm the observation and affected location, review the relevant control, test an owner-approved correction and repeat the same scan.'
