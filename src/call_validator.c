#include "call_validator.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

static void issue(ValidationResult *r, ValidationSeverity severity,
                  ValidationCode code, const char *field, const char *message)
{
    ++r->issue_count;
    if (severity > r->severity || r->code == ISSUE_NONE) {
        r->severity = severity;
        r->code = code;
        (void)snprintf(r->field, sizeof r->field, "%s", field);
        (void)snprintf(r->message, sizeof r->message, "%s", message);
    }
}
static bool nonblank(const char *s)
{
    for (; *s; ++s)
        if (*s != ' ' && *s != '\t' && *s != '\n' && *s != '\r' &&
            *s != '\v' && *s != '\f') return true;
    return false;
}
static bool list_valid(const char *const *list, size_t count)
{
    if (!list && count) return false;
    for (size_t i = 0; i < count; ++i) if (!list[i]) return false;
    return true;
}
static void category(ValidationResult *r, const char *value, const char *field,
                     const char *const *list, size_t count, bool strict)
{
    for (size_t i = 0; i < count; ++i) if (strcmp(value, list[i]) == 0) return;
    issue(r, strict ? VALIDATION_INVALID : VALIDATION_WARNING, ISSUE_CATEGORY,
          field, "Category is not in the configured allowlist");
}
static int number(const char *s, size_t start, size_t count)
{
    int n = 0;
    for (size_t i = start; i < start + count; ++i) n = n * 10 + s[i] - '0';
    return n;
}
static bool timestamp_valid(const char *s)
{
    static const int days[] = {31,28,31,30,31,30,31,31,30,31,30,31};
    int year, month, day, maximum;
    if (strlen(s) != 19) return false;
    for (size_t i = 0; i < 19; ++i) {
        char separator = i == 4 || i == 7 ? '-' : i == 10 ? ' ' :
                         i == 13 || i == 16 ? ':' : '\0';
        if (separator ? s[i] != separator : (s[i] < '0' || s[i] > '9')) return false;
    }
    year = number(s,0,4); month = number(s,5,2); day = number(s,8,2);
    if (year == 0 || month < 1 || month > 12) return false;
    maximum = days[month-1];
    if (month == 2 && year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)) ++maximum;
    return day >= 1 && day <= maximum && number(s,11,2) <= 23 &&
           number(s,14,2) <= 59 && number(s,17,2) <= 59;
}
ValidationResult validate_call_record(const CallRecord *record, const ValidationConfig *config)
{
    ValidationResult r = {0};
    bool safe[9] = {false};
    if (!record || !config) {
        issue(&r, VALIDATION_INVALID, ISSUE_REQUIRED, "argument", "Record and configuration are required");
        return r;
    }
    if (!isfinite(config->minimum_signal_dbm) || !isfinite(config->maximum_signal_dbm) ||
        config->minimum_signal_dbm > config->maximum_signal_dbm ||
        !isfinite(config->duration_warning_seconds) || config->duration_warning_seconds < 0 ||
        !list_valid(config->operators,config->operator_count) ||
        !list_valid(config->networks,config->network_count) ||
        !list_valid(config->drop_reasons,config->drop_reason_count)) {
        issue(&r, VALIDATION_INVALID, ISSUE_REQUIRED, "configuration", "Invalid validation configuration");
        return r;
    }
    {
        const char *values[] = {record->call_id, record->timestamp, record->operator_name,
            record->calling_number,record->called_number,record->tower_id,record->city,
            record->drop_reason,record->network_type};
        const size_t sizes[] = {sizeof record->call_id,sizeof record->timestamp,
            sizeof record->operator_name,sizeof record->calling_number,sizeof record->called_number,
            sizeof record->tower_id,sizeof record->city,sizeof record->drop_reason,sizeof record->network_type};
        const char *fields[] = {"drop_id","timestamp","operator","calling_number","called_number",
            "tower_id","city","drop_reason","network_type"};
        for (size_t i = 0; i < 9; ++i) {
            if (!memchr(values[i], '\0', sizes[i]))
                issue(&r,VALIDATION_INVALID,ISSUE_TOO_LONG,fields[i],"Bounded field has no terminator");
            else if (!nonblank(values[i])) {
                if (i != 7 || record->call_status == DROPPED)
                    issue(&r,VALIDATION_INVALID,ISSUE_REQUIRED,fields[i],"Required field is empty or whitespace-only");
            } else safe[i] = true;
        }
    }
    if (safe[1] && !timestamp_valid(record->timestamp))
        issue(&r,VALIDATION_INVALID,ISSUE_TIMESTAMP,"timestamp","Expected a valid Gregorian YYYY-MM-DD HH:MM:SS timestamp");
    if (safe[2]) category(&r,record->operator_name,"operator",config->operators,config->operator_count,config->reject_unknown_categories);
    if (safe[8]) category(&r,record->network_type,"network_type",config->networks,config->network_count,config->reject_unknown_categories);
    if (record->call_status != SUCCESS && record->call_status != DROPPED && record->call_status != FAILED)
        issue(&r,VALIDATION_INVALID,ISSUE_STATUS,"call_status","Unrecognized call status");
    if (safe[7]) {
        category(&r,record->drop_reason,"drop_reason",config->drop_reasons,config->drop_reason_count,config->reject_unknown_categories);
        if (record->call_status == SUCCESS || record->call_status == FAILED)
            issue(&r,VALIDATION_WARNING,ISSUE_STATUS,"drop_reason","Non-dropped call carries a drop reason");
    }
    if (!isfinite(record->duration_seconds) || record->duration_seconds < 0)
        issue(&r,VALIDATION_INVALID,ISSUE_DURATION,"call_duration_before_drop","Duration must be finite and nonnegative");
    else if (record->duration_seconds > config->duration_warning_seconds)
        issue(&r,VALIDATION_WARNING,ISSUE_DURATION,"call_duration_before_drop","Duration exceeds configured warning threshold");
    if (!isfinite(record->signal_strength_dbm))
        issue(&r,VALIDATION_INVALID,ISSUE_SIGNAL,"signal_strength_dbm","Signal must be finite");
    else if (record->signal_strength_dbm < config->minimum_signal_dbm ||
             record->signal_strength_dbm > config->maximum_signal_dbm)
        issue(&r,VALIDATION_WARNING,ISSUE_SIGNAL,"signal_strength_dbm","Signal is outside configured warning bounds");
    return r;
}

/* Reference defaults, not universal telecom categories or acceptance ranges.
 * Callers may replace lists/thresholds; unknown categories warn by default. */
ValidationConfig call_validation_defaults(void)
{
    static const char *const operators[] = {"MTN", "Airtel", "Glo", "9mobile"};
    static const char *const networks[] = {"2G", "3G", "4G", "5G"};
    static const char *const reasons[] = {
        "equipment_failure", "weak_signal", "tower_overload",
        "network_congestion", "handover_failure", "interference"
    };
    ValidationConfig config = {0};
    config.minimum_signal_dbm = -150;
    config.maximum_signal_dbm = 0;
    config.duration_warning_seconds = 86400;
    config.operators = operators;
    config.operator_count = sizeof operators / sizeof operators[0];
    config.networks = networks;
    config.network_count = sizeof networks / sizeof networks[0];
    config.drop_reasons = reasons;
    config.drop_reason_count = sizeof reasons / sizeof reasons[0];
    return config;
}
