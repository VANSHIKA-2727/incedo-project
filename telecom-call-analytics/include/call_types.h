#ifndef CALL_TYPES_H
#define CALL_TYPES_H

#include <stdbool.h>
#include <stddef.h>

/* Capacities include the terminating NUL. Reject overlength input; never truncate.
 * Text is UTF-8 bytes, not a count of Unicode characters. No embedded NULs. */
#define CALL_ID_CAPACITY 65
#define CALL_TIMESTAMP_CAPACITY 20
#define CALL_OPERATOR_CAPACITY 33
#define CALL_PHONE_CAPACITY 33
#define CALL_TOWER_CAPACITY 65
#define CALL_CITY_CAPACITY 129
#define CALL_REASON_CAPACITY 65
#define CALL_NETWORK_CAPACITY 17
#define CALL_GROUP_KEY_CAPACITY 129
#define CALL_MESSAGE_CAPACITY 256

typedef enum { SUCCESS = 0, DROPPED = 1, FAILED = 2 } CallStatus;
/* Zero initialization must never imply that attempt-based rates are available. */
typedef enum {
    DATASET_DROPPED_ONLY = 0,
    DATASET_SYNTHETIC_ATTEMPTS = 1
} DatasetType;
typedef enum {
    CALL_OK = 0, CALL_ERROR_ARGUMENT, CALL_ERROR_IO, CALL_ERROR_MEMORY,
    CALL_ERROR_SCHEMA, CALL_ERROR_DATA, CALL_ERROR_LIMIT
} CallError;
typedef enum {
    VALIDATION_VALID = 0, VALIDATION_WARNING, VALIDATION_INVALID
} ValidationSeverity;
typedef enum {
    ISSUE_NONE = 0, ISSUE_REQUIRED, ISSUE_TIMESTAMP, ISSUE_CATEGORY,
    ISSUE_DURATION, ISSUE_SIGNAL, ISSUE_STATUS, ISSUE_DUPLICATE,
    ISSUE_TOO_LONG, ISSUE_NUMBER, ISSUE_CSV
} ValidationCode;

/* Value type: owns all strings inline; no allocations or borrowed pointers.
 * duration_seconds and signal_strength_dbm must be finite. */
typedef struct {
    char call_id[CALL_ID_CAPACITY];
    char timestamp[CALL_TIMESTAMP_CAPACITY];
    char operator_name[CALL_OPERATOR_CAPACITY];
    char calling_number[CALL_PHONE_CAPACITY];
    char called_number[CALL_PHONE_CAPACITY];
    char tower_id[CALL_TOWER_CAPACITY];
    char city[CALL_CITY_CAPACITY];
    double duration_seconds;
    char drop_reason[CALL_REASON_CAPACITY];
    double signal_strength_dbm;
    char network_type[CALL_NETWORK_CAPACITY];
    CallStatus call_status;
} CallRecord;

typedef struct {
    ValidationSeverity severity;
    ValidationCode code; /* First issue at the highest severity. */
    size_t issue_count;  /* All detected issues, including warnings. */
    char field[CALL_ID_CAPACITY];
    char message[CALL_MESSAGE_CAPACITY]; /* Never contains phone values. */
} ValidationResult;

typedef struct {
    size_t total_rows; /* Logical data rows, excluding header; includes rejected rows. */
    size_t valid_records; /* Accepted after structural and semantic validation; includes warnings. */
    size_t invalid_records; /* Each rejected row counted once. */
    size_t malformed_records;
    size_t duplicate_ids;
    size_t missing_required_fields; /* Rows with missing required values. */
    size_t warning_records;
    size_t file_io_errors; /* 0 or 1 per import: open/read/close failure; separate from rows. */
    /* Malformed, duplicate and missing counts are diagnostic subsets of invalid. */
} ParsingStats;

/* Owns records[0..capacity); only [0..count) initialized. Zero-init before use.
 * Do not shallow-copy an owning collection. Free through free_call_records(). */
typedef struct {
    CallRecord *records;
    size_t count;
    size_t capacity;
    DatasetType dataset_type;
    bool attempts_complete; /* Explicit caller assertion; never inferred. */
    ParsingStats parsing;
} CallCollection;

/* Result unavailable when available=false; value is then 0, never a sentinel NaN. */
typedef struct { bool available; double value; } CallMetric;

/* Observation counts distinguish empty from measured zero. */
typedef struct {
    size_t observations;
    CallMetric minimum, maximum, mean;
} MeasurementStatistics;

/* Structured identity, no delimiter concatenation/collision or truncation.
 * key is the first identity part for legacy display; it is not always unique.
 * Tower identity parts: tower_id, operator, city (network appended if requested).
 * All strings inline; no source collection pointers are retained. */
typedef struct {
    char key[CALL_GROUP_KEY_CAPACITY];
    size_t total_calls, successful_calls, dropped_calls, failed_calls;
    CallMetric average_duration, average_signal_strength;
    char parts[4][CALL_GROUP_KEY_CAPACITY];
    size_t part_count;
    MeasurementStatistics duration, duration_before_drop, signal;
    CallMetric incident_share; /* Group drops / all collection drops * 100. */
    CallMetric success_rate, drop_rate, failure_rate;
} GroupStatistics;
typedef GroupStatistics OperatorStatistics;
typedef GroupStatistics CityStatistics;
typedef GroupStatistics TowerStatistics;
typedef GroupStatistics NetworkStatistics;
typedef GroupStatistics DropReasonStatistics;
typedef enum {
    GROUP_OPERATOR = 0, GROUP_CITY, GROUP_TOWER, GROUP_NETWORK, GROUP_DROP_REASON,
    GROUP_HOUR, GROUP_DATE, GROUP_OPERATOR_CITY, GROUP_OPERATOR_NETWORK,
    GROUP_TOWER_NETWORK, GROUP_REASON_NETWORK
} GroupDimension;
/* Owns items; rank by dropped count descending, identity tuple ascending. */
typedef struct { GroupStatistics *items; size_t count; } StatisticsTable;

typedef struct {
    DatasetType dataset_type;
    ParsingStats parsing;
    size_t total_calls, successful_calls, dropped_calls, failed_calls;
    CallMetric success_rate, drop_rate;
    CallMetric average_duration, average_signal_strength;
    CallMetric average_duration_before_drop;
    StatisticsTable operators, cities, towers, networks, drop_reasons;
    /* Phase 4 additive extension; struct layout changed: rebuild all consumers. */
    bool attempts_complete, rates_eligible;
    CallMetric failure_rate;
    MeasurementStatistics duration, dropped_duration, successful_duration,
                          failed_duration, signal;
    StatisticsTable hours, dates, operator_cities, operator_networks,
                    tower_networks, reason_networks;
    char earliest_timestamp[CALL_TIMESTAMP_CAPACITY];
    char latest_timestamp[CALL_TIMESTAMP_CAPACITY];
    bool has_timestamps, has_incident_peak;
    char peak_incident_hour[3], peak_incident_date[11];
} AnalyticsSummary; /* Owns eleven tables; zero-init; do not shallow-copy. */

#endif
