#ifndef REPORT_FILES_H
#define REPORT_FILES_H
#include "call_report.h"
/* POSIX CLI-only file publication. Existing files/directories are never replaced.
 * Directory outputs are individually published; not an atomic multi-file commit.
 * Failure rolls back files this invocation published, best effort; no manifest. */
int publish_report_file(const char *path, ReportFormat format, const char *source,
                        const AnalyticsSummary *summary, const CallReportOptions *options, CallError *reason);
int publish_report_directory(const char *path, bool all_formats, const char *source,
                             const AnalyticsSummary *summary, const CallReportOptions *options, CallError *reason);
#endif
