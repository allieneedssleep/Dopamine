#ifndef TERMINUS_BRIDGE_H
#define TERMINUS_BRIDGE_H

#include <stdint.h>

// Initializes the Terminus kernel read/write primitive inside launchd using
// the kernel slide already recovered by the Dopamine app in the same boot.
// Returns 0 on success and a non-zero Terminus status on failure.
int terminus_init_for_launchd(uint64_t slide);

// Returns the last Terminus error as a UTF-8 string (never NULL).
const char *terminus_last_error(void);

// Opens the acknowledged Terminus bulk read/write session in the calling
// process. Only one process may own this session at a time.
int terminus_begin_bulk_session(void);

// Opens the bulk session for launchd and schedules renewal before Terminus's
// 30 minute session bound.
int terminus_begin_launchd_bulk_session(void);

// Closes the bulk session in the calling process and cancels any scheduled
// launchd renewal. Returns 0 on success.
int terminus_end_bulk_session(void);

// Hands the kernel bulk session between launchd and the Dopamine app. These
// run in the launchd jbserver: pause releases launchd's session, resume opens
// a fresh launchd session with renewal enabled.
int terminus_pause_launchd_bulk_session(void);
int terminus_resume_launchd_bulk_session(void);

// Writes one timestamped progress line to the Terminus report file right
// away. It also works while Terminus logging is suppressed and while the
// bulk session is open. Empty labels are ignored.
void terminus_progress_mark(const char *label);

#endif
