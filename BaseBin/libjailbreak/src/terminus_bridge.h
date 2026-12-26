#ifndef TERMINUS_BRIDGE_H
#define TERMINUS_BRIDGE_H

#include <stdint.h>

// Initializes the Terminus kernel read/write primitive inside launchd using
// the kernel slide already recovered by the Dopamine app in the same boot.
// Returns 0 on success and a non-zero Terminus status on failure.
int terminus_init_for_launchd(uint64_t slide);

// Returns the last Terminus error as a UTF-8 string (never NULL).
const char *terminus_last_error(void);

#endif
