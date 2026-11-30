#pragma once

// Phase 1 PoC: contiguous VA arena for large allocations.
//
// Reserves one contiguous range early in process startup (before Leeyes' own
// entry point), then redirects VirtualAlloc / VirtualFree requests whose size
// falls inside the configured range into that range, using power-of-two size
// classes aligned to the 64 KB allocation granularity.  Everything else -- an
// explicit address, special flags, out-of-range sizes, arena exhaustion -- goes
// to the original API unchanged.
//
// Disabled by default.  [InternalHook] VaArena=0 installs no hooks at all, so the
// process keeps the original behaviour bit for bit.

#include <stdio.h>

namespace LeeyesInternal
{

// Reads inject_dll.ini, reserves the arena and installs the hooks.
// Returns true only when the arena is active.
bool InstallVaArena();

// Writes the final arena statistics (called from DLL_PROCESS_DETACH).
void ShutdownVaArena();

// Appends the arena statistics to an already open failure log.
void VaArenaAppendFailureSummary( FILE* log );

}
