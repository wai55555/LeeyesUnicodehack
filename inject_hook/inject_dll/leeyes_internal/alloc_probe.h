#pragma once

// Phase 0 diagnostic: allocation-size histogram for VirtualAlloc/VirtualFree and
// HeapAlloc/HeapFree, plus bounded failure records.  Counters only on the hot
// path; file output happens at process exit and on the first N failed calls.
//
// Debug diagnostic builds only (UNICODEHACK_ALLOC_PROBE=1).  Release builds keep
// the same call sites but the functions are empty stubs.

#include <stdio.h>

#ifndef UNICODEHACK_ALLOC_PROBE
#define UNICODEHACK_ALLOC_PROBE 0
#endif

namespace LeeyesInternal
{

// Installs the probes when [InternalHook] AllocProbe=1 in inject_dll.ini.
// Returns true only when every requested hook was installed.
bool InstallAllocProbe();

// Writes the final histogram (one line per API) and the sampled call sites.
void ShutdownAllocProbe();

// Appends the current histogram plus address-space state to an already open
// failure log.  Called from the existing failure-log path.
void AllocProbeAppendFailureSummary( FILE* log );

}
