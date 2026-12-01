#pragma once

// Phase 0 diagnostic: allocation-size histogram for VirtualAlloc/VirtualFree
// (AllocProbe=1) and, opt-in, RtlAllocateHeap/RtlFreeHeap (AllocProbeHeap=1).
// The hot path only touches atomics.  File output is bounded: the first N failed
// allocations, progress snapshots (one per 256 MB of VirtualAlloc bytes, each of
// which opens the log and scans the address space), and the unload summary.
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
// Returns true when the VirtualAlloc/VirtualFree pair is installed.  The optional
// heap pair (AllocProbeHeap=1) is reported separately in the startup diagnostic,
// so a heap failure does not change this return value or disable the VM counters.
bool InstallAllocProbe();

// Writes the final histogram (one line per API) and the sampled call sites.
void ShutdownAllocProbe();

// Appends the current histogram plus address-space state to an already open
// failure log.  Called from the existing failure-log path.
void AllocProbeAppendFailureSummary( FILE* log );

}
