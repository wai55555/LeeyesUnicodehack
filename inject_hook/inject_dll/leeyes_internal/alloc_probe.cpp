// Phase 0 diagnostic (allocation-size histogram).
//
// Records, per API and per size bin, the number of calls, the requested bytes and
// the number of failures for VirtualAlloc / VirtualFree.  The hooks only touch
// atomics and VirtualQuery-free counters; the only file output happens at process
// exit and for the first few failed calls, so the measurement cannot turn into a
// per-call I/O workload.
//
// HeapAlloc/HeapFree are intentionally NOT hooked: on this Windows build
// kernel32!HeapAlloc and ntdll!RtlAllocateHeap resolve to the same address, so a
// patched HeapAlloc makes any pass-through call (including the one the hook table
// performs while installing the hook) re-enter the hook.  That recursion was
// reproduced during Phase 0 and is the reason the histogram covers the raw
// virtual-memory API only.  The heap counters stay zero and are printed for
// completeness.
//
// Enabled by [InternalHook] AllocProbe=1 (default 0) in inject_dll.ini, and only
// compiled into the diagnostic Debug configuration.

#include "alloc_probe.h"
#include "va_stats.h"
#include "ncodehook_bridge.h"

#include <Windows.h>
#include <intrin.h>
#include <stdio.h>
#include <string.h>
#include <psapi.h>

#pragma comment( lib, "psapi.lib" )

extern HMODULE gInjectedModule;
extern "C" void StartupDiagnosticLog( const char* stage, const char* detail );

#ifndef UNICODEHACK_ALLOC_PROBE
#define UNICODEHACK_ALLOC_PROBE 0
#endif

namespace LeeyesInternal
{
namespace
{

const int kApiCount = 4;
const int kBinCount = 7;
const int kMaxFailureRecords = 96;
const int kMaxCallSites = 24;
const int kSiteFrames = 3;
const int kSiteSampleStride = 32;
const int kMaxModules = 64;
const unsigned long long kSiteMinSize = 256ull * 1024ull;
const unsigned long long kSiteMaxSize = 64ull * 1024ull * 1024ull;

enum ProbeApi
{
	ProbeVirtualAlloc = 0,
	ProbeVirtualFree = 1,
	ProbeHeapAlloc = 2,
	ProbeHeapFree = 3
};

const char* const kApiNames[kApiCount] = { "VirtualAlloc", "VirtualFree", "HeapAlloc", "HeapFree" };
const char* const kBinNames[kBinCount] =
{
	"lt64k", "64_256k", "256_512k", "512k_1m", "1m_2m", "2m_4m", "gt4m"
};

volatile LONG gBinCalls[kApiCount][kBinCount];
volatile LONG gBinFails[kApiCount][kBinCount];
volatile LONGLONG gBinBytes[kApiCount][kBinCount];
volatile LONG gApiCalls[kApiCount];
// VirtualAlloc allocation-type split.  0=reserve only, 1=commit only,
// 2=commit|reserve, 3=other flags.  The arena can only serve commit requests,
// so this split explains how much of the traffic an arena can ever see.
volatile LONG gTypeCalls[4];
// Address form split: an arena can only answer lpAddress == NULL requests.
volatile LONG gNullAddressCalls = 0;
volatile LONG gExplicitAddressCalls = 0;
volatile LONG gNullInRangeCalls = 0;
volatile LONGLONG gApiBytes[kApiCount];
volatile LONG gFailureRecords = 0;
volatile LONG gInstalled = 0;
volatile LONG gProbeExceptions = 0;

// Last failed request, so an exit-time summary can still name it.
volatile LONG gLastFailApi = -1;
volatile LONG gLastFailError = 0;
volatile LONGLONG gLastFailSize = 0;
volatile LONGLONG gLastFailType = 0;
volatile LONGLONG gLastFailTick = 0;

struct ProbeCallSite
{
	void* frames[kSiteFrames];
	volatile LONG count;
	volatile LONGLONG bytes;
};

ProbeCallSite gCallSites[kMaxCallSites];
volatile LONG gCallSiteCount = 0;
volatile LONG gSiteSampleCounter = 0;
volatile LONGLONG gNextSummaryBytes = 0;
volatile LONG gSummaryCount = 0;

typedef LPVOID ( WINAPI* VirtualAllocFn )( LPVOID, SIZE_T, DWORD, DWORD );
typedef BOOL ( WINAPI* VirtualFreeFn )( LPVOID, SIZE_T, DWORD );

VirtualAllocFn gOriginalVirtualAlloc = nullptr;
VirtualFreeFn gOriginalVirtualFree = nullptr;
// Unpatched exports used while a hook is being installed.  They are resolved
// before the patch is written, so the install window cannot recurse.
VirtualAllocFn gBootstrapVirtualAlloc = nullptr;
VirtualFreeFn gBootstrapVirtualFree = nullptr;

thread_local bool gInsideProbeLog = false;

bool ProbeLogPath( char* path, size_t capacity, const char* suffix )
{
	if( !path || capacity == 0 || !suffix || !gInjectedModule ) return false;
	if( !::GetModuleFileNameA( gInjectedModule, path, static_cast<DWORD>( capacity ) ) ) return false;
	char* dot = strrchr( path, '.' );
	if( !dot ) return false;
	if( strcpy_s( dot, capacity - static_cast<size_t>( dot - path ), suffix ) != 0 ) return false;
	return true;
}

int ReadProbeSetting()
{
	if( !gInjectedModule ) return 0;
	char path[MAX_PATH * 2] = {};
	if( !::GetModuleFileNameA( gInjectedModule, path, _countof( path ) ) ) return 0;
	char* dot = strrchr( path, '.' );
	if( !dot ) return 0;
	strcpy_s( dot, _countof( path ) - static_cast<size_t>( dot - path ), ".ini" );
	return ::GetPrivateProfileIntA( "InternalHook", "AllocProbe", 0, path );
}

void RecordSample( unsigned long long size )
{
	if( size < kSiteMinSize || size > kSiteMaxSize ) return;
	LONG sample = _InterlockedIncrement( &gSiteSampleCounter );
	if( ( sample % kSiteSampleStride ) != 0 ) return;
	void* frames[kSiteFrames] = {};
	USHORT captured = ::CaptureStackBackTrace( 2, kSiteFrames, frames, nullptr );
	if( captured == 0 ) return;
	for( LONG index = 0; index < gCallSiteCount; ++index )
	{
		if( gCallSites[index].frames[0] == frames[0] )
		{
			_InterlockedIncrement( &gCallSites[index].count );
			InterlockedExchangeAdd64( &gCallSites[index].bytes, static_cast<LONGLONG>( size ) );
			return;
		}
	}
	LONG slot = _InterlockedIncrement( &gCallSiteCount ) - 1;
	if( slot >= kMaxCallSites )
	{
		_InterlockedDecrement( &gCallSiteCount );
		return;
	}
	memcpy( gCallSites[slot].frames, frames, sizeof( frames ) );
	gCallSites[slot].count = 1;
	gCallSites[slot].bytes = static_cast<LONGLONG>( size );
}

void WritePeriodicSummary();

void RecordAlloc( ProbeApi api, unsigned long long size, DWORD allocationType = 0,
	bool nullAddress = false )
{
	int bin = AllocSizeBin( size );
	if( api == ProbeVirtualAlloc )
	{
		const DWORD commit = allocationType & MEM_COMMIT;
		const DWORD reserve = allocationType & MEM_RESERVE;
		int typeBin = commit && reserve ? 2 : (reserve ? 0 : (commit ? 1 : 3));
		_InterlockedIncrement( &gTypeCalls[typeBin] );
		if( nullAddress )
		{
			_InterlockedIncrement( &gNullAddressCalls );
			if( size >= 256ull * 1024ull && size <= 8192ull * 1024ull )
				_InterlockedIncrement( &gNullInRangeCalls );
		}
		else _InterlockedIncrement( &gExplicitAddressCalls );
	}
	if( false ) {}
	_InterlockedIncrement( &gBinCalls[api][bin] );
	InterlockedExchangeAdd64( &gBinBytes[api][bin], static_cast<LONGLONG>( size ) );
	_InterlockedIncrement( &gApiCalls[api] );
	InterlockedExchangeAdd64( &gApiBytes[api], static_cast<LONGLONG>( size ) );
	if( api == ProbeVirtualAlloc )
	{
		RecordSample( size );
		// Progress snapshots: the sweep terminates the child when Leeyes needs
		// longer than the close timeout, so the exit summary is not guaranteed.
		const LONGLONG step = 256ll * 1024ll * 1024ll;
		LONGLONG next = InterlockedCompareExchange64( &gNextSummaryBytes, 0, 0 );
		if( static_cast<LONGLONG>( gApiBytes[api] ) >= next )
		{
			if( InterlockedCompareExchange64( &gNextSummaryBytes, next + step, next ) == next )
			{
				if( _InterlockedIncrement( &gSummaryCount ) <= 64 ) WritePeriodicSummary();
			}
		}
	}
}

// One-shot module map for the exit-time call-site dump.  Building it here (not in
// a hook) keeps the hot path free of loader and PSAPI calls.
void* gModuleBases[kMaxModules];
char gModuleNames[kMaxModules][MAX_PATH];
int gModuleCount = 0;

void EnsureModuleMap()
{
	if( gModuleCount != 0 ) return;
	HMODULE modules[kMaxModules] = {};
	DWORD needed = 0;
	if( !::EnumProcessModules( ::GetCurrentProcess(), modules, sizeof( modules ), &needed ) ) return;
	for( int index = 0; index < kMaxModules && modules[index]; ++index )
	{
		MEMORY_BASIC_INFORMATION info = {};
		if( !::VirtualQuery( modules[index], &info, sizeof( info ) ) ) continue;
		char baseName[MAX_PATH] = {};
		if( !::GetModuleBaseNameA( ::GetCurrentProcess(), modules[index], baseName,
			_countof( baseName ) ) ) continue;
		// Insertion sort by descending base address.
		int insert = 0;
		while( insert < gModuleCount
			&& reinterpret_cast<uintptr_t>( gModuleBases[insert] )
				> reinterpret_cast<uintptr_t>( info.AllocationBase ) ) ++insert;
		if( gModuleCount >= kMaxModules ) continue;
		for( int shift = gModuleCount; shift > insert; --shift )
		{
			gModuleBases[shift] = gModuleBases[shift - 1];
			strcpy_s( gModuleNames[shift], gModuleNames[shift - 1] );
		}
		++gModuleCount;
		gModuleBases[insert] = info.AllocationBase;
		strcpy_s( gModuleNames[insert], baseName );
	}
}

const char* ModuleNameForAddress( void* address, uintptr_t* base = nullptr )
{
	if( base ) *base = 0;
	if( !address ) return "?";
	EnsureModuleMap();
	for( int index = 0; index < gModuleCount; ++index )
	{
		if( reinterpret_cast<uintptr_t>( address ) >= reinterpret_cast<uintptr_t>( gModuleBases[index] ) )
		{
			if( base ) *base = reinterpret_cast<uintptr_t>( gModuleBases[index] );
			return gModuleNames[index];
		}
	}
	return "?";
}

void WriteHistogram( FILE* log )
{
	if( !log ) return;
	for( int api = 0; api < kApiCount; ++api )
	{
		fprintf( log, "allocprobe api=%s calls=%ld bytes=%lld bins=",
			kApiNames[api], (long)gApiCalls[api], (long long)gApiBytes[api] );
		for( int bin = 0; bin < kBinCount; ++bin )
		{
			fprintf( log, "%s%s:%ld:%lld:%ld", bin ? "," : "", kBinNames[bin],
				(long)gBinCalls[api][bin], (long long)gBinBytes[api][bin],
				(long)gBinFails[api][bin] );
		}
		fprintf( log, "\n" );
	}
	fprintf( log, "allocprobe_alloc_types reserve_only=%ld commit_only=%ld commit_reserve=%ld other=%ld"
		" null_address=%ld explicit_address=%ld null_in_arena_range=%ld\n",
		(long)gTypeCalls[0], (long)gTypeCalls[1], (long)gTypeCalls[2], (long)gTypeCalls[3],
		(long)gNullAddressCalls, (long)gExplicitAddressCalls, (long)gNullInRangeCalls );
}

void WriteSnapshot( FILE* log, const char* tag )
{
	if( !log ) return;
	VaSnapshot snapshot = {};
	QueryVaSnapshot( snapshot );
	fprintf( log, "allocprobe_va tag=%s committed=%llu reserved=%llu free=%llu largest_free=%llu regions=%llu\n",
		tag ? tag : "?",
		(unsigned long long)snapshot.committed,
		(unsigned long long)snapshot.reserved,
		(unsigned long long)snapshot.freeTotal,
		(unsigned long long)snapshot.largestFree,
		(unsigned long long)snapshot.regions );
}

void WriteCallSites( FILE* log )
{
	if( !log ) return;
	LONG count = gCallSiteCount;
	if( count > kMaxCallSites ) count = kMaxCallSites;
	for( LONG index = 0; index < count; ++index )
	{
		const ProbeCallSite& site = gCallSites[index];
		if( !site.count ) continue;
		uintptr_t base = 0;
		const char* module = ModuleNameForAddress( site.frames[0], &base );
		fprintf( log, "allocprobe_site samples=%ld sampled_bytes=%lld caller=%s+0x%llx",
			(long)site.count, (long long)site.bytes, module,
			(unsigned long long)( reinterpret_cast<uintptr_t>( site.frames[0] ) - base ) );
		for( int frame = 1; frame < kSiteFrames; ++frame )
		{
			if( !site.frames[frame] ) continue;
			fprintf( log, " <-%s", ModuleNameForAddress( site.frames[frame] ) );
		}
		fprintf( log, "\n" );
	}
}

void WritePeriodicSummary()
{
	if( gInsideProbeLog ) return;
	gInsideProbeLog = true;
	char path[MAX_PATH * 2] = {};
	if( ProbeLogPath( path, _countof( path ), "_alloc_probe.txt" ) )
	{
		FILE* log = nullptr;
		if( fopen_s( &log, path, "a" ) == 0 && log )
		{
			fprintf( log, "allocprobe_progress t_ms=%llu pid=%lu\n",
				(unsigned long long)::GetTickCount64(),
				(unsigned long)::GetCurrentProcessId() );
			WriteHistogram( log );
			WriteSnapshot( log, "progress" );
			fclose( log );
		}
	}
	gInsideProbeLog = false;
}

void RecordFailure( ProbeApi api, unsigned long long size, DWORD lastError,
	DWORD allocationType )
{
	int bin = AllocSizeBin( size );
	_InterlockedIncrement( &gBinFails[api][bin] );
	_InterlockedExchange( &gLastFailApi, static_cast<LONG>( api ) );
	_InterlockedExchange( &gLastFailError, static_cast<LONG>( lastError ) );
	InterlockedExchange64( &gLastFailSize, static_cast<LONGLONG>( size ) );
	InterlockedExchange64( &gLastFailType, static_cast<LONGLONG>( allocationType ) );
	InterlockedExchange64( &gLastFailTick, static_cast<LONGLONG>( ::GetTickCount64() ) );
	// Bound the failure records: a run that fails on every request must not turn
	// into an unbounded log writer.
	LONG slot = _InterlockedIncrement( &gFailureRecords );
	if( slot > kMaxFailureRecords || gInsideProbeLog ) return;
	gInsideProbeLog = true;
	char path[MAX_PATH * 2] = {};
	if( ProbeLogPath( path, _countof( path ), "_alloc_probe.txt" ) )
	{
		FILE* log = nullptr;
		if( fopen_s( &log, path, "a" ) == 0 && log )
		{
			fprintf( log, "allocprobe_failure seq=%ld t_ms=%llu tid=%lu api=%s size=%lld bin=%s last_error=%lu type=0x%lx\n",
				(long)slot, (unsigned long long)::GetTickCount64(),
				(unsigned long)::GetCurrentThreadId(), kApiNames[api],
				(long long)size, kBinNames[bin], (unsigned long)lastError,
				(unsigned long)allocationType );
			WriteSnapshot( log, "failure" );
			void* stack[12] = {};
			USHORT frames = ::CaptureStackBackTrace( 1, _countof( stack ), stack, nullptr );
			fprintf( log, "allocprobe_failure_stack" );
			for( USHORT index = 0; index < frames; ++index )
				fprintf( log, " %p", stack[index] );
			fprintf( log, "\n" );
			WriteHistogram( log );
			WriteCallSites( log );
			fclose( log );
		}
	}
	gInsideProbeLog = false;
}

LPVOID WINAPI VirtualAllocHook( LPVOID address, SIZE_T size, DWORD allocationType, DWORD protect )
{
	VirtualAllocFn original = gOriginalVirtualAlloc ? gOriginalVirtualAlloc : gBootstrapVirtualAlloc;
	if( !original )
	{
		::SetLastError( ERROR_NOT_ENOUGH_MEMORY );
		return nullptr;
	}
	LPVOID result = original( address, size, allocationType, protect );
	__try
	{
		if( size ) RecordAlloc( ProbeVirtualAlloc, size, allocationType, address == nullptr );
		if( !result && size )
			RecordFailure( ProbeVirtualAlloc, size, ::GetLastError(), allocationType );
	}
	__except( EXCEPTION_EXECUTE_HANDLER )
	{
		_InterlockedIncrement( &gProbeExceptions );
	}
	return result;
}

BOOL WINAPI VirtualFreeHook( LPVOID address, SIZE_T size, DWORD freeType )
{
	VirtualFreeFn original = gOriginalVirtualFree ? gOriginalVirtualFree : gBootstrapVirtualFree;
	if( !original )
	{
		::SetLastError( ERROR_INVALID_PARAMETER );
		return FALSE;
	}
	BOOL result = original( address, size, freeType );
	__try
	{
		_InterlockedIncrement( &gApiCalls[ProbeVirtualFree] );
		if( !result && address )
			RecordFailure( ProbeVirtualFree, size, ::GetLastError(), freeType );
	}
	__except( EXCEPTION_EXECUTE_HANDLER )
	{
		_InterlockedIncrement( &gProbeExceptions );
	}
	return result;
}

// ---------------------------------------------------------------------------
// Heap probe.
//
// kernel32!HeapAlloc and ntdll!RtlAllocateHeap resolve to the same address on
// this Windows build, so an NCodeHook-style "patch first, get the trampoline
// afterwards" install re-enters the hook from the hook table's own allocation.
// Here the trampoline is built and published *before* the patch is written, so
// the hook always has an unpatched path to call.
// ---------------------------------------------------------------------------

typedef PVOID ( NTAPI* RtlAllocateHeapFn )( PVOID, ULONG, SIZE_T );
typedef BOOLEAN ( NTAPI* RtlFreeHeapFn )( PVOID, ULONG, PVOID );

RtlAllocateHeapFn gOriginalRtlAllocateHeap = nullptr;
RtlFreeHeapFn gOriginalRtlFreeHeap = nullptr;
BYTE* gHeapTrampolinePage = nullptr;
volatile LONG gHeapHookInstalled = 0;

// Returns the number of bytes the 5-byte patch must cover, or -1 when the first
// instructions are not safe to relocate.
int ComputePatchOffset( const void* target, int needed )
{
	_DecodedInst instructions[16] = {};
	unsigned int count = 0;
	if( distorm_decode( 0, reinterpret_cast<const unsigned char*>( target ), 32,
		Decode32Bits, instructions, 16, &count ) != DECRES_SUCCESS ) return -1;
	int offset = 0;
	for( unsigned int index = 0; index < count && offset < needed; ++index )
	{
		const char* mnemonic = reinterpret_cast<const char*>( instructions[index].mnemonic.p );
		if( !mnemonic ) return -1;
		if( mnemonic[0] == 'J' || strstr( mnemonic, "CALL" ) || strstr( mnemonic, "RET" ) )
			return -1;
		offset += static_cast<int>( instructions[index].size );
	}
	if( offset < needed || offset > 24 ) return -1;
	return offset;
}

// Builds "original prologue + jmp back" in `slot` and patches `target` with
// "jmp hook".  `*originalOut` is set before the patch, so a call that lands in
// the hook immediately after the patch still has a working pass-through.
bool BuildHeapTrampoline( BYTE* slot, void* target, void* hook, void** originalOut )
{
	const int offset = ComputePatchOffset( target, 5 );
	if( offset < 0 ) return false;
	memcpy( slot, target, static_cast<size_t>( offset ) );
	BYTE* jumpBack = slot + offset;
	jumpBack[0] = 0xE9;
	*reinterpret_cast<int*>( jumpBack + 1 ) = static_cast<int>(
		reinterpret_cast<BYTE*>( target ) + offset - ( jumpBack + 5 ) );
	::FlushInstructionCache( ::GetCurrentProcess(), slot, static_cast<SIZE_T>( offset + 5 ) );
	*originalOut = slot;

	DWORD oldProtect = 0;
	if( !::VirtualProtect( target, 8, PAGE_EXECUTE_READWRITE, &oldProtect ) ) return false;
	BYTE patch[5] = { 0xE9, 0, 0, 0, 0 };
	*reinterpret_cast<int*>( patch + 1 ) = static_cast<int>(
		reinterpret_cast<BYTE*>( hook ) - ( reinterpret_cast<BYTE*>( target ) + 5 ) );
	memcpy( target, patch, sizeof( patch ) );
	DWORD ignored = 0;
	::VirtualProtect( target, 8, oldProtect, &ignored );
	::FlushInstructionCache( ::GetCurrentProcess(), target, sizeof( patch ) );
	return true;
}

PVOID NTAPI RtlAllocateHeapHook( PVOID heap, ULONG flags, SIZE_T size )
{
	RtlAllocateHeapFn original = gOriginalRtlAllocateHeap;
	if( !original )
	{
		::SetLastError( ERROR_NOT_ENOUGH_MEMORY );
		return nullptr;
	}
	PVOID result = original( heap, flags, size );
	__try
	{
		if( size ) RecordAlloc( ProbeHeapAlloc, size );
		if( !result && size )
			RecordFailure( ProbeHeapAlloc, size, ::GetLastError(), flags );
	}
	__except( EXCEPTION_EXECUTE_HANDLER )
	{
		_InterlockedIncrement( &gProbeExceptions );
	}
	return result;
}

BOOLEAN NTAPI RtlFreeHeapHook( PVOID heap, ULONG flags, PVOID memory )
{
	RtlFreeHeapFn original = gOriginalRtlFreeHeap;
	if( !original ) { ::SetLastError( ERROR_INVALID_PARAMETER ); return FALSE; }
	BOOLEAN result = original( heap, flags, memory );
	__try
	{
		_InterlockedIncrement( &gApiCalls[ProbeHeapFree] );
		if( !result && memory )
			RecordFailure( ProbeHeapFree, 0, ::GetLastError(), flags );
	}
	__except( EXCEPTION_EXECUTE_HANDLER )
	{
		_InterlockedIncrement( &gProbeExceptions );
	}
	return result;
}

int ReadHeapProbeSetting()
{
	if( !gInjectedModule ) return 0;
	char path[MAX_PATH * 2] = {};
	if( !::GetModuleFileNameA( gInjectedModule, path, _countof( path ) ) ) return 0;
	char* dot = strrchr( path, '.' );
	if( !dot ) return 0;
	strcpy_s( dot, _countof( path ) - static_cast<size_t>( dot - path ), ".ini" );
	return ::GetPrivateProfileIntA( "InternalHook", "AllocProbeHeap", 0, path );
}

bool InstallHeapProbe()
{
	HMODULE ntdll = ::GetModuleHandleA( "ntdll.dll" );
	if( !ntdll ) return false;
	void* allocateTarget = reinterpret_cast<void*>( ::GetProcAddress( ntdll, "RtlAllocateHeap" ) );
	void* freeTarget = reinterpret_cast<void*>( ::GetProcAddress( ntdll, "RtlFreeHeap" ) );
	if( !allocateTarget || !freeTarget ) return false;
	if( !gHeapTrampolinePage )
	{
		gHeapTrampolinePage = static_cast<BYTE*>( ::VirtualAlloc( nullptr, 4096,
			MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE ) );
		if( !gHeapTrampolinePage ) return false;
	}
	if( !BuildHeapTrampoline( gHeapTrampolinePage, allocateTarget,
		reinterpret_cast<void*>( &RtlAllocateHeapHook ),
		reinterpret_cast<void**>( &gOriginalRtlAllocateHeap ) ) ) return false;
	if( !BuildHeapTrampoline( gHeapTrampolinePage + 64, freeTarget,
		reinterpret_cast<void*>( &RtlFreeHeapHook ),
		reinterpret_cast<void**>( &gOriginalRtlFreeHeap ) ) ) return false;
	::InterlockedExchange( &gHeapHookInstalled, 1 );
	return true;
}

void* ResolveExport( const char* dll, const char* name )
{
	HMODULE module = ::GetModuleHandleA( dll );
	if( !module ) return nullptr;
	return reinterpret_cast<void*>( ::GetProcAddress( module, name ) );
}

void* InstallOneHook( const char* name, void* hook )
{
	void* target = ResolveExport( "kernel32.dll", name );
	void* trampoline = target ? LeeyesInternalCreateHook( target, hook ) : nullptr;
	if( trampoline ) return trampoline;
	target = ResolveExport( "kernelbase.dll", name );
	return target ? LeeyesInternalCreateHook( target, hook ) : nullptr;
}

} // namespace

bool InstallAllocProbe()
{
#if UNICODEHACK_ALLOC_PROBE
	if( ::InterlockedCompareExchange( &gInstalled, 1, 0 ) != 0 ) return true;
	if( ReadProbeSetting() == 0 )
	{
		::InterlockedExchange( &gInstalled, 0 );
		StartupDiagnosticLog( "alloc_probe_disabled", "AllocProbe=0" );
		return false;
	}
	gBootstrapVirtualAlloc = reinterpret_cast<VirtualAllocFn>(
		ResolveExport( "kernelbase.dll", "VirtualAlloc" ) );
	if( !gBootstrapVirtualAlloc )
		gBootstrapVirtualAlloc = reinterpret_cast<VirtualAllocFn>(
			ResolveExport( "kernel32.dll", "VirtualAlloc" ) );
	gBootstrapVirtualFree = reinterpret_cast<VirtualFreeFn>(
		ResolveExport( "kernelbase.dll", "VirtualFree" ) );
	if( !gBootstrapVirtualFree )
		gBootstrapVirtualFree = reinterpret_cast<VirtualFreeFn>(
			ResolveExport( "kernel32.dll", "VirtualFree" ) );
	if( !gBootstrapVirtualAlloc || !gBootstrapVirtualFree )
	{
		::InterlockedExchange( &gInstalled, 0 );
		StartupDiagnosticLog( "alloc_probe_failed", "bootstrap_export_missing" );
		return false;
	}
	// Pre-set the pass-through targets so a call landing in the hook while the
	// hook table is still being updated cannot recurse into the patched entry.
	gOriginalVirtualAlloc = gBootstrapVirtualAlloc;
	gOriginalVirtualFree = gBootstrapVirtualFree;
	void* trampoline = InstallOneHook( "VirtualAlloc",
		reinterpret_cast<void*>( &VirtualAllocHook ) );
	if( trampoline ) gOriginalVirtualAlloc = reinterpret_cast<VirtualAllocFn>( trampoline );
	trampoline = InstallOneHook( "VirtualFree", reinterpret_cast<void*>( &VirtualFreeHook ) );
	if( trampoline ) gOriginalVirtualFree = reinterpret_cast<VirtualFreeFn>( trampoline );
	if( gOriginalVirtualAlloc == gBootstrapVirtualAlloc
		|| gOriginalVirtualFree == gBootstrapVirtualFree )
	{
		::InterlockedExchange( &gInstalled, 0 );
		StartupDiagnosticLog( "alloc_probe_failed", "hook_install_failed" );
		return false;
	}
	char path[MAX_PATH * 2] = {};
	if( ProbeLogPath( path, _countof( path ), "_alloc_probe.txt" ) )
	{
		FILE* log = nullptr;
		if( fopen_s( &log, path, "a" ) == 0 && log )
		{
			fprintf( log, "allocprobe_start t_ms=%llu pid=%lu\n",
				(unsigned long long)::GetTickCount64(),
				(unsigned long)::GetCurrentProcessId() );
			WriteSnapshot( log, "start" );
			fclose( log );
		}
	}
	if( ReadHeapProbeSetting() != 0 )
	{
		const bool heapInstalled = InstallHeapProbe();
		StartupDiagnosticLog( heapInstalled ? "alloc_probe_heap_installed"
			: "alloc_probe_heap_failed",
			heapInstalled ? "RtlAllocateHeap/RtlFreeHeap counters active (own trampoline)"
				: "heap hooks not installed" );
	}
	StartupDiagnosticLog( "alloc_probe_installed",
		"VirtualAlloc/VirtualFree counters active; heap hooks only with AllocProbeHeap=1" );
	return true;
#else
	return false;
#endif
}

void ShutdownAllocProbe()
{
#if UNICODEHACK_ALLOC_PROBE
	if( ::InterlockedCompareExchange( &gInstalled, 0, 0 ) == 0 ) return;
	char path[MAX_PATH * 2] = {};
	if( !ProbeLogPath( path, _countof( path ), "_alloc_probe.txt" ) ) return;
	if( gInsideProbeLog ) return;
	gInsideProbeLog = true;
	FILE* log = nullptr;
	if( fopen_s( &log, path, "a" ) == 0 && log )
	{
		fprintf( log, "allocprobe_summary t_ms=%llu pid=%lu exceptions=%ld\n",
			(unsigned long long)::GetTickCount64(),
			(unsigned long)::GetCurrentProcessId(),
			(long)gProbeExceptions );
		WriteHistogram( log );
		WriteSnapshot( log, "exit" );
		WriteCallSites( log );
		LONG api = gLastFailApi;
		if( api >= 0 && api < kApiCount )
		{
			fprintf( log, "allocprobe_last_failure api=%s size=%lld last_error=%ld type=0x%llx t_ms=%lld\n",
				kApiNames[api], (long long)gLastFailSize, (long)gLastFailError,
				(long long)gLastFailType, (long long)gLastFailTick );
		}
		fclose( log );
	}
	gInsideProbeLog = false;
#endif
}

void AllocProbeAppendFailureSummary( FILE* log )
{
#if UNICODEHACK_ALLOC_PROBE
	if( !log || ::InterlockedCompareExchange( &gInstalled, 0, 0 ) == 0 ) return;
	VaSnapshot snapshot = {};
	QueryVaSnapshot( snapshot );
	fprintf( log, "allocprobe_state committed=%llu reserved=%llu free=%llu largest_free=%llu regions=%llu\n",
		(unsigned long long)snapshot.committed,
		(unsigned long long)snapshot.reserved,
		(unsigned long long)snapshot.freeTotal,
		(unsigned long long)snapshot.largestFree,
		(unsigned long long)snapshot.regions );
	WriteHistogram( log );
	LONG api = gLastFailApi;
	if( api >= 0 && api < kApiCount )
	{
		fprintf( log, "allocprobe_last_failure api=%s size=%lld last_error=%ld type=0x%llx t_ms=%lld\n",
			kApiNames[api], (long long)gLastFailSize, (long)gLastFailError,
			(long long)gLastFailType, (long long)gLastFailTick );
	}
#else
	(void)log;
#endif
}

} // namespace LeeyesInternal
