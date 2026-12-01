// Phase 0 diagnostic (allocation-size histogram).
//
// Records, per API and per size bin, the number of calls, the requested bytes and
// the number of failures.
//
//   VirtualAlloc / VirtualFree : always measured while AllocProbe=1.
//   RtlAllocateHeap / RtlFreeHeap : measured only when AllocProbeHeap=1 as well
//     (default 0).  On this Windows build kernel32!HeapAlloc and
//     ntdll!RtlAllocateHeap resolve to the same address, so an NCodeHook-style
//     "patch first, get the trampoline afterwards" install re-enters the hook
//     from the hook table's own allocation.  The heap probe therefore builds and
//     publishes its trampolines before patching (see InstallHeapProbe), and the
//     heap counters stay zero while it is disabled.
//
// Hot path: atomics only.  File output happens on the first N failed allocations,
// on progress snapshots (one per 256 MB of VirtualAlloc bytes or 512 MB of heap
// bytes, at most 64 in total) and on explicit unload; every write is bounded.
// The probe never allocates while logging (a thread-local guard skips the hooks).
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
#include <tlhelp32.h>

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
const int kMaxModules = 192;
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
	"lt64k", "64_256k", "256_512k", "512k_1m", "1m_2m", "2m_4m", "ge4m"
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
volatile LONGLONG gNextHeapSummaryBytes = 0;
volatile LONG gSummaryCount = 0;

typedef LPVOID ( WINAPI* VirtualAllocFn )( LPVOID, SIZE_T, DWORD, DWORD );
typedef BOOL ( WINAPI* VirtualFreeFn )( LPVOID, SIZE_T, DWORD );

VirtualAllocFn gOriginalVirtualAlloc = nullptr;
VirtualFreeFn gOriginalVirtualFree = nullptr;
// Unpatched exports used while a hook is being installed.  They are resolved
// before the patch is written, so the install window cannot recurse.
VirtualAllocFn gBootstrapVirtualAlloc = nullptr;
VirtualFreeFn gBootstrapVirtualFree = nullptr;

// ログ出力中の再入防止フラグ。
// __declspec(thread)/thread_local は、この DLL が読み込まれる前に作られたスレッドでは
// TLS 配列の範囲外になり得る（ヒープフックは全スレッドの確保で走るため危険）。
// プロセス全体で有効な動的 TLS を使う。
DWORD gProbeLogTls = TLS_OUT_OF_INDEXES;
volatile LONG gProbeLogFallback = 0;

bool InsideProbeLog()
{
	if( gProbeLogTls != TLS_OUT_OF_INDEXES ) return TlsGetValue( gProbeLogTls ) != nullptr;
	return ::InterlockedCompareExchange( &gProbeLogFallback, 0, 0 ) != 0;
}

void SetInsideProbeLog( bool value )
{
	if( gProbeLogTls != TLS_OUT_OF_INDEXES )
		TlsSetValue( gProbeLogTls, value ? reinterpret_cast<void*>( 1 ) : nullptr );
	else ::InterlockedExchange( &gProbeLogFallback, value ? 1 : 0 );
}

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
	// Skip RecordSample, RecordAlloc and VirtualAllocHook so frames[0] is the
	// actual allocation site, not this probe.
	USHORT captured = ::CaptureStackBackTrace( 3, kSiteFrames, frames, nullptr );
	if( captured == 0 ) return;
	LONG siteCount = gCallSiteCount;
	if( siteCount > kMaxCallSites ) siteCount = kMaxCallSites;
	for( LONG index = 0; index < siteCount; ++index )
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
void WriteCallSites( FILE* log );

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
	if( api == ProbeHeapAlloc && gNextHeapSummaryBytes != 0 )
	{
		// ヒープ主体のワークロード（画像デコード）でも経過が残るようにする。
		// 初期値はインストール時に step へ入れ、最初の確保で I/O しない。
		const LONGLONG step = 512ll * 1024ll * 1024ll;
		LONGLONG next = InterlockedCompareExchange64( &gNextHeapSummaryBytes, 0, 0 );
		if( static_cast<LONGLONG>( gApiBytes[api] ) >= next )
		{
			if( InterlockedCompareExchange64( &gNextHeapSummaryBytes, next + step, next ) == next )
			{
				if( _InterlockedIncrement( &gSummaryCount ) <= 64 ) WritePeriodicSummary();
			}
		}
	}
}

// Module map for the call-site dump.  Feature plugins are loaded lazily, so the
// map is (re)built on a miss; it is published under a lock so a reader never sees
// a half-built table.
struct ProbeModule
{
	void* base;
	size_t size;
	char name[96];
};

// Leeyes は 100 個以上のモジュールを読み込む。表はスタックではなく静的領域に持ち、
// 構築中は別の面へ書いてから切り替える（読者が部分的な表を見ない）。
ProbeModule gModuleSets[2][kMaxModules];
int gModuleCounts[2] = { 0, 0 };
volatile LONG gActiveModuleSet = 0;
SRWLOCK gModuleLock = SRWLOCK_INIT;
volatile LONG gModuleMapBuilt = 0;
volatile LONG gModuleMapRebuilds = 0;

void BuildModuleMap()
{
	HMODULE modules[kMaxModules] = {};
	DWORD needed = 0;
	if( !::EnumProcessModules( ::GetCurrentProcess(), modules, sizeof( modules ), &needed ) )
		return;

	::AcquireSRWLockExclusive( &gModuleLock );
	const int target = 1 - static_cast<int>( ::InterlockedCompareExchange( &gActiveModuleSet, 0, 0 ) );
	ProbeModule* table = gModuleSets[target];
	int count = 0;
	for( int index = 0; index < kMaxModules && modules[index]; ++index )
	{
		MODULEINFO info = {};
		if( !::GetModuleInformation( ::GetCurrentProcess(), modules[index], &info, sizeof( info ) ) )
			continue;
		char baseName[MAX_PATH] = {};
		if( !::GetModuleBaseNameA( ::GetCurrentProcess(), modules[index], baseName,
			_countof( baseName ) ) ) continue;
		if( count >= kMaxModules ) break;
		// Insertion sort by descending base address.
		int insert = 0;
		while( insert < count && table[insert].base > info.lpBaseOfDll ) ++insert;
		for( int shift = count; shift > insert; --shift ) table[shift] = table[shift - 1];
		++count;
		table[insert].base = info.lpBaseOfDll;
		table[insert].size = info.SizeOfImage;
		strncpy_s( table[insert].name, _countof( table[insert].name ), baseName, _TRUNCATE );
	}
	gModuleCounts[target] = count;
	::InterlockedExchange( &gActiveModuleSet, target );
	::ReleaseSRWLockExclusive( &gModuleLock );
	::InterlockedExchange( &gModuleMapBuilt, 1 );
}

// Returns the module name for an address, or "?" when no loaded module contains
// it.  `base` receives the module base so the caller can print base+offset.
const char* ModuleNameForAddress( void* address, uintptr_t* base, char* nameBuffer,
	size_t nameBufferSize )
{
	if( base ) *base = 0;
	if( nameBuffer && nameBufferSize ) nameBuffer[0] = 0;
	if( !address ) return "?";
	for( int attempt = 0; attempt < 2; ++attempt )
	{
		if( ::InterlockedCompareExchange( &gModuleMapBuilt, 0, 0 ) == 0 ) BuildModuleMap();
		const uintptr_t target = reinterpret_cast<uintptr_t>( address );
		::AcquireSRWLockShared( &gModuleLock );
		const int active = static_cast<int>( ::InterlockedCompareExchange( &gActiveModuleSet, 0, 0 ) );
		const ProbeModule* table = gModuleSets[active];
		const int count = gModuleCounts[active];
		for( int index = 0; index < count; ++index )
		{
			const uintptr_t start = reinterpret_cast<uintptr_t>( table[index].base );
			if( target >= start && target < start + table[index].size )
			{
				if( base ) *base = start;
				strncpy_s( nameBuffer, nameBufferSize, table[index].name, _TRUNCATE );
				::ReleaseSRWLockShared( &gModuleLock );
				return nameBuffer;
			}
		}
		::ReleaseSRWLockShared( &gModuleLock );
		// 未解決: 後から読み込まれたプラグインのために数回だけ作り直す。
		if( attempt != 0 ) break;
		if( ::InterlockedIncrement( &gModuleMapRebuilds ) > 4 ) break;
		BuildModuleMap();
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
		char nameBuffer[MAX_PATH] = {};
		const char* module = ModuleNameForAddress( site.frames[0], &base, nameBuffer, _countof( nameBuffer ) );
		fprintf( log, "allocprobe_site samples=%ld sampled_bytes=%lld caller=%s+0x%llx",
			(long)site.count, (long long)site.bytes, module,
			(unsigned long long)( reinterpret_cast<uintptr_t>( site.frames[0] ) - base ) );
		for( int frame = 1; frame < kSiteFrames; ++frame )
		{
			if( !site.frames[frame] ) continue;
			char frameBuffer[MAX_PATH] = {};
			fprintf( log, " <-%s", ModuleNameForAddress( site.frames[frame], nullptr,
				frameBuffer, _countof( frameBuffer ) ) );
		}
		fprintf( log, "\n" );
	}
}

void WritePeriodicSummary()
{
	if( InsideProbeLog() ) return;
	SetInsideProbeLog( true );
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
			// 呼び出し元の一覧は最初の数回のスナップショットにだけ載せる（有界）。
			if( ::InterlockedCompareExchange( &gSummaryCount, 0, 0 ) <= 8 ) WriteCallSites( log );
			fclose( log );
		}
	}
	SetInsideProbeLog( false );
}

struct LastFailure
{
	LONG api;
	LONG error;
	LONGLONG size;
	LONGLONG type;
	LONGLONG tick;
	BOOL valid;
};

LastFailure gLastFailure = {};
SRWLOCK gLastFailureLock = SRWLOCK_INIT;

// 1件分をまとめて公開する（読者が別スレッドの更新と混ざった値を見ないように）。
void StoreLastFailure( ProbeApi api, unsigned long long size, DWORD lastError, DWORD allocationType )
{
	::AcquireSRWLockExclusive( &gLastFailureLock );
	gLastFailure.api = static_cast<LONG>( api );
	gLastFailure.error = static_cast<LONG>( lastError );
	gLastFailure.size = static_cast<LONGLONG>( size );
	gLastFailure.type = static_cast<LONGLONG>( allocationType );
	gLastFailure.tick = static_cast<LONGLONG>( ::GetTickCount64() );
	gLastFailure.valid = TRUE;
	::ReleaseSRWLockExclusive( &gLastFailureLock );
}

BOOL LoadLastFailure( LastFailure& out )
{
	BOOL valid = FALSE;
	::AcquireSRWLockShared( &gLastFailureLock );
	out = gLastFailure;
	valid = gLastFailure.valid;
	::ReleaseSRWLockShared( &gLastFailureLock );
	return valid;
}

void WriteLastFailure( FILE* log )
{
	if( !log ) return;
	LastFailure last = {};
	if( !LoadLastFailure( last ) ) return;
	if( last.api < 0 || last.api >= kApiCount ) return;
	fprintf( log, "allocprobe_last_failure api=%s size=%lld last_error=%ld type=0x%llx t_ms=%lld\n",
		kApiNames[last.api], (long long)last.size, (long)last.error,
		(long long)last.type, (long long)last.tick );
}

void RecordFailure( ProbeApi api, unsigned long long size, DWORD lastError,
	DWORD allocationType )
{
	int bin = AllocSizeBin( size );
	_InterlockedIncrement( &gBinFails[api][bin] );
	StoreLastFailure( api, size, lastError, allocationType );
	// Bound the failure records: a run that fails on every request must not turn
	// into an unbounded log writer.
	LONG slot = _InterlockedIncrement( &gFailureRecords );
	if( slot > kMaxFailureRecords || InsideProbeLog() ) return;
	SetInsideProbeLog( true );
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
	SetInsideProbeLog( false );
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
	// 呼び出し元の last-error を診断処理で変えないよう、直後に取得して最後に戻す。
	const DWORD lastError = ::GetLastError();
	if( !InsideProbeLog() )
	{
		__try
		{
			if( size ) RecordAlloc( ProbeVirtualAlloc, size, allocationType, address == nullptr );
			if( !result && size )
				RecordFailure( ProbeVirtualAlloc, size, lastError, allocationType );
		}
		__except( EXCEPTION_EXECUTE_HANDLER )
		{
			_InterlockedIncrement( &gProbeExceptions );
		}
	}
	::SetLastError( lastError );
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
	const DWORD lastError = ::GetLastError();
	if( !InsideProbeLog() )
	{
		__try
		{
			_InterlockedIncrement( &gApiCalls[ProbeVirtualFree] );
			if( !result && address )
				RecordFailure( ProbeVirtualFree, size, lastError, freeType );
		}
		__except( EXCEPTION_EXECUTE_HANDLER )
		{
			_InterlockedIncrement( &gProbeExceptions );
		}
	}
	::SetLastError( lastError );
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
// RtlFreeHeap returns BOOLEAN, but the patched entry point is also called as the
// Win32 HeapFree (BOOL).  Return a cleared 32bit value so a caller testing the
// full register sees a consistent result.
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

// Patching strategy (explicit decision):
//   The trampoline is built and published first, then the 5-byte jump is written
//   while this thread is in DLL initialization, before Leeyes reaches its entry
//   point.  Suspending the other threads to guarantee no thread is mid-prologue
//   was tried and rejected: a thread suspended with EIP inside the patched bytes
//   resumes into a partially written instruction and dies.  This is the same
//   technique (and the same residual risk) the rest of this DLL already uses for
//   its NCodeHook hooks, and the heap probe is a Debug-only diagnostic.
//   A partial install is rolled back, so the hook is either fully in place or not
//   installed at all.

// Builds "original prologue + jmp back" in `slot` and publishes it through
// `originalOut` *without* patching anything yet, so the pass-through is usable
// before the patch exists.
bool PrepareHeapTrampoline( BYTE* slot, void* target, void** originalOut,
	BYTE* savedPrologue, int savedCapacity, int* patchSize )
{
	const int offset = ComputePatchOffset( target, 5 );
	if( offset < 0 || offset > savedCapacity ) return false;
	memcpy( savedPrologue, target, static_cast<size_t>( offset ) );
	memcpy( slot, target, static_cast<size_t>( offset ) );
	BYTE* jumpBack = slot + offset;
	jumpBack[0] = 0xE9;
	*reinterpret_cast<int*>( jumpBack + 1 ) = static_cast<int>(
		reinterpret_cast<BYTE*>( target ) + offset - ( jumpBack + 5 ) );
	::FlushInstructionCache( ::GetCurrentProcess(), slot, static_cast<SIZE_T>( offset + 5 ) );
	*originalOut = slot;
	*patchSize = offset;
	return true;
}

bool PatchFunction( void* target, void* hook )
{
	DWORD oldProtect = 0;
	if( !::VirtualProtect( target, 8, PAGE_EXECUTE_READWRITE, &oldProtect ) ) return false;
	BYTE patch[5] = { 0xE9, 0, 0, 0, 0 };
	*reinterpret_cast<int*>( patch + 1 ) = static_cast<int>(
		reinterpret_cast<BYTE*>( hook ) - ( reinterpret_cast<BYTE*>( target ) + 5 ) );
	memcpy( target, patch, sizeof( patch ) );
	DWORD ignored = 0;
	const BOOL restored = ::VirtualProtect( target, 8, oldProtect, &ignored );
	::FlushInstructionCache( ::GetCurrentProcess(), target, sizeof( patch ) );
	return restored != FALSE;
}

void RestoreFunction( void* target, const BYTE* savedPrologue, int size )
{
	DWORD oldProtect = 0;
	if( !::VirtualProtect( target, 8, PAGE_EXECUTE_READWRITE, &oldProtect ) ) return;
	memcpy( target, savedPrologue, static_cast<size_t>( size ) );
	DWORD ignored = 0;
	::VirtualProtect( target, 8, oldProtect, &ignored );
	::FlushInstructionCache( ::GetCurrentProcess(), target, static_cast<SIZE_T>( size ) );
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
	const DWORD lastError = ::GetLastError();
	if( !InsideProbeLog() )
	{
		__try
		{
			if( size ) RecordAlloc( ProbeHeapAlloc, size );
			if( !result && size )
				RecordFailure( ProbeHeapAlloc, size, lastError, flags );
		}
		__except( EXCEPTION_EXECUTE_HANDLER )
		{
			_InterlockedIncrement( &gProbeExceptions );
		}
	}
	::SetLastError( lastError );
	return result;
}

ULONG NTAPI RtlFreeHeapHook( PVOID heap, ULONG flags, PVOID memory )
{
	RtlFreeHeapFn original = gOriginalRtlFreeHeap;
	if( !original ) { ::SetLastError( ERROR_INVALID_PARAMETER ); return 0; }
	// RtlFreeHeap は BOOLEAN (AL) を返す。呼び出し元は HeapFree (BOOL) として
	// EAX 全体を見るため、0/1 に正規化して返す。
	const ULONG result = ( original( heap, flags, memory ) != FALSE ) ? 1u : 0u;
	const DWORD lastError = ::GetLastError();
	if( !InsideProbeLog() )
	{
		__try
		{
			_InterlockedIncrement( &gApiCalls[ProbeHeapFree] );
			if( !result && memory )
				RecordFailure( ProbeHeapFree, 0, lastError, flags );
		}
		__except( EXCEPTION_EXECUTE_HANDLER )
		{
			_InterlockedIncrement( &gProbeExceptions );
		}
	}
	::SetLastError( lastError );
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

	// 1) 先に両方のトランポリンを作る（この時点ではまだ何もパッチしない）。
	BYTE savedAllocate[32] = {};
	BYTE savedFree[32] = {};
	int allocateSize = 0;
	int freeSize = 0;
	if( !PrepareHeapTrampoline( gHeapTrampolinePage, allocateTarget,
		reinterpret_cast<void**>( &gOriginalRtlAllocateHeap ),
		savedAllocate, sizeof( savedAllocate ), &allocateSize ) ) return false;
	if( !PrepareHeapTrampoline( gHeapTrampolinePage + 64, freeTarget,
		reinterpret_cast<void**>( &gOriginalRtlFreeHeap ),
		savedFree, sizeof( savedFree ), &freeSize ) ) return false;

	// 2) 両方をパッチする。片方でも失敗したら、先に当てた方を元へ戻す。
	const bool patchedAllocate = PatchFunction( allocateTarget,
		reinterpret_cast<void*>( &RtlAllocateHeapHook ) );
	const bool patchedFree = patchedAllocate && PatchFunction( freeTarget,
		reinterpret_cast<void*>( &RtlFreeHeapHook ) );
	if( !patchedFree )
	{
		// 片方でも失敗したら、先に当てた方を元へ戻す。
		if( patchedAllocate ) RestoreFunction( allocateTarget, savedAllocate, allocateSize );
		gOriginalRtlAllocateHeap = nullptr;
		gOriginalRtlFreeHeap = nullptr;
		return false;
	}
	::InterlockedExchange64( &gNextHeapSummaryBytes, 512ll * 1024ll * 1024ll );
	::InterlockedExchange( &gHeapHookInstalled, 1 );
	return true;
}

void* ResolveExport( const char* dll, const char* name )
{
	HMODULE module = ::GetModuleHandleA( dll );
	if( !module ) return nullptr;
	return reinterpret_cast<void*>( ::GetProcAddress( module, name ) );
}

// Installs one hook.  `bootstrapOut` receives an entry that is NOT the patched
// one, so a call arriving while the hook table is being updated cannot re-enter
// the hook.  When both exports resolve to the same address there is no such
// entry, so the hook is not installed at all.
void* InstallOneHook( const char* name, void* hook, void** bootstrapOut )
{
	if( bootstrapOut ) *bootstrapOut = nullptr;
	void* kernel32Target = ResolveExport( "kernel32.dll", name );
	void* kernelbaseTarget = ResolveExport( "kernelbase.dll", name );
	void* target = kernel32Target ? kernel32Target : kernelbaseTarget;
	if( !target ) return nullptr;
	void* other = ( target == kernel32Target ) ? kernelbaseTarget : kernel32Target;
	if( other == target ) other = nullptr;
	if( bootstrapOut ) *bootstrapOut = other;
	return LeeyesInternalCreateHook( target, hook );
}

} // namespace

bool InstallAllocProbe()
{
#if UNICODEHACK_ALLOC_PROBE
	if( ::InterlockedCompareExchange( &gInstalled, 1, 0 ) != 0 ) return true;
	if( gProbeLogTls == TLS_OUT_OF_INDEXES ) gProbeLogTls = ::TlsAlloc();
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
	// The pre-set entry must be the *other* export (never the patched address).
	void* allocBootstrap = nullptr;
	void* freeBootstrap = nullptr;
	void* allocTrampoline = InstallOneHook( "VirtualAlloc",
		reinterpret_cast<void*>( &VirtualAllocHook ), &allocBootstrap );
	void* freeTrampoline = InstallOneHook( "VirtualFree",
		reinterpret_cast<void*>( &VirtualFreeHook ), &freeBootstrap );
	if( !allocTrampoline || !freeTrampoline || !allocBootstrap || !freeBootstrap )
	{
		// 片方だけ残ると「失敗したのに計測している」状態になるため、両方外す。
		if( allocTrampoline )
			LeeyesInternalRemoveHook( reinterpret_cast<void*>( &VirtualAllocHook ) );
		if( freeTrampoline )
			LeeyesInternalRemoveHook( reinterpret_cast<void*>( &VirtualFreeHook ) );
		gOriginalVirtualAlloc = nullptr;
		gOriginalVirtualFree = nullptr;
		::InterlockedExchange( &gInstalled, 0 );
		StartupDiagnosticLog( "alloc_probe_failed",
			"hook_install_failed or no unpatched passthrough entry (rolled back)" );
		return false;
	}
	gBootstrapVirtualAlloc = reinterpret_cast<VirtualAllocFn>( allocBootstrap );
	gBootstrapVirtualFree = reinterpret_cast<VirtualFreeFn>( freeBootstrap );
	gOriginalVirtualAlloc = reinterpret_cast<VirtualAllocFn>( allocTrampoline );
	gOriginalVirtualFree = reinterpret_cast<VirtualFreeFn>( freeTrampoline );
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
	if( InsideProbeLog() ) return;
	SetInsideProbeLog( true );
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
		WriteLastFailure( log );
		fclose( log );
	}
	SetInsideProbeLog( false );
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
	WriteLastFailure( log );
#else
	(void)log;
#endif
}

} // namespace LeeyesInternal
