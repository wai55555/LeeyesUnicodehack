// 無効化（2026-12-01）。設計・実測結果と無効化の理由は va_arena.h の先頭コメントを参照。
// ファイルは削除せず記録として残す。コンパイル対象からも外してある（inject_dll.vcxproj）。
#if 0
// Phase 1 PoC: contiguous VA arena for large allocations.
//
// Why: the large-list failure is "VA used 2.1 GB, largest free block 360 KB".
// Total space is left but no single 360 KB run remains.  Reserving one large
// contiguous range before the process fragments, then serving the thumbnail-sized
// requests from it, removes the fragmentation condition.  It does not remove the
// total 2 GB (or 4 GB with LAA) ceiling.
//
// Safety rules kept by this implementation:
//   * only VirtualAlloc(NULL, size, MEM_COMMIT[|MEM_RESERVE], prot) inside the
//     configured size range is redirected; everything else is passed through
//   * no allocation, logging or CRT use on the redirect path; the hot path only
//     touches atomics, an SRW lock and the original API
//   * zero-initialisation is preserved by MEM_DECOMMIT on free and MEM_COMMIT on
//     handout (no memset)
//   * an arena block is a real reserved + committed range, so VirtualQuery and
//     VirtualProtect behave normally
//   * exhaustion and commit failures fall back to the original API

#include "va_arena.h"
#include "va_stats.h"
#include "ncodehook_bridge.h"

#include <Windows.h>
#include <stdarg.h>
#include <intrin.h>
#include <stdio.h>
#include <string.h>

extern HMODULE gInjectedModule;
extern "C" void StartupDiagnosticLog( const char* stage, const char* detail );

namespace LeeyesInternal
{
namespace
{

const unsigned long long kUnit = 64ull * 1024ull;
const unsigned kMaxUnits = 32768;              // 2 GB addressable arena ceiling
const int kMaxClasses = 12;
const unsigned kInvalidUnit = 0xFFFFFFFFu;

const unsigned long long kDefaultMinBytes = 256ull * 1024ull;
const unsigned long long kDefaultMaxBytes = 8192ull * 1024ull;
const unsigned long long kMinReserveBytes = 256ull * 1024ull * 1024ull;
const unsigned long long kMaxAutoReserveBytes = 1024ull * 1024ull * 1024ull;

BYTE* gBase = nullptr;
unsigned gTotalUnits = 0;
unsigned gBump = 0;
unsigned char* gUnitClass = nullptr;            // 1-based class id at block starts
unsigned* gFreeNext = nullptr;
unsigned gFreeHead[kMaxClasses];
unsigned gClassUnitCount = 0;
unsigned gClassUnits[kMaxClasses];
unsigned gUsedUnits = 0;
unsigned gPeakUnits = 0;
unsigned gMinBytes = 0;
unsigned gMaxBytes = 0;
unsigned gReserveBytes = 0;

volatile LONG gInstalled = 0;
volatile LONG gAllocCount = 0;
volatile LONG gFreeCount = 0;
volatile LONG gFallbackCount = 0;
volatile LONG gExhaustedCount = 0;
volatile LONG gOutsideFreeCount = 0;
volatile LONG gCommitFailureCount = 0;
volatile LONG gExceptionCount = 0;
volatile LONG gPeakLogCount = 0;
volatile LONGLONG gCommittedFloor = 0;

SRWLOCK gLock = SRWLOCK_INIT;

typedef LPVOID ( WINAPI* VirtualAllocFn )( LPVOID, SIZE_T, DWORD, DWORD );
typedef BOOL ( WINAPI* VirtualFreeFn )( LPVOID, SIZE_T, DWORD );

VirtualAllocFn gOriginalVirtualAlloc = nullptr;
VirtualFreeFn gOriginalVirtualFree = nullptr;

// Unpatched exports used while the hooks are being installed (and as a last
// resort if an original pointer is unavailable).  They are resolved before any
// patching, so the install window cannot recurse into a patched entry point.
VirtualAllocFn gBootstrapVirtualAlloc = nullptr;
VirtualFreeFn gBootstrapVirtualFree = nullptr;

int ReadArenaSetting( const char* name, int defaultValue )
{
	if( !gInjectedModule ) return defaultValue;
	char path[MAX_PATH * 2] = {};
	if( !::GetModuleFileNameA( gInjectedModule, path, _countof( path ) ) ) return defaultValue;
	char* dot = strrchr( path, '.' );
	if( !dot ) return defaultValue;
	strcpy_s( dot, _countof( path ) - static_cast<size_t>( dot - path ), ".ini" );
	return ::GetPrivateProfileIntA( "InternalHook", name, defaultValue, path );
}

bool ArenaLogPath( char* path, size_t capacity )
{
	if( !path || capacity == 0 || !gInjectedModule ) return false;
	if( !::GetModuleFileNameA( gInjectedModule, path, static_cast<DWORD>( capacity ) ) ) return false;
	char* dot = strrchr( path, '.' );
	if( !dot ) return false;
	return strcpy_s( dot, capacity - static_cast<size_t>( dot - path ), "_va_arena.txt" ) == 0;
}

unsigned CeilDiv( unsigned long long value, unsigned long long divisor )
{
	return static_cast<unsigned>( ( value + divisor - 1 ) / divisor );
}

unsigned NextPowerOfTwo( unsigned value )
{
	unsigned result = 1;
	while( result < value && result < 0x40000000u ) result <<= 1;
	return result;
}

void WriteArenaLocked( FILE* log )
{
	if( !log ) return;
	fprintf( log, "va_arena reserved_bytes=%u reserve_mb=%u min_kb=%u max_kb=%u"
		" used_bytes=%llu peak_bytes=%llu alloc=%ld free=%ld fallback=%ld"
		" exhausted=%ld commit_fail=%ld outside_free=%ld exceptions=%ld\n",
		gReserveBytes, gReserveBytes / ( 1024u * 1024u ), gMinBytes / 1024u,
		gMaxBytes / 1024u, (unsigned long long)gUsedUnits * kUnit,
		(unsigned long long)gPeakUnits * kUnit, (long)gAllocCount, (long)gFreeCount,
		(long)gFallbackCount, (long)gExhaustedCount, (long)gCommitFailureCount,
		(long)gOutsideFreeCount, (long)gExceptionCount );
}

void AppendArenaLine( const char* tag )
{
	if( ::InterlockedCompareExchange( &gInstalled, 0, 0 ) == 0 ) return;
	char path[MAX_PATH * 2] = {};
	if( !ArenaLogPath( path, _countof( path ) ) ) return;
	FILE* log = nullptr;
	if( fopen_s( &log, path, "a" ) != 0 || !log ) return;
	fprintf( log, "va_arena_event tag=%s t_ms=%llu ", tag ? tag : "?",
		(unsigned long long)::GetTickCount64() );
	WriteArenaLocked( log );
	fclose( log );
}

int ClassForUnits( unsigned units )
{
	for( unsigned index = 0; index < gClassUnitCount; ++index )
		if( gClassUnits[index] == units ) return static_cast<int>( index );
	return -1;
}

bool IsArenaBlockStart( void* address, unsigned* unit, unsigned* classIndex )
{
	if( gInstalled == 0 || !gBase || !address ) return false;
	if( reinterpret_cast<BYTE*>( address ) < gBase ) return false;
	uintptr_t offset = reinterpret_cast<BYTE*>( address ) - gBase;
	if( offset >= static_cast<uintptr_t>( gTotalUnits ) * kUnit ) return false;
	if( ( offset % kUnit ) != 0 ) return false;
	unsigned index = static_cast<unsigned>( offset / kUnit );
	unsigned cls = gUnitClass[index];
	if( cls == 0 || cls > gClassUnitCount ) return false;
	if( unit ) *unit = index;
	if( classIndex ) *classIndex = cls - 1;
	return true;
}

LPVOID ArenaAllocate( SIZE_T size, DWORD protect )
{
	unsigned units = CeilDiv( size, kUnit );
	unsigned blockUnits = NextPowerOfTwo( units );
	int classIndex = ClassForUnits( blockUnits );
	if( classIndex < 0 )
	{
		_InterlockedIncrement( &gFallbackCount );
		return nullptr;
	}

	unsigned blockUnit = kInvalidUnit;
	::AcquireSRWLockExclusive( &gLock );
	if( gFreeHead[classIndex] != kInvalidUnit )
	{
		blockUnit = gFreeHead[classIndex];
		gFreeHead[classIndex] = gFreeNext[blockUnit];
	}
	else if( gBump + blockUnits <= gTotalUnits )
	{
		blockUnit = gBump;
		gBump += blockUnits;
	}
	if( blockUnit != kInvalidUnit )
	{
		gUnitClass[blockUnit] = static_cast<unsigned char>( classIndex + 1 );
		gUsedUnits += blockUnits;
		if( gUsedUnits > gPeakUnits ) gPeakUnits = gUsedUnits;
	}
	unsigned usedUnits = gUsedUnits;
	unsigned peakUnits = gPeakUnits;
	::ReleaseSRWLockExclusive( &gLock );

	if( blockUnit == kInvalidUnit )
	{
		_InterlockedIncrement( &gExhaustedCount );
		_InterlockedIncrement( &gFallbackCount );
		return nullptr;
	}

	void* target = gBase + static_cast<uintptr_t>( blockUnit ) * kUnit;
	VirtualAllocFn commit = gOriginalVirtualAlloc ? gOriginalVirtualAlloc : gBootstrapVirtualAlloc;
	LPVOID committed = commit ? commit( target, blockUnits * kUnit, MEM_COMMIT, protect ) : nullptr;
	if( !committed )
	{
		DWORD error = ::GetLastError();
		::AcquireSRWLockExclusive( &gLock );
		gUnitClass[blockUnit] = 0;
		gFreeNext[blockUnit] = gFreeHead[classIndex];
		gFreeHead[classIndex] = blockUnit;
		gUsedUnits -= blockUnits;
		::ReleaseSRWLockExclusive( &gLock );
		_InterlockedIncrement( &gCommitFailureCount );
		_InterlockedIncrement( &gFallbackCount );
		::SetLastError( error );
		return nullptr;
	}

	_InterlockedIncrement( &gAllocCount );
	// Record the growth of the arena sparsely: one line per 32 MB of new peak.
	unsigned long long peakBytes = static_cast<unsigned long long>( peakUnits ) * kUnit;
	unsigned long long previous = static_cast<unsigned long long>(
		::InterlockedCompareExchange64( &gCommittedFloor, 0, 0 ) );
	if( peakBytes >= previous + 32ull * 1024ull * 1024ull
		&& ::InterlockedCompareExchange64( &gCommittedFloor,
			static_cast<LONGLONG>( peakBytes ), static_cast<LONGLONG>( previous ) )
			== static_cast<LONGLONG>( previous ) )
	{
		if( ::InterlockedIncrement( &gPeakLogCount ) <= 256 ) AppendArenaLine( "peak" );
	}
	(void)usedUnits;
	return committed;
}

bool ArenaFree( void* address )
{
	unsigned unit = 0;
	unsigned classIndex = 0;
	if( !IsArenaBlockStart( address, &unit, &classIndex ) ) return false;
	unsigned blockUnits = gClassUnits[classIndex];
	// Decommit before publishing the block to the free list, so a concurrent
	// allocation cannot be handed a block that is decommitted afterwards (which
	// would erase the new owner's zeroed pages).
	BOOL decommitted = gOriginalVirtualFree
		? gOriginalVirtualFree( address, blockUnits * kUnit, MEM_DECOMMIT )
		: ( gBootstrapVirtualFree
			? gBootstrapVirtualFree( address, blockUnits * kUnit, MEM_DECOMMIT ) : FALSE );
	if( !decommitted )
	{
		_InterlockedIncrement( &gExceptionCount );
		return false;
	}
	::AcquireSRWLockExclusive( &gLock );
	gUnitClass[unit] = 0;
	gFreeNext[unit] = gFreeHead[classIndex];
	gFreeHead[classIndex] = unit;
	gUsedUnits -= blockUnits;
	::ReleaseSRWLockExclusive( &gLock );
	_InterlockedIncrement( &gFreeCount );
	return true;
}

bool IsArenaCandidate( LPVOID address, SIZE_T size, DWORD allocationType )
{
	if( gInstalled == 0 ) return false;
	if( address != nullptr || size == 0 ) return false;
	if( size < gMinBytes || size > gMaxBytes ) return false;
	if( ( allocationType & MEM_COMMIT ) == 0 ) return false;
	const DWORD excluded = MEM_RESET | MEM_RESET_UNDO | MEM_PHYSICAL
		| MEM_LARGE_PAGES | MEM_TOP_DOWN;
	if( ( allocationType & excluded ) != 0 ) return false;
	return true;
}

LPVOID WINAPI VirtualAllocHook( LPVOID address, SIZE_T size, DWORD allocationType, DWORD protect )
{
	VirtualAllocFn original = gOriginalVirtualAlloc ? gOriginalVirtualAlloc : gBootstrapVirtualAlloc;
	if( !original )
	{
		::SetLastError( ERROR_NOT_ENOUGH_MEMORY );
		return nullptr;
	}
	if( !IsArenaCandidate( address, size, allocationType ) )
		return original( address, size, allocationType, protect );
	LPVOID result = nullptr;
	__try
	{
		result = ArenaAllocate( size, protect );
	}
	__except( EXCEPTION_EXECUTE_HANDLER )
	{
		_InterlockedIncrement( &gExceptionCount );
		result = nullptr;
	}
	if( result ) return result;
	// Exhausted, out of class or commit failure: the caller keeps the original
	// behaviour (which will report its own success or failure).
	return original( address, size, allocationType, protect );
}

BOOL WINAPI VirtualFreeHook( LPVOID address, SIZE_T size, DWORD freeType )
{
	VirtualFreeFn original = gOriginalVirtualFree ? gOriginalVirtualFree : gBootstrapVirtualFree;
	if( !original )
	{
		::SetLastError( ERROR_INVALID_PARAMETER );
		return FALSE;
	}
	if( gInstalled != 0 && address )
	{
		__try
		{
			// MEM_DECOMMIT keeps the block assigned to the caller; only the pages
			// change state, and the range is real, so the original API is correct.
			if( ( freeType & MEM_RELEASE ) != 0 && size == 0 )
			{
				if( ArenaFree( address ) ) return TRUE;
			}
			else if( IsArenaBlockStart( address, nullptr, nullptr ) )
			{
				if( ( freeType & MEM_DECOMMIT ) != 0 )
					return original( address, size, freeType );
			}
			else if( reinterpret_cast<BYTE*>( address ) >= gBase
				&& reinterpret_cast<BYTE*>( address ) < gBase + static_cast<uintptr_t>( gTotalUnits ) * kUnit )
			{
				_InterlockedIncrement( &gOutsideFreeCount );
			}
		}
		__except( EXCEPTION_EXECUTE_HANDLER )
		{
			_InterlockedIncrement( &gExceptionCount );
		}
	}
	return original( address, size, freeType );
}

void* ResolveExport( const char* dll, const char* name )
{
	HMODULE module = ::GetModuleHandleA( dll );
	if( !module ) return nullptr;
	return reinterpret_cast<void*>( ::GetProcAddress( module, name ) );
}

void* HookExport( const char* dll, const char* name, void* hook )
{
	void* target = ResolveExport( dll, name );
	if( !target ) return nullptr;
	return LeeyesInternalCreateHook( target, hook );
}

unsigned long long AutoReserveBytes()
{
	VaSnapshot snapshot = {};
	QueryVaSnapshot( snapshot );
	unsigned long long target = snapshot.freeTotal * 40ull / 100ull;
	if( target > kMaxAutoReserveBytes ) target = kMaxAutoReserveBytes;
	if( target < kMinReserveBytes && snapshot.freeTotal / 2 > kMinReserveBytes )
		target = kMinReserveBytes;
	target &= ~( kUnit - 1 );
	return target;
}

void WriteStartupDetail( const char* stage, const char* format, ... )
{
	char detail[256] = {};
	va_list arguments;
	va_start( arguments, format );
	_vsnprintf_s( detail, _countof( detail ), _TRUNCATE, format, arguments );
	va_end( arguments );
	StartupDiagnosticLog( stage, detail );
}

} // namespace
bool InstallVaArena()
{
	if( ::InterlockedCompareExchange( &gInstalled, 1, 0 ) != 0 ) return true;
	::InterlockedExchange( &gInstalled, 0 );

	if( ReadArenaSetting( "VaArena", 0 ) == 0 )
	{
		StartupDiagnosticLog( "va_arena_disabled", "VaArena=0" );
		return false;
	}

	int minKb = ReadArenaSetting( "VaArenaMinKB", 256 );
	int maxKb = ReadArenaSetting( "VaArenaMaxKB", 8192 );
	if( minKb < 64 ) minKb = 64;
	if( maxKb <= minKb ) maxKb = minKb * 2;
	gMinBytes = static_cast<unsigned>( minKb ) * 1024u;
	gMaxBytes = static_cast<unsigned>( maxKb ) * 1024u;

	int reserveMb = ReadArenaSetting( "VaArenaReserveMB", 0 );
	unsigned long long reserveBytes = reserveMb > 0
		? static_cast<unsigned long long>( reserveMb ) * 1024ull * 1024ull
		: AutoReserveBytes();
	if( reserveBytes < kMinReserveBytes ) reserveBytes = kMinReserveBytes;
	reserveBytes &= ~( kUnit - 1 );
	if( reserveBytes / kUnit > kMaxUnits ) reserveBytes = kMaxUnits * kUnit;

	// Bookkeeping first: it must not be served from the arena itself.
	gUnitClass = static_cast<unsigned char*>( ::VirtualAlloc( nullptr,
		static_cast<SIZE_T>( kMaxUnits ) * sizeof( unsigned char ),
		MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE ) );
	gFreeNext = static_cast<unsigned*>( ::VirtualAlloc( nullptr,
		static_cast<SIZE_T>( kMaxUnits ) * sizeof( unsigned ),
		MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE ) );
	if( !gUnitClass || !gFreeNext )
	{
		if( gUnitClass ) ::VirtualFree( gUnitClass, 0, MEM_RELEASE );
		if( gFreeNext ) ::VirtualFree( gFreeNext, 0, MEM_RELEASE );
		gUnitClass = nullptr;
		gFreeNext = nullptr;
		WriteStartupDetail( "va_arena_failed", "bookkeeping_alloc_failed err=%lu",
			(unsigned long)::GetLastError() );
		return false;
	}
	memset( gUnitClass, 0, static_cast<size_t>( kMaxUnits ) );

	for( ;; )
	{
		gBase = static_cast<BYTE*>( ::VirtualAlloc( nullptr, static_cast<SIZE_T>( reserveBytes ),
			MEM_RESERVE, PAGE_NOACCESS ) );
		if( gBase ) break;
		if( reserveBytes <= kMinReserveBytes ) break;
		reserveBytes /= 2;
		reserveBytes &= ~( kUnit - 1 );
	}
	if( !gBase )
	{
		::VirtualFree( gUnitClass, 0, MEM_RELEASE );
		::VirtualFree( gFreeNext, 0, MEM_RELEASE );
		gUnitClass = nullptr;
		gFreeNext = nullptr;
		WriteStartupDetail( "va_arena_failed", "reserve_failed mb=%llu err=%lu",
			(unsigned long long)( reserveBytes / ( 1024ull * 1024ull ) ),
			(unsigned long)::GetLastError() );
		return false;
	}
	gTotalUnits = static_cast<unsigned>( reserveBytes / kUnit );
	gReserveBytes = static_cast<unsigned>( reserveBytes );
	gBump = 0;
	gUsedUnits = 0;
	gPeakUnits = 0;

	unsigned minUnits = NextPowerOfTwo( CeilDiv( gMinBytes, kUnit ) );
	unsigned maxUnits = 0;
	{
		unsigned candidate = minUnits;
		while( candidate <= gMaxBytes / kUnit && gClassUnitCount < kMaxClasses )
		{
			maxUnits = candidate;
			candidate <<= 1;
		}
	}
	if( maxUnits == 0 )
	{
		::VirtualFree( gBase, 0, MEM_RELEASE );
		gBase = nullptr;
		::VirtualFree( gUnitClass, 0, MEM_RELEASE );
		::VirtualFree( gFreeNext, 0, MEM_RELEASE );
		gUnitClass = nullptr;
		gFreeNext = nullptr;
		WriteStartupDetail( "va_arena_failed", "no_size_class min_kb=%d max_kb=%d", minKb, maxKb );
		return false;
	}
	gClassUnitCount = 0;
	for( unsigned candidate = minUnits; candidate <= maxUnits; candidate <<= 1 )
	{
		gClassUnits[gClassUnitCount] = candidate;
		gClassUnitCount++;
	}
	for( unsigned index = 0; index < gClassUnitCount; ++index ) gFreeHead[index] = kInvalidUnit;

	gBootstrapVirtualAlloc = reinterpret_cast<VirtualAllocFn>(
		ResolveExport( "kernelbase.dll", "VirtualAlloc" ) );
	if( !gBootstrapVirtualAlloc ) gBootstrapVirtualAlloc = reinterpret_cast<VirtualAllocFn>(
		ResolveExport( "kernel32.dll", "VirtualAlloc" ) );
	gBootstrapVirtualFree = reinterpret_cast<VirtualFreeFn>(
		ResolveExport( "kernelbase.dll", "VirtualFree" ) );
	if( !gBootstrapVirtualFree ) gBootstrapVirtualFree = reinterpret_cast<VirtualFreeFn>(
		ResolveExport( "kernel32.dll", "VirtualFree" ) );
	if( !gBootstrapVirtualAlloc || !gBootstrapVirtualFree )
	{
		::VirtualFree( gBase, 0, MEM_RELEASE );
		gBase = nullptr;
		::VirtualFree( gUnitClass, 0, MEM_RELEASE );
		::VirtualFree( gFreeNext, 0, MEM_RELEASE );
		gUnitClass = nullptr;
		gFreeNext = nullptr;
		StartupDiagnosticLog( "va_arena_failed", "bootstrap_export_missing" );
		return false;
	}
	gOriginalVirtualAlloc = gBootstrapVirtualAlloc;
	gOriginalVirtualFree = gBootstrapVirtualFree;
	{
		void* trampoline = HookExport( "kernel32.dll", "VirtualAlloc",
			reinterpret_cast<void*>( &VirtualAllocHook ) );
		if( !trampoline ) trampoline = HookExport( "kernelbase.dll", "VirtualAlloc",
			reinterpret_cast<void*>( &VirtualAllocHook ) );
		if( trampoline ) gOriginalVirtualAlloc = reinterpret_cast<VirtualAllocFn>( trampoline );
	}
	{
		void* trampoline = HookExport( "kernel32.dll", "VirtualFree",
			reinterpret_cast<void*>( &VirtualFreeHook ) );
		if( !trampoline ) trampoline = HookExport( "kernelbase.dll", "VirtualFree",
			reinterpret_cast<void*>( &VirtualFreeHook ) );
		if( trampoline ) gOriginalVirtualFree = reinterpret_cast<VirtualFreeFn>( trampoline );
	}
	if( gOriginalVirtualAlloc == gBootstrapVirtualAlloc
		|| gOriginalVirtualFree == gBootstrapVirtualFree )
	{
		::VirtualFree( gBase, 0, MEM_RELEASE );
		gBase = nullptr;
		::VirtualFree( gUnitClass, 0, MEM_RELEASE );
		::VirtualFree( gFreeNext, 0, MEM_RELEASE );
		gUnitClass = nullptr;
		gFreeNext = nullptr;
		StartupDiagnosticLog( "va_arena_failed", "hook_install_failed" );
		return false;
	}

	::InterlockedExchange( &gInstalled, 1 );
	{
		char detail[256] = {};
		sprintf_s( detail, "reserve_mb=%u base=%p min_kb=%u max_kb=%u classes=%u",
			gReserveBytes / ( 1024u * 1024u ), static_cast<void*>( gBase ),
			gMinBytes / 1024u, gMaxBytes / 1024u, gClassUnitCount );
		StartupDiagnosticLog( "va_arena_installed", detail );
	}
	AppendArenaLine( "start" );
	return true;
}

void ShutdownVaArena()
{
	if( ::InterlockedCompareExchange( &gInstalled, 0, 0 ) == 0 ) return;
	AppendArenaLine( "exit" );
}

void VaArenaAppendFailureSummary( FILE* log )
{
	if( !log || ::InterlockedCompareExchange( &gInstalled, 0, 0 ) == 0 ) return;
	WriteArenaLocked( log );
}

} // namespace LeeyesInternal

#endif  // 0
