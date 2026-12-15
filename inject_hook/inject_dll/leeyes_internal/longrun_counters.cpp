// 長時間動作ブラックボックスカウンタ（診断・Debug限定）。
// カウンタは atomic の加算だけで、ホットパスで I/O・確保・ロックを避ける。
// スナップショットは固定ファイル1件への上書きで、書き出しは呼び出し元の
// GetPicture などから間引いて行う。

#include "longrun_counters.h"

#if UNICODEHACK_LONGRUN_COUNTERS

#include <Windows.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>
#include <atomic>
#include <mutex>

#pragma comment(lib, "psapi.lib")

extern HMODULE gInjectedModule;

namespace LeeyesInternal
{
namespace LongRun
{
namespace
{
	std::atomic<unsigned long long> gWrapImage{ 0 };
	std::atomic<unsigned long long> gWrapArchive{ 0 };
	std::atomic<unsigned long long> gThunkAllocFail{ 0 };
	std::atomic<unsigned long long> gSearchContextCurrent{ 0 };
	std::atomic<unsigned long long> gSearchContextMax{ 0 };
	std::atomic<unsigned long long> gSearchContextDrop{ 0 };
	std::atomic<unsigned long long> gFindFirst{ 0 };
	std::atomic<unsigned long long> gFindNext{ 0 };
	std::atomic<unsigned long long> gFindClose{ 0 };
	std::atomic<unsigned long long> gGetPictureOk{ 0 };
	std::atomic<unsigned long long> gGetPictureFail{ 0 };
	std::atomic<unsigned long long> gGetPictureAliasOk{ 0 };
	std::atomic<unsigned long long> gGetPictureAliasFail{ 0 };
	std::atomic<unsigned long long> gCreateFileSyntheticOk{ 0 };
	std::atomic<unsigned long long> gCreateFileSyntheticFail{ 0 };
	std::atomic<unsigned long long> gZipIndexCache{ 0 };

	std::atomic<unsigned long long> gLastSnapshotTick{ 0 };
	std::atomic<bool> gLastGetPictureOk{ false };
	std::atomic<CacheGatherer> gGatherer{ nullptr };
	std::mutex gSnapshotMutex;
	const ULONGLONG kSnapshotIntervalMs = 60 * 1000;
	const char* const kSnapshotFileName = "inject_dll_longrun.txt";
	const int kSnapshotMaxBytes = 2048;

	bool ReadSetting()
	{
		if( !gInjectedModule ) return false;
		char path[MAX_PATH * 2] = {};
		if( !::GetModuleFileNameA( gInjectedModule, path, _countof( path ) ) ) return false;
		char* dot = strrchr( path, '.' );
		if( !dot ) return false;
		if( strcpy_s( dot, _countof( path ) - static_cast<size_t>( dot - path ), ".ini" ) != 0 ) return false;
		return ::GetPrivateProfileIntA( "Debug", "LongRunCounters", 1, path ) != 0;
	}

	void QueryAddressSpace( unsigned long long& maxContiguous, unsigned long long& totalFree )
	{
		maxContiguous = 0;
		totalFree = 0;
		MEMORY_BASIC_INFORMATION info = {};
		SYSTEM_INFO system = {};
		::GetSystemInfo( &system );
		BYTE* address = static_cast<BYTE*>( system.lpMinimumApplicationAddress );
		const BYTE* limit = static_cast<BYTE*>( system.lpMaximumApplicationAddress );
		int guard = 0;
		while( address < limit && guard++ < 100000 )
		{
			if( ::VirtualQuery( address, &info, sizeof( info ) ) != sizeof( info ) ) break;
			if( info.State == MEM_FREE )
			{
				totalFree += static_cast<unsigned long long>( info.RegionSize );
				if( static_cast<unsigned long long>( info.RegionSize ) > maxContiguous )
					maxContiguous = static_cast<unsigned long long>( info.RegionSize );
			}
			const BYTE* next = static_cast<const BYTE*>( info.BaseAddress ) + info.RegionSize;
			if( next <= address ) break;
			address = const_cast<BYTE*>( next );
		}
	}

	void WriteSnapshot()
	{
		if( !Enabled() ) return;
		std::lock_guard<std::mutex> lock( gSnapshotMutex );
		gLastSnapshotTick.store( ::GetTickCount64() );

		CacheCounts caches;
		CacheGatherer gatherer = gGatherer.load();
		if( gatherer ) gatherer( &caches );
		caches.zipIndex = gZipIndexCache.load();

		PROCESS_MEMORY_COUNTERS_EX memory = {};
		memory.cb = sizeof( memory );
		::GetProcessMemoryInfo( ::GetCurrentProcess(),
			reinterpret_cast<PROCESS_MEMORY_COUNTERS*>( &memory ), sizeof( memory ) );
		unsigned long long maxContiguous = 0, totalFree = 0;
		QueryAddressSpace( maxContiguous, totalFree );
		const DWORD gdi = ::GetGuiResources( ::GetCurrentProcess(), GR_GDIOBJECTS );
		const DWORD user = ::GetGuiResources( ::GetCurrentProcess(), GR_USEROBJECTS );
		DWORD handles = 0;
		::GetProcessHandleCount( ::GetCurrentProcess(), &handles );

		char text[kSnapshotMaxBytes] = {};
		const int length = _snprintf_s( text, _countof( text ), _TRUNCATE,
			"leeyes_longrun_snapshot\r\n"
			"uptime_ms=%llu\r\n"
			"wrap_image_count=%llu\r\n"
			"wrap_archive_count=%llu\r\n"
			"thunk_alloc_fail_count=%llu\r\n"
			"search_context_current=%llu\r\n"
			"search_context_max=%llu\r\n"
			"search_context_drop_count=%llu\r\n"
			"find_first_count=%llu\r\n"
			"find_next_count=%llu\r\n"
			"find_close_count=%llu\r\n"
			"get_picture_ok=%llu\r\n"
			"get_picture_fail=%llu\r\n"
			"get_picture_alias_ok=%llu\r\n"
			"get_picture_alias_fail=%llu\r\n"
			"create_file_synthetic_ok=%llu\r\n"
			"create_file_synthetic_fail=%llu\r\n"
			"cache_wide_path=%llu\r\n"
			"cache_synthetic_path_aliases=%llu\r\n"
			"cache_synthetic_leaf_aliases=%llu\r\n"
			"cache_lossy_display_names=%llu\r\n"
			"cache_fully_ascii_alias=%llu\r\n"
			"cache_private_directory_alias=%llu\r\n"
			"cache_archive_wide_path=%llu\r\n"
			"cache_archive_retry_path=%llu\r\n"
			"cache_zip_index=%llu\r\n"
			"private_bytes=%llu\r\n"
			"working_set_bytes=%llu\r\n"
			"max_contiguous_free_bytes=%llu\r\n"
			"total_free_bytes=%llu\r\n"
			"gdi_objects=%lu\r\n"
			"user_objects=%lu\r\n"
			"handles=%lu\r\n",
			static_cast<unsigned long long>( ::GetTickCount64() ),
			gWrapImage.load(), gWrapArchive.load(), gThunkAllocFail.load(),
			gSearchContextCurrent.load(), gSearchContextMax.load(), gSearchContextDrop.load(),
			gFindFirst.load(), gFindNext.load(), gFindClose.load(),
			gGetPictureOk.load(), gGetPictureFail.load(),
			gGetPictureAliasOk.load(), gGetPictureAliasFail.load(),
			gCreateFileSyntheticOk.load(), gCreateFileSyntheticFail.load(),
			caches.widePath, caches.syntheticPathAliases, caches.syntheticLeafAliases,
			caches.lossyDisplayNames, caches.fullyAsciiAlias, caches.privateDirectoryAlias,
			caches.archiveWidePath, caches.archiveRetryPath, caches.zipIndex,
			static_cast<unsigned long long>( memory.PrivateUsage ),
			static_cast<unsigned long long>( memory.WorkingSetSize ),
			maxContiguous, totalFree,
			static_cast<unsigned long>( gdi ), static_cast<unsigned long>( user ),
			static_cast<unsigned long>( handles ) );
		if( length <= 0 || !gInjectedModule ) return;
		char path[MAX_PATH * 2] = {};
		if( !::GetModuleFileNameA( gInjectedModule, path, _countof( path ) ) ) return;
		char* slash = strrchr( path, '\\' );
		char* base = slash ? slash + 1 : path;
		if( strcpy_s( base, _countof( path ) - static_cast<size_t>( base - path ), kSnapshotFileName ) != 0 ) return;
		FILE* file = nullptr;
		if( fopen_s( &file, path, "wb" ) != 0 || !file ) return;
		fwrite( text, 1, static_cast<size_t>( length ), file );
		fclose( file );
	}

	bool IsEnabledCached()
	{
		static std::atomic<int> cached{ -1 };
		int value = cached.load();
		if( value < 0 )
		{
			value = ReadSetting() ? 1 : 0;
			cached.store( value );
		}
		return value != 0;
	}
} // namespace

bool Enabled()
{
	return IsEnabledCached();
}

void Install( CacheGatherer gatherer )
{
	gGatherer.store( gatherer );
	gLastSnapshotTick.store( 0 );
}

void AddWrapImage() { if( Enabled() ) gWrapImage.fetch_add( 1 ); }
void AddWrapArchive() { if( Enabled() ) gWrapArchive.fetch_add( 1 ); }

void AddThunkAllocFail()
{
	if( !Enabled() ) return;
	const unsigned long long count = gThunkAllocFail.fetch_add( 1 ) + 1;
	if( count == 1 ) WriteSnapshot();
}

void AddSearchContextEnter()
{
	if( !Enabled() ) return;
	const unsigned long long current = gSearchContextCurrent.fetch_add( 1 ) + 1;
	unsigned long long previous = gSearchContextMax.load();
	while( current > previous && !gSearchContextMax.compare_exchange_weak( previous, current ) ) {}
}

void AddSearchContextLeave()
{
	if( !Enabled() ) return;
	unsigned long long current = gSearchContextCurrent.load();
	while( current > 0 && !gSearchContextCurrent.compare_exchange_weak( current, current - 1 ) ) {}
}

void AddSearchContextDrop()
{
	if( !Enabled() ) return;
	const unsigned long long count = gSearchContextDrop.fetch_add( 1 ) + 1;
	if( count == 1 ) WriteSnapshot();
}

void AddFindFirst() { if( Enabled() ) gFindFirst.fetch_add( 1 ); }
void AddFindNext() { if( Enabled() ) gFindNext.fetch_add( 1 ); }
void AddFindClose() { if( Enabled() ) gFindClose.fetch_add( 1 ); }

void AddGetPicture( bool ok, bool aliasUsed )
{
	if( !Enabled() ) return;
	if( ok ) gGetPictureOk.fetch_add( 1 ); else gGetPictureFail.fetch_add( 1 );
	if( aliasUsed )
	{
		if( ok ) gGetPictureAliasOk.fetch_add( 1 ); else gGetPictureAliasFail.fetch_add( 1 );
	}
	const bool previous = gLastGetPictureOk.exchange( ok );
	const ULONGLONG now = ::GetTickCount64();
	const ULONGLONG last = gLastSnapshotTick.load();
	const bool due = last == 0 || ( now - last ) >= kSnapshotIntervalMs;
	// 成功続きから初めて失敗したときも書き出す。
	const bool firstFailure = previous && !ok;
	if( due || firstFailure ) WriteSnapshot();
}

void AddCreateFileSynthetic( bool ok )
{
	if( !Enabled() ) return;
	if( ok ) gCreateFileSyntheticOk.fetch_add( 1 ); else gCreateFileSyntheticFail.fetch_add( 1 );
}

void AddZipIndexCache()
{
	if( !Enabled() ) return;
	gZipIndexCache.fetch_add( 1 );
}
} // namespace LongRun
} // namespace LeeyesInternal

#endif
