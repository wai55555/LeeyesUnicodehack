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

	// 直近の書き出し試行時刻（成功・失敗のどちらでも進める）。恒常的に失敗する
	// 環境で、GetPicture のたびにフル書き出しを試みないための間引きに使う。
	std::atomic<unsigned long long> gLastSnapshotAttemptTick{ 0 };
	std::atomic<bool> gGetPictureSuccessStreak{ false };
	std::atomic<bool> gPendingImmediateSnapshot{ false }; // 破棄・サンク失敗の初回
	std::atomic<bool> gPendingFailureSnapshot{ false };   // 成功続きからの初回失敗
	std::atomic<bool> gEnabled{ false };
	std::atomic<unsigned long long> gInstallTick{ 0 };
	std::atomic<CacheGatherer> gGatherer{ nullptr };
	std::mutex gSnapshotMutex;
	const ULONGLONG kSnapshotIntervalMs = 60 * 1000;
	const int kSnapshotMaxBytes = 2048;

	// プロセスごとに1件の固定ファイル。<dir>\inject_dll_longrun_<pid>.txt に上書きする。
	bool BuildSnapshotPath( char* path, size_t capacity, bool temporary )
	{
		if( !path || capacity == 0 || !gInjectedModule ) return false;
		char modulePath[MAX_PATH * 2] = {};
		const DWORD moduleLength = ::GetModuleFileNameA( gInjectedModule, modulePath, _countof( modulePath ) );
		// 切り詰め（バッファ長と同じ戻り値）も失敗として扱う。
		if( moduleLength == 0 || moduleLength >= _countof( modulePath ) ) return false;
		char* slash = strrchr( modulePath, '\\' );
		char* base = slash ? slash + 1 : modulePath;
		if( strcpy_s( base, _countof( modulePath ) - static_cast<size_t>( base - modulePath ),
			temporary ? "inject_dll_longrun_.tmp" : "inject_dll_longrun_.txt" ) != 0 ) return false;
		// 拡張子の前に PID を入れる。
		char* dot = strrchr( base, '.' );
		if( !dot ) return false;
		char suffix[32] = {};
		sprintf_s( suffix, _countof( suffix ), "%lu", static_cast<unsigned long>( ::GetCurrentProcessId() ) );
		char tail[16] = {};
		if( strcpy_s( tail, _countof( tail ), dot ) != 0 ) return false;
		*dot = '\0';
		if( strcat_s( base, _countof( modulePath ) - static_cast<size_t>( base - modulePath ), suffix ) != 0 ) return false;
		if( strcat_s( base, _countof( modulePath ) - static_cast<size_t>( base - modulePath ), tail ) != 0 ) return false;
		if( strcpy_s( path, capacity, modulePath ) != 0 ) return false;
		return true;
	}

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

	// gSnapshotMutex を保持した状態で呼ぶ。置換まで成功したら true。
	bool WriteSnapshotLocked( ULONGLONG now )
	{
		CacheCounts caches;
		CacheGatherer gatherer = gGatherer.load();
		if( gatherer ) gatherer( &caches );
		caches.zipIndex = gZipIndexCache.load();
		// 同時占有数の最大は、スナップショット時の実測値から更新する。
		{
			unsigned long long previous = gSearchContextMax.load();
			while( caches.searchContextCurrent > previous
				&& !gSearchContextMax.compare_exchange_weak( previous, caches.searchContextCurrent ) ) {}
		}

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
			"pid=%lu\r\n"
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
			"cache_wide_archive_lists=%llu\r\n"
			"private_bytes=%llu\r\n"
			"working_set_bytes=%llu\r\n"
			"max_contiguous_free_bytes=%llu\r\n"
			"total_free_bytes=%llu\r\n"
			"gdi_objects=%lu\r\n"
			"user_objects=%lu\r\n"
			"handles=%lu\r\n",
			static_cast<unsigned long>( ::GetCurrentProcessId() ),
			static_cast<unsigned long long>( now - gInstallTick.load() ),
			gWrapImage.load(), gWrapArchive.load(), gThunkAllocFail.load(),
			caches.searchContextCurrent, gSearchContextMax.load(), gSearchContextDrop.load(),
			gFindFirst.load(), gFindNext.load(), gFindClose.load(),
			gGetPictureOk.load(), gGetPictureFail.load(),
			gGetPictureAliasOk.load(), gGetPictureAliasFail.load(),
			gCreateFileSyntheticOk.load(), gCreateFileSyntheticFail.load(),
			caches.widePath, caches.syntheticPathAliases, caches.syntheticLeafAliases,
			caches.lossyDisplayNames, caches.fullyAsciiAlias, caches.privateDirectoryAlias,
			caches.archiveWidePath, caches.archiveRetryPath, caches.zipIndex,
			caches.wideArchiveLists,
			static_cast<unsigned long long>( memory.PrivateUsage ),
			static_cast<unsigned long long>( memory.WorkingSetSize ),
			maxContiguous, totalFree,
			static_cast<unsigned long>( gdi ), static_cast<unsigned long>( user ),
			static_cast<unsigned long>( handles ) );
		if( length <= 0 ) return false;
		char path[MAX_PATH * 2] = {};
		char tempPath[MAX_PATH * 2] = {};
		if( !BuildSnapshotPath( path, _countof( path ), false )
			|| !BuildSnapshotPath( tempPath, _countof( tempPath ), true ) ) return false;
		FILE* file = nullptr;
		if( fopen_s( &file, tempPath, "wb" ) != 0 || !file ) return false;
		const size_t written = fwrite( text, 1, static_cast<size_t>( length ), file );
		// 本文は CRT のバッファに収まるので、実書き込みの成否は fflush/fclose で分かる。
		const bool flushed = fflush( file ) == 0;
		const bool closed = fclose( file ) == 0;
		if( written != static_cast<size_t>( length ) || !flushed || !closed )
		{
			::DeleteFileA( tempPath );
			return false;
		}
		wchar_t wideTemp[MAX_PATH * 2] = {};
		wchar_t wideFinal[MAX_PATH * 2] = {};
		if( ::MultiByteToWideChar( CP_ACP, 0, tempPath, -1, wideTemp, _countof( wideTemp ) ) <= 0
			|| ::MultiByteToWideChar( CP_ACP, 0, path, -1, wideFinal, _countof( wideFinal ) ) <= 0
			|| !::MoveFileExW( wideTemp, wideFinal, MOVEFILE_REPLACE_EXISTING ) )
		{
			::DeleteFileA( tempPath );
			return false;
		}
		return true;
	}

	// 書き出しの最終判定はロックの中で行う。書き出しに失敗しても試行時刻は進め、
	// 再試行も最小間隔で間引く（書き込み不可の環境で毎回フル走査しない）。
	// 保留フラグは集計前に引き取り、失敗時に戻す。呼び出し元の LastError は保存して戻す。
	void TryWriteSnapshotInner()
	{
		if( !Enabled() ) return;
		std::lock_guard<std::mutex> lock( gSnapshotMutex );
		const ULONGLONG now = ::GetTickCount64();
		const ULONGLONG last = gLastSnapshotAttemptTick.load();
		if( last != 0 && ( now - last ) < kSnapshotIntervalMs ) return;
		gLastSnapshotAttemptTick.store( now );
		// 集計中に他スレッドが立てた保留は消さないよう、ここで引き取る。
		const bool consumedImmediate = gPendingImmediateSnapshot.exchange( false );
		const bool consumedFailure = gPendingFailureSnapshot.exchange( false );
		if( !WriteSnapshotLocked( now ) )
		{
			if( consumedImmediate ) gPendingImmediateSnapshot.store( true );
			if( consumedFailure ) gPendingFailureSnapshot.store( true );
		}
	}

	void TryWriteSnapshot()
	{
		const DWORD savedError = ::GetLastError();
		TryWriteSnapshotInner();
		::SetLastError( savedError );
	}

} // namespace

bool Enabled()
{
	return gEnabled.load();
}

void Install( CacheGatherer gatherer )
{
	// 設定の読み取り（INI のファイルI/O）はここで1度だけ。ホットパスでは行わない。
	gEnabled.store( ReadSetting() );
	gInstallTick.store( ::GetTickCount64() );
	gGatherer.store( gatherer );
	gLastSnapshotAttemptTick.store( 0 );
}

void AddWrapImage() { if( Enabled() ) gWrapImage.fetch_add( 1 ); }
void AddWrapArchive() { if( Enabled() ) gWrapArchive.fetch_add( 1 ); }

void AddThunkAllocFail()
{
	if( !Enabled() ) return;
	const unsigned long long count = gThunkAllocFail.fetch_add( 1 ) + 1;
	if( count == 1 )
	{
		gPendingImmediateSnapshot.store( true );
		TryWriteSnapshot();
	}
}

void AddSearchContextEnter()
{
	// 現在の占有数と最大値は、スナップショット時にスロットを走査して求める。
}

void AddSearchContextDrop()
{
	if( !Enabled() ) return;
	const unsigned long long count = gSearchContextDrop.fetch_add( 1 ) + 1;
	if( count == 1 )
	{
		gPendingImmediateSnapshot.store( true );
		TryWriteSnapshot();
	}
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
	// 成功が続いたあとの最初の失敗だけを契機にする（失敗と成功が交互に来る
	// 通常の生成では、連続が途切れるたびに書き出さない）。
	if( ok ) gGetPictureSuccessStreak.store( true );
	else if( gGetPictureSuccessStreak.exchange( false ) ) gPendingFailureSnapshot.store( true );
	const ULONGLONG now = ::GetTickCount64();
	const ULONGLONG last = gLastSnapshotAttemptTick.load();
	const bool due = last == 0 || ( now - last ) >= kSnapshotIntervalMs;
	const bool pending = gPendingFailureSnapshot.load() || gPendingImmediateSnapshot.load();
	if( due || pending ) TryWriteSnapshot();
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
