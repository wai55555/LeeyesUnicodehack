#pragma once

// 長時間動作の候補仮説を判別するためのメモリ内カウンタと、上書きスナップショット。
// 診断用。UNICODEHACK_LONGRUN_COUNTERS は Debug 構成でのみ 1、Release 構成では 0。
// Release ではカウンタ・スナップショット・出力ファイル名のいずれも含めない。

#ifndef UNICODEHACK_LONGRUN_COUNTERS
#define UNICODEHACK_LONGRUN_COUNTERS 0
#endif

namespace LeeyesInternal
{
namespace LongRun
{
	// スナップショット時にだけ集めるキャッシュ件数。
	struct CacheCounts
	{
		unsigned long long widePath = 0;
		unsigned long long syntheticPathAliases = 0;
		unsigned long long syntheticLeafAliases = 0;
		unsigned long long lossyDisplayNames = 0;
		unsigned long long fullyAsciiAlias = 0;
		unsigned long long privateDirectoryAlias = 0;
		unsigned long long archiveWidePath = 0;
		unsigned long long archiveRetryPath = 0;
		unsigned long long zipIndex = 0;
		unsigned long long wideArchiveLists = 0;
		unsigned long long searchContextCurrent = 0;
	};

	typedef void (*CacheGatherer)( CacheCounts* counts );

#if UNICODEHACK_LONGRUN_COUNTERS
	void Install( CacheGatherer gatherer );
	bool Enabled();

	void AddWrapImage();
	void AddWrapArchive();
	void AddThunkAllocFail();
	void AddSearchContextEnter();
	void AddSearchContextDrop();
	void AddFindFirst();
	void AddFindNext();
	void AddFindClose();
	void AddGetPicture( bool ok, bool aliasUsed );
	void AddCreateFileSynthetic( bool ok );
	void AddZipIndexCache();
#else
	// Release 構成では関数自体を残さない（ヘッダのインラインに畳む）。
	inline void Install( CacheGatherer ) {}
	inline bool Enabled() { return false; }
	inline void AddWrapImage() {}
	inline void AddWrapArchive() {}
	inline void AddThunkAllocFail() {}
	inline void AddSearchContextEnter() {}
	inline void AddSearchContextDrop() {}
	inline void AddFindFirst() {}
	inline void AddFindNext() {}
	inline void AddFindClose() {}
	inline void AddGetPicture( bool, bool ) {}
	inline void AddCreateFileSynthetic( bool ) {}
	inline void AddZipIndexCache() {}
#endif
}
}
