#pragma once

// Address-space accounting shared by the diagnostic probes (alloc_probe) and the
// VA arena PoC.  VirtualQuery only; no allocation, no logging.

#include <Windows.h>

namespace LeeyesInternal
{

struct VaSnapshot
{
	unsigned long long committed;
	unsigned long long reserved;
	unsigned long long freeTotal;
	unsigned long long largestFree;
	unsigned long long regions;
};

inline void QueryVaSnapshot( VaSnapshot& snapshot )
{
	snapshot = VaSnapshot();
	ULONG_PTR address = 0;
	for( ;; )
	{
		MEMORY_BASIC_INFORMATION information = {};
		SIZE_T queried = ::VirtualQuery( reinterpret_cast<LPCVOID>( address ),
			&information, sizeof( information ) );
		if( !queried ) break;
		if( information.State == MEM_COMMIT ) snapshot.committed += information.RegionSize;
		else if( information.State == MEM_RESERVE ) snapshot.reserved += information.RegionSize;
		else if( information.State == MEM_FREE )
		{
			snapshot.freeTotal += information.RegionSize;
			if( information.RegionSize > snapshot.largestFree )
				snapshot.largestFree = information.RegionSize;
		}
		++snapshot.regions;
		ULONG_PTR next = reinterpret_cast<ULONG_PTR>( information.BaseAddress )
			+ information.RegionSize;
		if( next <= address ) break;
		address = next;
	}
}

// Splits a size into the histogram bins used by the Phase 0 measurements:
// <64KB, 64-256KB, 256-512KB, 512KB-1MB, 1-2MB, [2MB,4MB), 4MB and above.
inline int AllocSizeBin( unsigned long long size )
{
	if( size < 64ull * 1024ull ) return 0;
	if( size < 256ull * 1024ull ) return 1;
	if( size < 512ull * 1024ull ) return 2;
	if( size < 1024ull * 1024ull ) return 3;
	if( size < 2ull * 1024ull * 1024ull ) return 4;
	if( size < 4ull * 1024ull * 1024ull ) return 5;
	return 6;
}

}
