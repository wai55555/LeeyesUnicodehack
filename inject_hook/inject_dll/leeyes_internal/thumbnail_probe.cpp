// Debug-only thumbnail probe.
//
// Why: the sweep harness used "iImage >= 0" as proof of a thumbnail, but Leeyes
// also reports 0 for items whose thumbnail is missing, so that signal cannot
// distinguish success from failure (verified in the issue #12 work: both a
// normal-named and a damaged-named item reported iImage=0).
//
// This probe runs inside the Leeyes process, reads LVM_GETITEM for each item,
// resolves the item's image through the ListView image list, and hashes the
// actual pixels with GetDIBits.  A line per item is written to
// <inject_dll>_thumbnail_probe.txt:
//
//   thumb_item index=0 iimage=160 w=300 h=205 bpp=32 colors=2 hash=1A2B3C4D ...
//
// Comparing the hash of two items with the same picture is the reliable test:
// a missing thumbnail resolves to the placeholder image instead.

#include "thumbnail_probe.h"

#include <Windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>

extern HMODULE gInjectedModule;

#if UNICODEHACK_PLUGIN_DEBUG

namespace LeeyesInternal
{
namespace
{

const int kMaxItems = 64;
const int kMaxImages = 64;
const DWORD kIntervalMs = 700;

HANDLE gThread = nullptr;
volatile LONG gStop = 0;
volatile LONG gInstalled = 0;
SRWLOCK gFileLock = SRWLOCK_INIT;

extern "C" int StartupDiagnosticRedactPathsEnabled();

int ReadProbeSetting()
{
	if( StartupDiagnosticRedactPathsEnabled() ) return 0; // RedactPaths=1 では生のパスを残さない
	if( !gInjectedModule ) return 0;
	char path[MAX_PATH * 2] = {};
	if( !::GetModuleFileNameA( gInjectedModule, path, _countof( path ) ) ) return 0;
	char* dot = strrchr( path, '.' );
	if( !dot ) return 0;
	strcpy_s( dot, _countof( path ) - static_cast<size_t>( dot - path ), ".ini" );
	return ::GetPrivateProfileIntA( "InternalHook", "ThumbnailProbe", 0, path );
}

bool ProbeLogPath( char* path, size_t capacity )
{
	if( !path || capacity == 0 || !gInjectedModule ) return false;
	if( !::GetModuleFileNameA( gInjectedModule, path, static_cast<DWORD>( capacity ) ) ) return false;
	char* dot = strrchr( path, '.' );
	if( !dot ) return false;
	return strcpy_s( dot, capacity - static_cast<size_t>( dot - path ),
		"_thumbnail_probe.txt" ) == 0;
}

void LogWindowInventory( std::vector<std::string>& lines )
{
	struct Local
	{
		static BOOL CALLBACK Top( HWND window, LPARAM parameter )
		{
			std::vector<std::string>* out = reinterpret_cast<std::vector<std::string>*>( parameter );
			char className[64] = {};
			::GetClassNameA( window, className, _countof( className ) );
			RECT rect = {};
			::GetWindowRect( window, &rect );
			char line[256] = {};
			sprintf_s( line, "thumb_window top=1 class=%s visible=%d rect=%d,%d,%d,%d",
				className, ::IsWindowVisible( window ) ? 1 : 0,
				rect.left, rect.top, rect.right - rect.left, rect.bottom - rect.top );
			out->push_back( line );
			struct Child
			{
				static BOOL CALLBACK Collect( HWND child, LPARAM childParameter )
				{
					std::vector<std::string>* childOut =
						reinterpret_cast<std::vector<std::string>*>( childParameter );
					char name[64] = {};
					::GetClassNameA( child, name, _countof( name ) );
					RECT childRect = {};
					::GetWindowRect( child, &childRect );
					char childLine[256] = {};
					sprintf_s( childLine,
						"thumb_window top=0 class=%s visible=%d rect=%d,%d,%d,%d",
						name, ::IsWindowVisible( child ) ? 1 : 0,
						childRect.left, childRect.top,
						childRect.right - childRect.left, childRect.bottom - childRect.top );
					childOut->push_back( childLine );
					return TRUE;
				}
			};
			Child::Collect( window, parameter );
			return TRUE;
		}
	};
	::EnumWindows( &Local::Top, reinterpret_cast<LPARAM>( &lines ) );
}

// Collects every list-like window that this process owns.  Leeyes keeps the file
// list (TAcvListView), the archive list (TArchiverListView) and the thumbnail
// views in separate windows, so the probe must look at all of them: only the
// window that currently renders thumbnails carries the big (300x205) images.
struct ListCandidate
{
	HWND window;
	char className[64];
	bool visible;
	int width;
	int height;
};

int gScannedWindows = 0;

void CollectListWindows( std::vector<ListCandidate>& out )
{
	struct Local
	{
		static BOOL CALLBACK Collect( HWND window, LPARAM parameter )
		{
			std::vector<ListCandidate>* out =
				reinterpret_cast<std::vector<ListCandidate>*>( parameter );
			DWORD owner = 0;
			::GetWindowThreadProcessId( window, &owner );
			if( owner != ::GetCurrentProcessId() ) return TRUE;
			++gScannedWindows;
			char className[64] = {};
			::GetClassNameA( window, className, _countof( className ) );
			if( !strstr( className, "List" ) ) return TRUE;
			RECT rect = {};
			::GetWindowRect( window, &rect );
			ListCandidate candidate = {};
			candidate.window = window;
			strcpy_s( candidate.className, className );
			candidate.visible = ::IsWindowVisible( window ) != FALSE;
			candidate.width = rect.right - rect.left;
			candidate.height = rect.bottom - rect.top;
			out->push_back( candidate );
			return TRUE;
		}
	};
	// Collect the process' top-level windows first, then walk their descendants;
	// the list windows are children of TMainForm, not top-level windows.
	struct Root
	{
		static BOOL CALLBACK Collect( HWND window, LPARAM parameter )
		{
			std::vector<HWND>* roots = reinterpret_cast<std::vector<HWND>*>( parameter );
			DWORD owner = 0;
			::GetWindowThreadProcessId( window, &owner );
			if( owner == ::GetCurrentProcessId() ) roots->push_back( window );
			return TRUE;
		}
	};
	std::vector<HWND> roots;
	::EnumWindows( &Root::Collect, reinterpret_cast<LPARAM>( &roots ) );
	for( HWND root : roots )
		::EnumChildWindows( root, &Local::Collect, reinterpret_cast<LPARAM>( &out ) );
}

HWND FindListWindow()
{
	// Leeyes' main form is TMainForm and the file list is TAcvListView.
	struct Local
	{
		static BOOL CALLBACK Collect( HWND window, LPARAM parameter )
		{
			HWND* list = reinterpret_cast<HWND*>( parameter );
			char className[64] = {};
			if( ::GetClassNameA( window, className, _countof( className ) )
				&& _stricmp( className, "TAcvListView" ) == 0 )
			{
				*list = window;
				return FALSE;
			}
			return TRUE;
		}
	};
	HWND list = nullptr;
	::EnumWindows( &Local::Collect, reinterpret_cast<LPARAM>( &list ) );
	if( list ) return list;
	// The list may live in a child window of the main form.
	HWND main = ::FindWindowA( "TMainForm", nullptr );
	if( main )
	{
		::EnumChildWindows( main, &Local::Collect, reinterpret_cast<LPARAM>( &list ) );
	}
	return list;
}

struct ItemSignature
{
	int width = 0;
	int height = 0;
	int bits = 0;
	unsigned long colors = 0;
	unsigned long hash = 0;
	unsigned long red = 0;
	unsigned long green = 0;
	unsigned long blue = 0;
};

// Leeyes keeps the generated thumbnails in the ListView image list: a thumbnail
// is ~300x205 while the placeholder icon is 32x32.  Measuring the image that the
// item points at therefore distinguishes "thumbnail exists" from "no thumbnail"
// without trusting iImage alone.
bool SignatureForImage( HIMAGELIST list, int index, ItemSignature& out )
{
	out = ItemSignature();
	IMAGEINFO info = {};
	if( !::ImageList_GetImageInfo( list, index, &info ) || !info.hbmImage ) return false;
	BITMAP bitmap = {};
	if( !::GetObject( info.hbmImage, sizeof( bitmap ), &bitmap ) ) return false;
	const int width = info.rcImage.right - info.rcImage.left;
	const int height = info.rcImage.bottom - info.rcImage.top;
	out.width = width;
	out.height = height;
	out.bits = bitmap.bmBitsPixel;
	if( width <= 0 || height <= 0 || width > 4096 || height > 4096 ) return false;

	// An image list stores every image in one large strip bitmap, so read only the
	// sub-rectangle of this image through a memory DC (GetDIBits has no offset).
	BITMAPINFO header = {};
	header.bmiHeader.biSize = sizeof( BITMAPINFOHEADER );
	header.bmiHeader.biWidth = width;
	header.bmiHeader.biHeight = -height;
	header.bmiHeader.biPlanes = 1;
	header.bmiHeader.biBitCount = 32;
	header.bmiHeader.biCompression = BI_RGB;
	void* bits = nullptr;
	HDC target = ::CreateCompatibleDC( nullptr );
	if( !target ) return false;
	HBITMAP dib = ::CreateDIBSection( target, &header, DIB_RGB_COLORS, &bits, nullptr, 0 );
	if( !dib ) { ::DeleteDC( target ); return false; }
	HGDIOBJ oldTarget = ::SelectObject( target, dib );
	HDC source = ::CreateCompatibleDC( nullptr );
	if( !source )
	{
		::SelectObject( target, oldTarget );
		::DeleteObject( dib );
		::DeleteDC( target );
		return false;
	}
	HGDIOBJ oldSource = ::SelectObject( source, info.hbmImage );
	const BOOL copied = ::BitBlt( target, 0, 0, width, height, source,
		info.rcImage.left, info.rcImage.top, SRCCOPY );
	::SelectObject( source, oldSource );
	::DeleteDC( source );
	::SelectObject( target, oldTarget );
	if( !copied || !bits )
	{
		::DeleteObject( dib );
		::DeleteDC( target );
		return false;
	}

	// The DIB section is still selected here, so `bits` is valid.
	const BYTE* pixels = static_cast<const BYTE*>( bits );
	unsigned long hash = 2166136261u;
	unsigned long colors[8] = {};
	int colorCount = 0;
	unsigned long long red = 0, green = 0, blue = 0, samples = 0;
	for( int y = 0; y < height; ++y )
	{
		const BYTE* row = pixels + static_cast<size_t>( y ) * width * 4;
		for( int x = 0; x < width; ++x )
		{
			const BYTE blueByte = row[x * 4 + 0];
			const BYTE greenByte = row[x * 4 + 1];
			const BYTE redByte = row[x * 4 + 2];
			hash ^= redByte;   hash *= 16777619u;
			hash ^= greenByte; hash *= 16777619u;
			hash ^= blueByte;  hash *= 16777619u;
			red += redByte; green += greenByte; blue += blueByte; ++samples;
			const unsigned long packed = ( static_cast<unsigned long>( redByte ) << 16 )
				| ( static_cast<unsigned long>( greenByte ) << 8 )
				| static_cast<unsigned long>( blueByte );
			bool known = false;
			for( int i = 0; i < colorCount; ++i )
				if( colors[i] == packed ) { known = true; break; }
			if( !known && colorCount < 8 ) colors[colorCount++] = packed;
		}
	}
	::DeleteObject( dib );
	::DeleteDC( target );
	out.hash = hash;
	out.colors = static_cast<unsigned long>( colorCount );
	if( samples )
	{
		out.red = static_cast<unsigned long>( red / samples );
		out.green = static_cast<unsigned long>( green / samples );
		out.blue = static_cast<unsigned long>( blue / samples );
	}
	return true;
}

void WriteProbe( const std::vector<std::string>& lines )
{
	char path[MAX_PATH * 2] = {};
	if( !ProbeLogPath( path, _countof( path ) ) ) return;
	::AcquireSRWLockExclusive( &gFileLock );
	FILE* log = nullptr;
	// Append with a timestamp so the harness can see the state while the sweep runs.
	// The file is truncated by the launcher before each run.
	if( fopen_s( &log, path, "a" ) == 0 && log )
	{
		const unsigned long long tick = ::GetTickCount64();
		for( const std::string& line : lines )
			fprintf( log, "[%llu] %s\n", tick, line.c_str() );
		fclose( log );
	}
	::ReleaseSRWLockExclusive( &gFileLock );
}

// Sends a message with a timeout so a hung UI thread cannot keep the probe thread
// (and the DLL unload) waiting forever.  Buffers passed through the message are
// thread-local statics: if the receiver handles the message after the timeout it
// still writes into live memory instead of a dead stack frame.
const DWORD kProbeMessageTimeoutMs = 500;

bool ProbeSend( HWND window, UINT message, WPARAM wParam, LPARAM lParam, LRESULT& result )
{
	const LRESULT value = ::SendMessageTimeoutW( window, message, wParam, lParam,
		SMTO_ABORTIFHUNG | SMTO_BLOCK, kProbeMessageTimeoutMs,
		reinterpret_cast<PDWORD_PTR>( &result ) );
	if( value == 0 )
	{
		result = 0;
		return false;
	}
	return true;
}

void ProbeItems( const ListCandidate& candidate, std::vector<std::string>& lines )
{
	const HWND list = candidate.window;
	LRESULT count = 0;
	if( !ProbeSend( list, LVM_GETITEMCOUNT, 0, 0, count ) ) return;

	HIMAGELIST lists[2] = {};
	LRESULT listResult = 0;
	if( ProbeSend( list, LVM_GETIMAGELIST, LVSIL_NORMAL, 0, listResult ) )
		lists[0] = reinterpret_cast<HIMAGELIST>( listResult );
	if( ProbeSend( list, LVM_GETIMAGELIST, LVSIL_SMALL, 0, listResult ) )
		lists[1] = reinterpret_cast<HIMAGELIST>( listResult );
	int counts[2] = { 0, 0 };
	for( int which = 0; which < 2; ++which )
		counts[which] = lists[which] ? ::ImageList_GetImageCount( lists[which] ) : 0;

	char line[400] = {};
	sprintf_s( line, "thumb_probe class=%s visible=%d size=%dx%d items=%ld normal=%d/%d small=%d/%d",
		candidate.className, candidate.visible ? 1 : 0, candidate.width, candidate.height,
		(long)count, lists[0] ? 1 : 0, counts[0], lists[1] ? 1 : 0, counts[1] );
	lines.push_back( line );
	if( count <= 0 ) return;

	const int limit = count < kMaxItems ? static_cast<int>( count ) : kMaxItems;
	for( int index = 0; index < limit; ++index )
	{
		// The stored item text is the name Leeyes keeps internally; the drawing
		// hooks restore the real spelling for display, so both are recorded.
		static thread_local LVITEMW textItem = {};
		static thread_local wchar_t itemText[260] = {};
		textItem = LVITEMW();
		textItem.mask = LVIF_TEXT;
		textItem.iItem = index;
		textItem.pszText = itemText;
		textItem.cchTextMax = _countof( itemText );
		memset( itemText, 0, sizeof( itemText ) );
		LRESULT textResult = 0;
		ProbeSend( list, LVM_GETITEMTEXTW, index, reinterpret_cast<LPARAM>( &textItem ), textResult );

		static thread_local LVITEMA item = {};
		item = LVITEMA();
		item.mask = LVIF_IMAGE;
		item.iItem = index;
		item.iImage = -1;
		LRESULT itemResult = 0;
		ProbeSend( list, LVM_GETITEM, index, reinterpret_cast<LPARAM>( &item ), itemResult );
		const int imageIndex = static_cast<int>( item.iImage );
		bool measured = false;
		ItemSignature signature;
		int usedList = -1;
		for( int which = 0; which < 2 && !measured; ++which )
		{
			if( !lists[which] || imageIndex < 0 || imageIndex >= counts[which] ) continue;
			if( SignatureForImage( lists[which], imageIndex, signature ) )
			{
				usedList = which;
				measured = true;
			}
		}
		if( measured )
		{
			sprintf_s( line,
				"thumb_item class=%s index=%d iimage=%d list=%s w=%d h=%d bpp=%d colors=%lu rgb=%lu,%lu,%lu hash=%08lX",
				candidate.className, index, imageIndex, usedList == 0 ? "normal" : "small",
				signature.width, signature.height, signature.bits, signature.colors,
				signature.red, signature.green, signature.blue, signature.hash );
		}
		else
		{
			sprintf_s( line,
				"thumb_item class=%s index=%d iimage=%d list=none w=0 h=0 bpp=0 colors=0 rgb=0,0,0 hash=00000000",
				candidate.className, index, imageIndex );
		}
		wchar_t points[128] = {};
		size_t used = 0;
		for( size_t c = 0; c < wcslen( itemText ) && used + 6 < _countof( points ); ++c )
		{
			if( itemText[c] < 0x2000 ) continue;
			used += static_cast<size_t>( swprintf_s( points + used,
				_countof( points ) - used, L"%04X,", static_cast<unsigned>( itemText[c] ) ) );
		}
		int question = 0;
		for( size_t c = 0; c < wcslen( itemText ); ++c )
			if( itemText[c] == L'?' ) ++question;
		char textLine[320] = {};
		sprintf_s( textLine, "thumb_text class=%s index=%d text_codepoints=%ls question=%d",
			candidate.className, index, points, question );
		lines.push_back( textLine );
		lines.push_back( line );
	}
}

void ProbeOnce()
{
	std::vector<ListCandidate> candidates;
	gScannedWindows = 0;
	CollectListWindows( candidates );
	std::vector<std::string> lines;
	char scanLine[200] = {};
	sprintf_s( scanLine, "thumb_scan windows=%d lists=%d",
		gScannedWindows, static_cast<int>( candidates.size() ) );
	lines.push_back( scanLine );
	for( const ListCandidate& candidate : candidates )
		ProbeItems( candidate, lines );
	WriteProbe( lines );
}

DWORD WINAPI ProbeThreadProc( LPVOID )
{
	while( ::InterlockedCompareExchange( &gStop, 0, 0 ) == 0 )
	{
		ProbeOnce();
		for( DWORD waited = 0; waited < kIntervalMs; waited += 100 )
		{
			if( ::InterlockedCompareExchange( &gStop, 0, 0 ) != 0 ) break;
			::Sleep( 100 );
		}
	}
	ProbeOnce();
	return 0;
}

} // namespace

bool InstallThumbnailProbe()
{
	if( ::InterlockedCompareExchange( &gInstalled, 0, 0 ) != 0 ) return true;
	if( ReadProbeSetting() == 0 ) return false;
	::InterlockedExchange( &gStop, 0 );
	gThread = ::CreateThread( nullptr, 0, &ProbeThreadProc, nullptr, 0, nullptr );
	if( !gThread )
	{
		::InterlockedExchange( &gInstalled, 0 );
		return false;
	}
	::InterlockedExchange( &gInstalled, 1 );
	return true;
}

void ShutdownThumbnailProbe()
{
	if( ::InterlockedCompareExchange( &gInstalled, 0, 0 ) == 0 ) return;
	::InterlockedExchange( &gStop, 1 );
	HANDLE thread = gThread;
	if( !thread )
	{
		::InterlockedExchange( &gInstalled, 0 );
		::InterlockedExchange( &gStop, 0 );
		return;
	}
	// The worker performs one last pass after the stop request, and every message
	// waits up to kProbeMessageTimeoutMs, so a stuck UI thread can exceed the join
	// timeout.  Only a worker that really finished may have its state cleared;
	// otherwise the stop request and the installed flag stay set so a later install
	// cannot start a second worker.
	if( ::WaitForSingleObject( thread, 5000 ) != WAIT_OBJECT_0 ) return;
	::CloseHandle( thread );
	gThread = nullptr;
	::InterlockedExchange( &gInstalled, 0 );
	::InterlockedExchange( &gStop, 0 );
}

} // namespace LeeyesInternal

#else

namespace LeeyesInternal
{
bool InstallThumbnailProbe() { return false; }
void ShutdownThumbnailProbe() {}
}

#endif
