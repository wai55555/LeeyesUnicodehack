// Debug-only window capture for the background sweep.
//
// The sweep runs Leeyes on a private desktop, so the harness process cannot take
// a screenshot of it and the developer desktop must not be disturbed.  This
// thread runs inside Leeyes (which owns the window on that private desktop) and
// writes BMP snapshots of the main window, so a thumbnail/view result can be
// checked from the images afterwards.
//
// Enabled by [InternalHook] CaptureWindow = <interval ms> (0 = off).

#include "window_capture.h"

#include <Windows.h>
#include <stdio.h>
#include <string.h>

extern HMODULE gInjectedModule;

#if UNICODEHACK_PLUGIN_DEBUG

namespace LeeyesInternal
{
namespace
{

HANDLE gThread = nullptr;
volatile LONG gStop = 0;
volatile LONG gInstalled = 0;
volatile LONG gSaved = 0;

extern "C" int StartupDiagnosticRedactPathsEnabled();

int ReadIntervalSetting()
{
	if( StartupDiagnosticRedactPathsEnabled() ) return 0; // RedactPaths=1 では生のパスを残さない
	if( !gInjectedModule ) return 0;
	char path[MAX_PATH * 2] = {};
	if( !::GetModuleFileNameA( gInjectedModule, path, _countof( path ) ) ) return 0;
	char* dot = strrchr( path, '.' );
	if( !dot ) return 0;
	strcpy_s( dot, _countof( path ) - static_cast<size_t>( dot - path ), ".ini" );
	return ::GetPrivateProfileIntA( "InternalHook", "CaptureWindow", 0, path );
}

bool CaptureDirectory( char* path, size_t capacity )
{
	if( !gInjectedModule ) return false;
	if( !::GetModuleFileNameA( gInjectedModule, path, static_cast<DWORD>( capacity ) ) ) return false;
	char* slash = strrchr( path, '\\' );
	if( !slash ) return false;
	*slash = '\0';
	if( strcat_s( path, capacity, "\\capture" ) != 0 ) return false;
	::CreateDirectoryA( path, nullptr );
	return true;
}

// Writes a 32bpp top-down DIB as a bottom-up BMP file.
bool WriteBitmap( const char* path, const BITMAPINFOHEADER& header, const void* bits, size_t bytes )
{
	FILE* file = nullptr;
	if( fopen_s( &file, path, "wb" ) != 0 || !file ) return false;
	BITMAPFILEHEADER fileHeader = {};
	fileHeader.bfType = 0x4D42;
	fileHeader.bfOffBits = sizeof( BITMAPFILEHEADER ) + sizeof( BITMAPINFOHEADER );
	fileHeader.bfSize = fileHeader.bfOffBits + static_cast<DWORD>( bytes );
	bool ok = fwrite( &fileHeader, sizeof( fileHeader ), 1, file ) == 1
		&& fwrite( &header, sizeof( header ), 1, file ) == 1;
	if( ok && header.biHeight > 0 )
	{
		// Source is top-down (negative height); BMP rows are bottom-up.
		const size_t stride = static_cast<size_t>( header.biWidth ) * 4;
		const BYTE* source = static_cast<const BYTE*>( bits );
		for( int row = header.biHeight - 1; row >= 0 && ok; --row )
			ok = fwrite( source + static_cast<size_t>( row ) * stride, stride, 1, file ) == 1;
	}
	else if( ok )
	{
		ok = fwrite( bits, bytes, 1, file ) == 1;
	}
	fclose( file );
	return ok;
}

void CaptureOnce()
{
	if( ::InterlockedCompareExchange( &gSaved, 0, 0 ) >= 40 ) return;
	HWND window = ::FindWindowA( "TMainForm", nullptr );
	if( !window ) return;
	RECT rect = {};
	if( !::GetWindowRect( window, &rect ) ) return;
	const int width = rect.right - rect.left;
	const int height = rect.bottom - rect.top;
	if( width <= 0 || height <= 0 || width > 4096 || height > 4096 ) return;

	BITMAPINFO info = {};
	info.bmiHeader.biSize = sizeof( BITMAPINFOHEADER );
	info.bmiHeader.biWidth = width;
	info.bmiHeader.biHeight = -height;   // top-down
	info.bmiHeader.biPlanes = 1;
	info.bmiHeader.biBitCount = 32;
	info.bmiHeader.biCompression = BI_RGB;
	void* bits = nullptr;
	HDC screen = ::GetDC( nullptr );
	if( !screen ) return;
	HDC memory = ::CreateCompatibleDC( screen );
	HBITMAP bitmap = ::CreateDIBSection( screen, &info, DIB_RGB_COLORS, &bits, nullptr, 0 );
	if( !memory || !bitmap || !bits )
	{
		if( bitmap ) ::DeleteObject( bitmap );
		if( memory ) ::DeleteDC( memory );
		::ReleaseDC( nullptr, screen );
		return;
	}
	HGDIOBJ old = ::SelectObject( memory, bitmap );
	const BOOL printed = ::PrintWindow( window, memory, 2 /* PW_RENDERFULLCONTENT */ );
	// The DIB section must stay alive while its pixels are written out.
	char status[128] = "printwindow_failed";
	if( printed )
	{
		char directory[MAX_PATH * 2] = {};
		if( CaptureDirectory( directory, _countof( directory ) ) )
		{
			const LONG index = ::InterlockedIncrement( &gSaved );
			char path[MAX_PATH * 2] = {};
			sprintf_s( path, "%s\\shot_%03ld.bmp", directory, static_cast<long>( index ) );
			BITMAPINFOHEADER header = info.bmiHeader;
			header.biHeight = -height;
			const size_t bytes = static_cast<size_t>( width ) * height * 4;
			sprintf_s( status, "saved %dx%d bytes=%llu", width, height,
				static_cast<unsigned long long>( bytes ) );
			if( !WriteBitmap( path, header, bits, bytes ) ) strcpy_s( status, "write_failed" );
		}
	}
	::SelectObject( memory, old );
	::DeleteObject( bitmap );
	::DeleteDC( memory );
	::ReleaseDC( nullptr, screen );
	{
		char directory[MAX_PATH * 2] = {};
		if( CaptureDirectory( directory, _countof( directory ) ) )
		{
			char logPath[MAX_PATH * 2] = {};
			sprintf_s( logPath, "%s\\capture_log.txt", directory );
			FILE* log = nullptr;
			if( fopen_s( &log, logPath, "a" ) == 0 && log )
			{
				fprintf( log, "%lu %s\n", static_cast<unsigned long>( ::GetTickCount() ), status );
				fclose( log );
			}
		}
	}
}

DWORD WINAPI CaptureThreadProc( LPVOID parameter )
{
	const DWORD interval = static_cast<DWORD>( reinterpret_cast<ULONG_PTR>( parameter ) );
	while( ::InterlockedCompareExchange( &gStop, 0, 0 ) == 0 )
	{
		CaptureOnce();
		for( DWORD waited = 0; waited < interval; waited += 100 )
		{
			if( ::InterlockedCompareExchange( &gStop, 0, 0 ) != 0 ) break;
			::Sleep( 100 );
		}
	}
	CaptureOnce();
	return 0;
}

} // namespace

bool InstallWindowCapture()
{
	if( ::InterlockedCompareExchange( &gInstalled, 0, 0 ) != 0 ) return true;
	const int interval = ReadIntervalSetting();
	if( interval <= 0 ) return false;
	::InterlockedExchange( &gStop, 0 );
	gThread = ::CreateThread( nullptr, 0, &CaptureThreadProc,
		reinterpret_cast<LPVOID>( static_cast<ULONG_PTR>( interval ) ), 0, nullptr );
	if( !gThread )
	{
		::InterlockedExchange( &gInstalled, 0 );
		return false;
	}
	::InterlockedExchange( &gInstalled, 1 );
	return true;
}

void ShutdownWindowCapture()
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
	// PrintWindow is synchronous and has no timeout, so the join can expire.  Keep
	// the stop request and the installed flag in that case, so the still running
	// worker is not duplicated by a later install and its handle is not closed.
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
bool InstallWindowCapture() { return false; }
void ShutdownWindowCapture() {}
}

#endif
