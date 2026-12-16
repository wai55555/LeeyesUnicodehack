#ifndef UNICODEHACK_PATH_DEBUG
#define UNICODEHACK_PATH_DEBUG 0
#endif

#ifndef UNICODEHACK_PLUGIN_DEBUG
#define UNICODEHACK_PLUGIN_DEBUG 0
#endif

#include <cstdarg>
#include <algorithm>
#include <deque>
#include <set>
#include "stdafx.h"
#include "../common/path_extension.h"
#include <../NCodeHook/NCodeHookInstantiation.h>
#ifdef NDEBUG
#pragma comment(lib,"../NCodeHook/distorm.lib")
#else
#pragma comment(lib,"../NCodeHook/distorm.lib")
//#pragma comment(lib,"../NCodeHook/distorm_dbg.lib")
#endif

#include < ppl.h>
#include <mutex>
#include <csignal>
#include <exception>
#include <cctype>
#include <cstdint>
#include <atomic>
#include <map>
#include <memory>
#include <winternl.h>
#if UNICODEHACK_STARTUP_DIAGNOSTICS
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#endif
#if UNICODEHACK_PLUGIN_DEBUG
#include <psapi.h>
#endif
#include "leeyes_internal/hook_runtime.h"
#include "leeyes_internal/alloc_probe.h"
#include "leeyes_internal/thumbnail_probe.h"
#include "leeyes_internal/window_capture.h"
#include "leeyes_internal/longrun_counters.h"
#if UNICODEHACK_PLUGIN_DEBUG
#pragma comment(lib, "psapi.lib")
#endif
//#include <concurrent_unordered_set.h>
//#include <concurrent_unordered_map.h>

// NOTE: every injected dll has to export at least one symbol - otherwise
// the OS loader will fail with STATUS_INVALID_IMAGE_FORMAT (0x0C000007B)
__declspec(dllexport) void dummyExport() {}

// NOTE: this needs to be in global scope - otherwise the trampolines and hooks
// are deleted when the destructor of nCodeHook is called!
NCodeHookIA32 nCodeHook;
HMODULE gInjectedModule = nullptr;

// [Option] DisableAllHooks=1 で、振る舞いを変えるフックを一切設置しない。
// 安全用（p9np 対策）と観測用（例外・終了・ドラッグ記録）だけは残す。
static bool gDisableAllHooks = false;

// [Option] DisableAllHooks の読み取りはこの1箇所だけ。DllMain と内部フック初期化の
// 両方がここを使う。
bool ReadDisableAllHooksSetting( HMODULE module )
{
	if( !module ) return false;
	wchar_t path[MAX_PATH * 2] = {};
	const DWORD length = ::GetModuleFileNameW(module, path, _countof(path));
	// 切り捨てが起きた場合、終端があるとは限らないので読まない。
	if( length == 0 || length >= _countof(path) ) return false;
	wchar_t* dot = wcsrchr(path, L'.');
	if( !dot ) return false;
	const size_t remaining = _countof(path) - static_cast<size_t>(dot - path);
	if( remaining < 5 ) return false;
	wcscpy_s(dot, remaining, L".ini");
	return ::GetPrivateProfileIntW(L"Option", L"DisableAllHooks", 0, path) != 0;
}

#if UNICODEHACK_PATH_DEBUG
// Optional diagnostic filter; leave unset to avoid logging arbitrary paths.
bool DebugPathMatches(const wchar_t* path)
{
 if (!path) return false;
 wchar_t filter[512] = {};
 DWORD length = GetEnvironmentVariableW(L"UNICODEHACK_DEBUG_PATH_FILTER", filter, _countof(filter));
 return length > 0 && length < _countof(filter) && wcsstr(path, filter) != nullptr;
}
bool DebugPathMatches(const char* path)
{
 if (!path) return false;
 int length = MultiByteToWideChar(CP_ACP, 0, path, -1, nullptr, 0);
 if (length <= 0) return false;
 std::vector<wchar_t> wide(length);
 return MultiByteToWideChar(CP_ACP, 0, path, -1, wide.data(), length) && DebugPathMatches(wide.data());
}
#endif



#if UNICODEHACK_PATH_DEBUG
namespace EnumerationDiagnostic
{
std::atomic<unsigned long long> collisionNext(0);
std::atomic<unsigned long long> pathResolutionNext(0);
std::atomic<unsigned long long> ansiEnumerationNext(0);
std::atomic<unsigned long long> treeNext(0);
std::atomic<unsigned long long> treeGetItem(0);
std::atomic<unsigned long long> treeOther(0);
std::atomic<unsigned long long> treeInsert(0);
std::atomic<unsigned long long> treeDelete(0);
std::atomic<unsigned long long> treeSetItem(0);
bool lightweightTreeTiming = false;
}
#endif

#ifndef UNICODEHACK_STARTUP_DIAGNOSTICS
#define UNICODEHACK_STARTUP_DIAGNOSTICS 0
#endif

#if UNICODEHACK_STARTUP_DIAGNOSTICS
namespace
{
volatile LONG gStartupDiagnosticEnabled = 0;
volatile LONG gStartupDiagnosticWriting = 0;
volatile LONG gStartupDiagnosticExceptionCount = 0;
volatile LONG gStartupDiagnosticExceptionHandling = 0;
}
#endif

#if UNICODEHACK_STARTUP_DIAGNOSTICS
namespace
{
void AppendStartupDiagnosticLine( const char* stage, const char* detail )
{
	wchar_t path[MAX_PATH] = {};
	DWORD length = ::GetModuleFileNameW(gInjectedModule, path, _countof(path));
	if( length == 0 || length >= _countof(path) ) return;
	wchar_t* slash = wcsrchr(path, L'\\');
	static const wchar_t name[] = L"Leeyes_startup_diagnostic.txt";
	if( !slash || static_cast<size_t>(slash + 1 - path) + _countof(name) > _countof(path) ) return;
	wcscpy_s(slash + 1, _countof(path) - static_cast<size_t>(slash + 1 - path), name);
	HANDLE file = ::CreateFileW(path, FILE_APPEND_DATA,
		FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
		nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
	if( file == INVALID_HANDLE_VALUE ) return;
	char line[1536] = {};
	int count = sprintf_s(line, "tick_ms=%llu pid=%lu tid=%lu source=dll stage=%s %s\r\n",
		static_cast<unsigned long long>(::GetTickCount64()),
		static_cast<unsigned long>(::GetCurrentProcessId()),
		static_cast<unsigned long>(::GetCurrentThreadId()), stage,
		detail ? detail : "");
	if( count > 0 )
	{
		DWORD written = 0;
		::WriteFile(file, line, static_cast<DWORD>(count), &written, nullptr);
	}
	::CloseHandle(file);
}
}
#endif

extern "C" void StartupDiagnosticLog(const char* stage, const char* detail)
{
#if UNICODEHACK_STARTUP_DIAGNOSTICS
	if( !stage || !gInjectedModule
		|| ::InterlockedCompareExchange(&gStartupDiagnosticEnabled, 0, 0) == 0
		|| ::InterlockedCompareExchange(&gStartupDiagnosticWriting, 1, 0) != 0 ) return;
	AppendStartupDiagnosticLine(stage, detail);
	::InterlockedExchange(&gStartupDiagnosticWriting, 0);
#else
	(void)stage;
	(void)detail;
#endif
}

// 例外処理の最中に書く行は、上の直列化フラグを使わない。例外の記録中に別の例外が
// 起きてフラグが立ったままになると、以降の例外が「無かったこと」になるため。
// 1行は1回の WriteFile で追記し、混在より取りこぼしの回避を優先する。
extern "C" void StartupDiagnosticLogCritical(const char* stage, const char* detail)
{
#if UNICODEHACK_STARTUP_DIAGNOSTICS
	if( !stage || !gInjectedModule
		|| ::InterlockedCompareExchange(&gStartupDiagnosticEnabled, 0, 0) == 0 ) return;
	AppendStartupDiagnosticLine(stage, detail);
#else
	(void)stage;
	(void)detail;
#endif
}

#if UNICODEHACK_STARTUP_DIAGNOSTICS
#pragma comment(lib, "version.lib")

// 起動診断: Leeyes 本体の版と、実際に読まれた Susie プラグイン (.spi) を残す。
// 版情報を持たないバイナリ（WIC_Loader.spi など）でも識別できるように、
// バイト数と更新時刻も併記する。値はすべて ANSI の1行に収める。
namespace StartupInventory
{
	bool HostExecutablePath( wchar_t* path, size_t capacity )
	{
		if( !path || capacity == 0 ) return false;
		DWORD length = ::GetModuleFileNameW(nullptr, path, static_cast<DWORD>(capacity));
		return length > 0 && length < capacity;
	}

	void AnsiFromWide( const wchar_t* source, char* dest, size_t capacity )
	{
		if( !dest || capacity == 0 ) return;
		dest[0] = '\0';
		if( !source ) return;
		::WideCharToMultiByte(CP_ACP, 0, source, -1, dest, static_cast<int>(capacity), nullptr, nullptr);
		dest[capacity - 1] = '\0';
	}

	// 共有時のプライバシー保護。ログ送付をためらわせないため、[Debug] RedactPaths=1 の
	// ときはパスやファイル名そのものを書かず、判定に要る特徴だけを残す。
	bool RedactPaths()
	{
		static const bool enabled = []()
		{
			if( !gInjectedModule ) return false;
			char iniPath[MAX_PATH] = {};
			if( !::GetModuleFileNameA(gInjectedModule, iniPath, _countof(iniPath)) ) return false;
			char* dot = strrchr(iniPath, '.');
			if( !dot ) return false;
			strcpy_s(dot, static_cast<size_t>(_countof(iniPath) - (dot - iniPath)), ".ini");
			return ::GetPrivateProfileIntA("Debug", "RedactPaths", 0, iniPath) != 0;
		}();
		return enabled;
	}

	// ログから伏せるのは「利用者フォルダ名」だけにする。実パスを見ないと切り分け
	// できない不具合（全角のユーザー名、長いパス）があるため、フォルダ構成とファイル名は
	// そのまま残し、C:\\Users\\<利用者> の <利用者> だけを同じ長さの別文字にする。
	// ASCII は X、CP932 の全角は「あ」にするので、バイト長・文字数・全角かどうかが保たれる。
	void AppendMaskedSegment( const char* segment, size_t length, std::string& out )
	{
		size_t index = 0;
		while( index < length )
		{
			const unsigned char lead = static_cast<unsigned char>(segment[index]);
			if( ::IsDBCSLeadByteEx(932, lead) && index + 1 < length )
			{
				out += "\x82\xA0"; // CP932 の「あ」
				index += 2;
			}
			else
			{
				out += 'X';
				++index;
			}
		}
	}

	// セグメント境界は CP932 の文字境界で判定する。0x5C は「ソ」「表」などの
	// 2バイト目にも現れるため、バイト単位で区切りを探すと名前の途中で切れる。
	size_t NextSeparator( const std::string& text, size_t start )
	{
		size_t index = start;
		while( index < text.size() )
		{
			const unsigned char ch = static_cast<unsigned char>(text[index]);
			if( ::IsDBCSLeadByteEx(932, ch) && index + 1 < text.size() )
			{
				index += 2;
				continue;
			}
			if( ch == '\\' || ch == '/' ) return index;
			++index;
		}
		return std::string::npos;
	}

	// CP932 の文字境界を守って最後の区切り位置を返す。
	size_t LastSeparator( const char* text )
	{
		if( !text ) return std::string::npos;
		size_t last = std::string::npos;
		size_t index = 0;
		while( text[index] )
		{
			const unsigned char ch = static_cast<unsigned char>(text[index]);
			if( ::IsDBCSLeadByteEx(932, ch) && text[index + 1] )
			{
				index += 2;
				continue;
			}
			if( ch == '\\' || ch == '/' ) last = index;
			++index;
		}
		return last;
	}

	// 伏せる候補は、利用者名・利用者プロファイルの末尾・コンピュータ名。
	// プロファイルの置き場所は C:\\Users とは限らない（D:\\Profiles など）ため、
	// ドライブや親フォルダ名に依存しない一致も見る。
	size_t CollectMaskNames( std::string* names, size_t capacity )
	{
		size_t count = 0;
		const char* variables[] = { "USERNAME", "COMPUTERNAME" };
		for( const char* variable : variables )
		{
			char value[256] = {};
			if( ::GetEnvironmentVariableA(variable, value, _countof(value)) > 0
				&& value[0] && count < capacity )
				names[count++] = value;
		}
		char profile[MAX_PATH] = {};
		if( ::GetEnvironmentVariableA("USERPROFILE", profile, _countof(profile)) > 0 )
		{
			const size_t separator = LastSeparator(profile);
			const char* leaf = separator == std::string::npos ? profile : profile + separator + 1;
			if( leaf[0] && count < capacity ) names[count++] = leaf;
		}
		return count;
	}

	// セグメント単位で走査し、利用者名（とその親が Users のセグメント）だけを伏せる。
	void MaskUserSegments( const std::string& text, std::string& out )
	{
		std::string names[3];
		const size_t nameCount = CollectMaskNames(names, _countof(names));
		std::string previous;
		size_t start = 0;
		while( start <= text.size() )
		{
			const size_t separator = NextSeparator(text, start);
			const size_t end = separator == std::string::npos ? text.size() : separator;
			const std::string segment = text.substr(start, end - start);
			const bool usersChild = _stricmp(previous.c_str(), "Users") == 0
				|| _stricmp(previous.c_str(), "Documents and Settings") == 0;
			bool mask = usersChild
				&& _stricmp(segment.c_str(), "Public") != 0
				&& _stricmp(segment.c_str(), "Default") != 0;
			for( size_t index = 0; !mask && index < nameCount; ++index )
				if( _stricmp(segment.c_str(), names[index].c_str()) == 0 ) mask = true;
			if( !segment.empty() && mask )
				AppendMaskedSegment(segment.c_str(), segment.size(), out);
			else
				out += segment;
			if( separator == std::string::npos ) break;
			out += text[separator];
			previous = segment;
			start = separator + 1;
		}
	}

	// ワイド文字版。LogFailureEventW は UTF-8 に変換してから書き出すため、
	// CP932 の候補名と比較する ANSI 版では全角の利用者名を拾えない。
	void MaskWideSegments( const std::wstring& text, std::wstring& out )
	{
		std::wstring names[3];
		size_t nameCount = 0;
		const wchar_t* variables[] = { L"USERNAME", L"COMPUTERNAME" };
		for( const wchar_t* variable : variables )
		{
			wchar_t value[256] = {};
			if( ::GetEnvironmentVariableW(variable, value, _countof(value)) > 0
				&& value[0] && nameCount < _countof(names) )
				names[nameCount++] = value;
		}
		wchar_t profile[MAX_PATH] = {};
		if( ::GetEnvironmentVariableW(L"USERPROFILE", profile, _countof(profile)) > 0 )
		{
			const wchar_t* leaf = wcsrchr(profile, L'\\');
			leaf = leaf ? leaf + 1 : profile;
			if( leaf[0] && nameCount < _countof(names) ) names[nameCount++] = leaf;
		}

		std::wstring previous;
		size_t start = 0;
		while( start <= text.size() )
		{
			const size_t separator = text.find_first_of(L"\\/", start);
			const size_t end = separator == std::wstring::npos ? text.size() : separator;
			const std::wstring segment = text.substr(start, end - start);
			const bool usersChild = _wcsicmp(previous.c_str(), L"Users") == 0
				|| _wcsicmp(previous.c_str(), L"Documents and Settings") == 0;
			bool mask = usersChild
				&& _wcsicmp(segment.c_str(), L"Public") != 0
				&& _wcsicmp(segment.c_str(), L"Default") != 0;
			for( size_t index = 0; !mask && index < nameCount; ++index )
				if( _wcsicmp(segment.c_str(), names[index].c_str()) == 0 ) mask = true;
			if( !segment.empty() && mask )
			{
				for( const wchar_t ch : segment ) out += ( ch < 0x80 ) ? L'X' : L'\u3042';
			}
			else
				out += segment;
			if( separator == std::wstring::npos ) break;
			out += text[separator];
			previous = segment;
			start = separator + 1;
		}
	}

	void RedactPathText( const char* text, char* out, size_t capacity )
	{
		if( !out || capacity == 0 ) return;
		out[0] = '\0';
		if( !text ) { strcpy_s(out, capacity, "<null>"); return; }
		std::string masked;
		MaskUserSegments(std::string(text), masked);
		strncpy_s(out, capacity, masked.c_str(), _TRUNCATE);
	}

	// どのビルドかをログ単体で確定させるための短いハッシュ（SHA-256 の先頭8バイト）。
	bool ComputeFileHashPrefix( const wchar_t* path, char* out, size_t capacity )
	{
		if( out && capacity ) out[0] = '\0';
		if( !path || !out || capacity < 17 ) return false;
		HANDLE file = ::CreateFileW(path, GENERIC_READ,
			FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
			OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
		if( file == INVALID_HANDLE_VALUE ) return false;
		BCRYPT_ALG_HANDLE algorithm = nullptr;
		BCRYPT_HASH_HANDLE hash = nullptr;
		bool finished = false;
		DWORD hashLength = 0;
		DWORD objectLength = 0;
		DWORD written = 0;
		std::vector<BYTE> object;
		std::vector<BYTE> digest;
		if( BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0
			&& BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH,
				reinterpret_cast<PUCHAR>(&hashLength), sizeof(hashLength), &written, 0) == 0
			&& BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
				reinterpret_cast<PUCHAR>(&objectLength), sizeof(objectLength), &written, 0) == 0 )
		{
			object.resize(objectLength);
			digest.resize(hashLength);
			if( BCryptCreateHash(algorithm, &hash, object.data(), objectLength, nullptr, 0, 0) == 0 )
			{
				std::vector<BYTE> buffer(64 * 1024);
				for(;;)
				{
					DWORD read = 0;
					if( !::ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr) ) break;
					if( read == 0 ) { finished = true; break; }
					if( BCryptHashData(hash, buffer.data(), read, 0) != 0 ) break;
				}
				if( finished && BCryptFinishHash(hash, digest.data(), hashLength, 0) == 0 )
				{
					char hex[17] = {};
					for( DWORD index = 0; index < 8 && index < hashLength; ++index )
						sprintf_s(hex + index * 2, 3, "%02X", digest[index]);
					strcpy_s(out, capacity, hex);
				}
				BCryptDestroyHash(hash);
			}
		}
		if( algorithm ) BCryptCloseAlgorithmProvider(algorithm, 0);
		::CloseHandle(file);
		return out[0] != '\0';
	}

	// "version=a.b.c.d text=[...] bytes=N mtime=YYYY-MM-DDTHH:MM:SS"
	void FormatFileIdentity( const wchar_t* path, char* out, size_t capacity )
	{
		if( !out || capacity == 0 ) return;
		out[0] = '\0';
		if( !path || !path[0] )
		{
			strcpy_s(out, capacity, "version=none text=[none] bytes=0 mtime=none");
			return;
		}
		unsigned long long bytes = 0;
		char stamp[32] = "none";
		WIN32_FILE_ATTRIBUTE_DATA data = {};
		if( ::GetFileAttributesExW(path, GetFileExInfoStandard, &data) )
		{
			bytes = (static_cast<unsigned long long>(data.nFileSizeHigh) << 32) | data.nFileSizeLow;
			FILETIME local = {};
			SYSTEMTIME system = {};
			if( ::FileTimeToLocalFileTime(&data.ftLastWriteTime, &local)
				&& ::FileTimeToSystemTime(&local, &system) )
			{
				sprintf_s(stamp, "%04u-%02u-%02uT%02u:%02u:%02u",
					system.wYear, system.wMonth, system.wDay,
					system.wHour, system.wMinute, system.wSecond);
			}
		}
		char version[64] = "none";
		char text[128] = "none";
		DWORD handle = 0;
		DWORD size = ::GetFileVersionInfoSizeW(path, &handle);
		// 版情報は小さい。ローダーロック内からも呼ばれるため固定長で扱う。
		if( size > 0 && size <= 8192 )
		{
			BYTE buffer[8192] = {};
			if( ::GetFileVersionInfoW(path, 0, size, buffer) )
			{
				VS_FIXEDFILEINFO* fixed = nullptr;
				UINT fixedSize = 0;
				if( ::VerQueryValueW(buffer, L"\\", reinterpret_cast<LPVOID*>(&fixed), &fixedSize)
					&& fixed && fixedSize >= sizeof(*fixed) && fixed->dwSignature == 0xFEEF04BD )
				{
					sprintf_s(version, "%u.%u.%u.%u",
						fixed->dwFileVersionMS >> 16, fixed->dwFileVersionMS & 0xFFFF,
						fixed->dwFileVersionLS >> 16, fixed->dwFileVersionLS & 0xFFFF);
				}
				struct Translation { WORD language; WORD codePage; };
				Translation* translations = nullptr;
				UINT translationSize = 0;
				if( ::VerQueryValueW(buffer, L"\\VarFileInfo\\Translation",
						reinterpret_cast<LPVOID*>(&translations), &translationSize)
					&& translations && translationSize >= sizeof(Translation) )
				{
					wchar_t key[64] = {};
					swprintf_s(key, L"\\StringFileInfo\\%04x%04x\\FileVersion",
						translations[0].language, translations[0].codePage);
					LPWSTR value = nullptr;
					UINT valueSize = 0;
					if( ::VerQueryValueW(buffer, key, reinterpret_cast<LPVOID*>(&value), &valueSize)
						&& value && valueSize > 1 )
						AnsiFromWide(value, text, _countof(text));
				}
			}
		}
		sprintf_s(out, capacity, "version=%s text=[%s] bytes=%llu mtime=%s",
			version, text, bytes, stamp);
	}

	void LogHostBinary()
	{
		wchar_t exe[MAX_PATH] = {};
		if( !HostExecutablePath(exe, _countof(exe)) ) return;
		char identity[384] = {};
		FormatFileIdentity(exe, identity, _countof(identity));
		char detail[1024] = {};
		char exeAnsi[MAX_PATH * 2] = {};
		AnsiFromWide(exe, exeAnsi, _countof(exeAnsi));
		if( RedactPaths() )
		{
			char masked[MAX_PATH * 2] = {};
			RedactPathText(exeAnsi, masked, _countof(masked));
			sprintf_s(detail, "exe=[%s] %s", masked, identity);
		}
		else
			sprintf_s(detail, "exe=[%s] %s", exeAnsi, identity);
		StartupDiagnosticLog("leeyes_binary", detail);
	}

	// どのビルドの inject_dll.dll が入っているかを、利用者に聞かずに特定する。
	void LogInjectedDll()
	{
		wchar_t path[MAX_PATH] = {};
		if( !gInjectedModule
			|| ::GetModuleFileNameW(gInjectedModule, path, _countof(path)) == 0 ) return;
		char identity[384] = {};
		FormatFileIdentity(path, identity, _countof(identity));
		char detail[1024] = {};
		char pathAnsi[MAX_PATH * 2] = {};
		AnsiFromWide(path, pathAnsi, _countof(pathAnsi));
		char digest[17] = {};
		ComputeFileHashPrefix(path, digest, _countof(digest));
		if( RedactPaths() )
		{
			char masked[MAX_PATH * 2] = {};
			RedactPathText(pathAnsi, masked, _countof(masked));
			sprintf_s(detail, "dll=[%s] %s sha256=%s", masked, identity,
				digest[0] ? digest : "?");
		}
		else
			sprintf_s(detail, "dll=[%s] %s sha256=%s", pathAnsi, identity,
				digest[0] ? digest : "?");
		StartupDiagnosticLog("dll_binary", detail);
	}

	// Leeyes のフォルダにある .spi を、版・サイズ・更新時刻つきで列挙する。
	// [Archive] FileName の指定が実在するかも記録する。
	void LogSpiInventory( const char* archivePlugin )
	{
		wchar_t exe[MAX_PATH] = {};
		if( !HostExecutablePath(exe, _countof(exe)) ) return;
		wchar_t* slash = wcsrchr(exe, L'\\');
		if( !slash ) return;
		slash[1] = L'\0';
		const std::wstring directory(exe);
		const std::wstring pattern = directory + L"*.spi";
		WIN32_FIND_DATAW data = {};
		HANDLE find = ::FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &data,
			FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
		int count = 0;
		if( find != INVALID_HANDLE_VALUE )
		{
			do
			{
				if( data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY ) continue;
				const size_t length = wcslen(data.cFileName);
				if( length < 4 || _wcsicmp(data.cFileName + length - 4, L".spi") != 0 ) continue;
				if( count >= 64 ) break;
				++count;
				char name[260] = {};
				AnsiFromWide(data.cFileName, name, _countof(name));
				char identity[384] = {};
				FormatFileIdentity((directory + data.cFileName).c_str(), identity, _countof(identity));
				char detail[1024] = {};
				sprintf_s(detail, "name=[%s] %s", name, identity);
				StartupDiagnosticLog("spi_file", detail);
			}
			while( ::FindNextFileW(find, &data) );
			::FindClose(find);
		}
		char archive[64] = "none";
		int archivePresent = 0;
		if( archivePlugin && archivePlugin[0] )
		{
			strncpy_s(archive, archivePlugin, _countof(archive) - 1);
			wchar_t wide[MAX_PATH] = {};
			if( ::MultiByteToWideChar(CP_ACP, 0, archivePlugin, -1, wide, _countof(wide)) > 0
				&& ::GetFileAttributesW((directory + wide).c_str()) != INVALID_FILE_ATTRIBUTES )
				archivePresent = 1;
		}
		char summary[256] = {};
		sprintf_s(summary, "count=%d archive=[%s] archive_present=%d", count, archive, archivePresent);
		StartupDiagnosticLog("spi_inventory", summary);
	}

	// Susie プラグインが実際にロードされた時点の記録（ローダー経由）。
	void LogSpiLoad( const wchar_t* requested, HMODULE module )
	{
		if( !requested || ::InterlockedCompareExchange(&gStartupDiagnosticEnabled, 0, 0) == 0 )
			return;
		const wchar_t* leaf = wcsrchr(requested, L'\\');
		leaf = leaf ? leaf + 1 : requested;
		const size_t length = wcslen(leaf);
		if( length < 4 || _wcsicmp(leaf + length - 4, L".spi") != 0 ) return;
		wchar_t path[MAX_PATH] = {};
		if( module ) ::GetModuleFileNameW(module, path, _countof(path));
		char name[260] = {};
		AnsiFromWide(leaf, name, _countof(name));
		char identity[384] = {};
		FormatFileIdentity(path[0] ? path : leaf, identity, _countof(identity));
		char detail[1024] = {};
		sprintf_s(detail, "name=[%s] base=0x%08lX %s", name,
			static_cast<unsigned long>(reinterpret_cast<ULONG_PTR>(module)), identity);
		StartupDiagnosticLog("spi_loaded", detail);
	}

	// 例外発生アドレスがどのモジュール（.spi を含む）のものかを1行で表す。
	void FormatAddressModule( ULONG_PTR address, char* out, size_t capacity )
	{
		if( !out || capacity == 0 ) return;
		out[0] = '\0';
		if( !address ) return;
		HMODULE module = nullptr;
		if( !::GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
				| GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
				reinterpret_cast<LPCSTR>(address), &module) || !module ) return;
		char modulePath[MAX_PATH] = {};
		if( !::GetModuleFileNameA(module, modulePath, _countof(modulePath)) ) return;
		const char* leaf = strrchr(modulePath, '\\');
		leaf = leaf ? leaf + 1 : modulePath;
		sprintf_s(out, capacity, "%.80s+0x%lX", leaf,
			static_cast<unsigned long>(address - reinterpret_cast<ULONG_PTR>(module)));
	}
}
#endif

// 起動診断以外のログ（失敗ログ・プラグイン集計）からも使えるようにする。
extern "C" int StartupDiagnosticRedactPathsEnabled()
{
#if UNICODEHACK_STARTUP_DIAGNOSTICS
	return StartupInventory::RedactPaths() ? 1 : 0;
#else
	return 0;
#endif
}

extern "C" void StartupDiagnosticRedactPathText( const char* text, char* out, size_t capacity )
{
#if UNICODEHACK_STARTUP_DIAGNOSTICS
	StartupInventory::RedactPathText(text, out, capacity);
#else
	if( out && capacity ) out[0] = '\0';
	(void)text;
#endif
}

#if UNICODEHACK_PLUGIN_DEBUG
namespace SusieAM00
{
void LogFailureEvent( const char* api, const char* module, LPCSTR input,
	int firstResult, int finalResult );
void LogFailureEventW( const char* api, const char* module, LPCWSTR input,
	int firstResult, int finalResult );
}
#endif

namespace Utility
{
	std::map<std::string, std::wstring> gWidePathCache;
	std::mutex gWidePathCacheMutex;
	std::map<std::string, std::wstring> gSyntheticPathAliases;
	std::mutex gSyntheticPathAliasesMutex;
	std::map<std::string, std::wstring> gSyntheticLeafAliases;
	std::map<std::wstring, std::string> gFullyAsciiAliasCache;
	std::mutex gFullyAsciiAliasCacheMutex;
	std::map<std::wstring, std::string> gPrivateDirectoryAliasCache;
	std::mutex gPrivateDirectoryAliasCacheMutex;
	// ANSI Leeyes controls cannot carry every Unicode filename.  Keep a
	// process-local reverse map for names that lost characters during CP932
	// conversion so the drawing hook can send the original UTF-16 name to the
	// Unicode window implementation. Conflicting spellings are marked ambiguous
	// because the same lossy basename can legitimately occur in different directories.
	struct LossyDisplayValue
	{
		std::wstring wide;
		bool ambiguous = false;
	};
	std::map<std::string, LossyDisplayValue> gLossyDisplayNames;
	std::mutex gLossyDisplayNamesMutex;
	std::atomic<bool> gHasBestFitDisplayNames(false);

	void RememberLossyDisplayName( const std::string& ansi, const std::wstring& wide,
		bool allowBestFit = false )
	{
		if( ansi.empty() || wide.empty()
			|| (!allowBestFit && ansi.find('?') == std::string::npos) ) return;
		if( allowBestFit ) gHasBestFitDisplayNames.store(true, std::memory_order_release);
		std::lock_guard<std::mutex> lock(gLossyDisplayNamesMutex);
		auto remember = [&]( const std::string& key, const std::wstring& value )
		{
			if( key.empty() ) return;
			// A one-byte lossy spelling such as "?" is too ambiguous to use as a
			// standalone display key: it also occurs in ordinary status/error text.
			// Full paths remain eligible, and longer names still cover the list
			// entries for which this map is intended.
			if( key.find_first_of("\\/") == std::string::npos
				&& (key.size() < 2 || key.find_first_not_of('?') == std::string::npos) ) return;
			// Repeated conversions of the same name are harmless. If two different
			// Unicode names collapse to one ANSI spelling, mark that spelling
			// ambiguous instead of letting whichever conversion happened last win.
			auto existing = gLossyDisplayNames.find(key);
			if( existing == gLossyDisplayNames.end() )
			{
				LossyDisplayValue item;
				item.wide = value;
				gLossyDisplayNames[key] = item;
			}
			else if( existing->second.wide != value )
				existing->second.ambiguous = true;
		};
		remember(ansi, wide);
		auto slash = ansi.find_last_of("\\/");
		auto wideSlash = wide.find_last_of(L"\\/");
		if( slash != std::string::npos && wideSlash != std::wstring::npos )
			remember(ansi.substr(slash + 1), wide.substr(wideSlash + 1));
	}

bool HasBestFitDisplayNames()
{
	return gHasBestFitDisplayNames.load(std::memory_order_acquire);
}

bool IsBestFitConversion( const std::wstring& wide, const std::string& ansi )
{
	if( wide.empty() || ansi.empty() || ansi.find('?') != std::string::npos ) return false;
	int length = ::MultiByteToWideChar( 932, 0, ansi.c_str(), -1, nullptr, 0 );
	if( length <= 0 ) return false;
	std::vector<wchar_t> roundTrip((size_t)length);
	if( ::MultiByteToWideChar( 932, 0, ansi.c_str(), -1,
		roundTrip.data(), length ) <= 0 ) return false;
	return std::wstring(roundTrip.data()) != wide;
}

	bool IsDisplayNameBoundary( unsigned char ch )
	{
		return std::isspace(ch) != 0 || strchr("\\/:,;=[](){}<>\"'", ch) != nullptr;
	}

	bool LookupLossyDisplayName( LPCSTR text, int length, std::wstring& wide,
		bool allowEmbeddedPath = false, bool allowEmbeddedName = false )
	{
		if( !text ) return false;
		std::string key(text, length < 0 ? strlen(text) : (size_t)length);
		std::lock_guard<std::mutex> lock(gLossyDisplayNamesMutex);
		auto found = gLossyDisplayNames.find(key);
		if( found != gLossyDisplayNames.end() && !found->second.ambiguous )
		{
			wide = found->second.wide;
			return true;
		}
		// Best-fit entries are used for exact filename/path matches only. The
		// embedded fallback is intentionally restricted to '?'-damaged text so
		// ordinary prose containing a representable punctuation mark cannot scan
		// or accidentally match the display map.
		if( key.find('?') == std::string::npos ) return false;

		// Only path-bearing text may use an embedded replacement.  The previous
		// unrestricted search could replace an unrelated question mark or status
		// message with a remembered filename.  Basename keys are exact-match only;
		// embedded matching is restricted to complete path components.
		if( (!allowEmbeddedPath && !allowEmbeddedName)
			|| (!allowEmbeddedPath && key.find_first_of("\\/") != std::string::npos) ) return false;
		size_t bestPos = std::string::npos;
		size_t bestLength = 0;
		std::wstring bestValue;
		for( const auto& candidate : gLossyDisplayNames )
		{
			if( candidate.second.ambiguous ) continue;
			if( candidate.first.size() <= bestLength ) continue;
			bool candidateHasPath = candidate.first.find_first_of("\\/") != std::string::npos;
			if( candidateHasPath ? !allowEmbeddedPath : !allowEmbeddedName ) continue;
			size_t pos = key.find(candidate.first);
			if( pos == std::string::npos ) continue;
			bool leftBoundary = pos == 0 || IsDisplayNameBoundary((unsigned char)key[pos - 1]);
			size_t end = pos + candidate.first.size();
			bool rightBoundary = end == key.size() || IsDisplayNameBoundary((unsigned char)key[end]);
			if( !leftBoundary || !rightBoundary ) continue;
			bestPos = pos;
			bestLength = candidate.first.size();
			bestValue = candidate.second.wide;
		}
		if( bestPos == std::string::npos ) return false;

		auto decode = []( const char* source, size_t count, std::wstring& result ) -> bool
		{
			if( count == 0 ) return true;
			int required = ::MultiByteToWideChar(932, 0, source, (int)count, nullptr, 0);
			if( required <= 0 ) return false;
			std::wstring converted((size_t)required, L'\0');
			if( ::MultiByteToWideChar(932, 0, source, (int)count,
				&converted[0], required) != required ) return false;
			result += converted;
			return true;
		};
		std::wstring result;
		if( !decode(key.data(), bestPos, result) ) return false;
		result += bestValue;
		if( !decode(key.data() + bestPos + bestLength,
			key.size() - bestPos - bestLength, result) ) return false;
		wide.swap(result);
		return true;
	}

	// A Unicode GDI call may receive the already-lossy CP932 spelling through a
	// W wrapper. Convert that spelling back to the same key used by the ANSI
	// enumeration map before looking up the original UTF-16 name.
	bool LookupLossyDisplayNameW( LPCWSTR text, int length, std::wstring& wide,
		bool allowEmbeddedPath = false, bool allowEmbeddedName = false )
	{
		if( !text ) return false;
		int wideLength = length < 0 ? (int)wcslen(text) : length;
		if( wideLength <= 0 ) return false;
		int ansiLength = ::WideCharToMultiByte(932, 0, text, wideLength,
			nullptr, 0, nullptr, nullptr);
		if( ansiLength <= 0 ) return false;
		std::string ansi((size_t)ansiLength, '\0');
		if( ::WideCharToMultiByte(932, 0, text, wideLength, &ansi[0], ansiLength,
			nullptr, nullptr) != ansiLength ) return false;
		return LookupLossyDisplayName(ansi.data(), ansiLength, wide,
			allowEmbeddedPath, allowEmbeddedName);
	}

	bool HasSyntheticAlias( const std::string& path )
	{
		return path.find("\\~u") != std::string::npos;
	}

	void RememberSyntheticPathAlias( const std::string& aliasPath, const std::wstring& realPath )
	{
		if( aliasPath.empty() || realPath.empty() ) return;
	std::lock_guard<std::mutex> lock(gSyntheticPathAliasesMutex);
	gSyntheticPathAliases[aliasPath] = realPath;
	auto slash = aliasPath.find_last_of('\\');
	if( slash != std::string::npos && slash + 1 < aliasPath.size() )
		gSyntheticLeafAliases[aliasPath.substr(slash + 1)] = realPath;
	}

	bool LookupSyntheticPathAlias( const std::string& aliasPath, std::wstring& realPath )
	{
		if( !HasSyntheticAlias(aliasPath) ) return false;
	std::lock_guard<std::mutex> lock(gSyntheticPathAliasesMutex);
	auto it = gSyntheticPathAliases.find( aliasPath );
	if( it != gSyntheticPathAliases.end() )
	{
		realPath = it->second;
		return true;
	}
	auto slash = aliasPath.find_last_of('\\');
	if( slash == std::string::npos || slash + 1 >= aliasPath.size() ) return false;
	auto leaf = gSyntheticLeafAliases.find(aliasPath.substr(slash + 1));
	if( leaf == gSyntheticLeafAliases.end() ) return false;
	realPath = leaf->second;
	return true;
}

	const char* GetPathDebugLogPath()
	{
		static const std::string path = []()
		{
			std::string result;
			char modulePath[MAX_PATH] = {};
			if( gInjectedModule && ::GetModuleFileNameA(gInjectedModule, modulePath, MAX_PATH) )
			{
				char* slash = strrchr( modulePath, '\\' );
				if( slash )
				{
					*(slash + 1) = '\0';
					result = modulePath;
					result += "_path_debug.txt";
				}
			}
			if( result.empty() ) result = "_path_debug.txt";
			return result;
		}();
		return path.c_str();
	}

	const char* GetFailureDebugLogPath()
	{
		static const std::string path = []()
		{
			std::string result;
			char modulePath[MAX_PATH] = {};
			if( gInjectedModule && ::GetModuleFileNameA(gInjectedModule, modulePath, MAX_PATH) )
			{
				char* slash = strrchr( modulePath, '\\' );
				if( slash )
				{
					*(slash + 1) = '\0';
					result = modulePath;
					result += "inject_dll_failure_debug.txt";
				}
			}
			if( result.empty() ) result = "inject_dll_failure_debug.txt";
			return result;
		}();
		return path.c_str();
	}

	bool gDebugLogEnabled = false;
	bool gFailureLogEnabled = false;
	static thread_local bool gOpeningDebugLog = false;

	bool OpenDebugLog( FILE** log )
	{
		if( !gDebugLogEnabled || !log || gOpeningDebugLog ) return false;
		gOpeningDebugLog = true;
		errno_t result = fopen_s( log, GetPathDebugLogPath(), "a" );
		gOpeningDebugLog = false;
		return result == 0 && *log;
	}

	bool OpenFailureLog( FILE** log )
	{
		if( !gFailureLogEnabled || !log || gOpeningDebugLog ) return false;
		gOpeningDebugLog = true;
		errno_t result = fopen_s( log, GetFailureDebugLogPath(), "a" );
		gOpeningDebugLog = false;
		return result == 0 && *log;
	}

	// Leeyes and the old Susie APIs remain MAX_PATH/ANSI based, but the real
	// filesystem operations can still use Windows extended-length paths. Keep
	// the \"\\?\\\" prefix internal so it never leaks into the UI or plugins.
	std::wstring ToExtendedPath( const std::wstring& path )
	{
		if( path.empty() || path.compare(0, 4, L"\\\\?\\") == 0
			|| path.compare(0, 4, L"\\??\\") == 0 || path.compare(0, 4, L"\\\\.\\") == 0 ) return path;
		if( path.size() < 248 ) return path;
		if( path.compare(0, 2, L"\\\\") == 0 )
			return L"\\\\?\\UNC\\" + path.substr(2);
		if( path.size() >= 3 && path[1] == L':'
			&& (path[2] == L'\\' || path[2] == L'/') )
			return L"\\\\?\\" + path;
		return path;
	}

	DWORD GetFileAttributesWLong( const std::wstring& path )
	{
		auto extended = ToExtendedPath(path);
		return ::GetFileAttributesW( extended.c_str() );
	}

	BOOL GetFileAttributesExWLong( const std::wstring& path, GET_FILEEX_INFO_LEVELS level, LPVOID info )
	{
		auto extended = ToExtendedPath(path);
		return ::GetFileAttributesExW( extended.c_str(), level, info );
	}

	HANDLE FindFirstFileWLong( const std::wstring& pattern, LPWIN32_FIND_DATAW findData )
	{
		auto extended = ToExtendedPath(pattern);
		return ::FindFirstFileW( extended.c_str(), findData );
	}

	HANDLE CreateFileWLong( const std::wstring& path, DWORD desiredAccess, DWORD shareMode,
		LPSECURITY_ATTRIBUTES security, DWORD creationDisposition, DWORD flags, HANDLE templateFile )
	{
		auto extended = ToExtendedPath(path);
		return ::CreateFileW( extended.c_str(), desiredAccess, shareMode, security,
			creationDisposition, flags, templateFile );
	}

	BOOL CreateHardLinkWLong( const std::wstring& linkPath, const std::wstring& existingPath )
	{
		auto extendedLink = ToExtendedPath(linkPath);
		auto extendedExisting = ToExtendedPath(existingPath);
		return ::CreateHardLinkW( extendedLink.c_str(), extendedExisting.c_str(), NULL );
	}

	std::wstring GetShortPathWLong( const std::wstring& path )
	{
		auto extended = ToExtendedPath(path);
		std::vector<wchar_t> buffer(MAX_PATH, L'\0');
		DWORD length = ::GetShortPathNameW( extended.c_str(), buffer.data(), (DWORD)buffer.size() );
		if( length == 0 ) return std::wstring();
		if( length >= buffer.size() )
		{
			buffer.assign(length + 1, L'\0');
			length = ::GetShortPathNameW( extended.c_str(), buffer.data(), (DWORD)buffer.size() );
			if( length == 0 || length >= buffer.size() ) return std::wstring();
		}
		std::wstring result(buffer.data(), length);
		if( result.compare(0, 8, L"\\\\?\\UNC\\") == 0 ) result = L"\\\\" + result.substr(8);
		else if( result.compare(0, 4, L"\\\\?\\") == 0 ) result.erase(0, 4);
		return result;
	}

	bool ResolveAnsiPathCollision( const std::string& ansiPath, std::wstring& resolved,
		bool preserveFinalMask = false );
	
// Issue #12 Plan A helpers (defined later in this namespace).
// Display restoration without an ANSI round trip: the drawing code receives the
// substituted wide name (U+FF0F), so the pair is kept in wide form as well.
// Full paths are matched first.  A bare file name is only used while it maps to a
// single original spelling, so two folders with the same substituted name cannot
// steal each other's restoration.  Both maps are bounded.
std::map<std::wstring, std::wstring> gSubstitutedWidePaths;
std::map<std::wstring, std::wstring> gSubstitutedWideLeaves;
std::set<std::wstring> gAmbiguousSubstitutedLeaves;
std::mutex gSubstitutedWideMutex;
const size_t kSubstitutedWideLimit = 4096;

void RememberSubstitutedWide( const std::wstring& substituted, const std::wstring& original )
{
	if( substituted.empty() || original.empty() || substituted == original ) return;
	std::lock_guard<std::mutex> lock( gSubstitutedWideMutex );
	if( gSubstitutedWidePaths.size() >= kSubstitutedWideLimit && !gSubstitutedWidePaths.empty() )
		gSubstitutedWidePaths.erase( gSubstitutedWidePaths.begin() );
	gSubstitutedWidePaths[substituted] = original;

	const size_t slash = substituted.find_last_of( L"\\/" );
	const size_t wideSlash = original.find_last_of( L"\\/" );
	if( slash == std::wstring::npos || wideSlash == std::wstring::npos ) return;
	const std::wstring leaf = substituted.substr( slash + 1 );
	const std::wstring originalLeaf = original.substr( wideSlash + 1 );
	auto existing = gSubstitutedWideLeaves.find( leaf );
	if( existing != gSubstitutedWideLeaves.end() )
	{
		if( existing->second == originalLeaf ) return;
		// Two different originals share this leaf: do not guess any more.
		gSubstitutedWideLeaves.erase( existing );
		if( gAmbiguousSubstitutedLeaves.size() >= kSubstitutedWideLimit
			&& !gAmbiguousSubstitutedLeaves.empty() )
			gAmbiguousSubstitutedLeaves.erase( gAmbiguousSubstitutedLeaves.begin() );
		gAmbiguousSubstitutedLeaves.insert( leaf );
		return;
	}
	if( gAmbiguousSubstitutedLeaves.count( leaf ) ) return;
	if( gSubstitutedWideLeaves.size() >= kSubstitutedWideLimit && !gSubstitutedWideLeaves.empty() )
		gSubstitutedWideLeaves.erase( gSubstitutedWideLeaves.begin() );
	gSubstitutedWideLeaves[leaf] = originalLeaf;
}

bool LookupSubstitutedWide( LPCWSTR text, int length, std::wstring& original )
{
	if( !text ) return false;
	std::wstring key( text, length < 0 ? wcslen( text ) : static_cast<size_t>( length ) );
	while( !key.empty() && ( key.back() == L' ' || key.back() == L'\0' ) ) key.pop_back();
	if( key.empty() ) return false;
	std::lock_guard<std::mutex> lock( gSubstitutedWideMutex );
	auto found = gSubstitutedWidePaths.find( key );
	if( found != gSubstitutedWidePaths.end() )
	{
		original = found->second;
		return true;
	}
	if( key.find_first_of( L"\\/" ) != std::wstring::npos ) return false;
	found = gSubstitutedWideLeaves.find( key );
	if( found == gSubstitutedWideLeaves.end() ) return false;
	original = found->second;
	return true;
}

bool ReadSubstituteSetting();
bool HasSubstitutedName( const std::string& ansiPath );
std::wstring RevertSubstitutedLeaf( const std::wstring& leaf );
int SubstituteWide( const wchar_t* input, int length, wchar_t* output );
void RememberSubstitutedWide( const std::wstring& substituted, const std::wstring& original );
bool LookupSubstitutedWide( LPCWSTR text, int length, std::wstring& original );

std::wstring GetWidePath( std::string Path )
{
	// Some callers (including Susie/WIC paths) pass an extended-length prefix
	// through an ANSI API. It is an internal filesystem notation, not part of
	// the ANSI path that this resolver should decode.
	if( Path.compare(0, 8, "\\\\?\\UNC\\") == 0 )
		Path = "\\\\" + Path.substr(8);
	else if( Path.compare(0, 4, "\\\\?\\") == 0 )
		Path.erase(0, 4);

	std::wstring syntheticPath;
	if( LookupSyntheticPathAlias(Path, syntheticPath) ) return syntheticPath;

	const bool substitutedName = Utility::ReadSubstituteSetting()
		&& Utility::HasSubstitutedName( Path );
	if( Path.find('?') != std::string::npos || substitutedName )
	{
		std::lock_guard<std::mutex> lock(gWidePathCacheMutex);
		auto it = gWidePathCache.find( Path );
		if( it != gWidePathCache.end() ) return it->second;
	}

	// A CP932 conversion can turn an actual Unicode name into both '?' and a
	// best-fit spelling such as U+00B7 -> U+30FB. Resolve those lossy paths
	// against the real directory entries before the legacy wildcard fallback
	// can return only a parent directory or the first unrelated match.
	std::wstring collisionPath;
	if( ( Path.find('?') != std::string::npos || substitutedName )
		&& Path.find('*') == std::string::npos )
	{
		if( !ResolveAnsiPathCollision(Path, collisionPath) ) return std::wstring();
		std::lock_guard<std::mutex> lock(gWidePathCacheMutex);
		gWidePathCache[Path] = collisionPath;
		return collisionPath;
	}

	std::wstring settled_path ;
	std::string tmp;
	wchar_t wide_file_name[MAX_PATH]={};
	bool unknown_code_found = false;

	tmp .reserve( Path.size() );
	settled_path .reserve( MAX_PATH );
	for( size_t pos = 0; pos < Path.size(); ++pos )
	{
		const char current = Path[pos];
		if(current == '?' ){ unknown_code_found = true; }
		if( isleadbyte( static_cast<BYTE>(current) ) )
		{
			tmp.push_back( current );
			// A malformed ANSI path can end with a lead byte. Do not advance
			// past end() and dereference it; preserve the unresolved byte as a
			// wildcard so the normal Unicode lookup can still try to recover it.
			if( pos + 1 >= Path.size() )
			{
				tmp.push_back( '?' );
				unknown_code_found = true;
			}
			else
			{
				tmp.push_back( Path[++pos] );
			}
			continue;
		}
		else
		{
			if( static_cast<signed char>(current) < 0 )
			{
				tmp.push_back( '?');
			}
			else
			{
				tmp.push_back( current );
			}
		}
		if( current == '\\' )
		{
			if( unknown_code_found )
			{//�f�B���N�g���������j�R�[�h
				auto len = ::MultiByteToWideChar(932, 0, tmp.data(), tmp.size()+1 , wide_file_name, MAX_PATH ) ;
				if( len )
				{
					std::wstring indefinite_path( settled_path  );
					indefinite_path.append(wide_file_name );
					indefinite_path.pop_back();
					indefinite_path.push_back(L'.');

					_WIN32_FIND_DATAW FindData={};
					HANDLE hFind = FindFirstFileWLong(indefinite_path, &FindData);
					if( hFind != INVALID_HANDLE_VALUE )
					{
						do
						{
							if( FindData.cFileName[0] != L'.' )//?��������[.],[..]�Ƃ������|����
							{
								settled_path .append( FindData.cFileName );
								settled_path .push_back(L'\\' );
								break;
							}
						}	while(
							#if UNICODEHACK_PATH_DEBUG
							(++EnumerationDiagnostic::pathResolutionNext, true) &&
							#endif
							::FindNextFileW( hFind, &FindData ) );
						::FindClose( hFind );
					}
				}
				unknown_code_found = false;
			}
			else
			{
				auto len = ::MultiByteToWideChar(932, 0, tmp.data(), tmp.size()+1 , wide_file_name, MAX_PATH );
				if(len )
				{
					settled_path .append( wide_file_name  );
				}
			}
			tmp.clear();
		}
	}

	if( unknown_code_found )
	{//�t�@�C���������j�R�[�h
		if(::MultiByteToWideChar(932, 0, tmp.data(), tmp.size()+1 , wide_file_name, MAX_PATH ))
		{
			std::wstring indefinite_path( settled_path  );
			indefinite_path.append(wide_file_name );
			_WIN32_FIND_DATAW FindData={};
			HANDLE hFind = FindFirstFileWLong(indefinite_path, &FindData);
			if( hFind != INVALID_HANDLE_VALUE )
			{			
				settled_path .append( FindData.cFileName );
				FindClose( hFind );
			}
			else
			{//�T���Q�[�g�y�A�Ƃ����Ƃ���������?
				//short name
			}
		}
		unknown_code_found = false;
	}
	else
	{
		if(::MultiByteToWideChar(932, 0, tmp.data(), tmp.size()+1 , wide_file_name, MAX_PATH ))
		{
			settled_path .append( wide_file_name );
		}
	}	
	bool hasHighByte = false;
	for( const unsigned char ch : Path )
	{
		if( ch >= 0x80 ) { hasHighByte = true; break; }
	}
	if( hasHighByte && Path.find_first_of("*?") == std::string::npos
		&& GetFileAttributesWLong(settled_path) == INVALID_FILE_ATTRIBUTES
		&& ResolveAnsiPathCollision(Path, collisionPath) )
		return collisionPath;

	if( Path.find('?') != std::string::npos && settled_path.find(L'?') == std::wstring::npos )
	{
		std::lock_guard<std::mutex> lock(gWidePathCacheMutex);
		gWidePathCache[Path] = settled_path;
	}
	return settled_path ;
}

// Some volumes have 8.3 short name generation disabled (fsutil 8dot3name), in which case
// GetShortPathNameW can never help. As a fallback that works on any NTFS volume regardless
// of that setting, create a stable ASCII-safe alias next to the real item - a directory
// junction for folders, a hard link for files - and use that instead. The alias is reused
// on subsequent calls (named deterministically from a hash of the real path) rather than
// recreated every time.
uint64_t FnvHash( const std::wstring& s )
{
	uint64_t h = 1469598103934665603ULL;
	for( auto ch : s )
	{
		h ^= (uint16_t)ch;
		h *= 1099511628211ULL;
	}
	return h;
}

bool DirectoryJunctionExists( const std::wstring& path )
{
	DWORD attrs = GetFileAttributesWLong( path );
	return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT);
}

#pragma pack(push, 1)
struct ReparseMountPointBuffer
{
	DWORD ReparseTag;
	WORD ReparseDataLength;
	WORD Reserved;
	WORD SubstituteNameOffset;
	WORD SubstituteNameLength;
	WORD PrintNameOffset;
	WORD PrintNameLength;
	WCHAR PathBuffer[1024];
};
#pragma pack(pop)

bool CreateDirectoryJunction( const std::wstring& linkPath, const std::wstring& targetPath )
{
	if( linkPath.empty() || targetPath.empty() ) return false;
	std::wstring substituteName = L"\\??\\" + targetPath;
	if( !substituteName.empty() && substituteName.back() != L'\\' ) substituteName += L'\\';
	std::wstring printName = targetPath;
	if( !printName.empty() && printName.back() != L'\\' ) printName += L'\\';

	// The mount-point reparse format stores both names in a fixed WCHAR array
	// and uses WORD byte lengths. Validate before creating the directory so an
	// overlong target cannot reach either memcpy below or leave an unusable alias.
	const size_t substituteChars = substituteName.size();
	const size_t printChars = printName.size();
	const size_t totalChars = substituteChars + 1 + printChars + 1;
	if( substituteChars > 0xFFFFu / sizeof(WCHAR)
		|| printChars > 0xFFFFu / sizeof(WCHAR)
		|| totalChars > 1024 ) return false;
	const size_t substituteBytes = substituteChars * sizeof(WCHAR);
	const size_t printBytes = printChars * sizeof(WCHAR);
	const size_t reparseDataLength = 8 + substituteBytes + sizeof(WCHAR)
		+ printBytes + sizeof(WCHAR);
	if( reparseDataLength > 0xFFFFu ) return false;

	ReparseMountPointBuffer buf = {};
	bool createdDirectory = false;
	if( !::CreateDirectoryW( linkPath.c_str(), NULL ) )
	{
		if( ::GetLastError() != ERROR_ALREADY_EXISTS ) return false;
	}
	else createdDirectory = true;
	HANDLE hDir = CreateFileWLong( linkPath, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
		FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL );
	if( hDir == INVALID_HANDLE_VALUE )
	{
		if( createdDirectory ) ::RemoveDirectoryW( linkPath.c_str() );
		return false;
	}

	buf.ReparseTag = 0xA0000003; // IO_REPARSE_TAG_MOUNT_POINT
	buf.SubstituteNameOffset = 0;
	buf.SubstituteNameLength = (WORD)substituteBytes;
	buf.PrintNameOffset = buf.SubstituteNameLength + sizeof(WCHAR);
	buf.PrintNameLength = (WORD)printBytes;
	buf.ReparseDataLength = (WORD)reparseDataLength;

	memcpy( buf.PathBuffer, substituteName.c_str(), buf.SubstituteNameLength + sizeof(WCHAR) );
	memcpy( (BYTE*)buf.PathBuffer + buf.PrintNameOffset, printName.c_str(), buf.PrintNameLength + sizeof(WCHAR) );

	DWORD bytesReturned = 0;
	BOOL ok = ::DeviceIoControl( hDir, 0x000900A4 /*FSCTL_SET_REPARSE_POINT*/, &buf,
		buf.ReparseDataLength + 8, NULL, 0, &bytesReturned, NULL );
	::CloseHandle( hDir );
	if( !ok && createdDirectory ) ::RemoveDirectoryW( linkPath.c_str() );
	return ok != 0;
}

// Returns a stable synthetic ANSI path for Path and remembers the mapping.
// Path must already be a fully resolved, existing wide path. No filesystem
// link is created here; the A-file hooks resolve this synthetic path back to
// the real Unicode path.
std::string GetOrCreateAsciiAlias( const std::wstring& Path, const std::string& parentAnsi = std::string() )
{
	DWORD attrs = GetFileAttributesWLong( Path );
	if( attrs == INVALID_FILE_ATTRIBUTES ) return std::string();
	bool isDirectory = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

	auto slashPos = Path.find_last_of( L'\\' );
	std::wstring parentDir = (slashPos == std::wstring::npos) ? L"" : Path.substr( 0, slashPos );
	std::wstring nameOnly = (slashPos == std::wstring::npos) ? Path : Path.substr( slashPos + 1 );

	std::wstring ext;
	auto dotPos = nameOnly.find_last_of( L'.' );
	if( !isDirectory && dotPos != std::wstring::npos ) ext = nameOnly.substr( dotPos );

	wchar_t aliasHash[32] = {};
	swprintf_s( aliasHash, L"~u%016llx", FnvHash( Path ) );
	const std::wstring aliasName = std::wstring(aliasHash) + ext;
	if( aliasName.size() >= MAX_PATH ) return std::string();
	std::wstring aliasPath = parentDir + L"\\" + aliasName;

	// Convert the short synthetic leaf by itself. Converting the complete real
	// path through a MAX_PATH-sized buffer fails precisely for the long names
	// this fallback is meant to repair.
	char aliasLeaf[MAX_PATH] = {};
	if( !WideCharToMultiByte( 932, 0, aliasName.c_str(), -1, aliasLeaf, MAX_PATH, 0, 0 ) )
		return std::string();
	std::string leafAnsi = aliasLeaf;
	std::string aliasAnsi;
	if( !parentAnsi.empty() )
	{
		aliasAnsi = parentAnsi + "\\" + leafAnsi;
	}
	else
	{
		char mbcs_name[MAX_PATH] = {};
		WideCharToMultiByte( 932, 0, aliasPath.c_str(), -1, mbcs_name, MAX_PATH, 0, 0 );
		aliasAnsi = mbcs_name;
		if( aliasAnsi.empty() ) return std::string();
	}
	RememberSyntheticPathAlias( aliasAnsi, Path );
	return aliasAnsi;
}

bool WideToCP932( const std::wstring& path, std::string& result )
{
	char buffer[MAX_PATH * 4] = {};
	BOOL usedDefault = FALSE;
	int length = ::WideCharToMultiByte( 932, WC_NO_BEST_FIT_CHARS, path.c_str(), -1,
		buffer, sizeof(buffer), "?", &usedDefault );
	if( length <= 0 || usedDefault ) return false;
	result.assign( buffer, length - 1 );
	return true;
}

bool HasAnsiPathLengthIssue( const std::string& path )
{
	// Leeyes and the legacy plugin ABI use MAX_PATH-sized ANSI buffers. Keep a
	// byte for the terminating NUL and route longer paths through an alias.
	return path.size() >= MAX_PATH - 1;
}

bool HasAnsiPathLengthIssue( LPCSTR path )
{
	return path && strlen(path) >= MAX_PATH - 1;
}

// Issue #12: characters that CP932 cannot represent (for example the look-alike
// slash U+29F8) are converted to '?', which makes the name ambiguous: Leeyes
// keeps that damaged ANSI name internally, so its thumbnail bookkeeping (and the
// rename dialog) sees '?' while the real file has the original character.
//
// Plan A: on the ANSI conversion boundary, rewrite such characters to a
// representable stand-in (U+29F8 -> U+FF0F FULLWIDTH SOLIDUS).  Leeyes then has a
// unique, representable name, and the file API layer maps the stand-in back to
// the real directory entry.  Disabled by default.
struct AnsiSubstitution
{
	wchar_t from;
	wchar_t to;
	const char* utf8From;   // only used for diagnostics
};

const AnsiSubstitution kAnsiSubstitutions[] =
{
	{ L'\x29F8', L'\xFF0F', "U+29F8" },
};

bool ReadSubstituteSetting()
{
	static volatile LONG cached = -1;
	LONG value = ::InterlockedCompareExchange( &cached, 0, 0 );
	if( value >= 0 ) return value != 0;
	int setting = 0;
	if( gInjectedModule )
	{
		char path[MAX_PATH * 2] = {};
		if( ::GetModuleFileNameA( gInjectedModule, path, _countof( path ) ) )
		{
			char* dot = strrchr( path, '.' );
			if( dot )
			{
				strcpy_s( dot, _countof( path ) - static_cast<size_t>( dot - path ), ".ini" );
				setting = ::GetPrivateProfileIntA( "InternalHook", "AnsiSubstitute", 0, path );
			}
		}
	}
	::InterlockedExchange( &cached, setting != 0 ? 1 : 0 );
	return setting != 0;
}

// Returns how many wide characters to write into `output` (no NUL included), or
// -1 when the input does not contain a substituted character.  `output` must have
// room for `length` characters.
int SubstituteWide( const wchar_t* input, int length, wchar_t* output )
{
	if( !input || !output || length <= 0 ) return -1;
	bool changed = false;
	for( int index = 0; index < length; ++index )
	{
		wchar_t value = input[index];
		for( const Utility::AnsiSubstitution& entry : Utility::kAnsiSubstitutions )
		{
			if( value == entry.from ) { value = entry.to; changed = true; break; }
		}
		output[index] = value;
	}
	return changed ? length : -1;
}

bool IsSubstituteByte( unsigned char value )
{
	// 0x815E is CP932 FULLWIDTH SOLIDUS (U+FF0F) in the ANSI path bytes that we
	// generate for U+29F8.
	return value == 0x81;
}

bool HasSubstitutedName( const std::string& ansiPath )
{
	for( size_t index = 0; index + 1 < ansiPath.size(); ++index )
	{
		if( static_cast<unsigned char>( ansiPath[index] ) == 0x81
			&& static_cast<unsigned char>( ansiPath[index + 1] ) == 0x5E ) return true;
	}
	return false;
}

// Rewrites the stand-in characters in one path component back to the original
// ones (U+FF0F -> U+29F8).
std::wstring RevertSubstitutedLeaf( const std::wstring& leaf )
{
	std::wstring reverted = leaf;
	for( const AnsiSubstitution& entry : kAnsiSubstitutions )
	{
		for( size_t index = 0; index < reverted.size(); ++index )
			if( reverted[index] == entry.to ) reverted[index] = entry.from;
	}
	return reverted;
}

bool NeedsAnsiPathAlias( LPCSTR path )
{
	if( !path ) return false;
	if( strchr(path, '?') || HasAnsiPathLengthIssue(path) || HasSyntheticAlias(path) ) return true;
	return ReadSubstituteSetting() && HasSubstitutedName( path );
}

// CP932 conversion is lossy: different Unicode characters can produce the same
// byte spelling, and MultiByteToWideChar() then chooses only one of them.  Use
// the same best-fit conversion in the opposite direction only while comparing
// directory entries, so the actual Unicode entry can be recovered when it is
// the unique match (U+00B7/U+30FB is one example, not a special case).
bool WideToCP932BestFit( const std::wstring& value, std::string& result )
{
	int length = ::WideCharToMultiByte( 932, 0, value.c_str(), -1, nullptr, 0, nullptr, nullptr );
	if( length <= 0 ) return false;
	std::vector<char> buffer((size_t)length);
	if( ::WideCharToMultiByte( 932, 0, value.c_str(), -1, buffer.data(), length, nullptr, nullptr ) <= 0 )
		return false;
	result.assign( buffer.data(), (size_t)length - 1 );
	return true;
}

// Recover path components that were collapsed by an ANSI/CP932 conversion.
// The normal conversion remains the fast path; this helper is used only for
// lossy or failed paths. When requested, a final '*' component is preserved
// as a real search mask instead of being resolved as a filename.
bool ResolveAnsiPathCollision( const std::string& ansiPath, std::wstring& resolved,
	bool preserveFinalMask )
{
	// Resolve every component, including parents of image files and search masks.
	// FindFirstFileW is deliberately used for existence checks: the W attribute
	// hooks can report success for a repaired spelling without returning that name.
	int length = ::MultiByteToWideChar(932, 0, ansiPath.c_str(), -1, nullptr, 0);
	if( length <= 0 ) return false;
	std::vector<wchar_t> buffer(length);
	::MultiByteToWideChar(932, 0, ansiPath.c_str(), -1, buffer.data(), length);
	std::wstring decoded(buffer.data());
	std::replace(decoded.begin(), decoded.end(), L'/', L'\\');
	if( decoded.size() < 3 || decoded[1] != L':' || decoded[2] != L'\\' ) return false;
	std::wstring current = decoded.substr(0, 3);
	size_t offset = 3;
	while( offset < decoded.size() )
	{
		size_t end = decoded.find(L'\\', offset);
		if( end == std::wstring::npos ) end = decoded.size();
		std::wstring leaf = decoded.substr(offset, end - offset);
		if( leaf.empty() ) { offset = end + 1; continue; }
		if( current.back() != L'\\' ) current += L'\\';
		bool hasStar = leaf.find(L'*') != std::wstring::npos;
		bool hasQuestion = leaf.find(L'?') != std::wstring::npos;
		if( hasStar )
		{
			if( !preserveFinalMask || end != decoded.size() ) return false;
			resolved = current + leaf;
			return true;
		}
		WIN32_FIND_DATAW data = {};
		HANDLE h = INVALID_HANDLE_VALUE;
		// Plan A: the ANSI name uses a stand-in character, so first try the real
		// spelling (U+FF0F -> U+29F8) before the CP932 best-fit scan.
		if( !hasQuestion && Utility::ReadSubstituteSetting() )
		{
			const std::wstring revertedLeaf = Utility::RevertSubstitutedLeaf( leaf );
			if( revertedLeaf != leaf )
			{
				h = FindFirstFileWLong( current + revertedLeaf, &data );
				if( h != INVALID_HANDLE_VALUE )
				{
					::FindClose( h );
					current += data.cFileName;
					offset = end + 1;
					continue;
				}
			}
		}
		if( !hasQuestion ) h = FindFirstFileWLong(current + leaf, &data);
		if( h != INVALID_HANDLE_VALUE )
		{
			::FindClose(h);
			current += data.cFileName;
		}
		else
		{
			std::string wanted;
			if( !WideToCP932BestFit(leaf, wanted) ) return false;
			h = FindFirstFileWLong(current + L"*", &data);
			if( h == INVALID_HANDLE_VALUE ) return false;
			int matches = 0;
			std::wstring match;
			do
			{
				std::string encoded;
				if( WideToCP932BestFit(data.cFileName, encoded) && encoded == wanted )
				{ match = data.cFileName; if( ++matches > 1 ) break; }
			} while(
				#if UNICODEHACK_PATH_DEBUG
				(++EnumerationDiagnostic::collisionNext, true) &&
				#endif
				::FindNextFileW(h, &data) );
			::FindClose(h);
			if( matches != 1 ) return false;
			current += match;
		}
		offset = end + 1;
	}
	resolved = current;
	return true;
}

// A caller can also pass the already-decoded Unicode spelling to a W API.
// For a lossy CP932 spelling, re-encode it and recover the unique real
// directory entry before giving up on the W call.
bool ResolveWidePathCollision( const std::wstring& widePath, std::wstring& resolved )
{
	std::string ansiPath;
	if( widePath.empty() || !WideToCP932BestFit(widePath, ansiPath) ) return false;
	if( !ResolveAnsiPathCollision(ansiPath, resolved) ) return false;
	return resolved != widePath;
}

bool GetAliasRoot( std::wstring& rootWide, std::string& rootAnsi )
{
	static std::mutex rootMutex;
	static std::wstring cachedRootWide;
	static std::string cachedRootAnsi;
	std::lock_guard<std::mutex> lock(rootMutex);
	if( !cachedRootWide.empty() )
	{
		rootWide = cachedRootWide;
		rootAnsi = cachedRootAnsi;
		return true;
	}

	wchar_t tempPath[MAX_PATH] = {};
	DWORD length = ::GetTempPathW( MAX_PATH, tempPath );
	if( length == 0 || length >= MAX_PATH ) return false;

	rootWide.assign( tempPath, length );
	if( !rootWide.empty() && rootWide.back() != L'\\' ) rootWide += L'\\';
	rootWide += L"LeeyesUnicodeHack";
	if( !WideToCP932( rootWide, rootAnsi ) ) return false;

	DWORD attrs = GetFileAttributesWLong( rootWide );
	if( attrs == INVALID_FILE_ATTRIBUTES )
	{
		if( !::CreateDirectoryW( rootWide.c_str(), NULL ) && ::GetLastError() != ERROR_ALREADY_EXISTS )
			return false;
	}
	cachedRootWide = rootWide;
	cachedRootAnsi = rootAnsi;
	return true;
}

std::string GetPrivateDirectoryAlias( const std::wstring& directory )
{
	{
		std::lock_guard<std::mutex> lock(gPrivateDirectoryAliasCacheMutex);
		auto it = gPrivateDirectoryAliasCache.find( directory );
		if( it != gPrivateDirectoryAliasCache.end() ) return it->second;
	}

	std::wstring rootWide;
	std::string rootAnsi;
	if( !GetAliasRoot( rootWide, rootAnsi ) ) return std::string();

	wchar_t aliasName[64] = {};
	swprintf_s( aliasName, L"~u%016llx", FnvHash( directory ) );
	std::wstring aliasPath = rootWide + L"\\" + aliasName;
	DWORD attrs = GetFileAttributesWLong( aliasPath );
	if( attrs == INVALID_FILE_ATTRIBUTES )
	{
		if( !CreateDirectoryJunction( aliasPath, directory ) ) return std::string();
	}
	else if( (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 || !DirectoryJunctionExists( aliasPath ) )
	{
		return std::string();
	}

	std::string result = rootAnsi + "\\" + std::string("~u") +
		[] (uint64_t value) {
			char hashText[32] = {};
			sprintf_s(hashText, "%016llx", value);
			return std::string(hashText);
		}(FnvHash(directory));
	{
		std::lock_guard<std::mutex> lock(gPrivateDirectoryAliasCacheMutex);
		gPrivateDirectoryAliasCache[directory] = result;
	}
	return result;
}

// Return a path that is completely representable in CP932. If 8.3 names are
// unavailable, use a temporary ASCII-only directory for the fallback aliases.
// Keeping these aliases outside the user's folders avoids modifying their
// directory trees just because an old ANSI plugin is being called.
std::string GetFullyAsciiAlias( const std::wstring& path )
{
	{
		std::lock_guard<std::mutex> lock(gFullyAsciiAliasCacheMutex);
		auto it = gFullyAsciiAliasCache.find( path );
		if( it != gFullyAsciiAliasCache.end() ) return it->second;
	}

	auto cacheResult = [&path]( const std::string& result ) {
		if( !result.empty() )
		{
			std::lock_guard<std::mutex> lock(gFullyAsciiAliasCacheMutex);
			gFullyAsciiAliasCache[path] = result;
		}
		return result;
	};

	DWORD attrs = GetFileAttributesWLong( path );
	if( attrs == INVALID_FILE_ATTRIBUTES ) return std::string();
	bool isDirectory = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

	std::string direct;
	if( WideToCP932(path, direct) && !HasAnsiPathLengthIssue(direct) )
		// Direct CP932 paths have no synthetic state to preserve. Do not retain
		// one cache entry per image when a Unicode directory contains many files.
		return direct;

	auto slashPos = path.find_last_of( L"\\/" );
	if( slashPos == std::wstring::npos ) return std::string();
	std::wstring parent = path.substr( 0, slashPos );
	std::wstring leaf = path.substr( slashPos + 1 );

	std::string leafAnsi;
	if( !isDirectory && WideToCP932(leaf, leafAnsi) )
	{
		auto parentAlias = GetPrivateDirectoryAlias( parent );
		if( !parentAlias.empty() )
			// The directory alias is cached separately; the per-file concatenation
			// is deterministic and does not need another unbounded map entry.
			return parentAlias + "\\" + leafAnsi;
	}

	// The common WebP/JPG case has an ASCII filename inside a Unicode folder.
	// Resolve the folder alias first; asking for an 8.3 name for every individual
	// image is much slower and provides no additional benefit in that case.
	auto shortPath = GetShortPathWLong( path );
	if( !shortPath.empty() && (isDirectory || SamePathExtension(path, shortPath)) && WideToCP932(shortPath, direct) )
		return direct;

	std::wstring rootWide;
	std::string rootAnsi;
	if( !GetAliasRoot( rootWide, rootAnsi ) ) return std::string();

	wchar_t aliasHash[32] = {};
	std::wstring extension;
	auto dotPos = leaf.find_last_of( L'.' );
	if( !isDirectory && dotPos != std::wstring::npos ) extension = leaf.substr(dotPos);
	std::string extensionAnsi;
	WideToCP932( extension, extensionAnsi );
	std::wstring aliasExtension = extensionAnsi.empty() ? L"" : extension;
	swprintf_s( aliasHash, L"~u%016llx", FnvHash(path) );
	const std::wstring aliasName = std::wstring(aliasHash) + aliasExtension;
	if( aliasName.size() >= MAX_PATH ) return std::string();
	std::wstring aliasPath = rootWide + L"\\" + aliasName;
	std::string aliasAnsi = rootAnsi + "\\" + std::string("~u") +
		[] (uint64_t value) {
			char hashText[32] = {};
			sprintf_s(hashText, "%016llx", value);
			return std::string(hashText);
		}(FnvHash(path)) + extensionAnsi;
	if( GetFileAttributesWLong(aliasPath) == INVALID_FILE_ATTRIBUTES )
	{
		bool created = isDirectory
			? CreateDirectoryJunction( aliasPath, path )
			: (CreateHardLinkWLong( aliasPath, path ) != 0);
		if( !created )
		{
			// A hard link cannot cross volumes (the common case here is an image
			// or archive on E: and the process temp directory on C:). Keep the
			// alias virtual and let the A-file hooks resolve it back to Path.
			RememberSyntheticPathAlias( aliasAnsi, path );
			return cacheResult(aliasAnsi);
		}
	}

	return cacheResult(aliasAnsi);
}

std::string GetShortPath( std::wstring Path )
{
	return GetFullyAsciiAlias( Path );
}
std::string GetShortPath( std::string Path )
{
		return GetShortPath( GetWidePath( Path ) );
}

// Archive plug-ins are frequently older than the image plug-ins and some of
// them still mishandle otherwise valid multibyte names. Give those calls a
// process-private ASCII spelling and resolve it back to the real Unicode path
// in the file API hooks. This creates no link or directory beside the user's
// archive.
std::string GetArchivePathAlias( const std::wstring& path )
{
	if( path.empty() || GetFileAttributesWLong(path) == INVALID_FILE_ATTRIBUTES ) return std::string();
	std::wstring rootWide;
	std::string rootAnsi;
	if( !GetAliasRoot(rootWide, rootAnsi) ) return std::string();

	std::wstring leaf = path.substr(path.find_last_of(L"\\/") + 1);
	std::wstring extension;
	auto dotPos = leaf.find_last_of(L'.');
	if( dotPos != std::wstring::npos ) extension = leaf.substr(dotPos);
	std::string extensionAnsi;
	if( !extension.empty() && !WideToCP932(extension, extensionAnsi) ) extensionAnsi = ".bin";

	char hashText[32] = {};
	sprintf_s(hashText, "%016llx", FnvHash(path));
	std::string alias = rootAnsi + "\\~u" + hashText + extensionAnsi;
	RememberSyntheticPathAlias(alias, path);
	return alias;
}

}


namespace Kernel32
{
#if 1

#if UNICODEHACK_PATH_DEBUG
namespace Perf
{
	std::atomic<unsigned long long> findFirstCalls(0);
	std::atomic<unsigned long long> findFirstSuccesses(0);
	std::atomic<unsigned long long> findFirstTestMasks(0);
	std::atomic<unsigned long long> findNextCalls(0);
	std::atomic<unsigned long long> findNextSuccesses(0);
	std::atomic<unsigned long long> findCloseCalls(0);
	std::atomic<unsigned long long> findFirstWCalls(0);
	std::atomic<unsigned long long> findFirstWSuccesses(0);
	std::atomic<unsigned long long> findFirstWTestMasks(0);
	std::atomic<unsigned long long> findNextWCalls(0);
	std::atomic<unsigned long long> findNextWSuccesses(0);
	std::atomic<unsigned long long> testWideEnumerationCalls(0);
	std::atomic<unsigned long long> testWideEnumerationEntries(0);
	std::atomic<unsigned long long> testWideEnumerationMaxEntries(0);
	struct WideEnumeration
	{
		bool firstSucceeded;
		unsigned long long nextSuccesses;
	};
	std::mutex wideEnumerationMutex;
	std::map<HANDLE, WideEnumeration> wideEnumerations;
	std::atomic<unsigned long long> moveFileCalls(0);
	std::atomic<unsigned long long> moveFileExCalls(0);
	std::atomic<unsigned long long> moveFileWCalls(0);
	std::atomic<unsigned long long> moveFileExWCalls(0);
	std::atomic<unsigned long long> deleteFileCalls(0);
	std::atomic<unsigned long long> removeDirectoryCalls(0);
	std::atomic<unsigned long long> shellFileOperationCalls(0);
	std::atomic<unsigned long long> shellMoveOperations(0);
	std::atomic<unsigned long long> shellDeleteOperations(0);
	std::atomic<unsigned long long> shellFileOperationWCalls(0);
	std::atomic<unsigned long long> shellMoveWOperations(0);
	std::atomic<unsigned long long> shellDeleteWOperations(0);
	std::atomic<unsigned long long> readDirectoryChangesCalls(0);
	std::atomic<unsigned long long> createIoCompletionPortCalls(0);
	std::atomic<unsigned long long> getQueuedCompletionStatusCalls(0);
	std::atomic<unsigned long long> getQueuedCompletionStatusSuccesses(0);
	std::atomic<unsigned long long> getQueuedCompletionStatusNonEmpty(0);
	std::atomic<unsigned long long> postQueuedCompletionStatusCalls(0);
	std::atomic<unsigned long long> directoryNotificationRecords(0);
	std::atomic<unsigned long long> directoryNotificationAdded(0);
	std::atomic<unsigned long long> directoryNotificationRemoved(0);
	std::atomic<unsigned long long> directoryNotificationModified(0);
	std::atomic<unsigned long long> directoryNotificationRenamedOld(0);
	std::atomic<unsigned long long> directoryNotificationRenamedNew(0);
	std::atomic<unsigned long long> testDirectoryNotificationRecords(0);
	std::atomic<unsigned long long> testDirectoryNotificationAdded(0);
	std::atomic<unsigned long long> testDirectoryNotificationRemoved(0);
	std::atomic<unsigned long long> testDirectoryNotificationModified(0);
	std::atomic<unsigned long long> testDirectoryNotificationRenamedOld(0);
	std::atomic<unsigned long long> testDirectoryNotificationRenamedNew(0);
	std::atomic<unsigned long long> lastTestWatcherCompletionTick(0);
	std::atomic<unsigned long long> postMessageCalls(0);
	std::atomic<unsigned long long> postCommandMessages(0);
	std::atomic<unsigned long long> postRefreshCommands(0);
	std::atomic<unsigned long long> postMoveCommands(0);
	std::atomic<unsigned long long> sendMessageCalls(0);
	std::atomic<unsigned long long> sendCommandMessages(0);
	std::atomic<unsigned long long> sendRefreshCommands(0);
	std::atomic<unsigned long long> sendMoveCommands(0);
	std::atomic<unsigned long long> listPostMessageCalls(0);
	std::atomic<unsigned long long> listSendMessageCalls(0);
	std::mutex listMessageKindsMutex;
	std::map<UINT, unsigned long long> listPostMessageKinds;
	std::map<UINT, unsigned long long> listSendMessageKinds;
	std::atomic<unsigned long long> listSetItemTextSamples(0);
	std::mutex listSetItemTextBatchMutex;
	ULONGLONG lastListSetItemTextTick = 0;
	unsigned long long listSetItemTextBatches = 0;

	bool IsTestFolderPath( LPCSTR path )
	{
		return path && strstr(path, "\\test_img") != nullptr;
	}

	void RecordFindFirst( LPCSTR path, HANDLE result )
	{
		++findFirstCalls;
		if( result != INVALID_HANDLE_VALUE ) ++findFirstSuccesses;
		if( IsTestFolderPath(path) && path
			&& (strchr(path, '*') != nullptr || strchr(path, '?') != nullptr) )
			++findFirstTestMasks;
	}

	void RecordFindNext( BOOL result )
	{
		++findNextCalls;
		if( result ) ++findNextSuccesses;
	}

	void RecordFindClose()
	{
		++findCloseCalls;
	}

	void LogPostedMessage( const char* className, bool posted, UINT message,
		WPARAM wParam, LPARAM lParam )
	{
		FILE* log = nullptr;
		if( !Utility::OpenDebugLog(&log) ) return;
		fprintf(log, "diag control_message t_ms=%llu class=%s kind=%s msg=0x%04X w=0x%p l=0x%p\n",
			(unsigned long long)::GetTickCount64(), className ? className : "?",
			posted ? "post" : "send", message,
			reinterpret_cast<void*>(wParam), reinterpret_cast<void*>(lParam));
		fclose(log);
	}

	void LogDispatchedMessage( const char* className, UINT message,
		WPARAM wParam, LPARAM lParam )
	{
		FILE* log = nullptr;
		if( !Utility::OpenDebugLog(&log) ) return;
		fprintf(log, "diag control_message t_ms=%llu class=%s kind=dispatch msg=0x%04X w=0x%p l=0x%p\n",
			(unsigned long long)::GetTickCount64(), className ? className : "?",
			message, reinterpret_cast<void*>(wParam), reinterpret_cast<void*>(lParam));
		fclose(log);
	}

	void RecordListMessageKind( bool posted, UINT message )
	{
		std::lock_guard<std::mutex> lock(listMessageKindsMutex);
		++(posted ? listPostMessageKinds[message] : listSendMessageKinds[message]);
	}

	void LogListMessageKinds( FILE* log )
	{
		if( !log ) return;
		std::lock_guard<std::mutex> lock(listMessageKindsMutex);
		fprintf(log, "perf list_message_kinds post=");
		for( auto item : listPostMessageKinds )
			fprintf(log, "0x%04X:%llu,", item.first, item.second);
		fprintf(log, " send=");
		for( auto item : listSendMessageKinds )
			fprintf(log, "0x%04X:%llu,", item.first, item.second);
		fprintf(log, "\n");
	}

	void LogListSetItemTextSample( WPARAM itemIndex, LPARAM itemParameter, LPCVOID caller )
	{
		unsigned long long sample = ++listSetItemTextSamples;
		if( sample > 8 && sample % 1000 != 0 ) return;
		LVITEMA* item = reinterpret_cast<LVITEMA*>(itemParameter);
		if( !item ) return;
		FILE* log = nullptr;
		if( !Utility::OpenDebugLog(&log) ) return;
		char moduleName[MAX_PATH] = {};
		HMODULE module = nullptr;
		if( caller && ::GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
			| GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
			reinterpret_cast<LPCSTR>(caller), &module) )
			::GetModuleFileNameA(module, moduleName, _countof(moduleName));
		ULONG_PTR offset = module ? reinterpret_cast<ULONG_PTR>(caller)
			- reinterpret_cast<ULONG_PTR>(module) : 0;
		char itemText[160] = {};
		if( item->pszText && item->pszText != LPSTR_TEXTCALLBACKA )
		{
			__try
			{
				strncpy_s(itemText, _countof(itemText), item->pszText, _countof(itemText) - 1);
			}
			__except( EXCEPTION_EXECUTE_HANDLER )
			{
				strcpy_s(itemText, "<invalid>");
			}
		}
		fprintf(log, "diag list_setitemtext sample=%llu t_ms=%llu tid=%lu item=%lu sub=%d mask=0x%08X state=0x%08X state_mask=0x%08X text_ptr=%p cch=%d image=%d lparam=%p indent=%d text=[%s] caller=[%s+0x%p]\n",
			 sample, (unsigned long long)::GetTickCount64(), (unsigned long)::GetCurrentThreadId(),
			 (unsigned long)itemIndex, item->iSubItem,
			 item->mask, item->state, item->stateMask,
			 reinterpret_cast<void*>(item->pszText), item->cchTextMax, item->iImage,
			 reinterpret_cast<void*>(item->lParam), item->iIndent, itemText, moduleName,
			 reinterpret_cast<void*>(offset));
		void* stack[10] = {};
		USHORT stackCount = ::CaptureStackBackTrace(1, _countof(stack), stack, nullptr);
		fprintf(log, "diag list_setitemtext_stack sample=%llu", sample);
		for( USHORT i = 0; i < stackCount; ++i )
		{
			HMODULE stackModule = nullptr;
			ULONG_PTR stackOffset = 0;
			if( ::GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
				| GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
				reinterpret_cast<LPCSTR>(stack[i]), &stackModule) )
				stackOffset = reinterpret_cast<ULONG_PTR>(stack[i])
					- reinterpret_cast<ULONG_PTR>(stackModule);
			fprintf(log, " [%p+0x%p]", stackModule ? stackModule : nullptr,
				reinterpret_cast<void*>(stackOffset));
		}
		fprintf(log, "\n");
		fclose(log);
	}

	void RecordListSetItemTextBatch()
	{
		ULONGLONG now = ::GetTickCount64();
		std::lock_guard<std::mutex> lock(listSetItemTextBatchMutex);
		if( lastListSetItemTextTick == 0 || now - lastListSetItemTextTick > 200 )
		{
			++listSetItemTextBatches;
			FILE* log = nullptr;
			if( Utility::OpenDebugLog(&log) )
			{
				fprintf(log, "diag list_setitemtext_batch batch=%llu t_ms=%llu\n",
					listSetItemTextBatches, (unsigned long long)now);
				fclose(log);
			}
		}
		lastListSetItemTextTick = now;
	}

	void LogTestNotification( DWORD action, LPCWSTR fileName, DWORD fileNameLength )
	{
		FILE* log = nullptr;
		if( !Utility::OpenDebugLog(&log) ) return;
		std::wstring wideName;
		if( fileName && fileNameLength != 0 )
			wideName.assign(fileName, fileNameLength / sizeof(wchar_t));
		int utf8Length = wideName.empty() ? 0
			: ::WideCharToMultiByte(CP_UTF8, 0, wideName.c_str(), (int)wideName.size(),
				nullptr, 0, nullptr, nullptr);
		std::string utf8Name;
		if( utf8Length > 0 )
		{
			utf8Name.resize(utf8Length);
			::WideCharToMultiByte(CP_UTF8, 0, wideName.c_str(), (int)wideName.size(),
				&utf8Name[0], utf8Length, nullptr, nullptr);
		}
		fprintf(log, "diag notify_test t_ms=%llu action=%lu name_utf8=[%s]\n",
			(unsigned long long)::GetTickCount64(), (unsigned long)action, utf8Name.c_str());
		fclose(log);
	}

	std::string WideDiagnosticText( LPCWSTR value )
	{
		if( !value ) return std::string();
		int length = ::WideCharToMultiByte(CP_UTF8, 0, value, -1, nullptr, 0, nullptr, nullptr);
		if( length <= 1 ) return std::string();
		std::string result(static_cast<size_t>(length), '\0');
		::WideCharToMultiByte(CP_UTF8, 0, value, -1, &result[0], length, nullptr, nullptr);
		result.resize(static_cast<size_t>(length - 1));
		return result;
	}

	void LogMoveFileExWCall( LPCWSTR existingName, LPCWSTR newName, DWORD flags, LPCVOID caller )
	{
		unsigned long long sample = moveFileExWCalls.load();
		if( sample > 8 ) return;
		FILE* log = nullptr;
		if( !Utility::OpenDebugLog(&log) ) return;
		std::string existingUtf8 = WideDiagnosticText(existingName);
		std::string newUtf8 = WideDiagnosticText(newName);
		HMODULE callerModule = nullptr;
		ULONG_PTR callerOffset = 0;
		if( caller && ::GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
			| GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
			reinterpret_cast<LPCSTR>(caller), &callerModule) )
			callerOffset = reinterpret_cast<ULONG_PTR>(caller)
				- reinterpret_cast<ULONG_PTR>(callerModule);
		fprintf(log, "diag move_ex_w sample=%llu t_ms=%llu tid=%lu flags=0x%08lX existing_utf8=[%s] new_utf8=[%s] caller=[%p+0x%p] stack=",
			 sample, (unsigned long long)::GetTickCount64(), (unsigned long)::GetCurrentThreadId(),
			 (unsigned long)flags, existingUtf8.c_str(), newUtf8.c_str(), callerModule,
			 reinterpret_cast<void*>(callerOffset));
		void* stack[12] = {};
		USHORT stackCount = ::CaptureStackBackTrace(1, _countof(stack), stack, nullptr);
		for( USHORT index = 0; index < stackCount; ++index )
		{
			HMODULE module = nullptr;
			ULONG_PTR offset = 0;
			if( ::GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
				| GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
				reinterpret_cast<LPCSTR>(stack[index]), &module) )
				offset = reinterpret_cast<ULONG_PTR>(stack[index])
					- reinterpret_cast<ULONG_PTR>(module);
			fprintf(log, " [%p+0x%p]", module ? module : nullptr,
				reinterpret_cast<void*>(offset));
		}
		fputc('\n', log);
		fclose(log);
	}

	void RecordFindFirstW( LPCWSTR path, HANDLE result )
	{
		++findFirstWCalls;
		if( result != INVALID_HANDLE_VALUE ) ++findFirstWSuccesses;
		if( path && wcsstr(path, L"\\test_img")
			&& (wcschr(path, L'*') != nullptr || wcschr(path, L'?') != nullptr) )
			++findFirstWTestMasks;
	}

	void RecordFindNextW( BOOL result )
	{
		++findNextWCalls;
		if( result ) ++findNextWSuccesses;
	}

	void RememberWideEnumeration( LPCWSTR path, HANDLE result )
	{
		if( !path || result == INVALID_HANDLE_VALUE
			|| !wcsstr(path, L"\\test_img")
			|| (wcschr(path, L'*') == nullptr && wcschr(path, L'?') == nullptr) ) return;
		std::lock_guard<std::mutex> lock(wideEnumerationMutex);
		wideEnumerations[result] = { true, 0 };
	}

	void RecordWideEnumerationNext( HANDLE handle, BOOL result )
	{
		if( !result ) return;
		std::lock_guard<std::mutex> lock(wideEnumerationMutex);
		auto found = wideEnumerations.find(handle);
		if( found != wideEnumerations.end() ) ++found->second.nextSuccesses;
	}

	void RecordWideEnumerationClose( HANDLE handle )
	{
		std::lock_guard<std::mutex> lock(wideEnumerationMutex);
		auto found = wideEnumerations.find(handle);
		if( found == wideEnumerations.end() ) return;
		unsigned long long entries = (found->second.firstSucceeded ? 1 : 0)
			+ found->second.nextSuccesses;
		++testWideEnumerationCalls;
		testWideEnumerationEntries += entries;
		unsigned long long previous = testWideEnumerationMaxEntries.load();
		while( previous < entries
			&& !testWideEnumerationMaxEntries.compare_exchange_weak(previous, entries) ) {}
		wideEnumerations.erase(found);
	}

	void LogSummary()
	{
		FILE* log = nullptr;
		if( !Utility::OpenFailureLog(&log) ) return;
		fprintf(log, "enumeration_summary pid=%lu tick=%llu find_next_w=%llu collision_next=%llu path_resolution_next=%llu ansi_wide_next=%llu remainder=%llu\n",
			(unsigned long)::GetCurrentProcessId(), (unsigned long long)::GetTickCount64(),
			findNextWCalls.load(), EnumerationDiagnostic::collisionNext.load(),
			EnumerationDiagnostic::pathResolutionNext.load(), EnumerationDiagnostic::ansiEnumerationNext.load(),
			findNextWCalls.load() >= EnumerationDiagnostic::collisionNext.load() + EnumerationDiagnostic::pathResolutionNext.load() + EnumerationDiagnostic::ansiEnumerationNext.load()
			? findNextWCalls.load() - EnumerationDiagnostic::collisionNext.load() - EnumerationDiagnostic::pathResolutionNext.load() - EnumerationDiagnostic::ansiEnumerationNext.load() : 0ULL);
		fprintf(log,
			"perf api find_first=%llu find_first_success=%llu find_first_test_masks=%llu "
			"find_next=%llu find_next_success=%llu find_close=%llu "
			"find_first_w=%llu find_first_w_success=%llu find_first_w_test_masks=%llu "
			"find_next_w=%llu find_next_w_success=%llu "
			"test_wide_enumerations=%llu test_wide_entries=%llu test_wide_max_entries=%llu "
			"move=%llu move_ex=%llu move_w=%llu move_ex_w=%llu delete=%llu remove_dir=%llu "
			"shfileop=%llu shfileop_move=%llu shfileop_delete=%llu "
			"shfileop_w=%llu shfileop_w_move=%llu shfileop_w_delete=%llu "
			"rd_changes=%llu create_iocp=%llu get_iocp=%llu get_iocp_success=%llu "
			"get_iocp_nonempty=%llu post_iocp=%llu "
			"notify_records=%llu notify_added=%llu notify_removed=%llu notify_modified=%llu "
			"notify_renamed_old=%llu notify_renamed_new=%llu "
			"test_notify_records=%llu test_notify_added=%llu test_notify_removed=%llu "
			"test_notify_modified=%llu test_notify_renamed_old=%llu test_notify_renamed_new=%llu "
			"post_msg=%llu post_cmd=%llu post_refresh=%llu post_move=%llu "
			"send_msg=%llu send_cmd=%llu send_refresh=%llu send_move=%llu "
			"list_post_msg=%llu list_send_msg=%llu\n",
			findFirstCalls.load(), findFirstSuccesses.load(), findFirstTestMasks.load(),
			findNextCalls.load(), findNextSuccesses.load(), findCloseCalls.load(),
			findFirstWCalls.load(), findFirstWSuccesses.load(), findFirstWTestMasks.load(),
			findNextWCalls.load(), findNextWSuccesses.load(),
			testWideEnumerationCalls.load(), testWideEnumerationEntries.load(),
			testWideEnumerationMaxEntries.load(),
			moveFileCalls.load(), moveFileExCalls.load(), moveFileWCalls.load(), moveFileExWCalls.load(),
			deleteFileCalls.load(),
			removeDirectoryCalls.load(), shellFileOperationCalls.load(),
			shellMoveOperations.load(), shellDeleteOperations.load(),
			shellFileOperationWCalls.load(), shellMoveWOperations.load(), shellDeleteWOperations.load(),
			readDirectoryChangesCalls.load(), createIoCompletionPortCalls.load(),
			getQueuedCompletionStatusCalls.load(), getQueuedCompletionStatusSuccesses.load(),
			getQueuedCompletionStatusNonEmpty.load(), postQueuedCompletionStatusCalls.load(),
			directoryNotificationRecords.load(), directoryNotificationAdded.load(),
			directoryNotificationRemoved.load(), directoryNotificationModified.load(),
			directoryNotificationRenamedOld.load(), directoryNotificationRenamedNew.load(),
			testDirectoryNotificationRecords.load(), testDirectoryNotificationAdded.load(),
			testDirectoryNotificationRemoved.load(), testDirectoryNotificationModified.load(),
			testDirectoryNotificationRenamedOld.load(), testDirectoryNotificationRenamedNew.load(),
			postMessageCalls.load(), postCommandMessages.load(), postRefreshCommands.load(),
			postMoveCommands.load(), sendMessageCalls.load(), sendCommandMessages.load(),
			sendRefreshCommands.load(), sendMoveCommands.load(),
			listPostMessageCalls.load(), listSendMessageCalls.load());
		LogListMessageKinds(log);
		fclose(log);
	}
}
#endif

#if UNICODEHACK_PATH_DEBUG
extern "C" void __cdecl LeeyesTreeTimingRead(unsigned long long*, unsigned long long*, unsigned long long*);
extern "C" void __cdecl LeeyesTreeReadActions(unsigned long long*);
extern "C" unsigned long long __cdecl LeeyesTreeDataAssignmentCount();
extern "C" unsigned long long __cdecl LeeyesTreeExperimentCount();
extern "C" void __cdecl LeeyesTreeReadSearch(unsigned long long*, unsigned long long*);
extern "C" void __cdecl LeeyesTreeReadShadow(unsigned long long*, unsigned long long*, unsigned long long*, unsigned long long*, unsigned long long*, unsigned long long*, unsigned long long*, unsigned long long*, unsigned long long*);
extern "C" unsigned long long __cdecl LeeyesTreeMutationGeneration()
{
	return EnumerationDiagnostic::treeInsert.load(std::memory_order_relaxed)
		+ EnumerationDiagnostic::treeDelete.load(std::memory_order_relaxed)
		+ EnumerationDiagnostic::treeSetItem.load(std::memory_order_relaxed);
}
namespace
{
thread_local HWND gDiagnosticTreeWindow = nullptr;
struct TreeCountProbe { DWORD processId; unsigned long trees; unsigned long nodes; HWND window; };
BOOL CALLBACK CountTreeChild(HWND window, LPARAM value)
{
	TreeCountProbe* probe = reinterpret_cast<TreeCountProbe*>(value);
	char name[64] = {};
	if( ::GetClassNameA(window, name, _countof(name)) > 0
		&& strcmp(name, "TAcvTreeView") == 0 && ::IsWindowVisible(window) )
	{
		++probe->trees;
		probe->window = window;
		probe->nodes += static_cast<unsigned long>(::SendMessageA(window, TVM_GETCOUNT, 0, 0));
	}
	return TRUE;
}
BOOL CALLBACK CountTreeTop(HWND window, LPARAM value)
{
	TreeCountProbe* probe = reinterpret_cast<TreeCountProbe*>(value);
	DWORD processId = 0;
	::GetWindowThreadProcessId(window, &processId);
	if( processId == probe->processId && ::IsWindowVisible(window) )
		::EnumChildWindows(window, CountTreeChild, value);
	return TRUE;
}
}
extern "C" HWND __cdecl LeeyesTreeDiagnosticWindow() { return gDiagnosticTreeWindow; }
#endif
extern "C" void __cdecl LeeyesEnumerationDiagnosticSnapshot(const char* stage, DWORD queued)
{
#if UNICODEHACK_PATH_DEBUG
	FILE* log = nullptr;
	if( !Utility::OpenFailureLog(&log) ) return;
	unsigned long long treeCalls = 0, treeTicks = 0, treeFrequency = 0;
	LeeyesTreeTimingRead(&treeCalls, &treeTicks, &treeFrequency);
	unsigned long long actions[7] = {};
	LeeyesTreeReadActions(actions);
	unsigned long long searchCalls = 0, searchHits = 0;
	LeeyesTreeReadSearch(&searchCalls, &searchHits);
	unsigned long long shadowCandidates = 0, shadowContradictions = 0, shadowInvalidations = 0;
	unsigned long long shadowPositiveCandidates = 0, shadowStateChanges = 0, shadowStateUnreadable = 0;
	unsigned long long shadowHandleVerified = 0, shadowHandleFailed = 0, nodeDestructions = 0;
	LeeyesTreeReadShadow(&shadowCandidates, &shadowContradictions, &shadowInvalidations, &shadowPositiveCandidates, &shadowStateChanges, &shadowStateUnreadable, &shadowHandleVerified, &shadowHandleFailed, &nodeDestructions);
	TreeCountProbe probe = { ::GetCurrentProcessId(), 0, 0, nullptr };
	if( EnumerationDiagnostic::lightweightTreeTiming )
		::EnumWindows(CountTreeTop, reinterpret_cast<LPARAM>(&probe));
	gDiagnosticTreeWindow = probe.trees == 1 ? probe.window : nullptr;
	fprintf(log, "enumeration_snapshot stage=%s pid=%lu tick=%llu queued=%lu total=%llu collision=%llu path_resolution=%llu ansi_wide=%llu tree_next=%llu tree_getitem=%llu tree_other=%llu tree_insert=%llu tree_delete=%llu tree_setitem=%llu tree_calls=%llu tree_ticks=%llu tree_frequency=%llu visible_trees=%lu tree_nodes=%lu actions=%llu,%llu,%llu,%llu,%llu,%llu,%llu search_calls=%llu search_hits=%llu shadow_candidates=%llu shadow_contradictions=%llu shadow_invalidations=%llu shadow_positive_candidates=%llu shadow_state_changes=%llu shadow_state_unreadable=%llu shadow_handle_verified=%llu shadow_handle_failed=%llu node_destructions=%llu node_data_assignments=%llu experiment_applied=%llu\n",
		stage, (unsigned long)::GetCurrentProcessId(), (unsigned long long)::GetTickCount64(), (unsigned long)queued,
		Kernel32::Perf::findNextWCalls.load(), EnumerationDiagnostic::collisionNext.load(),
		EnumerationDiagnostic::pathResolutionNext.load(), EnumerationDiagnostic::ansiEnumerationNext.load(),
		EnumerationDiagnostic::treeNext.load(), EnumerationDiagnostic::treeGetItem.load(),
		EnumerationDiagnostic::treeOther.load(), EnumerationDiagnostic::treeInsert.load(),
		EnumerationDiagnostic::treeDelete.load(), EnumerationDiagnostic::treeSetItem.load(), treeCalls, treeTicks, treeFrequency, probe.trees, probe.nodes,
		actions[0], actions[1], actions[2], actions[3], actions[4], actions[5], actions[6], searchCalls, searchHits,
		shadowCandidates, shadowContradictions, shadowInvalidations, shadowPositiveCandidates, shadowStateChanges, shadowStateUnreadable, shadowHandleVerified, shadowHandleFailed, nodeDestructions, LeeyesTreeDataAssignmentCount(), LeeyesTreeExperimentCount());
	fclose(log);
#else
	(void)stage;
	(void)queued;
#endif
}

	typedef int (WINAPI *WideCharToMultiByteFPtr)(UINT, DWORD, LPCWCH, int, LPSTR, int, LPCCH, LPBOOL);
	WideCharToMultiByteFPtr originalWideCharToMultiByte = nullptr;

	int WINAPI WideCharToMultiByteHook(UINT codePage, DWORD flags, LPCWCH input, int inputLength,
		LPSTR output, int outputLength, LPCCH defaultChar, LPBOOL usedDefault)
	{
		static thread_local bool inside = false;
		if( !originalWideCharToMultiByte ) return 0;
		if( inside )
			return originalWideCharToMultiByte(codePage, flags, input, inputLength, output, outputLength, defaultChar, usedDefault);
		inside = true;
		// Plan A: give Leeyes a representable name instead of '?' (default off).
		// The substitution also applies to the size query: otherwise the caller sizes
		// the buffer for '?' (one byte) while the real conversion needs the two bytes
		// of the stand-in.  It is limited to CP932 conversions.
		const bool cp932Conversion = codePage == 932 || ( codePage == CP_ACP && ::GetACP() == 932 );
		const wchar_t* effectiveInput = input;
		int effectiveLength = inputLength;
		std::vector<wchar_t> substitutedStorage;
		int substitutedLength = -1;
		if( cp932Conversion && input && Utility::ReadSubstituteSetting() )
		{
			const int wideLength = inputLength < 0 ? static_cast<int>( wcslen( input ) ) : inputLength;
			if( wideLength > 0 )
			{
				substitutedStorage.assign( static_cast<size_t>( wideLength ) + 1, L'\0' );
				substitutedLength = Utility::SubstituteWide( input, wideLength, substitutedStorage.data() );
				if( substitutedLength >= 0 )
				{
					effectiveInput = substitutedStorage.data();
					effectiveLength = inputLength < 0 ? -1 : wideLength;
				}
			}
		}
		int ret = originalWideCharToMultiByte(codePage, flags, effectiveInput, effectiveLength, output, outputLength, defaultChar, usedDefault);
		// A size query writes nothing into `output`, so the name is only recorded when
		// the conversion really produced `ret` bytes in the caller's buffer.
		if( substitutedLength >= 0 && output && outputLength > 0 && ret > 1 && ret <= outputLength )
		{
			// Keep the display correction working: the text hooks map this ANSI name
			// back to the original Unicode spelling.
			std::string ansiName( output, static_cast<size_t>( ret ) - ( inputLength < 0 ? 1u : 0u ) );
			std::wstring wideName( input, static_cast<size_t>( substitutedLength ) );
			// allowBestFit=true keeps the pair even though the ANSI name has no
			// '?' (the stand-in character is representable), so the drawing hooks
			// can restore the original spelling for the list.
			Utility::RememberLossyDisplayName( ansiName, wideName, true );
			Utility::RememberSubstitutedWide(
				std::wstring( substitutedStorage.data(), static_cast<size_t>( substitutedLength ) ), wideName );
		#if UNICODEHACK_PLUGIN_DEBUG
			{
				char logPath[MAX_PATH * 2] = {};
				if( gInjectedModule && ::GetModuleFileNameA( gInjectedModule, logPath, _countof( logPath ) ) )
				{
					char* dot = strrchr( logPath, '.' );
					if( dot && strcpy_s( dot, _countof( logPath ) - static_cast<size_t>( dot - logPath ), "_substitute_map.txt" ) == 0 )
					{
						FILE* lf = nullptr;
						if( fopen_s( &lf, logPath, "a" ) == 0 && lf )
						{
							wchar_t points[128] = {};
							size_t used = 0;
							for( size_t c = 0; c < wideName.size() && used + 6 < _countof( points ); ++c )
								if( wideName[c] >= 0x2000 )
									used += static_cast<size_t>( swprintf_s( points + used,
										_countof( points ) - used, L"%04X,", static_cast<unsigned>( wideName[c] ) ) );
							std::wstring lookup;
							const bool hit = Utility::LookupLossyDisplayName( ansiName.c_str(), -1, lookup, true, true );
							fprintf( lf, "map ansi_len=%u codepoints=%ls lookup_hit=%d ansi_has_slash=%d\n",
								static_cast<unsigned>( ansiName.size() ), points, hit ? 1 : 0,
								ansiName.find_first_of("\\/") != std::string::npos ? 1 : 0 );
							fclose( lf );
						}
					}
				}
			}
		#endif
		}
		if( (codePage == 932 || (codePage == CP_ACP && ::GetACP() == 932))
			&& input && output && ret > 1 )
		{
			bool hasNonAscii = false;
			int wideLength = inputLength < 0 ? (int)wcslen(input) : inputLength;
			for( int i = 0; i < wideLength; ++i )
				if( input[i] > 0x7F ) { hasNonAscii = true; break; }
			size_t ansiLength = (size_t)ret - (inputLength < 0 ? 1u : 0u);
			bool inputAlreadyDamaged = wmemchr(input, L'?', (size_t)wideLength) != nullptr;
			if( ansiLength > 0 && ansiLength <= (size_t)outputLength
				&& hasNonAscii && !inputAlreadyDamaged && memchr(output, '?', ansiLength) )
			{
				std::string ansi(output, ansiLength);
				std::wstring wide(input, (size_t)wideLength);
				Utility::RememberLossyDisplayName(ansi, wide);
			}
		}
		inside = false;
		return ret;
	}

	void hookPathConversions()
	{
		originalWideCharToMultiByte = nCodeHook.createHookByName("kernel32.dll", "WideCharToMultiByte", WideCharToMultiByteHook);
		if( !originalWideCharToMultiByte )
			originalWideCharToMultiByte = nCodeHook.createHookByName("kernelbase.dll", "WideCharToMultiByte", WideCharToMultiByteHook);
	}

struct SearchContext
{
	std::string parentDirAnsi;
	std::wstring parentDirWide;
	bool wideEnumeration = false;
};

struct SearchContextEntry
{
	HANDLE handle;
	SearchContext context;
	SearchContextEntry( HANDLE h, const SearchContext& value ) : handle(h), context(value) {}
};

// Normal FindNextFile calls are extremely frequent. Keep the exceptional
// Unicode-search handles in an atomic side table so the common path does not
// take a mutex or perform a tree lookup for every JPG/WebP item. shared_ptr
// keeps a context alive while a concurrent FindNextFile call is using it;
// FindClose/EOF can therefore release entries without a use-after-free.
std::shared_ptr<SearchContextEntry> gSearchContextEntries[128] = {};
std::atomic<HANDLE> gLastSearchHandle = INVALID_HANDLE_VALUE;
std::shared_ptr<SearchContextEntry> gLastSearchEntry;

#if UNICODEHACK_LONGRUN_COUNTERS
// 現在の占有数（スナップショット用）。イベント加算だと登録と破棄の競合でずれるため、
// スロットを走査して実測する。
unsigned long long CountSearchContextEntries()
{
	unsigned long long count = 0;
	for( auto& slot : gSearchContextEntries )
		if( std::atomic_load( &slot ) ) ++count;
	return count;
}
#endif

void RememberSearchContext( HANDLE handle, const SearchContext& context )
{
	if( handle == INVALID_HANDLE_VALUE ) return;
	auto entry = std::make_shared<SearchContextEntry>( handle, context );
	for( auto& slot : gSearchContextEntries )
	{
		auto existing = std::atomic_load(&slot);
		if( existing && existing->handle == handle )
		{
			std::atomic_store(&slot, entry);
			std::atomic_store(&gLastSearchEntry, entry);
			gLastSearchHandle.store(handle);
			return;
		}
		std::shared_ptr<SearchContextEntry> empty;
		if( std::atomic_compare_exchange_strong(&slot, &empty, entry) )
		{
			LeeyesInternal::LongRun::AddSearchContextEnter();
			std::atomic_store(&gLastSearchEntry, entry);
			gLastSearchHandle.store(handle);
			return;
		}
	}
	// 128 枠が埋まっていて登録できなかった。
	LeeyesInternal::LongRun::AddSearchContextDrop();
}

std::shared_ptr<SearchContextEntry> FindSearchContext( HANDLE handle )
{
	if( gLastSearchHandle.load() == handle )
	{
		auto last = std::atomic_load(&gLastSearchEntry);
		if( last && last->handle == handle ) return last;
	}
	for( auto& slot : gSearchContextEntries )
	{
		auto entry = std::atomic_load(&slot);
		if( entry && entry->handle == handle )
		{
			// Promote an interleaved search handle so repeated calls on it use the
			// same lock-free fast path as the most recently remembered handle.
			std::atomic_store(&gLastSearchEntry, entry);
			gLastSearchHandle.store(handle);
			return entry;
		}
	}
	return std::shared_ptr<SearchContextEntry>();
}

void ForgetSearchContext( HANDLE handle )
{
	for( auto& slot : gSearchContextEntries )
	{
		auto entry = std::atomic_load(&slot);
		if( entry && entry->handle == handle )
		{
			std::shared_ptr<SearchContextEntry> expected = entry;
			std::atomic_compare_exchange_strong(&slot, &expected,
				std::shared_ptr<SearchContextEntry>());
		}
	}
	if( gLastSearchHandle.load() == handle )
	{
		std::atomic_store(&gLastSearchEntry, std::shared_ptr<SearchContextEntry>());
		gLastSearchHandle.store(INVALID_HANDLE_VALUE);
	}
}

bool HasUnknownChar( LPCSTR text )
{
	if( !text ) return false;
	return strchr( text, '?' ) != nullptr;
}

bool HasPathLengthIssue( const std::string& parentDirAnsi, LPCSTR leafName )
{
	if( parentDirAnsi.empty() || !leafName ) return false;
	return parentDirAnsi.size() + 1 + strlen(leafName) >= MAX_PATH - 1;
}

bool IsEnumerationPattern( LPCSTR pattern )
{
	return pattern && strpbrk(pattern, "*?") != nullptr;
}

#if UNICODEHACK_PATH_DEBUG
void LogFindResult( const char* api, LPCSTR pattern, LPCSTR name )
{
	if( !DebugPathMatches(name) ) return;
	FILE* lf = nullptr;
	if( !Utility::OpenDebugLog(&lf) ) return;
	fprintf(lf, "%s pattern=[%s] name=[%s] bytes=", api,
		pattern ? pattern : "<continued>", name);
	for( const unsigned char* p = reinterpret_cast<const unsigned char*>(name); *p; ++p )
		fprintf(lf, "%02X", *p);
	fprintf(lf, "\n");
	fclose(lf);
}
#endif

void ResolveSearchParentDir( SearchContext& context )
{
	if( context.parentDirWide.empty() && !context.parentDirAnsi.empty() )
	{
		context.parentDirWide = Utility::GetWidePath( context.parentDirAnsi );
	}
}

// Resolve only the directory part through the Unicode path resolver and convert
// the final ANSI search mask separately. GetWidePath() treats '?' as a missing
// character, while '?' in a FindFirstFile mask is a real wildcard.
bool MakeWideSearchPattern( LPCSTR searchPattern, std::wstring& widePattern,
	std::wstring& parentDirWide )
{
	if( !searchPattern || (!HasUnknownChar(searchPattern)
		&& !Utility::HasSyntheticAlias(searchPattern)) ) return false;
	std::string ansiPattern( searchPattern );
	std::wstring syntheticRealPath;
	if( Utility::LookupSyntheticPathAlias(ansiPattern, syntheticRealPath) )
	{
		widePattern = syntheticRealPath;
		auto slashPos = syntheticRealPath.find_last_of(L"\\/");
		parentDirWide = slashPos == std::wstring::npos ? L"" : syntheticRealPath.substr(0, slashPos);
		return !widePattern.empty();
	}
	auto slashPos = ansiPattern.find_last_of( "\\/" );
	if( slashPos == std::string::npos ) return false;

	std::string parentAnsi = ansiPattern.substr( 0, slashPos );
	std::string maskAnsi = ansiPattern.substr( slashPos + 1 );
	parentDirWide = Utility::GetWidePath( parentAnsi );
	if( parentDirWide.empty() || parentDirWide.find(L'?') != std::wstring::npos ) return false;

	wchar_t wideMask[MAX_PATH] = {};
	if( !::MultiByteToWideChar( 932, 0, maskAnsi.c_str(), -1, wideMask, MAX_PATH ) ) return false;
	widePattern = parentDirWide;
	if( widePattern.empty() || widePattern.back() != L'\\' ) widePattern += L'\\';
	widePattern += wideMask;
	return true;
}

bool CopyFindDataWToA( const WIN32_FIND_DATAW& source, const std::wstring& parentDirWide,
	const std::string& parentDirAnsi,
	LPWIN32_FIND_DATA destination )
{
	if( !destination ) return false;
	destination->dwFileAttributes = source.dwFileAttributes;
	destination->ftCreationTime = source.ftCreationTime;
	destination->ftLastAccessTime = source.ftLastAccessTime;
	destination->ftLastWriteTime = source.ftLastWriteTime;
	destination->nFileSizeHigh = source.nFileSizeHigh;
	destination->nFileSizeLow = source.nFileSizeLow;
	destination->dwReserved0 = source.dwReserved0;
	destination->dwReserved1 = source.dwReserved1;
	destination->cFileName[0] = '\0';
	destination->cAlternateFileName[0] = '\0';

	char fileName[MAX_PATH] = {};
	char alternateName[14] = {};
	::WideCharToMultiByte( 932, 0, source.cAlternateFileName, -1,
		alternateName, sizeof(alternateName), 0, 0 );
	::WideCharToMultiByte( 932, 0, source.cFileName, -1,
		fileName, sizeof(fileName), 0, 0 );

	// A best-fit conversion can be lossy without producing '?'. Record that
	// relationship only at the real directory-enumeration boundary, where the
	// source UTF-16 entry is known to be a filename. This avoids inspecting all
	// arbitrary text conversions while still allowing the drawing hook to
	// distinguish names such as U+00B7 and U+30FB.
	std::wstring sourceName(source.cFileName);
	if( Utility::IsBestFitConversion(sourceName, fileName) )
	{
		std::string displayKey = fileName;
		std::wstring displayValue = sourceName;
		if( !parentDirAnsi.empty() && !parentDirWide.empty() )
		{
			displayKey = parentDirAnsi + "\\" + fileName;
			displayValue = parentDirWide + L"\\" + sourceName;
		}
		Utility::RememberLossyDisplayName(displayKey, displayValue, true);
	}

	// '?' is not legal in a Windows filename, so one in the CP932 result means
	// that the name was not representable. Also replace a representable leaf
	// when the complete ANSI path would exceed Leeyes' MAX_PATH-sized buffers.
	// The latter is what makes long ASCII filenames work inside a Unicode folder.
	bool needsAlias = strchr(fileName, '?') != nullptr
		|| HasPathLengthIssue(parentDirAnsi, fileName);
	if( needsAlias && !parentDirWide.empty() )
	{
		if( alternateName[0] && !strchr(fileName, '?')
			&& ((source.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || SamePathExtension(std::string(fileName), std::string(alternateName))) )
		{
			strncpy_s( fileName, sizeof(fileName), alternateName, _TRUNCATE );
		}
		else
		{
			std::wstring fullWide = parentDirWide + L"\\" + source.cFileName;
			auto alias = Utility::GetOrCreateAsciiAlias( fullWide, parentDirAnsi );
			if( !alias.empty() )
			{
				Utility::RememberLossyDisplayName(alias, fullWide, true);
				auto slashPos = alias.find_last_of( '\\' );
				auto leafOnly = slashPos == std::string::npos ? alias : alias.substr( slashPos + 1 );
				strncpy_s( fileName, sizeof(fileName), leafOnly.c_str(), _TRUNCATE );
			}
		}
	}

	strncpy_s( destination->cFileName, sizeof(destination->cFileName), fileName, _TRUNCATE );
	strncpy_s( destination->cAlternateFileName, sizeof(destination->cAlternateFileName), alternateName, _TRUNCATE );
	return destination->cFileName[0] != '\0';
}

// Use a short name only if it preserves the extension used for format
// selection. Otherwise resolve the exact entry and give it a virtual alias.
void FixupFindData( const std::wstring& parentDirWide, const std::string& parentDirAnsi,
	LPWIN32_FIND_DATA lpFindFileData )
{
	bool hasUnknown = false;
	for( int pos = 0; lpFindFileData->cFileName[pos]; ++pos )
	{
		if( lpFindFileData->cFileName[pos] == '?' ) { hasUnknown = true; break; }
	}
	bool pathTooLong = HasPathLengthIssue(parentDirAnsi, lpFindFileData->cFileName);
	if( !hasUnknown && !pathTooLong ) return;
	std::string damagedName = lpFindFileData->cFileName;
	std::wstring exactWide;
	bool exactAvailable = false;
	if( hasUnknown && !parentDirAnsi.empty() )
	{
		// The ANSI result may contain both a '?' replacement and a CP932
		// best-fit character (U+00B7 becomes U+30FB). Resolve the complete path
		// by comparing the best-fit byte spelling against the real W directory
		// entries. When the result is unique, retain the original UTF-16 name
		// solely for display; cFileName remains the old ANSI/alternate value.
		if( Utility::ResolveAnsiPathCollision(parentDirAnsi + "\\" + damagedName, exactWide) )
		{
			exactAvailable = true;
			auto wideSlash = exactWide.find_last_of(L"\\/");
			std::wstring exactLeaf = wideSlash == std::wstring::npos
				? exactWide : exactWide.substr(wideSlash + 1);
			Utility::RememberLossyDisplayName(damagedName, exactLeaf);
			Utility::RememberLossyDisplayName(parentDirAnsi + "\\" + damagedName, exactWide);
		}
	}

	if( lpFindFileData->cAlternateFileName[0]
		&& ((lpFindFileData->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
			|| SamePathExtension(damagedName, std::string(lpFindFileData->cAlternateFileName))) )
	{
		::strncpy_s(lpFindFileData->cFileName,lpFindFileData->cAlternateFileName ,14);
		return;
	}

	if( parentDirWide.empty() ) return;

	// A short name identifies this exact directory entry even when multiple
	// Unicode names collapse to the same ANSI spelling. Do not choose the first
	// match of a wildcard when no unambiguous identity is available.
	if( lpFindFileData->cAlternateFileName[0] )
	{
		wchar_t shortName[14] = {};
		if( ::MultiByteToWideChar(932, MB_ERR_INVALID_CHARS, lpFindFileData->cAlternateFileName,
			-1, shortName, _countof(shortName)) )
		{
			WIN32_FIND_DATAW data = {};
			HANDLE hFind = Utility::FindFirstFileWLong(parentDirWide + L"\\" + shortName, &data);
			if( hFind != INVALID_HANDLE_VALUE )
			{
				::FindClose(hFind);
				exactWide = parentDirWide + L"\\" + data.cFileName;
				exactAvailable = true;
			}
		}
	}
	if( !exactAvailable ) return;
	auto alias = Utility::GetOrCreateAsciiAlias( exactWide, parentDirAnsi );
	if( !alias.empty() )
	{
		Utility::RememberLossyDisplayName(alias, exactWide, true);
		auto slashPos = alias.find_last_of( '\\' );
		auto leafOnly = slashPos == std::string::npos ? alias : alias.substr( slashPos + 1 );
		::strncpy_s(lpFindFileData->cFileName, _countof(lpFindFileData->cFileName),
			leafOnly.c_str(), _TRUNCATE);
	}
}

typedef HANDLE  (WINAPI *FindFirstFileFPtr)(LPCTSTR lpFileName,   LPWIN32_FIND_DATA lpFindFileData  );
FindFirstFileFPtr originalFindFirstFile = nullptr;

HANDLE  WINAPI FindFirstFileHook(LPCTSTR lpFileName,  LPWIN32_FIND_DATA lpFindFileData )
{
	LeeyesInternal::LongRun::AddFindFirst();
	HANDLE ret = originalFindFirstFile(lpFileName,lpFindFileData);
	// A best-fit CP932 spelling can contain no '?' yet name a different Unicode
	// entry (U+00B7 becomes U+30FB). Delphi also uses FindFirstFile for file
	// existence/metadata checks before invoking any image/archive plugin.
	if( ret == INVALID_HANDLE_VALUE && lpFileName && lpFindFileData
		&& !Utility::HasSyntheticAlias(lpFileName) )
	{
		std::wstring realPath;
		if( Utility::ResolveAnsiPathCollision(lpFileName, realPath,
			strchr(lpFileName, '*') != nullptr) )
		{
			WIN32_FIND_DATAW data = {};
			ret = Utility::FindFirstFileWLong(realPath, &data);
			if( ret != INVALID_HANDLE_VALUE )
			{
				std::string ansi(lpFileName);
				auto slash = ansi.find_last_of("\\/");
				CopyFindDataWToA(data, realPath.substr(0, realPath.find_last_of(L"\\/")),
					ansi.substr(0, slash), lpFindFileData);
				SearchContext context;
				context.parentDirAnsi = ansi.substr(0, slash);
					context.parentDirWide = realPath.substr(0, realPath.find_last_of(L"\\/"));
					context.wideEnumeration = true;
					RememberSearchContext(ret, context);
				#if UNICODEHACK_PATH_DEBUG
					Perf::RecordFindFirst(lpFileName, ret);
				#endif
					return ret;
				}
		}
	}
	if( ret != INVALID_HANDLE_VALUE ) ForgetSearchContext( ret );
	bool pathHasUnknown = HasUnknownChar( lpFileName );
	bool pathHasSynthetic = lpFileName && Utility::HasSyntheticAlias( lpFileName );
	bool pathNeedsUnicode = pathHasUnknown || pathHasSynthetic;
	const bool enumerationPattern = IsEnumerationPattern( lpFileName );
	std::string searchPattern;
	if( pathNeedsUnicode ) searchPattern = lpFileName;

	// FindFirstFileA fails before returning a handle when the directory itself
	// contains a CP932-unrepresentable character. Retry the same search through
	// the Unicode API, then let FindNextFileHook continue that W enumeration.
	if( ret == INVALID_HANDLE_VALUE && pathNeedsUnicode )
	{
		std::wstring widePattern;
		std::wstring parentDirWide;
		if( MakeWideSearchPattern( searchPattern.c_str(), widePattern, parentDirWide ) )
		{
			WIN32_FIND_DATAW wideFindData = {};
			ret = Utility::FindFirstFileWLong( widePattern, &wideFindData );
			if( ret != INVALID_HANDLE_VALUE )
			{
				std::string parentDirAnsi = searchPattern.substr( 0, searchPattern.find_last_of("\\/") );
				CopyFindDataWToA( wideFindData, parentDirWide, parentDirAnsi, lpFindFileData );
				SearchContext context;
				context.parentDirAnsi = parentDirAnsi;
				context.parentDirWide = parentDirWide;
				context.wideEnumeration = true;
				RememberSearchContext( ret, context );
			}
		}
	}

	if( ret != INVALID_HANDLE_VALUE && lpFindFileData )
	{
		bool resultHasUnknown = HasUnknownChar( lpFindFileData->cFileName );
		std::string resultParentAnsi;
		auto resultSlashPos = searchPattern.find_last_of( '\\' );
		if( resultSlashPos != std::string::npos )
			resultParentAnsi = searchPattern.substr( 0, resultSlashPos );
		bool resultPathTooLong = HasPathLengthIssue(resultParentAnsi, lpFindFileData->cFileName);
		// A normal ASCII directory search can return a CP932-unrepresentable child
		// several FindNextFile calls after FindFirstFile. Keep one context for
		// wildcard enumeration so that later children can be repaired; ordinary
		// single-file existence checks stay on the original fast path.
		if( pathNeedsUnicode || resultHasUnknown || resultPathTooLong
			|| enumerationPattern )
		{
			if( searchPattern.empty() ) searchPattern = lpFileName ? lpFileName : "";
			SearchContext context;
			auto slashPos = searchPattern.find_last_of( '\\' );
			if( slashPos != std::string::npos )
				context.parentDirAnsi = searchPattern.substr( 0, slashPos );
			auto existing = FindSearchContext( ret );
			if( existing ) context = existing->context;
			const bool mayNeedFixup = pathNeedsUnicode || resultHasUnknown || resultPathTooLong;
			if( !context.wideEnumeration && mayNeedFixup )
			{
				// Keep the normal wildcard path cheap. Resolve the Unicode parent only
				// when this result actually needs repair.
				if( context.parentDirWide.empty() )
					ResolveSearchParentDir( context );
				if( !context.parentDirWide.empty() )
					RememberSearchContext( ret, context );
			}
			else if( !existing )
				RememberSearchContext( ret, context );
			if( !context.wideEnumeration && mayNeedFixup
				&& !context.parentDirWide.empty() )
				FixupFindData( context.parentDirWide, context.parentDirAnsi, lpFindFileData );
		}
			#if UNICODEHACK_PATH_DEBUG
			LogFindResult("FindFirstFileA", lpFileName, lpFindFileData->cFileName);
			#endif
		}
	#if UNICODEHACK_PATH_DEBUG
		Perf::RecordFindFirst(lpFileName, ret);
	#endif
		return ret;
	}
void hookFindFirstFile()
{
	originalFindFirstFile = nCodeHook.createHookByName("kernelbase.dll", "FindFirstFileA", FindFirstFileHook);
	if( !originalFindFirstFile )
	{
		originalFindFirstFile = nCodeHook.createHookByName("kernel32.dll", "FindFirstFileA", FindFirstFileHook);
	}
	FILE* lf = nullptr;
	if( Utility::OpenDebugLog(&lf) )
	{
		fprintf(lf, "hookFindFirstFile install %s\n", originalFindFirstFile ? "OK" : "FAILED");
		fclose(lf);
	}
}

#if UNICODEHACK_PATH_DEBUG
typedef HANDLE (WINAPI *FindFirstFileWFPtr)(LPCWSTR, LPWIN32_FIND_DATAW);
FindFirstFileWFPtr originalFindFirstFileW = nullptr;

HANDLE WINAPI FindFirstFileWHook(LPCWSTR lpFileName, LPWIN32_FIND_DATAW lpFindFileData)
{
	static thread_local bool inside = false;
	if( inside || !originalFindFirstFileW )
		return originalFindFirstFileW ? originalFindFirstFileW(lpFileName, lpFindFileData)
			: INVALID_HANDLE_VALUE;
	inside = true;
	HANDLE ret = originalFindFirstFileW(lpFileName, lpFindFileData);
	inside = false;
	Perf::RecordFindFirstW(lpFileName, ret);
	Perf::RememberWideEnumeration(lpFileName, ret);
	return ret;
}

void hookFindFirstFileW()
{
	originalFindFirstFileW = nCodeHook.createHookByName("kernelbase.dll", "FindFirstFileW", FindFirstFileWHook);
	if( !originalFindFirstFileW )
		originalFindFirstFileW = nCodeHook.createHookByName("kernel32.dll", "FindFirstFileW", FindFirstFileWHook);
}
#endif


typedef BOOL  (WINAPI *FindNextFileFPtr)( HANDLE hFindFile,    LPWIN32_FIND_DATA lpFindFileData   );
FindNextFileFPtr originalFindNextFile = nullptr;


BOOL  WINAPI FindNextFileHook(HANDLE hFindFile,       LPWIN32_FIND_DATA lpFindFileData   )
{
	LeeyesInternal::LongRun::AddFindNext();
	auto contextEntry = FindSearchContext( hFindFile );
	bool hasContext = contextEntry != nullptr;
	SearchContext context;
	if( contextEntry ) context = contextEntry->context;
	#if UNICODEHACK_PATH_DEBUG
	if( hasContext && context.wideEnumeration ) ++EnumerationDiagnostic::ansiEnumerationNext;
	#endif

	WIN32_FIND_DATAW wideFindData = {};
	BOOL ret = (hasContext && context.wideEnumeration)
		? ::FindNextFileW( hFindFile, &wideFindData )
		: originalFindNextFile(hFindFile,lpFindFileData);
	if( ret && hasContext && context.wideEnumeration )
	{
		CopyFindDataWToA( wideFindData, context.parentDirWide, context.parentDirAnsi, lpFindFileData );
	}
	else if( ret && hasContext && (HasUnknownChar( lpFindFileData->cFileName )
		|| HasPathLengthIssue(context.parentDirAnsi, lpFindFileData->cFileName)) )
	{
		if( context.parentDirWide.empty() )
		{
			ResolveSearchParentDir( context );
			if( !context.parentDirWide.empty() )
				RememberSearchContext( hFindFile, context );
		}
		FixupFindData( context.parentDirWide, context.parentDirAnsi, lpFindFileData );
	}
	DWORD lastError = ret ? ERROR_SUCCESS : ::GetLastError();
	if( !ret && hasContext && lastError == ERROR_NO_MORE_FILES )
		ForgetSearchContext( hFindFile );
	if( !ret ) ::SetLastError(lastError);
	#if UNICODEHACK_PATH_DEBUG
	Perf::RecordFindNext(ret);
	#endif
	#if UNICODEHACK_PATH_DEBUG
	if( ret ) LogFindResult("FindNextFileA", nullptr, lpFindFileData->cFileName);
	#endif
	return ret;
}
void hookFindNextFile()
{
	originalFindNextFile = nCodeHook.createHookByName("kernelbase.dll", "FindNextFileA", FindNextFileHook);
	if( !originalFindNextFile )
	{
		originalFindNextFile = nCodeHook.createHookByName("kernel32.dll", "FindNextFileA", FindNextFileHook);
	}
	FILE* lf = nullptr;
	if( Utility::OpenDebugLog(&lf) )
	{
		fprintf(lf, "hookFindNextFile install %s\n", originalFindNextFile ? "OK" : "FAILED");
		fclose(lf);
	}
}

#if UNICODEHACK_PATH_DEBUG
typedef BOOL (WINAPI *FindNextFileWFPtr)(HANDLE, LPWIN32_FIND_DATAW);
FindNextFileWFPtr originalFindNextFileW = nullptr;

BOOL WINAPI FindNextFileWHook(HANDLE hFindFile, LPWIN32_FIND_DATAW lpFindFileData)
{
	static thread_local bool inside = false;
	if( inside || !originalFindNextFileW )
		return originalFindNextFileW ? originalFindNextFileW(hFindFile, lpFindFileData) : FALSE;
	inside = true;
	BOOL ret = originalFindNextFileW(hFindFile, lpFindFileData);
	inside = false;
	Perf::RecordFindNextW(ret);
	Perf::RecordWideEnumerationNext(hFindFile, ret);
	return ret;
}

void hookFindNextFileW()
{
	originalFindNextFileW = nCodeHook.createHookByName("kernelbase.dll", "FindNextFileW", FindNextFileWHook);
	if( !originalFindNextFileW )
		originalFindNextFileW = nCodeHook.createHookByName("kernel32.dll", "FindNextFileW", FindNextFileWHook);
}
#endif

typedef BOOL (WINAPI *FindCloseFPtr)( HANDLE hFindFile );
FindCloseFPtr originalFindClose = nullptr;

BOOL WINAPI FindCloseHook( HANDLE hFindFile )
{
	LeeyesInternal::LongRun::AddFindClose();
	#if UNICODEHACK_PATH_DEBUG
	Perf::RecordFindClose();
	Perf::RecordWideEnumerationClose( hFindFile );
	#endif
	// FindClose is the final cleanup point for both the normal A enumeration
	// and the W enumeration created by the Unicode fallback.
	ForgetSearchContext( hFindFile );
	return originalFindClose ? originalFindClose( hFindFile ) : FALSE;
}

void hookFindClose()
{
	originalFindClose = nCodeHook.createHookByName("kernelbase.dll", "FindClose", FindCloseHook);
	if( !originalFindClose )
		originalFindClose = nCodeHook.createHookByName("kernel32.dll", "FindClose", FindCloseHook);
}
#endif




typedef HANDLE  (WINAPI *CreateFileAFPtr)(     __in     LPCSTR lpFileName,
    __in     DWORD dwDesiredAccess,
    __in     DWORD dwShareMode,
    __in_opt LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    __in     DWORD dwCreationDisposition,
    __in     DWORD dwFlagsAndAttributes,
    __in_opt HANDLE hTemplateFile
);
CreateFileAFPtr originalCreateFileA = nullptr;

bool IsExtendedAnsiPath( LPCSTR path )
{
	return path && strncmp(path, "\\\\?\\", 4) == 0;
}

LPCSTR StripExtendedAnsiPrefix( LPCSTR path )
{
	return IsExtendedAnsiPath(path) ? path + 4 : path;
}

bool IsDiagnosticImageOrArchivePathA( LPCSTR path )
{
	if( !path ) return true;
	const char* slash = strrchr(path, '\\');
	if( !slash ) slash = strrchr(path, '/');
	const char* leaf = slash ? slash + 1 : path;
	if( _stricmp(leaf, "desktop.ini") == 0 || _stricmp(leaf, "Thumbs.db") == 0 ) return false;
	const char* dot = strrchr(leaf, '.');
	if( !dot ) return true;
	static const char* extensions[] = {
		".jpg", ".jpeg", ".jpe", ".jfif", ".png", ".gif", ".bmp", ".webp", ".avif",
		".tif", ".tiff", ".tga", ".psd", ".j2k", ".jp2", ".jpf", ".jpm", ".jpx",
		".bpg", ".tlg", ".mag", ".eri", ".mng", ".pi", ".ugoira", ".webm", ".swf",
		".flv", ".pdf", ".zip", ".rar", ".7z", ".lzh", ".cbz", ".cbr", nullptr
	};
	for( const char** extension = extensions; *extension; ++extension )
		if( _stricmp(dot, *extension) == 0 ) return true;
	return false;
}

bool IsDiagnosticImageOrArchivePathW( LPCWSTR path )
{
	if( !path ) return true;
	const wchar_t* slash = wcsrchr(path, L'\\');
	const wchar_t* forwardSlash = wcsrchr(path, L'/');
	if( forwardSlash && (!slash || forwardSlash > slash) ) slash = forwardSlash;
	const wchar_t* leaf = slash ? slash + 1 : path;
	if( _wcsicmp(leaf, L"desktop.ini") == 0 || _wcsicmp(leaf, L"Thumbs.db") == 0 ) return false;
	const wchar_t* dot = wcsrchr(leaf, L'.');
	if( !dot ) return true;
	static const wchar_t* extensions[] = {
		L".jpg", L".jpeg", L".jpe", L".jfif", L".png", L".gif", L".bmp", L".webp", L".avif",
		L".tif", L".tiff", L".tga", L".psd", L".j2k", L".jp2", L".jpf", L".jpm", L".jpx",
		L".bpg", L".tlg", L".mag", L".eri", L".mng", L".pi", L".ugoira", L".webm", L".swf",
		L".flv", L".pdf", L".zip", L".rar", L".7z", L".lzh", L".cbz", L".cbr", nullptr
	};
	for( const wchar_t** extension = extensions; *extension; ++extension )
		if( _wcsicmp(dot, *extension) == 0 ) return true;
	return false;
}

bool ShouldLogFileOpenFailureA( LPCSTR path, DWORD lastError )
{
	if( !IsDiagnosticImageOrArchivePathA(path) ) return false;
	if( lastError == ERROR_ACCESS_DENIED && path
		&& (strstr(path, "\\System Volume Information\\") || strstr(path, "\\Recovery\\")) ) return false;
	return true;
}

bool ShouldLogFileOpenFailureW( LPCWSTR path, DWORD lastError )
{
	if( !IsDiagnosticImageOrArchivePathW(path) ) return false;
	if( lastError == ERROR_ACCESS_DENIED && path
		&& (wcsstr(path, L"\\System Volume Information\\") || wcsstr(path, L"\\Recovery\\")) ) return false;
	return true;
}

HANDLE  WINAPI CreateFileAHook(    __in     LPCSTR lpFileName,
    __in     DWORD dwDesiredAccess,
    __in     DWORD dwShareMode,
    __in_opt LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    __in     DWORD dwCreationDisposition,
    __in     DWORD dwFlagsAndAttributes,
    __in_opt HANDLE hTemplateFile
)
{
	LPCSTR pathForWideResolution = StripExtendedAnsiPrefix(lpFileName);
	bool hasExtendedPrefix = IsExtendedAnsiPath(lpFileName);
	bool hasUnknown = pathForWideResolution && strchr( pathForWideResolution, '?' ) != nullptr;
	bool hasSyntheticAlias = pathForWideResolution && Utility::HasSyntheticAlias(pathForWideResolution);
	std::wstring resolvedWide;
	bool wideAttempted = false;
	HANDLE ret = INVALID_HANDLE_VALUE;
	DWORD originalErrorA = ERROR_SUCCESS;
	if( hasUnknown || hasExtendedPrefix || hasSyntheticAlias )
	{
		resolvedWide = Utility::GetWidePath( pathForWideResolution );
		if( !resolvedWide.empty() && resolvedWide.find(L'?') == std::wstring::npos )
		{
			ret = Utility::CreateFileWLong( resolvedWide, dwDesiredAccess, dwShareMode, lpSecurityAttributes,
				dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile );
			wideAttempted = true;
		}
	}
	if( !wideAttempted )
	{
		ret = originalCreateFileA(lpFileName,dwDesiredAccess, dwShareMode,lpSecurityAttributes,dwCreationDisposition,dwFlagsAndAttributes  ,hTemplateFile   );
		originalErrorA = ::GetLastError();
	}
#if UNICODEHACK_PATH_DEBUG
	{
		FILE* lf = nullptr;
		if( Utility::OpenDebugLog(&lf) )
		{
			fprintf(lf, "CreateFileA in=[%s] ret=%s\n", lpFileName ? lpFileName : "<null>", (ret != INVALID_HANDLE_VALUE) ? "SUCCESS" : "FAIL");
			fclose(lf);
		}
	}
#endif
	if( ret == INVALID_HANDLE_VALUE && !wideAttempted )
	{
		if( resolvedWide.empty() ) resolvedWide = Utility::GetWidePath( pathForWideResolution );
		if( resolvedWide.empty() || Utility::GetFileAttributesWLong(resolvedWide) == INVALID_FILE_ATTRIBUTES )
		{
			std::wstring collisionPath;
			if( Utility::ResolveAnsiPathCollision(pathForWideResolution, collisionPath) )
				resolvedWide = collisionPath;
		}
	#if UNICODEHACK_PATH_DEBUG
		{
			FILE* lf = nullptr;
			if( Utility::OpenDebugLog(&lf) )
			{
				fprintf(lf, "ansi_in=[%s]\n", lpFileName);
				char wideAsAnsiForLog[MAX_PATH*2] = {};
				WideCharToMultiByte(CP_UTF8, 0, resolvedWide.c_str(), -1, wideAsAnsiForLog, sizeof(wideAsAnsiForLog), 0, 0);
				fprintf(lf, "resolved_wide(utf8)=[%s]\n", wideAsAnsiForLog);
				fclose(lf);
			}
		}
	#endif
		ret = Utility::CreateFileWLong(resolvedWide, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
		DWORD lastErr2 = ::GetLastError();
		originalErrorA = lastErr2;
	#if UNICODEHACK_PATH_DEBUG
		{
			FILE* lf = nullptr;
			if( Utility::OpenDebugLog(&lf) )
			{
				fprintf(lf, "CreateFileW result: %s (lastError=%lu)\n", (ret != INVALID_HANDLE_VALUE) ? "SUCCESS" : "FAIL", lastErr2);
				fclose(lf);
			}
		}
	#endif
		::SetLastError(lastErr2);
	}
	if( hasSyntheticAlias )
		LeeyesInternal::LongRun::AddCreateFileSynthetic( ret != INVALID_HANDLE_VALUE );
#if UNICODEHACK_PLUGIN_DEBUG
	DWORD failureError = originalErrorA;
	if( ret == INVALID_HANDLE_VALUE && ShouldLogFileOpenFailureA(lpFileName, failureError) )
	{
		::SetLastError(failureError);
		SusieAM00::LogFailureEvent("CreateFileA", "kernel32", lpFileName, static_cast<int>(failureError), -1);
		::SetLastError(failureError);
	}
#endif
	return ret;
}
void hookCreateFileA()
{
	originalCreateFileA = nCodeHook.createHookByName("kernelbase.dll", "CreateFileA", CreateFileAHook);
	FILE* lf = nullptr;
	if( Utility::OpenDebugLog(&lf) )
	{
		fprintf(lf, "hookCreateFileA install %s\n", originalCreateFileA ? "OK" : "FAILED");
		fclose(lf);
	}
}

// Synthetic names exist only inside this process. A child such as ffmpeg
// cannot resolve them through our file hooks, so pass the real Unicode path
// when a complete command-line argument names a registered synthetic path.
typedef BOOL (WINAPI *CreateProcessAFPtr)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES,
 LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);
CreateProcessAFPtr originalCreateProcessA = nullptr;

bool AnsiToProcessWide(const char* text, std::wstring& result)
{
 if (!text) { result.clear(); return true; }
 int n = MultiByteToWideChar(CP_ACP, 0, text, -1, nullptr, 0);
 if (!n) return false;
 std::vector<wchar_t> buffer(n);
 if (!MultiByteToWideChar(CP_ACP, 0, text, -1, buffer.data(), n)) return false;
 result.assign(buffer.data());
 return true;
}

bool IsCommandLineSpace(unsigned char value)
{
 return value == ' ' || value == '\t';
}

bool IsCommandLineLeadByte(unsigned char value)
{
 return ::IsDBCSLeadByteEx(CP_ACP, value) != FALSE;
}

bool DecodeCommandLineArgument(const std::string& input, size_t& position,
	std::string& argument, bool executableName)
{
 while (position < input.size() && IsCommandLineSpace(static_cast<unsigned char>(input[position]))) ++position;
 if (position == input.size()) return false;

 argument.clear();
 if (executableName)
 {
  const bool quotedExecutable = input[position] == '"';
  if (quotedExecutable) ++position;
  while (position < input.size())
  {
   const unsigned char value = static_cast<unsigned char>(input[position]);
   if (IsCommandLineLeadByte(value) && position + 1 < input.size())
   {
    argument.push_back(input[position++]);
    argument.push_back(input[position++]);
    continue;
   }
   if (quotedExecutable ? value == '"' : IsCommandLineSpace(value))
   {
    if (quotedExecutable) ++position;
    break;
   }
   argument.push_back(input[position++]);
  }
  return true;
 }
 bool quoted = false;
 while (position < input.size())
 {
  const unsigned char value = static_cast<unsigned char>(input[position]);
  if (IsCommandLineLeadByte(value))
  {
   if (position + 1 >= input.size()) { argument.push_back(input[position++]); continue; }
   argument.push_back(input[position++]);
   argument.push_back(input[position++]);
   continue;
  }
  if (IsCommandLineSpace(value) && !quoted) break;
  if (value == '\\')
  {
   size_t slashEnd = position;
   while (slashEnd < input.size() && input[slashEnd] == '\\') ++slashEnd;
   const size_t slashCount = slashEnd - position;
   if (slashEnd < input.size() && input[slashEnd] == '"')
   {
    argument.append(slashCount / 2, '\\');
    if (slashCount % 2)
    {
     argument.push_back('"');
     position = slashEnd + 1;
    }
    else if (quoted && slashEnd + 1 < input.size() && input[slashEnd + 1] == '"')
    {
     // The Microsoft CRT treats a doubled quote inside a quoted argument as
     // one literal quote. Preserve it in the decoded spelling for alias match.
     argument.push_back('"');
     position = slashEnd + 2;
    }
    else
    {
     quoted = !quoted;
     position = slashEnd + 1;
    }
   }
   else
   {
    argument.append(slashCount, '\\');
    position = slashEnd;
   }
   continue;
  }
  if (value == '"')
  {
   if (quoted && position + 1 < input.size() && input[position + 1] == '"')
   {
    argument.push_back('"');
    position += 2;
   }
   else
   {
    quoted = !quoted;
    ++position;
   }
   continue;
  }
  argument.push_back(input[position++]);
 }
 return true;
}

bool AppendAnsiRange(const std::string& input, size_t start, size_t length, std::wstring& output)
{
 if (!length) return true;
 std::string bytes = input.substr(start, length);
 std::wstring wide;
 if (!AnsiToProcessWide(bytes.c_str(), wide)) return false;
 output.append(wide);
 return true;
}

std::wstring QuoteProcessArgument(const std::wstring& argument)
{
 std::wstring quoted(1, L'"');
 size_t slashes = 0;
 for (wchar_t value : argument)
 {
  if (value == L'\\') { ++slashes; continue; }
  if (value == L'"')
  {
   quoted.append(slashes * 2 + 1, L'\\');
   quoted.push_back(value);
  }
  else
  {
   quoted.append(slashes, L'\\');
   quoted.push_back(value);
  }
  slashes = 0;
 }
 quoted.append(slashes * 2, L'\\');
 quoted.push_back(L'"');
 return quoted;
}

bool ConvertCommandLineAliases(const std::string& input, std::wstring& output, bool& replaced)
{
 output.clear();
 replaced = false;
 size_t position = 0, copiedThrough = 0;
 bool executableName = true;
 while (position < input.size())
 {
  while (position < input.size() && IsCommandLineSpace(static_cast<unsigned char>(input[position]))) ++position;
  if (position == input.size()) break;
  const size_t argumentStart = position;
  std::string argument;
  if (!DecodeCommandLineArgument(input, position, argument, executableName)) return false;
  executableName = false;
  const size_t argumentEnd = position;
  std::wstring realPath;
  if (Utility::LookupSyntheticPathAlias(argument, realPath))
  {
   if (!AppendAnsiRange(input, copiedThrough, argumentStart - copiedThrough, output)) return false;
   output += QuoteProcessArgument(realPath);
   copiedThrough = argumentEnd;
   replaced = true;
  }
  // Leave all untouched arguments byte-for-byte equivalent in the command
  // line, preserving their original quoting and escaping semantics.
  while (position < input.size() && IsCommandLineSpace(static_cast<unsigned char>(input[position]))) ++position;
 }
 if (!replaced) return true;
 return AppendAnsiRange(input, copiedThrough, input.size() - copiedThrough, output);
}

BOOL WINAPI CreateProcessAHook(LPCSTR application, LPSTR command,
 LPSECURITY_ATTRIBUTES processAttributes, LPSECURITY_ATTRIBUTES threadAttributes,
 BOOL inheritHandles, DWORD flags, LPVOID environment, LPCSTR currentDirectory,
 LPSTARTUPINFOA startup, LPPROCESS_INFORMATION processInfo)
{
 if (command && startup && !(flags & EXTENDED_STARTUPINFO_PRESENT))
 {
  std::string input(command);
  std::wstring converted;
  bool replaced = false;
  if (ConvertCommandLineAliases(input, converted, replaced) && replaced)
  {
   std::wstring app, dir, reserved, desktop, title;
   if (AnsiToProcessWide(application, app) && AnsiToProcessWide(currentDirectory, dir) &&
       AnsiToProcessWide(startup->lpReserved, reserved) && AnsiToProcessWide(startup->lpDesktop, desktop) &&
       AnsiToProcessWide(startup->lpTitle, title))
   {
    STARTUPINFOW wide = {};
    wide.cb = sizeof(wide);
    wide.lpReserved = startup->lpReserved ? const_cast<LPWSTR>(reserved.c_str()) : nullptr;
    wide.lpDesktop = startup->lpDesktop ? const_cast<LPWSTR>(desktop.c_str()) : nullptr;
    wide.lpTitle = startup->lpTitle ? const_cast<LPWSTR>(title.c_str()) : nullptr;
    wide.dwX=startup->dwX; wide.dwY=startup->dwY; wide.dwXSize=startup->dwXSize; wide.dwYSize=startup->dwYSize;
    wide.dwXCountChars=startup->dwXCountChars; wide.dwYCountChars=startup->dwYCountChars;
    wide.dwFillAttribute=startup->dwFillAttribute; wide.dwFlags=startup->dwFlags;
    wide.wShowWindow=startup->wShowWindow; wide.cbReserved2=startup->cbReserved2; wide.lpReserved2=startup->lpReserved2;
    wide.hStdInput=startup->hStdInput; wide.hStdOutput=startup->hStdOutput; wide.hStdError=startup->hStdError;
    return CreateProcessW(application ? app.c_str() : nullptr, &converted[0], processAttributes,
      threadAttributes, inheritHandles, flags, environment, currentDirectory ? dir.c_str() : nullptr, &wide, processInfo);
   }
  }
 }
 return originalCreateProcessA(application, command, processAttributes, threadAttributes,
  inheritHandles, flags, environment, currentDirectory, startup, processInfo);
}

void hookCreateProcessA()
{
 originalCreateProcessA = nCodeHook.createHookByName("kernelbase.dll", "CreateProcessA", CreateProcessAHook);
}

// Diagnostic-only: CreateFileA is the only variant this patch has ever needed to fix up,
// on the assumption Leeyes' own file I/O is ANSI/MBCS throughout. This hook exists only to
// confirm or rule that out - if Leeyes (or a Tnt-Unicode-aware code path inside it) calls
// CreateFileW directly with an already-corrupted ('?'-containing) wide string, no ANSI hook
// could ever see or fix that call.
typedef HANDLE  (WINAPI *CreateFileWFPtr)(     __in     LPCWSTR lpFileName,
    __in     DWORD dwDesiredAccess,
    __in     DWORD dwShareMode,
    __in_opt LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    __in     DWORD dwCreationDisposition,
    __in     DWORD dwFlagsAndAttributes,
    __in_opt HANDLE hTemplateFile
);
CreateFileWFPtr originalCreateFileW = nullptr;

bool TryResolveSyntheticWidePath(LPCWSTR path, std::wstring& resolved)
{
	if( !path || !wcsstr(path, L"\\~u") ) return false;
	std::string ansiPath;
	if( !Utility::WideToCP932(path, ansiPath) ) return false;
	if( ansiPath.compare(0, 8, "\\\\?\\UNC\\") == 0 )
		ansiPath = "\\\\" + ansiPath.substr(8);
	else if( ansiPath.compare(0, 4, "\\\\?\\") == 0 )
		ansiPath.erase(0, 4);
	return Utility::LookupSyntheticPathAlias(ansiPath, resolved);
}

HANDLE  WINAPI CreateFileWHook(    __in     LPCWSTR lpFileName,
    __in     DWORD dwDesiredAccess,
    __in     DWORD dwShareMode,
    __in_opt LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    __in     DWORD dwCreationDisposition,
    __in     DWORD dwFlagsAndAttributes,
    __in_opt HANDLE hTemplateFile
)
{
	std::wstring resolved;
	HANDLE ret = TryResolveSyntheticWidePath(lpFileName, resolved)
		? Utility::CreateFileWLong(resolved, dwDesiredAccess, dwShareMode, lpSecurityAttributes,
			dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile)
		: originalCreateFileW(lpFileName,dwDesiredAccess, dwShareMode,lpSecurityAttributes,dwCreationDisposition,dwFlagsAndAttributes  ,hTemplateFile   );
	const DWORD originalErrorW = ::GetLastError();
	if( ret == INVALID_HANDLE_VALUE && lpFileName )
	{
		std::wstring collisionPath;
		if( Utility::ResolveWidePathCollision(lpFileName, collisionPath) )
			ret = Utility::CreateFileWLong(collisionPath, dwDesiredAccess, dwShareMode,
				lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
	}
#if UNICODEHACK_PATH_DEBUG
	{
		FILE* lf = nullptr;
		if( Utility::OpenDebugLog(&lf) )
		{
			char utf8[MAX_PATH*2] = {};
			WideCharToMultiByte(CP_UTF8, 0, lpFileName ? lpFileName : L"<null>", -1, utf8, sizeof(utf8), 0, 0);
			fprintf(lf, "CreateFileW in(utf8)=[%s] ret=%s\n", utf8, (ret != INVALID_HANDLE_VALUE) ? "SUCCESS" : "FAIL");
			fclose(lf);
		}
	}
	#endif
#if UNICODEHACK_PLUGIN_DEBUG
	DWORD failureError = originalErrorW;
	if( ret == INVALID_HANDLE_VALUE && ShouldLogFileOpenFailureW(lpFileName, failureError) )
	{
		::SetLastError(failureError);
		SusieAM00::LogFailureEventW("CreateFileW", "kernel32", lpFileName, static_cast<int>(failureError), -1);
		::SetLastError(failureError);
	}
#endif
	return ret;
}
void hookCreateFileW()
{
	originalCreateFileW = nCodeHook.createHookByName("kernelbase.dll", "CreateFileW", CreateFileWHook);
	FILE* lf = nullptr;
	if( Utility::OpenDebugLog(&lf) )
	{
		fprintf(lf, "hookCreateFileW install %s\n", originalCreateFileW ? "OK" : "FAILED");
		fclose(lf);
	}
}

typedef DWORD (WINAPI *GetFileAttributesWFPtr)( LPCWSTR lpFileName );
GetFileAttributesWFPtr originalGetFileAttributesW = nullptr;
DWORD WINAPI GetFileAttributesWHook( LPCWSTR lpFileName )
{
	std::wstring resolved;
	DWORD ret = TryResolveSyntheticWidePath(lpFileName, resolved)
		? Utility::GetFileAttributesWLong(resolved)
		: originalGetFileAttributesW(lpFileName);
	if( ret == INVALID_FILE_ATTRIBUTES && lpFileName
		&& Utility::ResolveWidePathCollision(lpFileName, resolved) )
		ret = Utility::GetFileAttributesWLong(resolved);
	return ret;
}
void hookGetFileAttributesW()
{
	originalGetFileAttributesW = nCodeHook.createHookByName("kernelbase.dll", "GetFileAttributesW", GetFileAttributesWHook);
}

typedef BOOL (WINAPI *GetFileAttributesExWFPtr)( LPCWSTR lpFileName, GET_FILEEX_INFO_LEVELS fInfoLevelId, LPVOID lpFileInformation );
GetFileAttributesExWFPtr originalGetFileAttributesExW = nullptr;
BOOL WINAPI GetFileAttributesExWHook( LPCWSTR lpFileName, GET_FILEEX_INFO_LEVELS fInfoLevelId, LPVOID lpFileInformation )
{
	std::wstring resolved;
	BOOL ret = TryResolveSyntheticWidePath(lpFileName, resolved)
		? Utility::GetFileAttributesExWLong(resolved, fInfoLevelId, lpFileInformation)
		: originalGetFileAttributesExW(lpFileName, fInfoLevelId, lpFileInformation);
	if( !ret && lpFileName
		&& Utility::ResolveWidePathCollision(lpFileName, resolved) )
		ret = Utility::GetFileAttributesExWLong(resolved, fInfoLevelId, lpFileInformation);
	return ret;
}
void hookGetFileAttributesExW()
{
	originalGetFileAttributesExW = nCodeHook.createHookByName("kernelbase.dll", "GetFileAttributesExW", GetFileAttributesExWHook);
}

// Diagnostic-only: CreateFile2 is the Unicode-only file-open API introduced in Windows 8,
// commonly used by WIC (Windows Imaging Component) - which this codebase's own WIC_Loader.spi
// plugin depends on - to open files for decoding. If Leeyes' image pipeline goes through WIC
// somewhere, CreateFile2 could be the actual file-open call, entirely invisible to the
// CreateFileA/W hooks above.
typedef HANDLE (WINAPI *CreateFile2FPtr)(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, DWORD dwCreationDisposition, LPVOID pCreateExParams);
CreateFile2FPtr originalCreateFile2 = nullptr;

HANDLE CreateFile2ResolvedPath( const std::wstring& path, DWORD desiredAccess,
	DWORD shareMode, DWORD creationDisposition, LPVOID extendedParams )
{
	if( !originalCreateFile2 ) return INVALID_HANDLE_VALUE;
	auto extended = Utility::ToExtendedPath(path);
	return originalCreateFile2( extended.c_str(), desiredAccess, shareMode,
		creationDisposition, extendedParams );
}

HANDLE WINAPI CreateFile2Hook(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, DWORD dwCreationDisposition, LPVOID pCreateExParams)
{
	std::wstring resolved;
	HANDLE ret = TryResolveSyntheticWidePath(lpFileName, resolved)
		? CreateFile2ResolvedPath(resolved, dwDesiredAccess, dwShareMode,
			dwCreationDisposition, pCreateExParams)
		: originalCreateFile2(lpFileName, dwDesiredAccess, dwShareMode, dwCreationDisposition, pCreateExParams);
	const DWORD originalError2 = ::GetLastError();
	if( ret == INVALID_HANDLE_VALUE && lpFileName
		&& Utility::ResolveWidePathCollision(lpFileName, resolved) )
		ret = CreateFile2ResolvedPath(resolved, dwDesiredAccess, dwShareMode,
			dwCreationDisposition, pCreateExParams);
#if UNICODEHACK_PATH_DEBUG
	{
		FILE* lf = nullptr;
		if( Utility::OpenDebugLog(&lf) )
		{
			char utf8[MAX_PATH*2] = {};
			WideCharToMultiByte(CP_UTF8, 0, lpFileName ? lpFileName : L"<null>", -1, utf8, sizeof(utf8), 0, 0);
			fprintf(lf, "CreateFile2 in(utf8)=[%s] ret=%s\n", utf8, (ret != INVALID_HANDLE_VALUE) ? "SUCCESS" : "FAIL");
			fclose(lf);
		}
	}
	#endif
#if UNICODEHACK_PLUGIN_DEBUG
	DWORD failureError = originalError2;
	if( ret == INVALID_HANDLE_VALUE && ShouldLogFileOpenFailureW(lpFileName, failureError) )
	{
		::SetLastError(failureError);
		SusieAM00::LogFailureEventW("CreateFile2", "kernel32", lpFileName, static_cast<int>(failureError), -1);
		::SetLastError(failureError);
	}
#endif
	return ret;
}
void hookCreateFile2()
{
	originalCreateFile2 = nCodeHook.createHookByName("kernelbase.dll", "CreateFile2", CreateFile2Hook);
	FILE* lf = nullptr;
	if( Utility::OpenDebugLog(&lf) )
	{
		fprintf(lf, "hookCreateFile2 install %s\n", originalCreateFile2 ? "OK" : "FAILED");
		fclose(lf);
	}
}


// Many apps (Leeyes included, apparently) check a file's existence/attributes via
// GetFileAttributesA before attempting to actually open it. Without this hook, that
// pre-check fails on a '?'-corrupted ANSI name even though CreateFileAHook's fallback
// would have successfully opened the real file, so the app never gets that far.
typedef DWORD (WINAPI *GetFileAttributesAFPtr)( LPCSTR lpFileName );
GetFileAttributesAFPtr originalGetFileAttributesA = nullptr;
DWORD WINAPI GetFileAttributesAHook( LPCSTR lpFileName )
{
	LPCSTR pathForWideResolution = StripExtendedAnsiPrefix(lpFileName);
	bool hasExtendedPrefix = IsExtendedAnsiPath(lpFileName);
	bool hasUnknown = pathForWideResolution && strchr( pathForWideResolution, '?' ) != nullptr;
	bool hasSyntheticAlias = pathForWideResolution && Utility::HasSyntheticAlias(pathForWideResolution);
	std::wstring resolvedWide;
	bool wideAttempted = false;
	DWORD ret = INVALID_FILE_ATTRIBUTES;
	if( hasUnknown || hasExtendedPrefix || hasSyntheticAlias )
	{
		resolvedWide = Utility::GetWidePath( pathForWideResolution );
		if( !resolvedWide.empty() && resolvedWide.find(L'?') == std::wstring::npos )
		{
			ret = Utility::GetFileAttributesWLong( resolvedWide );
			wideAttempted = true;
		}
	}
	if( !wideAttempted ) ret = originalGetFileAttributesA( lpFileName );
#if UNICODEHACK_PATH_DEBUG
	{
		FILE* lf = nullptr;
		if( Utility::OpenDebugLog(&lf) )
		{
			fprintf(lf, "GetFileAttributesA in=[%s] ret=%s\n", lpFileName ? lpFileName : "<null>", (ret != INVALID_FILE_ATTRIBUTES) ? "SUCCESS" : "FAIL");
			fclose(lf);
		}
	}
#endif
	if( ret == INVALID_FILE_ATTRIBUTES && !wideAttempted )
	{
		if( resolvedWide.empty() ) resolvedWide = Utility::GetWidePath( pathForWideResolution );
		if( resolvedWide.empty() || Utility::GetFileAttributesWLong(resolvedWide) == INVALID_FILE_ATTRIBUTES )
		{
			std::wstring collisionPath;
			if( Utility::ResolveAnsiPathCollision(pathForWideResolution, collisionPath) )
				resolvedWide = collisionPath;
		}
		ret = Utility::GetFileAttributesWLong( resolvedWide );
#if UNICODEHACK_PATH_DEBUG
		FILE* lf = nullptr;
		if( Utility::OpenDebugLog(&lf) )
		{
			char wideAsAnsiForLog[MAX_PATH*2] = {};
			WideCharToMultiByte(CP_UTF8, 0, resolvedWide.c_str(), -1, wideAsAnsiForLog, sizeof(wideAsAnsiForLog), 0, 0);
			fprintf(lf, "GetFileAttributesA ansi_in=[%s] resolved_wide(utf8)=[%s] result=%s\n",
				lpFileName, wideAsAnsiForLog, (ret != INVALID_FILE_ATTRIBUTES) ? "SUCCESS" : "FAIL");
			fclose(lf);
		}
#endif
	}
	return ret;
}
void hookGetFileAttributesA()
{
	originalGetFileAttributesA = nCodeHook.createHookByName("kernelbase.dll", "GetFileAttributesA", GetFileAttributesAHook);
	FILE* lf = nullptr;
	if( Utility::OpenDebugLog(&lf) )
	{
		fprintf(lf, "hookGetFileAttributesA install %s\n", originalGetFileAttributesA ? "OK" : "FAILED");
		fclose(lf);
	}
}

typedef BOOL (WINAPI *GetFileAttributesExAFPtr)( LPCSTR lpFileName, GET_FILEEX_INFO_LEVELS fInfoLevelId, LPVOID lpFileInformation );
GetFileAttributesExAFPtr originalGetFileAttributesExA = nullptr;
BOOL WINAPI GetFileAttributesExAHook( LPCSTR lpFileName, GET_FILEEX_INFO_LEVELS fInfoLevelId, LPVOID lpFileInformation )
{
	LPCSTR pathForWideResolution = StripExtendedAnsiPrefix(lpFileName);
	bool hasExtendedPrefix = IsExtendedAnsiPath(lpFileName);
	bool hasUnknown = pathForWideResolution && strchr( pathForWideResolution, '?' ) != nullptr;
	bool hasSyntheticAlias = pathForWideResolution && Utility::HasSyntheticAlias(pathForWideResolution);
	std::wstring resolvedWide;
	bool wideAttempted = false;
	BOOL ret = FALSE;
	if( hasUnknown || hasExtendedPrefix || hasSyntheticAlias )
	{
		resolvedWide = Utility::GetWidePath( pathForWideResolution );
		if( !resolvedWide.empty() && resolvedWide.find(L'?') == std::wstring::npos )
		{
			ret = Utility::GetFileAttributesExWLong( resolvedWide, fInfoLevelId, lpFileInformation );
			wideAttempted = true;
		}
	}
	if( !wideAttempted ) ret = originalGetFileAttributesExA( lpFileName, fInfoLevelId, lpFileInformation );
#if UNICODEHACK_PATH_DEBUG
	{
		FILE* lf = nullptr;
		if( Utility::OpenDebugLog(&lf) )
		{
			fprintf(lf, "GetFileAttributesExA in=[%s] ret=%s\n", lpFileName ? lpFileName : "<null>", ret ? "SUCCESS" : "FAIL");
			fclose(lf);
		}
	}
#endif
	if( !ret && !wideAttempted )
	{
		if( resolvedWide.empty() ) resolvedWide = Utility::GetWidePath( pathForWideResolution );
		if( resolvedWide.empty() || Utility::GetFileAttributesWLong(resolvedWide) == INVALID_FILE_ATTRIBUTES )
		{
			std::wstring collisionPath;
			if( Utility::ResolveAnsiPathCollision(pathForWideResolution, collisionPath) )
				resolvedWide = collisionPath;
		}
		ret = Utility::GetFileAttributesExWLong( resolvedWide, fInfoLevelId, lpFileInformation );
	}
	return ret;
}
void hookGetFileAttributesExA()
{
	originalGetFileAttributesExA = nCodeHook.createHookByName("kernelbase.dll", "GetFileAttributesExA", GetFileAttributesExAHook);
	FILE* lf = nullptr;
	if( Utility::OpenDebugLog(&lf) )
	{
		fprintf(lf, "hookGetFileAttributesExA install %s\n", originalGetFileAttributesExA ? "OK" : "FAILED");
		fclose(lf);
	}
}

	// Leeyes keeps file-list entries in ANSI form.  Entries that cannot be
	// represented in CP932 are given a process-local ASCII alias by the
	// enumeration hooks, so file operations must resolve that alias too.
	bool ResolveAnsiOperationPath( LPCSTR input, bool mustExist, std::wstring& wide )
	{
		if( !input || !*input ) return false;
		std::string ansi(input);
		if( Utility::LookupSyntheticPathAlias(ansi, wide) ) return true;
		bool hasLossyName = Utility::LookupLossyDisplayName(input, -1, wide);
		if( hasLossyName
			&& wide.find(L'?') == std::wstring::npos
			&& (!mustExist || Utility::GetFileAttributesWLong(wide) != INVALID_FILE_ATTRIBUTES) )
			return true;
		if( !hasLossyName && !Utility::HasSyntheticAlias(ansi) && ansi.find('?') == std::string::npos )
		{
			wide = Utility::GetWidePath(ansi);
			return false;
		}

		wide = Utility::GetWidePath(ansi);
		if( wide.empty() || wide.find(L'?') != std::wstring::npos )
		{
			std::wstring collision;
			if( Utility::ResolveAnsiPathCollision(ansi, collision) ) wide.swap(collision);
		}
		return !wide.empty() && wide.find(L'?') == std::wstring::npos
			&& (!mustExist || Utility::GetFileAttributesWLong(wide) != INVALID_FILE_ATTRIBUTES);
	}

	// Shell launches can cross a process boundary without calling CreateProcessA
	// in Leeyes. Restore virtual file names before asking the shell to open them.
	typedef HINSTANCE (WINAPI *ShellExecuteAFPtr)(HWND, LPCSTR, LPCSTR, LPCSTR, LPCSTR, INT);
	typedef BOOL (WINAPI *ShellExecuteExAFPtr)(SHELLEXECUTEINFOA*);
	ShellExecuteAFPtr originalShellExecuteA = nullptr;
	ShellExecuteExAFPtr originalShellExecuteExA = nullptr;

	bool ResolveShellParameters(LPCSTR input, std::wstring& output, bool& changed)
	{
		output.clear(); changed = false;
		if (!input) return true;
		std::string args(input);
		for (size_t pos = 0; pos < args.size(); )
		{
			if (args[pos] == ' ' || args[pos] == '\t') { output += args[pos++]; continue; }
			bool quoted = args[pos] == '"';
			if (quoted) { output += L'"'; ++pos; }
			size_t start = pos;
			while (pos < args.size() && (quoted ? args[pos] != '"' : args[pos] != ' ' && args[pos] != '\t')) ++pos;
			std::string token = args.substr(start, pos - start);
			std::wstring wide;
			if (Utility::LookupSyntheticPathAlias(token, wide)) changed = true;
			else
			{
				if (Utility::HasSyntheticAlias(token)) return false;
				if (!AnsiToProcessWide(token.c_str(), wide)) return false;
			}
			output += wide;
			if (quoted && pos < args.size()) { output += L'"'; ++pos; }
		}
		return true;
	}

	bool ResolveShellFile(LPCSTR input, std::wstring& wide, bool& unresolvedAlias)
	{
		unresolvedAlias = false;
		if (!input) return false;
		std::string path(input);
		// Leeyes may quote lpFile itself, rather than only quoting an argument.
		// The alias registry stores the path without those surrounding quotes.
		if (path.size() >= 2 && path.front() == '"' && path.back() == '"')
			path = path.substr(1, path.size() - 2);
		bool resolved = ResolveAnsiOperationPath(path.c_str(), true, wide);
		unresolvedAlias = !resolved && Utility::HasSyntheticAlias(path);
		return resolved;
	}

	HINSTANCE WINAPI ShellExecuteAHook(HWND hwnd, LPCSTR operation, LPCSTR file,
		LPCSTR parameters, LPCSTR directory, INT show)
	{
		std::wstring wideFile, wideParameters, wideOperation, wideDirectory;
		bool unresolvedAlias = false, paramsChanged = false;
		bool fileChanged = ResolveShellFile(file, wideFile, unresolvedAlias);
		if (!ResolveShellParameters(parameters, wideParameters, paramsChanged) ||
			unresolvedAlias)
		{ SetLastError(ERROR_FILE_NOT_FOUND); return reinterpret_cast<HINSTANCE>(SE_ERR_FNF); }
		if (!fileChanged && !paramsChanged) return originalShellExecuteA(hwnd, operation, file, parameters, directory, show);
		if ((!fileChanged && !AnsiToProcessWide(file, wideFile)) ||
			!AnsiToProcessWide(operation, wideOperation) || !AnsiToProcessWide(directory, wideDirectory))
		{ SetLastError(ERROR_NO_UNICODE_TRANSLATION); return reinterpret_cast<HINSTANCE>(SE_ERR_FNF); }
		return ShellExecuteW(hwnd, operation ? wideOperation.c_str() : nullptr, file ? wideFile.c_str() : nullptr,
			parameters ? wideParameters.c_str() : nullptr, directory ? wideDirectory.c_str() : nullptr, show);
	}

	BOOL WINAPI ShellExecuteExAHook(SHELLEXECUTEINFOA* info)
	{
		if (!info || info->cbSize != sizeof(*info)) return originalShellExecuteExA(info);
		std::wstring file, parameters, verb, directory, className;
		bool unresolvedAlias = false, paramsChanged = false;
		bool fileChanged = ResolveShellFile(info->lpFile, file, unresolvedAlias);
		if (!ResolveShellParameters(info->lpParameters, parameters, paramsChanged) ||
			unresolvedAlias)
		{ SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }
		if (!fileChanged && !paramsChanged) return originalShellExecuteExA(info);
		if ((!fileChanged && !AnsiToProcessWide(info->lpFile, file)) ||
			!AnsiToProcessWide(info->lpVerb, verb) || !AnsiToProcessWide(info->lpDirectory, directory) ||
			((info->fMask & SEE_MASK_CLASSKEY) == SEE_MASK_CLASSNAME && !AnsiToProcessWide(info->lpClass, className)))
		{ SetLastError(ERROR_NO_UNICODE_TRANSLATION); return FALSE; }
		SHELLEXECUTEINFOW wide = {};
		wide.cbSize = sizeof(wide); wide.fMask = info->fMask; wide.hwnd = info->hwnd;
		wide.lpVerb = info->lpVerb ? verb.c_str() : nullptr; wide.lpFile = info->lpFile ? file.c_str() : nullptr;
		wide.lpParameters = info->lpParameters ? parameters.c_str() : nullptr;
		wide.lpDirectory = info->lpDirectory ? directory.c_str() : nullptr;
		wide.nShow = info->nShow; wide.hInstApp = info->hInstApp; wide.lpIDList = info->lpIDList;
		wide.lpClass = (info->fMask & SEE_MASK_CLASSKEY) == SEE_MASK_CLASSNAME && info->lpClass ? className.c_str() : nullptr;
		wide.hkeyClass = info->hkeyClass; wide.dwHotKey = info->dwHotKey; wide.hIcon = info->hIcon;
		wide.hProcess = info->hProcess;
		BOOL result = ShellExecuteExW(&wide);
		info->hInstApp = wide.hInstApp; info->hProcess = wide.hProcess;
		return result;
	}

	void hookShellExecute()
	{
		originalShellExecuteA = nCodeHook.createHookByName("shell32.dll", "ShellExecuteA", ShellExecuteAHook);
		originalShellExecuteExA = nCodeHook.createHookByName("shell32.dll", "ShellExecuteExA", ShellExecuteExAHook);
	}

	typedef BOOL (WINAPI *MoveFileAFPtr)(LPCSTR, LPCSTR);
	MoveFileAFPtr originalMoveFileA = nullptr;
	typedef BOOL (WINAPI *MoveFileExAFPtr)(LPCSTR, LPCSTR, DWORD);
	MoveFileExAFPtr originalMoveFileExA = nullptr;
	typedef BOOL (WINAPI *DeleteFileAFPtr)(LPCSTR);
	DeleteFileAFPtr originalDeleteFileA = nullptr;
	typedef BOOL (WINAPI *RemoveDirectoryAFPtr)(LPCSTR);
	RemoveDirectoryAFPtr originalRemoveDirectoryA = nullptr;

	BOOL WINAPI MoveFileAHook(LPCSTR existingName, LPCSTR newName)
	{
	#if UNICODEHACK_PATH_DEBUG
		++Perf::moveFileCalls;
	#endif
		std::wstring existingWide, newWide;
		bool sourceResolved = ResolveAnsiOperationPath(existingName, true, existingWide);
		bool destinationResolved = ResolveAnsiOperationPath(newName, false, newWide);
		if( sourceResolved || destinationResolved )
		{
			if( existingWide.empty() ) existingWide = Utility::GetWidePath(existingName ? existingName : "");
			if( newWide.empty() ) newWide = Utility::GetWidePath(newName ? newName : "");
			if( existingWide.empty() || newWide.empty()
				|| existingWide.find(L'?') != std::wstring::npos
				|| newWide.find(L'?') != std::wstring::npos ) return FALSE;
			return ::MoveFileW(existingWide.c_str(), newWide.c_str());
		}
		return originalMoveFileA ? originalMoveFileA(existingName, newName) : FALSE;
	}

	BOOL WINAPI MoveFileExAHook(LPCSTR existingName, LPCSTR newName, DWORD flags)
	{
	#if UNICODEHACK_PATH_DEBUG
		++Perf::moveFileExCalls;
	#endif
		std::wstring existingWide, newWide;
		bool sourceResolved = ResolveAnsiOperationPath(existingName, true, existingWide);
		bool destinationResolved = ResolveAnsiOperationPath(newName, false, newWide);
		if( sourceResolved || destinationResolved )
		{
			if( existingWide.empty() ) existingWide = Utility::GetWidePath(existingName ? existingName : "");
			if( newWide.empty() ) newWide = Utility::GetWidePath(newName ? newName : "");
			if( existingWide.empty() || newWide.empty()
				|| existingWide.find(L'?') != std::wstring::npos
				|| newWide.find(L'?') != std::wstring::npos ) return FALSE;
			return ::MoveFileExW(existingWide.c_str(), newWide.c_str(), flags);
		}
		return originalMoveFileExA ? originalMoveFileExA(existingName, newName, flags) : FALSE;
	}

#if UNICODEHACK_PATH_DEBUG
	typedef BOOL (WINAPI *MoveFileWFPtr)(LPCWSTR, LPCWSTR);
	MoveFileWFPtr originalMoveFileW = nullptr;
	typedef BOOL (WINAPI *MoveFileExWFPtr)(LPCWSTR, LPCWSTR, DWORD);
	MoveFileExWFPtr originalMoveFileExW = nullptr;

	BOOL WINAPI MoveFileWHook(LPCWSTR existingName, LPCWSTR newName)
	{
		++Perf::moveFileWCalls;
		return originalMoveFileW ? originalMoveFileW(existingName, newName) : FALSE;
	}

	BOOL WINAPI MoveFileExWHook(LPCWSTR existingName, LPCWSTR newName, DWORD flags)
	{
		++Perf::moveFileExWCalls;
		Perf::LogMoveFileExWCall(existingName, newName, flags, _ReturnAddress());
		return originalMoveFileExW
			? originalMoveFileExW(existingName, newName, flags) : FALSE;
	}
#endif

	BOOL WINAPI DeleteFileAHook(LPCSTR fileName)
	{
	#if UNICODEHACK_PATH_DEBUG
		++Perf::deleteFileCalls;
	#endif
		std::wstring wide;
		if( ResolveAnsiOperationPath(fileName, true, wide) )
			return ::DeleteFileW(wide.c_str());
		return originalDeleteFileA ? originalDeleteFileA(fileName) : FALSE;
	}

	BOOL WINAPI RemoveDirectoryAHook(LPCSTR path)
	{
	#if UNICODEHACK_PATH_DEBUG
		++Perf::removeDirectoryCalls;
	#endif
		std::wstring wide;
		if( ResolveAnsiOperationPath(path, true, wide) )
			return ::RemoveDirectoryW(wide.c_str());
		return originalRemoveDirectoryA ? originalRemoveDirectoryA(path) : FALSE;
	}

	void hookFileOperations()
	{
		originalMoveFileA = nCodeHook.createHookByName("kernelbase.dll", "MoveFileA", MoveFileAHook);
		if( !originalMoveFileA )
			originalMoveFileA = nCodeHook.createHookByName("kernel32.dll", "MoveFileA", MoveFileAHook);
		originalMoveFileExA = nCodeHook.createHookByName("kernelbase.dll", "MoveFileExA", MoveFileExAHook);
		if( !originalMoveFileExA )
			originalMoveFileExA = nCodeHook.createHookByName("kernel32.dll", "MoveFileExA", MoveFileExAHook);
		originalDeleteFileA = nCodeHook.createHookByName("kernelbase.dll", "DeleteFileA", DeleteFileAHook);
		if( !originalDeleteFileA )
			originalDeleteFileA = nCodeHook.createHookByName("kernel32.dll", "DeleteFileA", DeleteFileAHook);
		originalRemoveDirectoryA = nCodeHook.createHookByName("kernelbase.dll", "RemoveDirectoryA", RemoveDirectoryAHook);
		if( !originalRemoveDirectoryA )
			originalRemoveDirectoryA = nCodeHook.createHookByName("kernel32.dll", "RemoveDirectoryA", RemoveDirectoryAHook);
	#if UNICODEHACK_PATH_DEBUG
		originalMoveFileW = nCodeHook.createHookByName("kernelbase.dll", "MoveFileW", MoveFileWHook);
		if( !originalMoveFileW )
			originalMoveFileW = nCodeHook.createHookByName("kernel32.dll", "MoveFileW", MoveFileWHook);
		originalMoveFileExW = nCodeHook.createHookByName("kernelbase.dll", "MoveFileExW", MoveFileExWHook);
		if( !originalMoveFileExW )
			originalMoveFileExW = nCodeHook.createHookByName("kernel32.dll", "MoveFileExW", MoveFileExWHook);
	#endif
	}

#if UNICODEHACK_PATH_DEBUG
	// These hooks only count calls in the diagnostic build.  They are intentionally
	// pass-through so the baseline can distinguish a directory-change notification
	// from the subsequent list enumeration without changing Leeyes' timing or state.
	namespace Perf
	{
	struct DirectoryWatchRequest
	{
		LPVOID buffer;
		DWORD bufferLength;
		std::wstring directory;
	};
	std::mutex directoryWatchMutex;
	std::map<LPOVERLAPPED, DirectoryWatchRequest> directoryWatchRequests;
	std::map<HANDLE, std::wstring> directoryHandlePaths;

	std::wstring GetDirectoryHandlePath( HANDLE directory )
	{
		if( !directory || directory == INVALID_HANDLE_VALUE ) return std::wstring();
		{
			std::lock_guard<std::mutex> lock(directoryWatchMutex);
			auto found = directoryHandlePaths.find(directory);
			if( found != directoryHandlePaths.end() ) return found->second;
		}
		wchar_t path[MAX_PATH * 4] = {};
		DWORD length = ::GetFinalPathNameByHandleW(directory, path, _countof(path), 0);
		std::wstring result;
		if( length != 0 && length < _countof(path) )
		{
			result.assign(path, length);
			if( result.compare(0, 4, L"\\\\?\\") == 0 ) result.erase(0, 4);
		}
		std::lock_guard<std::mutex> lock(directoryWatchMutex);
		directoryHandlePaths[directory] = result;
		return result;
	}

	void RememberDirectoryWatchRequest( HANDLE directory, LPVOID buffer, DWORD bufferLength,
		LPOVERLAPPED overlapped )
	{
		if( !overlapped || !buffer || bufferLength == 0 ) return;
		DirectoryWatchRequest request = { buffer, bufferLength, GetDirectoryHandlePath(directory) };
		std::lock_guard<std::mutex> lock(directoryWatchMutex);
		directoryWatchRequests[overlapped] = request;
	}

	void RecordDirectoryNotificationAction( DWORD action, bool isTestDirectory )
	{
		++directoryNotificationRecords;
		if( isTestDirectory ) ++testDirectoryNotificationRecords;
		switch( action )
		{
		case FILE_ACTION_ADDED:
			++directoryNotificationAdded;
			if( isTestDirectory ) ++testDirectoryNotificationAdded;
			break;
		case FILE_ACTION_REMOVED:
			++directoryNotificationRemoved;
			if( isTestDirectory ) ++testDirectoryNotificationRemoved;
			break;
		case FILE_ACTION_MODIFIED:
			++directoryNotificationModified;
			if( isTestDirectory ) ++testDirectoryNotificationModified;
			break;
		case FILE_ACTION_RENAMED_OLD_NAME:
			++directoryNotificationRenamedOld;
			if( isTestDirectory ) ++testDirectoryNotificationRenamedOld;
			break;
		case FILE_ACTION_RENAMED_NEW_NAME:
			++directoryNotificationRenamedNew;
			if( isTestDirectory ) ++testDirectoryNotificationRenamedNew;
			break;
		}
	}

	void RecordDirectoryNotifications( LPOVERLAPPED overlapped, DWORD bytesTransferred )
	{
		DirectoryWatchRequest request = {};
		{
			std::lock_guard<std::mutex> lock(directoryWatchMutex);
			auto found = directoryWatchRequests.find(overlapped);
			if( found == directoryWatchRequests.end() ) return;
			request = found->second;
		}
		if( !request.buffer || bytesTransferred < sizeof(DWORD) * 3 ) return;
		size_t remaining = (size_t)bytesTransferred < (size_t)request.bufferLength
			? (size_t)bytesTransferred : (size_t)request.bufferLength;
		const BYTE* current = reinterpret_cast<const BYTE*>(request.buffer);
		const bool isTestDirectory = request.directory.find(L"\\test_img") != std::wstring::npos;
		if( isTestDirectory )
		{
			lastTestWatcherCompletionTick.store(::GetTickCount64());
			FILE* log = nullptr;
			if( Utility::OpenDebugLog(&log) )
			{
				fprintf(log, "diag watcher_completion t_ms=%llu tid=%lu bytes=%lu\n",
					(unsigned long long)::GetTickCount64(), (unsigned long)::GetCurrentThreadId(),
					(unsigned long)bytesTransferred);
				fclose(log);
			}
		}
		while( remaining >= offsetof(FILE_NOTIFY_INFORMATION, FileName) )
		{
			const FILE_NOTIFY_INFORMATION* information =
				reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(current);
			size_t fixedLength = offsetof(FILE_NOTIFY_INFORMATION, FileName);
			if( information->FileNameLength > remaining - fixedLength ) break;
			if( isTestDirectory )
				LogTestNotification(information->Action, information->FileName,
					information->FileNameLength);
			RecordDirectoryNotificationAction(information->Action, isTestDirectory);
			if( information->NextEntryOffset == 0 ) break;
			if( information->NextEntryOffset < fixedLength
				|| information->NextEntryOffset > remaining ) break;
			current += information->NextEntryOffset;
			remaining -= information->NextEntryOffset;
		}
	}

	}
	typedef BOOL (WINAPI *ReadDirectoryChangesWFPtr)(HANDLE, LPVOID, DWORD, BOOL,
		DWORD, LPDWORD, LPOVERLAPPED, LPOVERLAPPED_COMPLETION_ROUTINE);
	ReadDirectoryChangesWFPtr originalReadDirectoryChangesW = nullptr;
	BOOL WINAPI ReadDirectoryChangesWHook(HANDLE directory, LPVOID buffer, DWORD length,
		BOOL watchSubtree, DWORD filter, LPDWORD bytesReturned, LPOVERLAPPED overlapped,
		LPOVERLAPPED_COMPLETION_ROUTINE completionRoutine)
	{
		++Perf::readDirectoryChangesCalls;
		Perf::RememberDirectoryWatchRequest(directory, buffer, length, overlapped);
		return originalReadDirectoryChangesW
			? originalReadDirectoryChangesW(directory, buffer, length, watchSubtree, filter,
				bytesReturned, overlapped, completionRoutine)
			: FALSE;
	}

	typedef HANDLE (WINAPI *CreateIoCompletionPortFPtr)(HANDLE, HANDLE, ULONG_PTR, DWORD);
	CreateIoCompletionPortFPtr originalCreateIoCompletionPort = nullptr;
	HANDLE WINAPI CreateIoCompletionPortHook(HANDLE fileHandle, HANDLE existingPort,
		ULONG_PTR completionKey, DWORD concurrentThreads)
	{
		++Perf::createIoCompletionPortCalls;
		return originalCreateIoCompletionPort
			? originalCreateIoCompletionPort(fileHandle, existingPort, completionKey, concurrentThreads)
			: NULL;
	}

	typedef BOOL (WINAPI *GetQueuedCompletionStatusFPtr)(HANDLE, LPDWORD, PULONG_PTR,
		LPOVERLAPPED*, DWORD);
	GetQueuedCompletionStatusFPtr originalGetQueuedCompletionStatus = nullptr;
	BOOL WINAPI GetQueuedCompletionStatusHook(HANDLE completionPort, LPDWORD bytesTransferred,
		PULONG_PTR completionKey, LPOVERLAPPED* overlapped, DWORD milliseconds)
	{
		++Perf::getQueuedCompletionStatusCalls;
		BOOL result = originalGetQueuedCompletionStatus
			? originalGetQueuedCompletionStatus(completionPort, bytesTransferred, completionKey,
				overlapped, milliseconds)
			: FALSE;
		if( result )
		{
			++Perf::getQueuedCompletionStatusSuccesses;
			if( bytesTransferred && *bytesTransferred != 0 )
				++Perf::getQueuedCompletionStatusNonEmpty;
			if( overlapped && *overlapped && bytesTransferred )
			{
				Perf::RecordDirectoryNotifications(*overlapped, *bytesTransferred);
			}
		}
		return result;
	}

	typedef BOOL (WINAPI *PostQueuedCompletionStatusFPtr)(HANDLE, DWORD, ULONG_PTR, LPOVERLAPPED);
	PostQueuedCompletionStatusFPtr originalPostQueuedCompletionStatus = nullptr;
	BOOL WINAPI PostQueuedCompletionStatusHook(HANDLE completionPort, DWORD bytesTransferred,
		ULONG_PTR completionKey, LPOVERLAPPED overlapped)
	{
		++Perf::postQueuedCompletionStatusCalls;
		return originalPostQueuedCompletionStatus
			? originalPostQueuedCompletionStatus(completionPort, bytesTransferred, completionKey, overlapped)
			: FALSE;
	}

	template<class Function>
	Function HookKernelApi(const char* name, Function hook)
	{
		Function original = reinterpret_cast<Function>(
			nCodeHook.createHookByName("kernelbase.dll", name, hook));
		if( !original )
			original = reinterpret_cast<Function>(
				nCodeHook.createHookByName("kernel32.dll", name, hook));
		return original;
	}

	void hookDirectoryWatchApis()
	{
		originalReadDirectoryChangesW = HookKernelApi("ReadDirectoryChangesW", ReadDirectoryChangesWHook);
		originalCreateIoCompletionPort = HookKernelApi("CreateIoCompletionPort", CreateIoCompletionPortHook);
		originalGetQueuedCompletionStatus = HookKernelApi("GetQueuedCompletionStatus", GetQueuedCompletionStatusHook);
		originalPostQueuedCompletionStatus = HookKernelApi("PostQueuedCompletionStatus", PostQueuedCompletionStatusHook);
	}
#endif


// p9np.dll (WSL's \\wsl$ network provider) has an internal bug that throws an uncaught
// C++ exception - crashing the whole process - when something in this process (typically
// shell/COM code enumerating network locations) causes it to load and run. Leeyes has no
// legitimate use for \\wsl$ paths, so simply refusing to ever load that one DLL into this
// process removes the crash at its source without touching any system-wide setting.
bool IsBlockedLibrary( LPCSTR name )
{
	if( !name ) return false;
	auto slash = strrchr( name, '\\' );
	auto leaf = slash ? slash + 1 : name;
	return _stricmp( leaf, "p9np.dll" ) == 0;
}
bool IsBlockedLibraryW( LPCWSTR name )
{
	if( !name ) return false;
	auto slash = wcsrchr( name, L'\\' );
	auto leaf = slash ? slash + 1 : name;
	return _wcsicmp( leaf, L"p9np.dll" ) == 0;
}

typedef HMODULE (WINAPI *LoadLibraryAFPtr)( LPCSTR lpLibFileName );
LoadLibraryAFPtr originalLoadLibraryA = nullptr;
HMODULE WINAPI LoadLibraryAHook( LPCSTR lpLibFileName )
{
	if( IsBlockedLibrary( lpLibFileName ) ) { ::SetLastError( ERROR_MOD_NOT_FOUND ); return NULL; }
	return originalLoadLibraryA( lpLibFileName );
}

typedef HMODULE (WINAPI *LoadLibraryWFPtr)( LPCWSTR lpLibFileName );
LoadLibraryWFPtr originalLoadLibraryW = nullptr;
HMODULE WINAPI LoadLibraryWHook( LPCWSTR lpLibFileName )
{
	if( IsBlockedLibraryW( lpLibFileName ) ) { ::SetLastError( ERROR_MOD_NOT_FOUND ); return NULL; }
	return originalLoadLibraryW( lpLibFileName );
}

typedef HMODULE (WINAPI *LoadLibraryExAFPtr)( LPCSTR lpLibFileName, HANDLE hFile, DWORD dwFlags );
LoadLibraryExAFPtr originalLoadLibraryExA = nullptr;
HMODULE WINAPI LoadLibraryExAHook( LPCSTR lpLibFileName, HANDLE hFile, DWORD dwFlags )
{
	if( IsBlockedLibrary( lpLibFileName ) ) { ::SetLastError( ERROR_MOD_NOT_FOUND ); return NULL; }
	return originalLoadLibraryExA( lpLibFileName, hFile, dwFlags );
}

typedef HMODULE (WINAPI *LoadLibraryExWFPtr)( LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags );
LoadLibraryExWFPtr originalLoadLibraryExW = nullptr;
HMODULE WINAPI LoadLibraryExWHook( LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags )
{
	if( IsBlockedLibraryW( lpLibFileName ) ) { ::SetLastError( ERROR_MOD_NOT_FOUND ); return NULL; }
	return originalLoadLibraryExW( lpLibFileName, hFile, dwFlags );
}

void hookLoadLibrary()
{
	// if p9np.dll is already loaded in this process (e.g. loaded before our hooks were
	// installed) blocking further loads wouldn't help, but that only happens if something
	// touched it before our DllMain ran, which is not the case for the crashes observed.
	originalLoadLibraryA = nCodeHook.createHookByName("kernel32.dll", "LoadLibraryA", LoadLibraryAHook);
	originalLoadLibraryW = nCodeHook.createHookByName("kernel32.dll", "LoadLibraryW", LoadLibraryWHook);
	originalLoadLibraryExA = nCodeHook.createHookByName("kernel32.dll", "LoadLibraryExA", LoadLibraryExAHook);
	originalLoadLibraryExW = nCodeHook.createHookByName("kernel32.dll", "LoadLibraryExW", LoadLibraryExWHook);
}

// kernel32's LoadLibrary* functions are thin wrappers over ntdll's LdrLoadDll; internal
// OS components (like the network-provider loading code in mpr.dll) often call LdrLoadDll
// directly, bypassing the kernel32 hooks above entirely. Hook the lower-level entry point
// too so p9np.dll is blocked regardless of how something tries to load it.
typedef NTSTATUS (NTAPI *LdrLoadDllFPtr)( PWCHAR PathToFile, PULONG Flags, PUNICODE_STRING ModuleFileName, PVOID *ModuleHandle );
LdrLoadDllFPtr originalLdrLoadDll = nullptr;
NTSTATUS NTAPI LdrLoadDllHook( PWCHAR PathToFile, PULONG Flags, PUNICODE_STRING ModuleFileName, PVOID *ModuleHandle )
{
	if( ModuleFileName && ModuleFileName->Buffer && ModuleFileName->Length > 0 )
	{
		std::wstring name( ModuleFileName->Buffer, ModuleFileName->Length / sizeof(WCHAR) );
		if( IsBlockedLibraryW( name.c_str() ) )
		{
			return (NTSTATUS)0xC0000135; // STATUS_DLL_NOT_FOUND
		}
		#if UNICODEHACK_STARTUP_DIAGNOSTICS
		// .spi が読まれた事実とアドレスを起動診断に残す（D&D 落ちの切り分け用）。
		NTSTATUS status = originalLdrLoadDll( PathToFile, Flags, ModuleFileName, ModuleHandle );
		if( status >= 0 )
			StartupInventory::LogSpiLoad( name.c_str(),
				ModuleHandle ? reinterpret_cast<HMODULE>(*ModuleHandle) : nullptr );
		return status;
		#endif
	}
	return originalLdrLoadDll( PathToFile, Flags, ModuleFileName, ModuleHandle );
}
void hookLdrLoadDll()
{
	originalLdrLoadDll = nCodeHook.createHookByName("ntdll.dll", "LdrLoadDll", LdrLoadDllHook);
}

#if UNICODEHACK_STARTUP_DIAGNOSTICS
// 落ちたときに「例外が出たのか」「意図的に終了したのか」を分けるための記録。
// どちらもログを書いた後は本来の処理へそのまま渡す。
typedef VOID (WINAPI *ExitProcessFPtr)( UINT );
ExitProcessFPtr originalExitProcess = nullptr;
VOID WINAPI ExitProcessHook( UINT exitCode )
{
	if( ::InterlockedCompareExchange(&gStartupDiagnosticEnabled, 0, 0) != 0 )
	{
		char detail[64] = {};
		sprintf_s(detail, "exit_code=0x%08lX", static_cast<unsigned long>(exitCode));
		StartupDiagnosticLog("exit_process", detail);
	}
	if( originalExitProcess ) originalExitProcess(exitCode);
	else ::TerminateProcess(::GetCurrentProcess(), exitCode);
}

typedef BOOL (WINAPI *TerminateProcessFPtr)( HANDLE, UINT );
TerminateProcessFPtr originalTerminateProcess = nullptr;
BOOL WINAPI TerminateProcessHook( HANDLE process, UINT exitCode )
{
	if( ::InterlockedCompareExchange(&gStartupDiagnosticEnabled, 0, 0) != 0
		&& process == ::GetCurrentProcess() )
	{
		char detail[64] = {};
		sprintf_s(detail, "exit_code=0x%08lX", static_cast<unsigned long>(exitCode));
		StartupDiagnosticLog("terminate_process", detail);
	}
	return originalTerminateProcess ? originalTerminateProcess(process, exitCode) : FALSE;
}

void hookProcessExit()
{
	originalExitProcess = nCodeHook.createHookByName("kernel32.dll", "ExitProcess", ExitProcessHook);
	originalTerminateProcess = nCodeHook.createHookByName("kernelbase.dll", "TerminateProcess", TerminateProcessHook);
	if( !originalTerminateProcess )
		originalTerminateProcess = nCodeHook.createHookByName("kernel32.dll", "TerminateProcess", TerminateProcessHook);
}
#endif

// Blocking p9np.dll's own load (above) stops its internal bug from running, but components
// that enumerate ALL registered network providers (mpr.dll, the shell's network-location
// code) still see P9NP listed in HKLM\...\NetworkProvider\Order and try to involve it, which
// on this system still ends up throwing an uncaught exception in some code paths even though
// p9np.dll itself never actually loads. Filtering P9NP out of what THIS PROCESS sees when it
// reads that one registry value reproduces the effect of removing it from the machine-wide
// list (which is what actually stops the crash - proven repeatedly) without writing to the
// registry at all, so no administrator rights are needed and no other process is affected.
std::wstring RemoveP9NPFromProviderOrder( const std::wstring& value )
{
	std::wstring result;
	size_t start = 0;
	while( start <= value.size() )
	{
		auto comma = value.find( L',', start );
		auto end = (comma == std::wstring::npos) ? value.size() : comma;
		auto segment = value.substr( start, end - start );
		if( _wcsicmp( segment.c_str(), L"P9NP" ) != 0 )
		{
			if( !result.empty() ) result += L',';
			result += segment;
		}
		if( comma == std::wstring::npos ) break;
		start = comma + 1;
	}
	return result;
}

typedef LONG (WINAPI *RegQueryValueExWFPtr)( HKEY hKey, LPCWSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData );
RegQueryValueExWFPtr originalRegQueryValueExW = nullptr;
LONG WINAPI RegQueryValueExWHook( HKEY hKey, LPCWSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData )
{
	LONG ret = originalRegQueryValueExW( hKey, lpValueName, lpReserved, lpType, lpData, lpcbData );
	if( ret == ERROR_SUCCESS && lpData && lpcbData && lpValueName && _wcsicmp( lpValueName, L"ProviderOrder" ) == 0
		&& (!lpType || *lpType == REG_SZ) )
	{
		std::wstring value( reinterpret_cast<LPCWSTR>(lpData) );
		if( value.find(L"P9NP") != std::wstring::npos )
		{
			auto filtered = RemoveP9NPFromProviderOrder( value );
			auto byteLen = (filtered.size() + 1) * sizeof(WCHAR);
			memcpy( lpData, filtered.c_str(), byteLen ); // always <= original, safe in-place
			*lpcbData = (DWORD)byteLen;
		}
	}
	return ret;
}
void hookRegQueryValueExW()
{
	originalRegQueryValueExW = nCodeHook.createHookByName("advapi32.dll", "RegQueryValueExW", RegQueryValueExWHook);
}





typedef __out_opt HANDLE  (WINAPI *CreateMutexAFPtr)(     __in_opt LPSECURITY_ATTRIBUTES lpMutexAttributes,
    __in     BOOL bInitialOwner,
    __in_opt LPCSTR lpName
);
CreateMutexAFPtr originalCreateMutexA = nullptr;
__out_opt HANDLE WINAPI CreateMutexAHook(    __in_opt LPSECURITY_ATTRIBUTES lpMutexAttributes,
    __in     BOOL bInitialOwner,
    __in_opt LPCSTR lpName
    )
{
	auto ret = originalCreateMutexA( lpMutexAttributes, bInitialOwner, lpName );
	if( lpName && strcmp(lpName, "Leeyes@Kenji" )  == 0 )
	{
		if(::GetLastError() == ERROR_ALREADY_EXISTS)
		{
			SetLastError( NO_ERROR );
		}
	}
	return ret;
}
void hookCreateMutexA()
{
	originalCreateMutexA = nCodeHook.createHookByName("kernelbase.dll", "CreateMutexA", CreateMutexAHook);
	FILE* lf = nullptr;
	if( Utility::OpenDebugLog(&lf) )
	{
		fprintf(lf, "hookCreateMutexA install %s\n", originalCreateMutexA ? "OK" : "FAILED");
		fclose(lf);
	}
}

}

namespace User32
{
	bool IsBackgroundProcess()
	{
		char value[8] = {};
		DWORD length = ::GetEnvironmentVariableA("LEYEESW_BACKGROUND", value, _countof(value));
		return length == 1 && value[0] == '1';
	}

	bool IsMainFormWindow(HWND window)
	{
		if( !window ) return false;
		DWORD processId = 0;
		::GetWindowThreadProcessId(window, &processId);
		if( processId != ::GetCurrentProcessId() ) return false;
		HWND root = ::GetAncestor(window, GA_ROOT);
		char className[64] = {};
		return root && ::GetClassNameA(root, className, _countof(className)) > 0
			&& strcmp(className, "TMainForm") == 0;
	}

	typedef BOOL (WINAPI *SetForegroundWindowFPtr)( HWND hWnd );
	SetForegroundWindowFPtr originalSetForegroundWindow = nullptr;
	typedef BOOL (WINAPI *ShowWindowFPtr)( HWND hWnd, int nCmdShow );
	ShowWindowFPtr originalShowWindow = nullptr;
	typedef HWND (WINAPI *SetActiveWindowFPtr)( HWND hWnd );
	SetActiveWindowFPtr originalSetActiveWindow = nullptr;
	typedef BOOL (WINAPI *BringWindowToTopFPtr)( HWND hWnd );
	BringWindowToTopFPtr originalBringWindowToTop = nullptr;

	BOOL WINAPI SetForegroundWindowBackgroundHook( HWND window )
	{
		if( IsBackgroundProcess() && IsMainFormWindow(window) ) return TRUE;
		return originalSetForegroundWindow ? originalSetForegroundWindow(window) : FALSE;
	}

	BOOL WINAPI ShowWindowBackgroundHook( HWND window, int command )
	{
		if( IsBackgroundProcess() && IsMainFormWindow(window)
			&& command != SW_HIDE )
		{
			// Keep the diagnostic main form alive while preventing every normal
			// ShowWindow(SW_SHOW/SW_RESTORE) call from activating the desktop.
			return originalShowWindow ? originalShowWindow(window, SW_SHOWMINNOACTIVE) : FALSE;
		}
		return originalShowWindow ? originalShowWindow(window, command) : FALSE;
	}

	HWND WINAPI SetActiveWindowBackgroundHook( HWND window )
	{
		if( IsBackgroundProcess() && IsMainFormWindow(window) ) return ::GetActiveWindow();
		return originalSetActiveWindow ? originalSetActiveWindow(window) : nullptr;
	}

	BOOL WINAPI BringWindowToTopBackgroundHook( HWND window )
	{
		if( IsBackgroundProcess() && IsMainFormWindow(window) ) return TRUE;
		return originalBringWindowToTop ? originalBringWindowToTop(window) : FALSE;
	}

	typedef BOOL (WINAPI *SetWindowTextAFPtr)( HWND hWnd, LPCSTR lpString );
	SetWindowTextAFPtr originalSetWindowTextA = nullptr;
	typedef BOOL (WINAPI *SetWindowTextWFPtr)( HWND hWnd, LPCWSTR lpString );
	SetWindowTextWFPtr originalSetWindowTextW = nullptr;
	typedef LRESULT (WINAPI *SendMessageAFPtr)( HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam );
	SendMessageAFPtr originalSendMessageA = nullptr;
	typedef LRESULT (WINAPI *SendMessageWFPtr)( HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam );
	SendMessageWFPtr originalSendMessageW = nullptr;

	#if UNICODEHACK_PATH_DEBUG
	typedef LRESULT (WINAPI *DispatchMessageAFPtr)( const MSG* lpMsg );
	DispatchMessageAFPtr originalDispatchMessageA = nullptr;
	typedef LRESULT (WINAPI *DispatchMessageWFPtr)( const MSG* lpMsg );
	DispatchMessageWFPtr originalDispatchMessageW = nullptr;
	typedef BOOL (WINAPI *PostMessageAFPtr)( HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam );
	PostMessageAFPtr originalPostMessageA = nullptr;
	typedef BOOL (WINAPI *PostMessageWFPtr)( HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam );
	PostMessageWFPtr originalPostMessageW = nullptr;

	void RecordDiagnosticMessage( bool posted, HWND hWnd, UINT message, WPARAM wParam,
		LPARAM lParam, LPCVOID caller )
	{
		// Tree timing needs only tree-control messages; avoid the general debug
		// probe's per-message class lookups, mutexes and stack samples.
		if( EnumerationDiagnostic::lightweightTreeTiming
			&& (posted || message < TV_FIRST || message >= TV_FIRST + 0x80) ) return;
		char className[64] = {};
		if( !hWnd || ::GetClassNameA(hWnd, className, sizeof(className)) <= 0 ) return;
		bool isMainForm = strcmp(className, "TMainForm") == 0;
		bool isListView = strcmp(className, "TAcvListView") == 0;
		if( !posted && strcmp(className, "TAcvTreeView") == 0
			&& message >= TV_FIRST && message < TV_FIRST + 0x80 )
		{
			if( message == TVM_GETNEXTITEM ) ++EnumerationDiagnostic::treeNext;
			else if( message == TVM_GETITEMA || message == TVM_GETITEMW )
				++EnumerationDiagnostic::treeGetItem;
			else if( message == TVM_INSERTITEMA || message == TVM_INSERTITEMW )
				++EnumerationDiagnostic::treeInsert;
			else if( message == TVM_DELETEITEM ) ++EnumerationDiagnostic::treeDelete;
			else if( message == TVM_SETITEMA || message == TVM_SETITEMW )
				++EnumerationDiagnostic::treeSetItem;
			else ++EnumerationDiagnostic::treeOther;
		}
		if( EnumerationDiagnostic::lightweightTreeTiming ) return;
		ULONGLONG watcherTick = Kernel32::Perf::lastTestWatcherCompletionTick.load();
		bool nearWatcherCompletion = watcherTick != 0
			&& ::GetTickCount64() - watcherTick < 1000;
		if( !isMainForm && !isListView )
		{
			if( message >= WM_USER || nearWatcherCompletion )
				Kernel32::Perf::LogPostedMessage(className, posted, message, wParam, lParam);
			return;
		}
		if( isListView )
		{
			if( posted ) ++Kernel32::Perf::listPostMessageCalls;
			else ++Kernel32::Perf::listSendMessageCalls;
			Kernel32::Perf::RecordListMessageKind(posted, message);
			if( !posted && message == LVM_SETITEMTEXTA )
			{
				Kernel32::Perf::RecordListSetItemTextBatch();
				Kernel32::Perf::LogListSetItemTextSample(wParam, lParam, caller);
			}
			if( posted )
				Kernel32::Perf::LogPostedMessage(className, posted, message, wParam, lParam);
			return;
		}
		if( posted ) ++Kernel32::Perf::postMessageCalls;
		else ++Kernel32::Perf::sendMessageCalls;
		if( posted || message >= WM_USER )
			Kernel32::Perf::LogPostedMessage(className, posted, message, wParam, lParam);
		if( message != WM_COMMAND ) return;
		unsigned int command = LOWORD(wParam);
		if( posted ) ++Kernel32::Perf::postCommandMessages;
		else ++Kernel32::Perf::sendCommandMessages;
		if( command == 176 )
		{
			if( posted ) ++Kernel32::Perf::postRefreshCommands;
			else ++Kernel32::Perf::sendRefreshCommands;
		}
		if( command == 64 )
		{
			if( posted ) ++Kernel32::Perf::postMoveCommands;
			else ++Kernel32::Perf::sendMoveCommands;
		}
	}

	void RecordDispatchedMessage( const MSG* msg )
	{
		if( !msg || !msg->hwnd ) return;
		char className[64] = {};
		if( ::GetClassNameA(msg->hwnd, className, sizeof(className)) <= 0 ) return;
		bool isMainForm = strcmp(className, "TMainForm") == 0;
		bool isListView = strcmp(className, "TAcvListView") == 0;
		ULONGLONG watcherTick = Kernel32::Perf::lastTestWatcherCompletionTick.load();
		bool nearWatcherCompletion = watcherTick != 0
			&& ::GetTickCount64() - watcherTick < 1000;
		if( !isMainForm && !isListView && !nearWatcherCompletion ) return;
		if( isMainForm || isListView || msg->message >= WM_USER || nearWatcherCompletion )
			Kernel32::Perf::LogDispatchedMessage(className, msg->message,
				msg->wParam, msg->lParam);
	}

	LRESULT WINAPI DispatchMessageAHook( const MSG* msg )
	{
		RecordDispatchedMessage(msg);
		return originalDispatchMessageA ? originalDispatchMessageA(msg) : 0;
	}

	LRESULT WINAPI DispatchMessageWHook( const MSG* msg )
	{
		RecordDispatchedMessage(msg);
		return originalDispatchMessageW ? originalDispatchMessageW(msg) : 0;
	}

	BOOL WINAPI PostMessageAHook( HWND hWnd, UINT message, WPARAM wParam, LPARAM lParam )
	{
		RecordDiagnosticMessage(true, hWnd, message, wParam, lParam, nullptr);
		return originalPostMessageA ? originalPostMessageA(hWnd, message, wParam, lParam) : FALSE;
	}

	BOOL WINAPI PostMessageWHook( HWND hWnd, UINT message, WPARAM wParam, LPARAM lParam )
	{
		RecordDiagnosticMessage(true, hWnd, message, wParam, lParam, nullptr);
		return originalPostMessageW ? originalPostMessageW(hWnd, message, wParam, lParam) : FALSE;
	}

	void hookDiagnosticMessages()
	{
		originalDispatchMessageA = (DispatchMessageAFPtr)nCodeHook.createHookByName(
			"user32.dll", "DispatchMessageA", DispatchMessageAHook);
		originalDispatchMessageW = (DispatchMessageWFPtr)nCodeHook.createHookByName(
			"user32.dll", "DispatchMessageW", DispatchMessageWHook);
		originalPostMessageA = (PostMessageAFPtr)nCodeHook.createHookByName(
			"user32.dll", "PostMessageA", PostMessageAHook);
		originalPostMessageW = (PostMessageWFPtr)nCodeHook.createHookByName(
			"user32.dll", "PostMessageW", PostMessageWHook);
	}
	#endif
	bool IsTextMessage( UINT message );

	int (WINAPI *originalDrawTextA)(HDC, LPCSTR, int, LPRECT, UINT) = nullptr;
	int (WINAPI *originalDrawTextW)(HDC, LPCWSTR, int, LPRECT, UINT) = nullptr;
	int (WINAPI *originalDrawTextExA)(HDC, LPCSTR, int, LPRECT, UINT, LPDRAWTEXTPARAMS) = nullptr;
	int (WINAPI *originalDrawTextExW)(HDC, LPCWSTR, int, LPRECT, UINT, LPDRAWTEXTPARAMS) = nullptr;
	LONG (WINAPI *originalTabbedTextOutA)(HDC, int, int, LPCSTR, int, int, const INT*, int) = nullptr;
	LONG (WINAPI *originalTabbedTextOutW)(HDC, int, int, LPCWSTR, int, int, const INT*, int) = nullptr;
	BOOL (WINAPI *originalExtTextOutA)(HDC, int, int, UINT, const RECT*, LPCSTR, UINT, const INT*) = nullptr;
	BOOL (WINAPI *originalExtTextOutW)(HDC, int, int, UINT, const RECT*, LPCWSTR, UINT, const INT*) = nullptr;
	BOOL (WINAPI *originalTextOutA)(HDC, int, int, LPCSTR, int) = nullptr;
	BOOL (WINAPI *originalTextOutW)(HDC, int, int, LPCWSTR, int) = nullptr;

#if UNICODEHACK_PATH_DEBUG
	void LogDisplayProbeA( const char* api, LPCSTR text, int length, bool mapped,
		const std::wstring& resolved )
	{
		if( !text ) return;
		std::string value(text, length < 0 ? strlen(text) : (size_t)length);
		if( value.find("Prim") == std::string::npos ) return;
		FILE* lf = nullptr;
		if( !Utility::OpenDebugLog(&lf) ) return;
		fprintf(lf, "display %s mapped=%s len=%d input=[", api, mapped ? "yes" : "no", length);
		for( unsigned char ch : value ) fprintf(lf, "%02X", ch );
		fprintf(lf, "] resolved=");
		char utf8[MAX_PATH * 2] = {};
		if( !resolved.empty() )
			::WideCharToMultiByte(CP_UTF8, 0, resolved.c_str(), -1,
				utf8, sizeof(utf8), nullptr, nullptr);
		fprintf(lf, "[%s]\n", utf8);
		fclose(lf);
	}

	void LogDisplayProbeW( const char* api, LPCWSTR text, int length, bool mapped,
		const std::wstring& resolved )
	{
		if( !text ) return;
		int count = length < 0 ? (int)wcslen(text) : length;
		std::wstring value(text, count < 0 ? 0 : count);
		if( value.find(L"Prim") == std::wstring::npos ) return;
		FILE* lf = nullptr;
		if( !Utility::OpenDebugLog(&lf) ) return;
		char inputUtf8[MAX_PATH * 2] = {};
		char resolvedUtf8[MAX_PATH * 2] = {};
		::WideCharToMultiByte(CP_UTF8, 0, value.c_str(), -1,
			inputUtf8, sizeof(inputUtf8), nullptr, nullptr);
		if( !resolved.empty() )
			::WideCharToMultiByte(CP_UTF8, 0, resolved.c_str(), -1,
				resolvedUtf8, sizeof(resolvedUtf8), nullptr, nullptr);
		fprintf(lf, "display %s mapped=%s len=%d input=[%s] resolved=[%s]\n",
			api, mapped ? "yes" : "no", length, inputUtf8, resolvedUtf8);
		fclose(lf);
	}
#endif

	// Lossy display names are recorded only when the ANSI spelling contains a
	// '?' replacement. Avoid taking the display-name mutex for ordinary text,
	// which passes through the drawing hooks much more often than a repaired name.
	bool NeedsLossyDisplayLookup( LPCSTR text, int length )
	{
		if( !text ) return false;
		size_t count = length < 0 ? strlen(text) : (size_t)length;
		return memchr( text, '?', count ) != nullptr
			|| Utility::HasBestFitDisplayNames();
	}

	// Issue #12 Plan A: records that a drawing hook restored the original
	// spelling for a substituted name, which is the evidence that the list is
	// rendered with the real character while the internal name stays
	// representable.  Debug builds only; enabled by the AnsiSubstitute setting.
	void LogSubstitutedDisplay( const char* hook, const std::wstring& wide )
	{
	#if UNICODEHACK_PLUGIN_DEBUG
		if( wide.find( L'\x29F8' ) == std::wstring::npos ) return;
		char path[MAX_PATH * 2] = {};
		if( !gInjectedModule ) return;
		if( !::GetModuleFileNameA( gInjectedModule, path, _countof( path ) ) ) return;
		char* dot = strrchr( path, '.' );
		if( !dot ) return;
		if( strcpy_s( dot, _countof( path ) - static_cast<size_t>( dot - path ),
			"_display_substitute.txt" ) != 0 ) return;
		FILE* log = nullptr;
		if( fopen_s( &log, path, "a, ccs=UTF-8" ) == 0 && log )
		{
			// Log code points, not text: the log file is written through the ANSI
			// code page, which would turn U+29F8 into U+FF0F and hide the result.
			wchar_t points[256] = {};
			size_t used = 0;
			for( size_t index = 0; index < wide.size() && used + 6 < _countof( points ); ++index )
			{
				if( wide[index] < 0x2000 ) continue;
				used += static_cast<size_t>( swprintf_s( points + used,
					_countof( points ) - used, L"%04X,", static_cast<unsigned>( wide[index] ) ) );
			}
			fwprintf( log, L"display_restore hook=%hS codepoints=%ls\n", hook, points );
			fclose( log );
		}
	#endif
	}

	bool NeedsLossyDisplayLookup( LPCWSTR text, int length )
	{
		if( !text ) return false;
		size_t count = length < 0 ? wcslen(text) : (size_t)length;
		if( wmemchr( text, L'?', count ) != nullptr ) return true;
		if( Utility::HasBestFitDisplayNames() ) return true;
		// Plan A keeps the original spelling for representable stand-ins, which do
		// not contain '?'; make the lookup unconditional so the list is drawn with
		// the real character regardless of when the mapping was recorded.
		return Utility::ReadSubstituteSetting();
	}

	int WINAPI DrawTextAHook(HDC dc, LPCSTR text, int length, LPRECT rect, UINT format)
	{
		if( !NeedsLossyDisplayLookup(text, length) )
			return originalDrawTextA ? originalDrawTextA(dc, text, length, rect, format) : 0;
		std::wstring wide;
		bool mapped = Utility::LookupLossyDisplayName(text, length, wide, true, true);
	#if UNICODEHACK_PATH_DEBUG
		LogDisplayProbeA("DrawTextA", text, length, mapped, wide);
	#endif
		if( mapped )
		{
			return ::DrawTextW(dc, wide.c_str(), length < 0 ? -1 : (int)wide.size(), rect, format);
		}
		return originalDrawTextA ? originalDrawTextA(dc, text, length, rect, format) : 0;
	}

	int WINAPI DrawTextWHook(HDC dc, LPCWSTR text, int length, LPRECT rect, UINT format)
	{
		if( !NeedsLossyDisplayLookup(text, length) )
			return originalDrawTextW ? originalDrawTextW(dc, text, length, rect, format) : 0;
		std::wstring wide;
		bool mapped = Utility::LookupLossyDisplayNameW(text, length, wide, true, true);
		if( !mapped && Utility::ReadSubstituteSetting() )
			mapped = Utility::LookupSubstitutedWide( text, length, wide );
	#if UNICODEHACK_PATH_DEBUG
		LogDisplayProbeW("DrawTextW", text, length, mapped, wide);
	#endif
		if( mapped )
		{
			LogSubstitutedDisplay( "DrawTextW", wide );
			return originalDrawTextW ? originalDrawTextW(dc, wide.c_str(), (int)wide.size(), rect, format)
				: ::DrawTextW(dc, wide.c_str(), (int)wide.size(), rect, format);
		}
		return originalDrawTextW ? originalDrawTextW(dc, text, length, rect, format) : 0;
	}

	int WINAPI DrawTextExAHook(HDC dc, LPCSTR text, int length, LPRECT rect, UINT format,
		LPDRAWTEXTPARAMS params)
	{
		if( !NeedsLossyDisplayLookup(text, length) )
			return originalDrawTextExA ? originalDrawTextExA(dc, text, length, rect, format, params) : 0;
		std::wstring wide;
		bool mapped = Utility::LookupLossyDisplayName(text, length, wide, true, true);
	#if UNICODEHACK_PATH_DEBUG
		LogDisplayProbeA("DrawTextExA", text, length, mapped, wide);
	#endif
		if( mapped )
		{
			// DT_MODIFYSTRING writes an ellipsis into the caller's ANSI buffer.
			// Keep that uncommon mutation mode on the original path because the
			// temporary UTF-16 buffer has no caller-provided spare capacity.
			if( format & DT_MODIFYSTRING )
				return originalDrawTextExA ? originalDrawTextExA(dc, text, length, rect, format, params) : 0;
			return ::DrawTextExW(dc, const_cast<LPWSTR>(wide.data()), (int)wide.size(), rect, format, params);
		}
		return originalDrawTextExA ? originalDrawTextExA(dc, text, length, rect, format, params) : 0;
	}

	int WINAPI DrawTextExWHook(HDC dc, LPCWSTR text, int length, LPRECT rect, UINT format,
		LPDRAWTEXTPARAMS params)
	{
		if( !NeedsLossyDisplayLookup(text, length) )
			return originalDrawTextExW ? originalDrawTextExW(dc, text, length, rect, format, params) : 0;
		std::wstring wide;
		bool mapped = Utility::LookupLossyDisplayNameW(text, length, wide, true, true);
		if( !mapped && Utility::ReadSubstituteSetting() )
			mapped = Utility::LookupSubstitutedWide( text, length, wide );
	#if UNICODEHACK_PATH_DEBUG
		LogDisplayProbeW("DrawTextExW", text, length, mapped, wide);
	#endif
		if( mapped )
		{
			if( format & DT_MODIFYSTRING )
				return originalDrawTextExW ? originalDrawTextExW(dc, text, length, rect, format, params) : 0;
			return originalDrawTextExW ? originalDrawTextExW(dc, wide.data(), (int)wide.size(), rect, format, params)
				: ::DrawTextExW(dc, const_cast<LPWSTR>(wide.data()), (int)wide.size(), rect, format, params);
		}
		return originalDrawTextExW ? originalDrawTextExW(dc, text, length, rect, format, params) : 0;
	}

	LONG WINAPI TabbedTextOutAHook(HDC dc, int x, int y, LPCSTR text, int length,
		int tabs, const INT* positions, int tabOrigin)
	{
		if( !NeedsLossyDisplayLookup(text, length) )
			return originalTabbedTextOutA
				? originalTabbedTextOutA(dc, x, y, text, length, tabs, positions, tabOrigin) : 0;
		std::wstring wide;
		bool mapped = Utility::LookupLossyDisplayName(text, length, wide, true, true);
	#if UNICODEHACK_PATH_DEBUG
		LogDisplayProbeA("TabbedTextOutA", text, length, mapped, wide);
	#endif
		if( mapped )
		{
			const INT* widePositions = (positions && wide.size() == (size_t)length) ? positions : nullptr;
			return ::TabbedTextOutW(dc, x, y, wide.data(), (int)wide.size(), tabs,
				widePositions, tabOrigin);
		}
		return originalTabbedTextOutA
			? originalTabbedTextOutA(dc, x, y, text, length, tabs, positions, tabOrigin) : 0;
	}

	LONG WINAPI TabbedTextOutWHook(HDC dc, int x, int y, LPCWSTR text, int length,
		int tabs, const INT* positions, int tabOrigin)
	{
		if( !NeedsLossyDisplayLookup(text, length) )
			return originalTabbedTextOutW
				? originalTabbedTextOutW(dc, x, y, text, length, tabs, positions, tabOrigin) : 0;
		std::wstring wide;
		bool mapped = Utility::LookupLossyDisplayNameW(text, length, wide, true, true);
	#if UNICODEHACK_PATH_DEBUG
		LogDisplayProbeW("TabbedTextOutW", text, length, mapped, wide);
	#endif
		if( mapped )
		{
			const INT* widePositions = (positions && wide.size() == (size_t)length) ? positions : nullptr;
			return originalTabbedTextOutW ? originalTabbedTextOutW(dc, x, y, wide.data(), (int)wide.size(), tabs,
				widePositions, tabOrigin)
				: ::TabbedTextOutW(dc, x, y, wide.data(), (int)wide.size(), tabs, widePositions, tabOrigin);
		}
		return originalTabbedTextOutW
			? originalTabbedTextOutW(dc, x, y, text, length, tabs, positions, tabOrigin) : 0;
	}

	BOOL WINAPI ExtTextOutAHook(HDC dc, int x, int y, UINT options, const RECT* rect,
		LPCSTR text, UINT length, const INT* spacing)
		{
		if( !NeedsLossyDisplayLookup(text, (int)length) )
			return originalExtTextOutA
				? originalExtTextOutA(dc, x, y, options, rect, text, length, spacing) : FALSE;
		std::wstring wide;
		bool mapped = Utility::LookupLossyDisplayName(text, (int)length, wide, true, true);
	#if UNICODEHACK_PATH_DEBUG
		LogDisplayProbeA("ExtTextOutA", text, (int)length, mapped, wide);
	#endif
		if( mapped )
		{
			const INT* wideSpacing = (spacing && wide.size() == length) ? spacing : nullptr;
			return ::ExtTextOutW(dc, x, y, options, rect, wide.c_str(), (UINT)wide.size(), wideSpacing);
		}
		return originalExtTextOutA ? originalExtTextOutA(dc, x, y, options, rect, text, length, spacing) : FALSE;
	}

	BOOL WINAPI ExtTextOutWHook(HDC dc, int x, int y, UINT options, const RECT* rect,
		LPCWSTR text, UINT length, const INT* spacing)
	{
		if( !NeedsLossyDisplayLookup(text, (int)length) )
			return originalExtTextOutW
				? originalExtTextOutW(dc, x, y, options, rect, text, length, spacing) : FALSE;
		std::wstring wide;
		bool mapped = Utility::LookupLossyDisplayNameW(text, (int)length, wide, true, true);
	#if UNICODEHACK_PATH_DEBUG
		LogDisplayProbeW("ExtTextOutW", text, (int)length, mapped, wide);
	#endif
		if( mapped )
		{
			const INT* wideSpacing = (spacing && wide.size() == length) ? spacing : nullptr;
			return originalExtTextOutW ? originalExtTextOutW(dc, x, y, options, rect,
				wide.c_str(), (UINT)wide.size(), wideSpacing)
				: ::ExtTextOutW(dc, x, y, options, rect, wide.c_str(), (UINT)wide.size(), wideSpacing);
		}
		return originalExtTextOutW ? originalExtTextOutW(dc, x, y, options, rect, text, length, spacing) : FALSE;
	}

	BOOL WINAPI TextOutAHook(HDC dc, int x, int y, LPCSTR text, int length)
		{
		if( !NeedsLossyDisplayLookup(text, length) )
			return originalTextOutA ? originalTextOutA(dc, x, y, text, length) : FALSE;
		std::wstring wide;
		bool mapped = Utility::LookupLossyDisplayName(text, length, wide, true, true);
	#if UNICODEHACK_PATH_DEBUG
		LogDisplayProbeA("TextOutA", text, length, mapped, wide);
	#endif
		if( mapped )
		{
			return ::TextOutW(dc, x, y, wide.c_str(), (int)wide.size());
		}
		return originalTextOutA ? originalTextOutA(dc, x, y, text, length) : FALSE;
	}

	BOOL WINAPI TextOutWHook(HDC dc, int x, int y, LPCWSTR text, int length)
	{
		if( !NeedsLossyDisplayLookup(text, length) )
			return originalTextOutW ? originalTextOutW(dc, x, y, text, length) : FALSE;
		std::wstring wide;
		bool mapped = Utility::LookupLossyDisplayNameW(text, length, wide, true, true);
	#if UNICODEHACK_PATH_DEBUG
		LogDisplayProbeW("TextOutW", text, length, mapped, wide);
	#endif
		if( mapped )
		{
			return originalTextOutW ? originalTextOutW(dc, x, y, wide.c_str(), (int)wide.size())
				: ::TextOutW(dc, x, y, wide.c_str(), (int)wide.size());
		}
		return originalTextOutW ? originalTextOutW(dc, x, y, text, length) : FALSE;
	}

	void hookTextDrawing()
	{
		originalDrawTextA = (decltype(originalDrawTextA))nCodeHook.createHookByName("user32.dll", "DrawTextA", DrawTextAHook);
		originalDrawTextW = (decltype(originalDrawTextW))nCodeHook.createHookByName("user32.dll", "DrawTextW", DrawTextWHook);
		originalDrawTextExA = (decltype(originalDrawTextExA))nCodeHook.createHookByName("user32.dll", "DrawTextExA", DrawTextExAHook);
		originalDrawTextExW = (decltype(originalDrawTextExW))nCodeHook.createHookByName("user32.dll", "DrawTextExW", DrawTextExWHook);
		originalTabbedTextOutA = (decltype(originalTabbedTextOutA))nCodeHook.createHookByName("user32.dll", "TabbedTextOutA", TabbedTextOutAHook);
		originalTabbedTextOutW = (decltype(originalTabbedTextOutW))nCodeHook.createHookByName("user32.dll", "TabbedTextOutW", TabbedTextOutWHook);
		originalExtTextOutA = (decltype(originalExtTextOutA))nCodeHook.createHookByName("gdi32.dll", "ExtTextOutA", ExtTextOutAHook);
		originalExtTextOutW = (decltype(originalExtTextOutW))nCodeHook.createHookByName("gdi32.dll", "ExtTextOutW", ExtTextOutWHook);
		originalTextOutA = (decltype(originalTextOutA))nCodeHook.createHookByName("gdi32.dll", "TextOutA", TextOutAHook);
		originalTextOutW = (decltype(originalTextOutW))nCodeHook.createHookByName("gdi32.dll", "TextOutW", TextOutWHook);
	}

	bool LooksLikePath( LPCSTR text )
	{
		if( !text || !*text ) return false;
		return (text[0] && text[1] == ':' && (text[2] == '\\' || text[2] == '/'))
			|| strchr( text, '\\' ) != nullptr
			|| strchr( text, '/' ) != nullptr;
	}

	bool TryResolvePathText( HWND hWnd, LPCSTR text, std::wstring& resolved )
	{
		if( !text || (strchr( text, '?' ) == nullptr && !Utility::HasSyntheticAlias(text)) || !LooksLikePath( text )
			|| !::IsWindowUnicode( hWnd ) ) return false;

		resolved = Utility::GetWidePath( text );
		return !resolved.empty()
			&& resolved.find( L'?' ) == std::wstring::npos
			&& Utility::GetFileAttributesWLong( resolved ) != INVALID_FILE_ATTRIBUTES;
	}

	// A list/edit control may receive only a filename rather than a full path.
	// The ANSI spelling is still recoverable when it came from a lossy
	// WideCharToMultiByte(CP932) conversion observed by the conversion hook.
	bool TryResolveLossyText( HWND hWnd, LPCSTR text, int length, std::wstring& resolved )
	{
		return text && ::IsWindowUnicode(hWnd)
			&& Utility::LookupLossyDisplayName(text, length, resolved);
	}

	bool LooksLikePath( LPCWSTR text )
	{
		if( !text || !*text ) return false;
		return (text[0] && text[1] == L':' && (text[2] == L'\\' || text[2] == L'/'))
			|| wcschr( text, L'\\' ) != nullptr
			|| wcschr( text, L'/' ) != nullptr;
	}

	// A W call can still contain '?' if Leeyes converted the path to ANSI before
	// handing it to a Unicode control. Resolve wildcard components one directory
	// at a time so this also works when the damaged component is not the leaf.
	bool TryResolveWidePathText( HWND hWnd, LPCWSTR text, std::wstring& resolved )
	{
		if( !text || !*text || !LooksLikePath(text)
			|| !::IsWindowUnicode( hWnd ) || !wcschr(text, L'?') ) return false;

		std::wstring input( text );
		if( input.size() < 3 || input[1] != L':' || input[2] != L'\\' ) return false;
		resolved = input.substr( 0, 3 );
		size_t pos = 3;
		while( pos <= input.size() )
		{
			size_t next = input.find_first_of( L"\\/", pos );
			std::wstring component = input.substr( pos,
				next == std::wstring::npos ? std::wstring::npos : next - pos );
			if( !component.empty() )
			{
				if( component.find_first_of( L"?*" ) != std::wstring::npos )
				{
					WIN32_FIND_DATAW findData = {};
					std::wstring pattern = resolved + component;
					HANDLE hFind = ::FindFirstFileW( pattern.c_str(), &findData );
					if( hFind == INVALID_HANDLE_VALUE ) return false;
					::FindClose( hFind );
					resolved += findData.cFileName;
				}
				else resolved += component;
			}
			if( next == std::wstring::npos ) break;
			resolved += L'\\';
			pos = next + 1;
		}
		return resolved.find(L'?') == std::wstring::npos
			&& Utility::GetFileAttributesWLong( resolved ) != INVALID_FILE_ATTRIBUTES;
	}

	BOOL WINAPI SetWindowTextAHook( HWND hWnd, LPCSTR lpString )
	{
		static thread_local bool resolving = false;
		std::wstring resolved;
		if( !resolving && (TryResolvePathText( hWnd, lpString, resolved )
			|| TryResolveLossyText( hWnd, lpString, -1, resolved )) )
		{
			resolving = true;
			BOOL ret = ::SetWindowTextW( hWnd, resolved.c_str() );
			resolving = false;
			return ret;
		}
		return originalSetWindowTextA( hWnd, lpString );
	}

	BOOL WINAPI SetWindowTextWHook( HWND hWnd, LPCWSTR lpString )
	{
		static thread_local bool resolving = false;
		std::wstring resolved;
		if( !resolving && TryResolveWidePathText( hWnd, lpString, resolved ) )
		{
			resolving = true;
			BOOL ret = originalSetWindowTextW( hWnd, resolved.c_str() );
			resolving = false;
			return ret;
		}
		return originalSetWindowTextW( hWnd, lpString );
	}

	bool IsTextMessage( UINT message )
	{
		switch( message )
		{
		case WM_SETTEXT:
		case CB_ADDSTRING:
		case CB_INSERTSTRING:
		case LB_ADDSTRING:
		case LB_INSERTSTRING:
			return true;
		default:
			return false;
		}
	}

	LRESULT WINAPI SendMessageAHook( HWND hWnd, UINT message, WPARAM wParam, LPARAM lParam )
	{
	#if UNICODEHACK_PATH_DEBUG
		RecordDiagnosticMessage(false, hWnd, message, wParam, lParam, _ReturnAddress());
	#endif
		static thread_local bool resolving = false;
		std::wstring resolved;
		if( !resolving && IsTextMessage( message )
			&& (TryResolvePathText( hWnd, reinterpret_cast<LPCSTR>(lParam), resolved )
				|| TryResolveLossyText( hWnd, reinterpret_cast<LPCSTR>(lParam), -1, resolved )) )
		{
			resolving = true;
			LRESULT ret = ::SendMessageW( hWnd, message, wParam, reinterpret_cast<LPARAM>(resolved.c_str()) );
			resolving = false;
			return ret;
		}
		return originalSendMessageA( hWnd, message, wParam, lParam );
	}

	LRESULT WINAPI SendMessageWHook( HWND hWnd, UINT message, WPARAM wParam, LPARAM lParam )
	{
	#if UNICODEHACK_PATH_DEBUG
		RecordDiagnosticMessage(false, hWnd, message, wParam, lParam, _ReturnAddress());
	#endif
		static thread_local bool resolving = false;
		std::wstring resolved;
		if( !resolving && IsTextMessage( message )
			&& TryResolveWidePathText( hWnd, reinterpret_cast<LPCWSTR>(lParam), resolved ) )
		{
			resolving = true;
			LRESULT ret = originalSendMessageW( hWnd, message, wParam,
				reinterpret_cast<LPARAM>(resolved.c_str()) );
			resolving = false;
			return ret;
		}
		return originalSendMessageW( hWnd, message, wParam, lParam );
	}

	void hookSetWindowTextA()
	{
		originalSetWindowTextA = nCodeHook.createHookByName("user32.dll", "SetWindowTextA", SetWindowTextAHook);
		originalSetWindowTextW = nCodeHook.createHookByName("user32.dll", "SetWindowTextW", SetWindowTextWHook);
		originalSendMessageA = nCodeHook.createHookByName("user32.dll", "SendMessageA", SendMessageAHook);
		originalSendMessageW = nCodeHook.createHookByName("user32.dll", "SendMessageW", SendMessageWHook);
		FILE* lf = nullptr;
		if( Utility::OpenDebugLog(&lf) )
		{
			fprintf(lf, "hookWindowText install A=%s W=%s SendA=%s SendW=%s\n",
				originalSetWindowTextA ? "OK" : "FAILED", originalSetWindowTextW ? "OK" : "FAILED",
				originalSendMessageA ? "OK" : "FAILED", originalSendMessageW ? "OK" : "FAILED");
			fclose(lf);
		}
	}

	void hookBackgroundActivation()
	{
		if( !IsBackgroundProcess() ) return;
		originalSetForegroundWindow = nCodeHook.createHookByName(
			"user32.dll", "SetForegroundWindow", SetForegroundWindowBackgroundHook);
		originalShowWindow = nCodeHook.createHookByName(
			"user32.dll", "ShowWindow", ShowWindowBackgroundHook);
		originalSetActiveWindow = nCodeHook.createHookByName(
			"user32.dll", "SetActiveWindow", SetActiveWindowBackgroundHook);
		originalBringWindowToTop = nCodeHook.createHookByName(
			"user32.dll", "BringWindowToTop", BringWindowToTopBackgroundHook);
	}
}

namespace Shell32
{
#if UNICODEHACK_PATH_DEBUG
	typedef int (WINAPI *SHFileOperationAFPtr)(LPSHFILEOPSTRUCTA);
	SHFileOperationAFPtr originalSHFileOperationA = nullptr;
	int WINAPI SHFileOperationAHook(LPSHFILEOPSTRUCTA operation)
	{
		++Kernel32::Perf::shellFileOperationCalls;
		if( operation && operation->wFunc == FO_MOVE )
			++Kernel32::Perf::shellMoveOperations;
		if( operation && operation->wFunc == FO_DELETE )
			++Kernel32::Perf::shellDeleteOperations;
		return originalSHFileOperationA ? originalSHFileOperationA(operation) : -1;
	}

	void hookSHFileOperationA()
	{
		originalSHFileOperationA = nCodeHook.createHookByName(
			"shell32.dll", "SHFileOperationA", SHFileOperationAHook);
	}

	typedef int (WINAPI *SHFileOperationWFPtr)(LPSHFILEOPSTRUCTW);
	SHFileOperationWFPtr originalSHFileOperationW = nullptr;
	int WINAPI SHFileOperationWHook(LPSHFILEOPSTRUCTW operation)
	{
		++Kernel32::Perf::shellFileOperationWCalls;
		if( operation && operation->wFunc == FO_MOVE )
			++Kernel32::Perf::shellMoveWOperations;
		if( operation && operation->wFunc == FO_DELETE )
			++Kernel32::Perf::shellDeleteWOperations;
		return originalSHFileOperationW ? originalSHFileOperationW(operation) : -1;
	}

	void hookSHFileOperationW()
	{
		originalSHFileOperationW = nCodeHook.createHookByName(
			"shell32.dll", "SHFileOperationW", SHFileOperationWHook);
	}
#endif

// 収まらない場合は何も書かない。strcpy_s の失敗は CRT の無効パラメータ
// （Watson = 0xC0000409）になり、例外もログも残らないため使わない。
void CopyToBufferIfFits( LPSTR dest, long length, const char* source )
{
	if( !dest || length <= 0 ) return;
	dest[0] = '\0';
	if( !source ) return;
	const size_t capacity = static_cast<size_t>(length);
	const size_t size = strnlen_s( source, capacity );
	if( size >= capacity ) return; // 収まらない → 呼び出し側は元の STRRET を使う
	memcpy( dest, source, size );
	dest[size] = '\0';
}

void WriteToBufer(LPCITEMIDLIST pIDlist,const LPSTRRET pStrret, LPSTR Buf, long Length)
{
	switch( pStrret->uType )
	{
	case STRRET_WSTR:
		if(pStrret->pOleStr[0])
		{
			int length =::WideCharToMultiByte(932, 0,  pStrret->pOleStr, -1 , NULL, 0, 0, NULL);
			if( length <= Length )
			{
				::WideCharToMultiByte(932, 0, pStrret->pOleStr, -1, Buf, Length, 0, NULL);
			}
		}
		break;
	case STRRET_OFFSET:
		CopyToBufferIfFits( Buf, Length,
			reinterpret_cast<LPCSTR>(pIDlist) + pStrret->uOffset );
		break;
	case STRRET_CSTR:
		CopyToBufferIfFits( Buf, Length, pStrret->cStr );
		break;
	}
}
	

//�K�v�ȕ��������Z���p�X�ɁE�c���[�r���[��FindFirstFile�ƌ��ʂ��Ⴄ�Ə��Ƀt�@�C�������d���A�A�h���X�o�[�Ō��ɂ���
std::wstring MakePath(std::string MBCSPath, std::wstring WidePath )
{
	std::list< bool >  flag_list;
	std::string tmp;
	bool hit = false;
	for(  auto itr=MBCSPath.begin() ; itr != MBCSPath.end(); ++itr )
	{
		if( isleadbyte( static_cast<BYTE>(*itr) ) )
		{	
			++itr;
			continue;
		}

		if( *itr == '?' )		
		{
			hit = true;
		}	
		else if( *itr == '\\' )
		{
			flag_list.push_back( hit );
			hit = false;
		}
	}
	flag_list.push_back( hit );

	wchar_t short_path_name[ MAX_PATH ];
	auto len = ::GetShortPathNameW( WidePath.c_str(), short_path_name, MAX_PATH );
	if( len ==0)
	{
		return WidePath;
	}
	std::list< std::wstring >  long_name_list;
	std::list< std::wstring >  short_name_list;

	std::wstring tmp2;
	for( auto itr : WidePath )
	{
		tmp2.push_back( itr );
		if( itr == L'\\' )
		{
			long_name_list.push_back( tmp2 );
			tmp2.clear();
		}	
	}
	long_name_list.push_back( tmp2 );

	tmp2.clear();
	std::wstring short_name( short_path_name );
	for( auto itr : short_name )
	{
		tmp2.push_back( itr );
		if( itr == L'\\' )
		{
			short_name_list.push_back( tmp2 );
			tmp2.clear();
		}	
	}
	short_name_list.push_back( tmp2 );

	if( short_name_list.size() != long_name_list.size() || flag_list.size() != long_name_list.size() )
	{
		return short_name;
	}	

	std::wstring result;
	auto f = flag_list.begin();
	auto sn = short_name_list.begin();
	auto ln = long_name_list.begin(); 
	for(; f != flag_list.end(); ++f, ++sn, ++ln )
	{
		if( *f )
		{
			result += *sn;
		}
		else
		{
			result += *ln;
		}
	}
	return result;
}

typedef HRESULT (STDMETHODCALLTYPE *GetDisplayNameOfFPtr )( IShellFolder* This,	PCUITEMID_CHILD pidl,    SHGDNF uFlags,   STRRET *pName);

UINT_PTR GetQueryInterfacePtr( IShellFolder* This)
{
	auto pVtbl = *reinterpret_cast< UINT_PTR** >(This);
	return pVtbl[0];
}


typedef std::map<UINT_PTR,GetDisplayNameOfFPtr> GetDisplayNameOfFPtrMap;
//typedef concurrency::concurrent_unordered_map<UINT_PTR,GetDisplayNameOfFPtr> GetDisplayNameOfFPtrMap;
static GetDisplayNameOfFPtrMap  gGetDisplayNameOfFPtrMap;
std::mutex gMutex;

 // some shell namespace items (network locations in particular) can raise a
 // structured exception from deep inside their own GetDisplayNameOf implementation
 // as part of their own internal error handling; that unwinding relies on SEH frames
 // set up in the function's original prologue, which our inline hook overwrites, so
 // the exception can end up escaping uncaught and killing the whole process instead
 // of being handled where the shell namespace code expects. Catch it here instead.
 // (kept as a separate function with no C++ objects needing unwinding, since __try/
 // __except cannot appear directly in a function that also does object unwinding.)
 bool CallOrigDisplayNameOf( GetDisplayNameOfFPtr orig_func, IShellFolder* This, PCUITEMID_CHILD pidl, SHGDNF uFlags, STRRET *pName, HRESULT* outRet )
 {
	__try
	{
		*outRet = orig_func(This, pidl, uFlags, pName);
		return true;
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		return false;
	}
 }

  HRESULT STDMETHODCALLTYPE GetDisplayNameOfHook( IShellFolder * This,	 PCUITEMID_CHILD pidl,    SHGDNF uFlags,   STRRET *pName)
 {
	 GetDisplayNameOfFPtr orig_func = nullptr;
	 {
		std::lock_guard<std::mutex> lock(gMutex);
		auto func = gGetDisplayNameOfFPtrMap.find( GetQueryInterfacePtr( This) );
		if( func != gGetDisplayNameOfFPtrMap.end() )
		{
			orig_func = func->second;
		}
	 }
	 if(orig_func)
	 {
		HRESULT ret = E_FAIL;
		if( !CallOrigDisplayNameOf( orig_func, This, pidl, uFlags, pName, &ret ) )
		{
			return E_FAIL;
		}
		if( SUCCEEDED(ret) && uFlags & SHGDN_FORPARSING )
		{
			char buf[MAX_PATH]={};
			WriteToBufer(pidl, pName,  buf, MAX_PATH );
			if(  strchr( buf, '?' ) )
			{
				if(pName->uType == STRRET_WSTR && pName->pOleStr[0] )
				{
					auto full_path = MakePath( buf, pName->pOleStr );
					if( full_path.size() < wcslen(pName->pOleStr ) )
					{
						wcscpy_s( pName->pOleStr, wcslen(pName->pOleStr )+1 , full_path.c_str() );
					}
					else
					{//���j�R�[�h�����̏ꍇ�����Ȃ鎖������
						auto new_buf = static_cast<LPWSTR>( ::CoTaskMemAlloc(  sizeof( wchar_t)*(1+full_path.size() ) ) );
						if(new_buf)
						{
							wcscpy_s( new_buf, full_path.size() +1,  full_path.c_str());
							::CoTaskMemFree(pName->pOleStr);
							pName->pOleStr =new_buf;
						}
					}
				}
			}
		}
		return ret;
	 }
	return E_FAIL;
 }


typedef HRESULT   (WINAPI *SHBindToParentFPtr)(  _In_   PCIDLIST_ABSOLUTE pidl,  _In_   REFIID riid,  _Out_  VOID **ppv,  _Out_  PCUITEMID_CHILD *ppidlLast);
SHBindToParentFPtr originalSHBindToParent = nullptr;

HRESULT   WINAPI SHBindToParentHook(  _In_   PCIDLIST_ABSOLUTE pidl,  _In_   REFIID riid,  _Out_  VOID **ppv,  _Out_  PCUITEMID_CHILD *ppidlLast)
{
	HRESULT  ret = originalSHBindToParent(pidl ,riid, ppv ,ppidlLast);
	auto psfParent = static_cast<IShellFolder*>(*ppv);
	if( SUCCEEDED( ret) && psfParent)
	{
		auto key_func = GetQueryInterfacePtr( psfParent);
		auto pVtbl = *reinterpret_cast<UINT_PTR**>(psfParent);
		std::lock_guard<std::mutex> lock(gMutex);
		auto orig_func = gGetDisplayNameOfFPtrMap.find(key_func );
		if( orig_func == gGetDisplayNameOfFPtrMap.end() )
		{
			gGetDisplayNameOfFPtrMap[ key_func ] = nCodeHook.createHook((GetDisplayNameOfFPtr)pVtbl[ 11 ], GetDisplayNameOfHook );
		}
	}
	return ret;
}

void hookSHBindToParent()
{
	originalSHBindToParent = nCodeHook.createHookByName("shell32.dll", "SHBindToParent", SHBindToParentHook);
}

typedef UINT  (WINAPI *DragQueryFileWFPtr)(__in HDROP hDrop, __in UINT iFile, __out_ecount_opt(cch) LPWSTR lpszFile, __in UINT cch);
DragQueryFileWFPtr originalDragQueryFileW = nullptr;

UINT WINAPI DragQueryFileWHook( __in HDROP hDrop, __in UINT iFile, __out_ecount_opt(cch) LPWSTR lpszFile, __in UINT cch )
{
	if( iFile == 0xffffffff )
		return originalDragQueryFileW(hDrop, iFile, lpszFile, cch);

	UINT originalSize = originalDragQueryFileW(hDrop, iFile, lpszFile, cch);
	#if UNICODEHACK_PATH_DEBUG
	{
		FILE* lf = nullptr;
		if( Utility::OpenDebugLog(&lf) )
		{
			char pathUtf8[MAX_PATH * 2] = {};
			if( lpszFile ) WideCharToMultiByte(CP_UTF8, 0, lpszFile, -1, pathUtf8, sizeof(pathUtf8), 0, 0);
			fprintf(lf, "DragQueryFileW call i=%u cch=%u size=%u path=[%s]\n", iFile, cch, originalSize, lpszFile ? pathUtf8 : "<null>");
			fclose(lf);
		}
	}
	#endif
	UINT wideSize = originalDragQueryFileW(hDrop, iFile, nullptr, 0);
	if( !wideSize ) return originalSize;

	std::wstring originalPath(wideSize + 1, L'\0');
	wideSize = originalDragQueryFileW(hDrop, iFile, const_cast<wchar_t*>(originalPath.data()), (UINT)originalPath.size());
	if( !wideSize ) return originalSize;
	originalPath.resize(wideSize);

	std::string ansiPath;
	std::wstring collisionPath;
	if( !Utility::WideToCP932BestFit(originalPath, ansiPath)
		|| !Utility::ResolveAnsiPathCollision(ansiPath, collisionPath)
		|| collisionPath != originalPath )
		return originalSize;

	// Return the Unicode spelling produced by CP932 decoding (U+30FB for the
	// U+00B7 collision). The file hooks map that legacy spelling back to the
	// unique real entry, while Leeyes no longer retains the unrepresentable
	// Unicode spelling in its ANSI-oriented path state.
	std::wstring legacyPath = Utility::GetWidePath(ansiPath);
	if( legacyPath.empty() || legacyPath == originalPath ) return originalSize;

	#if UNICODEHACK_PATH_DEBUG
	if( DebugPathMatches(originalPath.c_str()) )
	{
		FILE* lf = nullptr;
		if( Utility::OpenDebugLog(&lf) )
		{
			char originalUtf8[MAX_PATH * 2] = {};
			char legacyUtf8[MAX_PATH * 2] = {};
			WideCharToMultiByte(CP_UTF8, 0, originalPath.c_str(), -1, originalUtf8, sizeof(originalUtf8), 0, 0);
			WideCharToMultiByte(CP_UTF8, 0, legacyPath.c_str(), -1, legacyUtf8, sizeof(legacyUtf8), 0, 0);
			fprintf(lf, "DragQueryFileW original=[%s] returned=[%s]\n", originalUtf8, legacyUtf8);
			fclose(lf);
		}
	}
	#endif

	if( !lpszFile ) return (UINT)legacyPath.size();
	if( cch == 0 ) return 0;
	UINT copyLength = (UINT)std::min<size_t>(legacyPath.size(), (size_t)cch - 1);
	wmemcpy(lpszFile, legacyPath.c_str(), copyLength);
	lpszFile[copyLength] = L'\0';
	return copyLength;
}

void hookDragQueryFileW()
{
	originalDragQueryFileW = nCodeHook.createHookByName("shell32.dll", "DragQueryFileW", DragQueryFileWHook);
	#if UNICODEHACK_PATH_DEBUG
	FILE* lf = nullptr;
	if( Utility::OpenDebugLog(&lf) )
	{
		fprintf(lf, "hookDragQueryFileW install %s\n", originalDragQueryFileW ? "OK" : "FAILED");
		fclose(lf);
	}
	#endif
}

typedef UINT  (WINAPI *DragQueryFileAFPtr)(__in HDROP hDrop, __in UINT iFile, __out_ecount_opt(cch) LPSTR lpszFile, __in UINT cch);
DragQueryFileAFPtr originalDragQueryFileA = nullptr;

UINT   WINAPI DragQueryFileAHook( __in HDROP hDrop, __in UINT iFile, __out_ecount_opt(cch) LPSTR lpszFile, __in UINT cch)
{
	auto size = originalDragQueryFileA( hDrop, iFile, lpszFile, cch );
	#if UNICODEHACK_PATH_DEBUG
	{
		FILE* lf = nullptr;
		if( Utility::OpenDebugLog(&lf) )
		{
			fprintf(lf, "DragQueryFileA call i=%u cch=%u size=%u hasBuffer=%s\n",
				iFile, cch, size, lpszFile ? "yes" : "no");
			if( DebugPathMatches(lpszFile) )
			{
				fprintf(lf, "DragQueryFileA path=[%s] bytes=", lpszFile);
				for( const unsigned char* p = reinterpret_cast<const unsigned char*>(lpszFile); *p; ++p )
					fprintf(lf, "%02X", *p);
				fprintf(lf, "\n");
			}
			fclose(lf);
		}
	}
	#endif
	if( iFile == 0xffffffff )
	{
		return size;
	}
	else if( lpszFile )
	{
		// DragQueryFileA can silently collapse distinct Unicode characters to the
		// same CP932 bytes (for example U+00B7 and U+30FB).  If that ANSI spelling
		// does not exist, return a collision-resolvable CP932 spelling backed by
		// the exact W path so Leeyes stays on the real drive.
		bool ansiPathMissing = size && size < cch && Kernel32::originalGetFileAttributesA
			&& Kernel32::originalGetFileAttributesA(lpszFile) == INVALID_FILE_ATTRIBUTES;
		if(size && memchr(lpszFile, '?' , size) == nullptr && !ansiPathMissing)
		{
			return size;
		}
		auto wsize = DragQueryFileW( hDrop, iFile,nullptr,0 );
		std::wstring wstr(  wsize+1, L'\0');
		size = DragQueryFileW( hDrop, iFile,const_cast<wchar_t*>( wstr.data() ), wstr.size() );
		if( ansiPathMissing )
		{
			std::wstring directCollisionPath;
			if( Utility::ResolveAnsiPathCollision(lpszFile, directCollisionPath) )
			{
				#if UNICODEHACK_PATH_DEBUG
				FILE* lf = nullptr;
				if( Utility::OpenDebugLog(&lf) )
				{
					char wideUtf8[MAX_PATH * 2] = {};
					WideCharToMultiByte(CP_UTF8, 0, directCollisionPath.c_str(), -1, wideUtf8, sizeof(wideUtf8), 0, 0);
					fprintf(lf, "DragQueryFileA direct collision=[%s] returned=[%s]\n", wideUtf8, lpszFile);
					fclose(lf);
				}
				#endif
				return size;
			}

			auto fullWidePath = MakePath(lpszFile, wstr);
			std::string safePath;
			std::wstring collisionPath;
			if( Utility::WideToCP932BestFit(fullWidePath, safePath)
				&& Utility::ResolveAnsiPathCollision(safePath, collisionPath)
				&& collisionPath == fullWidePath )
			{
				// Keep the real CP932 spelling. The A-file hooks resolve this
				// collision back to fullWidePath without exposing a TEMP alias.
			}
			else safePath = Utility::GetShortPath(fullWidePath);
			if( !safePath.empty() && safePath.size() + 1 <= cch )
			{
				::strcpy_s(lpszFile, cch, safePath.c_str());
				#if UNICODEHACK_PATH_DEBUG
				FILE* lf = nullptr;
				if( Utility::OpenDebugLog(&lf) )
				{
					char wideUtf8[MAX_PATH * 2] = {};
					WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, wideUtf8, sizeof(wideUtf8), 0, 0);
					fprintf(lf, "DragQueryFileA resolved wide=[%s] returned=[%s]\n", wideUtf8, lpszFile);
					fclose(lf);
				}
				#endif
				return (UINT)safePath.size();
			}
		}
		return ::WideCharToMultiByte( 932,0, MakePath(lpszFile, wstr).c_str(), -1, lpszFile, cch, 0, 0 );
	}

	std::string str(  size, '\0');
	size = originalDragQueryFileA( hDrop, iFile,const_cast<char*>( str.data() ), str.size() );
	if( str.find( '?' ) == std::string::npos )
	{
		return size;
	}
	auto wsize = DragQueryFileW( hDrop, iFile,nullptr,0 );
	std::wstring wstr(  wsize, L'\0');
	size = DragQueryFileW( hDrop, iFile,const_cast<wchar_t*>( wstr.data() ), wstr.size() );
	return ::WideCharToMultiByte( 932,0, MakePath(lpszFile, wstr).c_str(), -1,nullptr, 0, 0, 0 );
}

void hookDragQueryFileA()
{
	originalDragQueryFileA = nCodeHook.createHookByName("shell32.dll", "DragQueryFileA", DragQueryFileAHook);
	#if UNICODEHACK_PATH_DEBUG
	FILE* lf = nullptr;
	if( Utility::OpenDebugLog(&lf) )
	{
		fprintf(lf, "hookDragQueryFileA install %s\n", originalDragQueryFileA ? "OK" : "FAILED");
		fclose(lf);
	}
	#endif
}
}

#if UNICODEHACK_STARTUP_DIAGNOSTICS
// ドラッグ＆ドロップそのものを記録する。開始行があって終了行が無ければ、
// クラッシュは DoDragDrop の内側（ドラッグ中）で起きたことになる。
namespace DragDiagnostic
{
const UINT kStatusBarTextLengthW = WM_USER + 12; // SB_GETTEXTLENGTHW
const UINT kStatusBarTextW = WM_USER + 13;       // SB_GETTEXTW

bool Enabled()
{
	return ::InterlockedCompareExchange(&gStartupDiagnosticEnabled, 0, 0) != 0;
}

void LogStatusBarPart( HWND statusBar, int part )
{
	DWORD_PTR length = 0;
	if( ::SendMessageTimeoutW(statusBar, kStatusBarTextLengthW,
			static_cast<WPARAM>(part), 0, SMTO_ABORTIFHUNG, 200, &length) == 0
		|| (length & 0xFFFF) == 0 ) return;
	wchar_t text[512] = {};
	if( ::SendMessageTimeoutW(statusBar, kStatusBarTextW, static_cast<WPARAM>(part),
			reinterpret_cast<LPARAM>(text), SMTO_ABORTIFHUNG, 200, nullptr) == 0 ) return;
	if( !text[0] ) return;
	char ansi[512] = {};
	StartupInventory::AnsiFromWide(text, ansi, _countof(ansi));
	char detail[768] = {};
	if( StartupInventory::RedactPaths() )
	{
		char redacted[512] = {};
		StartupInventory::RedactPathText(ansi, redacted, _countof(redacted));
		sprintf_s(detail, "status_part=%d text=[%s]", part, redacted);
	}
	else
		sprintf_s(detail, "status_part=%d text=[%s]", part, ansi);
	StartupDiagnosticLog("drag_context_status", detail);
}

struct ChildSearch { int parts; };

BOOL CALLBACK FindStatusBar( HWND child, LPARAM parameter )
{
	auto* search = reinterpret_cast<ChildSearch*>(parameter);
	if( !search ) return FALSE;
	wchar_t className[128] = {};
	::GetClassNameW(child, className, _countof(className));
	if( _wcsicmp(className, L"msctls_statusbar32") != 0 ) return TRUE;
	for( int part = 0; part < 4 && search->parts < 4; ++part, ++search->parts )
		LogStatusBarPart(child, part);
	return FALSE;
}

// ドラッグ開始時点で「どのフォルダ／どの書庫を開いているか」（タイトル）と
// 「どの項目を掴んだか」（ステータスバー）を残す。利用者に聞かずに済ませるため。
void LogDragContext()
{
	// ここはタイトルとステータスバーを読むだけで、振る舞いを変えない。
	// DisableAllHooks=1 でもドラッグの手掛かりは残す。
	if( !Enabled() ) return;
	HWND foreground = ::GetForegroundWindow();
	if( !foreground ) return;
	DWORD pid = 0;
	::GetWindowThreadProcessId(foreground, &pid);
	if( pid != ::GetCurrentProcessId() ) return;
	wchar_t title[512] = {};
	if( ::SendMessageTimeoutW(foreground, WM_GETTEXT, _countof(title),
			reinterpret_cast<LPARAM>(title), SMTO_ABORTIFHUNG, 200, nullptr) != 0 && title[0] )
	{
		char ansi[512] = {};
		StartupInventory::AnsiFromWide(title, ansi, _countof(ansi));
		char detail[768] = {};
		if( StartupInventory::RedactPaths() )
		{
			char redacted[512] = {};
			StartupInventory::RedactPathText(ansi, redacted, _countof(redacted));
			sprintf_s(detail, "title=[%s]", redacted);
		}
		else
			sprintf_s(detail, "title=[%s]", ansi);
		StartupDiagnosticLog("drag_context", detail);
	}
	ChildSearch search = {};
	::EnumChildWindows(foreground, &FindStatusBar, reinterpret_cast<LPARAM>(&search));
}
}

typedef HRESULT (STDMETHODCALLTYPE *DoDragDropFPtr)( IDataObject*, IDropSource*, DWORD, LPDWORD );
DoDragDropFPtr originalDoDragDrop = nullptr;

#if UNICODEHACK_STARTUP_DIAGNOSTICS
// ドラッグ中だけ、書庫プラグインAPIの出入りを1行ずつ残す。パスや引数の文字列は出さない。
// 落ちたときに「どのAPIが実行中だったか」がログの最後の行で分かる。
volatile LONG gDragInProgress = 0;
volatile LONG gArchiveCallLines = 0;

void LogArchiveCall( const char* api, const char* event, const char* module,
	long length, unsigned int flag, int result, const char* name = nullptr )
{
	if( ::InterlockedCompareExchange(&gStartupDiagnosticEnabled, 0, 0) == 0 ) return;
	if( ::InterlockedCompareExchange(&gDragInProgress, 0, 0) == 0 ) return;
	if( ::InterlockedIncrement(&gArchiveCallLines) > 400 ) return;
	char label[64] = {};
	const char* leaf = module ? strrchr(module, '\\') : nullptr;
	strncpy_s(label, _countof(label), leaf ? leaf + 1 : (module ? module : "?"), _TRUNCATE);
	char detail[320] = {};
	if( name )
	{
		// 書庫内エントリ名は、長さと先頭だけ残す（Unicode名の切り分けに必要）。
		// RedactPaths=1 のときは、名前に含まれる利用者名の部分を伏せる。
		const size_t nameLength = strnlen_s(name, 512);
		char masked[512] = {};
		const char* shown = name;
		if( StartupDiagnosticRedactPathsEnabled() != 0 )
		{
			StartupInventory::RedactPathText(name, masked, _countof(masked));
			if( masked[0] ) shown = masked;
		}
		sprintf_s(detail, "api=%s event=%s module=[%s] len=%ld flag=0x%X result=%d"
			" entry_len=%u entry=[%.80s]",
			api ? api : "?", event ? event : "?", label, length, flag, result,
			static_cast<unsigned>(nameLength), shown);
	}
	else
		sprintf_s(detail, "api=%s event=%s module=[%s] len=%ld flag=0x%X result=%d",
			api ? api : "?", event ? event : "?", label, length, flag, result);
	StartupDiagnosticLogCritical("archive_call", detail);
}
#endif

HRESULT STDMETHODCALLTYPE DoDragDropHook( IDataObject* dataObject, IDropSource* dropSource,
	DWORD okEffects, LPDWORD effects )
{
	const bool enabled = DragDiagnostic::Enabled();
#if UNICODEHACK_STARTUP_DIAGNOSTICS
	// 上限はドラッグ1回あたり。前回のドラッグの行数が残っていると、数回で
	// 400行を使い切って以降のドラッグで何も残らなくなる。
	::InterlockedExchange(&gArchiveCallLines, 0);
	::InterlockedExchange(&gDragInProgress, 1);
#endif
	if( enabled )
	{
		char detail[128] = {};
		sprintf_s(detail, "ok_effects=0x%08lX", static_cast<unsigned long>(okEffects));
		StartupDiagnosticLog("drag_begin", detail);
		DragDiagnostic::LogDragContext();
	}
	const ULONGLONG started = ::GetTickCount64();
	const HRESULT result = originalDoDragDrop
		? originalDoDragDrop(dataObject, dropSource, okEffects, effects)
		: E_FAIL;
#if UNICODEHACK_STARTUP_DIAGNOSTICS
	::InterlockedExchange(&gDragInProgress, 0);
#endif
	if( enabled )
	{
		char detail[256] = {};
		sprintf_s(detail, "hr=0x%08lX effect=0x%08lX duration_ms=%llu",
			static_cast<unsigned long>(result),
			static_cast<unsigned long>(effects ? *effects : 0),
			static_cast<unsigned long long>(::GetTickCount64() - started));
		StartupDiagnosticLog("drag_end", detail);
	}
	return result;
}

bool hookDragDiagnostics()
{
	originalDoDragDrop = nCodeHook.createHookByName("ole32.dll", "DoDragDrop", DoDragDropHook);
	if( !originalDoDragDrop )
		originalDoDragDrop = nCodeHook.createHookByName("combase.dll", "DoDragDrop", DoDragDropHook);
	return originalDoDragDrop != nullptr;
}
#endif

namespace SusieAM00
{
typedef int   (__stdcall *IsSupportedAM00FPtr)(LPSTR filename, DWORD dw);
typedef int  ( __stdcall *GetArchiveInfoAM00FPtr)(LPSTR buf, long len, unsigned int flag, HLOCAL *lphInf);
typedef int (__stdcall *GetFileInfoAM00FPtr)(LPSTR buf, long len, LPSTR filename, unsigned int flag, LPVOID lpInfo);
typedef int (CALLBACK *SPI_PROGRESS)(int, int, long);
typedef int (__stdcall *GetFileAM00FPtr)(LPSTR src, long len, LPSTR dest, unsigned int flag, SPI_PROGRESS lpPrgressCallback, long lData);
enum  SusieErrorCode :int
{
SPI_NO_FUNCTION	=	-1	,	/* ���̋@�\�̓C���v�������g����Ă��Ȃ� */
SPI_ALL_RIGHT,					/* ����I�� */
SPI_ABORT	,						/* �R�[���o�b�N�֐�����0��Ԃ����̂œW�J�𒆎~���� */
SPI_NOT_SUPPORT	,			/* ���m�̃t�H�[�}�b�g */
SPI_OUT_OF_ORDER,			/* �f�[�^�����Ă��� */
SPI_NO_MEMORY,				/* �������[���m�ۏo���Ȃ� */
SPI_MEMORY_ERROR,		/* �������[�G���[ */
SPI_FILE_READ_ERROR,		/* �t�@�C�����[�h�G���[ */
SPI_WINDOW_ERROR	,		/* �����J���Ȃ� (����J�̃G���[�R�[�h) */
SPI_OTHER_ERROR	,			/* �����G���[ */
SPI_FILE_WRITE_ERROR,	/* �������݃G���[ (����J�̃G���[�R�[�h) */
SPI_END_OF_FILE,				/* �t�@�C���I�[ (����J�̃G���[�R�[�h) */
};
GetArchiveInfoAM00FPtr originalGetArchiveInfo = nullptr;
GetFileAM00FPtr originalGetFile = nullptr;
std::map<std::string, std::wstring> gArchiveWidePathCache;
std::mutex gArchiveWidePathCacheMutex;
std::map<std::string, std::string> gArchiveRetryPathCache;
std::mutex gArchiveRetryPathCacheMutex;

bool NeedsArchivePathAlias( LPCSTR path )
{
	if( !path ) return false;
	if( strchr(path, '?') ) return true;
	if( Utility::ReadSubstituteSetting() && Utility::HasSubstitutedName( std::string( path ) ) )
		return true;
	if( Utility::HasAnsiPathLengthIssue(path) ) return true;
	for( const unsigned char* p = reinterpret_cast<const unsigned char*>(path); *p; ++p )
		if( *p >= 0x80 ) return true;
	return false;
}

std::wstring GetArchiveWidePath( LPCSTR path )
{
	if( !path ) return std::wstring();
	std::string ansiPath(path);
	{
		std::lock_guard<std::mutex> lock(gArchiveWidePathCacheMutex);
		auto it = gArchiveWidePathCache.find(ansiPath);
		if( it != gArchiveWidePathCache.end() ) return it->second;
	}

	std::wstring widePath = Utility::GetWidePath(ansiPath);
	if( widePath.empty() || Utility::GetFileAttributesWLong(widePath) == INVALID_FILE_ATTRIBUTES )
	{
		std::wstring collisionPath;
		if( Utility::ResolveAnsiPathCollision(ansiPath, collisionPath) )
			widePath = collisionPath;
	}
	if( !widePath.empty() && Utility::GetFileAttributesWLong(widePath) != INVALID_FILE_ATTRIBUTES )
	{
		std::lock_guard<std::mutex> lock(gArchiveWidePathCacheMutex);
		gArchiveWidePathCache[ansiPath] = widePath;
	}
	return widePath;
}

std::string GetArchiveRetryPath( LPCSTR path )
{
	if( !path ) return std::string();
	std::string ansiPath(path);
	{
		std::lock_guard<std::mutex> lock(gArchiveRetryPathCacheMutex);
		auto it = gArchiveRetryPathCache.find(ansiPath);
		if( it != gArchiveRetryPathCache.end() ) return it->second;
	}

	std::wstring widePath = GetArchiveWidePath(path);
	std::string result;
	if( !widePath.empty() )
	{
		// If CP932 gives us a unique real directory entry, keep the plugin on the
		// user's actual path. The A/W file hooks repair the lossy CP932 spelling at
		// the filesystem boundary, so no TEMP alias is needed when it is unique.
		std::string directPath;
		std::wstring collisionPath;
		if( Utility::WideToCP932BestFit(widePath, directPath)
			&& !Utility::HasAnsiPathLengthIssue(directPath)
			&& Utility::ResolveAnsiPathCollision(directPath, collisionPath)
			&& collisionPath == widePath )
			result = directPath;
		else
			result = Utility::GetArchivePathAlias( widePath );
	}

	// Cache failures as well as successful paths. Otherwise a plugin that asks
	// for the same unavailable path repeatedly would repeat the collision scan.
	{
		std::lock_guard<std::mutex> lock(gArchiveRetryPathCacheMutex);
		gArchiveRetryPathCache[ansiPath] = result;
	}
	return result;
}

struct ZipEntryInfo
{
	uint16_t method = 0;
	uint32_t compressedSize = 0;
	uint32_t uncompressedSize = 0;
	uint32_t localHeaderOffset = 0;
	// Issue #12: needed to repair entry names that the archive stores as UTF-8.
	uint16_t generalPurposeFlags = 0;
	uint32_t dataOffset = 0;          // where the compressed data starts
	std::string rawName;              // name bytes exactly as stored in the archive
};

bool ReadArchiveRange( HANDLE file, uint64_t offset, void* buffer, size_t size )
{
	LARGE_INTEGER position;
	position.QuadPart = (LONGLONG)offset;
	if( !::SetFilePointerEx(file, position, nullptr, FILE_BEGIN) ) return false;
	BYTE* out = reinterpret_cast<BYTE*>(buffer);
	while( size )
	{
		DWORD chunk = (DWORD)std::min<size_t>(size, 1u << 20);
		DWORD read = 0;
		if( !::ReadFile(file, out, chunk, &read, nullptr) || read != chunk ) return false;
		out += read;
		size -= read;
	}
	return true;
}

uint16_t ZipU16( const BYTE* p )
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

uint32_t ZipU32( const BYTE* p )
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

bool BuildZipIndex( const std::wstring& path, std::vector<ZipEntryInfo>& entries )
{
	HANDLE file = Utility::CreateFileWLong(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
		nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
	if( file == INVALID_HANDLE_VALUE ) return false;

	bool ok = false;
	do
	{
		LARGE_INTEGER fileSize = {};
		if( !::GetFileSizeEx(file, &fileSize) || fileSize.QuadPart < 22 ) break;

		const uint64_t tailLength = std::min<uint64_t>((uint64_t)fileSize.QuadPart, 0x10000ull + 22ull);
		std::vector<BYTE> tail((size_t)tailLength);
		if( !ReadArchiveRange(file, (uint64_t)fileSize.QuadPart - tailLength, tail.data(), tail.size()) ) break;

		size_t eocd = SIZE_MAX;
		for( size_t i = tail.size() - 22; ; --i )
		{
			if( ZipU32(tail.data() + i) == 0x06054B50u ) { eocd = i; break; }
			if( i == 0 ) break;
		}
		if( eocd == SIZE_MAX ) break;

		const uint16_t count = ZipU16(tail.data() + eocd + 10);
		const uint32_t centralSize = ZipU32(tail.data() + eocd + 12);
		const uint32_t centralOffset = ZipU32(tail.data() + eocd + 16);
		if( !count || !centralSize || (uint64_t)centralOffset + centralSize > (uint64_t)fileSize.QuadPart ) break;

		std::vector<BYTE> central(centralSize);
		if( !ReadArchiveRange(file, centralOffset, central.data(), central.size()) ) break;

		bool broken = false;
		size_t cursor = 0;
		for( uint16_t i = 0; i < count && cursor + 46 <= central.size(); ++i )
		{
			const BYTE* header = central.data() + cursor;
			if( ZipU32(header) != 0x02014B50u ) { broken = true; break; }
			const uint16_t nameLength = ZipU16(header + 28);
			const uint16_t extraLength = ZipU16(header + 30);
			const uint16_t commentLength = ZipU16(header + 32);
			const size_t recordSize = 46ull + nameLength + extraLength + commentLength;
			if( cursor + recordSize > central.size() ) { broken = true; break; }

			ZipEntryInfo entry;
			entry.method = ZipU16(header + 10);
			entry.compressedSize = ZipU32(header + 20);
			entry.uncompressedSize = ZipU32(header + 24);
			entry.localHeaderOffset = ZipU32(header + 42);
			entry.generalPurposeFlags = ZipU16(header + 8);
			entry.rawName.assign(reinterpret_cast<const char*>(header + 46), nameLength);
			// Susie reports the position of the compressed data, so the local header
			// lengths are needed once to know where that data starts.  Offset 0 is a
			// valid local header position (the first entry), so it is read like any
			// other entry; only a failed read falls back to the central directory.
			BYTE localHeader[30] = {};
			if( ReadArchiveRange(file, entry.localHeaderOffset, localHeader, sizeof(localHeader))
				&& ZipU32(localHeader) == 0x04034B50u )
			{
				entry.dataOffset = entry.localHeaderOffset + 30u
					+ ZipU16(localHeader + 26) + ZipU16(localHeader + 28);
			}
			else
			{
				entry.dataOffset = entry.localHeaderOffset + 30u + nameLength + extraLength;
			}
			entries.push_back(entry);
			cursor += recordSize;
		}
		ok = !broken && entries.size() == count;
	} while( false );

	::CloseHandle(file);
	return ok;
}

class DeflateBitReader
{
	const std::vector<BYTE>& m_Data;
	size_t m_Position = 0;
	uint32_t m_Bits = 0;
	int m_BitCount = 0;
public:
	explicit DeflateBitReader( const std::vector<BYTE>& data ) : m_Data(data) {}
	bool Ensure( int count )
	{
		while( m_BitCount < count && m_Position < m_Data.size() )
		{
			m_Bits |= (uint32_t)m_Data[m_Position++] << m_BitCount;
			m_BitCount += 8;
		}
		return m_BitCount >= count;
	}
	uint32_t Peek( int count )
	{
		return m_Bits & ((1u << count) - 1u);
	}
	void Drop( int count )
	{
		m_Bits >>= count;
		m_BitCount -= count;
	}
	bool Read( int count, uint32_t& value )
	{
		if( !Ensure(count) ) return false;
		value = Peek(count);
		Drop(count);
		return true;
	}
	void AlignByte()
	{
		int drop = m_BitCount & 7;
		if( drop ) Drop(drop);
	}
};

struct DeflateHuffman
{
	struct Code { uint16_t code; uint8_t length; uint16_t symbol; };
	std::vector<Code> codes;
	std::vector<uint32_t> lookup;

	bool Build( const std::vector<int>& lengths )
	{
		int count[16] = {};
		for( int length : lengths )
		{
			if( length < 0 || length > 15 ) return false;
			if( length ) ++count[length];
		}
		int next[16] = {};
		int code = 0;
		for( int bits = 1; bits <= 15; ++bits )
		{
			code = (code + count[bits - 1]) << 1;
			next[bits] = code;
		}
		codes.clear();
		for( size_t symbol = 0; symbol < lengths.size(); ++symbol )
		{
			int length = lengths[symbol];
			if( !length ) continue;
			int canonical = next[length]++;
			uint16_t reversed = 0;
			for( int bit = 0; bit < length; ++bit ) reversed = (uint16_t)((reversed << 1) | ((canonical >> bit) & 1));
			codes.push_back({reversed, (uint8_t)length, (uint16_t)symbol});
		}
		lookup.assign(1u << 15, 0);
		for( const auto& item : codes )
		{
			uint32_t packed = ((uint32_t)item.length << 16) | item.symbol;
			uint32_t repeats = 1u << (15 - item.length);
			for( uint32_t i = 0; i < repeats; ++i ) lookup[item.code | (i << item.length)] = packed;
		}
		return !codes.empty();
	}

	bool Decode( DeflateBitReader& reader, int& symbol ) const
	{
		if( reader.Ensure(15) )
		{
			uint32_t packed = lookup[reader.Peek(15)];
			if( !packed ) return false;
			int length = (int)(packed >> 16);
			symbol = (int)(packed & 0xFFFF);
			reader.Drop(length);
			return true;
		}
		uint32_t bits = 0;
		for( int length = 1; length <= 15; ++length )
		{
			uint32_t bit = 0;
			if( !reader.Read(1, bit) ) return false;
			bits |= bit << (length - 1);
			for( const auto& item : codes )
				if( item.length == length && item.code == bits ) { symbol = item.symbol; return true; }
		}
		return false;
	}
};

bool InflateDeflate( const std::vector<BYTE>& compressed, size_t expectedSize, std::vector<BYTE>& output )
{
	static const int lengthBase[] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
	static const int lengthExtra[] = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
	static const int distanceBase[] = {1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
	static const int distanceExtra[] = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
	DeflateBitReader reader(compressed);
	output.clear();
	output.reserve(expectedSize);
	bool finalBlock = false;
	while( !finalBlock )
	{
		uint32_t finalBit = 0, blockType = 0;
		if( !reader.Read(1, finalBit) || !reader.Read(2, blockType) || blockType == 3 ) return false;
		finalBlock = finalBit != 0;
		if( blockType == 0 )
		{
			reader.AlignByte();
			uint32_t length = 0, inverse = 0;
			if( !reader.Read(16, length) || !reader.Read(16, inverse) || ((length ^ inverse) & 0xFFFFu) != 0xFFFFu ) return false;
			for( uint32_t i = 0; i < length; ++i ) { uint32_t byte = 0; if( !reader.Read(8, byte) ) return false; output.push_back((BYTE)byte); }
			continue;
		}

		std::vector<int> literalLengths(288), distanceLengths(32);
		if( blockType == 1 )
		{
			for( int i = 0; i <= 143; ++i ) literalLengths[i] = 8;
			for( int i = 144; i <= 255; ++i ) literalLengths[i] = 9;
			for( int i = 256; i <= 279; ++i ) literalLengths[i] = 7;
			for( int i = 280; i < 288; ++i ) literalLengths[i] = 8;
			std::fill(distanceLengths.begin(), distanceLengths.end(), 5);
		}
		else
		{
			uint32_t hlit = 0, hdist = 0, hclen = 0;
			if( !reader.Read(5, hlit) || !reader.Read(5, hdist) || !reader.Read(4, hclen) ) return false;
			hlit += 257; hdist += 1; hclen += 4;
			static const int codeLengthOrder[] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
			std::vector<int> codeLengthLengths(19);
			for( uint32_t i = 0; i < hclen; ++i ) { uint32_t value = 0; if( !reader.Read(3, value) ) return false; codeLengthLengths[codeLengthOrder[i]] = (int)value; }
			DeflateHuffman codeLengthTree;
			if( !codeLengthTree.Build(codeLengthLengths) ) return false;
			std::vector<int> allLengths;
			allLengths.reserve(hlit + hdist);
			while( allLengths.size() < hlit + hdist )
			{
				int symbol = 0;
				if( !codeLengthTree.Decode(reader, symbol) ) return false;
				if( symbol <= 15 ) allLengths.push_back(symbol);
				else if( symbol == 16 )
				{
					if( allLengths.empty() ) return false;
					uint32_t extra = 0; if( !reader.Read(2, extra) ) return false;
					int repeat = 3 + (int)extra, value = allLengths.back();
					if( allLengths.size() + repeat > hlit + hdist ) return false;
					while( repeat-- ) allLengths.push_back(value);
				}
				else if( symbol == 17 || symbol == 18 )
				{
					int repeatBase = symbol == 17 ? 3 : 11, repeatBits = symbol == 17 ? 3 : 7;
					uint32_t extra = 0; if( !reader.Read(repeatBits, extra) ) return false;
					int repeat = repeatBase + (int)extra;
					if( allLengths.size() + repeat > hlit + hdist ) return false;
					while( repeat-- ) allLengths.push_back(0);
				}
				else return false;
			}
			literalLengths.assign(allLengths.begin(), allLengths.begin() + hlit);
			distanceLengths.assign(allLengths.begin() + hlit, allLengths.end());
		}

		DeflateHuffman literalTree, distanceTree;
		if( !literalTree.Build(literalLengths) || !distanceTree.Build(distanceLengths) ) return false;
		while( true )
		{
			int symbol = 0;
			if( !literalTree.Decode(reader, symbol) ) return false;
			if( symbol < 256 ) output.push_back((BYTE)symbol);
			else if( symbol == 256 ) break;
			else if( symbol >= 257 && symbol <= 285 )
			{
				int lengthIndex = symbol - 257;
				uint32_t extra = 0;
				if( !reader.Read(lengthExtra[lengthIndex], extra) ) return false;
				int length = lengthBase[lengthIndex] + (int)extra;
				int distanceSymbol = 0;
				if( !distanceTree.Decode(reader, distanceSymbol) || distanceSymbol < 0 || distanceSymbol >= 30 ) return false;
				if( !reader.Read(distanceExtra[distanceSymbol], extra) ) return false;
				int distance = distanceBase[distanceSymbol] + (int)extra;
				if( distance <= 0 || (size_t)distance > output.size() ) return false;
				for( int i = 0; i < length; ++i ) output.push_back(output[output.size() - distance]);
			}
			else return false;
			if( output.size() > expectedSize ) return false;
		}
	}
	return output.size() == expectedSize;
}

bool ExtractZipEntry( const std::wstring& path, long index, HLOCAL* outputHandle )
{
	if( !outputHandle || index < 0 ) return false;
	static std::mutex cacheMutex;
	using ZipIndex = std::vector<ZipEntryInfo>;
	static std::map<std::wstring, std::shared_ptr<const ZipIndex>> cache;
	std::shared_ptr<const ZipIndex> entries;
	{
		std::lock_guard<std::mutex> lock(cacheMutex);
		auto found = cache.find(path);
		if( found != cache.end() ) entries = found->second;
	}
	if( !entries )
	{
		auto built = std::make_shared<ZipIndex>();
		if( !BuildZipIndex(path, *built) ) return false;
		entries = built;
		std::lock_guard<std::mutex> lock(cacheMutex);
		auto inserted = cache.emplace(path, entries);
		if( !inserted.second ) entries = inserted.first->second;
		else LeeyesInternal::LongRun::AddZipIndexCache();
	}
	if( (size_t)index >= entries->size() ) return false;
	const ZipEntryInfo& entry = (*entries)[(size_t)index];
	if( entry.uncompressedSize > (256u * 1024u * 1024u) ) return false;

	HANDLE file = Utility::CreateFileWLong(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
		nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
	if( file == INVALID_HANDLE_VALUE ) return false;
	uint64_t dataOffset = entry.dataOffset;
	if( dataOffset == 0 )
	{
		BYTE localHeader[30] = {};
		if( !ReadArchiveRange(file, entry.localHeaderOffset, localHeader, sizeof(localHeader))
			|| ZipU32(localHeader) != 0x04034B50u ) { ::CloseHandle(file); return false; }
		dataOffset = (uint64_t)entry.localHeaderOffset + 30ull
			+ ZipU16(localHeader + 26) + ZipU16(localHeader + 28);
	}
	std::vector<BYTE> compressed(entry.compressedSize);
	bool ok = ReadArchiveRange(file, dataOffset, compressed.data(), compressed.size());
	::CloseHandle(file);
	if( !ok ) return false;

	std::vector<BYTE> output;
	if( entry.method == 0 ) output = compressed;
	else if( entry.method == 8 )
	{
		if( !InflateDeflate(compressed, entry.uncompressedSize, output) ) return false;
	}
	else return false;
	if( output.size() != entry.uncompressedSize ) return false;
	HLOCAL memory = (HLOCAL)::LocalAlloc(LMEM_FIXED, output.empty() ? 1 : output.size());
	if( !memory ) return false;
	if( !output.empty() ) memcpy(memory, output.data(), output.size());
	*outputHandle = memory;
	return true;
}

enum ImagePluginFunction
{
	ImagePluginIsSupported,
	ImagePluginGetPictureInfo,
	ImagePluginGetPicture
};

struct ImagePluginCallContext
{
	ImagePluginFunction function;
	FARPROC original;
	char moduleName[MAX_PATH];
};

#if UNICODEHACK_PLUGIN_DEBUG
void LogPluginPath( const char* api, LPCSTR input, const char* alias,
	int firstResult, int secondResult, const char* module = nullptr )
{
	static std::atomic<int> count = 0;
	if( count.fetch_add(1) >= 100000 ) return;
	FILE* lf = nullptr;
	if( Utility::OpenDebugLog(&lf) )
	{
		char redactedInput[1024] = {};
		char redactedAlias[1024] = {};
		char redactedModule[1024] = {};
		const char* inputText = input ? input : "<null>";
		const char* aliasText = alias ? alias : "";
		const char* moduleText = module ? module : "";
		if( StartupDiagnosticRedactPathsEnabled() )
		{
			StartupDiagnosticRedactPathText(input, redactedInput, _countof(redactedInput));
			StartupDiagnosticRedactPathText(alias, redactedAlias, _countof(redactedAlias));
			StartupDiagnosticRedactPathText(module, redactedModule, _countof(redactedModule));
			inputText = redactedInput;
			aliasText = redactedAlias;
			moduleText = redactedModule;
		}
		fprintf(lf, "plugin %s module=[%s] input=[%s] alias=[%s] first=%d second=%d\n",
			api, moduleText, inputText, aliasText,
			firstResult, secondResult);
		fclose(lf);
	}
}

void LogFailureResourceState( FILE* log )
{
	if( !log ) return;
	PROCESS_MEMORY_COUNTERS_EX memory = {};
	memory.cb = sizeof(memory);
	if( ::GetProcessMemoryInfo(::GetCurrentProcess(),
		reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memory), sizeof(memory)) )
	{
			fprintf(log, "memory private=%llu working=%llu peak_working=%llu pagefile=%llu\n",
				(unsigned long long)memory.PrivateUsage,
				(unsigned long long)memory.WorkingSetSize,
				(unsigned long long)memory.PeakWorkingSetSize,
				(unsigned long long)memory.PagefileUsage);
	}
	SIZE_T largestFree = 0;
	ULONG_PTR address = 0;
	for( ;; )
	{
		MEMORY_BASIC_INFORMATION information = {};
		SIZE_T queried = ::VirtualQuery(reinterpret_cast<LPCVOID>(address),
			&information, sizeof(information));
		if( queried == 0 ) break;
		if( information.State == MEM_FREE && information.RegionSize > largestFree )
			largestFree = information.RegionSize;
		ULONG_PTR next = reinterpret_cast<ULONG_PTR>(information.BaseAddress)
			+ information.RegionSize;
		if( next <= address ) break;
		address = next;
	}
	DWORD handleCount = 0;
	::GetProcessHandleCount(::GetCurrentProcess(), &handleCount);
	fprintf(log, "resources largest_free=%llu gdi=%lu user=%lu handles=%lu\n",
		(unsigned long long)largestFree,
		(unsigned long)::GetGuiResources(::GetCurrentProcess(), GR_GDIOBJECTS),
		(unsigned long)::GetGuiResources(::GetCurrentProcess(), GR_USEROBJECTS),
		(unsigned long)handleCount);
}

void LogFailureEventText( const char* api, const char* module, const char* input,
	int firstResult, int finalResult, DWORD lastError )
{
	if( !Utility::gFailureLogEnabled || finalResult == SPI_ALL_RIGHT ) return;
	static std::atomic<unsigned long> failureCount(0);
	if( failureCount.fetch_add(1, std::memory_order_relaxed) >= 4096 ) return;
	FILE* log = nullptr;
	if( !Utility::OpenFailureLog(&log) ) return;
	char inputText[1024] = {};
	if( input )
	{
		__try
		{
			if( StartupDiagnosticRedactPathsEnabled() )
				StartupDiagnosticRedactPathText(input, inputText, _countof(inputText));
			else
				strncpy_s(inputText, _countof(inputText), input, _countof(inputText) - 1);
		}
		__except( EXCEPTION_EXECUTE_HANDLER )
		{
			strcpy_s(inputText, "<invalid>");
		}
	}
	char moduleText[1024] = {};
	if( module )
	{
		if( StartupDiagnosticRedactPathsEnabled() )
			StartupDiagnosticRedactPathText(module, moduleText, _countof(moduleText));
		else
			strncpy_s(moduleText, _countof(moduleText), module, _countof(moduleText) - 1);
	}
	fprintf(log, "failure t_ms=%llu tid=%lu api=%s module=[%s] first=%d final=%d last_error=%lu input=[%s]\n",
		(unsigned long long)::GetTickCount64(), (unsigned long)::GetCurrentThreadId(),
		api ? api : "?", moduleText, firstResult, finalResult,
		(unsigned long)lastError, input ? inputText : "<null>");
	LogFailureResourceState(log);
	// Phase 0 diagnostics (no-op unless AllocProbe=1, and Debug only).  Bounded:
	// only the first failures carry the histogram so a failing run cannot turn
	// the failure log itself into a workload.
	static std::atomic<unsigned long> probeSummaryCount(0);
	if( probeSummaryCount.fetch_add(1, std::memory_order_relaxed) < 32 )
	{
		LeeyesInternal::AllocProbeAppendFailureSummary(log);
	}
	void* stack[12] = {};
	USHORT stackCount = ::CaptureStackBackTrace(1, _countof(stack), stack, nullptr);
	fprintf(log, "stack");
	for( USHORT index = 0; index < stackCount; ++index )
		fprintf(log, " %p", stack[index]);
	fprintf(log, "\n");
	fclose(log);
}

void LogFailureEvent( const char* api, const char* module, LPCSTR input,
	int firstResult, int finalResult )
{
	LogFailureEventText(api, module, input, firstResult, finalResult, ::GetLastError());
}

void LogFailureEventW( const char* api, const char* module, LPCWSTR input,
	int firstResult, int finalResult )
{
	DWORD lastError = ::GetLastError();
	std::string utf8;
	std::wstring masked;
	const wchar_t* source = input;
	if( input && StartupInventory::RedactPaths() )
	{
		StartupInventory::MaskWideSegments(std::wstring(input), masked);
		source = masked.c_str();
	}
	if( source && source[0] )
	{
		int length = ::WideCharToMultiByte(CP_UTF8, 0, source, -1, nullptr, 0, nullptr, nullptr);
		if( length > 1 )
		{
			utf8.resize(static_cast<size_t>(length));
			::WideCharToMultiByte(CP_UTF8, 0, source, -1, &utf8[0], length, nullptr, nullptr);
			utf8.resize(static_cast<size_t>(length - 1));
		}
	}
	LogFailureEventText(api, module, utf8.empty() ? nullptr : utf8.c_str(),
		firstResult, finalResult, lastError);
}

struct ImagePluginPathStat
{
	std::string module;
	std::string api;
	std::string path;
	unsigned long long calls = 0;
	unsigned long long success = 0;
	unsigned long long failure = 0;
	int lastResult = 0;
	unsigned int lastFlag = 0;
	bool flagRecorded = false;
};

std::mutex gImagePluginDiagnosticsMutex;
std::map<std::string, ImagePluginPathStat> gImagePluginPathStats;
std::atomic<unsigned long long> gImagePictureCalls(0);
std::atomic<unsigned long long> gImagePictureSuccess(0);
std::atomic<unsigned long long> gImagePictureFailure(0);
std::atomic<unsigned long long> gImagePictureInfoCalls(0);
std::atomic<unsigned long long> gImagePictureInfoSuccess(0);
std::atomic<unsigned long long> gImagePictureInfoFailure(0);
std::atomic<unsigned long long> gImageIsSupportedCalls(0);
std::atomic<unsigned long long> gImageIsSupportedSuccess(0);
std::atomic<unsigned long long> gImageIsSupportedFailure(0);
bool gImagePluginSummaryEnabled = false;
std::atomic<bool> gImagePluginDiagnosticsStop(false);
HANDLE gImagePluginDiagnosticsThread = nullptr;
DWORD gImagePluginDiagnosticsThreadId = 0;
HMODULE gImagePluginDiagnosticsModulePin = nullptr;
std::mutex gImagePluginDiagnosticsLifecycleMutex;
bool gImagePluginDiagnosticsShutdownRequested = false;

std::string ImagePluginDiagnosticPath()
{
	char modulePath[MAX_PATH * 2] = {};
	if( !gInjectedModule || !::GetModuleFileNameA(gInjectedModule, modulePath, _countof(modulePath)) )
		return std::string("_image_plugin_debug.txt");
	char* dot = strrchr(modulePath, '.');
	if( !dot ) return std::string("_image_plugin_debug.txt");
	strcpy_s(dot, _countof(modulePath) - static_cast<size_t>(dot - modulePath),
		"_image_plugin_debug.txt");
	return std::string(modulePath);
}

unsigned long ImagePluginPathHash( const std::string& path )
{
	unsigned long hash = 2166136261u;
	for( unsigned char value : path )
	{
		hash ^= value;
		hash *= 16777619u;
	}
	return hash;
}

void StartImagePluginDiagnostics();

void RecordImagePluginCall( ImagePluginCallContext* context, const char* api,
	LPCSTR input, unsigned int flag, int result )
{
	if( !context || !api ) return;
	StartImagePluginDiagnostics();
	const bool summaryEnabled = gImagePluginSummaryEnabled;
	if( Utility::gDebugLogEnabled || summaryEnabled )
	{
		{
			const bool pathCall = (flag & 0x07) == 0 && input != nullptr;
			std::string path = pathCall ? std::string(input) : std::string("<buffer>");
			if( path.size() > 4095 ) path.resize(4095);
			std::string module = context->moduleName;
			std::string key = module + "\n" + api + "\n" + path;
			std::lock_guard<std::mutex> lock(gImagePluginDiagnosticsMutex);
			// DebugLog 無効時のために上限を設ける（buffer 呼び出しは1件に集約される）。
			if( gImagePluginPathStats.size() >= 2000
				&& gImagePluginPathStats.find( key ) == gImagePluginPathStats.end() )
			{
				// 記録しない（上限超過）
			}
			else {
			auto& item = gImagePluginPathStats[key];
			if( item.calls == 0 )
			{
				item.module = module;
				item.api = api;
				item.path = path;
			}
			++item.calls;
			item.lastResult = result;
			if( !item.flagRecorded && ( flag || input != nullptr ) )
			{
				item.lastFlag = flag;
				item.flagRecorded = true;
			}
			if( result == SPI_ALL_RIGHT ) ++item.success;
			else ++item.failure;
			}
		}
		const bool success = result == SPI_ALL_RIGHT;
		if( strcmp(api, "GetPicture") == 0 )
		{
			++gImagePictureCalls;
			if( success ) ++gImagePictureSuccess;
			else ++gImagePictureFailure;
		}
		else if( strcmp(api, "GetPictureInfo") != 0 )
		{
			// IsSupported など（件数のみ）
			++gImageIsSupportedCalls;
			if( success ) ++gImageIsSupportedSuccess;
			else ++gImageIsSupportedFailure;
		}
		else
		{
			++gImagePictureInfoCalls;
			if( success ) ++gImagePictureInfoSuccess;
			else ++gImagePictureInfoFailure;
		}
	}
	if( result != SPI_ALL_RIGHT ) LogFailureEvent(api, context->moduleName, input, result, result);
}

void WriteImagePluginDiagnostics()
{
	if( !Utility::gDebugLogEnabled && !gImagePluginSummaryEnabled ) return;
	FILE* log = nullptr;
	const std::string path = ImagePluginDiagnosticPath();
	if( fopen_s(&log, path.c_str(), "w") != 0 || !log ) return;
	fprintf(log, "image_diag version=1\n");
	fprintf(log, "picture calls=%llu success=%llu failure=%llu\n",
		gImagePictureCalls.load(), gImagePictureSuccess.load(), gImagePictureFailure.load());
	fprintf(log, "picture_info calls=%llu success=%llu failure=%llu\n",
		gImagePictureInfoCalls.load(), gImagePictureInfoSuccess.load(), gImagePictureInfoFailure.load());
	fprintf(log, "is_supported calls=%llu success=%llu failure=%llu\n",
		gImageIsSupportedCalls.load(), gImageIsSupportedSuccess.load(), gImageIsSupportedFailure.load());
	// PluginSummary=1 だけでも「どの API が・どの Flag で・何回成功/失敗したか」を
	// 残す（パスそのものは buffer 呼び出しでは <buffer> になるため小さい）。
	if( Utility::gDebugLogEnabled || gImagePluginSummaryEnabled )
	{
		std::lock_guard<std::mutex> lock(gImagePluginDiagnosticsMutex);
		const bool redactPaths = StartupDiagnosticRedactPathsEnabled() != 0;
		for( const auto& pair : gImagePluginPathStats )
		{
			const auto& item = pair.second;
			char redactedPath[1024] = {};
			char redactedModule[1024] = {};
			const char* pathText = item.path.c_str();
			const char* moduleText = item.module.c_str();
			if( redactPaths )
			{
				StartupDiagnosticRedactPathText(item.path.c_str(), redactedPath,
					_countof(redactedPath));
				StartupDiagnosticRedactPathText(item.module.c_str(), redactedModule,
					_countof(redactedModule));
				pathText = redactedPath;
				moduleText = redactedModule;
			}
			fprintf(log, "path module=[%s] api=[%s] hash=%08lX calls=%llu success=%llu failure=%llu last=%d flag=0x%X input=[%s]\n",
				moduleText, item.api.c_str(),
				redactPaths ? 0ul : ImagePluginPathHash(item.path),
				item.calls, item.success, item.failure, item.lastResult, item.lastFlag,
				pathText);
		}
	}
	fclose(log);
}

DWORD WINAPI ImagePluginDiagnosticsThreadProc( LPVOID )
{
	while( !gImagePluginDiagnosticsStop.load(std::memory_order_acquire) )
	{
		::Sleep(1000);
		if( !gImagePluginDiagnosticsStop.load(std::memory_order_acquire) )
			WriteImagePluginDiagnostics();
	}
	WriteImagePluginDiagnostics();
	return 0;
}

void StartImagePluginDiagnostics()
{
	if( !Utility::gDebugLogEnabled && !gImagePluginSummaryEnabled ) return;
	std::lock_guard<std::mutex> lock(gImagePluginDiagnosticsLifecycleMutex);
	if( gImagePluginDiagnosticsShutdownRequested || gImagePluginDiagnosticsThread ) return;
	HMODULE modulePin = nullptr;
	if( !::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
		reinterpret_cast<LPCWSTR>(&ImagePluginDiagnosticsThreadProc), &modulePin) ) return;
	gImagePluginDiagnosticsStop.store(false, std::memory_order_release);
	DWORD threadId = 0;
	HANDLE thread = ::CreateThread(nullptr, 0,
		&ImagePluginDiagnosticsThreadProc, nullptr, 0, &threadId);
	if( !thread ) { ::FreeLibrary(modulePin); return; }
	gImagePluginDiagnosticsModulePin = modulePin;
	gImagePluginDiagnosticsThreadId = threadId;
	gImagePluginDiagnosticsThread = thread;
}

void StopImagePluginDiagnostics()
{
	gImagePluginDiagnosticsStop.store(true, std::memory_order_release);
}

bool StopImagePluginDiagnosticsAndJoin()
{
	HANDLE thread = nullptr;
	{
		std::lock_guard<std::mutex> lock(gImagePluginDiagnosticsLifecycleMutex);
		gImagePluginDiagnosticsShutdownRequested = true;
		gImagePluginDiagnosticsStop.store(true, std::memory_order_release);
		thread = gImagePluginDiagnosticsThread;
		if( thread && ::GetCurrentThreadId() == gImagePluginDiagnosticsThreadId ) return false;
	}
	if( thread && ::WaitForSingleObject(thread, INFINITE) != WAIT_OBJECT_0 ) return false;
	HMODULE modulePin = nullptr;
	{
		std::lock_guard<std::mutex> lock(gImagePluginDiagnosticsLifecycleMutex);
		if( gImagePluginDiagnosticsThread == thread )
		{
			if( gImagePluginDiagnosticsThread ) ::CloseHandle(gImagePluginDiagnosticsThread);
			gImagePluginDiagnosticsThread = nullptr;
			gImagePluginDiagnosticsThreadId = 0;
			modulePin = gImagePluginDiagnosticsModulePin;
			gImagePluginDiagnosticsModulePin = nullptr;
		}
	}
	if( modulePin ) ::FreeLibrary(modulePin);
	return true;
}

#endif

// ---------------------------------------------------------------------------
// UTF-8 entry names inside archives (issue #12 follow-up).
//
// arc.spi hands entry names back exactly as the archive stores them.  For zip
// entries written with the UTF-8 flag, Leeyes then decodes those UTF-8 bytes as
// CP932 and the list shows mojibake.  Rewriting the FILEINFO names to CP932
// fixes the display, and extraction is unaffected because Leeyes passes the
// entry *index* (not the name) to GetFile/GetFileData.
//
// Only entries whose central directory really has the UTF-8 flag are touched,
// and only when the plugin returned those bytes verbatim, so plugins that
// already convert names are left alone.  Enabled by default; set
// [InternalHook] ArchiveUtf8Names=0 to turn it off.
bool ReadArchiveUtf8NameSetting()
{
	static volatile LONG cached = -1;
	LONG value = ::InterlockedCompareExchange( &cached, 0, 0 );
	if( value >= 0 ) return value != 0;
	int setting = 0;
	if( gInjectedModule )
	{
		char path[MAX_PATH * 2] = {};
		if( ::GetModuleFileNameA( gInjectedModule, path, _countof( path ) ) )
		{
			char* dot = strrchr( path, '.' );
			if( dot )
			{
				strcpy_s( dot, _countof( path ) - static_cast<size_t>( dot - path ), ".ini" );
				setting = ::GetPrivateProfileIntA( "InternalHook", "ArchiveUtf8Names", 1, path );
			}
		}
	}
	::InterlockedExchange( &cached, setting != 0 ? 1 : 0 );
	return setting != 0;
}

// UTF-8 -> CP932 with the same stand-ins as the file-name substitution, so a
// character CP932 cannot represent becomes the look-alike instead of '?'.
bool Utf8NameToCp932( const std::string& utf8Name, std::string& out )
{
	if( utf8Name.empty() ) return false;
	const int wideLength = ::MultiByteToWideChar( CP_UTF8, MB_ERR_INVALID_CHARS,
		utf8Name.data(), static_cast<int>( utf8Name.size() ), nullptr, 0 );
	if( wideLength <= 0 ) return false;   // not valid UTF-8: leave it alone
	std::wstring wide( static_cast<size_t>( wideLength ), L'\0' );
	if( ::MultiByteToWideChar( CP_UTF8, 0, utf8Name.data(), static_cast<int>( utf8Name.size() ),
		&wide[0], wideLength ) <= 0 ) return false;

	std::wstring stand_in( wide );
	for( size_t i = 0; i < stand_in.size(); ++i )
	{
		for( const Utility::AnsiSubstitution& entry : Utility::kAnsiSubstitutions )
			if( stand_in[i] == entry.from ) { stand_in[i] = entry.to; break; }
	}

	const int ansiLength = ::WideCharToMultiByte( 932, 0, stand_in.data(),
		static_cast<int>( stand_in.size() ), nullptr, 0, nullptr, nullptr );
	if( ansiLength <= 0 ) return false;
	std::string converted( static_cast<size_t>( ansiLength ), '\0' );
	if( ::WideCharToMultiByte( 932, 0, stand_in.data(), static_cast<int>( stand_in.size() ),
		&converted[0], ansiLength, nullptr, nullptr ) <= 0 ) return false;
	out.swap( converted );
	return true;
}

#if UNICODEHACK_PLUGIN_DEBUG
void LogArchiveRewrite( const char* format, ... )
{
	FILE* lf = nullptr;
	if( !Utility::OpenDebugLog( &lf ) ) return;
	char line[512] = {};
	va_list args;
	va_start( args, format );
	_vsnprintf_s( line, _countof( line ), _TRUNCATE, format, args );
	va_end( args );
	fprintf( lf, "%s\n", line );
	fclose( lf );
}
#define ARCHIVE_REWRITE_LOG(...) LogArchiveRewrite( __VA_ARGS__ )
#else
#define ARCHIVE_REWRITE_LOG(...) ((void)0)
#endif

// The plugin's FILEINFO layout differs between builds (and LocalSize reports the
// allocation, not the used size), so the fields are located by searching for the
// exact name bytes the archive stores, followed by the NUL terminator.
// The plugin's FILEINFO buffer is an array of records, but the record size and the
// position of the name field differ between plugins (and LocalSize reports the
// allocation, not the used size).  The grid is detected once from the buffer shape
// plus the names we are looking for; the rewrite itself then only touches
// record boundaries, never arbitrary byte positions.
struct ArchiveFileInfoLayout
{
	size_t stride = 0;
	size_t nameOffset = 0;
	size_t records = 0;
};

// Reads the NUL terminated name candidate at `position`; false when there is no
// plausible name field there.
bool ReadArchiveNameAt( const BYTE* list, SIZE_T total, size_t position, size_t limit,
	const char*& name, size_t& length )
{
	name = nullptr;
	length = 0;
	if( position >= total ) return false;
	const size_t available = std::min<size_t>( std::min<size_t>( limit, total - position ), 200 );
	if( available < 2 ) return false;
	const char* text = reinterpret_cast<const char*>( list + position );
	const size_t found = strnlen_s( text, available );
	if( found == 0 || found >= available ) return false;
	for( size_t i = 0; i < found; ++i )
	{
		const unsigned char ch = static_cast<unsigned char>( text[i] );
		if( ch < 0x20 || ch == 0x7F ) return false;
	}
	name = text;
	length = found;
	return true;
}

bool DetectArchiveFileInfoLayout( const BYTE* list, SIZE_T total, size_t entryCount,
	const std::set<std::string>& names, ArchiveFileInfoLayout& layout )
{
	if( !list || total == 0 || entryCount == 0 || names.empty() ) return false;
	const size_t candidateCounts[] = { entryCount, entryCount + 1, entryCount + 2 };
	size_t bestMatches = 0;
	size_t bestStride = 0;
	size_t bestOffset = 0;
	size_t bestRecords = 0;
	for( size_t count : candidateCounts )
	{
		if( count == 0 || total % count != 0 ) continue;
		const size_t stride = total / count;
		if( stride < 32 || stride > 1024 ) continue;
		// Sample records spread over the whole array, so entries whose names only
		// appear later in the archive are considered as well.
		const size_t step = count > 32 ? count / 32 : 1;
		std::vector<size_t> sample;
		for( size_t index = 0; index < count; index += step ) sample.push_back( index );
		if( sample.empty() ) continue;
		for( size_t offset = 0; offset + 1 < stride; ++offset )
		{
			const size_t limit = std::min<size_t>( stride - offset, 200 );
			size_t matches = 0;
			for( size_t index : sample )
			{
				const char* name = nullptr;
				size_t length = 0;
				if( !ReadArchiveNameAt( list, total, index * stride + offset, limit, name, length ) ) continue;
				if( names.count( std::string( name, length ) ) ) ++matches;
			}
			if( matches == 0 ) continue;
			// More matched entry names wins; a smaller stride wins a tie so that a
			// grid is not split into fewer, larger records.
			if( matches > bestMatches || ( matches == bestMatches && stride < bestStride ) )
			{
				bestMatches = matches;
				bestStride = stride;
				bestOffset = offset;
				bestRecords = count;
			}
		}
	}
	if( bestMatches == 0 || bestStride == 0 ) return false;
	layout.stride = bestStride;
	layout.nameOffset = bestOffset;
	layout.records = bestRecords;
	return true;
}

void RewriteUtf8ArchiveEntryNames( LPCSTR ansiPath, HLOCAL info )
{
	if( !ReadArchiveUtf8NameSetting() )
	{
		ARCHIVE_REWRITE_LOG( "archive_rewrite_skip reason=setting" );
		return;
	}
	if( !info || !ansiPath )
	{
		ARCHIVE_REWRITE_LOG( "archive_rewrite_skip reason=args" );
		return;
	}
	BYTE* list = static_cast<BYTE*>( ::LocalLock( info ) );
	const SIZE_T total = list ? ::LocalSize( info ) : 0;
	if( !list || total < 32 ) { if( list ) ::LocalUnlock( info ); return; }

	const std::wstring archivePath = Utility::GetWidePath( std::string( ansiPath ) );
	if( archivePath.empty() )
	{
		ARCHIVE_REWRITE_LOG( "archive_rewrite_skip reason=zip total=%llu wide=0",
			static_cast<unsigned long long>( total ) );
		::LocalUnlock( info );
		return;
	}
	// Only the UTF-8-flagged entries matter and GetArchiveInfo is called several
	// times per archive, so the scan is cached by path, size and write time.
	static std::mutex cacheMutex;
	struct CachedNames
	{
		uint64_t size;
		uint64_t writeTime;
		size_t totalEntries;               // all entries, not only the UTF-8 ones
		std::vector<ZipEntryInfo> entries; // entries that need a name repair
		std::set<std::string> allNames;    // every stored entry name, for layout detection
	};
	static std::map<std::wstring, CachedNames> cache;
	const size_t kCacheLimit = 64;
	WIN32_FILE_ATTRIBUTE_DATA fileInfo = {};
	std::vector<ZipEntryInfo> entries;
	std::set<std::string> allNames;
	size_t totalEntries = 0;
	{
		const bool haveInfo = ::GetFileAttributesExW( archivePath.c_str(),
			GetFileExInfoStandard, &fileInfo ) != FALSE;
		const uint64_t size = haveInfo
			? ( (uint64_t)fileInfo.nFileSizeHigh << 32 ) | fileInfo.nFileSizeLow : 0;
		const uint64_t writeTime = haveInfo
			? ( (uint64_t)fileInfo.ftLastWriteTime.dwHighDateTime << 32 )
				| fileInfo.ftLastWriteTime.dwLowDateTime : 0;
		std::lock_guard<std::mutex> lock( cacheMutex );
		auto found = cache.find( archivePath );
		if( found != cache.end() && found->second.size == size && found->second.writeTime == writeTime )
		{
			entries = found->second.entries;
			allNames = found->second.allNames;
			totalEntries = found->second.totalEntries;
		}
		else
		{
			std::vector<ZipEntryInfo> index;
			if( BuildZipIndex( archivePath, index ) )
			{
				totalEntries = index.size();
				for( const ZipEntryInfo& entry : index )
				{
					if( entry.rawName.empty() ) continue;
					allNames.insert( entry.rawName );
					if( entry.generalPurposeFlags & 0x0800 )
						entries.push_back( entry );
				}
			}
			if( cache.size() >= kCacheLimit && !cache.empty() ) cache.erase( cache.begin() );
			CachedNames value;
			value.size = size;
			value.writeTime = writeTime;
			value.totalEntries = totalEntries;
			value.entries = entries;
			value.allNames = allNames;
			cache[archivePath] = value;
		}
	}
	if( entries.empty() )
	{
		ARCHIVE_REWRITE_LOG( "archive_rewrite_skip reason=no_utf8_names total=%llu",
			static_cast<unsigned long long>( total ) );
		::LocalUnlock( info );
		return;
	}

	// Pre-convert the names once; the same set is used to recognise the name field.
	std::map<std::string, std::string> replacements;
	for( const ZipEntryInfo& entry : entries )
	{
		std::string converted;
		if( !Utf8NameToCp932( entry.rawName, converted ) ) continue;
		if( converted.empty() || converted == entry.rawName ) continue;
		replacements.emplace( entry.rawName, converted );
	}
	ArchiveFileInfoLayout layout;
	int rewritten = 0;
	if( !replacements.empty() && totalEntries != 0
		&& DetectArchiveFileInfoLayout( list, total, totalEntries, allNames, layout )
		&& layout.nameOffset + 1 < layout.stride )
	{
		const size_t limit = std::min<size_t>( layout.stride - layout.nameOffset, 200 );
		for( size_t index = 0; index < layout.records; ++index )
		{
			const size_t position = index * layout.stride + layout.nameOffset;
			const char* name = nullptr;
			size_t length = 0;
			if( !ReadArchiveNameAt( list, total, position, limit, name, length ) ) continue;
			auto found = replacements.find( std::string( name, length ) );
			if( found == replacements.end() ) continue;
			const size_t available = std::min<size_t>( limit, total - position );
			if( found->second.size() >= available ) continue;
			memset( list + position, 0, available );
			memcpy( list + position, found->second.data(), found->second.size() );
			ARCHIVE_REWRITE_LOG( "archive_name_rewrite input=[%s] index=%llu before=[%s] after=[%s]",
				ansiPath, static_cast<unsigned long long>( index ),
				found->first.c_str(), found->second.c_str() );
			++rewritten;
		}
	}
	ARCHIVE_REWRITE_LOG( "archive_rewrite_scan total=%llu stride=%llu name_offset=%llu records=%llu zip_entries=%llu rewritten=%d",
		static_cast<unsigned long long>( total ),
		static_cast<unsigned long long>( layout.stride ),
		static_cast<unsigned long long>( layout.nameOffset ),
		static_cast<unsigned long long>( layout.records ),
		static_cast<unsigned long long>( totalEntries ), rewritten );
#if UNICODEHACK_STARTUP_DIAGNOSTICS
	if( rewritten > 0 )
	{
		char detail[256] = {};
		sprintf_s(detail, "stride=%llu offset=%llu records=%llu zip_entries=%llu rewritten=%d",
			static_cast<unsigned long long>( layout.stride ),
			static_cast<unsigned long long>( layout.nameOffset ),
			static_cast<unsigned long long>( layout.records ),
			static_cast<unsigned long long>( totalEntries ), rewritten );
		StartupDiagnosticLog( "archive_layout", detail );
	}
#endif
	::LocalUnlock( info );
}

// Susie の fileInfo 配列は method[0] == '\0' のレコードで終端する。
// 先頭バイトが 0 なら項目なし。確保や lock に失敗した場合も項目なしとして扱う。
bool HasArchiveEntries( HLOCAL info )
{
	if( !info ) return false;
	if( ::LocalSize( info ) < 1 ) return false;
	const BYTE* data = static_cast<const BYTE*>( ::LocalLock( info ) );
	if( !data ) return false;
	const bool hasEntries = data[0] != 0;
	::LocalUnlock( info );
	return hasEntries;
}

// Leeyes が書庫一覧として読む ANSI 側の 428 バイト形式と、Unicode API が返す
// 828 バイト形式。名前は path と filename の2つで、W 側は UTF-16。
#pragma pack(push, 1)
struct SusieFileInfoACompat
{
	char method[8];
	DWORD position, compsize, filesize, timestamp;
	char path[200];
	char filename[200];
	DWORD crc;
};
struct SusieFileInfoWCompat
{
	char method[8];
	DWORD position, compsize, filesize, timestamp;
	wchar_t path[200];
	wchar_t filename[200];
	DWORD crc;
};
#pragma pack(pop)
static_assert(sizeof(SusieFileInfoACompat) == 428, "Susie fileInfoA size mismatch");
static_assert(sizeof(SusieFileInfoWCompat) == 828, "Susie fileInfoW size mismatch");

typedef int (__stdcall *GetArchiveInfoWCompatPtr)(LPWSTR, long, unsigned int, HLOCAL*);
typedef int (__stdcall *GetFileWCompatPtr)(LPWSTR, long, LPWSTR, unsigned int, SPI_PROGRESS, long);

std::mutex gWideArchiveListMutex;
std::set<std::wstring> gWideArchiveLists;

// 変換中に集めておき、一覧を採用したときだけ対応表へ登録する。
struct PendingDisplayName
{
	std::string ansi;
	std::wstring wide;
	bool bestFit = false;
};

bool ConvertSusieWideField( const wchar_t* source, char* destination, size_t capacity,
	std::vector<PendingDisplayName>& pending )
{
	if( !source || !destination || capacity == 0 ) return false;
	size_t length = 0;
	while( length < 200 && source[length] != L'\0' ) ++length;
	const std::wstring wide( source, length );

	std::string ansi;
	bool usedDefault = false;
	bool bestFit = false;
	const auto convert = [&]( const std::wstring& text ) -> bool
	{
		BOOL defaultValueUsed = FALSE;
		const int bytes = ::WideCharToMultiByte( 932, 0, text.c_str(), -1, nullptr, 0, "?", &defaultValueUsed );
		if( bytes <= 0 || static_cast<size_t>( bytes ) > capacity ) return false;
		std::vector<char> converted( static_cast<size_t>( bytes ), '\0' );
		defaultValueUsed = FALSE;
		if( ::WideCharToMultiByte( 932, 0, text.c_str(), -1, converted.data(), bytes, "?", &defaultValueUsed ) != bytes )
			return false;
		ansi.assign( converted.data(), static_cast<size_t>( bytes - 1 ) );
		usedDefault = defaultValueUsed != FALSE;
		bestFit = !usedDefault && Utility::IsBestFitConversion( text, ansi );
		return true;
	};

	bool truncated = false;
	if( !convert( wide ) )
	{
		// CP932 で 200 バイトに収まらない名前は、文字境界で切って表示用に縮める。
		// position は変えないので、抽出の対応は崩れない。
		std::wstring shortened = wide;
		bool fitted = false;
		while( !shortened.empty() && !fitted )
		{
			shortened.pop_back();
			fitted = convert( shortened );
		}
		if( !fitted ) return false;
		truncated = true;
	}
	memcpy( destination, ansi.c_str(), ansi.size() + 1 );
	// 変換で情報が落ちる名前（既定文字・最良一致・切り詰め）は、描画側で元の綴りに
	// 戻せるよう控えておく。対応表へは一覧を採用したときだけ登録する。
	if( !wide.empty() && ( usedDefault || bestFit || truncated ) )
	{
		PendingDisplayName item;
		item.ansi = ansi;
		item.wide = wide;
		item.bestFit = bestFit;
		pending.push_back( item );
	}
	return true;
}

bool ConvertSusieWideArchiveInfo( HLOCAL wideHandle, HLOCAL* ansiHandle,
	std::vector<PendingDisplayName>& pending )
{
	if( !wideHandle || !ansiHandle ) return false;
	*ansiHandle = nullptr;
	const SIZE_T bytes = ::LocalSize( wideHandle );
	if( bytes < sizeof( SusieFileInfoWCompat ) )
		return false;
	const BYTE* locked = static_cast<const BYTE*>( ::LocalLock( wideHandle ) );
	if( !locked ) return false;
	// LocalAlloc のブロックは要求より大きいことがあるため、サイズの倍数では判定せず、
	// 終端レコード（method[0] == 0）までを一覧として扱う。
	const size_t records = bytes / sizeof( SusieFileInfoWCompat );
	const SusieFileInfoWCompat* wideInfo = reinterpret_cast<const SusieFileInfoWCompat*>( locked );
	size_t count = 0;
	while( count < records && wideInfo[count].method[0] != '\0' ) ++count;
	if( count == records || count > ( SIZE_MAX / sizeof( SusieFileInfoACompat ) ) - 1 )
	{
		::LocalUnlock( wideHandle );
		return false;
	}
	const SIZE_T outputBytes = ( count + 1 ) * sizeof( SusieFileInfoACompat );
	HLOCAL output = ::LocalAlloc( LMEM_FIXED | LMEM_ZEROINIT, outputBytes );
	if( !output )
	{
		::LocalUnlock( wideHandle );
		return false;
	}
	SusieFileInfoACompat* ansiInfo = reinterpret_cast<SusieFileInfoACompat*>( output );
	bool ok = true;
	for( size_t index = 0; index < count; ++index )
	{
		const SusieFileInfoWCompat& from = wideInfo[index];
		SusieFileInfoACompat& to = ansiInfo[index];
		memcpy( to.method, from.method, sizeof( to.method ) );
		to.position = from.position;
		to.compsize = from.compsize;
		to.filesize = from.filesize;
		to.timestamp = from.timestamp;
		to.crc = from.crc;
		if( !ConvertSusieWideField( from.path, to.path, sizeof( to.path ), pending )
			|| !ConvertSusieWideField( from.filename, to.filename, sizeof( to.filename ), pending ) )
		{
			ok = false;
			break;
		}
	}
	::LocalUnlock( wideHandle );
	if( !ok )
	{
		::LocalFree( output );
		return false;
	}
	*ansiHandle = output;
	return true;
}

bool WasWideArchiveListUsed( const std::wstring& path )
{
	std::lock_guard<std::mutex> lock( gWideArchiveListMutex );
	return gWideArchiveLists.find( path ) != gWideArchiveLists.end();
}

void RememberWideArchiveListUsed( const std::wstring& path )
{
	std::lock_guard<std::mutex> lock( gWideArchiveListMutex );
	gWideArchiveLists.insert( path );
}

int __stdcall GetArchiveInfoHook(LPSTR Buf, long Len, unsigned int Flag, HLOCAL *Inf)
{
	auto ret = originalGetArchiveInfo( Buf , Len, Flag, Inf );
	auto originalResult = ret;
	std::string retryPath;
	// 成功しても一覧が空のことがあるため、戻り値だけでなく中身も見る。
	const bool emptyListing = ret == SPI_ALL_RIGHT && Inf && !HasArchiveEntries( *Inf );
	if( Inf && !(Flag & 0x07) && Buf && NeedsArchivePathAlias(Buf)
		&& ( ret != SPI_ALL_RIGHT || emptyListing ) )
	{
		retryPath = GetArchiveRetryPath( Buf );
		if( !retryPath.empty() )
		{
			HLOCAL retryInfo = nullptr;
			const int retryResult = originalGetArchiveInfo( const_cast<LPSTR>(retryPath.c_str()),
				Len, Flag, &retryInfo );
			// 失敗していた場合は従来どおり再試行の結果を採る。空の一覧だった場合は、
			// 項目が取れたときだけ差し替える。
			const bool adopt = retryResult == SPI_ALL_RIGHT
				&& ( HasArchiveEntries( retryInfo ) || ret != SPI_ALL_RIGHT );
			if( adopt )
			{
				if( *Inf && *Inf != retryInfo ) ::LocalFree( *Inf );
				*Inf = retryInfo;
				ret = retryResult;
			}
			else
			{
				if( retryInfo && retryInfo != *Inf ) ::LocalFree( retryInfo );
				// 初回が失敗していた場合は、再試行で分かったエラーを返す。
				if( ret != SPI_ALL_RIGHT ) ret = retryResult;
			}
		}
	}
	// The name repair is a behaviour of every build, so it must not live in the
	// diagnostic block below.
	if( ret == SPI_ALL_RIGHT && Inf && *Inf )
		RewriteUtf8ArchiveEntryNames( Buf, *Inf );
#if UNICODEHACK_PLUGIN_DEBUG
	LogPluginPath( "GetArchiveInfo", Buf, retryPath.c_str(), originalResult, ret, "archive" );
	if( ret != SPI_ALL_RIGHT )
		LogFailureEvent( "GetArchiveInfo", "archive", Buf, originalResult, ret );
#endif
	return ret;
}

int __stdcall GetFileHook(LPSTR Src, long Len, LPSTR Dst, unsigned int Flag, SPI_PROGRESS PrgressCallback, long Data)
{
	auto ret =originalGetFile( Src, Len, Dst, Flag, PrgressCallback, Data );
	auto originalResult = ret;
	std::string retryPath;
	if( !(Flag & 0x07) && Src && NeedsArchivePathAlias(Src) && ret != SPI_ALL_RIGHT )
	{
		retryPath = GetArchiveRetryPath( Src );
		if( !retryPath.empty() )
			ret = originalGetFile(const_cast<LPSTR>(retryPath.c_str()), Len, Dst, Flag, PrgressCallback, Data );
	}
#if UNICODEHACK_PLUGIN_DEBUG
	LogPluginPath( "GetFile", Src, retryPath.c_str(), originalResult, ret, "archive" );
	if( ret != SPI_ALL_RIGHT )
		LogFailureEvent( "GetFile", "archive", Src, originalResult, ret );
#endif
	return ret;
}

// Archive plugins are not limited to the configured ax7z.spi. In particular,
// ZIP files are handled by arc.spi in the stock Leeyes installation. Wrap the
// Susie entry points returned by GetProcAddress per module, just like image
// plugins below, so each plugin keeps its own original function pointer.
enum ArchivePluginFunction
{
	ArchivePluginIsSupported,
	ArchivePluginGetArchiveInfo,
	ArchivePluginGetFileInfo,
	ArchivePluginGetFile
};

struct ArchivePluginCallContext
{
	ArchivePluginFunction function;
	FARPROC original;
	HMODULE module;
	char moduleName[MAX_PATH];
};

int __stdcall ArchiveIsSupportedDispatchImpl(ArchivePluginCallContext* context, LPSTR Filename, DWORD Dw)
{
	auto original = reinterpret_cast<IsSupportedAM00FPtr>(context->original);
	int ret = original(Filename, Dw);
	const char* moduleLeaf = strrchr(context->moduleName, '\\');
	moduleLeaf = moduleLeaf ? moduleLeaf + 1 : context->moduleName;
	// axpdf.spi は PDF 専用のプラグイン。PDF 以外を「対応」と返した場合は、他の書庫
	// プラグインに譲る（ax7z が扱う .7z を axpdf が横取りして一覧が空になる例があった）。
	if( ret && Filename && Dw < 0x10000 && _stricmp(moduleLeaf, "axpdf.spi") == 0 )
	{
		const char* dot = strrchr(Filename, '.');
		if( !dot || _stricmp(dot + 1, "pdf") != 0 )
		{
			ret = 0;
		#if UNICODEHACK_PLUGIN_DEBUG
			LogPluginPath("IsSupportedDelegated", Filename, "axpdf_not_pdf", 1, 0, context->moduleName);
		#endif
		}
	}
#if UNICODEHACK_PLUGIN_DEBUG
	if( _stricmp(moduleLeaf, "arc.spi") == 0 )
	{
		char detail[96] = {};
		sprintf_s(detail, "filename_ptr=%p dw=%lu", Filename, (unsigned long)Dw);
		LogPluginPath("IsSupported", (Dw < 0x10000) ? Filename : nullptr,
			detail, ret, ret, context->moduleName);
	}
#endif
	return ret;
}

int __stdcall ArchiveFileInfoDispatchImpl(ArchivePluginCallContext* context, LPSTR Buf,
	long Len, LPSTR Filename, unsigned int Flag, LPVOID Inf)
{
	auto original = reinterpret_cast<GetFileInfoAM00FPtr>(context->original);
#if UNICODEHACK_STARTUP_DIAGNOSTICS
	LogArchiveCall("GetFileInfo", "enter", context->moduleName, Len, Flag, -1, Filename);
#endif
	auto ret = original( Buf, Len, Filename, Flag, Inf );
#if UNICODEHACK_STARTUP_DIAGNOSTICS
	LogArchiveCall("GetFileInfo", "leave", context->moduleName, Len, Flag, ret, Filename);
#endif
	auto originalResult = ret;
	std::string retryPath;
	if( !(Flag & 0x07) && Buf && NeedsArchivePathAlias(Buf) && ret != SPI_ALL_RIGHT )
	{
		retryPath = GetArchiveRetryPath( Buf );
		if( !retryPath.empty() )
		{
		#if UNICODEHACK_STARTUP_DIAGNOSTICS
			LogArchiveCall("GetFileInfo", "enter", context->moduleName, Len, Flag, -1, Filename);
		#endif
			ret = original( const_cast<LPSTR>(retryPath.c_str()), Len, Filename, Flag, Inf );
		#if UNICODEHACK_STARTUP_DIAGNOSTICS
			LogArchiveCall("GetFileInfo", "leave", context->moduleName, Len, Flag, ret, Filename);
		#endif
		}
	}
#if UNICODEHACK_PLUGIN_DEBUG
	char nameInfo[MAX_PATH * 2] = {};
	// Filename は呼び出し側のバッファ。NUL 終端が無い場合に %s で走査しないよう長さを切る。
	if( Filename )
	{
		const size_t nameLength = strnlen_s(Filename, MAX_PATH);
		sprintf_s(nameInfo, "filename_len=%u filename=[%.*s]",
			static_cast<unsigned>(nameLength), static_cast<int>(nameLength), Filename);
	}
	else
		strcpy_s(nameInfo, "filename=<null>");
	LogPluginPath( "GetFileInfo", Buf, retryPath.empty() ? nameInfo : retryPath.c_str(), originalResult, ret, context->moduleName );
	if( ret != SPI_ALL_RIGHT )
		LogFailureEvent( "GetFileInfo", context->moduleName, Buf, originalResult, ret );
#endif
	return ret;
}

int __stdcall ArchiveInfoDispatchImpl(ArchivePluginCallContext* context, LPSTR Buf,
	long Len, unsigned int Flag, HLOCAL *Inf)
{
	auto original = reinterpret_cast<GetArchiveInfoAM00FPtr>(context->original);
#if UNICODEHACK_STARTUP_DIAGNOSTICS
	LogArchiveCall("GetArchiveInfo", "enter", context->moduleName, Len, Flag, -1);
#endif
	int originalResult = original( Buf, Len, Flag, Inf );
#if UNICODEHACK_STARTUP_DIAGNOSTICS
	LogArchiveCall("GetArchiveInfo", "leave", context->moduleName, Len, Flag, originalResult);
#endif
	int ret = originalResult;
	std::string retryPath;
	bool needsAlias = !(Flag & 0x07) && Buf && NeedsArchivePathAlias(Buf);
	// 成功しても一覧が空のことがあるため、戻り値だけでなく中身も見る。
	const bool emptyListing = ret == SPI_ALL_RIGHT && Inf && !HasArchiveEntries( *Inf );
	if( Inf && needsAlias && ( ret != SPI_ALL_RIGHT || emptyListing ) )
	{
		retryPath = GetArchiveRetryPath( Buf );
		if( !retryPath.empty() )
		{
			HLOCAL retryInfo = nullptr;
		#if UNICODEHACK_STARTUP_DIAGNOSTICS
			LogArchiveCall("GetArchiveInfo", "enter", context->moduleName, Len, Flag, -1);
		#endif
			const int retryResult = original( const_cast<LPSTR>(retryPath.c_str()),
				Len, Flag, &retryInfo );
		#if UNICODEHACK_STARTUP_DIAGNOSTICS
			LogArchiveCall("GetArchiveInfo", "leave", context->moduleName, Len, Flag, retryResult);
		#endif
			// 失敗していた場合は従来どおり再試行の結果を採る。空の一覧だった場合は、
			// 項目が取れたときだけ差し替える。
			const bool adopt = retryResult == SPI_ALL_RIGHT
				&& ( HasArchiveEntries( retryInfo ) || ret != SPI_ALL_RIGHT );
			if( adopt )
			{
				if( *Inf && *Inf != retryInfo ) ::LocalFree( *Inf );
				*Inf = retryInfo;
				ret = retryResult;
			}
			else
			{
				if( retryInfo && retryInfo != *Inf ) ::LocalFree( retryInfo );
				// 初回が失敗していた場合は、再試行で分かったエラーを返す。
				if( ret != SPI_ALL_RIGHT ) ret = retryResult;
			}
		}
	}
	// ax7z.spi は Unicode API も公開している。ANSI の2経路で一覧が得られなかったときだけ
	// GetArchiveInfoW で取り直し、Leeyes が読む fileInfo 形式へ変換して返す。
	if( Inf && !(Flag & 0x07) && ( ret != SPI_ALL_RIGHT || !HasArchiveEntries( *Inf ) ) )
	{
		const char* moduleLeaf = strrchr( context->moduleName, '\\' );
		moduleLeaf = moduleLeaf ? moduleLeaf + 1 : context->moduleName;
		if( _stricmp( moduleLeaf, "ax7z.spi" ) == 0 )
		{
			auto getArchiveInfoW = reinterpret_cast<GetArchiveInfoWCompatPtr>(
				context->module ? ::GetProcAddress( context->module, "GetArchiveInfoW" ) : nullptr );
			const std::wstring wideArchive = getArchiveInfoW ? GetArchiveWidePath( Buf ) : std::wstring();
			if( getArchiveInfoW && !wideArchive.empty() )
			{
				HLOCAL wideInfo = nullptr;
				const int wideResult = getArchiveInfoW( const_cast<LPWSTR>( wideArchive.c_str() ),
					Len, Flag, &wideInfo );
				const SIZE_T wideBytes = wideInfo ? ::LocalSize( wideInfo ) : 0;
				HLOCAL convertedInfo = nullptr;
				std::vector<PendingDisplayName> pendingNames;
				const bool converted = wideResult == SPI_ALL_RIGHT
					&& ConvertSusieWideArchiveInfo( wideInfo, &convertedInfo, pendingNames )
					&& HasArchiveEntries( convertedInfo );
				if( converted )
				{
					// 破棄する一覧の対応を登録しないよう、採用が決まってから反映する。
					for( const PendingDisplayName& item : pendingNames )
						Utility::RememberLossyDisplayName( item.ansi, item.wide, item.bestFit );
					if( *Inf && *Inf != convertedInfo ) ::LocalFree( *Inf );
					*Inf = convertedInfo;
					ret = SPI_ALL_RIGHT;
					RememberWideArchiveListUsed( wideArchive );
				}
				else if( convertedInfo )
					::LocalFree( convertedInfo );
				if( wideInfo ) ::LocalFree( wideInfo );
			#if UNICODEHACK_PLUGIN_DEBUG
				char detail[MAX_PATH * 2 + 96] = {};
				_snprintf_s( detail, _countof( detail ), _TRUNCATE,
					"path=[%ls] wide_size=%lu entries=%d flags=%u len=%ld",
					wideArchive.c_str(), static_cast<unsigned long>( wideBytes ),
					converted ? 1 : 0, Flag, Len );
				LogPluginPath( "GetArchiveInfoW", Buf, detail, wideResult,
					converted ? SPI_ALL_RIGHT : ret, context->moduleName );
			#endif
			}
		}
	}
	if( ret == SPI_ALL_RIGHT && Inf && *Inf )
		RewriteUtf8ArchiveEntryNames( Buf, *Inf );
#if UNICODEHACK_PLUGIN_DEBUG
	LogPluginPath( "GetArchiveInfo", Buf, retryPath.c_str(), originalResult, ret, context->moduleName );
	if( ret != SPI_ALL_RIGHT )
		LogFailureEvent( "GetArchiveInfo", context->moduleName, Buf, originalResult, ret );
#endif
	return ret;
}

int __stdcall ArchiveGetFileDispatchImpl(ArchivePluginCallContext* context, LPSTR Src,
	long Len, LPSTR Dst, unsigned int Flag, SPI_PROGRESS PrgressCallback, long Data)
{
	auto original = reinterpret_cast<GetFileAM00FPtr>(context->original);
#if UNICODEHACK_STARTUP_DIAGNOSTICS
	LogArchiveCall("GetFile", "enter", context->moduleName, Len, Flag, -1);
#endif
#if UNICODEHACK_PLUGIN_DEBUG
	char callInfo[160] = {};
	sprintf_s(callInfo, "dst=%p len=%ld flag=%u data=%ld", Dst, Len, Flag, Data);
	LogPluginPath( "GetFileArgs", Src, callInfo, 0, 0, context->moduleName );
#endif
	int originalResult = SPI_OTHER_ERROR;
	int ret = SPI_OTHER_ERROR;
	std::string retryPath;
	bool needsAlias = !(Flag & 0x07) && Src && NeedsArchivePathAlias(Src);
	const char* moduleFileName = strrchr(context->moduleName, '\\');
	if( moduleFileName ) ++moduleFileName;
	else moduleFileName = context->moduleName;
	if( needsAlias && _stricmp(moduleFileName, "arc.spi") == 0 && Dst && (Flag & 0x100) )
	{
		std::wstring wideArchive = GetArchiveWidePath(Src);
		HLOCAL extracted = nullptr;
		bool extractedOk = ExtractZipEntry(wideArchive, Len, &extracted);
		if( !extractedOk && Len > 0 ) extractedOk = ExtractZipEntry(wideArchive, Len - 1, &extracted);
		if( extractedOk )
		{
			*reinterpret_cast<HLOCAL*>(Dst) = extracted;
#if UNICODEHACK_PLUGIN_DEBUG
			char extractInfo[160] = {};
			BYTE* extractData = reinterpret_cast<BYTE*>(::LocalLock(extracted));
			SIZE_T extractSize = ::LocalSize(extracted);
			if( extractData )
				sprintf_s(extractInfo, "native-deflate size=%llu head=%02X%02X%02X%02X%02X%02X%02X%02X",
					(unsigned long long)extractSize, extractData[0], extractData[1], extractData[2], extractData[3],
					extractData[4], extractData[5], extractData[6], extractData[7]);
			else strcpy_s(extractInfo, "native-deflate lock-failed");
			if( extractData ) ::LocalUnlock(extracted);
			LogPluginPath( "GetFileZipFallback", Src, extractInfo, SPI_ALL_RIGHT, SPI_ALL_RIGHT, context->moduleName );
#endif
#if UNICODEHACK_STARTUP_DIAGNOSTICS
			// この早期 return は関数末尾の leave を迂回するため、ここで対を残す。
			LogArchiveCall("GetFile", "leave", context->moduleName, Len, Flag, SPI_ALL_RIGHT);
#endif
			return SPI_ALL_RIGHT;
		}
	}
	if( needsAlias )
	{
		retryPath = GetArchiveRetryPath( Src );
		if( !retryPath.empty() )
		{
		#if UNICODEHACK_STARTUP_DIAGNOSTICS
			LogArchiveCall("GetFile", "enter", context->moduleName, Len, Flag, -1);
		#endif
			ret = original( const_cast<LPSTR>(retryPath.c_str()), Len, Dst, Flag, PrgressCallback, Data );
		#if UNICODEHACK_STARTUP_DIAGNOSTICS
			LogArchiveCall("GetFile", "leave", context->moduleName, Len, Flag, ret);
		#endif
		}
	}
	// GetArchiveInfoW で一覧を取った書庫は、同じ位置指定で GetFileW を試す。
	// ただし ANSI 経路（別名リトライを含む）が既に成功している場合は試さない。
	// ここで失敗すると、成功した抽出結果を捨てて元パスで呼び直すことになるため。
	if( ret != SPI_ALL_RIGHT && _stricmp( moduleFileName, "ax7z.spi" ) == 0 )
	{
		const std::wstring wideArchive = GetArchiveWidePath( Src );
		if( !wideArchive.empty() && WasWideArchiveListUsed( wideArchive ) )
		{
			auto getFileW = reinterpret_cast<GetFileWCompatPtr>(
				context->module ? ::GetProcAddress( context->module, "GetFileW" ) : nullptr );
			if( getFileW )
			{
				std::wstring wideDestination;
				LPWSTR destination = nullptr;
				bool tryWide = true;
				if( Dst && (Flag & 0x100) )
					destination = reinterpret_cast<LPWSTR>( Dst );
				else if( Dst )
				{
					wideDestination = Utility::GetWidePath( Dst );
					if( !wideDestination.empty() ) destination = const_cast<LPWSTR>( wideDestination.c_str() );
					// 出力先をワイド化できないときは、nullptr を渡さず ANSI 経路へ回す。
					else tryWide = false;
				}
				if( !tryWide ) ret = SPI_OTHER_ERROR;
				else ret = getFileW( const_cast<LPWSTR>( wideArchive.c_str() ), Len,
					destination, Flag, PrgressCallback, Data );
			#if UNICODEHACK_PLUGIN_DEBUG
				char detail[MAX_PATH * 2 + 64] = {};
				_snprintf_s( detail, _countof( detail ), _TRUNCATE,
					"path=[%ls] len=%ld flag=%u dst=%p",
					wideArchive.c_str(), Len, Flag, destination );
				LogPluginPath( "GetFileW", Src, detail, SPI_ALL_RIGHT, ret, context->moduleName );
			#endif
				if( ret == SPI_ALL_RIGHT )
				{
				#if UNICODEHACK_STARTUP_DIAGNOSTICS
					LogArchiveCall("GetFile", "leave", context->moduleName, Len, Flag, ret);
				#endif
					return ret;
				}
			}
		}
	}
	if( !needsAlias || ret != SPI_ALL_RIGHT )
	{
		// 別名経路では、この呼び出しも元のパスでの再試行になるため対で残す。
		const bool extraCall = needsAlias;
	#if UNICODEHACK_STARTUP_DIAGNOSTICS
		if( extraCall ) LogArchiveCall("GetFile", "enter", context->moduleName, Len, Flag, -1);
	#endif
		originalResult = original( Src, Len, Dst, Flag, PrgressCallback, Data );
		ret = originalResult;
	#if UNICODEHACK_STARTUP_DIAGNOSTICS
		if( extraCall ) LogArchiveCall("GetFile", "leave", context->moduleName, Len, Flag, ret);
	#endif
	}
#if UNICODEHACK_PLUGIN_DEBUG
	LogPluginPath( "GetFile", Src, Dst ? Dst : retryPath.c_str(), originalResult, ret, context->moduleName );
	if( ret != SPI_ALL_RIGHT )
		LogFailureEvent( "GetFile", context->moduleName, Src, originalResult, ret );
	if( Dst && (Flag & 0x100) && ret == SPI_ALL_RIGHT )
	{
		HLOCAL dataHandle = *reinterpret_cast<HLOCAL*>(Dst);
		SIZE_T dataSize = dataHandle ? ::LocalSize(dataHandle) : 0;
		SIZE_T globalSize = dataHandle ? ::GlobalSize(dataHandle) : 0;
		BYTE* data = dataHandle ? reinterpret_cast<BYTE*>(::LocalLock(dataHandle)) : nullptr;
		if( !data && dataHandle ) data = dataHandle == nullptr ? nullptr : reinterpret_cast<BYTE*>(::GlobalLock(dataHandle));
		char dataInfo[160] = {};
		if( data )
			sprintf_s(dataInfo, "handle=%p lsize=%llu gsize=%llu head=%02X%02X%02X%02X", dataHandle,
				(unsigned long long)dataSize, (unsigned long long)globalSize, data[0], data[1], data[2], data[3]);
		else
			sprintf_s(dataInfo, "handle=%p lsize=%llu gsize=%llu data=null", dataHandle,
				(unsigned long long)dataSize, (unsigned long long)globalSize);
		LogPluginPath( "GetFileData", Src, dataInfo, originalResult, ret, context->moduleName );
		if( dataHandle ) ::LocalUnlock(dataHandle);
		if( dataHandle ) ::GlobalUnlock(dataHandle);
	}
#endif
#if UNICODEHACK_STARTUP_DIAGNOSTICS
	LogArchiveCall("GetFile", "leave", context->moduleName, Len, Flag, ret);
#endif
	return ret;
}

__declspec(naked) int __stdcall ArchiveIsSupportedDispatch()
{
	__asm
	{
		mov edx, esp
		push dword ptr [edx+8]
		push dword ptr [edx+4]
		push eax
		call ArchiveIsSupportedDispatchImpl
		ret 8
	}
}

__declspec(naked) int __stdcall ArchiveInfoDispatch()
{
	__asm
	{
		mov edx, esp
		push dword ptr [edx+16]
		push dword ptr [edx+12]
		push dword ptr [edx+8]
		push dword ptr [edx+4]
		push eax
		call ArchiveInfoDispatchImpl
		ret 16
	}
}

__declspec(naked) int __stdcall ArchiveFileInfoDispatch()
{
	__asm
	{
		mov edx, esp
		push dword ptr [edx+20]
		push dword ptr [edx+16]
		push dword ptr [edx+12]
		push dword ptr [edx+8]
		push dword ptr [edx+4]
		push eax
		call ArchiveFileInfoDispatchImpl
		ret 20
	}
}

__declspec(naked) int __stdcall ArchiveGetFileDispatch()
{
	__asm
	{
		mov edx, esp
		push dword ptr [edx+24]
		push dword ptr [edx+20]
		push dword ptr [edx+16]
		push dword ptr [edx+12]
		push dword ptr [edx+8]
		push dword ptr [edx+4]
		push eax
		call ArchiveGetFileDispatchImpl
		ret 24
	}
}

void* CreateArchivePluginThunk(ArchivePluginCallContext* context, void* dispatch)
{
	BYTE* code = reinterpret_cast<BYTE*>(::VirtualAlloc(nullptr, 10, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
	if( !code ) { LeeyesInternal::LongRun::AddThunkAllocFail(); return nullptr; }
	code[0] = 0xB8;
	*reinterpret_cast<DWORD*>(code + 1) = static_cast<DWORD>(reinterpret_cast<uintptr_t>(context));
	code[5] = 0xE9;
	intptr_t relative = reinterpret_cast<BYTE*>(dispatch) - (code + 10);
	if( relative < INT32_MIN || relative > INT32_MAX )
	{
		::VirtualFree(code, 0, MEM_RELEASE);
		LeeyesInternal::LongRun::AddThunkAllocFail();
		return nullptr;
	}
	*reinterpret_cast<LONG*>(code + 6) = static_cast<LONG>(relative);
	::FlushInstructionCache(::GetCurrentProcess(), code, 10);
	return code;
}

FARPROC WrapArchivePluginFunction(HMODULE hModule, const char* procName, FARPROC original, const char* moduleName)
{
	void* dispatch = nullptr;
	ArchivePluginFunction function;
	if( strcmp(procName, "IsSupported") == 0 )
	{
		dispatch = reinterpret_cast<void*>(&ArchiveIsSupportedDispatch);
		function = ArchivePluginIsSupported;
	}
	else if( strcmp(procName, "GetArchiveInfo") == 0 )
	{
		dispatch = reinterpret_cast<void*>(&ArchiveInfoDispatch);
		function = ArchivePluginGetArchiveInfo;
	}
	else if( strcmp(procName, "GetFileInfo") == 0 )
	{
		dispatch = reinterpret_cast<void*>(&ArchiveFileInfoDispatch);
		function = ArchivePluginGetFileInfo;
	}
	else if( strcmp(procName, "GetFile") == 0 )
	{
		dispatch = reinterpret_cast<void*>(&ArchiveGetFileDispatch);
		function = ArchivePluginGetFile;
	}
	else return original;

	auto* context = new ArchivePluginCallContext();
	context->function = function;
	context->original = original;
	context->module = hModule;
	strncpy_s(context->moduleName, sizeof(context->moduleName), moduleName ? moduleName : "", _TRUNCATE);
	void* thunk = CreateArchivePluginThunk(context, dispatch);
	if( thunk ) LeeyesInternal::LongRun::AddWrapArchive();
	return thunk ? reinterpret_cast<FARPROC>(thunk) : original;
}

// Non-BMP images (jpg, png, ...) are decoded by whichever Susie *image* plugin (.spi) is
// registered for that format, via a separate plugin interface (GetPictureInfo/GetPicture)
// from the archive one above (GetArchiveInfo/GetFile). Without hooking these too, a Unicode
// path that fails ANSI access falls straight through to the plugin and the image just
// fails to load, even though the folder/archive access above already works correctly.
typedef int (__stdcall *GetPictureInfoAM00FPtr)(LPSTR buf, long len, unsigned int flag, LPVOID lpInfo);
typedef int (__stdcall *GetPictureAM00FPtr)(LPSTR buf, long len, unsigned int flag, HANDLE *pHBInfo, HANDLE *pHBm, SPI_PROGRESS lpPrgressCallback, long lData);

int __stdcall IsSupportedDispatchImpl(ImagePluginCallContext* context, LPSTR Filename, DWORD Dw)
{
	auto original = reinterpret_cast<IsSupportedAM00FPtr>(context->original);
	auto ret = original( Filename, Dw );
#if UNICODEHACK_PLUGIN_DEBUG
	// issue #12 の切り分け: 一覧のサムネイル対象になるかは IsSupported で決まる。
	RecordImagePluginCall(context, "IsSupported", Filename, Dw & 0xFFFFu, ret);
#endif
#if UNICODEHACK_PATH_DEBUG
	{
		FILE* lf = nullptr;
		if( Utility::OpenDebugLog(&lf) )
		{
			fprintf(lf, "IsSupported module=[%s] Filename=[%s] Dw=%lu ret=%d\n",
				context->moduleName, (Dw < 0x10000 && Filename) ? Filename : "<buffer-or-null>",
				(unsigned long)Dw, ret);
			fclose(lf);
		}
	}
#endif
	// Per the Susie SPI convention, Dw is either a small flag/handle value or -
	// when large enough to plausibly be one - a pointer to a header buffer the
	// caller already read itself; only the filename+flag case needs a path retry.
	if( !ret && Dw < 0x10000 && Utility::NeedsAnsiPathAlias(Filename) )
	{
		auto retryPath = Utility::GetShortPath( Filename );
		if( !retryPath.empty() )
			ret = original( const_cast<LPSTR>(retryPath.c_str()), Dw );
	}
	return ret;
}

int __stdcall GetPictureInfoDispatchImpl(ImagePluginCallContext* context, LPSTR Buf, long Len, unsigned int Flag, LPVOID Inf)
{
	auto original = reinterpret_cast<GetPictureInfoAM00FPtr>(context->original);
	bool pathCall = !(Flag & 0x07) && Buf;
	bool needsAlias = pathCall && Utility::NeedsAnsiPathAlias(Buf);
	// The normal case is already an ANSI-safe path. Avoid constructing any
	// temporary strings or doing fallback bookkeeping for every JPG/PNG item.
	if( !needsAlias )
	{
		const int ret = original( Buf, Len, Flag, Inf );
#if UNICODEHACK_PLUGIN_DEBUG
		RecordImagePluginCall(context, "GetPictureInfo", Buf, Flag, ret);
#endif
		return ret;
	}

	std::string retryPath;
	int originalResult = SPI_OTHER_ERROR;
	int ret = SPI_OTHER_ERROR;
	if( needsAlias )
	{
		retryPath = Utility::GetShortPath( Buf );
		if( !retryPath.empty() )
		{
			ret = original( const_cast<LPSTR>(retryPath.c_str()), Len, Flag, Inf );
		}
	}
	if( ret != SPI_ALL_RIGHT )
	{
		originalResult = original( Buf, Len, Flag, Inf );
		if( originalResult == SPI_ALL_RIGHT ) ret = originalResult;
	}
#if UNICODEHACK_PLUGIN_DEBUG
	RecordImagePluginCall(context, "GetPictureInfo", Buf, Flag, ret);
#endif
	return ret;
}

// ---------------------------------------------------------------------------
// Video thumbnails.
//
// Leeyes asks the image plugins for a picture of a video file, but the plugin
// that knows how to read videos (axffmpeg.spi) only exports GetArchiveInfo /
// GetFile / GetFileInfo: it has no GetPicture, so no video ever gets a
// thumbnail.  When every image plugin fails on a video path, decode the first
// frame with the ffmpeg build that ships next to Leeyes and hand it back in the
// Susie GetPicture format.  Enabled by default; [InternalHook] VideoThumbnail=0
// turns it off.
bool ReadVideoThumbnailSetting()
{
	static volatile LONG cached = -1;
	LONG value = ::InterlockedCompareExchange( &cached, 0, 0 );
	if( value >= 0 ) return value != 0;
	int setting = 0;
	if( gInjectedModule )
	{
		char path[MAX_PATH * 2] = {};
		if( ::GetModuleFileNameA( gInjectedModule, path, _countof( path ) ) )
		{
			char* dot = strrchr( path, '.' );
			if( dot )
			{
				strcpy_s( dot, _countof( path ) - static_cast<size_t>( dot - path ), ".ini" );
				setting = ::GetPrivateProfileIntA( "InternalHook", "VideoThumbnail", 1, path );
			}
		}
	}
	::InterlockedExchange( &cached, setting != 0 ? 1 : 0 );
	return setting != 0;
}

bool IsVideoExtension( const char* path )
{
	if( !path ) return false;
	const char* dot = strrchr( path, '.' );
	if( !dot || !dot[1] ) return false;
	static const char* const kVideoExtensions[] =
	{
		"webm", "mp4", "m4v", "mkv", "avi", "mov", "wmv", "flv", "mpg", "mpeg",
		"ogv", "ogm", "3gp", "3g2", "f4v", "mts", "m2ts", "ts", "asf", "rm", "rmvb",
	};
	for( const char* extension : kVideoExtensions )
		if( _stricmp( dot + 1, extension ) == 0 ) return true;
	return false;
}

// ffmpeg.exe next to the injected module, else the path configured for
// axffmpeg.spi (the runtime keeps both next to Leeyes.exe).
std::wstring FindFfmpegExecutable()
{
	wchar_t modulePath[MAX_PATH * 2] = {};
	if( gInjectedModule && ::GetModuleFileNameW( gInjectedModule, modulePath, _countof( modulePath ) ) )
	{
		wchar_t* slash = wcsrchr( modulePath, L'\\' );
		if( slash )
		{
			*slash = L'\0';
			std::wstring candidate = std::wstring( modulePath ) + L"\\ffmpeg.exe";
			if( ::GetFileAttributesW( candidate.c_str() ) != INVALID_FILE_ATTRIBUTES ) return candidate;
			wchar_t iniPath[MAX_PATH * 2] = {};
			wcscpy_s( iniPath, modulePath );
			wcscat_s( iniPath, L"\\axffmpeg.spi.ini" );
			wchar_t configured[MAX_PATH * 2] = {};
			::GetPrivateProfileStringW( L"axffmpeg", L"ffmpeg", L"", configured,
				_countof( configured ), iniPath );
			if( configured[0] && ::GetFileAttributesW( configured ) != INVALID_FILE_ATTRIBUTES )
				return configured;
		}
	}
	return std::wstring();
}

// Decodes the first frame into the Susie GetPicture representation: a local
// handle with a BITMAPINFOHEADER and a local handle with bottom-up 24-bit bits.
struct VideoFrameResult
{
	bool ok = false;
	std::vector<BYTE> info;   // BITMAPINFOHEADER
	std::vector<BYTE> bits;
};

// Deletes the temporary BMP on every exit path, including early returns.
struct VideoTempFile
{
	std::wstring path;
	~VideoTempFile() { if( !path.empty() ) ::DeleteFileW( path.c_str() ); }
};

bool ExtractVideoFrameData( const std::wstring& videoPath, VideoFrameResult& result )
{
	result = VideoFrameResult();
	if( videoPath.empty() ) return false;
	const std::wstring ffmpeg = FindFfmpegExecutable();
	if( ffmpeg.empty() ) return false;

	wchar_t tempDirectory[MAX_PATH * 2] = {};
	if( !::GetTempPathW( _countof( tempDirectory ), tempDirectory ) ) return false;
	static volatile LONG counter = 0;
	VideoTempFile temp;
	{
		wchar_t name[MAX_PATH * 2] = {};
		swprintf_s( name, L"%sleeyes_video_%lu_%ld.bmp", tempDirectory,
			static_cast<unsigned long>( ::GetCurrentProcessId() ),
			static_cast<long>( ::InterlockedIncrement( &counter ) ) );
		temp.path = name;
	}

	std::wstring command = L"\"" + ffmpeg + L"\" -v error -y -ss 0 -i \"" + videoPath
		+ L"\" -frames:v 1 -an -vf \"scale='min(320,iw)':-2\" -f image2 -vcodec bmp \""
		+ temp.path + L"\"";
	std::vector<wchar_t> commandLine( command.begin(), command.end() );
	commandLine.push_back( L'\0' );

	STARTUPINFOW startup = {};
	startup.cb = sizeof( startup );
	startup.dwFlags = STARTF_USESHOWWINDOW;
	startup.wShowWindow = SW_HIDE;
	PROCESS_INFORMATION process = {};
	if( !::CreateProcessW( nullptr, commandLine.data(), nullptr, nullptr, FALSE,
		CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process ) ) return false;
	const DWORD wait = ::WaitForSingleObject( process.hProcess, 15000 );
	if( wait != WAIT_OBJECT_0 ) ::TerminateProcess( process.hProcess, 1 );
	::CloseHandle( process.hThread );
	::CloseHandle( process.hProcess );

	HANDLE file = ::CreateFileW( temp.path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
		OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr );
	if( file == INVALID_HANDLE_VALUE ) return false;
	LARGE_INTEGER size = {};
	BITMAPFILEHEADER fileHeader = {};
	BITMAPINFOHEADER infoHeader = {};
	DWORD read = 0;
	const bool headerOk = ::GetFileSizeEx( file, &size ) && size.QuadPart > 0
		&& size.QuadPart < 64 * 1024 * 1024
		&& ::ReadFile( file, &fileHeader, sizeof( fileHeader ), &read, nullptr )
		&& read == sizeof( fileHeader ) && fileHeader.bfType == 0x4D42
		&& ::ReadFile( file, &infoHeader, sizeof( infoHeader ), &read, nullptr )
		&& read == sizeof( infoHeader );
	if( !headerOk )
	{
		::CloseHandle( file );
		return false;
	}
	// Only plain 24-bit bottom-up bitmaps are handed back; anything else would make
	// Leeyes read the pixels with the wrong stride or orientation.
	const bool formatOk = infoHeader.biSize == sizeof( BITMAPINFOHEADER )
		&& infoHeader.biPlanes == 1
		&& infoHeader.biBitCount == 24
		&& infoHeader.biCompression == BI_RGB
		&& infoHeader.biWidth > 0 && infoHeader.biWidth <= 4096
		&& infoHeader.biHeight > 0 && infoHeader.biHeight <= 4096;
	if( !formatOk )
	{
		::CloseHandle( file );
		return false;
	}
	const size_t stride = ( static_cast<size_t>( infoHeader.biWidth ) * 3u + 3u ) & ~static_cast<size_t>( 3 );
	const size_t imageBytes = stride * static_cast<size_t>( infoHeader.biHeight );
	const bool sizeOk = imageBytes > 0 && imageBytes <= 16u * 1024u * 1024u
		&& static_cast<uint64_t>( fileHeader.bfOffBits ) + imageBytes <= static_cast<uint64_t>( size.QuadPart );
	bool ok = false;
	if( sizeOk )
	{
		std::vector<BYTE> bits( imageBytes );
		if( ::SetFilePointer( file, static_cast<LONG>( fileHeader.bfOffBits ), nullptr, FILE_BEGIN )
			!= INVALID_SET_FILE_POINTER
			&& ::ReadFile( file, bits.data(), static_cast<DWORD>( bits.size() ), &read, nullptr )
			&& read == bits.size() )
		{
			infoHeader.biSizeImage = static_cast<DWORD>( imageBytes );
			result.info.assign( reinterpret_cast<const BYTE*>( &infoHeader ),
				reinterpret_cast<const BYTE*>( &infoHeader ) + sizeof( infoHeader ) );
			result.bits.swap( bits );
			ok = true;
		}
	}
	::CloseHandle( file );
	result.ok = ok;
	return ok;
}

// Copy the cached frame into the handles Susie expects.
bool HandOffVideoFrame( const std::vector<BYTE>& info, const std::vector<BYTE>& bits,
	HANDLE* bitmapInfo, HANDLE* bitmapBits )
{
	if( !bitmapInfo || !bitmapBits || info.size() != sizeof( BITMAPINFOHEADER ) || bits.empty() ) return false;
	HLOCAL infoHandle = ::LocalAlloc( LPTR, info.size() );
	HLOCAL bitsHandle = ::LocalAlloc( LPTR, bits.size() );
	if( !infoHandle || !bitsHandle )
	{
		if( infoHandle ) ::LocalFree( infoHandle );
		if( bitsHandle ) ::LocalFree( bitsHandle );
		return false;
	}
	void* infoTarget = ::LocalLock( infoHandle );
	void* bitsTarget = ::LocalLock( bitsHandle );
	const bool copied = infoTarget && bitsTarget;
	if( copied )
	{
		memcpy( infoTarget, info.data(), info.size() );
		memcpy( bitsTarget, bits.data(), bits.size() );
	}
	if( infoTarget ) ::LocalUnlock( infoHandle );
	if( bitsTarget ) ::LocalUnlock( bitsHandle );
	if( !copied )
	{
		::LocalFree( infoHandle );
		::LocalFree( bitsHandle );
		return false;
	}
	*bitmapInfo = infoHandle;
	*bitmapBits = bitsHandle;
	return true;
}

struct VideoFrameCacheEntry
{
	uint64_t size = 0;
	uint64_t writeTime = 0;
	bool ok = false;
	std::vector<BYTE> info;
	std::vector<BYTE> bits;
};

// Resolves the ANSI path Leeyes passed (it may be damaged or substituted) and
// returns the first frame.  Results, including failures, are cached per file so a
// folder redraw does not start ffmpeg again for the same video.
bool VideoThumbnailFallback( const char* ansiPath, HANDLE* bitmapInfo, HANDLE* bitmapBits )
{
	if( !ansiPath || !*ansiPath || !bitmapInfo || !bitmapBits ) return false;
	if( !ReadVideoThumbnailSetting() || !IsVideoExtension( ansiPath ) ) return false;
	std::wstring wide = Utility::GetWidePath( std::string( ansiPath ) );
	if( wide.empty() || wide.find( L'?' ) != std::wstring::npos )
	{
		std::wstring collision;
		if( Utility::ResolveAnsiPathCollision( std::string( ansiPath ), collision ) ) wide.swap( collision );
	}
	if( wide.empty() ) return false;
	WIN32_FILE_ATTRIBUTE_DATA fileInfo = {};
	if( !::GetFileAttributesExW( wide.c_str(), GetFileExInfoStandard, &fileInfo ) ) return false;
	const uint64_t size = ( (uint64_t)fileInfo.nFileSizeHigh << 32 ) | fileInfo.nFileSizeLow;
	const uint64_t writeTime = ( (uint64_t)fileInfo.ftLastWriteTime.dwHighDateTime << 32 )
		| fileInfo.ftLastWriteTime.dwLowDateTime;

	static std::mutex cacheMutex;
	static std::map<std::wstring, VideoFrameCacheEntry> cache;
	static std::deque<std::wstring> order;
	static size_t cachedBytes = 0;
	const size_t kCacheEntries = 16;
	const size_t kCacheBytes = 8u * 1024u * 1024u;

	bool cacheHit = false;
	VideoFrameCacheEntry candidate;
	{
		std::lock_guard<std::mutex> lock( cacheMutex );
		auto found = cache.find( wide );
		if( found != cache.end() && found->second.size == size && found->second.writeTime == writeTime )
		{
			candidate = found->second;
			cacheHit = true;
		}
	}
	// A cached failure (or a cached success) avoids running ffmpeg again.
	if( cacheHit )
	{
		if( !candidate.ok ) return false;
		return HandOffVideoFrame( candidate.info, candidate.bits, bitmapInfo, bitmapBits );
	}

	VideoFrameResult result;
	result.ok = ExtractVideoFrameData( wide, result );

	{
		std::lock_guard<std::mutex> lock( cacheMutex );
		VideoFrameCacheEntry entry;
		entry.size = size;
		entry.writeTime = writeTime;
		entry.ok = result.ok;
		if( result.ok )
		{
			entry.info = result.info;
			entry.bits = result.bits;
		}
		// Replacing an existing file: drop its old bytes and any stale order entry so
		// the accounting stays correct and the fresh entry cannot evict itself.
		auto previous = cache.find( wide );
		if( previous != cache.end() )
		{
			const size_t previousBytes = previous->second.bits.size();
			cachedBytes -= ( cachedBytes < previousBytes ? cachedBytes : previousBytes );
			cache.erase( previous );
			order.erase( std::remove( order.begin(), order.end(), wide ), order.end() );
		}
		cachedBytes += entry.bits.size();
		cache[wide] = entry;
		order.push_back( wide );
		while( cache.size() > kCacheEntries || cachedBytes > kCacheBytes )
		{
			if( order.empty() ) break;
			const std::wstring victim = order.front();
			order.pop_front();
			auto it = cache.find( victim );
			if( it == cache.end() ) continue;
			const size_t victimBytes = it->second.bits.size();
			cachedBytes -= ( cachedBytes < victimBytes ? cachedBytes : victimBytes );
			cache.erase( it );
		}
	}
#if UNICODEHACK_PLUGIN_DEBUG
	if( result.ok ) LogPluginPath( "GetPictureVideoFrame", ansiPath, "", SPI_OTHER_ERROR, SPI_ALL_RIGHT, "video-frame" );
#endif
	if( !result.ok ) return false;
	return HandOffVideoFrame( result.info, result.bits, bitmapInfo, bitmapBits );
}

int __stdcall GetPictureDispatchImpl(ImagePluginCallContext* context, LPSTR Buf, long Len, unsigned int Flag,
	HANDLE *pHBInfo, HANDLE *pHBm, SPI_PROGRESS PrgressCallback, long Data)
{
	auto original = reinterpret_cast<GetPictureAM00FPtr>(context->original);
	bool pathCall = !(Flag & 0x07) && Buf;
	bool needsAlias = pathCall && Utility::NeedsAnsiPathAlias(Buf);
	// Keep the hot path equivalent to the original direct plugin call. The
	// Unicode fallback is only needed when the ANSI path is actually damaged.
	if( !needsAlias )
	{
		int ret = original( Buf, Len, Flag, pHBInfo, pHBm, PrgressCallback, Data );
		if( ret != SPI_ALL_RIGHT && pathCall
			&& VideoThumbnailFallback( Buf, pHBInfo, pHBm ) ) ret = SPI_ALL_RIGHT;
		LeeyesInternal::LongRun::AddGetPicture( ret == SPI_ALL_RIGHT, false );
#if UNICODEHACK_PLUGIN_DEBUG
		RecordImagePluginCall(context, "GetPicture", Buf, Flag, ret);
#endif
		return ret;
	}

	std::string retryPath;
	int originalResult = SPI_OTHER_ERROR;
	int ret = SPI_OTHER_ERROR;
	if( needsAlias )
	{
		retryPath = Utility::GetShortPath( Buf );
		if( !retryPath.empty() )
		{
			ret = original( const_cast<LPSTR>(retryPath.c_str()), Len, Flag,
				pHBInfo, pHBm, PrgressCallback, Data );
		}
	}
	if( ret != SPI_ALL_RIGHT )
	{
		originalResult = original( Buf, Len, Flag, pHBInfo, pHBm, PrgressCallback, Data );
		if( originalResult == SPI_ALL_RIGHT ) ret = originalResult;
	}
	if( ret != SPI_ALL_RIGHT && pathCall && VideoThumbnailFallback( Buf, pHBInfo, pHBm ) )
		ret = SPI_ALL_RIGHT;
	LeeyesInternal::LongRun::AddGetPicture( ret == SPI_ALL_RIGHT, true );
#if UNICODEHACK_PLUGIN_DEBUG
	RecordImagePluginCall(context, "GetPicture", Buf, Flag, ret);
#endif
	return ret;
}

// The project is intentionally built as Win32. These dispatchers preserve the
// original Susie stack layout, pass the wrapper context in EAX, and call the
// typed C++ implementation above. A separate executable thunk loads the
// context into EAX for every plugin/API pair.
__declspec(naked) int __stdcall IsSupportedDispatch()
{
	__asm
	{
		cmp dword ptr [esp+8], 10000h
		jae image_plugin_direct
		mov edx, [esp+4]
		test edx, edx
		jz image_plugin_direct
		xor ecx, ecx
	image_plugin_scan:
		cmp byte ptr [edx], 0
		jz image_plugin_direct
		cmp byte ptr [edx], '?'
		je image_plugin_alias
		cmp byte ptr [edx], '~'
		je image_plugin_alias
		inc edx
		inc ecx
		cmp ecx, 103h
		jae image_plugin_alias
		jmp image_plugin_scan
	image_plugin_direct:
		mov edx, [eax+4]
		jmp edx
	image_plugin_alias:
		mov edx, esp
		push dword ptr [edx+8]
		push dword ptr [edx+4]
		push eax
		call IsSupportedDispatchImpl
		ret 8
	}
}

__declspec(naked) int __stdcall GetPictureInfoDispatch()
{
	__asm
	{
		test dword ptr [esp+12], 7
		jnz image_info_direct
		mov edx, [esp+4]
		test edx, edx
		jz image_info_direct
		xor ecx, ecx
	image_info_scan:
		cmp byte ptr [edx], 0
		jz image_info_direct
		cmp byte ptr [edx], '?'
		je image_info_alias
		cmp byte ptr [edx], '~'
		je image_info_alias
		inc edx
		inc ecx
		cmp ecx, 103h
		jae image_info_alias
		jmp image_info_scan
	image_info_direct:
	#if UNICODEHACK_PLUGIN_DEBUG
		mov edx, esp
		push dword ptr [edx+16]
		push dword ptr [edx+12]
		push dword ptr [edx+8]
		push dword ptr [edx+4]
		push eax
		call GetPictureInfoDispatchImpl
		ret 16
	#else
		mov edx, [eax+4]
		jmp edx
	#endif
	image_info_alias:
		mov edx, esp
		push dword ptr [edx+16]
		push dword ptr [edx+12]
		push dword ptr [edx+8]
		push dword ptr [edx+4]
		push eax
		call GetPictureInfoDispatchImpl
		ret 16
	}
}

__declspec(naked) int __stdcall GetPictureDispatch()
{
	__asm
	{
		test dword ptr [esp+12], 7
		jnz image_picture_direct
		mov edx, [esp+4]
		test edx, edx
		jz image_picture_direct
		xor ecx, ecx
	image_picture_scan:
		cmp byte ptr [edx], 0
		jz image_picture_direct
		cmp byte ptr [edx], '?'
		je image_picture_alias
		cmp byte ptr [edx], '~'
		je image_picture_alias
		inc edx
		inc ecx
		cmp ecx, 103h
		jae image_picture_alias
		jmp image_picture_scan
	image_picture_direct:
	#if UNICODEHACK_PLUGIN_DEBUG
		mov edx, esp
		push dword ptr [edx+28]
		push dword ptr [edx+24]
		push dword ptr [edx+20]
		push dword ptr [edx+16]
		push dword ptr [edx+12]
		push dword ptr [edx+8]
		push dword ptr [edx+4]
		push eax
		call GetPictureDispatchImpl
		ret 28
	#else
		mov edx, [eax+4]
		jmp edx
	#endif
	image_picture_alias:
		mov edx, esp
		push dword ptr [edx+28]
		push dword ptr [edx+24]
		push dword ptr [edx+20]
		push dword ptr [edx+16]
		push dword ptr [edx+12]
		push dword ptr [edx+8]
		push dword ptr [edx+4]
		push eax
		call GetPictureDispatchImpl
		ret 28
	}
}

void* CreateImagePluginThunk(ImagePluginCallContext* context, void* dispatch)
{
	BYTE* code = reinterpret_cast<BYTE*>(::VirtualAlloc(nullptr, 10, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
	if( !code ) { LeeyesInternal::LongRun::AddThunkAllocFail(); return nullptr; }
	code[0] = 0xB8; // mov eax, immediate context
	*reinterpret_cast<DWORD*>(code + 1) = static_cast<DWORD>(reinterpret_cast<uintptr_t>(context));
	code[5] = 0xE9; // jmp dispatch
	intptr_t relative = reinterpret_cast<BYTE*>(dispatch) - (code + 10);
	if( relative < INT32_MIN || relative > INT32_MAX )
	{
		::VirtualFree(code, 0, MEM_RELEASE);
		LeeyesInternal::LongRun::AddThunkAllocFail();
		return nullptr;
	}
	*reinterpret_cast<LONG*>(code + 6) = static_cast<LONG>(relative);
	::FlushInstructionCache(::GetCurrentProcess(), code, 10);
	return code;
}

}

namespace
{

static std::string ArchivePluginName;

class ProfileAccessor
{
	std::string m_ProfileName;
	ProfileAccessor();
public:
	ProfileAccessor( HMODULE hModule )
	{
			char buf[MAX_PATH]={};
			GetModuleFileNameA( hModule, buf, MAX_PATH );
			auto ext_pos = strstr(buf, ".dll");
			ext_pos[1]='i';
			ext_pos[2]='n';
			ext_pos[3]='i';
			m_ProfileName = buf;
	}
	std::string Get( LPCSTR App, LPCSTR Key, LPCSTR Default )
	{
		std::vector<char> buffer(4096);
		auto len = GetPrivateProfileStringA(App,Key, Default, buffer.data() , buffer.size() , m_ProfileName.c_str() );
		return std::string( buffer.begin(), buffer.begin() +len);
	}
	UINT Get( LPCSTR Section, LPCSTR Key, UINT Default )
	{
		return GetPrivateProfileIntA(Section,Key, Default,  m_ProfileName.c_str() );
	}

	bool Set( LPCSTR Section, LPCSTR Key, LPCSTR Value )
	{
		return FALSE != WritePrivateProfileStringA( Section, Key, Value, m_ProfileName.c_str() );
	}
	bool Set( LPCSTR Section, LPCSTR Key, UINT Value )
	{
		return FALSE != Set( Section, Key, std::to_string( Value ).c_str() );
	}
};

}
namespace SusieAM00
{
typedef FARPROC   (WINAPI *GetProcAddressFPtr)(      _In_ HMODULE hModule,    _In_ LPCSTR lpProcName );
GetProcAddressFPtr originalGetProcAddress = nullptr;

 bool Compare( LPCSTR str1, LPCSTR str2 )
 {
	while( *str1 && *str2)
	{
		if( *str1 != *str2 ) return false;
		++str1;
		++str2;
	}
	return true;
 }

void* GetImageDispatch( const char* procName )
{
	if( strcmp(procName, "IsSupported") == 0 ) return reinterpret_cast<void*>(&IsSupportedDispatch);
	if( strcmp(procName, "GetPictureInfo") == 0 ) return reinterpret_cast<void*>(&GetPictureInfoDispatch);
	if( strcmp(procName, "GetPicture") == 0 ) return reinterpret_cast<void*>(&GetPictureDispatch);
	return nullptr;
}

FARPROC WrapImagePluginFunction( HMODULE hModule, const char* procName, FARPROC original, const char* moduleName )
{
	void* dispatch = GetImageDispatch(procName);
	if( !dispatch || !original ) return original;

	auto* context = new ImagePluginCallContext();
	context->function = strcmp(procName, "IsSupported") == 0
		? ImagePluginIsSupported
		: (strcmp(procName, "GetPictureInfo") == 0 ? ImagePluginGetPictureInfo : ImagePluginGetPicture);
	context->original = original;
	strncpy_s(context->moduleName, sizeof(context->moduleName), moduleName ? moduleName : "", _TRUNCATE);
	(void)hModule;

	void* thunk = CreateImagePluginThunk(context, dispatch);
	if( thunk ) LeeyesInternal::LongRun::AddWrapImage();
	return thunk ? reinterpret_cast<FARPROC>(thunk) : original;
}

	// [InternalHook] ArchiveHookPlugins で書庫プラグインの allowlist を上書きできる。
	// 未設定なら arc.spi / ax7z.spi / axpdf.spi / axffmpeg.spi /
	// axzip.spi / axrar.spi / axzipx.spi / lhasad.spi。
	const std::vector<std::string>& ArchiveHookPlugins()
	{
		static const std::vector<std::string> names = []()
		{
			std::vector<std::string> list;
			std::string configured;
			if( gInjectedModule )
			{
				char iniPath[MAX_PATH] = {};
				if( ::GetModuleFileNameA(gInjectedModule, iniPath, _countof(iniPath)) )
				{
					char* dot = strrchr(iniPath, '.');
					if( dot && strcpy_s(dot, _countof(iniPath) - static_cast<size_t>(dot - iniPath), ".ini") == 0 )
					{
						char buffer[1024] = {};
						if( ::GetPrivateProfileStringA("InternalHook", "ArchiveHookPlugins", "",
							buffer, _countof(buffer), iniPath) > 0 )
							configured = buffer;
					}
				}
			}
			// "-" は「書庫プラグインを一切ラップしない」の意味。
			if( configured == "-" ) return list;
			if( configured.empty() )
				configured = "arc.spi,ax7z.spi,axpdf.spi,axffmpeg.spi,"
					"axzip.spi,axrar.spi,axzipx.spi,lhasad.spi";
			size_t start = 0;
			while( start <= configured.size() )
			{
				const size_t comma = configured.find(',', start);
				const size_t end = comma == std::string::npos ? configured.size() : comma;
				std::string name = configured.substr(start, end - start);
				while( !name.empty() && (name.front() == ' ' || name.front() == '\t') ) name.erase(name.begin());
				while( !name.empty() && (name.back() == ' ' || name.back() == '\t') ) name.pop_back();
				if( !name.empty() ) list.push_back(name);
				if( comma == std::string::npos ) break;
				start = comma + 1;
			}
			return list;
		}();
		return names;
	}

	bool IsArchiveModuleName( const char* moduleFileName )
	{
		if( !moduleFileName ) return false;
		for( const auto& name : ArchiveHookPlugins() )
			if( _stricmp(name.c_str(), moduleFileName) == 0 ) return true;
		return false;
	}

	FARPROC WINAPI GetProcAddressHook(    _In_ HMODULE hModule,    _In_ LPCSTR lpProcName 	)
	{
		auto ret = originalGetProcAddress( hModule, lpProcName );
		char moduleName[MAX_PATH] = {};
		if( hModule ) GetModuleFileNameA( hModule, moduleName, sizeof(moduleName) );
		const bool procNameIsString = lpProcName && !IS_INTRESOURCE(lpProcName);
		const bool isImageProc = procNameIsString && (strcmp(lpProcName, "IsSupported") == 0
			|| strcmp(lpProcName, "GetPictureInfo") == 0
			|| strcmp(lpProcName, "GetPicture") == 0);
		const bool isArchiveEntryProc = procNameIsString && (strcmp(lpProcName, "GetArchiveInfo") == 0
			|| strcmp(lpProcName, "GetFileInfo") == 0
			|| strcmp(lpProcName, "GetFile") == 0);
		const char* moduleFileName = strrchr(moduleName, '\\');
		if( moduleFileName ) ++moduleFileName;
		else moduleFileName = moduleName;
		const char* moduleExtension = strrchr(moduleFileName, '.');
		const bool isTargetImagePlugin = isImageProc && moduleExtension
			&& _stricmp(moduleExtension, ".spi") == 0;
		const bool isKnownArchiveModule = IsArchiveModuleName(moduleFileName);
		// 書庫エントリー関数（GetArchiveInfo/GetFileInfo/GetFile）は allowlist の
		// モジュールだけラップする。未知の .spi の戻りバッファには触らない。
		const bool isArchiveProc = isKnownArchiveModule
			&& (isArchiveEntryProc
				|| (procNameIsString && strcmp(lpProcName, "IsSupported") == 0));
		const bool isArchivePlugin = isArchiveProc && moduleExtension
			&& _stricmp(moduleExtension, ".spi") == 0;
#if UNICODEHACK_PLUGIN_DEBUG
		if( isArchiveProc )
			LogPluginPath( "ArchiveProc", lpProcName, moduleName, ret ? 1 : 0, isArchivePlugin ? 1 : 0, moduleName );
#endif
#if UNICODEHACK_PLUGIN_DEBUG
		if( isTargetImagePlugin )
		{
			LogPluginPath( "GetProcAddress", lpProcName, "", ret ? 1 : 0, 0, moduleName );
		}
		if( procNameIsString && strstr(lpProcName, "PrivateProfile") != nullptr )
		{
			LogPluginPath( "ProfileGetProcAddress", lpProcName, "", ret ? 1 : 0, 0, moduleName );
		}
#endif
		if( !procNameIsString ) return ret;
		if( ret && isArchivePlugin )
			return WrapArchivePluginFunction( hModule, lpProcName, ret, moduleName );
		// Return a per-plugin wrapper rather than patching all plugins to one shared
		// hook. Leeyes calls the pointer returned by GetProcAddress, so this keeps
		// each plugin's original function and supports all configured image plugins
		// concurrently.
		// Every Susie image plugin uses the same ANSI path ABI. The dispatcher
		// keeps ordinary paths on its direct path and repairs aliases only when needed.
		const bool shouldWrapFunction = isTargetImagePlugin;
		if( ret && shouldWrapFunction )
			return WrapImagePluginFunction( hModule, lpProcName, ret, moduleName );
		return ret;

}




void hookGetProcAddress()
{
	originalGetProcAddress = nCodeHook.createHookByName("kernel32.dll", "GetProcAddress", GetProcAddressHook);
	if( !originalGetProcAddress )
		originalGetProcAddress = nCodeHook.createHookByName("kernelbase.dll", "GetProcAddress", GetProcAddressHook);
}

}


namespace Diagnostics
{
void LogAddr(FILE* f, LPCVOID addr)
{
	fprintf(f, " %p", addr);
	HMODULE hMod = nullptr;
	if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		(LPCSTR)addr, &hMod) && hMod)
	{
		char modName[MAX_PATH] = {};
		GetModuleFileNameA(hMod, modName, MAX_PATH);
		const char* modLeaf = strrchr(modName, '\\');
		fprintf(f, "[%s+0x%p]", modLeaf ? modLeaf + 1 : modName,
			(void*)((BYTE*)addr - (BYTE*)hMod));
	}
}

void LogAbort(const char* reason)
{
	FILE* f = nullptr;
	if (Utility::OpenFailureLog(&f))
	{
		fprintf(f, "abort reason=%s t_ms=%llu tid=%lu stack:", reason,
			(unsigned long long)::GetTickCount64(), (unsigned long)::GetCurrentThreadId());
		void* stack[24] = {};
		USHORT n = CaptureStackBackTrace(0, 24, stack, nullptr);
		for (USHORT i = 0; i < n; ++i) LogAddr(f, stack[i]);
		fprintf(f, "\n");
		fclose(f);
	}
}

void __cdecl OnTerminate()
{
	LogAbort("std::terminate");
	abort();
}

void __cdecl OnAbort(int)
{
	LogAbort("SIGABRT");
}

// 配布ビルドの CRT は、無効パラメータの式・関数・ファイル名を渡さない（すべて NULL、
// 行番号 0）。発生位置が分からなくなるため、呼び出しスタックをモジュール名と
// モジュール先頭からのオフセットで残す。ビルド時のマップファイルと突き合わせて読む。
void AppendInvalidParameterStack( FILE* log )
{
	if( !log ) return;
	void* frames[16] = {};
	const USHORT count = ::CaptureStackBackTrace( 1, _countof(frames), frames, nullptr );
	for( USHORT index = 0; index < count; ++index )
	{
		HMODULE module = nullptr;
		char moduleName[64] = "?";
		unsigned long long offset = 0;
		if( ::GetModuleHandleExW( GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
				| GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
				reinterpret_cast<LPCWSTR>(frames[index]), &module ) && module )
		{
			wchar_t modulePath[MAX_PATH] = {};
			if( ::GetModuleFileNameW( module, modulePath, _countof(modulePath) ) )
			{
				const wchar_t* leaf = wcsrchr( modulePath, L'\\' );
				char ansi[64] = {};
				::WideCharToMultiByte( CP_ACP, 0, leaf ? leaf + 1 : modulePath, -1,
					ansi, _countof(ansi), nullptr, nullptr );
				strncpy_s( moduleName, ansi, _TRUNCATE );
			}
			offset = static_cast<unsigned long long>(
				reinterpret_cast<uintptr_t>(frames[index]) - reinterpret_cast<uintptr_t>(module) );
		}
		fprintf( log, "  frame=%u module=[%s] offset=0x%llX address=%p\n",
			static_cast<unsigned>(index), moduleName, offset, frames[index] );
	}
}

// 無効パラメータの記録は Release でも残す。診断ログ（StartupDiagnosticLogCritical）は
// 診断ビルドでしか動かないため、こちらは独立した1行をファイルへ追記する。
void AppendInvalidParameterRecord( const char* function, const char* file,
	unsigned int line, const char* expression )
{
	char path[MAX_PATH * 2] = {};
	if( !gInjectedModule || !::GetModuleFileNameA( gInjectedModule, path, _countof(path) ) ) return;
	char* dot = strrchr( path, '.' );
	if( !dot ) return;
	if( strcpy_s( dot, _countof(path) - static_cast<size_t>(dot - path), "_invalid_parameter.txt" ) != 0 ) return;
	FILE* log = nullptr;
	if( fopen_s( &log, path, "a" ) != 0 || !log ) return;
	fprintf( log, "%lu invalid_parameter function=[%s] file=[%s] line=%u expression=[%s]\n",
		static_cast<unsigned long>( ::GetTickCount() ),
		function ? function : "", file ? file : "", line, expression ? expression : "" );
	AppendInvalidParameterStack( log );
	fclose( log );
}

// CRT の無効パラメータ。式・関数・行を残してから Watson と同じ終了コードで落とす。
void __cdecl OnInvalidParameter(const wchar_t* expression, const wchar_t* function,
	const wchar_t* file, unsigned int line, uintptr_t)
{
	char expr[160] = {};
	char func[64] = {};
	char fileName[120] = {};
	char detail[512] = {};
	const auto copy = [](char* dest, size_t capacity, const wchar_t* source)
	{
		if( !dest || capacity == 0 ) return;
		dest[0] = '\0';
		if( !source ) return;
		const int length = static_cast<int>(wcslen(source));
		if( length <= 0 ) return;
		const int written = ::WideCharToMultiByte(CP_ACP, 0, source, length,
			dest, static_cast<int>(capacity) - 1, nullptr, nullptr);
		if( written > 0 ) dest[written] = '\0';
	};
	copy(expr, _countof(expr), expression);
	copy(func, _countof(func), function);
	copy(fileName, _countof(fileName), file);
	sprintf_s(detail, "function=[%s] file=[%s] line=%u expression=[%s]",
		func, fileName, line, expr);
	AppendInvalidParameterRecord(func, fileName, line, expr);
	StartupDiagnosticLogCritical("invalid_parameter", detail);
	::TerminateProcess(::GetCurrentProcess(), 0xC0000409u);
	::Sleep(INFINITE);
}

bool IsActionableExceptionCode( DWORD code )
{
	switch( code )
	{
	case EXCEPTION_ACCESS_VIOLATION:
	case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:
	case EXCEPTION_DATATYPE_MISALIGNMENT:
	case EXCEPTION_FLT_DENORMAL_OPERAND:
	case EXCEPTION_FLT_DIVIDE_BY_ZERO:
	case EXCEPTION_FLT_INVALID_OPERATION:
	case EXCEPTION_FLT_OVERFLOW:
	case EXCEPTION_FLT_STACK_CHECK:
	case EXCEPTION_FLT_UNDERFLOW:
	case EXCEPTION_ILLEGAL_INSTRUCTION:
	case EXCEPTION_IN_PAGE_ERROR:
	case EXCEPTION_INT_DIVIDE_BY_ZERO:
	case EXCEPTION_INT_OVERFLOW:
	case EXCEPTION_INVALID_DISPOSITION:
	case EXCEPTION_NONCONTINUABLE_EXCEPTION:
	case EXCEPTION_PRIV_INSTRUCTION:
	case EXCEPTION_STACK_OVERFLOW:
	case 0xC0000017: // STATUS_NO_MEMORY
	case 0xC0000374: // STATUS_HEAP_CORRUPTION
		return true;
	default:
		return false;
	}
}

#if UNICODEHACK_STARTUP_DIAGNOSTICS
size_t ReadFaultStackWords(const CONTEXT* context, DWORD* words, size_t capacity)
{
	if( !context || !words || context->Esp < 0x10000 || capacity == 0 ) return 0;
	__try
	{
		const volatile DWORD* source = reinterpret_cast<const volatile DWORD*>(context->Esp);
		for( size_t index = 0; index < capacity; ++index ) words[index] = source[index];
		return capacity;
	}
	__except( EXCEPTION_EXECUTE_HANDLER ) { return 0; }
}
#endif

LONG WINAPI VectoredHandler(PEXCEPTION_POINTERS info)
{
	if( !info || !info->ExceptionRecord )
		return EXCEPTION_CONTINUE_SEARCH;
	const bool actionable = IsActionableExceptionCode(info->ExceptionRecord->ExceptionCode);
	#if UNICODEHACK_STARTUP_DIAGNOSTICS
	const bool startupEnabled = ::InterlockedCompareExchange(&gStartupDiagnosticEnabled, 0, 0) != 0;
	const bool delphiException =
		(info->ExceptionRecord->ExceptionCode & 0xFFFFFF00UL) == 0x0EEDFA00UL;
	if( !actionable && !(startupEnabled && delphiException) )
	#else
	if( !actionable )
	#endif
		return EXCEPTION_CONTINUE_SEARCH;
	#if UNICODEHACK_STARTUP_DIAGNOSTICS
	if( startupEnabled )
	{
		if( ::InterlockedCompareExchange(&gStartupDiagnosticExceptionHandling, 1, 0) != 0 )
			return EXCEPTION_CONTINUE_SEARCH;
		LONG ordinal = ::InterlockedIncrement(&gStartupDiagnosticExceptionCount);
		if( ordinal <= 64 )
		{
			const CONTEXT* context = info->ContextRecord;
			ULONG_PTR address = reinterpret_cast<ULONG_PTR>(info->ExceptionRecord->ExceptionAddress);
			char detail[768] = {};
			char faultModule[128] = {};
			StartupInventory::FormatAddressModule(address, faultModule, _countof(faultModule));
			sprintf_s(detail,
				"first_chance=%ld code=0x%08lX eip=0x%08lX"
				" eip_module=[%s]"
				" eax=0x%08lX ebx=0x%08lX ecx=0x%08lX edx=0x%08lX"
				" esi=0x%08lX edi=0x%08lX ebp=0x%08lX esp=0x%08lX"
				" av_address=0x%08lX",
				ordinal,
				static_cast<unsigned long>(info->ExceptionRecord->ExceptionCode),
				static_cast<unsigned long>(address),
				faultModule,
				static_cast<unsigned long>(context ? context->Eax : 0),
				static_cast<unsigned long>(context ? context->Ebx : 0),
				static_cast<unsigned long>(context ? context->Ecx : 0),
				static_cast<unsigned long>(context ? context->Edx : 0),
				static_cast<unsigned long>(context ? context->Esi : 0),
				static_cast<unsigned long>(context ? context->Edi : 0),
				static_cast<unsigned long>(context ? context->Ebp : 0),
				static_cast<unsigned long>(context ? context->Esp : 0),
				static_cast<unsigned long>(info->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION
					&& info->ExceptionRecord->NumberParameters >= 2
					? info->ExceptionRecord->ExceptionInformation[1] : 0));
			if( info->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION
				|| delphiException )
			{
				DWORD words[8] = {};
				size_t count = ReadFaultStackWords(context, words, _countof(words));
				size_t used = strlen(detail);
				for( size_t index = 0; index < count; ++index )
				{
					int added = sprintf_s(detail + used, _countof(detail) - used,
						" sp%u=0x%08lX", static_cast<unsigned int>(index),
						static_cast<unsigned long>(words[index]));
					if( added <= 0 ) break;
					used += static_cast<size_t>(added);
				}
			}
			StartupDiagnosticLogCritical("exception", detail);
		}
		else if( ordinal == 65 ) StartupDiagnosticLogCritical("exception_limit", "first 64 recorded");
	}
	#endif
	if( !actionable )
	{
		#if UNICODEHACK_STARTUP_DIAGNOSTICS
		if( startupEnabled ) ::InterlockedExchange(&gStartupDiagnosticExceptionHandling, 0);
		#endif
		return EXCEPTION_CONTINUE_SEARCH;
	}
	FILE* f = nullptr;
	if (Utility::OpenFailureLog(&f))
	{
		fprintf(f, "exception t_ms=%llu tid=%lu code=0x%08X eip=",
			(unsigned long long)::GetTickCount64(), (unsigned long)::GetCurrentThreadId(),
			info->ExceptionRecord->ExceptionCode);
		LogAddr(f, info->ExceptionRecord->ExceptionAddress);
		if( info->ContextRecord )
		{
			const CONTEXT* context = info->ContextRecord;
			fprintf(f, " regs=eax:0x%08lX ebx:0x%08lX ecx:0x%08lX edx:0x%08lX"
				" esi:0x%08lX edi:0x%08lX ebp:0x%08lX esp:0x%08lX"
				" eflags:0x%08lX",
				static_cast<unsigned long>(context->Eax),
				static_cast<unsigned long>(context->Ebx),
				static_cast<unsigned long>(context->Ecx),
				static_cast<unsigned long>(context->Edx),
				static_cast<unsigned long>(context->Esi),
				static_cast<unsigned long>(context->Edi),
				static_cast<unsigned long>(context->Ebp),
				static_cast<unsigned long>(context->Esp),
				static_cast<unsigned long>(context->EFlags));
		}
		if( info->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION
			&& info->ExceptionRecord->NumberParameters >= 2 )
			fprintf(f, " av_operation=%llu av_address=0x%p",
				static_cast<unsigned long long>(
					info->ExceptionRecord->ExceptionInformation[0]),
				reinterpret_cast<void*>(static_cast<ULONG_PTR>(
					info->ExceptionRecord->ExceptionInformation[1])));
		#if UNICODEHACK_PATH_DEBUG
		if( reinterpret_cast<ULONG_PTR>(info->ExceptionRecord->ExceptionAddress) == 0x004C9662
			&& ::GetEnvironmentVariableA("LEYEES_TREE_BATCH_STATE_GATE", nullptr, 0) )
		{
			__try {
				const BYTE* code = reinterpret_cast<const BYTE*>(0x004C965B);
				fprintf(f, " code_4c965b=");
				for( unsigned i = 0; i < 16; ++i ) fprintf(f, "%02X", code[i]);
				if( info->ContextRecord ) {
					const DWORD* words = reinterpret_cast<const DWORD*>(info->ContextRecord->Esp);
					fprintf(f, " fault_stack=");
					for( unsigned i = 0; i < 12; ++i ) fprintf(f, "%08lX,", static_cast<unsigned long>(words[i]));
				}
			} __except( EXCEPTION_EXECUTE_HANDLER ) { fprintf(f, " code_unreadable"); }
		}
		#endif
		fprintf(f, " stack:");
		void* stack[24] = {};
		USHORT n = CaptureStackBackTrace(0, 24, stack, nullptr);
		for (USHORT i = 0; i < n; ++i) LogAddr(f, stack[i]);
		fprintf(f, "\n");
		fclose(f);
	}
	#if UNICODEHACK_STARTUP_DIAGNOSTICS
	if( startupEnabled ) ::InterlockedExchange(&gStartupDiagnosticExceptionHandling, 0);
	#endif
	return EXCEPTION_CONTINUE_SEARCH;
}
}

#if UNICODEHACK_LONGRUN_COUNTERS
namespace
{
	// キャッシュ件数はスナップショット時にだけ、各 mutex を短時間取って数える。
	void GatherLongRunCaches( LeeyesInternal::LongRun::CacheCounts* counts )
	{
		if( !counts ) return;
		// 列挙補正状態の現在占有数は、スロットを走査して実測する（イベント加算だと
		// 登録と破棄の競合でずれる）。
		counts->searchContextCurrent = Kernel32::CountSearchContextEntries();
		{
			std::lock_guard<std::mutex> lock( Utility::gWidePathCacheMutex );
			counts->widePath = Utility::gWidePathCache.size();
		}
		{
			std::lock_guard<std::mutex> lock( Utility::gSyntheticPathAliasesMutex );
			counts->syntheticPathAliases = Utility::gSyntheticPathAliases.size();
			counts->syntheticLeafAliases = Utility::gSyntheticLeafAliases.size();
		}
		{
			std::lock_guard<std::mutex> lock( Utility::gLossyDisplayNamesMutex );
			counts->lossyDisplayNames = Utility::gLossyDisplayNames.size();
		}
		{
			std::lock_guard<std::mutex> lock( Utility::gFullyAsciiAliasCacheMutex );
			counts->fullyAsciiAlias = Utility::gFullyAsciiAliasCache.size();
		}
		{
			std::lock_guard<std::mutex> lock( Utility::gPrivateDirectoryAliasCacheMutex );
			counts->privateDirectoryAlias = Utility::gPrivateDirectoryAliasCache.size();
		}
		{
			std::lock_guard<std::mutex> lock( SusieAM00::gArchiveWidePathCacheMutex );
			counts->archiveWidePath = SusieAM00::gArchiveWidePathCache.size();
		}
		{
			std::lock_guard<std::mutex> lock( SusieAM00::gArchiveRetryPathCacheMutex );
			counts->archiveRetryPath = SusieAM00::gArchiveRetryPathCache.size();
		}
		{
			std::lock_guard<std::mutex> lock( SusieAM00::gWideArchiveListMutex );
			counts->wideArchiveLists = SusieAM00::gWideArchiveLists.size();
		}
	}
}
#endif

BOOL APIENTRY DllMain( HMODULE hModule,
                       DWORD  ul_reason_for_call,
                       LPVOID lpReserved
					 )
{
	static std::unique_ptr< ProfileAccessor > Profile;
	switch (ul_reason_for_call)
	{
	case DLL_PROCESS_ATTACH:
		gInjectedModule = hModule;
		gDisableAllHooks = ReadDisableAllHooksSetting(hModule);
	#if UNICODEHACK_LONGRUN_COUNTERS
		LeeyesInternal::LongRun::Install(&GatherLongRunCaches);
	#endif
		// install first, before anything else has a chance to trigger p9np's load
		// これら3つは p9np.dll のクラッシュ回避で、A/B でも常に必要。
		Kernel32::hookLoadLibrary();
		Kernel32::hookLdrLoadDll();
		Kernel32::hookRegQueryValueExW();
		if( !gDisableAllHooks ) Kernel32::hookPathConversions();
	#if UNICODEHACK_PLUGIN_DEBUG
		AddVectoredExceptionHandler(1, Diagnostics::VectoredHandler);
		std::set_terminate(Diagnostics::OnTerminate);
		signal(SIGABRT, Diagnostics::OnAbort);
	#endif
		// sprintf_s などの「無効なパラメータ」は既定で Watson（0xC0000409）で落ちる。
		// 例外も VEH も残らないため、記録してから同じ終了コードで落とす。
		// 配布する Release でも再発時に手掛かりが残るよう、ここは常に登録する。
		_set_invalid_parameter_handler(&Diagnostics::OnInvalidParameter);
		setlocale(LC_ALL, "Japanese_Japan.932");
		::CoInitialize(0);

		//MessageBoxW(0,L"for Debug",0,0 );
		{
			Profile.reset( new ProfileAccessor( hModule ) );
			ArchivePluginName = Profile->Get("Archive","FileName", "ax7z.spi");
		#if UNICODEHACK_STARTUP_DIAGNOSTICS
			::InterlockedExchange(&gStartupDiagnosticEnabled,
				Profile->Get("Debug", "StartupLog", UINT()) != 0 ? 1 : 0);
		#endif
		#if UNICODEHACK_PATH_DEBUG || UNICODEHACK_PLUGIN_DEBUG
			// RedactPaths=1 では生パスを書く詳細ログを作らない（失敗ログ側は匿名化して残す）。
			Utility::gDebugLogEnabled = Profile->Get("Debug", "DebugLog", UINT()) != 0
				&& StartupDiagnosticRedactPathsEnabled() == 0;
			Utility::gFailureLogEnabled = Profile->Get("Debug", "FailureLog", UINT()) != 0;
		#endif
		#if UNICODEHACK_PATH_DEBUG
			EnumerationDiagnostic::lightweightTreeTiming =
				Profile->Get("InternalHook", "TreeTiming", UINT()) != 0;
		#endif
		#if UNICODEHACK_PLUGIN_DEBUG
			SusieAM00::gImagePluginSummaryEnabled =
				Profile->Get("Debug", "PluginSummary", UINT()) != 0;
		#endif
		#if UNICODEHACK_STARTUP_DIAGNOSTICS
			// どの Leeyes とどの .spi で起きている報告かを特定するための記録。
			if( ::InterlockedCompareExchange(&gStartupDiagnosticEnabled, 0, 0) != 0 )
			{
				StartupInventory::LogHostBinary();
				StartupInventory::LogInjectedDll();
				StartupInventory::LogSpiInventory(ArchivePluginName.c_str());
				// 有効な設定を1行に残す（利用者に設定を聞かないため）。
				char config[512] = {};
				sprintf_s(config,
					"find_first=%u set_text=%u text_drawing=%u batch_threshold=%u"
					" delete_batch=%u add_sort=%u tree_mode=%u quiet_ms=%u"
					" video_thumb=%u archive_utf8=%u trace=%u watch=%u drag_hook=%d"
					" hooks_disabled=%d",
					Profile->Get("Option", "HookFindFirstFile", UINT(1)),
					Profile->Get("Option", "HookSetWindowText", UINT(1)),
					Profile->Get("Option", "HookTextDrawing", UINT(1)),
					Profile->Get("InternalHook", "FileMoveBatchThreshold", UINT(32)),
					Profile->Get("InternalHook", "FileMoveDeleteBatch", UINT(0)),
					Profile->Get("InternalHook", "FileMoveAddSortBatch", UINT(0)),
					Profile->Get("InternalHook", "FileMoveTreeBatchMode", UINT(2)),
					Profile->Get("InternalHook", "FileMoveTreeBatchQuietMs", UINT(300)),
					Profile->Get("InternalHook", "VideoThumbnail", UINT(1)),
					Profile->Get("InternalHook", "ArchiveUtf8Names", UINT(1)),
					Profile->Get("InternalHook", "Trace", UINT(0)),
					Profile->Get("Debug", "StartupWatch", UINT(0)),
					hookDragDiagnostics() ? 1 : 0,
					gDisableAllHooks ? 1 : 0);
				StartupDiagnosticLog("diagnostic_config", config);
				{
					std::string plugins;
					for( const auto& name : SusieAM00::ArchiveHookPlugins() )
					{
						if( !plugins.empty() ) plugins += ',';
						plugins += name;
						if( plugins.size() >= 300 ) { plugins += ",..."; break; }
					}
					char listDetail[512] = {};
					sprintf_s(listDetail, "count=%u list=[%s]",
						static_cast<unsigned>(SusieAM00::ArchiveHookPlugins().size()),
						plugins.empty() ? "none" : plugins.c_str());
					StartupDiagnosticLog("archive_hooks", listDetail);
				}
				Kernel32::hookProcessExit();
			}
		#endif
		}

		if( gDisableAllHooks )
		{
		#if UNICODEHACK_STARTUP_DIAGNOSTICS
			StartupDiagnosticLog("diagnostic_hooks", "disabled=1 reason=DisableAllHooks");
		#endif
		}
		else
		{
		if(Profile->Get( "Option", "HookFindFirstFile", 1 ) )
		{//��������L���ɂ���ƒZ���p�X�ŕ\������邽�ߏ��Ԃ��ς�����茩�h���Ďg���ɂ��������Ƀv���O�C����I�΂Ȃ�
			Kernel32::hookFindFirstFile();
			Kernel32::hookFindNextFile();
			Kernel32::hookFindClose();
		#if UNICODEHACK_PATH_DEBUG
			Kernel32::hookFindFirstFileW();
			Kernel32::hookFindNextFileW();
		#endif
		}
		{//���Ƀt�@�C���Ή��p
			Kernel32::hookCreateProcessA();
			Kernel32::hookShellExecute();
			Kernel32::hookCreateFileA();
			Kernel32::hookCreateFileW();
			Kernel32::hookCreateFile2();
			Kernel32::hookGetFileAttributesA();
			Kernel32::hookGetFileAttributesExA();
			Kernel32::hookGetFileAttributesW();
			Kernel32::hookGetFileAttributesExW();
			Kernel32::hookFileOperations();
		#if UNICODEHACK_PATH_DEBUG
			Kernel32::hookDirectoryWatchApis();
		#endif
		}
		if( Profile->Get("Option","HookSetWindowText",1 ) )
		{
			User32::hookSetWindowTextA();
		}
		User32::hookBackgroundActivation();
		#if UNICODEHACK_PATH_DEBUG
		User32::hookDiagnosticMessages();
		#endif
		if( Profile->Get("Option", "HookTextDrawing", 1) )
		{
			User32::hookTextDrawing();
		}
		//�p�X�Ɖ摜�t�@�C������Unicode�Ȃ炱�ꂾ���ł����邪���Ƀt�@�C�����ʖ�
		Shell32::hookSHBindToParent();
		#if UNICODEHACK_PATH_DEBUG
		Shell32::hookSHFileOperationA();
		Shell32::hookSHFileOperationW();
		#endif
		//���Ƀv���O�C�����t�b�N���邱�ƂŃv���O�C���{�̘M�炸�ɑΉ�
		SusieAM00::hookGetProcAddress();
		if( Profile->Get("Option","HookCreateMutex",1 ) )
		{//���d�N��������
			Kernel32::hookCreateMutexA();
		}
		Shell32::hookDragQueryFileW();
		Shell32::hookDragQueryFileA();
		}
		break;
	case DLL_THREAD_ATTACH:
		setlocale(LC_ALL, "Japanese_Japan.932");
		::CoInitialize(0);
		break;
	case DLL_THREAD_DETACH:
		::CoUninitialize();
		break;
	case DLL_PROCESS_DETACH:
		// ローダーロックは FreeLibrary でもプロセス終了でも保持される。ここでは
		// 「プロセス終了時 (lpReserved != NULL) は書き捨ての I/O をしない」という
		// 判断だけをしている。そのため通常の終了では計測サマリは残らず、値は失敗
		// レコードと進捗スナップショット（256MB/512MB ごと）側に残る。
		#if UNICODEHACK_STARTUP_DIAGNOSTICS
		// 例外も exit_process も残っていないのにログがここで終わっていれば、
		// 外部からの強制終了か fast-fail（ExitProcess を経ない終了）を疑う。
		StartupDiagnosticLog("process_detach",
			lpReserved != nullptr ? "reason=process_exit" : "reason=freelibrary");
		#endif
		if( lpReserved == nullptr )
		{
			LeeyesInternal::ShutdownAllocProbe();
			LeeyesInternal::ShutdownThumbnailProbe();
			LeeyesInternal::ShutdownWindowCapture();
		}
		#if UNICODEHACK_PLUGIN_DEBUG
		SusieAM00::StopImagePluginDiagnostics();
		#endif
		LeeyesInternal::RequestTraceStop();
		#if UNICODEHACK_PATH_DEBUG
			Kernel32::Perf::LogSummary();
		#endif
			Profile->Set("Archive","FileName",ArchivePluginName.c_str() );
		::CoUninitialize();
		break;
	}
	return TRUE;
}

// Call outside DllMain while the caller still holds a module reference. This
// routine joins diagnostic workers before releasing their pins; any hook
// teardown required for a full DLL unload remains a separate responsibility.
extern "C" __declspec(dllexport) BOOL WINAPI ShutdownLeeyesDiagnosticWorkers()
{
	#if UNICODEHACK_PLUGIN_DEBUG
	if( !SusieAM00::StopImagePluginDiagnosticsAndJoin() ) return FALSE;
	#endif
	return LeeyesInternal::StopTraceWorkerAndJoin() ? TRUE : FALSE;
}
