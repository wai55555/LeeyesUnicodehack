#include "../stdafx.h"
#include "hook_runtime.h"
#include "alloc_probe.h"
#include "delphi_bridge_x86.h"
#include "file_move_batch.h"
#include "target_resolver.h"
#include "thumbnail_probe.h"
#include "window_capture.h"
#include "trace_buffer.h"
#include "tree_notification_batch.h"

#include <atomic>
#include <stdio.h>
#include <stdlib.h>

extern HMODULE gInjectedModule;

namespace LeeyesInternal
{
namespace
{

std::atomic<LONG> gInitializationState(0);

bool GetTraceLogPath(char* path, size_t capacity)
{
	if( !path || capacity == 0 || !gInjectedModule ) return false;
	if( !::GetModuleFileNameA(gInjectedModule, path, static_cast<DWORD>(capacity)) ) return false;
	char* dot = strrchr(path, '.');
	if( !dot ) return false;
	strcpy_s(dot, capacity - static_cast<size_t>(dot - path), "_internal_trace.txt");
	return true;
}

void WriteInitializationStatus(const char* status, const char* detail)
{
	char path[MAX_PATH * 2] = {};
	if( !GetTraceLogPath(path, _countof(path)) ) return;
	FILE* log = nullptr;
	if( fopen_s(&log, path, "w") != 0 || !log ) return;
	fprintf(log, "internal_hook_status=%s detail=%s\n",
		status ? status : "unknown", detail ? detail : "");
	fclose(log);
}

int ReadInternalSetting(const char* name, int defaultValue)
{
	if( !gInjectedModule || !name ) return defaultValue;
	char modulePath[MAX_PATH * 2] = {};
	if( !::GetModuleFileNameA(gInjectedModule, modulePath, _countof(modulePath)) ) return defaultValue;
	char* dot = strrchr(modulePath, '.');
	if( !dot ) return defaultValue;
	strcpy_s(dot, MAX_PATH * 2 - (dot - modulePath), ".ini");
	return ::GetPrivateProfileIntA("InternalHook", name, defaultValue, modulePath);
}

// RedactPaths=1（共有前提のログ）では、生のパスを書く詳細ログを有効にしない。
// 設定を黙って無視すると混乱するので、起動診断が理由を1行残す。
extern "C" int StartupDiagnosticRedactPathsEnabled();

bool VerboseLogAllowed()
{
	return StartupDiagnosticRedactPathsEnabled() == 0;
}

bool ReadDisableAllHooksSetting()
{
	if( !gInjectedModule ) return false;
	// ANSI 変換を挟むと、CP932 で表せないパスで INI を読めない。
	wchar_t modulePath[MAX_PATH * 2] = {};
	if( !::GetModuleFileNameW(gInjectedModule, modulePath, _countof(modulePath)) ) return false;
	wchar_t* dot = wcsrchr(modulePath, L'.');
	if( !dot ) return false;
	const size_t remaining = _countof(modulePath) - static_cast<size_t>(dot - modulePath);
	if( remaining < 5 ) return false;
	wcscpy_s(dot, remaining, L".ini");
	return ::GetPrivateProfileIntW(L"Option", L"DisableAllHooks", 0, modulePath) != 0;
}

bool ReadTraceSetting()
{
	if( !VerboseLogAllowed() ) return false;
	return ReadInternalSetting("Trace", 0) != 0;
}

bool ReadLayoutTraceSetting()
{
	if( !VerboseLogAllowed() ) return false;
	return ReadInternalSetting("LayoutTrace", 0) != 0;
}

}

extern "C" void StartupDiagnosticLog(const char* stage, const char* detail);
extern "C" int StartupDiagnosticRedactPathsEnabled();
extern "C" void StartupDiagnosticRedactPathText(const char* text, char* out, size_t capacity);

extern "C" __declspec(dllexport) void WINAPI InitializeLeeyesInternalHooks()
{
	LONG expected = 0;
	if( ::InterlockedCompareExchange(reinterpret_cast<LONG*>(&gInitializationState), 1, expected) != expected )
		return;
	StartupDiagnosticLog("dll_attach_complete", "API hooks installed");
	StartupDiagnosticLog("internal_init_begin", "resolver pending");
	if( ReadDisableAllHooksSetting() )
	{
		// 振る舞いを変える内部フック（一覧・ツリー）も A/B では入れない。
		StartupDiagnosticLog("internal_init_complete", "disabled=hooks_off");
		gInitializationState.store(2, std::memory_order_release);
		return;
	}
	if( !VerboseLogAllowed() )
		StartupDiagnosticLog("diagnostic_redaction",
			"paths_not_logged=1 disabled=[path_debug,batch_log,tree_log,trace,alloc_probe,thumbnail_probe,window_capture]");
	#if UNICODEHACK_PLUGIN_DEBUG
	// 一時ファイルの作成先を確認するための記録（issue #12 の切り分け）。
	// プロセスの CWD / TEMP が書き込み可能かを、起動診断に1行残す。
	{
		char currentDirectory[MAX_PATH] = {};
		char tempPath[MAX_PATH] = {};
		::GetCurrentDirectoryA( MAX_PATH, currentDirectory );
		::GetTempPathA( MAX_PATH, tempPath );
		const char* tmpEnvironment = ::getenv( "TMP" ) ? ::getenv( "TMP" ) : "";
		char detail[4 * MAX_PATH] = {};
		if( StartupDiagnosticRedactPathsEnabled() )
		{
			// 共有前提のログなので、パスそのものではなく特徴だけを残す。
			char redactedCwd[512] = {};
			char redactedTemp[512] = {};
			StartupDiagnosticRedactPathText( currentDirectory, redactedCwd, _countof(redactedCwd) );
			StartupDiagnosticRedactPathText( tempPath, redactedTemp, _countof(redactedTemp) );
			sprintf_s( detail, "cwd=[%s] temp=[%s] tmp_set=%d",
				redactedCwd, redactedTemp, tmpEnvironment[0] ? 1 : 0 );
		}
		else
			sprintf_s( detail, "cwd=[%s] temp=[%s] tmp_env=[%s]",
				currentDirectory, tempPath, tmpEnvironment );
		StartupDiagnosticLog( "environment", detail );
	}
	#endif
	// Debug-only pixel probe for list thumbnails (issue #12).  Off by default.
	InstallThumbnailProbe();
	InstallWindowCapture();
	// Phase 0 measurement (default off, Debug only).  Reads inject_dll.ini and
	// installs nothing when AllocProbe=0.
	// The Phase 1 VA arena is disabled: the measured failure was a 3 MB
	// HeapAlloc, not a VirtualAlloc, so the arena never applied
	// (va_arena.h keeps the record and the reason).
	InstallAllocProbe();
	const bool traceEnabled = ReadTraceSetting();
	const bool batchEnabled = ReadInternalSetting("FileMoveBatch", 1) != 0;
	const bool listDeleteBatchEnabled = batchEnabled
		&& ReadInternalSetting("FileMoveDeleteBatch", 0) != 0;
	const bool listAddSortBatchEnabled = batchEnabled
		&& ReadInternalSetting("FileMoveAddSortBatch", 0) != 0;
	// Stage 4 (folder-tree notification batching) is enabled by default.
	// The legacy boolean keeps its meaning: an explicit FileMoveTreeBatch=0 still
	// disables it, and an explicit FileMoveTreeBatchMode always wins.
	int treeNotificationBatchMode = ReadInternalSetting("FileMoveTreeBatchMode", -1);
	if( treeNotificationBatchMode < 0 )
	{
		const int legacyTreeBatch = ReadInternalSetting("FileMoveTreeBatch", -1);
		treeNotificationBatchMode = legacyTreeBatch < 0 ? 2 : (legacyTreeBatch != 0 ? 2 : 0);
	}
	if( treeNotificationBatchMode < 0 || treeNotificationBatchMode > 2 ) treeNotificationBatchMode = 0;
	const bool treeNotificationBatchEnabled = treeNotificationBatchMode != 0;
	#if UNICODEHACK_PATH_DEBUG
	const bool treeTimingEnabled = ReadInternalSetting("TreeTiming", 0) != 0;
	#else
	const bool treeTimingEnabled = false;
	#endif
	if( !traceEnabled && !batchEnabled && !treeTimingEnabled && !treeNotificationBatchEnabled )
	{
		StartupDiagnosticLog("internal_init_complete", "trace=0 batch=0 tree_timing=0");
		gInitializationState.store(2, std::memory_order_release);
		return;
	}

	#if UNICODEHACK_PATH_DEBUG
	if( treeTimingEnabled )
	{
		const bool treeInstalled = InstallTreeTimingHook();
		StartupDiagnosticLog(treeInstalled ? "tree_timing_installed" : "tree_timing_failed", "diagnostic only");
	}
	#endif
	bool treeNotificationBatchInstalled = false;
	if( treeNotificationBatchEnabled && treeTimingEnabled )
		StartupDiagnosticLog("tree_batch_conflict", "TreeTiming diagnostic hook is active");
	else if( treeNotificationBatchEnabled )
	{
		const int quietInterval = ReadInternalSetting("FileMoveTreeBatchQuietMs", 300);
		treeNotificationBatchInstalled = quietInterval > 0
			&& InstallTreeNotificationBatch(static_cast<unsigned>(quietInterval),
				static_cast<unsigned>(treeNotificationBatchMode));
		StartupDiagnosticLog(treeNotificationBatchInstalled ? "tree_batch_installed" : "tree_batch_failed",
			treeNotificationBatchInstalled
				? (treeNotificationBatchMode == 1 ? "shadow comparison active" : "state-based tree updates active")
				: "original tree path remains active");
	}
	if( !traceEnabled && !batchEnabled )
	{
		const char* detail = treeNotificationBatchInstalled ? "trace=0 batch=0 tree_batch=1"
			: (treeTimingEnabled ? "trace=0 batch=0 tree_timing=1" : "trace=0 batch=0 tree_batch=0");
		StartupDiagnosticLog("internal_init_complete", detail);
		gInitializationState.store(2, std::memory_order_release);
		return;
	}

	ResolvedTargets targets;
	if( !ResolveTargets(targets, traceEnabled, batchEnabled) )
	{
		StartupDiagnosticLog("resolver_failed", targets.failure);
		if( traceEnabled ) WriteInitializationStatus("resolver_failed", targets.failure);
		gInitializationState.store(3, std::memory_order_release);
		return;
	}
	bool batchInstalled = false;
	if( batchEnabled )
	{
		DWORD threshold = static_cast<DWORD>(ReadInternalSetting("FileMoveBatchThreshold", 32));
		bool diagnosticLog = VerboseLogAllowed()
			&& ReadInternalSetting("FileMoveBatchLog", 0) != 0;
		ConfigureFileMoveBatch(threshold, diagnosticLog);
		ConfigureListDeleteBatch(listDeleteBatchEnabled);
		ConfigureListAddSortBatch(listAddSortBatchEnabled);
		if( InstallFileMoveBatchHooks(targets) )
		{
			batchInstalled = true;
			StartupDiagnosticLog("batch_hooks_installed", "file change hooks active");
		}
		else
		{
			StartupDiagnosticLog("batch_hook_failed", "hooks removed");
			RemoveFileMoveBatchHooks();
			ResetFileMoveBatchState();
			if( !traceEnabled )
			{
				gInitializationState.store(4, std::memory_order_release);
				return;
			}
		}
	}
	if( !traceEnabled )
	{
		StartupDiagnosticLog("internal_init_complete", batchInstalled
			? (treeNotificationBatchInstalled ? "batch=1 tree_batch=1" : "batch=1 tree_batch=0")
			: (treeNotificationBatchInstalled ? "batch=0 tree_batch=1" : "batch=0 tree_batch=0"));
		gInitializationState.store(batchInstalled || treeNotificationBatchInstalled ? 7 : 4, std::memory_order_release);
		return;
	}
	// Layout functions are a separate diagnostic probe. They are disabled by
	// default because they run on hot startup/list paths and must never become
	// an implicit part of the pass-through compatibility boundary.
	if( !ReadLayoutTraceSetting() )
	{
		targets.layoutRefresh = nullptr;
		targets.layoutUpdate = nullptr;
	}
	if( !InstallPassThroughHooks(targets) )
	{
		StartupDiagnosticLog("trace_hook_failed", "pass-through hooks removed");
		WriteInitializationStatus("hook_install_failed", "pass-through hook creation failed");
		RemovePassThroughHooks();
		gInitializationState.store(batchInstalled ? 7 : 4, std::memory_order_release);
		return;
	}
	if( !GetTraceBuffer().Start(targets, true) )
	{
		StartupDiagnosticLog("trace_start_failed", "trace buffer stopped");
		WriteInitializationStatus("trace_start_failed", "fixed trace buffer worker could not start");
		RemovePassThroughHooks();
		gInitializationState.store(batchInstalled ? 7 : 5, std::memory_order_release);
		return;
	}
	WriteInitializationStatus("hooks_started", "pass-through trace active");
	StartupDiagnosticLog("internal_init_complete", "trace=1");
	gInitializationState.store(6, std::memory_order_release);
}

void RequestTraceStop()
{
	GetTraceBuffer().RequestStop();
}

bool StopTraceWorkerAndJoin()
{
	return GetTraceBuffer().StopAndJoin();
}

}
