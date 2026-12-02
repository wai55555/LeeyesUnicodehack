#pragma once

// ===========================================================================
// 無効化（2026-12-01）。ファイルは記録として残し、コンパイルも実行もしない。
//
// これは Phase 1 の VA アリーナ PoC だった。狙いは「起動早期に連続 VA を予約し、
// サムネイル規模の VirtualAlloc をそこから払い出して断片化を外す」こと。
//
// 実測結果（doc/20261128_LARGE_LIST_MEMORY_ANALYSIS.md §10-§11）:
//   - 実ワークロード（16,000枚 PNG）で失敗していたのは VirtualAlloc ではなく
//     HeapAlloc(RtlAllocateHeap) 3,096,576 バイト（last_error=8）。
//   - アリーナの横取りは 12,742 枚中 16 回だけ。保持メモリは「大きな MEM_RESERVE と
//     明示アドレス MEM_COMMIT」で作られており、対象条件（lpAddress==NULL かつ
//     MEM_COMMIT）に一致しない。
//   - VaArena=1（1GB 予約）では 40,000 枚まで到達していた巡回が 12,742 枚で停止した
//     （予約がアドレス空間を圧迫し、壁が前倒しになる）。
//   - 失敗時の空きは合計 26MB／最大連続 1MB。断片化で失われているのは全体の約 1.3% で、
//     断片化対策では 20% 改善しない。壁は合計量（32bit 非 LAA の 2GB）。
//   - 有効化の代替として LAA（laa_patch/）で 16,000 枚が完走した。
//
// 再検討する場合の前提: VirtualAlloc ではなくヒープ側（2〜4MB クラス）を対象にする、
// 予約そのものをアリーナから払い出す、といった設計変更が必要。以下のコードはそのままでは
// 効果がないことが実測で確定している。
// ===========================================================================

#if 0


// Phase 1 PoC: contiguous VA arena for large allocations.
//
// Reserves one contiguous range early in process startup (before Leeyes' own
// entry point), then redirects VirtualAlloc / VirtualFree requests whose size
// falls inside the configured range into that range, using power-of-two size
// classes aligned to the 64 KB allocation granularity.  Everything else -- an
// explicit address, special flags, out-of-range sizes, arena exhaustion -- goes
// to the original API unchanged.
//
// Disabled by default.  [InternalHook] VaArena=0 installs no hooks at all, so the
// process keeps the original behaviour bit for bit.

#include <stdio.h>

namespace LeeyesInternal
{

// Reads inject_dll.ini, reserves the arena and installs the hooks.
// Returns true only when the arena is active.
bool InstallVaArena();

// Writes the final arena statistics (called from DLL_PROCESS_DETACH).
void ShutdownVaArena();

// Appends the arena statistics to an already open failure log.
void VaArenaAppendFailureSummary( FILE* log );

}

#endif  // 0
