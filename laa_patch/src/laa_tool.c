// LeeyesLAA - Leeyes.exe の LARGE_ADDRESS_AWARE ビットだけを切り替える小さなツール。
//
// 目的: 32bit の Leeyes が使えるユーザーモードアドレス空間を約 2GB から約 4GB にする。
//       メモリ使用量そのものは減らない（上限が約 2 倍になるだけ）。
//
// 方針:
//   - 変更するのは PE の IMAGE_FILE_HEADER.Characteristics にある LAA ビット (0x0020) のみ。
//   - 書き込み前に検証し、一時ファイルへ書いて読み直し、ReplaceFile で置換する。
//     置換前のファイルは Leeyes.exe.laa-backup として残す。
//   - 置換後にもう一度読み直して検証し、失敗したらバックアップから戻す。
//   - leeyes_laa_patch.txt に元/適用後の SHA-256 を記録する。
//   - 実行中の Leeyes は置換できないため、その場合は何も変更せず終了する。
//
// このファイルは Windows の素の Win32 API だけで書いている（パッキング・難読化・
// 動的コード生成・ネットワークアクセスは行わない）。

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <shellapi.h>
#include <wchar.h>
#include <string.h>

#define LAA_BIT        0x0020u
#define MACHINE_I386   0x014Cu
#define MAGIC_PE32     0x010Bu
#define MAX_FILE_SIZE  (64u * 1024u * 1024u)

#define APP_TITLE      L"Leeyes 表示上限ツール"
#define BACKUP_SUFFIX  L".laa-backup"
#define TEMP_SUFFIX    L".laa-new"
#define MANIFEST_NAME  L"leeyes_laa_patch.txt"

typedef struct PeInfo
{
    BOOL  valid;
    BOOL  is32bit;
    BOOL  isPe32;
    DWORD charsOffset;
    WORD  characteristics;
    BOOL  laa;
    const wchar_t* error;
} PeInfo;

static BOOL ReadWholeFile(const wchar_t* path, BYTE** data, DWORD* size)
{
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    LARGE_INTEGER length;
    if (!GetFileSizeEx(file, &length) || length.QuadPart <= 0 ||
        length.QuadPart > (LONGLONG)MAX_FILE_SIZE)
    {
        CloseHandle(file);
        return FALSE;
    }
    DWORD capacity = (DWORD)length.QuadPart;
    BYTE* buffer = (BYTE*)malloc(capacity);
    if (!buffer) { CloseHandle(file); return FALSE; }
    DWORD total = 0;
    while (total < capacity)
    {
        DWORD read = 0;
        if (!ReadFile(file, buffer + total, capacity - total, &read, NULL) || read == 0) break;
        total += read;
    }
    CloseHandle(file);
    if (total != capacity) { free(buffer); return FALSE; }
    *data = buffer;
    *size = capacity;
    return TRUE;
}

static PeInfo ParsePe(const BYTE* data, DWORD size)
{
    PeInfo info;
    ZeroMemory(&info, sizeof(info));
    if (size < 0x40) { info.error = L"ファイルが小さすぎます。"; return info; }
    if (data[0] != 'M' || data[1] != 'Z') { info.error = L"実行ファイル (MZ) ではありません。"; return info; }
    LONG peOffset = *(const LONG*)(data + 0x3C);
    if (peOffset < 0x40 || (DWORD)peOffset + 26 > size)
    {
        info.error = L"実行ファイルの形式が不正です。";
        return info;
    }
    const BYTE* pe = data + peOffset;
    if (pe[0] != 'P' || pe[1] != 'E' || pe[2] != 0 || pe[3] != 0)
    {
        info.error = L"実行ファイルの形式が不正です。";
        return info;
    }
    const WORD optionalSize = *(const WORD*)(pe + 20);
    const WORD sectionCount = *(const WORD*)(pe + 6);
    // PE32 の Optional Header は最低 96 バイト。宣言された大きさがファイル内に
    // 収まっていることも確認する（壊れたヘッダで読み進めない）。
    if (sectionCount < 1 || optionalSize < 96 ||
        (DWORD)peOffset + 24 + optionalSize > size)
    {
        info.error = L"実行ファイルの形式が不正です。";
        return info;
    }
    info.valid = TRUE;
    info.is32bit = (*(const WORD*)(pe + 4) == MACHINE_I386);
    info.isPe32 = (*(const WORD*)(pe + 24) == MAGIC_PE32);
    info.charsOffset = (DWORD)peOffset + 4 + 18;
    info.characteristics = *(const WORD*)(pe + 4 + 18);
    info.laa = (info.characteristics & LAA_BIT) != 0;
    if (!info.is32bit) info.error = L"32bit の Leeyes.exe ではありません。";
    else if (!info.isPe32) info.error = L"PE32 形式の Leeyes.exe ではありません。";
    return info;
}

static BOOL Sha256Hex(const BYTE* data, DWORD size, wchar_t* hex, size_t hexCount)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    PUCHAR object = NULL;
    BYTE digest[32];
    BOOL ok = FALSE;
    DWORD objectSize = 0, received = 0, digestSize = 0;

    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0) goto done;
    if (BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objectSize,
        sizeof(objectSize), &received, 0) < 0) goto done;
    object = (PUCHAR)malloc(objectSize);
    if (!object) goto done;
    if (BCryptCreateHash(algorithm, &hash, object, objectSize, NULL, 0, 0) < 0) goto done;
    if (BCryptHashData(hash, (PUCHAR)data, size, 0) < 0) goto done;
    if (BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH, (PUCHAR)&digestSize,
        sizeof(digestSize), &received, 0) < 0) goto done;
    if (digestSize != sizeof(digest)) goto done;
    if (BCryptFinishHash(hash, digest, sizeof(digest), 0) < 0) goto done;

    for (int i = 0; i < 32 && (size_t)(i * 2 + 2) < hexCount; ++i)
        swprintf_s(hex + i * 2, hexCount - (size_t)(i * 2), L"%02X", digest[i]);
    ok = TRUE;

done:
    if (hash) BCryptDestroyHash(hash);
    if (object) free(object);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    return ok;
}

static void JoinPath(wchar_t* out, size_t count, const wchar_t* base, const wchar_t* suffix)
{
    wcsncpy_s(out, count, base, _TRUNCATE);
    wcsncat_s(out, count, suffix, _TRUNCATE);
}

// 画面なしで動かすテスト用スイッチ（--apply / --revert / --check）の状態。
static BOOL g_silent = FALSE;

static void ShowError(const wchar_t* format, const wchar_t* detail)
{
    if (g_silent) return;
    wchar_t message[1024];
    swprintf_s(message, _countof(message), format, detail ? detail : L"");
    MessageBoxW(NULL, message, APP_TITLE, MB_OK | MB_ICONERROR);
}

static void Notify(const wchar_t* text)
{
    if (g_silent) return;
    MessageBoxW(NULL, text, APP_TITLE, MB_OK | MB_ICONINFORMATION);
}

static BOOL Ask(const wchar_t* text)
{
    if (g_silent) return TRUE;
    return MessageBoxW(NULL, text, APP_TITLE, MB_YESNO | MB_ICONQUESTION) == IDYES;
}

static BOOL AskWarning(const wchar_t* text)
{
    if (g_silent) return TRUE;
    return MessageBoxW(NULL, text, APP_TITLE, MB_YESNO | MB_ICONWARNING) == IDYES;
}

// ツールと同じフォルダ、または 1 つ上（laa_patch フォルダの中に置いた場合）の
// Leeyes.exe を対象にする。引数でファイルを渡した場合はそれを使う。
// Resolves an existing file to an absolute path.
static BOOL ResolveFile(const wchar_t* path, wchar_t* out, size_t count)
{
    DWORD attributes = GetFileAttributesW(path);
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY)) return FALSE;
    return GetFullPathNameW(path, (DWORD)count, out, NULL) != 0;
}

// Chooses the target.  An explicit path must be usable: if it is missing or a
// directory we fail instead of silently falling back to a different Leeyes.exe.
static BOOL FindTarget(wchar_t* out, size_t count, int argc, wchar_t** argv)
{
    if (argc >= 2 && argv[1] && argv[1][0])
        return ResolveFile(argv[1], out, count);

    wchar_t module[MAX_PATH];
    if (!GetModuleFileNameW(NULL, module, MAX_PATH)) return FALSE;
    wchar_t* slash = wcsrchr(module, L'\\');
    if (slash) *slash = 0;

    wchar_t candidate[MAX_PATH];
    swprintf_s(candidate, _countof(candidate), L"%s\\Leeyes.exe", module);
    if (ResolveFile(candidate, out, count)) return TRUE;
    swprintf_s(candidate, _countof(candidate), L"%s\\..\\Leeyes.exe", module);
    return ResolveFile(candidate, out, count);
}

static BOOL WriteManifest(const wchar_t* target, DWORD size,
    const wchar_t* originalHash, WORD originalChars,
    const wchar_t* patchedHash, WORD patchedChars,
    const wchar_t* backupPath, const wchar_t* backupHash)
{
    wchar_t directory[MAX_PATH];
    wcsncpy_s(directory, MAX_PATH, target, _TRUNCATE);
    wchar_t* slash = wcsrchr(directory, L'\\');
    if (slash) *slash = 0;

    wchar_t manifestPath[MAX_PATH];
    swprintf_s(manifestPath, _countof(manifestPath), L"%s\\%s", directory, MANIFEST_NAME);

    SYSTEMTIME now;
    GetLocalTime(&now);
    wchar_t line[2048];
    swprintf_s(line, _countof(line),
        L"leeyes_laa_patch_v3\r\n"
        L"target=%s\r\ntarget_size=%lu\r\n"
        L"original_sha256=%s\r\noriginal_characteristics=0x%04X\r\n"
        L"patched_sha256=%s\r\npatched_characteristics=0x%04X\r\n"
        L"backup=%s\r\nbackup_sha256=%s\r\n"
        L"applied_at=%04u-%02u-%02u %02u:%02u:%02u\r\n",
        target, (unsigned long)size,
        originalHash, (unsigned)originalChars,
        patchedHash, (unsigned)patchedChars,
        backupPath, backupHash,
        (unsigned)now.wYear, (unsigned)now.wMonth, (unsigned)now.wDay,
        (unsigned)now.wHour, (unsigned)now.wMinute, (unsigned)now.wSecond);

    HANDLE file = CreateFileW(manifestPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    int wideLength = (int)wcslen(line);
    int bytes = WideCharToMultiByte(CP_UTF8, 0, line, wideLength, NULL, 0, NULL, NULL);
    BOOL ok = FALSE;
    if (bytes > 0)
    {
        char* utf8 = (char*)malloc((size_t)bytes);
        if (utf8 && WideCharToMultiByte(CP_UTF8, 0, line, wideLength, utf8, bytes, NULL, NULL) == bytes)
        {
            DWORD written = 0;
            static const unsigned char bom[3] = { 0xEF, 0xBB, 0xBF };
            ok = WriteFile(file, bom, 3, &written, NULL) && written == 3;
            if (ok) ok = WriteFile(file, utf8, (DWORD)bytes, &written, NULL) && written == (DWORD)bytes;
        }
        if (utf8) free(utf8);
    }
    CloseHandle(file);
    return ok;
}

static BOOL ReplaceTarget(const wchar_t* target, const wchar_t* source, const wchar_t* backup)
{
    return ReplaceFileW(target, source, backup, REPLACEFILE_IGNORE_MERGE_ERRORS, NULL, NULL) != FALSE;
}

static int ApplyPatch(const wchar_t* target)
{
    BYTE* original = NULL;
    DWORD size = 0;
    if (!ReadWholeFile(target, &original, &size))
    {
        ShowError(L"ファイルを読み込めませんでした。\nLeeyes が起動中の場合は終了してから実行してください。\n\n%s", target);
        return 1;
    }
    PeInfo info = ParsePe(original, size);
    if (!info.valid || !info.is32bit || !info.isPe32)
    {
        ShowError(L"%s\n\nLeeyes.exe を指定してください。", info.error ? info.error : L"対象を確認できませんでした。");
        free(original);
        return 1;
    }
    if (info.laa)
    {
        free(original);
        Notify(L"この Leeyes はすでに設定済みです。\n変更の必要はありません。");
        return 0;
    }

    wchar_t backupPath[MAX_PATH];
    wchar_t tempPath[MAX_PATH];
    JoinPath(backupPath, MAX_PATH, target, BACKUP_SUFFIX);
    JoinPath(tempPath, MAX_PATH, target, TEMP_SUFFIX);

    wchar_t originalHash[65] = L"";
    wchar_t patchedHash[65] = L"";
    wchar_t backupHash[65] = L"";
    if (!Sha256Hex(original, size, originalHash, 65))
        wcscpy_s(originalHash, 65, L"(計算できません)");

    BYTE* patched = (BYTE*)malloc(size);
    if (!patched)
    {
        free(original);
        ShowError(L"メモリを確保できませんでした。\n\n%s", L"");
        return 1;
    }
    memcpy(patched, original, size);
    WORD newChars = (WORD)(info.characteristics | LAA_BIT);
    memcpy(patched + info.charsOffset, &newChars, sizeof(newChars));

    // フラグ以外が変化していないことを確認する。
    DWORD firstDiff = 0;
    for (DWORD i = 0; i < size; ++i)
    {
        if (patched[i] != original[i] && i != info.charsOffset && i != info.charsOffset + 1)
        {
            firstDiff = i + 1;
            break;
        }
    }
    if (firstDiff != 0)
    {
        free(patched); free(original);
        wchar_t detail[128];
        swprintf_s(detail, _countof(detail), L"offset=%lu", (unsigned long)firstDiff);
        ShowError(L"内部エラーのため中止しました (%s)。", detail);
        return 1;
    }
    if (!Sha256Hex(patched, size, patchedHash, 65))
        wcscpy_s(patchedHash, 65, L"(計算できません)");

    // 別のファイルのバックアップが残っている場合は取り違えを防ぐため確認する。
    BYTE* existingBackup = NULL;
    DWORD backupSize = 0;
    if (GetFileAttributesW(backupPath) != INVALID_FILE_ATTRIBUTES &&
        !ReadWholeFile(backupPath, &existingBackup, &backupSize))
    {
        free(patched); free(original);
        ShowError(L"既存のバックアップを読み込めませんでした。\n"
                  L"上書きを避けるため中止しました。\n\n%s", backupPath);
        return 1;
    }
    if (existingBackup != NULL)
    {
        BOOL same = (backupSize == size) && (memcmp(existingBackup, original, size) == 0);
        free(existingBackup);
        if (!same)
        {
            const wchar_t* warning =
                L"前に作られたバックアップが残っています。\n\n"
                L"これは別のバージョンの Leeyes.exe のものです。\n"
                L"上書きすると元に戻せなくなります。\n\n"
                L"このまま上書きしますか？";
            if (!AskWarning(warning))
            {
                free(patched); free(original);
                return 0;
            }
        }
    }

    // 一時ファイルへ書いて読み直し、内容を検証する。
    HANDLE out = CreateFileW(tempPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, NULL);
    if (out == INVALID_HANDLE_VALUE)
    {
        free(patched); free(original);
        ShowError(L"一時ファイルを作成できませんでした。\n書き込み権限を確認してください。\n\n%s", target);
        return 1;
    }
    DWORD written = 0;
    BOOL wroteOk = WriteFile(out, patched, size, &written, NULL) && written == size;
    CloseHandle(out);
    if (!wroteOk)
    {
        DeleteFileW(tempPath);
        free(patched); free(original);
        ShowError(L"一時ファイルへ書き込めませんでした。\n\n%s", target);
        return 1;
    }

    BYTE* verify = NULL;
    DWORD verifySize = 0;
    if (!ReadWholeFile(tempPath, &verify, &verifySize) || verifySize != size ||
        memcmp(verify, patched, size) != 0)
    {
        if (verify) free(verify);
        DeleteFileW(tempPath);
        free(patched); free(original);
        ShowError(L"書き込み内容の確認に失敗しました。\n変更していません。\n\n%s", target);
        return 1;
    }
    free(verify);

    if (!ReplaceTarget(target, tempPath, backupPath))
    {
        DWORD error = GetLastError();
        DeleteFileW(tempPath);
        free(patched); free(original);
        wchar_t detail[256];
        swprintf_s(detail, _countof(detail), L"error=%lu", (unsigned long)error);
        ShowError(L"ファイルを置き換えられませんでした。\n"
                  L"Leeyes が起動中の場合は終了してから実行してください。\n\n%s", detail);
        return 1;
    }

    // 置換後の再検証。失敗したらバックアップから戻す。
    BYTE* after = NULL;
    DWORD afterSize = 0;
    BOOL afterOk = ReadWholeFile(target, &after, &afterSize) && afterSize == size &&
        memcmp(after, patched, size) == 0;
    PeInfo afterInfo = after ? ParsePe(after, afterSize) : ParsePe(NULL, 0);
    if (after && afterOk && afterInfo.valid && afterInfo.laa)
    {
        free(after);
        if (ReadWholeFile(backupPath, &after, &afterSize))
        {
            Sha256Hex(after, afterSize, backupHash, 65);
            free(after);
        }
        const BOOL manifestWritten = WriteManifest(target, size, originalHash,
            info.characteristics, patchedHash, newChars, backupPath, backupHash);
        free(patched); free(original);
        if (!manifestWritten)
        {
            Notify(L"設定は変更しましたが、記録ファイル (leeyes_laa_patch.txt) を\n"
                L"作成できませんでした。\n\n"
                L"変更前のファイルは Leeyes.exe.laa-backup に残っています。\n"
                L"「元に戻す」もこのバックアップから実行できます。");
            return 0;
        }
        Notify(L"設定を変更しました。\n\n"
            L"次回 Leeyes を起動したときから、使えるメモリの上限が約 4GB になります。\n"
            L"元に戻すときは、このツールをもう一度実行して「元に戻す」を選んでください。");
        return 0;
    }

    if (after) free(after);
    wchar_t rollback[MAX_PATH];
    JoinPath(rollback, MAX_PATH, target, TEMP_SUFFIX);
    BOOL restored = CopyFileW(backupPath, rollback, FALSE);
    if (restored) restored = ReplaceFileW(target, rollback, NULL,
        REPLACEFILE_IGNORE_MERGE_ERRORS, NULL, NULL) != FALSE;
    DeleteFileW(rollback);
    free(patched); free(original);
    if (restored)
    {
        ShowError(L"変更後の確認に失敗したため、元に戻しました。\n\n%s", target);
    }
    else
    {
        ShowError(L"変更後の確認に失敗し、自動で元に戻すことにも失敗しました。\n"
                  L"次のファイルから手動で戻してください:\n%s", backupPath);
    }
    return 1;
}

static int RevertPatch(const wchar_t* target)
{
    wchar_t backupPath[MAX_PATH];
    JoinPath(backupPath, MAX_PATH, target, BACKUP_SUFFIX);

    if (GetFileAttributesW(backupPath) == INVALID_FILE_ATTRIBUTES)
    {
        Notify(L"元に戻すためのバックアップがありません。\n\n"
            L"このツールで変更した Leeyes.exe でのみ元に戻せます。");
        return 1;
    }

    BYTE* current = NULL;
    DWORD currentSize = 0;
    if (!ReadWholeFile(target, &current, &currentSize))
    {
        ShowError(L"ファイルを読み込めませんでした。\nLeeyes が起動中の場合は終了してから実行してください。\n\n%s", target);
        return 1;
    }
    PeInfo currentInfo = ParsePe(current, currentSize);

    BYTE* backup = NULL;
    DWORD backupSize = 0;
    if (!ReadWholeFile(backupPath, &backup, &backupSize))
    {
        free(current);
        ShowError(L"バックアップを読み込めませんでした。\n\n%s", backupPath);
        return 1;
    }
    PeInfo backupInfo = ParsePe(backup, backupSize);
    if (!backupInfo.valid || !backupInfo.is32bit || !backupInfo.isPe32 || backupInfo.laa)
    {
        free(current); free(backup);
        ShowError(L"バックアップの内容が正しくないため中止しました。\n\n%s", backupPath);
        return 1;
    }

    if (currentInfo.valid && !currentInfo.laa && currentSize == backupSize &&
        memcmp(current, backup, currentSize) == 0)
    {
        free(current); free(backup);
        Notify(L"この Leeyes はすでに元に戻っています。");
        return 0;
    }

    // 現在のファイルが「このバックアップから LAA ビットだけを変えたもの」でなければ、
    // 別のバージョンを上書きしないよう中止する。
    if (currentSize != backupSize || !currentInfo.valid || !currentInfo.laa)
    {
        free(current); free(backup);
        ShowError(L"この Leeyes.exe は、このツールで変更したものではありません。\n"
                  L"上書きを避けるため中止しました。\n\n%s", backupPath);
        return 1;
    }
    {
        BOOL sameExceptFlag = TRUE;
        for (DWORD index = 0; index < currentSize; ++index)
        {
            if (index == backupInfo.charsOffset || index == backupInfo.charsOffset + 1) continue;
            if (current[index] != backup[index]) { sameExceptFlag = FALSE; break; }
        }
        if (!sameExceptFlag)
        {
            free(current); free(backup);
            ShowError(L"現在の Leeyes.exe はバックアップと内容が異なります\n"
                      L"（このツールで変更したものではない可能性があります）。\n"
                      L"上書きを避けるため中止しました。\n\n%s", target);
            return 1;
        }
    }


    wchar_t tempPath[MAX_PATH];
    JoinPath(tempPath, MAX_PATH, target, TEMP_SUFFIX);
    if (!CopyFileW(backupPath, tempPath, FALSE))
    {
        free(current); free(backup);
        ShowError(L"一時ファイルを作成できませんでした。\n\n%s", target);
        return 1;
    }
    if (!ReplaceTarget(target, tempPath, NULL))
    {
        DWORD error = GetLastError();
        DeleteFileW(tempPath);
        free(current); free(backup);
        wchar_t detail[256];
        swprintf_s(detail, _countof(detail), L"error=%lu", (unsigned long)error);
        ShowError(L"ファイルを置き換えられませんでした。\n"
                  L"Leeyes が起動中の場合は終了してから実行してください。\n\n%s", detail);
        return 1;
    }

    BYTE* restored = NULL;
    DWORD restoredSize = 0;
    BOOL ok = ReadWholeFile(target, &restored, &restoredSize) &&
        restoredSize == backupSize && memcmp(restored, backup, backupSize) == 0;
    if (restored) free(restored);
    free(current); free(backup);

    if (!ok)
    {
        ShowError(L"元に戻した後の確認に失敗しました。\nバックアップは残しています。\n\n%s", backupPath);
        return 1;
    }
    Notify(L"設定を元に戻しました。");
    return 0;
}

// 画面を出さずに動かす（動作確認・自動化用）。
//   LeeyesLAA.exe --check  [Leeyes.exe]   LAA が立っていれば 0、立っていなければ 2
//   LeeyesLAA.exe --apply  [Leeyes.exe]   適用（成功 0 / 失敗 1）
//   LeeyesLAA.exe --revert [Leeyes.exe]   元に戻す（成功 0 / 失敗 1）
// 引数を省略した場合は、このツールと同じフォルダ（または 1 つ上）の Leeyes.exe を対象にする。
static int RunSilent(const wchar_t* mode, const wchar_t* explicitPath)
{
    wchar_t target[MAX_PATH];
    wchar_t* argv[2] = { NULL, (wchar_t*)explicitPath };
    if (!FindTarget(target, MAX_PATH, explicitPath ? 2 : 0, argv)) return 1;

    if (wcscmp(mode, L"check") == 0)
    {
        BYTE* data = NULL;
        DWORD size = 0;
        if (!ReadWholeFile(target, &data, &size)) return 1;
        PeInfo info = ParsePe(data, size);
        free(data);
        if (!info.valid || !info.is32bit || !info.isPe32) return 1;
        return info.laa ? 0 : 2;
    }
    if (wcscmp(mode, L"apply") == 0) return ApplyPatch(target);
    if (wcscmp(mode, L"revert") == 0) return RevertPatch(target);
    return 1;
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR commandLine, int show)
{
    (void)instance; (void)previous; (void)commandLine; (void)show;

    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    if (argc >= 2 && argv[1] && argv[1][0] == L'-')
    {
        const wchar_t* mode = argv[1] + 1;
        if (*mode == L'-') ++mode;
        if (wcscmp(mode, L"check") == 0 || wcscmp(mode, L"apply") == 0 ||
            wcscmp(mode, L"revert") == 0)
        {
            g_silent = TRUE;
            int result = RunSilent(mode, argc >= 3 ? argv[2] : NULL);
            LocalFree(argv);
            return result;
        }
    }

    wchar_t target[MAX_PATH];
    if (!FindTarget(target, MAX_PATH, argc, argv))
    {
        if (argv) LocalFree(argv);
        Notify(L"Leeyes.exe が見つかりませんでした。\n\n"
            L"このツールを Leeyes.exe と同じフォルダに置いて実行するか、\n"
            L"Leeyes.exe をこのツールのアイコンへドラッグ＆ドロップしてください。");
        return 1;
    }
    if (argv) LocalFree(argv);

    BYTE* data = NULL;
    DWORD size = 0;
    if (!ReadWholeFile(target, &data, &size))
    {
        ShowError(L"ファイルを読み込めませんでした。\nLeeyes が起動中の場合は終了してから実行してください。\n\n%s", target);
        return 1;
    }
    PeInfo info = ParsePe(data, size);
    if (!info.valid || !info.is32bit || !info.isPe32)
    {
        free(data);
        ShowError(L"%s\n\nLeeyes.exe を指定してください。", info.error ? info.error : L"対象を確認できませんでした。");
        return 1;
    }
    BOOL alreadyLaa = info.laa;
    free(data);

    wchar_t message[1024];
    if (alreadyLaa)
    {
        swprintf_s(message, _countof(message),
            L"対象: %s\n\n"
            L"現在の設定: 4GB（設定済み）\n\n"
            L"元に戻しますか？\n"
            L"（「いいえ」を選ぶと何も変更しません）", target);
    }
    else
    {
        swprintf_s(message, _countof(message),
            L"対象: %s\n\n"
            L"現在の設定: 2GB（未設定）\n\n"
            L"表示上限を 4GB に増やしますか？\n\n"
            L"元のファイルは Leeyes.exe%s として保存されます。\n"
            L"（「いいえ」を選ぶと何も変更しません）", target, BACKUP_SUFFIX);
    }
    if (!Ask(message)) return 0;

    if (alreadyLaa) return RevertPatch(target);
    return ApplyPatch(target);
}
