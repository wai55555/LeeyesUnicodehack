# LAA パッチツール（Leeyes.exe / Large Address Aware）

32bit の `Leeyes.exe` に **LARGE_ADDRESS_AWARE (0x0020)** ビットを立てるだけのツールです。
ユーザーモードのアドレス空間が約 2GB → 約 4GB になり、`HeapAlloc` の大きな連続確保が
通りやすくなります（`doc/20261128_LARGE_LIST_MEMORY_ANALYSIS.md` §11-§12 参照）。

**`Leeyes.exe` 本体を書き換えます。** 変更するのは PE ヘッダの 2 バイトだけで、
置換前のファイルは `Leeyes.exe.laa-backup` として残ります。

## 使い方

```text
# 1) 内容確認（書き込みません）
powershell -NoProfile -ExecutionPolicy Bypass -File laa_patch.ps1 -Path "C:\tool\leeyes\Leeyes.exe" -WhatIf

# 2) 適用（Leeyes を終了してから）
powershell -NoProfile -ExecutionPolicy Bypass -File laa_patch.ps1 -Path "C:\tool\leeyes\Leeyes.exe"

# 3) 元に戻す
powershell -NoProfile -ExecutionPolicy Bypass -File laa_patch.ps1 -Path "C:\tool\leeyes\Leeyes.exe" -Revert

# 4) 確認（適用済みなら ALREADY PATCHED、戻っていれば ALREADY REVERTED を表示して終了）
```

## 何をするか

1. 対象の検証: MZ / `PE\0\0` / `Machine=0x014C`（32bit）/ `Optional Header Magic=0x10B`（PE32）/
   セクション数。1つでも外れたら何も変更しません。
2. 変更は `IMAGE_FILE_HEADER.Characteristics` の LAA ビットのみ。**書き込み前に、
   フラグ以外の全バイトが一致する**ことを確認します（例: `0x818E -> 0x81AE`）。
3. 一時ファイルへ書いて**読み直しで検証**したあと、`File.Replace` で**アトミックに置換**します。
   置換前のファイルは `Leeyes.exe.laa-backup` に残ります。
4. 置換後に**もう一度読み直して**検証（LAA ビット・全バイト・SHA-256）。失敗したら
   バックアップから自動で元に戻します。
5. `leeyes_laa_patch.txt` に記録します:

   ```text
   tool=leeyes_laa_patch_v2
   target=...
   target_size=2381824
   original_sha256=AC69995A...     # 適用前
   original_characteristics=0x818E
   patched_sha256=DA52332E...      # 適用後
   patched_characteristics=0x81AE
   backup=...\Leeyes.exe.laa-backup
   backup_sha256=AC69995A...       # 適用前と一致するはず
   applied_at=2026-12-01T12:22:51
   ```

## 復元（-Revert）の安全策

- `leeyes_laa_patch.txt` と `Leeyes.exe.laa-backup` の両方が必要です。
- バックアップの SHA-256 が記録（`backup_sha256` / `original_sha256`）と一致することを確認。
- **現在の対象が「このツールでパッチしたファイル」か**（`patched_sha256` と一致するか）を確認。
  一致しない場合は中止します（`-Force` で続行可）。
- 復元も一時ファイル＋`File.Replace` で行い、復元後に SHA-256 と LAA ビットを再検証します。
- 既に戻っている場合は `ALREADY REVERTED` を表示して正常終了します。

## 失敗したときの挙動

| 状況 | 動作 |
|---|---|
| 32bit PE でない / PE32 でない | 変更しない |
| Leeyes が起動中でファイルがロック | 置換で失敗し、**対象は無変更**（一時ファイルは削除） |
| 別のファイルのバックアップが既にある | 中止（`-Force` で上書き可） |
| 既存マニフェストが別のファイルを記録 | 中止（`-Force` で上書き可） |
| 適用後の検証に失敗 | バックアップから自動復元してエラー終了 |

## 制限・注意

- これは**上限を約2倍にするだけ**で、メモリ使用量そのものは減りません。1枚あたりの保持量が多い
  フォルダでは、2倍を超えたところで再び失敗します。
- 32bit プロセスで 3GB 以上のアドレスを使うため、ポインタの符号を仮定しているコンポーネントが
  あると問題になる可能性があります。実使用（16,000枚の閲覧、ZIP 混在フォルダ、ツリー更新）では
  問題は出ていませんが、配布前に ZIP・ソート・ファイル移動・Unicode 名・終了の回帰確認を
  行ってください。
- LAA が効くのは **64bit Windows 上**です。32bit Windows では別途 `/3GB` ブート設定が必要で、
  このツールだけでは 4GB になりません。
- 改造版 `Leeyes.exe` を配布する場合は、バックアップと復元手順、改造内容、ハッシュの記録が
  必要です（分析doc §5.4）。
