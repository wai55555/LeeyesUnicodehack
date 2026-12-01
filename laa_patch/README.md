# LAA パッチツール（Leeyes.exe / Large Address Aware）

32bit の `Leeyes.exe` に **LARGE_ADDRESS_AWARE (0x0020)** ビットを立てるだけのツールです。
ユーザーモードのアドレス空間が約 2GB → 約 4GB になり、`HeapAlloc` の大きな連続確保が
通りやすくなります（`doc/20261128_LARGE_LIST_MEMORY_ANALYSIS.md` §11 参照）。

## 使い方

```text
# 1) まず内容確認（書き込みません）
powershell -NoProfile -ExecutionPolicy Bypass -File laa_patch.ps1 -Path "C:\tool\leeyes\Leeyes.exe" -WhatIf

# 2) 適用（初回は Leeyes.exe.laa-backup と leeyes_laa_patch.txt を作成）
powershell -NoProfile -ExecutionPolicy Bypass -File laa_patch.ps1 -Path "C:\tool\leeyes\Leeyes.exe"

# 3) 元に戻す
powershell -NoProfile -ExecutionPolicy Bypass -File laa_patch.ps1 -Path "C:\tool\leeyes\Leeyes.exe" -Revert
```

## 安全策

- 32bit PE であること、MZ/PE シグネチャ、`e_lfanew` の妥当性を確認します。
- 変更するのは `IMAGE_FILE_HEADER.Characteristics` の 2 バイトだけです。
  書き込み前に **フラグ以外の全バイトが一致する**ことを確認し、書き込み後に
  LAA ビットが立っていることを再確認します。検証に失敗した場合は書き込みません。
- 適用前に `Leeyes.exe.laa-backup` を作り、`leeyes_laa_patch.txt` に
  元の SHA-256・Characteristics・適用日時を記録します。
- `-Revert` はバックアップの SHA-256 が記録と一致することを確認してから復元します。
- すでに LAA の場合は何も変更しません（`ALREADY PATCHED`）。

## 制限

- これは**上限を約2倍にするだけ**で、メモリ使用量そのものは減りません。
  1枚あたりの保持量が多いフォルダでは、2倍を超えたところで再び失敗します。
- 32bit プロセスで 3GB 以上のアドレスを使うため、ポインタの符号を仮定している
  コンポーネントがあると問題になる可能性があります。実使用（16,000枚の閲覧、
  ZIP 混在フォルダ、ツリー更新）では問題は出ていませんが、配布前に
  ZIP・ソート・ファイル移動・Unicode 名・終了の回帰確認を行ってください。
- 改造版 `Leeyes.exe` を配布する場合は、バックアップと復元手順、改造内容、
  ハッシュの記録が必要です（分析doc §5.4）。
