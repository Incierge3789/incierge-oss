# ARCHITECTURE — 構成（このリポジトリのみ）

英語版 [`docs/architecture.md`](../architecture.md) の要点を日本語でまとめたもの。
このリポジトリに含まれるものだけを述べる。

```
src/incierge/
├── sandbox/    コマンドの語彙検査（Blocking Conditions 1〜5 の 5 種類。6・7 は別スクリプト）と sandbox MCP サーバ
├── broker/     git の index.lock 競合の仲裁（PID 生存確認つき）
├── adapter/    標準ライブラリだけの HTTP モデルアダプタ（Anthropic / OpenAI / Gemini / ローカル）
├── gate/       Rule 5（空判定・恒真対照）の pre-commit 検査
├── capacity/   6 ランナーの容量計画（計画を出力するだけで、何も起動しない）
├── review/     cross-review の起動可否判定（3 ラウンド上限・timeout 下限）
├── harness/    hook ディスパッチャと、各クライアント向け hook / MCP 設定の installer
├── guard/      Guard MCP サーバ（7 ツール）とハッシュ連鎖の decision_log.jsonl
├── loop/       desired-state の差分計算・slice token・Mahoraga 走査
├── kernel/     任意の Rust バイナリ呼び出し橋渡し（無ければ Python 実装で動く）
└── cli.py      `incierge` コマンド
crates/incierge-kernel/   diff-compute と mahoraga-scan の Rust 実装（任意）
scripts/                  走査器（scan_forensic）・各種 gate・テスト実行
docs/ ledger/ schema/     公開文書・否定結果の台帳・台帳のスキーマ
```

## 依存方向

- Python パッケージの実行時依存は標準ライブラリのみ（Rust crate は serde / serde_json / sha2 / hmac / hex に依存）。Rust kernel は任意で、無ければ同じ JSON を返す Python 実装が使われる。
- `guard` は `sandbox` と `gate` を使う。`harness` は `guard` と `sandbox` を使う。`kernel` は `loop` を使う。
- `sandbox` の検査は語彙（字句）レベルで、隔離境界ではない。限界は README の「What this does not claim」を参照。
