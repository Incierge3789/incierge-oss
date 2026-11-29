# ADR-0003: 命名規約

- Status: Accepted

## Decision

| 名前 | 意味 |
|---|---|
| **incierge** | Python パッケージ名・CLI 名・リポジトリ名。個々の機能の名前ではない |
| **incierge-kernel** | 任意の Rust クレート（`crates/incierge-kernel`）。バイナリ名も同じ |
| `src/incierge/<name>/` | 機能ごとのサブパッケージ。役割を表す英単語 1 語（sandbox, broker, adapter, gate, capacity, review, harness, guard, loop, kernel） |

## 規則

1. 新しい機能は `src/incierge/` 直下に役割を表す英単語 1 語のサブパッケージとして足す。
2. CLI のサブコマンド名は、対応するサブパッケージの役割に合わせる（例外は `install-hooks`, `guard-mcp`）。
3. 用語の定義は 1 か所に置く。別の文書に写すと、更新されない 2 つ目の定義になる。
