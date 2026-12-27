# bazelvet

零外部依赖的 **Bazel（`MODULE.bazel` / `WORKSPACE` / `.bazelrc`）** 归档哈希校验、构建沙箱隔离、远程缓存 TLS 与 Bzlmod 锁文件静态审计 CLI，纯 Go 1.22+ 标准库实现，内置 0–100 加固评分，支持 Table / JSON / SARIF 2.1.0 输出。

## 核心特性

- **零依赖离线秒级审计**：无需运行 Bazel，单文件二进制扫描 `MODULE.bazel`、`WORKSPACE` 与 `.bazelrc`。
- **14 条高信号规则（`BZ001`–`BZ014`）**：检测 `http_archive` 缺失 `sha256`/`integrity`、`--remote_header` 硬编码凭据、明文 `http://` 与 `grpc://` 远程缓存、关闭构建沙箱（`local`/`standalone`/`--sandbox_debug`）、未锁 SHA 的 `git_override`、`local_path_override`、`--lockfile_mode=off`、关闭严格 `action_env`、`--nocheck_visibility`、无哈希 `archive_override`、`--sandbox_writable_path` 与遗留 `WORKSPACE`。
- **CI 原生与行内抑制**：支持 `--format sarif` 对接 GitHub Code Scanning、`--fail-on` 门禁与 `# bazelvet:ignore`。

## 快速开始

```bash
go install github.com/zhaizhoux/bazelvet/cmd/bazelvet@latest
bazelvet --demo
bazelvet --format sarif --fail-on high . > bazelvet.sarif
```

## 开源协议

[MIT](LICENSE) — 完整规则表见 [README.md](README.md)。
