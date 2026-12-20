# AgentGuard by OpenNovaryn

![AgentGuard banner](../../assets/banner.svg)

[English](../../README.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md) · [日本語](README.ja.md) · [Tiếng Việt](README.vi.md)

Công cụ kiểm tra bảo mật cục bộ cho dự án lập trình bằng AI. Rà soát chỉ dẫn của agent, cấu hình MCP, skill và quy trình GitHub Actions trước khi cấp quyền truy cập kho mã.

## Cài đặt và chạy thử

Dùng Python 3.11 trở lên và chạy khối lệnh đầu tiên trong thư mục repo. Khối thứ hai là ví dụ khi không phát hiện vấn đề; thời gian thực tế tùy máy. Nếu không kích hoạt được môi trường ảo, chạy trực tiếp chương trình trong `.venv`.

```sh
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install .
agentguard --version
agentguard scan .
agentguard scan . --no-config --fail-on high
agentguard scan . --format sarif --output agentguard-report.sarif
agentguard audit mcp ./config.json
agentguard audit skill ./skills/example
agentguard audit workflow ./.github/workflows
agentguard rules list
agentguard rules show AG-SEC-001
agentguard doctor
agentguard init
```

```text
OpenNovaryn / AgentGuard

Scanned 1 file(s); 0 finding(s) across 0 rule(s).
Severity: CRITICAL 0, HIGH 0, MEDIUM 0, LOW 0, INFO 0
Duration: 0.001 s
```

## Phạm vi kiểm tra

Hỗ trợ tệp chỉ dẫn của Codex, Claude Code, Cursor và GitHub Copilot, cùng các cấu hình MCP, gói skill và workflow phổ biến. Công cụ tìm dấu hiệu lộ thông tin xác thực, lệnh nguy hiểm, chỉ dẫn đáng ngờ và các rủi ro từ cấu hình agent, skill, MCP hoặc workflow.

## Cấu hình và CI

Chạy `agentguard init` để tạo `agentguard.toml` mẫu. Với mã chưa đáng tin, dùng `--no-config` để bỏ qua cấu hình từ repo. Có bốn định dạng: terminal, JSON, SARIF và Markdown. Trên CI, dùng `agentguard scan . --no-config --fail-on high`: mã thoát 0 là không có phát hiện đạt ngưỡng, 1 là có phát hiện đạt ngưỡng, 2 là lượt quét chưa hoàn tất hoặc lỗi. Dùng `--fail-on off` nếu chỉ cần báo cáo.

**Dự án đang dùng:** tạo một mốc đã rà soát (baseline) để CI chỉ chặn phát hiện mới. Lấy mốc từ nhánh hoặc tệp tạo tác đáng tin cậy, không lấy từ PR đang quét. Xem [hướng dẫn baseline](../configuration.md#reviewed-baselines).

```sh
agentguard scan . --no-config --fail-on off --save-baseline ../agentguard-baseline.json
agentguard scan . --no-config --baseline ../agentguard-baseline.json --fail-on high
```

## Quyền riêng tư và giới hạn

Bộ quét chạy ngoại tuyến, không gửi dữ liệu sử dụng và không thực thi nội dung được quét. Báo cáo không in nguyên văn dòng nguồn hoặc giá trị thông tin xác thực. Cần kiểm tra thủ công các cảnh báo và phạm vi quét; không có cảnh báo không đồng nghĩa dự án an toàn. Nếu gặp lỗi, chạy `agentguard doctor`, kiểm tra đường dẫn rồi thử `--verbose`.

[Hướng dẫn cấu hình](../configuration.md) · [Đóng góp](../../CONTRIBUTING.md) · [Báo lỗi bảo mật](../../SECURITY.md) · [Lộ trình](../../ROADMAP.md)

[MIT](../../LICENSE) · [OpenNovaryn](https://github.com/OpenNovaryn)
