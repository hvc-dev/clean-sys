# `clean-sys`

Công cụ dọn dẹp hệ thống tự động, minh bạch và đặt an toàn lên hàng đầu (**Safety-First**) dành cho Ubuntu, viết bằng **Rust** với giao diện **CLI**, **TUI tương tác** (`ratatui`) và **tự động chạy ngầm** qua `systemd --user` timer.

---

## Tính năng chính

### Phân tầng rủi ro (Risk Tiers)
Mọi mục quét được đều gắn một mức rủi ro rõ ràng trước khi xử lý:

| Tầng | Ý nghĩa | Các hạng mục xử lý |
| :--- | :--- | :--- |
| **Tier 1 (Safe)** | An toàn tuyệt đối, có thể tự động dọn ngầm | Thumbnails & cache tạm (`~/.cache/thumbnails`, `mesa_shader_cache`, `fontconfig`), cache trình duyệt (Chrome, Chromium, Brave, Edge, Firefox — **không** đụng cookies/history), thùng rác quá hạn, file `/tmp` cũ thuộc user hiện tại, `journalctl --vacuum`, `apt-get clean`, các bản Snap cũ ở trạng thái `disabled` |
| **Tier 2 (Moderate)** | Cần xác nhận thủ công hoặc bật trong TUI/CLI | Gói APT dư cấu hình (`rc` -> `dpkg --purge`), Flatpak unused runtimes & dữ liệu `~/.var/app` thừa, Docker dangling images & build cache, cache công cụ dev (`npm`, `yarn`, `pnpm`, `pip`, `uv`, `cargo`, `go-build`, `gradle`), file cài đặt cũ trong `~/Downloads`, broken symlinks |
| **Tier 3 (Interactive)** | Chỉ báo cáo hoặc xem xét tương tác, không tự động xóa | Phát hiện ứng dụng ít dùng (APT, Snap, Flatpak kèm kiểm tra reverse dependencies), file dung lượng lớn (`ReportOnly`), file trùng lặp (`size` → partial `blake3` → full `blake3` đa luồng với `rayon`, giữ lại 1 bản gốc) |

### Cơ chế bảo vệ (Safety Guardrails)
- **Protected Paths & Subtrees**: Chặn cứng thao tác trên `/`, `/bin`, `/boot`, `/etc`, `/usr`, `/lib*`, `/var/lib/dpkg`, `/var/lib/apt`, thư mục gốc `$HOME` và các thư mục nhạy cảm (`.ssh`, `.gnupg`, `.config`, `.local/share/keyrings`, `Documents`, `Pictures`, `Videos`, `Music`, `Desktop`).
- **Command Allowlist**: Chỉ cho phép chạy các lệnh bảo trì đã kiểm duyệt chặt tham số (`apt-get clean|autoclean`, `dpkg --purge <pkg>`, `snap remove <pkg> --revision=<digits>`, `journalctl --vacuum-*`, `flatpak uninstall --unused -y`, `docker image|builder prune -f`).
- **Dry-run & Non-TTY Guard**: Hỗ trợ `--dry-run` toàn diện; chế độ chạy thủ công sẽ từ chối xóa nếu không có `--yes`, `--auto-safe` hoặc xác nhận tương tác.
- **Trash-first**: File cá nhân (`~/Downloads`, file trùng lặp, dữ liệu Flatpak thừa) ưu tiên chuyển vào FreeDesktop Trash (`~/.local/share/Trash`) thay vì xóa vĩnh viễn.
- **Unattended Background Safety**: Chế độ `auto-run` chạy dưới quyền user thường sẽ tự động bỏ qua các lệnh cần quyền root (`requires_root: true`) thay vì bật hộp thoại `pkexec` ngoài ý muốn, đồng thời gửi thông báo Desktop nhắc người dùng xem xét.

---

## Cài đặt & Build từ mã nguồn

### Yêu cầu hệ thống
- Ubuntu (đã kiểm thử trên Ubuntu 26.04 LTS; hỗ trợ sandbox CI trên Ubuntu 24.04)
- Rust toolchain (`rustc` & `cargo`)
- Tùy chọn runtime trên Ubuntu: `libnotify-bin` (`notify-send`), `systemd`, `policykit-1` / `polkitd` (`pkexec`)

### Build & Cài đặt
```bash
git clone <repo-url> clean-sys
cd clean-sys

# Cài binary `clean-sys` vào ~/.cargo/bin
cargo install --path crates/clean-sys-cli
```

---

## Hướng dẫn sử dụng

### 1. Quét hệ thống (chỉ đọc, không xóa)
```bash
# Quét toàn bộ các module (Tier 1..3)
clean-sys scan

# Chỉ quét các module cụ thể hoặc xuất JSON
clean-sys scan --module cache --module browser-cache
clean-sys scan --tier tier2 --json
```

**Danh sách module hỗ trợ (`--module`)**:
`cache`, `browser-cache`, `trash`, `temp`, `journal`, `apt`, `snap`, `flatpak`, `devtools`, `files`, `apps`

### 2. Dọn dẹp qua CLI
```bash
# Mô phỏng trước khi xóa (khuyến nghị)
clean-sys clean --auto-safe --dry-run
clean-sys clean --tier tier2 --dry-run

# Dọn nhóm an toàn Tier 1
clean-sys clean --auto-safe

# Dọn theo module cụ thể (có hỏi xác nhận)
clean-sys clean --tier tier2 --module devtools
```

### 3. Giao diện TUI tương tác
```bash
clean-sys tui
```

Phím tắt trong TUI:
- `↑` / `↓` hoặc `j` / `k`: Di chuyển lên/xuống
- `Tab` / `Enter` / `←` / `→`: Chuyển qua lại giữa khung **Modules** và **Items**
- `Space`: Chọn / bỏ chọn mục hoặc toàn bộ module
- `1`: Chỉ chọn nhóm an toàn **Tier 1** | `a`: Chọn tất cả | `n`: Bỏ chọn hết
- `r`: Quét lại hệ thống
- `d`: Chạy mô phỏng `--dry-run`
- `c`: Mở hộp thoại xác nhận dọn thật
- `q` / `Esc`: Thoát

### 4. Lập lịch tự động & Cảnh báo dung lượng đĩa
```bash
# Bật systemd --user timer chạy hàng tuần và cảnh báo khi ổ đĩa trống < 15%
clean-sys schedule enable --interval weekly --disk-threshold 15

# Các chu kỳ hỗ trợ: 6h, daily, weekly
clean-sys schedule status
clean-sys schedule disable

# Chạy thử luồng tự động (không xóa file và không gửi thông báo)
clean-sys auto-run --dry-run
```

### 5. Xem lịch sử dọn dẹp (Audit Log)
```bash
clean-sys history --limit 20
clean-sys history --json
```
Lịch sử được lưu dạng JSONL tại `~/.local/state/clean-sys/history.jsonl`.

### 6. Cấu hình & Whitelist
```bash
# Tạo file cấu hình mặc định tại ~/.config/clean-sys/config.toml
clean-sys config init
clean-sys config show
clean-sys config path
```

Ví dụ `~/.config/clean-sys/config.toml`:
```toml
[general]
trash_max_age_days = 30
temp_max_age_days = 7
downloads_max_age_days = 60
large_file_min_mb = 200
unused_app_days = 90
journal_max_age_days = 14
journal_max_size_mb = 200
disk_threshold_percent = 15
use_trash_for_user_files = true
extra_scan_dirs = []

[modules]
cache = true
browser_cache = true
trash = true
journal = true
apt = true
snap = true
temp = true
flatpak = true
devtools = true
files = true
apps = true

[whitelist]
paths = ["/home/user/.cache/keep-*"]
packages = ["firefox"]
```

---

## Cấu trúc Workspace

```text
clean-sys/
├── Cargo.toml                        # Workspace manifest
├── crates/
│   ├── clean-sys-core/               # Core engine, SafetyGuard, scanners, disk/history/notify/systemd
│   └── clean-sys-cli/                # Binary `clean-sys` (CLI + Ratatui TUI + cargo-deb metadata)
├── packaging/
│   ├── polkit/                       # PolicyKit .policy template
│   └── systemd/                      # Systemd user unit templates
└── tests/
    └── docker/Dockerfile             # Ubuntu 24.04 sandbox integration test
```

---

## Kiểm thử & Đóng gói `.deb`

```bash
# Chạy kiểm tra format, linter và toàn bộ test suite
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test

# Đóng gói file .deb (cần `cargo install cargo-deb`)
cargo deb -p clean-sys-cli
```

Hoặc chạy test trong container Ubuntu 24.04 cách ly:
```bash
docker build -f tests/docker/Dockerfile -t clean-sys-test .
```
