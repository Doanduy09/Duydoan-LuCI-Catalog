# Duydoan LuCI Catalog & ImageBuilder v3.0.0

Danh mục nguồn LuCI, bộ đóng gói **ImageBuilder mô-đun v3.0.0 (Mesh-first)** và cổng kiểm định chống phình gói (**Bloat Gate**) cho OpenWrt / ImmortalWrt.

## Kiến trúc đóng gói v3.0.0

- **3 chế độ modem**:
  - `doanduy` (mặc định đầy đủ 9 gói mô-đun `doanduy-modem-common` + `luci-app-doanduy-mesh` + các tab tùy chọn; hỗ trợ non-dialer SMS/ATI giữ `atinout`, `sms-tool`, `usb-modeswitch` và `AT_SERIAL_SUPPORT_PKGS`).
  - `proto` (`mbim`, `modemmanager`, `xmm`, `qmi`, `ncm`, `3g` — giữ Mesh + SMS/RF không cài trình quay số `duydoan5g`).
  - `none` (gỡ sạch WWAN, chỉ giữ Mesh + các module phi-WWAN người dùng chọn).
- **18 ImageBuilder tags** đồng bộ với `Doanduy09/Duydoan-IPQ-MDT` (gồm `ib-Duydoan-ZWRT-ZTE-ZX279133` và `ib-Duydoan-ZWRT-ZTE-ZX279132`).
- **Xác minh & Bảo mật**:
  - Xác thực chữ ký **Ed25519** cho `app-manifest/latest.json` trước khi tải gói `.apk`/`.ipk` mô-đun (giới hạn timeout & dung lượng 16 MiB/tệp, chỉ cho phép URL từ `Doanduy09/luci-app-doanduy-modem`).
  - **Bloat Gate** (`enforce_package_budget()`): xuất `package_counts` (`baseline`, `actual`, `delta`, `budget_max_delta`) xuyên suốt `evidence.json` → `custom-roms-index.json` → Debian 1-Click Relay.
- **Tài liệu & Chỉ mục**:
  - `catalog/discovery.json`, `catalog/builds.json`, `catalog/batch1-selection.json`, `catalog/custom-roms-index.json`.

## Kiểm thử & Đồng bộ

Chạy `python3 -B -m unittest -v` (gồm `test_jdc_image`, `test_custom_release`, `test_catalog`) và `python3 catalog.py` với GitHub CLI đã đăng nhập. Xem luồng phát hành tại `.github/workflows/custom-imagebuilder.yml` và `.github/workflows/request-custom-build.yml`.
