# Duydoan LuCI Catalog

Workflow đồng bộ danh mục LuCI mỗi ngày và chạy được thủ công. Kho chỉ lưu metadata nguồn và kết quả do máy chủ build xác nhận. Recipe được nhận diện theo đường dẫn Makefile, do đó một thư mục xuất hiện trong danh mục là ứng viên để kiểm tra.

- `catalog/discovery.json` lưu tên gói, nguồn, commit và đường dẫn recipe. Tên có nhiều nguồn giữ đủ các lựa chọn để người bảo trì chọn nguồn phù hợp.
- `catalog/builds.json` lưu danh sách gói được máy chủ build xác nhận cho đúng bộ `target`, `profile`, `build_id` và SHA-256 của ImageBuilder.

## Đồng bộ nguồn và kết quả build

Chạy `python3 -m unittest -v` và `python3 catalog.py` với GitHub CLI đã đăng nhập. GitHub Actions dùng token của kho để lấy cây thư mục công khai và lưu catalog. Nội dung Makefile của kho upstream không được thực thi trong luồng đồng bộ.

Khi có bộ ImageBuilder và kho gói cùng bản phát hành, dịch vụ build cung cấp một endpoint JSON HTTPS cố định. Điền biến Actions `BUILD_CATALOG_URL` và tùy chọn secret `BUILD_CATALOG_TOKEN` nếu endpoint yêu cầu xác thực. Endpoint trả cấu trúc dưới đây. Các digest và commit trong ví dụ chỉ minh họa định dạng.

```json
{
  "schema": 1,
  "builds": [{
    "target": "qualcommax/ipq60xx",
    "profile": "jdcloud_re-cs-02",
    "build_id": "r0-b6025db",
    "imagebuilder_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "packages": [{
      "name": "luci-app-statistics",
      "version": "26.298.29275~c84adb9",
      "repo": "immortalwrt/luci",
      "commit": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "image_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "checks": {
        "dependency_resolution": true,
        "image_build": true,
        "manifest_contains_version": true
      }
    }]
  }]
}
```

Máy chủ build phải xác minh chỉ mục của kho gói, giải phụ thuộc và tự kiểm tra phiên bản thực tế trong manifest của ảnh thử. Catalog tin kết quả từ endpoint do chủ kho cấu hình. Một lượt đồng bộ thất bại giữ lại catalog từ lần chạy thành công gần nhất. Khi endpoint chưa được cấu hình, danh sách đã xác nhận ở trạng thái rỗng.

## Tích hợp Firmware Finder

Workflow xuất bản Firmware Finder có thể đọc `catalog/builds.json` bằng quyền đọc kho này rồi xuất bản một bản sao JSON cùng trang web. Trang chọn bản ghi khớp chính xác với bản firmware đang xem và chỉ hiển thị các gói đã xác nhận. Nếu không có bản ghi phù hợp, mục chọn app giữ ở trạng thái chưa hỗ trợ. Khi người dùng chọn nhiều app, máy chủ chạy lại bộ giải phụ thuộc cho tổ hợp đó trước khi đóng gói.
