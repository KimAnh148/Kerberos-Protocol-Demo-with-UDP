# Kerberos Protocol Demo
Mô phỏng giao thức xác thực **Kerberos** trên mạng cục bộ, sử dụng **C# (.NET 8)**, giao tiếp qua **UDP**, mã hóa bằng **DES**.

## Cấu trúc dự án

```
KerberosDemo/
├── KerberosDemo.sln
├── Shared/
│   ├── DESHelper.cs       # Mã hóa DES
│   └── Messages.cs        # Định nghĩa các thông điệp Kerberos
├── KDC/
│   ├── KDC.csproj
│   └── Program.cs         # AS (port 8090) + TGS (port 8092)
├── Client/
│   ├── Client.csproj
│   └── Program.cs         # Client (port 8082)
└── ServiceServer/
    ├── ServiceServer.csproj
    └── Program.cs         # Dịch vụ in hoa (port 3000)
```

## Tài khoản demo (đã đăng ký sẵn trong KDC)

| Username | Password |
|----------|----------|
| pen123   | 123456   |
| alice    | alicepass|
| bob      | bobpass  |

Dịch vụ: `server1` (mật khẩu: `serverpass`)

---

## Luồng xác thực Kerberos (6 bước)

```
Client          KDC (AS)        KDC (TGS)       Service Server
  |                |                |                  |
  |-- AS_REQ ----->|                |                  |  (1) req-tgt
  |<-- AS_REP -----|                |                  |  (2) get-tgt [password]
  |                                 |                  |
  |-- TGS_REQ -------------------->|                  |  (3) req-tv
  |<-- TGS_REP --------------------|                  |  (4) get-tv
  |                                                    |
  |-- AP_REQ ---------------------------------------->|  (5) auth-v
  |-- SERVICE_REQ ----------------------------------->|  (6) sv-upper [data]
  |<-- SERVICE_REP -----------------------------------|
```

---

## Hướng dẫn chạy

### Bước 1: Mở KerberosDemo.sln trong Visual Studio 2022

### Bước 2: Chạy 3 project theo thứ tự (mỗi project trong 1 cửa sổ riêng)

**Cách 1 - Visual Studio:**
- Right-click Solution → Properties → Multiple startup projects
- Set Action = "Start" cho cả 3 project: KDC, ServiceServer, Client
- Nhấn F5

**Cách 2 - Command line (3 terminal riêng):**
```bash
# Terminal 1 - KDC
cd KDC && dotnet run

# Terminal 2 - ServiceServer
cd ServiceServer && dotnet run

# Terminal 3 - Client
cd Client && dotnet run
```

### Bước 3: Trong cửa sổ Client, gõ lần lượt:

```
req-tgt pen123 tgs1        # Yêu cầu TGT từ AS
get-tgt 123456             # Giải mã TGT bằng mật khẩu
req-tv server1             # Yêu cầu Service Ticket từ TGS
get-tv                     # Giải mã Service Ticket
auth-v                     # Xác thực với Service Server
sv-upper anhchaoem         # Gửi dữ liệu để in hoa
```

Kết quả: `Received [DATA]: To upper service: ANHCHAOEM`

---

## Giao thức

### Các cổng
- **8090** - KDC Authentication Server (AS)
- **8092** - KDC Ticket Granting Server (TGS)
- **8082** - Client (lắng nghe phản hồi)
- **3000** - Service Server

### Mã hóa DES
- Khóa DES 8 byte được dẫn xuất từ mật khẩu qua MD5
- Chế độ ECB, padding PKCS7
- Mã hóa đối xứng cho tất cả thông điệp nhạy cảm

### Các thông điệp chính
| Thông điệp | Hướng | Mã hóa bằng |
|-----------|-------|-------------|
| AS_REQ | Client → AS | Không |
| AS_REP | AS → Client | K_c (client key) |
| Ticket_TGS | (trong AS_REP) | K_tgs (TGS master key) |
| TGS_REQ + Authenticator | Client → TGS | K_c_tgs (session key) |
| TGS_REP | TGS → Client | K_c_tgs |
| Ticket_V | (trong TGS_REP) | K_v (service key) |
| AP_REQ + Authenticator | Client → Service | K_c_v (session key) |
| SERVICE_REQ data | Client → Service | K_c_v |
| SERVICE_REP data | Service → Client | K_c_v |

---

## Thử sai mật khẩu

```
req-tgt pen123 tgs1
get-tgt wrongpass          # Sẽ báo: Not valid response-tgt. Check your password.
get-tgt 123456             # Đúng mật khẩu
```
