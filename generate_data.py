import pandas as pd

# 1. 產生 auth_log.csv (身份驗證日誌)
auth_data = {
    "timestamp": ["2026-03-04 10:00:01", "2026-03-04 10:05:22", "2026-03-04 10:06:00"],
    "username": ["admin", "guest", "admin"],
    "source_ip": ["192.168.1.50", "10.0.0.15", "192.168.1.50"],
    "status": ["success", "failed", "success"],
    "device_id": ["server-01", "workstation-02", "db-01"]
}
pd.DataFrame(auth_data).to_csv("auth_log.csv", index=False)

# 2. 產生 netflow.csv (網路流量日誌)
netflow_data = {
    "timestamp": ["2026-03-04 10:01:00", "2026-03-04 10:07:15"],
    "src": ["192.168.1.50", "192.168.1.50"],
    "dst": ["8.8.8.8", "104.21.2.13"],
    "bytes_out": [512, 1048576],
    "bytes_in": [1024, 5242880],
    "duration": [2.5, 120.0],
    "proto": ["UDP", "TCP"],
    "src_port": [54321, 49152],
    "dst_port": [53, 443]
}
pd.DataFrame(netflow_data).to_csv("netflow.csv", index=False)

# 3. 產生 dns_log.csv (DNS 查詢日誌)
dns_data = {
    "timestamp": ["2026-03-04 10:00:55", "2026-03-04 10:07:10"],
    "query": ["google.com", "malicious-c2.com"],
    "response_ip": ["8.8.8.8", "104.21.2.13"],
    "ttl": [300, 60],
    "src": ["192.168.1.50", "192.168.1.50"],
    "dst": ["1.1.1.1", "1.1.1.1"],
    "rcode": ["NOERROR", "NOERROR"]
}
pd.DataFrame(dns_data).to_csv("dns_log.csv", index=False)

print("✅ 成功產生 auth_log.csv, netflow.csv, dns_log.csv 三個測試檔案！")