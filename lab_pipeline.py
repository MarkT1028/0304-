"""
Cybersecurity Data Analytics – Week 2 Lab
Log Normalization Pipeline (Completed Version)
Goal:
Input:  auth_log.csv, netflow.csv, dns_log.csv
Output: unified_security_dataset.csv
"""
import pandas as pd

# -----------------------------
# 1) Load logs
# -----------------------------
auth = pd.read_csv("auth_log.csv")
net  = pd.read_csv("netflow.csv")
dns  = pd.read_csv("dns_log.csv")

# -----------------------------
# 2) Timestamp normalization (UTC)
# -----------------------------
def to_utc(ts_series, assume_tz="Asia/Taipei"):
    ts = pd.to_datetime(ts_series, errors="coerce")
    if ts.dt.tz is None:
        ts = ts.dt.tz_localize(assume_tz).dt.tz_convert("UTC")
    else:
        ts = ts.dt.tz_convert("UTC")
    return ts

auth["timestamp"] = to_utc(auth["timestamp"])
net["timestamp"]  = to_utc(net["timestamp"])
dns["timestamp"]  = to_utc(dns["timestamp"])

# -----------------------------
# 3) Normalization functions
# -----------------------------
def normalize_auth(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    rename_map = {
        "source_ip": "src_ip",
        "source_address": "src_ip",
        "username": "user",
        "account_name": "user",
        "device": "host",
        "device_id": "host",
    }
    df = df.rename(columns={k: v for k, v in rename_map.items() if k in df.columns})
    
    out = pd.DataFrame({
        "timestamp": df["timestamp"],
        "event_type": "auth",
        "user": df.get("user"),
        "host": df.get("host"),
        "src_ip": df.get("src_ip"),
        "dst_ip": None,
        "src_port": None,
        "dst_port": None,
        "protocol": None,
        "action": "login",
        "status": df.get("status"),
        "bytes_sent": None,
        "bytes_received": None,
        "duration_sec": None,
        "dns_query": None,
        "dns_response_ip": None,
        "ttl": None,
        "vendor": df.get("vendor", "auth-system"),
    })
    return out

def normalize_netflow(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    rename_map = {
        "src": "src_ip",
        "dst": "dst_ip",
        "bytes_out": "bytes_sent",
        "bytes_in": "bytes_received",
        "duration": "duration_sec",
        "proto": "protocol",
    }
    df = df.rename(columns={k: v for k, v in rename_map.items() if k in df.columns})
    
    out = pd.DataFrame({
        "timestamp": df["timestamp"],
        "event_type": "netflow",
        "user": None,
        "host": df.get("host"),
        "src_ip": df.get("src_ip"),
        "dst_ip": df.get("dst_ip"),
        "src_port": df.get("src_port"),
        "dst_port": df.get("dst_port"),
        "protocol": df.get("protocol"),
        "action": "connect",
        "status": None,
        "bytes_sent": df.get("bytes_sent"),
        "bytes_received": df.get("bytes_received"),
        "duration_sec": df.get("duration_sec"),
        "dns_query": None,
        "dns_response_ip": None,
        "ttl": None,
        "vendor": df.get("vendor", "netflow"),
    })
    return out

def normalize_dns(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    rename_map = {
        "query": "dns_query",
        "domain": "dns_query",
        "response_ip": "dns_response_ip",
        "resolved_ip": "dns_response_ip",
        "src": "src_ip",
        "dst": "dst_ip",
    }
    df = df.rename(columns={k: v for k, v in rename_map.items() if k in df.columns})
    
    out = pd.DataFrame({
        "timestamp": df["timestamp"],
        "event_type": "dns",
        "user": None,
        "host": df.get("host"),
        "src_ip": df.get("src_ip"),
        "dst_ip": df.get("dst_ip"),
        "src_port": None,
        "dst_port": None,
        "protocol": "DNS",
        "action": "query",
        "status": df.get("rcode"),
        "bytes_sent": None,
        "bytes_received": None,
        "duration_sec": None,
        "dns_query": df.get("dns_query"),
        "dns_response_ip": df.get("dns_response_ip"),
        "ttl": df.get("ttl"),
        "vendor": df.get("vendor", "dns"),
    })
    return out

# -----------------------------
# 4) Run normalization
# -----------------------------
auth_norm = normalize_auth(auth)
net_norm  = normalize_netflow(net)
dns_norm  = normalize_dns(dns)

unified = pd.concat([auth_norm, net_norm, dns_norm], ignore_index=True)

# -----------------------------
# 5) Quality checks (required)
# -----------------------------
unified = unified.dropna(subset=["timestamp"])
unified = unified.sort_values("timestamp").reset_index(drop=True)

for c in ["bytes_sent", "bytes_received", "duration_sec", "ttl"]:
    if c in unified.columns:
        unified[c] = pd.to_numeric(unified[c], errors="coerce")

# -----------------------------
# 6) Save output
# -----------------------------
unified.to_csv("unified_security_dataset.csv", index=False)
print("Saved: unified_security_dataset.csv")
print(unified.head(10))