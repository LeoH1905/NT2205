import time, csv, httpx, jwt, numpy as np

BASE_8001 = "http://" + "127.0.0.1:8001"
tok = jwt.encode({"sub": "buyer_bench", "role": "buyer", "dpop_jkt": "jkt_b"}, "demo", algorithm="HS256")
N = 100

def bench_mode(mode_name):
    latencies = []
    t_start = time.perf_counter()
    with httpx.Client() as client:
        for _ in range(N):
            t0 = time.perf_counter()
            r = client.post(f"{BASE_8001}/orders/checkout",
                json={"seller_id": "tenant_A", "amount": 100000, "pii_address": "Benchmark Address"},
                headers={"Authorization": f"Bearer {tok}", "X-DPoP-JKT": "jkt_b", "X-Mode": mode_name})
            assert r.status_code == 200, f"Loi {r.status_code}: {r.text}"
            latencies.append((time.perf_counter() - t0) * 1000)
    total_s = time.perf_counter() - t_start
    return {
        "mode": mode_name,
        "p50": round(float(np.percentile(latencies, 50)), 2),
        "p95": round(float(np.percentile(latencies, 95)), 2),
        "p99": round(float(np.percentile(latencies, 99)), 2),
        "req_per_sec": round(N / total_s, 2)
    }

results = [bench_mode("baseline"), bench_mode("nocache"), bench_mode("cache")]
base_p95 = results[0]["p95"]

with open("d6_performance.csv", "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=["mode", "p50", "p95", "p99", "req_per_sec", "p95_overhead_pct"])
    writer.writeheader()
    for row in results:
        row["p95_overhead_pct"] = round(((row["p95"] - base_p95) / base_p95) * 100, 2)
        writer.writerow(row)
        print(row)