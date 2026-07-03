import json
import time

from hyperloglog import HyperLogLog


def load_ip_addresses(filepath: str) -> list:
    ip_addresses = []
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            try:
                record = json.loads(line.strip())
                ip = record.get("remote_addr", "")
                if ip:
                    ip_addresses.append(ip)
            except (json.JSONDecodeError, AttributeError):
                continue
    return ip_addresses


def count_unique_exact(ip_list: list) -> tuple:
    start = time.perf_counter()
    unique_count = len(set(ip_list))
    elapsed = time.perf_counter() - start
    return unique_count, elapsed


def count_unique_hyperloglog(ip_list: list) -> tuple:
    hll = HyperLogLog(0.01)
    start = time.perf_counter()
    for ip in ip_list:
        hll.add(ip)
    unique_count = len(hll)
    elapsed = time.perf_counter() - start
    return unique_count, elapsed


def compare_methods(filepath: str) -> None:
    ip_list = load_ip_addresses(filepath)

    exact_count, exact_time = count_unique_exact(ip_list)
    hll_count, hll_time = count_unique_hyperloglog(ip_list)

    col1 = "Точний підрахунок"
    col2 = "HyperLogLog"

    print("\nРезультати порівняння:")
    print(f"{'':25} {col1:>20} {col2:>15}")
    print(f"{'Унікальні елементи':<25} {float(exact_count):>20.1f} {float(hll_count):>15.1f}")
    print(f"{'Час виконання (сек.)':<25} {exact_time:>20.2f} {hll_time:>15.2f}")


if __name__ == "__main__":
    log_path = r"D:\Education\GoIT\Neoversity\Tier1\Algorithms2\hw-05\goit-algo2-hw-05\data\lms-stage-access.log"
    compare_methods(log_path)
