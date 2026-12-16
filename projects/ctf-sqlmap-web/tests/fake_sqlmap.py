import sys
import time


def main() -> int:
    print("[INFO] testing connection to the target URL")
    time.sleep(0.05)
    print(
        "[INFO] sqlmap identified the following injection point(s) with a total "
        "of 42 HTTP(s) requests:"
    )
    print("[INFO] Parameter: id (GET)")
    print("[INFO] back-end DBMS: SQLite")
    print("[INFO] available databases [1]:")
    print("[*] main")
    print("[INFO] fetching data...")
    print("+----+--------------------+")
    print("| id | value              |")
    print("+----+--------------------+")
    print("| 1  | flag{fake_demo_flag} |")
    print("+----+--------------------+")
    print("[INFO] done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

