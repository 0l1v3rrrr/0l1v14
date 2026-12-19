import sys


def main() -> int:
    print("[INFO] testing connection to the target URL")
    if "--tamper" in sys.argv:
        print("[INFO] sqlmap identified the following injection point(s) with a total of 42 HTTP(s) requests:")
        print("[INFO] Parameter: id (GET)")
        print("[INFO] back-end DBMS: SQLite")
        print("[INFO] available databases [1]:")
        print("[*] main")
        print("flag{waf_bypass}")
    else:
        print("[INFO] checking if the target is protected by some kind of WAF/IPS")
        print("[WARNING] GET parameter 'id' does not seem to be injectable")
        print("[CRITICAL] all tested parameters do not appear to be injectable.")
    print("[INFO] done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
