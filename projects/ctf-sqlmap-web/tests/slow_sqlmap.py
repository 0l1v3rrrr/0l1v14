import time


def main() -> int:
    print("[INFO] starting a deliberately slow fake sqlmap run", flush=True)
    time.sleep(30)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

