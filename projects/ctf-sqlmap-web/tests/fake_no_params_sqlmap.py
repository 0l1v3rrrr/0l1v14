import sys


def main() -> int:
    print("[INFO] testing connection to the target URL")
    print(
        "[CRITICAL] no parameter(s) found for testing in the provided data "
        "(e.g. GET parameter 'id' in 'www.site.com/index.php?id=1'). "
        "You are advised to rerun with '--forms'"
    )
    if "--tamper" in sys.argv:
        print("[INFO] fallback should not have been started")
        print("flag{fallback_should_not_run}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
