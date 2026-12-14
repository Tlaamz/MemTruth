"""Call the Volatility console entry point with the verifier's Python interpreter."""
if __name__ == "__main__":
    import sys
    from volatility3.cli import main

    if sys.platform == "win32":
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    main()
