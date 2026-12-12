rule MemTruthPublicStrings {
    strings:
        $version = "GLIBC_2."
        $soname = "libc.so.6"
        $start = "__libc_start_main"
        $negative = "MemTruth.Negative.0a64b035375e43f8"
    condition:
        any of them
}
