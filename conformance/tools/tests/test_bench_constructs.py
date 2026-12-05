"""conformance/tools/bench_constructs.py: the program's output line, the table and the checksum check."""
import bench_constructs as bc


def test_parse_output_reads_the_last_line():
    assert bc.parse_output("warming up\nseqRead 7 1000000 158004275\n") == {"kernel": "seqRead", "reps": 7, "n": 1000000, "checksum": 158004275}


def test_table_has_one_column_per_configuration_and_a_ratio():
    results = {"go": {"stock": {"seqRead": {"ns": 10.0, "n": 1_000_000, "reps": 5, "checksum": 1}},
                      "patched": {"seqRead": {"ns": 2.5, "n": 100_000, "reps": 5, "checksum": 1, "note": "timeout 300s at n=1,000,000"}}},
               "rs": {"stock": {"seqRead": {"ns": None, "n": 10_000, "error": "boom"}}}}
    rows = bc.table(results, 1_000_000).splitlines()
    assert rows[0] == "| Kernel | Unit | go stock | go patched | rs stock | go stock/patched |"
    assert rows[2] == "| seqRead | ns/element | 10 | 2.5 (n=100,000: timeout 300s at n=1,000,000) | fail (boom) | 4.0x |"
    assert rows[3].startswith("| arrayRead | ns/element | – | – | – | – |")
    assert bc.checksum_mismatches(results) == []
    results["go"]["patched"]["seqRead"].update(n=1_000_000, checksum=2)
    assert bc.checksum_mismatches(results) == ["seqRead: {('go', 'stock'): 1, ('go', 'patched'): 2}"]


def test_checksums_compare_within_one_size_only():
    results = {"go": {"stock": {"seqRead": {"ns": 1.0, "n": 1_000_000, "reps": 1, "checksum": 10}}},
               "rs": {"stock": {"seqRead": {"ns": 1.0, "n": 100_000, "reps": 1, "checksum": 1}}}}
    assert bc.checksum_mismatches(results) == []
