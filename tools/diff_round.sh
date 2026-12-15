#!/usr/bin/env bash
# One round of differential fuzzing; on a finding, print OpenSSL's reason for the new artifact.
cd "$(dirname "$0")/.."
T=${1:-300}
before=$(ls results/crashes-diff | wc -l)
ASAN_OPTIONS=detect_leaks=1 build/fuzz_diff corpus/diff corpus/seeds -max_len=16384 -max_total_time="$T" \
  -use_value_profile=1 -rss_limit_mb=0 -malloc_limit_mb=4096 -print_final_stats=1 \
  -artifact_prefix=results/crashes-diff/ > results/fuzz_diff.log 2>&1
code=$?
grep -E "stat::number_of_executed_units|cov:" results/fuzz_diff.log | tail -2
if [ "$(ls results/crashes-diff | wc -l)" -gt "$before" ]; then
  f=$(ls -t results/crashes-diff/* | head -1)
  grep -E "DIFFERENTIAL|ERROR: AddressSanitizer|runtime error|LeakSanitizer" results/fuzz_diff.log | head -3
  build/test_corpus "$f" | head -1
fi
echo "exit=$code"
