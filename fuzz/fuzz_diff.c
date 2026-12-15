/* libFuzzer harness: differential against OpenSSL. Aborts (= a finding) when x509lite accepts
 * something OpenSSL rejects, or when both accept but extract different values.
 * "OpenSSL accepts, x509lite rejects" is counted but not fatal: x509lite is DER-strict by design. */
#include <stdio.h>
#include <stdlib.h>
#include "../src/oracle.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char why[256];
    int err;
    enum diff_kind k = oracle_compare(data, size, &err, why, sizeof why);
    if (k == DIFF_ONLY_LITE_OK || k == DIFF_FIELD_MISMATCH) {
        fprintf(stderr, "DIFFERENTIAL FINDING (%s): %s\n",
                k == DIFF_ONLY_LITE_OK ? "x509lite accepted, OpenSSL rejected" : "field mismatch", why);
        abort();
    }
    return 0;
}
