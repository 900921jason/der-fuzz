/* libFuzzer harness: x509lite must never crash, hang or read out of bounds.
 * The input is copied to an exactly-sized heap buffer so ASan catches a 1-byte over-read. */
#include <stdlib.h>
#include <string.h>
#include "../src/x509lite.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uint8_t *buf = malloc(size ? size : 1);
    if (!buf) return 0;
    memcpy(buf, data, size);
    x5l_cert c;
    if (x5l_parse(buf, size, &c) == X5L_OK) {
        /* Touch every slice so an out-of-range pointer is caught here, not later. */
        volatile uint8_t sink = 0;
        x5l_slice s[] = {c.serial, c.tbs_sig_oid, c.sig_oid, c.issuer, c.subject,
                         c.spki_oid, c.spki_key, c.signature};
        for (size_t i = 0; i < sizeof s / sizeof s[0]; i++)
            for (size_t j = 0; j < s[i].len; j++) sink ^= s[i].p[j];
        for (int i = 0; i < c.n_dns; i++)
            for (size_t j = 0; j < c.dns[i].len; j++) sink ^= c.dns[i].p[j];
        (void)sink;
    }
    free(buf);
    return 0;
}
