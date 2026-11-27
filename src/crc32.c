#include "uds/crc32.h"

uint32_t uds_crc32(uint32_t crc, const uint8_t *data, uint32_t len)
{
    uint32_t c = ~crc;

    for (uint32_t i = 0u; i < len; i++) {
        c ^= (uint32_t)data[i];
        for (uint32_t bit = 0u; bit < 8u; bit++) {
            if ((c & 1u) != 0u) {
                c = (c >> 1u) ^ 0xEDB88320u;
            }
            else {
                c >>= 1u;
            }
        }
    }
    return ~c;
}
