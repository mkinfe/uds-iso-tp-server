#ifndef UDS_CRC32_H
#define UDS_CRC32_H

#include <stdint.h>

/** CRC-32 (IEEE 802.3 / zlib). Start with 0, pass the previous result to continue. */
uint32_t uds_crc32(uint32_t crc, const uint8_t *data, uint32_t len);

#endif /* UDS_CRC32_H */
