/* crc32: IEEE 802.3 CRC-32 (reflected, poly 0xedb88320, init and final xor
 * 0xffffffff), computed bitwise; returns the 32-bit CRC zero-extended. */
#include "common.h"

ENTRY {
    uint32_t crc = 0xffffffffu;
    for (unsigned long i = 0; i < len; i++) {
        crc ^= mem[i];
        for (int k = 0; k < 8; k++) crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
    return (uint32_t)~crc;
}
