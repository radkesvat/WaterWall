#include "structure.h"

/* Retained plaintext records: one entry per TLS
 * application record as delivered by one SSL_read. Bounded by the pre-commit
 * limits before any copy is made. */

bool rdpserverRecordsAdd(rdpserver_records_t *r, const uint8_t *data, size_t length, const rdp_limits_t *limits)
{
    const size_t charge = ((length + 63U) & ~(size_t) 63U) + sizeof(rdpserver_record_t);
    if (length == 0 || r->count >= limits->precommit_entries || length > limits->precommit_bytes ||
        r->bytes > limits->precommit_bytes - length || charge > limits->precommit_charge ||
        r->charge > limits->precommit_charge - charge)
    {
        return false;
    }
    if (r->items == NULL)
    {
        r->capacity = limits->precommit_entries;
        r->items    = memoryAllocateZero(r->capacity * sizeof(*r->items));
    }
    uint8_t *copy = memoryAllocate(length);
    memoryCopy(copy, data, length);
    r->items[r->count++] = (rdpserver_record_t) {.data = copy, .length = length};
    r->bytes += length;
    r->charge += charge;
    return true;
}

void rdpserverRecordsFree(rdpserver_records_t *r)
{
    for (size_t i = 0; i < r->count; ++i)
    {
        wCryptoZero(r->items[i].data, r->items[i].length);
        memoryFree(r->items[i].data);
    }
    memoryFree(r->items);
    *r = (rdpserver_records_t) {0};
}
