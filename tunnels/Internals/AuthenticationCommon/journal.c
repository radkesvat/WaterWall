#include "journal.h"

#include "../../AuthenticationServer/common/private_file.h"
#include "loggers/network_logger.h"

/* Stable sibling lock spans replacement of the journal inode. A short tail
 * means the last append was interrupted. Corrupt complete records are never
 * interpreted as an interrupted append (which could erase accepted traffic). */
struct authentication_journal_s
{
    char  *path;
    int    lock;
    size_t size;
    bool   recovered, present, requires_replacement;
};

enum
{
    kJournalHeaderBytes = 12 + SHA256_DIGEST_SIZE
};

#ifdef OS_WIN
#define journalRead     _read
#define journalWrite    _write
#define journalSync     _commit
#define journalClose    _close
#define journalTruncate _chsize_s
#else
#define journalRead     read
#define journalWrite    write
#define journalSync     fsync
#define journalClose    close
#define journalTruncate ftruncate
#endif

static bool journalReadExact(int fd, uint8_t *bytes, uint32_t length)
{
    while (length != 0)
    {
        const int n = (int) journalRead(fd, bytes, length);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        bytes += n;
        length -= (uint32_t) n;
    }
    return true;
}

static bool journalWriteExact(int fd, const uint8_t *bytes, uint32_t length)
{
    while (length != 0)
    {
        const int n = (int) journalWrite(fd, bytes, length);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        bytes += n;
        length -= (uint32_t) n;
    }
    return true;
}

authentication_journal_t *authenticationJournalLock(const char *path)
{
    size_t length = strlen(path);
    if (length == 0 || length > SIZE_MAX - sizeof(".lock"))
        return NULL;
    char *lock_path = memoryAllocate(length + sizeof(".lock"));
    memoryCopy(lock_path, path, length);
    memoryCopy(lock_path + length, ".lock", sizeof(".lock"));
    uint64_t size;
    int      lock = authenticationserverPrivateLock(lock_path, true, false, &size);
    memoryFree(lock_path);
    if (lock < 0)
        return NULL;
    /* Do not silently replace a missing suffix of a managed checkpoint. */
    size   = 0;
    int fd = authenticationserverPrivateLock(path, false, false, &size);
    if ((fd < 0 && authenticationserverPrivateProbe(path) != kAuthenticationServerPrivateReadAbsent) ||
        (fd >= 0 && journalClose(fd) != 0) || size > kAuthenticationJournalSizeLimit)
    {
        journalClose(lock);
        return NULL;
    }
    authentication_journal_t *journal = memoryAllocateZero(sizeof(*journal));
    journal->path                     = stringDuplicate(path);
    journal->lock                     = lock;
    journal->size                     = (size_t) size;
    journal->present                  = fd >= 0;
    return journal;
}

bool authenticationJournalPresent(const authentication_journal_t *journal)
{
    return journal->present;
}

static bool journalReplay(int fd, size_t *size, authentication_journal_read_fn read_record, void *context)
{
    size_t used = 0;
    while (*size > used)
    {
        uint8_t        header[kJournalHeaderBytes];
        const uint32_t available = (uint32_t) min(*size - used, sizeof(header));
        if (! journalReadExact(fd, header, available) || memcmp(header, "WWJ1", min(available, 4U)) != 0)
            return false;
        if (available < sizeof(header))
            break;
        uint32_t length = GET_BE32(header + 4);
        if (length == 0 || length > kAuthenticationJournalRecordLimit || GET_BE32(header + 8) != ~length)
            return false;
        if (length > *size - used - kJournalHeaderBytes)
            break;

        sha256_hash_t digest;
        uint8_t      *bytes = memoryAllocate(length);
        bool          ok = journalReadExact(fd, bytes, length) && wCryptoSHA256(&digest, bytes, length) == kWCryptoOk &&
                  wCryptoEqual(digest.bytes, header + 12, SHA256_DIGEST_SIZE) && read_record != NULL &&
                  read_record(context, bytes, length);
        memorySecureZero(bytes, length);
        memoryFree(bytes);
        if (! ok)
            return false;
        used += kJournalHeaderBytes + length;
    }
    if (used != *size && (journalTruncate(fd, (int64_t) used) != 0 || journalSync(fd) != 0))
        return false;
    *size = used;
    return true;
}

bool authenticationJournalRecover(authentication_journal_t *journal, authentication_journal_read_fn read_record,
                                  void *context)
{
    assert(! journal->recovered);
    uint64_t size;
    int      fd = authenticationserverPrivateLock(journal->path, ! journal->present, ! journal->present, &size);
    if (fd < 0)
        return false;
    /* Resolve directory durability after creation or a previous process's
     * interrupted replacement before accepting a new transaction. */
    bool ok = size == journal->size && journalReplay(fd, &journal->size, read_record, context) &&
              authenticationserverPrivateSyncDirectory(journal->path);
    journal->present   = true;
    journal->recovered = journalClose(fd) == 0 && ok;
    return journal->recovered;
}

authentication_journal_t *authenticationJournalOpen(const char *path, authentication_journal_read_fn read_record,
                                                    void *context)
{
    authentication_journal_t *journal = authenticationJournalLock(path);
    if (journal != NULL && ! authenticationJournalRecover(journal, read_record, context))
    {
        authenticationJournalClose(journal);
        return NULL;
    }
    return journal;
}

void authenticationJournalClose(authentication_journal_t *journal)
{
    if (journal == NULL)
        return;
    if (journalClose(journal->lock) != 0)
        LOGW("Authentication: journal lock close failed");
    memoryFree(journal->path);
    memoryFree(journal);
}

size_t authenticationJournalSize(const authentication_journal_t *journal)
{
    return journal->size;
}

bool authenticationJournalRequiresReplacement(const authentication_journal_t *journal)
{
    return journal->requires_replacement;
}

static bool journalHeader(uint8_t *header, const uint8_t *record, size_t length)
{
    sha256_hash_t digest;
    if (record == NULL || length == 0 || length > kAuthenticationJournalRecordLimit ||
        wCryptoSHA256(&digest, record, length) != kWCryptoOk)
        return false;
    memoryCopy(header, "WWJ1", 4);
    PUT_BE32(header + 4, (uint32_t) length);
    PUT_BE32(header + 8, ~(uint32_t) length);
    memoryCopy(header + 12, digest.bytes, SHA256_DIGEST_SIZE);
    return true;
}

bool authenticationJournalAppend(authentication_journal_t *journal, const uint8_t *record, size_t length)
{
    assert(journal->recovered);
    uint8_t header[kJournalHeaderBytes];
    if (journal->requires_replacement || ! journalHeader(header, record, length) ||
        length + sizeof(header) > kAuthenticationJournalSizeLimit - journal->size)
        return false;
    uint64_t size;
    int      fd = authenticationserverPrivateLock(journal->path, false, false, &size);
    if (fd < 0)
        return false;
    bool committed = false;
    if (size == journal->size)
    {
        committed = journalWriteExact(fd, header, sizeof(header)) && journalWriteExact(fd, record, (uint32_t) length) &&
                    journalSync(fd) == 0;
        if (committed)
            journal->size += sizeof(header) + length;
        else if (journalTruncate(fd, (int64_t) size) != 0 || journalSync(fd) != 0)
        {
            /* The server must recover before any further mutation. A local
             * ledger can atomically replace the file from its retained state. */
            journal->requires_replacement = true;
        }
    }
    if (journalClose(fd) != 0)
        LOGW("Authentication: journal close failed after flush");
    return committed;
}

bool authenticationJournalReplace(authentication_journal_t *journal, const uint8_t *record, size_t length)
{
    assert(journal->recovered);
    uint8_t header[kJournalHeaderBytes];
    if (length != 0 && ! journalHeader(header, record, length))
        return false;
    size_t   size  = length == 0 ? 0 : sizeof(header) + length;
    uint8_t *bytes = memoryAllocate(size);
    if (length != 0)
    {
        memoryCopy(bytes, header, sizeof(header));
        memoryCopy(bytes + sizeof(header), record, length);
    }
    authenticationserver_private_file_t staged = {0};
    bool published = authenticationserverPrivateStage(&staged, journal->path, bytes, size) &&
                     authenticationserverPrivatePublish(&staged, journal->path, NULL);
    if (published)
    {
        journal->size                 = size;
        journal->requires_replacement = ! staged.directory_synced;
    }
    authenticationserverPrivateDiscard(&staged);
    memorySecureZero(bytes, size);
    memoryFree(bytes);
    return published && ! journal->requires_replacement;
}
