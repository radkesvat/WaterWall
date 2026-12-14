#include "AuthenticationServer/api.h"
#include "private_file.h"
#include "store_internal.h"
#include "structure.h"

#include "loggers/network_logger.h"

typedef struct authenticationserver_backup_path_list_s
{
    char **items;
    size_t count;
    size_t capacity;
} authenticationserver_backup_path_list_t;

static char *authenticationserverCreateBackupPath(const char *db_path)
{
    static const char suffix[] = ".backup";

    size_t db_path_len = stringLength(db_path);
    size_t suffix_len  = sizeof(suffix) - 1U;
    if (UNLIKELY(db_path_len > SIZE_MAX - suffix_len - 1U))
        return NULL;
    char *backup_path = memoryAllocate(db_path_len + suffix_len + 1U);

    memoryCopy(backup_path, db_path, db_path_len);
    memoryCopy(backup_path + db_path_len, suffix, suffix_len + 1U);
    return backup_path;
}

static bool authenticationserverBuildUsersJson(authenticationserver_tstate_t *ts, bool portable, char **out,
                                               size_t *out_len)
{
    cJSON *json = usersToJson(&ts->store.users);
    if (UNLIKELY(json == NULL))
    {
        LOGE("AuthenticationServer: failed to build users JSON from in-memory database");
        return false;
    }

    bool  complete  = ts->storage == NULL || authenticationserverStoreWriteImage(ts, json, portable);
    char *json_text = complete ? cJSON_PrintBuffered(json, 4096, true) : NULL;
    authenticationserverWipeJsonStrings(json);
    cJSON_Delete(json);

    if (UNLIKELY(json_text == NULL))
    {
        LOGE("AuthenticationServer: failed to serialize users JSON");
        return false;
    }

    *out     = json_text;
    *out_len = stringLength(json_text);
    return true;
}

static bool authenticationserverWriteJsonFile(const char *path, const char *json_text, size_t json_len)
{
    if (UNLIKELY(! authenticationserverPrivateWrite(path, json_text, json_len)))
    {
        LOGE("AuthenticationServer: failed to write users database file \"%s\"", path);
        return false;
    }
    return true;
}

static const char *authenticationserverNormalBackupsModeName(authenticationserver_normal_backups_mode_t mode)
{
    switch (mode)
    {
    case kAuthenticationServerNormalBackupsHourly:
        return "hourly";
    case kAuthenticationServerNormalBackupsDaily:
        return "daily";
    case kAuthenticationServerNormalBackupsWeekly:
        return "weekly";
    default:
        return "disabled";
    }
}

static bool authenticationserverJoinPath(const char *dir, const char *name, char *out, size_t out_len)
{
    size_t      dir_len   = stringLength(dir);
    const char *separator = "";

    if (dir_len > 0U && ! filePathIsSeparator(dir[dir_len - 1U]))
    {
#ifdef OS_WIN
        separator = "\\";
#else
        separator = "/";
#endif
    }

    int written = snprintf(out, out_len, "%s%s%s", dir, separator, name);
    return written > 0 && (size_t) written < out_len;
}

static bool authenticationserverLocalTime(const time_t *now, struct tm *out)
{
#ifdef OS_UNIX
    return localtime_r(now, out) != NULL;
#else
    return localtime_s(out, now) == 0;
#endif
}

static bool authenticationserverNormalBackupPeriod(authenticationserver_normal_backups_mode_t mode, time_t now,
                                                   uint64_t *slot, char *period, size_t period_len)
{
    struct tm local_tm;
    if (UNLIKELY(! authenticationserverLocalTime(&now, &local_tm)))
    {
        return false;
    }

    int year  = local_tm.tm_year + 1900;
    int month = local_tm.tm_mon + 1;
    int day   = local_tm.tm_mday;

    switch (mode)
    {
    case kAuthenticationServerNormalBackupsHourly: {
        *slot = ((uint64_t) year * 1000000ULL) + ((uint64_t) month * 10000ULL) + ((uint64_t) day * 100ULL) +
                (uint64_t) local_tm.tm_hour;
        int written = snprintf(period, period_len, "%04d%02d%02d%02d", year, month, day, local_tm.tm_hour);
        return written > 0 && (size_t) written < period_len;
    }

    case kAuthenticationServerNormalBackupsDaily: {
        *slot       = ((uint64_t) year * 10000ULL) + ((uint64_t) month * 100ULL) + (uint64_t) day;
        int written = snprintf(period, period_len, "%04d%02d%02d", year, month, day);
        return written > 0 && (size_t) written < period_len;
    }

    case kAuthenticationServerNormalBackupsWeekly: {
        struct tm week_start_tm     = local_tm;
        int       days_since_monday = local_tm.tm_wday == 0 ? 6 : local_tm.tm_wday - 1;

        week_start_tm.tm_mday -= days_since_monday;
        week_start_tm.tm_hour  = 0;
        week_start_tm.tm_min   = 0;
        week_start_tm.tm_sec   = 0;
        week_start_tm.tm_isdst = -1;

        time_t week_start_ts = mktime(&week_start_tm);
        if (UNLIKELY(week_start_ts == (time_t) -1))
        {
            return false;
        }

        if (UNLIKELY(! authenticationserverLocalTime(&week_start_ts, &week_start_tm)))
        {
            return false;
        }

        year        = week_start_tm.tm_year + 1900;
        month       = week_start_tm.tm_mon + 1;
        day         = week_start_tm.tm_mday;
        *slot       = ((uint64_t) year * 10000ULL) + ((uint64_t) month * 100ULL) + (uint64_t) day;
        int written = snprintf(period, period_len, "%04d%02d%02d", year, month, day);
        return written > 0 && (size_t) written < period_len;
    }

    default:
        return false;
    }
}

static bool authenticationserverBuildNormalBackupPrefix(authenticationserver_tstate_t *ts, char *prefix,
                                                        size_t prefix_len)
{
    hash_t      db_path_hash = calcHashBytes(ts->db_path, stringLength(ts->db_path));
    const char *mode_name    = authenticationserverNormalBackupsModeName(ts->normal_backups_mode);
    const char *db_name      = filePathBaseName(ts->db_path);

    int written = snprintf(prefix,
                           prefix_len,
                           "authenticationserver-%s-%016llx-%s-",
                           db_name,
                           (unsigned long long) db_path_hash,
                           mode_name);
    if (written > 0 && (size_t) written < prefix_len)
    {
        return true;
    }

    written =
        snprintf(prefix, prefix_len, "authenticationserver-%016llx-%s-", (unsigned long long) db_path_hash, mode_name);
    return written > 0 && (size_t) written < prefix_len;
}

static bool authenticationserverBackupPathListAppend(authenticationserver_backup_path_list_t *list, const char *path)
{
    if (list->count == list->capacity)
    {
        if (UNLIKELY(list->capacity > SIZE_MAX / 2U))
            return false;
        size_t new_capacity = list->capacity == 0U ? 16U : list->capacity * 2U;
        if (UNLIKELY(new_capacity > SIZE_MAX / sizeof(*list->items)))
            return false;
        char **new_items = memoryReAllocate(list->items, sizeof(*new_items) * new_capacity);
        list->items      = new_items;
        list->capacity   = new_capacity;
    }

    list->items[list->count] = stringDuplicate(path);
    ++list->count;
    return true;
}

static void authenticationserverBackupPathListDestroy(authenticationserver_backup_path_list_t *list)
{
    for (size_t i = 0; i < list->count; ++i)
    {
        memoryFree(list->items[i]);
    }
    memoryFree(list->items);
}

static int authenticationserverCompareBackupPaths(const void *left, const void *right)
{
    const char *const *left_path  = left;
    const char *const *right_path = right;
    return stringCompare(*left_path, *right_path);
}

/* Only files named for a generated period belong to retention. Operator copies
 * can share both the database prefix and the .json extension. */
static bool authenticationserverIsNormalBackup(authenticationserver_normal_backups_mode_t mode, const char *prefix,
                                               const char *name)
{
    if (! stringStartsWith(name, prefix))
        return false;

    const char  *period = name + stringLength(prefix);
    const bool   hourly = mode == kAuthenticationServerNormalBackupsHourly;
    const size_t digits = hourly ? 10U : 8U;
    if (strspn(period, "0123456789") != digits || stringCompare(period + digits, ".json") != 0)
        return false;

    int year, month, day, hour = 0;
    if (sscanf(period, "%4d%2d%2d%2d", &year, &month, &day, &hour) != (hourly ? 4 : 3) || year == 0 || day == 0 ||
        day > daysOfMonth(month, year) || hour > 23)
        return false;
    if (mode != kAuthenticationServerNormalBackupsWeekly)
        return true;

    /* Weekly periods start on Mondays. Count Gregorian days from Monday,
     * 0001-01-01, independently of local DST rules and the host time_t range. */
    const int years = year - 1;
    int       days  = years * 365 + years / 4 - years / 100 + years / 400 + day - 1;
    for (int m = 1; m < month; ++m)
        days += daysOfMonth(m, year);
    return days % 7 == 0;
}

static bool authenticationserverMaybeCollectNormalBackupFile(authenticationserver_backup_path_list_t *list,
                                                             authenticationserver_tstate_t *ts, const char *prefix,
                                                             const char *name)
{
    if (! authenticationserverIsNormalBackup(ts->normal_backups_mode, prefix, name))
    {
        return true;
    }

    char path[MAX_PATH];
    if (UNLIKELY(! authenticationserverJoinPath(ts->normal_backups_path, name, path, sizeof(path))))
    {
        LOGW("AuthenticationServer: normal backup path is too long for \"%s\"", name);
        return true;
    }

    if (! isFile(path))
    {
        return true;
    }

    if (! authenticationserverPrivateRestrict(path))
    {
        LOGW("AuthenticationServer: could not restrict historical backup %s", path);
        return false;
    }

    return authenticationserverBackupPathListAppend(list, path);
}

static bool authenticationserverCollectNormalBackupFiles(authenticationserver_tstate_t *ts, const char *prefix,
                                                         authenticationserver_backup_path_list_t *list)
{
#ifdef OS_WIN
    char search_path[MAX_PATH];
    if (UNLIKELY(! authenticationserverJoinPath(ts->normal_backups_path, "*", search_path, sizeof(search_path))))
    {
        LOGW("AuthenticationServer: normal-backups-path \"%s\" is too long to prune", ts->normal_backups_path);
        return false;
    }

    WIN32_FIND_DATAA find_data;
    HANDLE           find_handle = FindFirstFileA(search_path, &find_data);
    if (find_handle == INVALID_HANDLE_VALUE)
    {
        if (GetLastError() == ERROR_FILE_NOT_FOUND)
        {
            return true;
        }
        LOGW("AuthenticationServer: failed to scan normal-backups-path \"%s\"", ts->normal_backups_path);
        return false;
    }

    do
    {
        if ((find_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
        {
            if (UNLIKELY(! authenticationserverMaybeCollectNormalBackupFile(list, ts, prefix, find_data.cFileName)))
            {
                FindClose(find_handle);
                return false;
            }
        }
    } while (FindNextFileA(find_handle, &find_data));

    FindClose(find_handle);
    return true;
#else
    DIR *dir = opendir(ts->normal_backups_path);
    if (UNLIKELY(dir == NULL))
    {
        LOGW("AuthenticationServer: failed to scan normal-backups-path \"%s\": %s",
             ts->normal_backups_path,
             strerror(errno));
        return false;
    }

    struct dirent *entry = NULL;
    while ((entry = readdir(dir)) != NULL)
    {
        if (UNLIKELY(! authenticationserverMaybeCollectNormalBackupFile(list, ts, prefix, entry->d_name)))
        {
            closedir(dir);
            return false;
        }
    }

    closedir(dir);
    return true;
#endif
}

static bool authenticationserverPruneNormalBackups(authenticationserver_tstate_t *ts, const char *prefix,
                                                   const char *current_path)
{
    authenticationserver_backup_path_list_t list = {0};

    if (UNLIKELY(! authenticationserverCollectNormalBackupFiles(ts, prefix, &list)))
    {
        authenticationserverBackupPathListDestroy(&list);
        return false;
    }

    if (list.count <= ts->normal_backups_count_limit)
    {
        authenticationserverBackupPathListDestroy(&list);
        return true;
    }

    qsort(list.items, list.count, sizeof(*list.items), authenticationserverCompareBackupPaths);

    size_t remove_count = list.count - (size_t) ts->normal_backups_count_limit;
    bool   ok           = true;
    for (size_t i = 0; i < list.count && remove_count != 0; ++i)
    {
        if (stringCompare(list.items[i], current_path) == 0)
            continue;
        if (UNLIKELY(remove(list.items[i]) != 0))
        {
            LOGW("AuthenticationServer: failed to remove expired normal backup \"%s\": %s",
                 list.items[i],
                 strerror(errno));
            ok = false;
            break; /* Retain later periods and retry this oldest deletion. */
        }
        else
        {
            --remove_count;
            LOGD("AuthenticationServer: removed expired normal backup \"%s\"", list.items[i]);
        }
    }

    authenticationserverBackupPathListDestroy(&list);
    return ok;
}

static bool authenticationserverMaybeWriteNormalBackup(authenticationserver_tstate_t *ts, const char *json_text,
                                                       size_t json_len)
{
    if (ts->normal_backups_mode == kAuthenticationServerNormalBackupsDisabled)
    {
        return true;
    }

    const uint64_t monotonic_ms = getHRTimeUs() / 1000U;
    if (ts->normal_backups_retry_pending && monotonic_ms < ts->normal_backups_retry_at_ms)
        return true;
    /* Failed optional writes retry at most once per minute, independently of
     * primary saves. A successful write commits its slot even if pruning fails. */
    ts->normal_backups_retry_pending = true;
    ts->normal_backups_retry_at_ms   = monotonic_ms + 60U * 1000U;

    time_t now = time(NULL);
    if (UNLIKELY(now == (time_t) -1))
    {
        LOGW("AuthenticationServer: failed to read wall-clock time for normal backup");
        return false;
    }

    uint64_t slot = 0;
    char     period[32];
    if (UNLIKELY(! authenticationserverNormalBackupPeriod(ts->normal_backups_mode, now, &slot, period, sizeof(period))))
    {
        LOGW("AuthenticationServer: failed to calculate normal backup period");
        return false;
    }

    if (ts->normal_backups_last_slot == slot)
    {
        ts->normal_backups_retry_pending = false;
        return true;
    }

    char prefix[512];
    if (UNLIKELY(! authenticationserverBuildNormalBackupPrefix(ts, prefix, sizeof(prefix))))
    {
        LOGW("AuthenticationServer: failed to build normal backup filename prefix");
        return false;
    }

    char filename[640];
    int  written = snprintf(filename, sizeof(filename), "%s%s.json", prefix, period);
    if (UNLIKELY(written <= 0 || (size_t) written >= sizeof(filename)))
    {
        LOGW("AuthenticationServer: normal backup filename is too long");
        return false;
    }

    char path[MAX_PATH];
    if (UNLIKELY(! authenticationserverJoinPath(ts->normal_backups_path, filename, path, sizeof(path))))
    {
        LOGW("AuthenticationServer: normal backup path is too long for \"%s\"", filename);
        return false;
    }

    if (UNLIKELY(! authenticationserverWriteJsonFile(path, json_text, json_len)))
    {
        return false;
    }

    ts->normal_backups_last_slot     = slot;
    ts->normal_backups_retry_pending = false;
    if (UNLIKELY(! authenticationserverPruneNormalBackups(ts, prefix, path)))
    {
        LOGW("AuthenticationServer: normal backup was saved but history pruning failed; pruning will retry with the "
             "next snapshot");
    }

    LOGD("AuthenticationServer: wrote normal %s backup \"%s\"",
         authenticationserverNormalBackupsModeName(ts->normal_backups_mode),
         path);
    return true;
}

typedef enum authenticationserver_load_result_e
{
    kAuthenticationServerLoadValid,
    kAuthenticationServerLoadMissing,
    kAuthenticationServerLoadResourceFailure,
    kAuthenticationServerLoadMalformed,
    kAuthenticationServerLoadPolicyFailure
} authenticationserver_load_result_t;

typedef struct authenticationserver_database_candidate_s
{
    users_t users;
    bool    initialized;
    char   *bytes;
    size_t  length;
} authenticationserver_database_candidate_t;

static void authenticationserverCandidateDestroy(authenticationserver_database_candidate_t *candidate)
{
    if (candidate->initialized)
        usersDestroy(&candidate->users);
    memorySecureZero(candidate->bytes, candidate->length);
    memoryFree(candidate->bytes);
}

static authenticationserver_load_result_t authenticationserverLoadUsersFromPath(
    authenticationserver_tstate_t *ts, const char *path, authenticationserver_database_candidate_t *candidate)
{
    const authenticationserver_private_read_result_t read =
        authenticationserverPrivateReadForLoad(path, &candidate->bytes, &candidate->length);
    if (read == kAuthenticationServerPrivateReadAbsent)
        return kAuthenticationServerLoadMissing;
    if (read != kAuthenticationServerPrivateReadSuccess)
    {
        LOGE("AuthenticationServer: users database read failed for \"%s\"; preserving database files", path);
        return kAuthenticationServerLoadResourceFailure;
    }
    /* Parse the complete owned byte span; retain malformed source bytes until
     * a validated backup and a successfully closed private archive exist. */
    /* Some editors add one UTF-8 signature. Only the database reader accepts
     * it; keep the original span intact for an exact corruption archive. */
    const size_t           bom = candidate->length >= 3 && memcmp(candidate->bytes, "\xef\xbb\xbf", 3) == 0 ? 3U : 0U;
    config_lexical_error_t error;
    cJSON                 *json = configLexicalParseBoundedWithError(candidate->bytes + bom,
                                                     candidate->length - bom,
                                                     CJSON_NESTING_LIMIT,
                                                     SIZE_MAX,
                                                     authenticationserverWipeJsonStrings,
                                                     &error);
    if (json == NULL)
    {
        LOGW("AuthenticationServer: users database \"%s\" is malformed: %s at byte %zu",
             path,
             error.category,
             error.offset + bom);
        return kAuthenticationServerLoadMalformed;
    }
    authenticationserver_load_result_t result = kAuthenticationServerLoadResourceFailure;
    candidate->initialized                    = usersCreate(&candidate->users);
    if (candidate->initialized)
    {
        users_json_diagnostic_t   diagnostic;
        const users_json_result_t imported =
            usersFeedJsonRequiredIdsResultDetailed(&candidate->users, json, &diagnostic);
        if (imported != kUsersJsonOk)
        {
            if (diagnostic.entry_index == SIZE_MAX)
                LOGW("AuthenticationServer: database \"%s\" import refused: %s (container)", path, diagnostic.reason);
            else
                LOGW("AuthenticationServer: database \"%s\" import refused at entry %zu, id=%" PRIu64 ": %s",
                     path,
                     diagnostic.entry_index,
                     diagnostic.id,
                     diagnostic.reason);
        }
        if (imported == kUsersJsonOk)
        {
            result = usersValidateStructure(&candidate->users) ? kAuthenticationServerLoadValid
                                                               : kAuthenticationServerLoadMalformed;
            for (size_t i = 0; result == kAuthenticationServerLoadValid && i < usersCount(&candidate->users); ++i)
            {
                const user_t              *user = usersGetAtConst(&candidate->users, i);
                size_t                     bytes;
                const user_public_result_t measured = userMeasureExportUpperBound(user, &bytes);
                if (measured != kUserPublicOk || bytes > ts->max_user_export_bytes)
                {
                    LOGE("AuthenticationServer: database user id=%" PRIu64
                         " rejected: user-too-large (export limit=%zu bytes); preserving database files",
                         user->id,
                         ts->max_user_export_bytes);
                    result = kAuthenticationServerLoadPolicyFailure;
                }
            }
        }
        else if (imported == kUsersJsonInvalid)
            result = kAuthenticationServerLoadMalformed;
    }
    if (result == kAuthenticationServerLoadValid && ts->storage != NULL &&
        ! authenticationserverStoreReadImage(ts, &candidate->users, json))
    {
        LOGE("AuthenticationServer: invalid account checkpoint or missing lineage, preserving files");
        result = kAuthenticationServerLoadPolicyFailure;
    }
    authenticationserverWipeJsonStrings(json);
    cJSON_Delete(json);
    if (result == kAuthenticationServerLoadResourceFailure)
        LOGE("AuthenticationServer: users database construction failed for \"%s\"; preserving database files", path);
    else if (result == kAuthenticationServerLoadMalformed)
        LOGW("AuthenticationServer: users database \"%s\" has invalid accounts or required IDs", path);
    return result;
}

/* Caller holds state_lock exclusively. These facts are process-local and do
 * not describe optional history work or stronger power-loss guarantees. */
static void authenticationserverRecordPrimarySave(authenticationserver_tstate_t *ts, bool committed,
                                                  uint64_t outcome_ms)
{
    ts->primary_save_last_result     = committed ? kAuthenticationServerSaveSuccess : kAuthenticationServerSaveFailure;
    ts->primary_save_last_attempt_ms = outcome_ms;
    ts->primary_save_last_attempt_valid = true;
    if (committed)
    {
        ts->primary_save_last_success_ms    = outcome_ms;
        ts->primary_save_last_success_valid = true;
    }
}

static bool authenticationserverHistoryDue(authenticationserver_tstate_t *ts)
{
    if (ts->normal_backups_mode == kAuthenticationServerNormalBackupsDisabled)
        return false;
    if (ts->normal_backups_retry_pending && getHRTimeUs() / 1000U < ts->normal_backups_retry_at_ms)
        return false;
    const time_t now = time(NULL);
    uint64_t     slot;
    char         period[32];
    return now == (time_t) -1 ||
           ! authenticationserverNormalBackupPeriod(ts->normal_backups_mode, now, &slot, period, sizeof(period)) ||
           slot != ts->normal_backups_last_slot;
}

bool authenticationserverSaveDatabaseLockedForReason(authenticationserver_tstate_t     *ts,
                                                     authenticationserver_save_reason_t reason)
{
    char      *json_text      = NULL;
    size_t     json_len       = 0;
    const bool first_periodic = reason == kAuthenticationServerSavePeriodic && ! ts->periodic_save_seen;
    if (reason == kAuthenticationServerSavePeriodic)
        ts->periodic_save_seen = true;

    if (UNLIKELY(! ts->database_loaded))
    {
        authenticationserverRecordPrimarySave(ts, false, getHRTimeUs() / 1000U);
        return false;
    }

    if (reason == kAuthenticationServerSavePeriodic && ! first_periodic && ! ts->database_dirty &&
        ts->primary_checkpoint_valid)
    {
        const authenticationserver_private_read_result_t health = authenticationserverPrivateProbe(ts->db_path);
        if (health == kAuthenticationServerPrivateReadError)
        {
            authenticationserverRecordPrimarySave(ts, false, getHRTimeUs() / 1000U);
            return false;
        }
        if (health == kAuthenticationServerPrivateReadSuccess && ! authenticationserverHistoryDue(ts))
            return true;
    }

    if (UNLIKELY(! authenticationserverBuildUsersJson(ts, false, &json_text, &json_len)))
    {
        authenticationserverRecordPrimarySave(ts, false, getHRTimeUs() / 1000U);
        return false;
    }

    /* The writer owns this complete immutable image. Allow readers while
     * staging, except when the image contains an unpublished addition. */
    bool allow_readers =
        ts->storage != NULL && ts->storage->writer_owned && reason != kAuthenticationServerSaveProducerCreate;
    if (allow_readers)
        rwlockWriteUnlock(&ts->state_lock);
    authenticationserver_private_file_t primary = {0}, backup = {0};
    /* The recovery candidate is the previous committed primary, never the
     * proposed transaction. Only primary replacement commits the mutation. */
    uint64_t committed_ms = 0;
    bool     committed    = authenticationserverPrivateStage(&primary, ts->db_path, json_text, json_len);
    char    *previous     = NULL;
    size_t   previous_len = 0;
    authenticationserver_private_read_result_t read_result = kAuthenticationServerPrivateReadError;
    if (committed)
        read_result = authenticationserverPrivateRead(ts->db_path, &previous, &previous_len);
    /* A missing primary has no previous committed bytes to rotate. Preserve any
     * existing recovery file, and resume normal rotation on the next save. */
    committed = committed && read_result != kAuthenticationServerPrivateReadError &&
                (read_result == kAuthenticationServerPrivateReadAbsent ||
                 (authenticationserverPrivateStage(&backup, ts->backup_path, previous, previous_len) &&
                  authenticationserverPrivatePublish(&backup, ts->backup_path, NULL))) &&
                authenticationserverPrivatePublish(&primary, ts->db_path, &committed_ms);
    /* Keep a covered prefix if the rename's directory was not flushed.
     * Its commit numbers are harmless against the new checkpoint. */
    if (committed && primary.directory_synced)
        authenticationserverStoreCompactionComplete(ts);
    if (allow_readers)
        rwlockWriteLock(&ts->state_lock);
    authenticationserverRecordPrimarySave(ts, committed, committed ? committed_ms : getHRTimeUs() / 1000U);
    memorySecureZero(previous, previous_len);
    memoryFree(previous);
    authenticationserverPrivateDiscard(&backup);
    authenticationserverPrivateDiscard(&primary);
    if (! committed)
    {
        memorySecureZero(json_text, json_len);
        cJSON_free(json_text);
        return false;
    }
    ts->database_dirty           = false;
    ts->primary_checkpoint_valid = true;

    if (UNLIKELY(! authenticationserverMaybeWriteNormalBackup(ts, json_text, json_len)))
    {
        LOGW("AuthenticationServer: normal backup save failed");
    }

    LOGD("AuthenticationServer: saved %zu users to \"%s\" using backup \"%s\"",
         usersCount(&ts->store.users),
         ts->db_path,
         ts->backup_path);
    memorySecureZero(json_text, json_len);
    cJSON_free(json_text);
    return true;
}

bool authenticationserverSaveDatabaseLocked(authenticationserver_tstate_t *ts)
{
    return authenticationserverSaveDatabaseLockedForReason(ts, kAuthenticationServerSaveForced);
}

bool authenticationserverSaveDatabaseForReason(authenticationserver_tstate_t     *ts,
                                               authenticationserver_save_reason_t reason)
{
    /*
     * Runtime modules can temporarily mutate users_t and then roll back on file
     * failure. The state write lock keeps periodic/final saves from persisting
     * those in-flight states or interleaving writes to db-path and backup.
     */
    authenticationserverStoreWriteLock(ts);
    bool ok = authenticationserverSaveDatabaseLockedForReason(ts, reason);
    authenticationserverStoreWriteUnlock(ts);
    return ok;
}

bool authenticationserverSaveDatabase(authenticationserver_tstate_t *ts)
{
    return authenticationserverSaveDatabaseForReason(ts, kAuthenticationServerSaveForced);
}

bool authenticationserverLoadDatabase(authenticationserver_tstate_t *ts)
{
    ts->backup_path = authenticationserverCreateBackupPath(ts->db_path);
    if (ts->backup_path == NULL)
    {
        LOGE("AuthenticationServer: backup path is too large");
        return false;
    }
    /* A valid primary does not require parsing the backup, but an existing
     * recovery file still contains credentials and must be private at startup. */
    if (authenticationserverPrivateRestrictIfPresent(ts->backup_path) == kAuthenticationServerPrivateReadError)
    {
        LOGE("AuthenticationServer: could not secure recovery database \"%s\"; preserving database files",
             ts->backup_path);
        return false;
    }
    authenticationserver_database_candidate_t primary = {0}, backup = {0};
    const authenticationserver_load_result_t  primary_result =
        authenticationserverLoadUsersFromPath(ts, ts->db_path, &primary);
    bool ok = primary_result == kAuthenticationServerLoadValid;
    if (ok)
    {
        usersPublishCandidate(&ts->store.users, &primary.users);
        LOGI("AuthenticationServer: loaded %zu users from database \"%s\"", usersCount(&ts->store.users), ts->db_path);
    }
    else if ((primary_result == kAuthenticationServerLoadMissing ||
              primary_result == kAuthenticationServerLoadMalformed) &&
             (ts->storage == NULL || authenticationJournalSize(ts->storage->journal) == 0))
    {
        const authenticationserver_load_result_t backup_result =
            authenticationserverLoadUsersFromPath(ts, ts->backup_path, &backup);
        if (backup_result == kAuthenticationServerLoadValid)
        {
            char *archive = NULL;
            ok            = primary_result == kAuthenticationServerLoadMissing ||
                 authenticationserverPrivateArchive(ts->db_path, primary.bytes, primary.length, &archive);
            if (archive != NULL)
                LOGW("AuthenticationServer: preserved malformed primary database as \"%s\" before recovery", archive);
            if (! ok)
                LOGE("AuthenticationServer: corruption archive failed; primary database preserved");
            if (ok && ts->storage != NULL && ts->storage->managed)
            {
                /* A previous checkpoint cannot prove what was accepted since
                 * its creation. Rebase before publishing recovery bytes. */
                usersPublishCandidate(&ts->store.users, &backup.users);
                char  *bytes  = NULL;
                size_t length = 0;
                ok            = authenticationserverStoreNewLineage(ts) &&
                     authenticationserverBuildUsersJson(ts, false, &bytes, &length) &&
                     authenticationserverPrivateWrite(ts->db_path, bytes, length);
                ts->storage->managed = ok;
                memorySecureZero(bytes, length);
                cJSON_free(bytes);
            }
            else if (ok)
            {
                ok = authenticationserverPrivateWrite(ts->db_path, backup.bytes, backup.length);
                if (ok)
                    usersPublishCandidate(&ts->store.users, &backup.users);
            }
            if (ok)
            {
                LOGW("AuthenticationServer: restored %zu users to database \"%s\" from validated backup \"%s\"; newer "
                     "primary changes may be absent",
                     usersCount(&ts->store.users),
                     ts->db_path,
                     ts->backup_path);
            }
            else if (archive != NULL)
                LOGE("AuthenticationServer: restoration failed; corruption archive retained at \"%s\"", archive);
            memoryFree(archive);
        }
        else if (primary_result == kAuthenticationServerLoadMissing &&
                 backup_result == kAuthenticationServerLoadMissing)
            LOGE("AuthenticationServer: database \"%s\" and its backup do not exist; create the database with "
                 "{\"users\":[]} before first start",
                 ts->db_path);
        else
            LOGE("AuthenticationServer: recovery unavailable; primary and backup databases preserved");
    }
    authenticationserverCandidateDestroy(&backup);
    authenticationserverCandidateDestroy(&primary);
    return ok;
}

void authenticationserverSaveTimerCallback(wtimer_t *timer)
{
    tunnel_t *t = weventGetUserdata(timer);
    if (UNLIKELY(t == NULL))
    {
        return;
    }

    authenticationserver_tstate_t *ts = tunnelGetState(t);
    if (UNLIKELY(! authenticationserverSaveDatabaseForReason(ts, kAuthenticationServerSavePeriodic)))
    {
        LOGW("AuthenticationServer: periodic users database save failed");
    }
}

/* The stopped tool uses the same validation, identity and exclusion as a
 * running node. Never overwrite an export target or a stopped store. */
static bool authenticationserverWriteNewImage(authenticationserver_tstate_t *ts, const char *path, bool portable)
{
    char                               *bytes  = NULL;
    size_t                              length = 0;
    authenticationserver_private_file_t staged = {0};
    bool                                ok     = authenticationserverBuildUsersJson(ts, portable, &bytes, &length) &&
              authenticationserverPrivateStage(&staged, path, bytes, length) &&
              authenticationserverPrivatePublishNew(&staged, path);
    authenticationserverPrivateDiscard(&staged);
    memorySecureZero(bytes, length);
    cJSON_free(bytes);
    return ok;
}

bool authenticationserverStoreExport(authenticationserver_tstate_t *ts, const char *path)
{
    return ts->database_loaded && authenticationserverStoreIsManaged(ts) &&
           authenticationserverStorePathsDistinct(path, ts->backup_path) &&
           authenticationserverWriteNewImage(ts, path, true);
}

bool authenticationserverStoreInitialize(authenticationserver_tstate_t *ts, const char *input, bool restore)
{
    /* A failed initialization may leave the empty lock and journal. Reuse
     * only an empty journal with neither a primary nor a recovery candidate. */
    ts->backup_path = authenticationserverCreateBackupPath(ts->db_path);
    if (ts->backup_path == NULL || (restore && input == NULL) || ! authenticationserverStoreAcquire(ts) ||
        authenticationJournalSize(ts->storage->journal) != 0 ||
        authenticationserverPrivateProbe(ts->db_path) != kAuthenticationServerPrivateReadAbsent ||
        authenticationserverPrivateProbe(ts->backup_path) != kAuthenticationServerPrivateReadAbsent ||
        ! authenticationJournalRecover(ts->storage->journal, NULL, NULL))
        return false;
    ts->storage->initializing = true;
    ts->storage->restoring    = restore;
    if (input != NULL)
    {
        authenticationserver_database_candidate_t candidate = {0};
        bool valid = authenticationserverLoadUsersFromPath(ts, input, &candidate) == kAuthenticationServerLoadValid;
        if (valid)
            usersPublishCandidate(&ts->store.users, &candidate.users);
        authenticationserverCandidateDestroy(&candidate);
        if (! valid)
            return false;
    }
    if (! authenticationserverStoreNewLineage(ts) || ! authenticationserverWriteNewImage(ts, ts->db_path, false))
        return false;
    ts->storage->managed = true;
    ts->database_loaded  = true;
    return true;
}
