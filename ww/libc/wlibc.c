#include "wlibc.h"

#include "managers/memory_manager.h"
#include "wchecksum.h"

void initWLibc(void)
{
    memorymanagerInit();
    checkSumInit();
}

void wwMemoryCopyLarge(void *dest, const void *src, intmax_t n)
{
    memoryCopyLarge(dest, src, n);
}

//--------------------memory-------------------------------
/*
 * OpenSSL memory allocation functions
 * These functions are used by OpenSSL to allocate and free memory.
 * They are defined here to avoid linking against OpenSSL's own memory management.
 * also used by boringssl
 */
void  *OPENSSL_memory_alloc(size_t size);
void   OPENSSL_memory_free(void *ptr);
size_t OPENSSL_memory_get_size(void *ptr);

void *OPENSSL_memory_alloc(size_t size)
{
    if (UNLIKELY(size > SIZE_MAX - sizeof(size_t)))
    {
        return NULL;
    }

    size_t *p = memoryAllocate(size + sizeof(size_t));
    *p        = size;
    return (void *) (p + 1);
}

void OPENSSL_memory_free(void *ptr)
{
    // if (!ptr) return; (docs say this will never be NULL)
    size_t *p = ((size_t *) ptr) - 1;
    memoryFree(p);
}

size_t OPENSSL_memory_get_size(void *ptr)
{
    // if (!ptr) return 0; (docs say this will never be NULL)
    size_t *p = ((size_t *) ptr) - 1;
    return *p;
}
//--------------------string-------------------------------

char *stringUpperCase(char *str)
{
    char *p = str;
    while (*p != '\0')
    {
        if (*p >= 'a' && *p <= 'z')
        {
            *p &= ~0x20;
        }
        ++p;
    }
    return str;
}

char *stringLowerCase(char *str)
{
    char *p = str;
    while (*p != '\0')
    {
        if (*p >= 'A' && *p <= 'Z')
        {
            *p |= 0x20;
        }
        ++p;
    }
    return str;
}

char *stringReverse(char *str)
{
    if (str == NULL)
        return NULL;
    char *b = str;
    char *e = str;
    while (*e)
    {
        ++e;
    }
    --e;
    char tmp;
    while (e > b)
    {
        tmp = *e;
        *e  = *b;
        *b  = tmp;
        --e;
        ++b;
    }
    return str;
}

char *stringConcat(const char *s1, const char *s2)
{
    const size_t first  = stringLength(s1);
    const size_t second = stringLength(s2);
    if (UNLIKELY(first >= SIZE_MAX - second))
    {
        // Core log paths are constructed before the loggers exist.
        printError("stringConcat: combined string size is not representable\n");
        abortProgramNow(1);
    }
    char *result = memoryAllocate(first + second + 1);
    memoryCopy(result, s1, first);
    memoryCopy(result + first, s2, second + 1);
    return result;
}

char *stringDuplicate(const char *src)
{
    if (src == NULL)
    {
        return NULL;
    }

    size_t length = stringLength(src) + 1;
    char  *dup    = (char *) memoryAllocate(length);
    memoryCopy(dup, src, length);
    return dup;
}
// n = sizeof(dest_buf)
// #if ! HAVE_STRLCPY
char *stringCopyN(char *dest, const char *src, size_t n)
{
    assert(dest != NULL && src != NULL);
    char *ret = dest;
    if (n == 0)
    {
        return ret;
    }
    while (*src != '\0' && n > 1)
    {
        *dest++ = *src++;
        n--;
    }
    *dest = '\0';
    return ret;
}
// #endif

#if ! HAVE_STRLCAT

// n = sizeof(dest_buf)
char *stringCat(char *dest, const char *src, size_t n)
{
    assert(dest != NULL && src != NULL);
    char *ret = dest;
    while (*dest)
    {
        ++dest;
        --n;
    }
    while (*src != '\0' && --n > 0)
    {
        *dest++ = *src++;
    }
    *dest = '\0';
    return ret;
}

#endif

bool stringWildCardMatch(const char *str, const char *pattern)
{
    assert(str != NULL && pattern != NULL);
    bool match = false;
    while (*str && *pattern)
    {
        if (*pattern == '*')
        {
            match = stringEndsWith(str, pattern + 1);
            break;
        }
        else if (*str != *pattern)
        {
            match = false;
            break;
        }
        else
        {
            ++str;
            ++pattern;
        }
    }
    return match ? match : (*str == '\0' && *pattern == '\0');
}

char *stringNewWithoutSpace(const char *str)
{
    if (str == NULL)
    {
        return NULL;
    }

    int len = (int) stringLength(str);

    int new_len = 0;
    for (int i = 0; i < len; i++)
    {
        if (str[i] != ' ')
        {
            new_len++;
        }
    }

    char *result = (char *) memoryAllocate((size_t) (new_len + 1) * sizeof(char));
    if (result == NULL)
    {
        return NULL;
    }

    int j = 0;
    for (int i = 0; i < len; i++)
    {
        if (str[i] != ' ')
        {
            result[j++] = str[i];
        }
    }

    result[new_len] = '\0';

    return result;
}

bool stringAppendFormatV(char *buffer, size_t capacity, size_t *offset, const char *format, va_list args)
{
    if (buffer == NULL || offset == NULL || format == NULL || *offset >= capacity)
    {
        return false;
    }

    size_t  avail = capacity - *offset;
    va_list args_copy;
    va_copy(args_copy, args);
    int written = vsnprintf(buffer + *offset, avail, format, args_copy);
    va_end(args_copy);

    if (written < 0 || (size_t) written >= avail)
    {
        return false;
    }

    *offset += (size_t) written;
    return true;
}

bool stringAppendFormat(char *buffer, size_t capacity, size_t *offset, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    bool result = stringAppendFormatV(buffer, capacity, offset, format, args);
    va_end(args);
    return result;
}

//--------------------file-------------------------------

char *readFile(const char *const path)
{
    return readFileWithLength(path, NULL);
}

char *readFileWithLength(const char *const path, size_t *length)
{
    FILE *f = fopen(path, "rb");

    if (! f)
    {
        return NULL;
    }

    if (fseek(f, 0, SEEK_END) != 0)
    {
        fclose(f);
        return NULL;
    }
    long fsize = ftell(f);

    if (fsize < 0 || (uintmax_t) fsize >= SIZE_MAX || fseek(f, 0, SEEK_SET) != 0)
    {
        fclose(f);
        return NULL;
    }

    char *string = memoryAllocate((size_t) fsize + 1);
    if (fsize > 0)
    {
        size_t count = fread(string, 1, (size_t) fsize, f);
        if (count != (size_t) fsize)
        {
            fclose(f);
            memoryFree(string);
            return NULL;
        }
    }

    if (fclose(f) != 0)
    {
        memoryFree(string);
        return NULL;
    }

    string[fsize] = 0;
    if (length != NULL)
    {
        *length = (size_t) fsize;
    }
    return string;
}

bool writeFile(const char *const path, const char *data, size_t len)
{
    FILE *f = fopen(path, "wb");

    if (! f)
    {
        return false;
    }

    fseek(f, 0, SEEK_SET);

    if (fwrite(data, 1, len, f) != len)
    {
        fclose(f);
        return false;
    }
    return fclose(f) == 0;
}

static int createSingleDirComponentIfMissing(const char *dir)
{
    if (isDir(dir))
    {
        return 0;
    }

    if (access(dir, 0) == 0)
    {
        return ENOTDIR;
    }

#ifdef OS_WIN
    if (CreateDirectoryA(dir, NULL))
    {
        return 0;
    }
    if (isDir(dir))
    {
        return 0;
    }
    return GetLastError() == ERROR_ALREADY_EXISTS ? ENOTDIR : EPERM;
#else
    if (mkdir(dir, 0777) == 0)
    {
        return 0;
    }
    if (errno == EEXIST)
    {
        return isDir(dir) ? 0 : ENOTDIR;
    }
    return errno != 0 ? errno : EPERM;
#endif
}

int createDirIfNotExists(const char *dir)
{
    if (dir == NULL || dir[0] == '\0')
    {
        return EINVAL;
    }

    if (stringLength(dir) >= MAX_PATH)
    {
        return ENAMETOOLONG;
    }

    if (isDir(dir))
    {
        return 0;
    }

    if (access(dir, 0) == 0)
    {
        return ENOTDIR;
    }

    char tmp[MAX_PATH] = {0};
    stringCopyN(tmp, dir, sizeof(tmp));
    char *p     = tmp;
    char  delim = '/';
    while (*p)
    {
        if (filePathIsSeparator(*p))
        {
#ifdef OS_WIN
            delim = *p;
#endif
            *p = '\0';
            if (tmp[0] != '\0'
#ifdef OS_WIN
                && ! (stringLength(tmp) == 2U && tmp[1] == ':')
#endif
            )
            {
                int result = createSingleDirComponentIfMissing(tmp);
                if (result != 0)
                {
                    return result;
                }
            }
            *p = delim;
        }
        ++p;
    }
    return createSingleDirComponentIfMissing(tmp);
}

int removeDirIfExists(const char *dir)
{
    if (access(dir, 0) != 0)
    {
        return ENOENT;
    }
    if (wwRmDir(dir) != 0)
    {
        return EPERM;
    }
    char tmp[MAX_PATH] = {0};
    stringCopyN(tmp, dir, sizeof(tmp));
    char *p = tmp;
    while (*p)
        ++p;
    while (--p >= tmp)
    {
        if (filePathIsSeparator(*p))
        {
            *p = '\0';
            if (wwRmDir(tmp) != 0)
            {
                return 0;
            }
        }
    }
    return 0;
}

bool dirExists(const char *path)
{
    return access(path, 0) == 0;
}

bool isDir(const char *path)
{
    if (access(path, 0) != 0)
        return false;
    struct stat st;
    memoryZero(&st, sizeof(st));
    stat(path, &st);
    return S_ISDIR(st.st_mode);
}

bool isFile(const char *path)
{
    if (access(path, 0) != 0)
        return false;
    struct stat st;
    memoryZero(&st, sizeof(st));
    stat(path, &st);
    return S_ISREG(st.st_mode);
}

bool isLink(const char *path)
{
#ifdef OS_WIN
    return isDir(path) && (GetFileAttributes(path) & FILE_ATTRIBUTE_REPARSE_POINT);
#else
    if (access(path, 0) != 0)
        return false;
    struct stat st;
    memoryZero(&st, sizeof(st));
    lstat(path, &st);
    return S_ISLNK(st.st_mode);
#endif
}

size_t getFileSize(const char *filepath)
{
    struct stat st;
    memoryZero(&st, sizeof(st));
    stat(filepath, &st);
    return (size_t) st.st_size;
}
#if defined(OS_DARWIN) // i cant believe mac has no header for this, afaik
int _NSGetExecutablePath(char *buf, uint32_t *bufsize);
#endif

/* Startup supplies argv-backed storage, which remains valid for process life. */
static const char *s_original_executable_path;

void setOriginalExecutablePath(const char *path)
{
    s_original_executable_path = path;
}

char *getExecuteablePath(char *buf, int size)
{
    if (buf == NULL || size <= 0)
    {
        return NULL;
    }

    if (s_original_executable_path != NULL)
    {
        if ((size_t) size <= strlen(s_original_executable_path))
        {
            return NULL;
        }
        strcpy(buf, s_original_executable_path);
        return buf;
    }

#ifdef OS_WIN
    DWORD copied = GetModuleFileNameA(NULL, buf, (DWORD) size);
    if (copied == 0)
    {
        return NULL;
    }
    buf[size - 1] = '\0';
#elif defined(OS_DARWIN)
    uint32_t size_u32 = (uint32_t) size;
    if (_NSGetExecutablePath(buf, &size_u32) != 0)
    {
        return NULL;
    }
    buf[size - 1] = '\0';
#elif defined(OS_UNIX)
    ssize_t copied = readlink("/proc/self/exe", buf, (size_t) (size - 1));
    if (copied < 0)
    {
        return NULL;
    }
    buf[copied] = '\0';

#endif
    return buf;
}

char *getExecuteableDir(char *buf, int size)
{
    if (buf == NULL || size <= 0)
    {
        return NULL;
    }

    char filepath[MAX_PATH] = {0};
    if (getExecuteablePath(filepath, sizeof(filepath)) == NULL)
    {
        return NULL;
    }
    char *pos = stringChrDir(filepath);
    if (pos)
    {
        *pos = '\0';
        stringCopyN(buf, filepath, (size_t) size);
    }
    else
    {
        buf[0] = '\0';
    }

    return buf;
}

char *getExecuteableFile(char *buf, int size)
{
    if (buf == NULL || size <= 0)
    {
        return NULL;
    }

    char filepath[MAX_PATH] = {0};
    if (getExecuteablePath(filepath, sizeof(filepath)) == NULL)
    {
        return NULL;
    }
    char *pos = stringChrDir(filepath);
    if (pos)
    {
        stringCopyN(buf, pos + 1, (size_t) size);
    }
    else
    {
        stringCopyN(buf, filepath, (size_t) size);
    }
    return buf;
}

char *getRunDir(char *buf, int size)
{
#ifdef OS_WIN
    // Use the native Windows API to get the current working directory
    DWORD result = GetCurrentDirectoryA((DWORD) size, buf);

    // Check if the function succeeded
    if (result == 0)
    {
        // An error occurred, return NULL
        return NULL;
    }
    else if (result > (DWORD) size)
    {
        // The buffer is too small to hold the directory path
        return NULL;
    }

    // Return the buffer containing the current directory
    return buf;
#else

    return getcwd(buf, (size_t) size); // Or, if getcwd expects an int, use: (int)size

#endif
}

int randomRange(int min, int max)
{
    static int s_seed = 0;
    assert(max > min);

    if (s_seed == 0)
    {
        s_seed = (int) time(NULL);
        srand((unsigned int) s_seed);
    }

    int _rand = rand();
    _rand     = min + (int) ((double) ((double) (max) - (min) + 1.0) * ((_rand) / ((RAND_MAX) + 1.0)));
    return _rand;
}

char *randomString(char *buf, int len)
{
    static char s_characters[] = {
        'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U',
        'V', 'W', 'X', 'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p',
        'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
    };
    int i = 0;
    for (; i < len; i++)
    {
        buf[i] = s_characters[randomRange(0, sizeof(s_characters) - 1)];
    }
    buf[i] = '\0';
    return buf;
}

bool stringRepresenstsTrue(const char *str)
{
    if (str == NULL)
        return false;
    int len = (int) stringLength(str);
    if (len == 0)
        return false;
    switch (len)
    {
    case 1:
        return *str == '1' || *str == 'y' || *str == 'Y';
    case 2:
        return stricmp(str, "on") == 0;
    case 3:
        return stricmp(str, "yes") == 0;
    case 4:
        return stricmp(str, "true") == 0;
    case 6:
        return stricmp(str, "enable") == 0;
    default:
        return false;
    }
}

size_t stringToSize(const char *str)
{
    size_t      size = 0;
    uint64_t    n    = 0;
    const char *p    = str;
    char        c;
    while ((c = *p) != '\0')
    {
        if (c >= '0' && c <= '9')
        {
            n = n * 10 + (uint64_t) (c - '0');
        }
        else
        {
            switch (c)
            {
            case 'K':
            case 'k':
                n <<= 10;
                break;
            case 'M':
            case 'm':
                n <<= 20;
                break;
            case 'G':
            case 'g':
                n <<= 30;
                break;
            case 'T':
            case 't':
                n <<= 40;
                break;
            default:
                break;
            }
            size += (size_t) n;
            n = 0;
        }
        ++p;
    }
    return (size_t) (size + n);
}

time_t stringToTime(const char *str)
{
    time_t      time = 0, n = 0;
    const char *p = str;
    char        c;
    while ((c = *p) != '\0')
    {
        if (c >= '0' && c <= '9')
        {
            n = n * 10 + c - '0';
        }
        else
        {
            switch (c)
            {
            case 's':
                break;
            case 'm':
                n *= 60;
                break;
            case 'h':
                n *= 60 * 60;
                break;
            case 'd':
                n *= 24 * 60 * 60;
                break;
            case 'w':
                n *= 7 * 24 * 60 * 60;
                break;
            default:
                break;
            }
            time += n;
            n = 0;
        }
        ++p;
    }
    return time + n;
}

int stringToUrl(hurl_t *stURL, const char *strURL)
{
    if (stURL == NULL || strURL == NULL)
        return -1;
    memoryZero(stURL, sizeof(hurl_t));
    const char *begin = strURL;
    const char *end   = strURL;
    while (*end != '\0')
        ++end;
    if (end - begin > 65535)
        return -2;
    // scheme://
    const char *sp = strURL;
    const char *ep = strstr(sp, "://");
    if (ep)
    {
        // stURL->fields[WW_URL_SCHEME].off = sp - begin;
        stURL->fields[WW_URL_SCHEME].len = (unsigned short) (ep - sp);
        sp                               = ep + 3;
    }
    // user:pswd@host:port
    ep = strchr(sp, '/');
    if (ep == NULL)
        ep = end;
    const char *user = sp;
    const char *host = sp;
    const char *pos  = stringChrLen(sp, '@', (size_t) (ep - sp));
    if (pos)
    {
        // user:pswd
        const char *pswd = stringChrLen(user, ':', (size_t) (pos - user));
        if (pswd)
        {
            stURL->fields[WW_URL_PASSWORD].off = (unsigned short) (pswd + 1 - begin);
            stURL->fields[WW_URL_PASSWORD].len = (unsigned short) (pos - pswd - 1);
        }
        else
        {
            pswd = pos;
        }
        stURL->fields[WW_URL_USERNAME].off = (unsigned short) (user - begin);
        stURL->fields[WW_URL_USERNAME].len = (unsigned short) (pswd - user);
        // @
        host = pos + 1;
    }
    // port
    const char *port = stringChrLen(host, ':', (size_t) (ep - host));
    if (port)
    {
        stURL->fields[WW_URL_PORT].off = (unsigned short) (port + 1 - begin);
        stURL->fields[WW_URL_PORT].len = (unsigned short) (ep - port - 1);
        // atoi
        for (unsigned short i = 1; i <= stURL->fields[WW_URL_PORT].len; ++i)
        {
            stURL->port = (unsigned short) ((stURL->port * 10) + (port[i] - '0'));
        }
    }
    else
    {
        port = ep;
        // set default port
        stURL->port = 80;
        if (stURL->fields[WW_URL_SCHEME].len > 0)
        {
            if (strncmp(strURL, "https://", 8) == 0)
            {
                stURL->port = 443;
            }
        }
    }
    // host
    stURL->fields[WW_URL_HOST].off = (unsigned short) (host - begin);
    stURL->fields[WW_URL_HOST].len = (unsigned short) (port - host);
    if (ep == end)
        return 0;
    // /path
    sp = ep;
    ep = strchr(sp, '?');
    if (ep == NULL)
        ep = end;
    stURL->fields[WW_URL_PATH].off = (unsigned short) (sp - begin);
    stURL->fields[WW_URL_PATH].len = (unsigned short) (ep - sp);
    if (ep == end)
        return 0;
    // ?query
    sp = ep + 1;
    ep = strchr(sp, '#');
    if (ep == NULL)
        ep = end;
    stURL->fields[WW_URL_QUERY].off = (unsigned short) (sp - begin);
    stURL->fields[WW_URL_QUERY].len = (unsigned short) (ep - sp);
    if (ep == end)
        return 0;
    // #fragment
    sp                                 = ep + 1;
    ep                                 = end;
    stURL->fields[WW_URL_FRAGMENT].off = (unsigned short) (sp - begin);
    stURL->fields[WW_URL_FRAGMENT].len = (unsigned short) (ep - sp);
    return 0;
}

/* This function is only required to prevent arch.h including stdio.h
 * (which it does if LWIP_PLATFORM_ASSERT is undefined)
 */
void lwip_example_app_platform_assert(const char *msg, int line, const char *file)
{
    printf("LWIP: Assertion \"%s\" failed at line %d in %s\n", msg, line, file);
    fflush(NULL);
    abort();
}
