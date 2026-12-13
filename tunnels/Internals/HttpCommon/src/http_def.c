#include "HttpCommon/http_def.h"
#include "wlibc.h"

const char *httpStatusReasonPhrase(int status)
{
    static const char *const phrases[] = {
        [100]                     = "Continue",
        [101]                     = "Switching Protocols",
        [102]                     = "Processing",
        [kHttpStatusOK]           = "OK",
        [201]                     = "Created",
        [202]                     = "Accepted",
        [203]                     = "Non-Authoritative Information",
        [kHttpStatusNoContent]    = "No Content",
        [kHttpStatusResetContent] = "Reset Content",
        [206]                     = "Partial Content",
        [207]                     = "Multi-Status",
        [208]                     = "Already Reported",
        [226]                     = "IM Used",
        [300]                     = "Multiple Choices",
        [301]                     = "Moved Permanently",
        [302]                     = "Found",
        [303]                     = "See Other",
        [kHttpStatusNotModified]  = "Not Modified",
        [305]                     = "Use Proxy",
        [307]                     = "Temporary Redirect",
        [308]                     = "Permanent Redirect",
        [400]                     = "Bad Request",
        [401]                     = "Unauthorized",
        [402]                     = "Payment Required",
        [403]                     = "Forbidden",
        [404]                     = "Not Found",
        [405]                     = "Method Not Allowed",
        [406]                     = "Not Acceptable",
        [407]                     = "Proxy Authentication Required",
        [408]                     = "Request Timeout",
        [409]                     = "Conflict",
        [410]                     = "Gone",
        [411]                     = "Length Required",
        [412]                     = "Precondition Failed",
        [413]                     = "Payload Too Large",
        [414]                     = "URI Too Long",
        [415]                     = "Unsupported Media Type",
        [416]                     = "Range Not Satisfiable",
        [417]                     = "Expectation Failed",
        [421]                     = "Misdirected Request",
        [422]                     = "Unprocessable Entity",
        [423]                     = "Locked",
        [424]                     = "Failed Dependency",
        [426]                     = "Upgrade Required",
        [428]                     = "Precondition Required",
        [429]                     = "Too Many Requests",
        [431]                     = "Request Header Fields Too Large",
        [451]                     = "Unavailable For Legal Reasons",
        [500]                     = "Internal Server Error",
        [501]                     = "Not Implemented",
        [502]                     = "Bad Gateway",
        [503]                     = "Service Unavailable",
        [504]                     = "Gateway Timeout",
        [505]                     = "HTTP Version Not Supported",
        [506]                     = "Variant Also Negotiates",
        [507]                     = "Insufficient Storage",
        [508]                     = "Loop Detected",
        [510]                     = "Not Extended",
        [511]                     = "Network Authentication Required",
    };
    return (unsigned) status < ARRAY_SIZE(phrases) && phrases[status] != NULL ? phrases[status] : "OK";
}

static const char *const methods[] = {
    [kHttpDelete]      = "DELETE",
    [kHttpGet]         = "GET",
    [kHttpHead]        = "HEAD",
    [kHttpPost]        = "POST",
    [kHttpPut]         = "PUT",
    [kHttpConnect]     = "CONNECT",
    [kHttpOptions]     = "OPTIONS",
    [kHttpTrace]       = "TRACE",
    [kHttpCopy]        = "COPY",
    [kHttpLock]        = "LOCK",
    [kHttpMkcol]       = "MKCOL",
    [kHttpMove]        = "MOVE",
    [kHttpPropfind]    = "PROPFIND",
    [kHttpProppatch]   = "PROPPATCH",
    [kHttpSearch]      = "SEARCH",
    [kHttpUnlock]      = "UNLOCK",
    [kHttpBind]        = "BIND",
    [kHttpRebind]      = "REBIND",
    [kHttpUnbind]      = "UNBIND",
    [kHttpAcl]         = "ACL",
    [kHttpReport]      = "REPORT",
    [kHttpMkactivity]  = "MKACTIVITY",
    [kHttpCheckout]    = "CHECKOUT",
    [kHttpMerge]       = "MERGE",
    [kHttpMsearch]     = "M-SEARCH",
    [kHttpNotify]      = "NOTIFY",
    [kHttpSubscribe]   = "SUBSCRIBE",
    [kHttpUnsubscribe] = "UNSUBSCRIBE",
    [kHttpPatch]       = "PATCH",
    [kHttpPurge]       = "PURGE",
    [kHttpMkcalendar]  = "MKCALENDAR",
    [kHttpLink]        = "LINK",
    [kHttpUnlink]      = "UNLINK",
    [kHttpSource]      = "SOURCE",
};

const char *httpMethodStr(enum http_method method)
{
    return (unsigned) method < ARRAY_SIZE(methods) ? methods[method] : "<unknown>";
}

enum http_method httpMethodEnum(const char *method)
{
    for (size_t i = 0; i < ARRAY_SIZE(methods); ++i)
    {
        if (stringCompare(method, methods[i]) == 0)
        {
            return (enum http_method) i;
        }
    }
    return kHttpCustomMethod;
}

static const char *const content_types[] = {
    [kTextPlain]              = "text/plain",
    [kTextHtml]               = "text/html",
    [kTextCss]                = "text/css",
    [kTextCsv]                = "text/csv",
    [kTextMarkdown]           = "text/markdown",
    [kTextEventStream]        = "text/event-stream",
    [kApplicationJavascript]  = "application/javascript",
    [kApplicationJson]        = "application/json",
    [kApplicationXml]         = "application/xml",
    [kApplicationUrlencoded]  = "application/x-www-form-urlencoded",
    [kApplicationOctetStream] = "application/octet-stream",
    [kApplicationZip]         = "application/zip",
    [kApplicationGzip]        = "application/gzip",
    [kApplication_7Z]         = "application/x-7z-compressed",
    [kApplicationRar]         = "application/x-rar-compressed",
    [kApplicationPdf]         = "application/pdf",
    [kApplicationRtf]         = "application/rtf",
    [kApplicationGrpc]        = "application/grpc",
    [kApplicationWasm]        = "application/wasm",
    [kApplicationJar]         = "application/java-archive",
    [kApplicationXhtml]       = "application/xhtml+xml",
    [kApplicationAtom]        = "application/atom+xml",
    [kApplicationRss]         = "application/rss+xml",
    [kApplicationWord]        = "application/msword",
    [kApplicationExcel]       = "application/vnd.ms-excel",
    [kApplicationPpt]         = "application/vnd.ms-powerpoint",
    [kApplicationEot]         = "application/vnd.ms-fontobject",
    [kApplicationM3U8]        = "application/vnd.apple.mpegurl",
    [kApplicationDocx]        = "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    [kApplicationXlsx]        = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    [kApplicationPptx]        = "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    [kMultipartFormData]      = "multipart/form-data",
    [kImageJpeg]              = "image/jpeg",
    [kImagePng]               = "image/png",
    [kImageGif]               = "image/gif",
    [kImageIco]               = "image/x-icon",
    [kImageBmp]               = "image/bmp",
    [kImageMsBmp]             = "image/x-ms-bmp",
    [kImageSvg]               = "image/svg+xml",
    [kImageTiff]              = "image/tiff",
    [kImageWebp]              = "image/webp",
    [kVideoMp4]               = "video/mp4",
    [kVideoFlv]               = "video/x-flv",
    [kVideoM4V]               = "video/x-m4v",
    [kVideoMng]               = "video/x-mng",
    [kVideoTs]                = "video/mp2t",
    [kVideoMpeg]              = "video/mpeg",
    [kVideoWebm]              = "video/webm",
    [kVideoMov]               = "video/quicktime",
    [kVideo_3Gpp]             = "video/3gpp",
    [kVideoAvi]               = "video/x-msvideo",
    [kVideoWmv]               = "video/x-ms-wmv",
    [kVideoAsf]               = "video/x-ms-asf",
    [kAudioMp3]               = "audio/mpeg",
    [kAudioOgg]               = "audio/ogg",
    [kAudioM4A]               = "audio/x-m4a",
    [kAudioAac]               = "audio/aac",
    [kAudioPcma]              = "audio/PCMA",
    [kAudioOpus]              = "audio/opus",
    [kFontTtf]                = "font/ttf",
    [kFontOtf]                = "font/otf",
    [kFontWoff]               = "font/woff",
    [kFontWoff2]              = "font/woff2",
};

const char *httpContentTypeStr(enum http_content_type type)
{
    return type > kContentTypeNone && (unsigned) type < ARRAY_SIZE(content_types) ? content_types[type] : "<unknown>";
}

enum http_content_type httpContentTypeEnum(const char *value)
{
    if (value == NULL || *value == '\0')
    {
        return kContentTypeNone;
    }

    // The setting selects a built-in media type. Ignore parameters only after the complete type.
    value += strspn(value, " \t");
    const size_t length = strcspn(value, " \t;");
    const char  *tail   = value + length;
    tail += strspn(tail, " \t");
    if (*tail != '\0' && *tail != ';')
    {
        return kContentTypeUndefined;
    }

    for (size_t i = 1; i < ARRAY_SIZE(content_types); ++i)
    {
        if (stringLength(content_types[i]) == length && stringStartsWithIgnoreCase(value, content_types[i]))
        {
            return (enum http_content_type) i;
        }
    }
    return kContentTypeUndefined;
}
