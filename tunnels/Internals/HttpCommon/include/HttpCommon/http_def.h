#pragma once

#include "net/http_methods.h"

enum http_status
{
    kHttpStatusOK           = 200,
    kHttpStatusNoContent    = 204,
    kHttpStatusResetContent = 205,
    kHttpStatusNotModified  = 304
};

enum http_method
{
#define HTTP_METHOD_ID(id, name) id,
    WW_HTTP_METHOD_MAP(HTTP_METHOD_ID)
#undef HTTP_METHOD_ID
    kHttpCustomMethod
};

enum http_content_type
{
    kContentTypeNone,
    kTextPlain,
    kTextHtml,
    kTextCss,
    kTextCsv,
    kTextMarkdown,
    kTextEventStream,
    kApplicationJavascript,
    kApplicationJson,
    kApplicationXml,
    kApplicationUrlencoded,
    kApplicationOctetStream,
    kApplicationZip,
    kApplicationGzip,
    kApplication_7Z,
    kApplicationRar,
    kApplicationPdf,
    kApplicationRtf,
    kApplicationGrpc,
    kApplicationWasm,
    kApplicationJar,
    kApplicationXhtml,
    kApplicationAtom,
    kApplicationRss,
    kApplicationWord,
    kApplicationExcel,
    kApplicationPpt,
    kApplicationEot,
    kApplicationM3U8,
    kApplicationDocx,
    kApplicationXlsx,
    kApplicationPptx,
    kMultipartFormData,
    kImageJpeg,
    kImagePng,
    kImageGif,
    kImageIco,
    kImageBmp,
    kImageMsBmp,
    kImageSvg,
    kImageTiff,
    kImageWebp,
    kVideoMp4,
    kVideoFlv,
    kVideoM4V,
    kVideoMng,
    kVideoTs,
    kVideoMpeg,
    kVideoWebm,
    kVideoMov,
    kVideo_3Gpp,
    kVideoAvi,
    kVideoWmv,
    kVideoAsf,
    kAudioMp3,
    kAudioOgg,
    kAudioM4A,
    kAudioAac,
    kAudioPcma,
    kAudioOpus,
    kFontTtf,
    kFontOtf,
    kFontWoff,
    kFontWoff2,
    kContentTypeUndefined
};

const char            *httpStatusReasonPhrase(int status);
const char            *httpMethodStr(enum http_method method);
enum http_method       httpMethodEnum(const char *method);
const char            *httpContentTypeStr(enum http_content_type type);
enum http_content_type httpContentTypeEnum(const char *value);
