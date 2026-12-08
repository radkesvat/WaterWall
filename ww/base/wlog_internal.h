#ifndef WW_LOG_INTERNAL_H_
#define WW_LOG_INTERNAL_H_

#include "wlog.h"

/* Private integration with the worker binding boundary. Each slot has a
 * single owner; foreign threads remain unbound and use the shared fallback. */
void loggerBindProducer(unsigned int slot);
void loggerUnbindProducer(void);

/* Built-in file handlers can bypass custom-handler serialization. The
 * original handler pointer remains available through loggerGetHandle(). */
void loggerSetBuiltinFileHandler(logger_t *logger, logger_handler handler, bool console);

/* Write already-formatted bytes from a severity-aware sink. Honor FATAL
 * even when invoked directly, and inherit any enclosing write-through scope. */
void loggerWriteWithLevel(logger_t *logger, int level, const char *buf, int len);

#endif
