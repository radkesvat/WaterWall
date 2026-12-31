#pragma once

/* A send is either ready or waiting. A decoded reply can also become
 * obsolete while its reader's final upload still needs protocol input. */
typedef enum
{
    kSessionOutputReady,
    kSessionOutputWait,
    kSessionOutputPaused, /* KCP can advertise a closed receive window for a live reader. */
    kSessionOutputDiscard
} session_output_result_t;
