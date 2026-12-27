#pragma once

/* A send is either ready or waiting. A decoded reply can also become
 * obsolete while its reader's final upload still needs protocol input. */
typedef enum
{
    kSessionOutputReady,
    kSessionOutputWait,
    kSessionOutputDiscard
} session_output_result_t;
