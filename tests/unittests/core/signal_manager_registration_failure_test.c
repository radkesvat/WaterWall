/*
 * Covers: signal manager registration failure; the explicit inputs, callbacks and expected results below
 * define this suite.
 * CTest: waterwall.signal_manager_registration_failure_unit
 */
#include "wevent.h"
#include "wwapi.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

static bool  refuse_adoption;
static wio_t reader;
static int   replacement = -1;

wio_t *__wrap_wioGetFile(wloop_t *loop, int fd);
int    __wrap_wioRead(wio_t *io);

wio_t *__wrap_wioGetFile(wloop_t *loop, int fd)
{
    reader = (wio_t) {.loop = loop, .fd = fd};
    return refuse_adoption ? NULL : &reader;
}

int __wrap_wioRead(wio_t *io)
{
    require(io == &reader && io->read_cb != NULL, "registered an unexpected self-pipe reader");
    // Simulate watcher failure and immediate fd reuse before rollback.
    require(close(io->fd) == 0, "could not retire the adopted descriptor");
    replacement = open("/dev/null", O_RDONLY);
    require(replacement == io->fd, "could not reuse the registered descriptor");
    return -1;
}

int main(void)
{
    testCaseSet("signal_manager_registration_failure_test");
    pid_t child = fork();
    require(child >= 0, "failed to fork signal-manager failure child");

    if (child == 0)
    {
        wloop_t *loops[] = {(wloop_t *) (uintptr_t) 1};

        GSTATE                  = (ww_global_state_t) {0};
        GSTATE.flag_initialized = true;
        GSTATE.workers_count    = 1;
        GSTATE.shortcut_loops   = loops;
        GSTATE.main_thread_id   = (uint64_t) getTID();
        signal_manager_t *sm    = signalmanagerCreate();
        require(sm != NULL, "signal manager creation failed");
        GSTATE.signal_manager = sm;
        refuse_adoption       = true;
        require(! signalmanagerStart(), "accepted an unregistered reader");
        require(fcntl(reader.fd, F_GETFD) == -1 && errno == EBADF, "refused self-pipe leaked its read end");
        refuse_adoption = false;
        require(! signalmanagerStart(), "accepted a failed watcher registration");
        signalmanagerDestroy();
        require(fcntl(replacement, F_GETFD) != -1, "shutdown rollback closed a replacement descriptor");
        close(replacement);
        _Exit(EXIT_SUCCESS);
    }

    int status = 0;
    require(waitpid(child, &status, 0) == child, "failed to wait for signal-manager failure child");
    require(WIFEXITED(status), "signal-manager registration failure did not exit normally");
    require(WEXITSTATUS(status) == EXIT_SUCCESS, "signal-manager registration failure did not return cleanly");
    return 0;
}
