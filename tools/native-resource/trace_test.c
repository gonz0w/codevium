/* SPDX-License-Identifier: BSD-3-Clause */
/* Exercise the real formatter and drain with a deliberately gated sink. */
#include <assert.h>
#include <mach/mach_time.h>
#include <time.h>
#include <unistd.h>

static int pipe_end, clocks, waits;
static uint64_t mach_now = 100;
static int test_clock(clockid_t clock, struct timespec *ts) {
    assert(clock == CLOCK_MONOTONIC);
    *ts = (struct timespec){.tv_nsec = ++clocks * 100000};
    // Pause after the remaining-time check reads its clock.
    if (clocks == 3) mach_now += 47000000;
    return 0;
}
static kern_return_t test_wait(uint64_t target) {
    assert(mach_now > target && target == 100 + 5000000);
    assert(++waits == 1);
    assert(!close(pipe_end));
    return KERN_SUCCESS;
}

#define mach_absolute_time() mach_now
#define clock_gettime test_clock
#define mach_wait_until test_wait
#define main sampler_main
#include "sampler.c"
#undef main

static void deadline_test(void) {
    int fds[2];
    assert(!pipe(fds));
    pipe_end = fds[1];
    assert(dup2(fds[0], STDIN_FILENO) == STDIN_FILENO);
    assert(!fcntl(STDIN_FILENO, F_SETFL, O_NONBLOCK));
    timebase.numer = timebase.denom = 1;
    output = tmpfile();
    assert(output && !observe() && waits == 1);
    assert(!fclose(output));
}

static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_t producer;
static size_t received;
static int fail_write, fail_close;

static int sink(void *unused, const char *bytes, int size) {
    (void)unused;
    assert(!pthread_equal(producer, pthread_self()));
    pthread_mutex_lock(&gate);
    pthread_mutex_unlock(&gate);
    if (fail_write) { errno = ENOSPC; return -1; }
    for (int i = 0; i < size; i++, received++)
        assert(bytes[i] == (char)('a' + received / TRACE_CHUNK));
    return size;
}

static int close_sink(void *unused) {
    (void)unused;
    return fail_close ? -1 : 0;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    deadline_test();
    int overflow = !strcmp(argv[1], "overflow");
    fail_write = !strcmp(argv[1], "write");
    fail_close = !strcmp(argv[1], "close");
    producer = pthread_self();
    FILE *file = funopen(NULL, NULL, sink, NULL, close_sink);
    assert(file && !start_trace(file));
    pthread_mutex_lock(&gate);
    // The writer cannot retire even the first slot. The producer must still
    // publish every slot, then reject one more without overwriting anything.
    for (int i = 0; i < TRACE_SLOTS; i++) {
        for (int j = 0; j < TRACE_CHUNK; j++) assert(fputc('a' + i, output) != EOF);
        assert(!fflush(output));
    }
    if (overflow) {
        assert(fputc('x', output) != EOF);
        assert(fflush(output) == EOF);
    }
    pthread_mutex_unlock(&gate);
    assert(!!finish_trace(file) == (overflow || fail_write || fail_close));
    if (!fail_write) assert(received == TRACE_SLOTS * TRACE_CHUNK);
    printf("%d\n", (TRACE_SLOTS + 1) * TRACE_CHUNK);
    return 0;
}
