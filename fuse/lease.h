// SPDX-License-Identifier: GPL-2.0-only
// One public room session per single-threaded FUSE process.
#include <stdint.h>
#include <signal.h>
#include <time.h>

// C ABI of the pure scalar definitions extracted from session.ll.
extern int64_t step(int64_t, int64_t, int64_t);
extern int64_t tick_stage(int64_t, int64_t);
extern int64_t remaining(int64_t, int64_t, int64_t, int64_t);
extern int64_t fixture(int64_t, int64_t, int64_t, int64_t);

enum { CELLAR = 11, MIRROR = 13, CELLAR_STILL = 16, MIRROR_STILL = 17, PASS = 10, TICK = 16, REVOKE = 17 };
static struct {
    int enabled;
    int64_t room, stage, seconds;
    struct timespec start;
} lease;
static volatile sig_atomic_t withdrawn;

// Only set a flag in signal context. The next callback applies the event.
static void withdraw(int signo) {
    (void)signo;
    withdrawn = 1;
}

// Replay the checked build-time passage for the selected public graph.
static int begin_room(struct timespec now, int64_t room) {
    int64_t s = 0;
    const int mirror[] = {1, 2, 3, PASS};
    const int cellar[] = {1, 2, 3, 4, 5, 6, 7, 7, 8, 9, PASS};
    if (room != MIRROR && room != CELLAR) return -EINVAL;
    const int *events = room == MIRROR ? mirror : cellar;
    size_t count = room == MIRROR ? sizeof(mirror)/sizeof(*mirror) : sizeof(cellar)/sizeof(*cellar);
    for (size_t i = 0; i < count; ++i) {
        int64_t next = step(s, events[i], 1);
        lease.seconds = remaining(s, next, lease.seconds, events[i]);
        s = next;
    }
    lease.enabled = 1;
    lease.room = room;
    lease.stage = s;
    lease.start = now;
    return s == room && lease.seconds == 60 ? 0 : -EACCES;
}

// Replay at most 60 ticks. Anchor every boundary to the original passage.
static int advance_room(struct timespec now) {
    if (lease.stage != lease.room) return -EACCES;
    if (withdrawn || now.tv_sec < lease.start.tv_sec ||
        (now.tv_sec == lease.start.tv_sec && now.tv_nsec < lease.start.tv_nsec)) {
        lease.stage = step(lease.stage, REVOKE, 1);
        lease.seconds = 0;
        return -EACCES;
    }
    time_t elapsed = now.tv_sec - lease.start.tv_sec;
    if (now.tv_nsec < lease.start.tv_nsec) --elapsed;
    while (lease.seconds > 0 && elapsed >= 61 - lease.seconds) {
        int64_t prior = lease.stage;
        lease.stage = tick_stage(prior, lease.seconds);
        lease.seconds = remaining(prior, lease.stage, lease.seconds, TICK);
    }
    return lease.stage == lease.room && lease.seconds > 0 ? 0 : -EACCES;
}

// Suspend counts against the deadline. A clock failure permanently closes access.
static int check_lease(void) {
    if (!lease.enabled) return 0;
    struct timespec now = {0};
    if (clock_gettime(CLOCK_BOOTTIME, &now)) withdrawn = 1;
    return advance_room(now);
}

// Require both the resource's graph and its node to match the live lease.
static int authorize_file(const char *data) {
    if (!lease.enabled) return 0;
    if (check_lease()) return -EACCES;
    if (data == ledger)
        return fixture(lease.stage, MIRROR, lease.seconds, 26) == 1313 ? 0 : -EACCES;
    if (data == recipe)
        return fixture(lease.stage, MIRROR_STILL, lease.seconds, 27) == 1317 ? 0 : -EACCES;
    if (data == cellar_ledger)
        return fixture(lease.stage, CELLAR, lease.seconds, 26) == 1111 ? 0 : -EACCES;
    if (data == cellar_recipe)
        return fixture(lease.stage, CELLAR_STILL, lease.seconds, 27) == 1116 ? 0 : -EACCES;
    return -EACCES;
}
