// SPDX-License-Identifier: GPL-2.0-only
// One public mirror session per single-threaded FUSE process.
#include <stdint.h>
#include <signal.h>
#include <time.h>

// C ABI of the pure scalar definitions extracted from session.ll.
extern int64_t step(int64_t, int64_t, int64_t);
extern int64_t tick_stage(int64_t, int64_t);
extern int64_t remaining(int64_t, int64_t, int64_t, int64_t);
extern int64_t fixture(int64_t, int64_t, int64_t, int64_t);

enum { MIRROR = 13, INNER = 17, PASS = 10, TICK = 16, REVOKE = 17 };
static struct {
    int enabled;
    int64_t stage, seconds;
    struct timespec start;
} lease;
static volatile sig_atomic_t withdrawn;

// Only set a flag in signal context. The next callback applies the event.
static void withdraw(int signo) {
    (void)signo;
    withdrawn = 1;
}

// Replay the same early passage as the fixture generator, once per mount.
static int begin_mirror(struct timespec now) {
    int64_t s = 0;
    const int events[] = {1, 2, 3, PASS};
    for (size_t i = 0; i < sizeof(events)/sizeof(events[0]); ++i) {
        int64_t next = step(s, events[i], 1);
        lease.seconds = remaining(s, next, lease.seconds, events[i]);
        s = next;
    }
    lease.enabled = 1;
    lease.stage = s;
    lease.start = now;
    return s == MIRROR && lease.seconds == 60 ? 0 : -EACCES;
}

// Replay at most 60 ticks. Anchor every boundary to the original passage.
static int advance_mirror(struct timespec now) {
    if (lease.stage != MIRROR) return -EACCES;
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
    return lease.stage == MIRROR && lease.seconds > 0 ? 0 : -EACCES;
}

// Suspend counts against the deadline. A clock failure permanently closes access.
static int check_lease(void) {
    if (!lease.enabled) return 0;
    struct timespec now = {0};
    if (clock_gettime(CLOCK_BOOTTIME, &now)) withdrawn = 1;
    return advance_mirror(now);
}

// Select only mirror resources, including for previously opened handles.
static int authorize_file(const char *data) {
    if (!lease.enabled) return 0;
    if (check_lease()) return -EACCES;
    int root = data == ledger;
    int64_t id = fixture(lease.stage, root ? MIRROR : INNER, lease.seconds, root ? 26 : 27);
    return id == (root ? 1313 : 1317) ? 0 : -EACCES;
}
