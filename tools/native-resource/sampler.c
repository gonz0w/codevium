/* SPDX-License-Identifier: BSD-3-Clause */
/* Native macOS qualification observer; no product/runtime dependency. */
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <mach/mach_time.h>
#include <poll.h>
#include <pthread.h>
#include <pthread/qos.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_PROCESSES 4096
#define MAX_CHILDREN 256
#define PERIOD_NS 5000000ULL
struct entry { int pid, role, live, parent; unsigned long long birth, last, mach_start; };
static struct entry entries[MAX_PROCESSES];
static int count;
static FILE *output;
// Keep filesystem stalls off the sampling thread. A slot belongs to the
// writer until its entire write succeeds. Never block for space or lose rows
// and report success. The state sampler charges the full pending capacity.
#define TRACE_CHUNK 65536
#define TRACE_SLOTS 4
static struct {
    pthread_mutex_t lock;
    pthread_cond_t ready;
    pthread_t thread;
    unsigned head, count;
    int done, failed;
    struct { char bytes[TRACE_CHUNK]; int size; } slots[TRACE_SLOTS];
} trace = {.lock = PTHREAD_MUTEX_INITIALIZER, .ready = PTHREAD_COND_INITIALIZER};

static int enqueue(void *unused, const char *bytes, int size) {
    (void)unused;
    pthread_mutex_lock(&trace.lock);
    if (size < 0 || size > TRACE_CHUNK || trace.count == TRACE_SLOTS || trace.failed) {
        trace.failed = 1;
        pthread_mutex_unlock(&trace.lock);
        errno = EIO;
        return -1;
    }
    unsigned tail = (trace.head + trace.count) % TRACE_SLOTS;
    memcpy(trace.slots[tail].bytes, bytes, size);
    trace.slots[tail].size = size;
    trace.count++;
    pthread_cond_signal(&trace.ready);
    pthread_mutex_unlock(&trace.lock);
    return size;
}

static void *write_trace(void *arg) {
    FILE *file = arg;
    pthread_mutex_lock(&trace.lock);
    for (;;) {
        while (!trace.count && !trace.done) pthread_cond_wait(&trace.ready, &trace.lock);
        if (!trace.count) break;
        unsigned slot = trace.head;
        size_t size = trace.slots[slot].size;
        pthread_mutex_unlock(&trace.lock);
        size_t written = fwrite(trace.slots[slot].bytes, 1, size, file);
        pthread_mutex_lock(&trace.lock);
        if (written != size || ferror(file)) {
            trace.failed = 1;
            break;
        }
        trace.head = (slot + 1) % TRACE_SLOTS;
        trace.count--;
    }
    pthread_mutex_unlock(&trace.lock);
    return NULL;
}

static int start_trace(FILE *file) {
    if (setvbuf(file, NULL, _IONBF, 0)) return 1;
    output = funopen(NULL, NULL, enqueue, NULL, NULL);
    if (!output || setvbuf(output, NULL, _IOFBF, TRACE_CHUNK)) return 1;
    return pthread_create(&trace.thread, NULL, write_trace, file);
}

static int finish_trace(FILE *file) {
    int err = fclose(output);
    pthread_mutex_lock(&trace.lock);
    trace.done = 1;
    pthread_cond_signal(&trace.ready);
    pthread_mutex_unlock(&trace.lock);
    if (pthread_join(trace.thread, NULL)) return 1;
    return fclose(file) || err || trace.failed || trace.count;
}

static mach_timebase_info_data_t timebase;
static unsigned long long last_sample_start, last_sample_end, last_sample_work;
static unsigned long long period_remaining(unsigned long long start, unsigned long long now) {
    unsigned long long elapsed = now-start;
    return elapsed >= PERIOD_NS ? 0 : PERIOD_NS-elapsed;
}
static int observer_qos(void) {
    qos_class_t actual;
    int relative;
    if (pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0)) return 1;
    if (pthread_get_qos_class_np(pthread_self(), &actual, &relative)) return 1;
    return actual != QOS_CLASS_USER_INTERACTIVE || relative != 0;
}
static unsigned long long cpu_ns(unsigned long long ticks) {
    return (unsigned long long)((__uint128_t)ticks * timebase.numer / timebase.denom);
}

static unsigned long long now_ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) exit(2);
    return (unsigned long long)t.tv_sec * 1000000000ULL + t.tv_nsec;
}
static unsigned long long birth(struct proc_bsdinfo *b) {
    return b->pbi_start_tvsec * 1000000ULL + b->pbi_start_tvusec;
}
static void add(int pid, int role, int parent) {
    struct proc_bsdinfo b;
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &b, sizeof(b)) != sizeof(b)) return;
    for (int i = 0; i < count; i++)
        if (entries[i].pid == pid && entries[i].birth == birth(&b)) return;
    if (count == MAX_PROCESSES) exit(3);
    entries[count++] = (struct entry){pid, role, 1, parent, birth(&b), now_ns(), 0};
}
static int sample(void) {
    unsigned long long tick = now_ns();
    last_sample_start = tick;
    fprintf(output, "{\"tick_ns\":%llu,\"previous_work_ns\":%llu,\"previous_wait_ns\":%llu}\n",
        tick, last_sample_work, last_sample_end ? tick-last_sample_end : 0);
    for (int i = 0; i < count; i++) {
        struct entry *e = &entries[i];
        if (!e->live) continue;
        struct proc_bsdinfo b;
        struct rusage_info_v1 u;
        errno = 0;
        int n = proc_pidinfo(e->pid, PROC_PIDTBSDINFO, 0, &b, sizeof(b));
        int info_errno = errno;
        int bsd_same = n == sizeof(b) && birth(&b) == e->birth;
        int replaced = n == sizeof(b) && !bsd_same;
        // Resource snapshots remain queryable for zombies after basic process
        // info disappears. Bind that fallback to the previously observed Mach
        // start identity; a PID alone cannot authorize a replacement process.
        int usage_failed = proc_pid_rusage(e->pid, RUSAGE_INFO_V1, (rusage_info_t *)&u) != 0;
        if (usage_failed) info_errno = errno;
        int usage_same = !usage_failed && e->mach_start && u.ri_proc_start_abstime == e->mach_start;
        if (!usage_failed && e->mach_start && !usage_same) replaced = 1;
        if ((!bsd_same && !usage_same) || replaced || usage_failed) {
            int absent = replaced || (kill(e->pid, 0) == -1 && errno == ESRCH);
            if (!absent) {
                if (info_errno != EPERM && info_errno != EACCES && info_errno != ESRCH && info_errno != ENOENT && info_errno != 0) return 4;
                // Exiting processes can lose inspectable credentials before
                // PID disappearance. Retain uncertainty, never infer death.
                fprintf(output,"{\"pid\":%d,\"birth\":%llu,\"role\":%d,\"time_ns\":%llu,\"unreadable\":true}\n",e->pid,e->birth,e->role,tick);
                continue;
            }
            fprintf(output, "{\"pid\":%d,\"birth\":%llu,\"role\":%d,\"time_ns\":%llu,\"live\":false}\n",
                e->pid, e->birth, e->role, tick);
            e->live = 0;
            continue;
        }
        e->mach_start = u.ri_proc_start_abstime;
        // A fork can be sampled before its fixed child calls setsid/exec.
        // Re-evaluate ancestry after the parent's session becomes observable.
        if (e->parent >= 0) {
            int parent_role = entries[e->parent].role;
            int current_role = parent_role == 0 ? (bsd_same && b.pbi_pgid == b.pbi_pid ? 1 : 2) : parent_role;
            if (e->role == 2 && current_role == 1) e->role = 1;
        }
        e->last = tick;
        char image[33];
        for (int j = 0; j < 16; j++) snprintf(image + j * 2, 3, "%02x", u.ri_uuid[j]);
        fprintf(output, "{\"pid\":%d,\"birth\":%llu,\"role\":%d,\"time_ns\":%llu,\"live\":true,\"image\":\"%s\",\"rss\":%llu,\"user_ns\":%llu,\"system_ns\":%llu,\"kernel_exited\":%s}\n",
            e->pid, e->birth, e->role, tick, image, u.ri_resident_size, cpu_ns(u.ri_user_time), cpu_ns(u.ri_system_time), u.ri_proc_exit_abstime ? "true" : "false");
        if (u.ri_proc_exit_abstime) continue;
        int children[MAX_CHILDREN];
        // libproc takes buffer bytes but returns a PID count, unlike proc_listpids.
        int children_count = proc_listchildpids(e->pid, children, sizeof(children));
        if (children_count >= MAX_CHILDREN) { fprintf(stderr,"child capacity count=%d\n",children_count); return 5; }
        if (children_count < 0) { if (errno == ESRCH) continue; fprintf(stderr,"children errno=%d\n",errno); return 6; }
        for (int j = 0; j < children_count; j++) {
            struct proc_bsdinfo child;
            if (proc_pidinfo(children[j], PROC_PIDTBSDINFO, 0, &child, sizeof(child)) != sizeof(child)) continue;
            // The fixed verifier starts a new session. Providers inherit the
            // controller's group; all verifier descendants stay executor-owned.
            int role = e->role;
            if (role == 0) role = child.pbi_pgid == child.pbi_pid ? 1 : 2;
            add(children[j], role, i);
        }
    }
    last_sample_end = now_ns();
    last_sample_work = last_sample_end - tick;
    return ferror(output) ? 7 : 0;
}
static void burn(void) {
    unsigned long long end = now_ns() + 100000000ULL;
    volatile unsigned long x = 1;
    while (now_ns() < end) x = x * 33 + 1;
}
static int self_test(void) {
    // Independent cadence cases: work consumes the poll's existing five-ms
    // period. An already-overdue sample must not incur another intentional wait.
    if (period_remaining(100, 1000100) != 4000000ULL ||
        period_remaining(100, 5000100) != 0 ||
        period_remaining(100, 32105100) != 0) return 27;
    struct rusage_info_v1 a, b;
    struct rusage r, before, after;
    if (getrusage(RUSAGE_SELF, &before)) return 9;
    if (proc_pid_rusage(getpid(), RUSAGE_INFO_V1, (rusage_info_t *)&a)) return 10;
    burn();
    if (proc_pid_rusage(getpid(), RUSAGE_INFO_V1, (rusage_info_t *)&b)) return 11;
    if (getrusage(RUSAGE_SELF, &after)) return 9;
    unsigned long long live_ns = cpu_ns(b.ri_user_time + b.ri_system_time - a.ri_user_time - a.ri_system_time);
    long long waited_ns = ((after.ru_utime.tv_sec-before.ru_utime.tv_sec+after.ru_stime.tv_sec-before.ru_stime.tv_sec)*1000000LL+after.ru_utime.tv_usec-before.ru_utime.tv_usec+after.ru_stime.tv_usec-before.ru_stime.tv_usec)*1000LL;
    if (b.ri_resident_size < 4096 || live_ns < 30000000ULL || llabs((long long)live_ns-waited_ns)>10000000LL) return 12;
    int p = fork();
    if (p < 0) return 13;
    if (p == 0) {
        int child = fork();
        if (child < 0) _exit(14);
        if (child == 0) { burn(); _exit(0); }
        int status; if (waitpid(child, &status, 0) != child || status) _exit(15);
        _exit(0);
    }
    int status;
    if (wait4(p, &status, 0, &r) != p || status || r.ru_utime.tv_sec * 1000000LL + r.ru_utime.tv_usec + r.ru_stime.tv_sec * 1000000LL + r.ru_stime.tv_usec < 30000) return 16;
    p = fork();
    if (p < 0) return 17;
    if (!p) { burn(); _exit(0); }
    output = tmpfile(); if (!output) return 18;
    int slot = count;
    add(p, 0, -1);
    if (sample() || count != slot + 1 || !entries[slot].mach_start) return 19;
    siginfo_t info;
    if (waitid(P_PID, p, &info, WEXITED | WNOWAIT)) return 20;
    if (proc_pid_rusage(p, RUSAGE_INFO_V1, (rusage_info_t *)&b) || !b.ri_proc_exit_abstime || b.ri_proc_start_abstime != entries[slot].mach_start) return 21;
    if (sample() || !entries[slot].live) return 22; // A zombie is not proven absent.
    if (wait4(p, &status, 0, &r) != p || status) return 23;
    waited_ns = (r.ru_utime.tv_sec * 1000000LL + r.ru_utime.tv_usec + r.ru_stime.tv_sec * 1000000LL + r.ru_stime.tv_usec) * 1000LL;
    if (llabs((long long)cpu_ns(b.ri_user_time+b.ri_system_time)-waited_ns)>10000000LL) return 24;
    if (sample() || entries[slot].live) return 25;
    fclose(output);
    if (last_sample_work == 0 || observer_qos()) return 26;
    puts("native deadline cadence/interactive observer QoS, Mach-time/RSS/waited-descendant CPU and birth-bound zombie snapshots verified");
    return 0;
}
static int observe(void) {
    const unsigned long long period_ticks =
        (unsigned long long)(((__uint128_t)PERIOD_NS * timebase.denom + timebase.numer-1) / timebase.numer);
    char input[4096]; size_t used = 0; int stopping = 0;
    while (!stopping) {
        ssize_t n = read(STDIN_FILENO, input + used, sizeof(input) - used - 1);
        if (n == 0) stopping = 1;
        else if (n > 0) {
            used += n; input[used] = 0;
            char *line = input, *end;
            while ((end = strchr(line, '\n'))) {
                *end = 0; int pid; char extra;
                if (sscanf(line, "+ %d %c", &pid, &extra) != 1 || pid < 1) return 1;
                add(pid, 0, -1); line = end + 1;
            }
            used -= line - input; memmove(input, line, used);
            if (used == sizeof(input) - 1) return 1;
        } else if (errno != EAGAIN && errno != EINTR) return 1;
        // A pause between checking the remaining budget and entering
        // mach_wait_until must not move the original wake deadline.
        unsigned long long deadline = mach_absolute_time() + period_ticks;
        int err = sample(); if (err) return err;
        unsigned long long remaining = period_remaining(last_sample_start, now_ns());
        if (!stopping && remaining) {
            kern_return_t waited = mach_wait_until(deadline);
            if (waited != KERN_SUCCESS && waited != KERN_ABORTED) return 8;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (mach_timebase_info(&timebase) != KERN_SUCCESS || !timebase.denom) return 1;
    if (observer_qos()) return 1;
    if (argc == 2 && !strcmp(argv[1], "--self-test")) return self_test();
    if (argc != 2) return 1;
    FILE *file = fopen(argv[1], "wx"); if (!file) return 1;
    if (fchmod(fileno(file), 0600)) return 1;
    if (fcntl(STDIN_FILENO, F_SETFL, O_NONBLOCK)) return 1;
    if (start_trace(file)) return 1;
    int err = observe();
    if (finish_trace(file)) return 7;
    return err;
}
