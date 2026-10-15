/* SPDX-License-Identifier: BSD-3-Clause */
/* Native macOS qualification observer; no product/runtime dependency. */
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <mach/mach_time.h>
#include <poll.h>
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
struct entry { int pid, role, live, parent; unsigned long long birth, last; };
static struct entry entries[MAX_PROCESSES];
static int count;
static FILE *output;
static mach_timebase_info_data_t timebase;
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
    entries[count++] = (struct entry){pid, role, 1, parent, birth(&b), now_ns()};
}
static int sample(void) {
    unsigned long long tick = now_ns();
    fprintf(output, "{\"tick_ns\":%llu}\n", tick);
    for (int i = 0; i < count; i++) {
        struct entry *e = &entries[i];
        if (!e->live) continue;
        struct proc_bsdinfo b;
        struct rusage_info_v1 u;
        errno = 0;
        int n = proc_pidinfo(e->pid, PROC_PIDTBSDINFO, 0, &b, sizeof(b));
        int info_errno = errno;
        int replaced = n == sizeof(b) && birth(&b) != e->birth;
        int usage_failed = 0;
        if (n == sizeof(b) && !replaced) {
            usage_failed = proc_pid_rusage(e->pid, RUSAGE_INFO_V1, (rusage_info_t *)&u) != 0;
            if (usage_failed) info_errno = errno;
        }
        if (n != sizeof(b) || replaced || usage_failed) {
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
        // A fork can be sampled before its fixed child calls setsid/exec.
        // Re-evaluate ancestry after the parent's session becomes observable.
        if (e->parent >= 0) {
            int parent_role = entries[e->parent].role;
            int current_role = parent_role == 0 ? (b.pbi_pgid == b.pbi_pid ? 1 : 2) : parent_role;
            if (e->role == 2 && current_role == 1) e->role = 1;
        }
        e->last = tick;
        char image[33];
        for (int j = 0; j < 16; j++) snprintf(image + j * 2, 3, "%02x", u.ri_uuid[j]);
        fprintf(output, "{\"pid\":%d,\"birth\":%llu,\"role\":%d,\"time_ns\":%llu,\"live\":true,\"image\":\"%s\",\"rss\":%llu,\"user_ns\":%llu,\"system_ns\":%llu}\n",
            e->pid, e->birth, e->role, tick, image, u.ri_resident_size, cpu_ns(u.ri_user_time), cpu_ns(u.ri_system_time));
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
    return ferror(output) ? 7 : 0;
}
static void burn(void) {
    unsigned long long end = now_ns() + 100000000ULL;
    volatile unsigned long x = 1;
    while (now_ns() < end) x = x * 33 + 1;
}
static int self_test(void) {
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
    puts("native rusage nanoseconds/RSS bytes and waited-descendant CPU verified");
    return 0;
}
int main(int argc, char **argv) {
    if (mach_timebase_info(&timebase) != KERN_SUCCESS || !timebase.denom) return 1;
    if (argc == 2 && !strcmp(argv[1], "--self-test")) return self_test();
    if (argc != 2) return 1;
    output = fopen(argv[1], "wx"); if (!output) return 1;
    if (fchmod(fileno(output), 0600)) return 1;
    setvbuf(output, NULL, _IOFBF, 65536);
    if (fcntl(STDIN_FILENO, F_SETFL, O_NONBLOCK)) return 1;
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
        int err = sample(); if (err) return err;
        struct timespec delay = {0, 5000000};
        nanosleep(&delay, NULL);
    }
    return fclose(output) ? 1 : 0;
}
