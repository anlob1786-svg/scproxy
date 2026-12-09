// scproxy.c v0.3 - proxy for libSCAnd.so (GTA SA Android arm64, Newthings 2.10) + minimal CLEO loader.
// The real libSCAnd.so is shipped renamed as libSCOrg.so and pulled in as a dependency.
//
// How it works (no inline hooks, no AML):
//  * libGTASA.so dispatches script opcodes through a table of 27 function pointers (ProcessCommandsNNN),
//    and opcodes > 2699 (CLEO range) through ONE GOT slot. We overwrite those data slots.
//  * Scripts (*.csa / *.cs) are read from  <app files dir>/CLEO/  and started with CTheScripts::StartNewScript.
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

// ---- offsets inside libGTASA.so of THIS build (checked at runtime before anything is patched) ----
#define OFF_DISPATCH_TABLE 0x82bb28ULL   // 27 x { function pointer, this-adjust }
#define OFF_GOT_OVER2699   0x84e1a0ULL   // GOT slot used for opcodes > 2699
#define OFF_PC0            0x3f44c8ULL   // ProcessCommands0To99
#define OFF_PC26           0x40bd74ULL   // ProcessCommands2600To2699
#define OFF_TEXT_END       0x810e98ULL
#define OFF_RELRO_END      0x852000ULL
#define OFF_IMAGE_END      0xd3e000ULL
// CRunningScript field offsets (same layout as the iOS build)
#define OFF_NAME   0x10
#define OFF_BASEIP 0x18
#define OFF_CURIP  0x20

#define OP_TERMINATE 0x004E
#define TABLE_N 27
#define MAX_SCRIPTS 32

typedef int (*Handler_t)(void *self, int opcode);
typedef void *(*StartNewScript_t)(uint8_t *ip);
typedef void (*Collect_t)(void *self, short n);
typedef int32_t *(*GetVar_t)(void *self, unsigned char x);
typedef void (*SetCond_t)(void *self, unsigned char c);

static char g_logpath[600], g_cleodir[600];
static uintptr_t g_base;
static Handler_t g_orig[TABLE_N];
static StartNewScript_t g_start;
static Collect_t g_collect;
static GetVar_t g_getvar;
static SetCond_t g_setcond;
static int32_t *g_params;
static volatile uint32_t *g_frame;
static volatile int g_started;
static int g_oplogs;
static unsigned long g_calls;
static double g_t_install;
static double now_s(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec + ts.tv_nsec / 1e9; }

static void LOG(const char *fmt, ...) {
    FILE *f = fopen(g_logpath, "a");
    if (!f) return;
    va_list ap; va_start(ap, fmt); vfprintf(f, fmt, ap); va_end(ap);
    fputc('\n', f); fclose(f);
}

// ---------------------------------------------------------------- memory access (inside libGTASA only)
static int mem_read(uint32_t off, int size, uint32_t *out) {
    if ((size != 1 && size != 2 && size != 4) || (uint64_t)off + size > OFF_IMAGE_END) return -1;
    uint32_t v = 0; memcpy(&v, (void *)(g_base + off), size); *out = v; return 0;
}
static int mem_write(uint32_t off, int size, uint32_t val) {
    if ((size != 1 && size != 2 && size != 4) || (uint64_t)off + size > OFF_IMAGE_END) return -1;
    if (off < OFF_TEXT_END) return -2;                       // never patch code (other threads may be running it)
    uintptr_t ps = (uintptr_t)sysconf(_SC_PAGESIZE), a = g_base + off;
    uintptr_t p0 = a & ~(ps - 1), p1 = (a + size + ps - 1) & ~(ps - 1);
    int orig = (off < OFF_RELRO_END) ? PROT_READ : (PROT_READ | PROT_WRITE);
    if (mprotect((void *)p0, p1 - p0, PROT_READ | PROT_WRITE) != 0) return -3;
    memcpy((void *)a, &val, size);
    if (orig != (PROT_READ | PROT_WRITE)) mprotect((void *)p0, p1 - p0, orig);
    return 0;
}

// ---------------------------------------------------------------- CLEO opcodes
static int cleo_exec(void *self, int op) {
    int32_t *P = g_params;
    switch (op) {
    case 0x0A8C: {   // write_memory offset size value vp          (offset is relative to libGTASA.so)
        g_collect(self, 4);
        int r = mem_write((uint32_t)P[0], P[1], (uint32_t)P[2]);
        if (g_oplogs++ < 40) LOG("CLEO 0A8C write off=%#x size=%d val=%#x -> %d", (uint32_t)P[0], P[1], (uint32_t)P[2], r);
        return 0; }
    case 0x0A8D: {   // read_memory offset size vp -> var
        g_collect(self, 3);
        uint32_t v = 0; int r = mem_read((uint32_t)P[0], P[1], &v);
        *g_getvar(self, 0) = (r == 0) ? (int32_t)v : 0;
        if (g_oplogs++ < 40) LOG("CLEO 0A8D read off=%#x size=%d -> r=%d val=%#x", (uint32_t)P[0], P[1], r, v);
        return 0; }
    case 0x0A8E: case 0x0A8F: case 0x0A90: case 0x0A91: {   // int add / sub / mul / div  a b -> var
        g_collect(self, 2);
        int32_t a = P[0], b = P[1], r = 0;
        if (op == 0x0A8E) r = a + b; else if (op == 0x0A8F) r = a - b; else if (op == 0x0A90) r = a * b; else r = b ? a / b : 0;
        *g_getvar(self, 0) = r;
        if (g_oplogs++ < 40) LOG("CLEO %04X (%d, %d) -> %d", op, a, b, r);
        return 0; }
    case 0x0AB0: {   // key_pressed key -> condition (no keyboard: always false)
        g_collect(self, 1);
        g_setcond(self, 0);
        if (g_oplogs++ < 40) LOG("CLEO 0AB0 key_pressed %d -> false", P[0]);
        return 0; }
    default:
        LOG("UNSUPPORTED CLEO opcode %04X in script %p - terminating that script", op, self);
        return g_orig[0](self, OP_TERMINATE);
    }
}

static int hook_over2699(void *self, int op) { return cleo_exec(self, op); }

// ---------------------------------------------------------------- script loading
static void start_scripts(void) {
    DIR *d = opendir(g_cleodir);
    if (!d) { LOG("cannot open %s", g_cleodir); return; }
    struct dirent *e; int n = 0;
    while ((e = readdir(d)) && n < MAX_SCRIPTS) {
        const char *dot = strrchr(e->d_name, '.');
        if (!dot || (strcasecmp(dot, ".csa") && strcasecmp(dot, ".cs"))) continue;
        char path[900]; snprintf(path, sizeof(path), "%s/%s", g_cleodir, e->d_name);
        FILE *f = fopen(path, "rb"); if (!f) continue;
        fseek(f, 0, SEEK_END); long len = ftell(f); fseek(f, 0, SEEK_SET);
        if (len < 4 || len > (1 << 20)) { fclose(f); LOG("skip %s (size %ld)", e->d_name, len); continue; }
        uint8_t *buf = (uint8_t *)calloc(1, (size_t)len + 64);
        size_t got = fread(buf, 1, (size_t)len, f); fclose(f); (void)got;
        uint8_t *s = (uint8_t *)g_start(buf);
        if (!s) { LOG("StartNewScript failed for %s", e->d_name); free(buf); continue; }
        *(uint8_t **)(s + OFF_BASEIP) = buf;
        *(uint8_t **)(s + OFF_CURIP) = buf;
        memset(s + OFF_NAME, 0, 8);
        for (int i = 0; i < 7 && e->d_name[i] && e->d_name[i] != '.'; i++) s[OFF_NAME + i] = (uint8_t)toupper((unsigned char)e->d_name[i]);
        LOG("started %s : %ld bytes, script=%p, first bytes %02x %02x %02x %02x", e->d_name, len, (void *)s, buf[0], buf[1], buf[2], buf[3]);
        n++;
    }
    closedir(d);
    LOG("%d script(s) started", n);
}

static int hook_group0(void *self, int op) {
    g_calls++;
    if (g_calls == 1) LOG("group-0 hook is active (first call)");
    if (!g_started) {
        double dt = now_s() - g_t_install;
        if ((g_calls % 50000) == 0) LOG("waiting: calls=%lu frame=%u elapsed=%.1fs", g_calls, g_frame ? *g_frame : 0, dt);
        if ((g_frame && *g_frame > 900) || dt >= 25.0) {
            g_started = 1;
            LOG("starting scripts (frame counter %u, %.1fs after install)", g_frame ? *g_frame : 0, dt);
            start_scripts();
        }
    }
    return g_orig[0](self, op);
}

// ---------------------------------------------------------------- installation
static int protect_write64(uintptr_t addr, uint64_t val) {
    uintptr_t ps = (uintptr_t)sysconf(_SC_PAGESIZE), p0 = addr & ~(ps - 1);
    if (mprotect((void *)p0, ps, PROT_READ | PROT_WRITE) != 0) return -1;
    *(volatile uint64_t *)addr = val;
    mprotect((void *)p0, ps, PROT_READ);
    return 0;
}

static void install(void *h) {
    g_start   = (StartNewScript_t)dlsym(h, "_ZN11CTheScripts14StartNewScriptEPh");
    g_collect = (Collect_t)dlsym(h, "_ZN14CRunningScript17CollectParametersEs");
    g_getvar  = (GetVar_t)dlsym(h, "_ZN14CRunningScript26GetPointerToScriptVariableEh");
    g_setcond = (SetCond_t)dlsym(h, "_ZN14CRunningScript17UpdateCompareFlagEh");
    g_params  = (int32_t *)dlsym(h, "ScriptParams");
    g_frame   = (volatile uint32_t *)dlsym(h, "_ZN6CTimer14m_FrameCounterE");
    if (!g_start || !g_collect || !g_getvar || !g_setcond || !g_params) { LOG("missing symbols - not installing"); return; }
    Dl_info di; if (!dladdr((void *)g_start, &di)) { LOG("dladdr failed"); return; }
    g_base = (uintptr_t)di.dli_fbase;
    LOG("libGTASA base %p, frame counter symbol %p", (void *)g_base, (void *)g_frame);

    uint64_t *tbl = (uint64_t *)(g_base + OFF_DISPATCH_TABLE);
    uint64_t *got = (uint64_t *)(g_base + OFF_GOT_OVER2699);
    if (tbl[0] != g_base + OFF_PC0 || tbl[26 * 2] != g_base + OFF_PC26 || *got != g_base + OFF_PC26) {
        LOG("VERSION CHECK FAILED (tbl[0]=%#llx tbl[26]=%#llx got=%#llx) - nothing patched",
            (unsigned long long)tbl[0], (unsigned long long)tbl[52], (unsigned long long)*got);
        return;
    }
    LOG("VERSION CHECK OK");
    for (int i = 0; i < TABLE_N; i++) g_orig[i] = (Handler_t)tbl[i * 2];
    int r1 = protect_write64((uintptr_t)&tbl[0], (uint64_t)(uintptr_t)hook_group0);
    int r2 = protect_write64((uintptr_t)got, (uint64_t)(uintptr_t)hook_over2699);
    g_t_install = now_s();
    LOG("patched group0 handler (%d) and >2699 GOT slot (%d)", r1, r2);
}

static void *worker(void *arg) {
    (void)arg;
    void *h = NULL;
    for (int i = 0; i < 600 && !h; i++) {
        h = dlopen("libGTASA.so", RTLD_NOW | RTLD_NOLOAD);
        if (!h) usleep(100000);
    }
    if (!h) { LOG("libGTASA.so was not loaded within 60 s"); return NULL; }
    LOG("libGTASA.so handle %p", h);
    install(h);
    return NULL;
}

__attribute__((constructor)) static void proxy_init(void) {
    char pkg[256] = {0};
    FILE *f = fopen("/proc/self/cmdline", "r");
    if (f) { size_t n = fread(pkg, 1, sizeof(pkg) - 1, f); (void)n; fclose(f); }
    char dir[400];
    snprintf(dir, sizeof(dir), "/storage/emulated/0/Android/data/%s/files", pkg);
    mkdir(dir, 0777);
    snprintf(g_cleodir, sizeof(g_cleodir), "%s/CLEO", dir);
    mkdir(g_cleodir, 0777);
    snprintf(g_logpath, sizeof(g_logpath), "%s/cleo_proxy.log", dir);
    LOG("scproxy v0.3 loaded, pid=%d process=%s", (int)getpid(), pkg);
    pthread_t t; pthread_create(&t, NULL, worker, NULL); pthread_detach(t);
}
