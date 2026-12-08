// scproxy.c - proxy for libSCAnd.so (GTA SA Android arm64). Loads the real library (renamed libSCOrg.so) as a dependency.
// v0: only proves that our code is loaded and that libGTASA.so's exported symbols can be found by name.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_logpath[600];

static void LOG(const char *fmt, ...) {
    FILE *f = fopen(g_logpath, "a");
    if (!f) return;
    va_list ap; va_start(ap, fmt); vfprintf(f, fmt, ap); va_end(ap);
    fputc('\n', f); fclose(f);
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
    static const char *names[] = {
        "_ZN11CTheScripts14StartNewScriptEPh",
        "_ZN11CTheScripts11ScriptSpaceE",
        "ScriptParams",
        "_ZN14CRunningScript7ProcessEv",
        "_ZN14CRunningScript17ProcessOneCommandEv",
        "_ZN14CRunningScript17CollectParametersEs",
        "_ZN14CRunningScript15StoreParametersEs",
        "_ZN14CRunningScript17UpdateCompareFlagEh",
        "_ZN14CRunningScript26GetPointerToScriptVariableEh",
        "_ZN11CTheScripts14pActiveScriptsE",
    };
    for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        void *p = dlsym(h, names[i]);
        LOG("%-52s %p", names[i], p);
        if (p && i == 0) { Dl_info di; if (dladdr(p, &di)) LOG("  lib base %p (%s)", di.dli_fbase, di.dli_fname); }
    }
    LOG("symbol lookup done");
    return NULL;
}

__attribute__((constructor)) static void proxy_init(void) {
    char pkg[256] = {0};
    FILE *f = fopen("/proc/self/cmdline", "r");
    if (f) { size_t n = fread(pkg, 1, sizeof(pkg) - 1, f); (void)n; fclose(f); }
    char dir[400];
    snprintf(dir, sizeof(dir), "/storage/emulated/0/Android/data/%s/files", pkg);
    mkdir(dir, 0777);
    snprintf(g_logpath, sizeof(g_logpath), "%s/cleo_proxy.log", dir);
    LOG("scproxy loaded, pid=%d process=%s", (int)getpid(), pkg);
    pthread_t t; pthread_create(&t, NULL, worker, NULL); pthread_detach(t);
}
