// Linux coverage build only. K resolves SQLite dynamically, so wrap its loader.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

typedef struct sqlite3_stmt stmt;
typedef struct sqlite3 sqlite3;
extern void *__real_dlsym(void *, const char *);
static const char *(*sql)(stmt *);
static int (*step)(stmt *);
static int (*bind_text)(stmt *, int, const char *, int, void (*)(void *));
static int (*bind_int)(stmt *, int, int64_t);
typedef int (*row_callback)(void *, int, char **, char **);
static int (*execute)(sqlite3 *, const char *, row_callback, void *, char **);
static int (*open_db)(const char *, sqlite3 **, int, const char *);

// Consume one matching call in a private test directory. A second marker
// allows the first row to be delivered before a cursor fails.
static int fail(const char *op, const char *query) {
    const char *path = getenv("K3S_SQLITE_FAULT");
    if (!path || !query) return 0;
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char plan[512];
    int match = fgets(plan, sizeof plan, f) && !strncmp(plan, op, strlen(op))
                && strstr(query, plan + strlen(op));
    fclose(f);
    const char *skip = getenv("K3S_SQLITE_SKIP");
    if (!match) return 0;
    struct stat marker;
    if (skip && stat(skip, &marker) == 0) {
        if (marker.st_size > 1) truncate(skip, marker.st_size - 1);
        else unlink(skip);
        return 0;
    }
    return unlink(path) == 0;
}

static int test_step(stmt *s) {
    if (fail("step|", sql(s))) return 10; // SQLITE_IOERR
    int rc = step(s);
    // Hold a real WAL reader on its current row while a separate writer
    // commits. Neither the statement result nor any column is substituted.
    if (rc == 100 && fail("hold|", sql(s))) {
        const char *gate = getenv("K3S_SQLITE_GATE");
        for (int i = 0; i < 5000 && gate && access(gate, F_OK) == 0; i++)
            usleep(1000);
    }
    return rc;
}
static int test_text(stmt *s, int i, const char *p, int n, void (*destroy)(void *)) {
    if (!fail("text|", sql(s))) return bind_text(s, i, p, n, destroy);
    if (p && n >= 0 && destroy && destroy != (void (*)(void *))-1) destroy((void *)p);
    return 7; // SQLITE_NOMEM
}
static int test_int(stmt *s, int i, int64_t v) {
    return fail("int|", sql(s)) ? 7 : bind_int(s, i, v);
}
static int deny_wal_reader;
static int test_exec(sqlite3 *db, const char *query, row_callback cb, void *arg, char **error) {
    if (fail("wal-denied|", query)) {
        deny_wal_reader = 1;
        return 14;
    }
    if (fail("wal|", query)) return 14;
    return execute(db, query, cb, arg, error);
}
static int test_open(const char *path, sqlite3 **db, int flags, const char *vfs) {
    if (deny_wal_reader && flags == 2) {
        deny_wal_reader = 0;
        *db = NULL;
        return 14;
    }
    if (!fail("open|", path)) return open_db(path, db, flags, vfs);
    *db = NULL;
    return 14; // SQLITE_CANTOPEN
}

void *__wrap_dlsym(void *h, const char *name) {
    void *p = __real_dlsym(h, name);
    if (!p) return p;
    if (!strcmp(name, "sqlite3_open_v2")) {
        sql = __real_dlsym(h, "sqlite3_sql");
        open_db = p;
        return test_open;
    }
    if (!strcmp(name, "sqlite3_exec")) { execute = p; return test_exec; }
    if (!strcmp(name, "sqlite3_step")) { step = p; return test_step; }
    if (!strcmp(name, "sqlite3_bind_text")) { bind_text = p; return test_text; }
    if (!strcmp(name, "sqlite3_bind_int64")) { bind_int = p; return test_int; }
    return p;
}
