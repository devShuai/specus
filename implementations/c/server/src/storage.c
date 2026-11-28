#include "storage.h"

#include "crypto.h"
#include "control_presence.h"
#include "elasticsearch_traffic.h"
#include "http_share.h"
#include "json.h"
#include "owner_transfer_internal.h"
#include "traffic_capture.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <openssl/rand.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


static int exec_sql(sqlite3 *db, const char *sql)
{
    char *error = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &error);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "sqlite error: %s\n", error == NULL ? sqlite3_errmsg(db) : error);
        sqlite3_free(error);
        return -1;
    }
    return 0;
}

static int copy_text_column(sqlite3_stmt *stmt, int column, char *out, size_t out_len)
{
    const unsigned char *value = sqlite3_column_text(stmt, column);
    const char *text = value == NULL ? "" : (const char *)value;
    if (strlen(text) >= out_len) {
        return -1;
    }
    strcpy(out, text);
    return 0;
}

static int table_has_column(sqlite3 *db, const char *table, const char *column)
{
    char sql[128];
    int written = snprintf(sql, sizeof(sql), "PRAGMA table_info(%s)", table);
    if (written < 0 || (size_t)written >= sizeof(sql)) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        return -1;
    }
    int found = 0;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const unsigned char *name = sqlite3_column_text(stmt, 1);
        if (name != NULL && strcmp((const char *)name, column) == 0) {
            found = 1;
            break;
        }
    }
    sqlite3_finalize(stmt);
    return found;
}

static int add_column_if_missing(sqlite3 *db, const char *table, const char *column, const char *definition)
{
    int has_column = table_has_column(db, table, column);
    if (has_column < 0) {
        return -1;
    }
    if (has_column) {
        return 0;
    }
    char sql[512];
    int written = snprintf(sql, sizeof(sql), "ALTER TABLE %s ADD COLUMN %s %s", table, column, definition);
    if (written < 0 || (size_t)written >= sizeof(sql)) {
        return -1;
    }
    return exec_sql(db, sql);
}

/*
 * The tenant of a traffic usage row, as Java's TrafficUsage and ResourceTrafficUsage keep it: an
 * administrator's list is the tenant's rows, those of clients deleted since included, which a join
 * with client_account cannot find. Rows written before the column existed take their client's
 * tenant once; rows of clients already gone stay without one and are listed to no one.
 */
static int add_usage_tenant_column(sqlite3 *db, const char *table)
{
    int has_column = table_has_column(db, table, "tenant_id");
    if (has_column != 0) {
        return has_column < 0 ? -1 : 0;
    }
    char sql[512];
    int written = snprintf(sql, sizeof(sql),
        "ALTER TABLE %s ADD COLUMN tenant_id TEXT;"
        "UPDATE %s SET tenant_id = (SELECT c.tenant_id FROM client_account c WHERE c.rowid = %s.client_id "
        "OR (%s.client_id IS NULL AND c.client_name = %s.client_name) LIMIT 1)",
        table, table, table, table, table);
    if (written < 0 || (size_t)written >= sizeof(sql)) {
        return -1;
    }
    return exec_sql(db, sql);
}

static int open_db(const char *path, sqlite3 **db)
{
    int rc = sqlite3_open(path, db);
    if (rc != SQLITE_OK) {
        const char *error = *db == NULL ? "sqlite handle allocation failed" : sqlite3_errmsg(*db);
        fprintf(stderr, "failed to open sqlite database %s: %s\n", path, error);
        if (*db != NULL) {
            sqlite3_close(*db);
        }
        *db = NULL;
        return -1;
    }
    if (sqlite3_busy_timeout(*db, 5000) != SQLITE_OK) {
        fprintf(stderr, "failed to configure sqlite busy timeout for %s: %s\n",
                path,
                sqlite3_errmsg(*db));
        sqlite3_close(*db);
        *db = NULL;
        return -1;
    }
    return 0;
}

static const char *normalize_tenant_id(const char *tenant_id);

/*
 * Deletes every identity's workbench references to one object, whatever their tenant: no
 * reference may outlive its object, so an id handed out again never inherits one. Runs inside the
 * caller's transaction, next to the deletion of the object itself.
 */
static int workbench_delete_object_refs(sqlite3 *db, const char *kind, long long object_id)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "DELETE FROM management_workbench_item WHERE kind = ? AND object_id = ?",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, kind, -1, SQLITE_STATIC);
        sqlite3_bind_int64(stmt, 2, object_id);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    return rc;
}

/*
 * client_account ids are what runtime tokens, identities and every other table refer to, so one is
 * never handed out twice: AUTOINCREMENT, where a plain rowid would give a deleted newest account's
 * id to the next account created. id stays the rowid, so queries by rowid keep working.
 */
#define CLIENT_ACCOUNT_COLUMNS                              \
    "id INTEGER PRIMARY KEY AUTOINCREMENT,"                 \
    "tenant_id TEXT NOT NULL DEFAULT 'default',"            \
    "client_name TEXT NOT NULL UNIQUE,"                     \
    "owner_username TEXT NOT NULL DEFAULT 'admin',"         \
    "enabled INTEGER NOT NULL DEFAULT 1,"                   \
    "connection_limit_per_minute INTEGER NOT NULL DEFAULT 30," \
    "created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"   \
    "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP"

/*
 * Raises the client_account id sequence above every client id another table still refers to:
 * a client_id, or any *_client_id column. Before the migration below, SQLite could already have
 * handed such an id out, freed it with the account and kept it free; it must not come back.
 */
static int retire_referenced_client_ids(sqlite3 *db)
{
    sqlite3_stmt *columns = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT m.name, p.name FROM sqlite_master m JOIN pragma_table_info(m.name) p "
            "WHERE m.type = 'table' AND m.name <> 'client_account' AND m.name NOT LIKE 'sqlite\\_%' ESCAPE '\\' "
            "AND (p.name = 'client_id' OR p.name LIKE '%\\_client\\_id' ESCAPE '\\')",
            -1, &columns, NULL) != SQLITE_OK) {
        sqlite3_finalize(columns);
        return -1;
    }
    long long highest = 0;
    int rc = 0;
    int step;
    while (rc == 0 && (step = sqlite3_step(columns)) == SQLITE_ROW) {
        const char *table = (const char *)sqlite3_column_text(columns, 0);
        const char *column = (const char *)sqlite3_column_text(columns, 1);
        char sql[512];
        int written = table == NULL || column == NULL || strchr(table, '"') != NULL || strchr(column, '"') != NULL
            ? -1
            : snprintf(sql, sizeof(sql), "SELECT COALESCE(MAX(\"%s\"), 0) FROM \"%s\"", column, table);
        sqlite3_stmt *max = NULL;
        rc = written > 0 && (size_t)written < sizeof(sql)
                && sqlite3_prepare_v2(db, sql, -1, &max, NULL) == SQLITE_OK
                && sqlite3_step(max) == SQLITE_ROW
            ? 0 : -1;
        if (rc == 0 && sqlite3_column_int64(max, 0) > highest) {
            highest = sqlite3_column_int64(max, 0);
        }
        sqlite3_finalize(max);
    }
    if (rc == 0 && step != SQLITE_DONE) {
        rc = -1;
    }
    sqlite3_finalize(columns);
    sqlite3_stmt *sequence = NULL;
    if (rc == 0) {
        rc = exec_sql(db,
            "INSERT INTO sqlite_sequence(name, seq) SELECT 'client_account', COALESCE(MAX(id), 0) "
            "FROM client_account WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'client_account')");
    }
    if (rc == 0) {
        rc = sqlite3_prepare_v2(db, "UPDATE sqlite_sequence SET seq = MAX(seq, ?) WHERE name = 'client_account'",
                                -1, &sequence, NULL) == SQLITE_OK ? 0 : -1;
    }
    if (rc == 0) {
        sqlite3_bind_int64(sequence, 1, highest);
        rc = sqlite3_step(sequence) == SQLITE_DONE ? 0 : -1;
    }
    sqlite3_finalize(sequence);
    return rc;
}

/*
 * Databases from before client_account had an id column keyed it by client_name and used the
 * implicit rowid as the account id. The table is rebuilt once with CLIENT_ACCOUNT_COLUMNS; every
 * account keeps its rowid as its id, so nothing that refers to one changes.
 */
static int migrate_client_account_ids(sqlite3 *db)
{
    int has_id = table_has_column(db, "client_account", "id");
    if (has_id != 0) {
        return has_id < 0 ? -1 : 0;
    }
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) {
        return -1;
    }
    /* Another process may have migrated it while this one waited for the write lock. */
    has_id = table_has_column(db, "client_account", "id");
    int rc = has_id < 0 ? -1 : 0;
    if (rc == 0 && !has_id) {
        rc = exec_sql(db,
            "CREATE TABLE client_account_with_id (" CLIENT_ACCOUNT_COLUMNS ");"
            "INSERT INTO client_account_with_id(id, tenant_id, client_name, owner_username, enabled, "
            "connection_limit_per_minute, created_at, updated_at) "
            "SELECT rowid, tenant_id, client_name, owner_username, enabled, connection_limit_per_minute, "
            "created_at, updated_at FROM client_account ORDER BY rowid;"
            "DROP TABLE client_account;"
            "ALTER TABLE client_account_with_id RENAME TO client_account;");
        if (rc == 0) {
            rc = retire_referenced_client_ids(db);
        }
    }
    if (rc == 0) {
        rc = exec_sql(db, "COMMIT");
    }
    if (rc != 0) {
        (void)exec_sql(db, "ROLLBACK");
    }
    return rc;
}

#define MANAGEMENT_LOGIN_NAME_MAX_CHARS 80U
#define MANAGEMENT_LOGIN_NAME_INDEX "uq_management_user_tenant_login_name"

/*
 * Java ManagementUserService.loginNameKey: the login name trimmed and lower-cased. Only ASCII
 * letters fold, as SQLite's lower() does without ICU; other letters compare as written. 0 on
 * success, -1 when out is too small.
 */
static int management_login_name_key(const char *login_name, char *out, size_t out_len)
{
    const char *start = login_name == NULL ? "" : login_name;
    while (*start != '\0' && isspace((unsigned char)*start)) {
        ++start;
    }
    size_t len = strlen(start);
    while (len > 0U && isspace((unsigned char)start[len - 1U])) {
        --len;
    }
    if (len >= out_len) {
        return -1;
    }
    for (size_t i = 0U; i < len; ++i) {
        unsigned char ch = (unsigned char)start[i];
        out[i] = (char)(ch >= 'A' && ch <= 'Z' ? ch + ('a' - 'A') : ch);
    }
    out[len] = '\0';
    return 0;
}

/* Characters (not bytes) of a UTF-8 string, so the 80-character limit matches Java's. */
static size_t utf8_char_count(const char *text)
{
    size_t count = 0U;
    for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; ++p) {
        count += (*p & 0xC0U) != 0x80U;
    }
    return count;
}

/* A random UUID (version 4) as the key of a new account, like Java's newAccountKey. */
static int new_management_account_key(char out[37])
{
    unsigned char b[16];
    if (RAND_bytes(b, (int)sizeof(b)) != 1) {
        return -1;
    }
    b[6] = (unsigned char)((b[6] & 0x0FU) | 0x40U);
    b[8] = (unsigned char)((b[8] & 0x3FU) | 0x80U);
    snprintf(out, 37, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return 0;
}

static void set_migration_error(char *error, size_t error_len, const char *message)
{
    if (error != NULL && error_len > 0U) {
        snprintf(error, error_len, "%s", message);
    }
}

/*
 * Java ManagementUserSchemaMigrator.verifyUniqueIndexDefinition: 0 when the login-name index is
 * unique on exactly (tenant_id, login_name_normalized), 1 when there is no index of that name, and
 * -1 when one exists with another definition or the schema cannot be read.
 */
static int management_login_name_index_state(sqlite3 *db)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT \"unique\" FROM pragma_index_list('specus_management_user') WHERE name = ?",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, MANAGEMENT_LOGIN_NAME_INDEX, -1, SQLITE_STATIC);
    int rc = sqlite3_step(stmt);
    int unique = rc == SQLITE_ROW ? sqlite3_column_int(stmt, 0) : 0;
    sqlite3_finalize(stmt);
    if (rc == SQLITE_DONE) {
        return 1;
    }
    if (rc != SQLITE_ROW || !unique) {
        return -1;
    }
    static const char *const expected[] = {"tenant_id", "login_name_normalized"};
    if (sqlite3_prepare_v2(db, "SELECT name FROM pragma_index_info(?) ORDER BY seqno", -1, &stmt, NULL)
        != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, MANAGEMENT_LOGIN_NAME_INDEX, -1, SQLITE_STATIC);
    size_t columns = 0U;
    int matches = 1;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const unsigned char *name = sqlite3_column_text(stmt, 0);
        matches = matches && columns < 2U && name != NULL && strcmp((const char *)name, expected[columns]) == 0;
        ++columns;
    }
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE && matches && columns == 2U ? 0 : -1;
}

typedef struct {
    char *account_key;
    char *login_name;
    char *tenant;
    char *key;
    int current;
} management_login_name_row;

static int compare_login_name_rows(const void *left, const void *right)
{
    const management_login_name_row *a = left;
    const management_login_name_row *b = right;
    int by_tenant = strcmp(a->tenant, b->tenant);
    return by_tenant != 0 ? by_tenant : strcmp(a->key, b->key);
}

static void free_login_name_rows(management_login_name_row *rows, size_t count)
{
    for (size_t i = 0U; i < count; ++i) {
        free(rows[i].account_key);
        free(rows[i].login_name);
        free(rows[i].tenant);
        free(rows[i].key);
    }
    free(rows);
}

/* A copy of text (NULL reads as ""), or NULL when out of memory. */
static char *copy_of_text(const char *text)
{
    const char *source = text == NULL ? "" : text;
    size_t len = strlen(source);
    char *copy = malloc(len + 1U);
    if (copy != NULL) {
        memcpy(copy, source, len + 1U);
    }
    return copy;
}

/* A copy of text without leading and trailing white space; NULL reads as "". NULL when out of memory. */
static char *trimmed_copy(const char *text)
{
    const char *start = text == NULL ? "" : text;
    while (*start != '\0' && isspace((unsigned char)*start)) {
        ++start;
    }
    size_t len = strlen(start);
    while (len > 0U && isspace((unsigned char)start[len - 1U])) {
        --len;
    }
    char *copy = malloc(len + 1U);
    if (copy != NULL) {
        memcpy(copy, start, len);
        copy[len] = '\0';
    }
    return copy;
}

/*
 * Fills one row from the account key, the stored tenant and the stored login name: the login name
 * is the stored one when it has text, else the account key, as an account that predates login
 * names had only its username; the tenant falls back to "default". 0 on success, -1 when the login
 * name is blank or longer than 80 characters, -2 when out of memory.
 */
static int fill_login_name_row(management_login_name_row *row,
                               const char *account_key,
                               const char *tenant,
                               const char *stored_name,
                               const char *stored_key)
{
    memset(row, 0, sizeof(*row));
    row->account_key = copy_of_text(account_key);
    row->login_name = trimmed_copy(stored_name);
    row->tenant = trimmed_copy(tenant);
    if (row->account_key == NULL || row->login_name == NULL || row->tenant == NULL) {
        return -2;
    }
    if (row->login_name[0] == '\0') {
        free(row->login_name);
        row->login_name = trimmed_copy(account_key);
        if (row->login_name == NULL) {
            return -2;
        }
    }
    if (row->tenant[0] == '\0') {
        free(row->tenant);
        row->tenant = copy_of_text("default");
        if (row->tenant == NULL) {
            return -2;
        }
    }
    size_t len = strlen(row->login_name);
    if (len == 0U || utf8_char_count(row->login_name) > MANAGEMENT_LOGIN_NAME_MAX_CHARS) {
        return -1;
    }
    row->key = malloc(len + 1U);
    if (row->key == NULL) {
        return -2;
    }
    (void)management_login_name_key(row->login_name, row->key, len + 1U);
    row->current = stored_name != NULL && stored_key != NULL
        && strcmp(stored_name, row->login_name) == 0 && strcmp(stored_key, row->key) == 0;
    return 0;
}

/*
 * Reads every account and works out its login name. Nothing is written: a blank or too long login
 * name, or two accounts of one tenant with one normalized login name, fail here, as Java checks
 * them before its backfill.
 */
static int read_management_login_names(sqlite3 *db,
                                       management_login_name_row **out_rows,
                                       size_t *out_count,
                                       char *error,
                                       size_t error_len)
{
    *out_rows = NULL;
    *out_count = 0U;
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT username, tenant_id, login_name, login_name_normalized FROM specus_management_user",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        set_migration_error(error, error_len, "cannot read specus_management_user");
        return -1;
    }
    management_login_name_row *rows = NULL;
    size_t count = 0U;
    size_t capacity = 0U;
    int result = 0;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (count == capacity) {
            size_t next = capacity == 0U ? 16U : capacity * 2U;
            management_login_name_row *grown = realloc(rows, next * sizeof(*rows));
            if (grown == NULL) {
                set_migration_error(error, error_len, "out of memory");
                result = -1;
                break;
            }
            rows = grown;
            capacity = next;
        }
        int filled = fill_login_name_row(&rows[count++],
                                         (const char *)sqlite3_column_text(stmt, 0),
                                         (const char *)sqlite3_column_text(stmt, 1),
                                         (const char *)sqlite3_column_text(stmt, 2),
                                         (const char *)sqlite3_column_text(stmt, 3));
        if (filled != 0) {
            set_migration_error(error, error_len,
                                filled == -1 ? "management user has an invalid login name" : "out of memory");
            result = -1;
            break;
        }
    }
    if (result == 0 && rc != SQLITE_DONE) {
        set_migration_error(error, error_len, "cannot read specus_management_user");
        result = -1;
    }
    sqlite3_finalize(stmt);
    if (result == 0 && count > 1U) {
        qsort(rows, count, sizeof(*rows), compare_login_name_rows);
        for (size_t i = 1U; i < count; ++i) {
            if (compare_login_name_rows(&rows[i - 1U], &rows[i]) == 0) {
                char message[256];
                snprintf(message, sizeof(message), "duplicate management login name in tenant '%s'",
                         rows[i].tenant);
                set_migration_error(error, error_len, message);
                result = -1;
                break;
            }
        }
    }
    if (result != 0) {
        free_login_name_rows(rows, count);
        return -1;
    }
    *out_rows = rows;
    *out_count = count;
    return 0;
}

static int backfill_management_login_names(sqlite3 *db, const management_login_name_row *rows, size_t count)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
            "UPDATE specus_management_user SET login_name = ?, login_name_normalized = ? WHERE username = ?",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    int rc = 0;
    for (size_t i = 0U; rc == 0 && i < count; ++i) {
        if (rows[i].current) {
            continue;
        }
        sqlite3_reset(stmt);
        sqlite3_bind_text(stmt, 1, rows[i].login_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, rows[i].key, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, rows[i].account_key, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    }
    sqlite3_finalize(stmt);
    return rc;
}

/*
 * The body of st_storage_migrate_management_login_names on an open handle. st_storage_init runs on
 * many requests, so once the index is in place and every row has its login name nothing more is
 * read than one count.
 */
static int migrate_management_login_names(sqlite3 *db, char *error, size_t error_len)
{
    set_migration_error(error, error_len, "");
    if (add_column_if_missing(db, "specus_management_user", "login_name", "TEXT") != 0
        || add_column_if_missing(db, "specus_management_user", "login_name_normalized", "TEXT") != 0) {
        set_migration_error(error, error_len, "cannot add the login-name columns");
        return -1;
    }
    int index_state = management_login_name_index_state(db);
    if (index_state < 0) {
        set_migration_error(error, error_len,
                            "index " MANAGEMENT_LOGIN_NAME_INDEX
                            " must be unique on (tenant_id, login_name_normalized)");
        return -1;
    }
    if (index_state == 0) {
        sqlite3_stmt *stmt = NULL;
        int missing = -1;
        if (sqlite3_prepare_v2(db,
                "SELECT COUNT(*) FROM specus_management_user WHERE COALESCE(login_name, '') = '' "
                "OR COALESCE(login_name_normalized, '') = ''",
                -1, &stmt, NULL) == SQLITE_OK
            && sqlite3_step(stmt) == SQLITE_ROW) {
            missing = sqlite3_column_int(stmt, 0);
        }
        sqlite3_finalize(stmt);
        if (missing == 0) {
            return 0;
        }
    }
    /* Inside the transaction st_storage_init creates a new database in, a savepoint of its own. */
    int nested = !sqlite3_get_autocommit(db);
    if (exec_sql(db, nested ? "SAVEPOINT login_names" : "BEGIN IMMEDIATE") != 0) {
        set_migration_error(error, error_len, "cannot lock the database");
        return -1;
    }
    management_login_name_row *rows = NULL;
    size_t count = 0U;
    int rc = read_management_login_names(db, &rows, &count, error, error_len);
    if (rc == 0 && backfill_management_login_names(db, rows, count) != 0) {
        set_migration_error(error, error_len, "cannot backfill the login names");
        rc = -1;
    }
    if (rc == 0
        && exec_sql(db, "CREATE UNIQUE INDEX IF NOT EXISTS " MANAGEMENT_LOGIN_NAME_INDEX
                        " ON specus_management_user(tenant_id, login_name_normalized)") != 0) {
        set_migration_error(error, error_len, "cannot create " MANAGEMENT_LOGIN_NAME_INDEX);
        rc = -1;
    }
    if (rc == 0 && management_login_name_index_state(db) != 0) {
        set_migration_error(error, error_len,
                            "index " MANAGEMENT_LOGIN_NAME_INDEX
                            " must be unique on (tenant_id, login_name_normalized)");
        rc = -1;
    }
    free_login_name_rows(rows, count);
    if (rc == 0 && exec_sql(db, nested ? "RELEASE login_names" : "COMMIT") != 0) {
        set_migration_error(error, error_len, "cannot commit the login-name backfill");
        rc = -1;
    }
    if (rc != 0) {
        (void)exec_sql(db, nested ? "ROLLBACK TO login_names; RELEASE login_names" : "ROLLBACK");
    }
    return rc;
}

/* 1 when the database holds no table, index or view yet, 0 when it does, -1 when it cannot be read. */
static int database_is_empty(sqlite3 *db)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master LIMIT 1", -1, &stmt, NULL) == SQLITE_OK
        ? sqlite3_step(stmt) : SQLITE_ERROR;
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 1 : rc == SQLITE_ROW ? 0 : -1;
}

/*
 * Step 6 of the migration in protocol/spec/management-accounts.md: the email records whose account
 * key no account has any more (accounts deleted before the delete took their email along) are
 * deleted, so those addresses can register again. st_storage_init runs on many requests, so this
 * only reads unless there is something to delete.
 */
static int remove_orphaned_management_emails(sqlite3 *db)
{
    sqlite3_stmt *stmt = NULL;
    int orphaned = -1;
    if (sqlite3_prepare_v2(db,
            "SELECT EXISTS(SELECT 1 FROM specus_management_user_email "
            "WHERE username NOT IN (SELECT username FROM specus_management_user))",
            -1, &stmt, NULL) == SQLITE_OK
        && sqlite3_step(stmt) == SQLITE_ROW) {
        orphaned = sqlite3_column_int(stmt, 0);
    }
    sqlite3_finalize(stmt);
    if (orphaned <= 0) {
        return orphaned;
    }
    return exec_sql(db, "DELETE FROM specus_management_user_email "
                        "WHERE username NOT IN (SELECT username FROM specus_management_user)");
}

int st_storage_migrate_management_login_names(const char *path, char *error, size_t error_len)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        set_migration_error(error, error_len, "cannot open the database");
        return -1;
    }
    int rc = migrate_management_login_names(db, error, error_len);
    sqlite3_close(db);
    return rc;
}

/* The tenant a connection record belongs to: its client's, found by id or, for old rows, by name. */
#define CONNECTION_RECORD_CLIENT_TENANT                                                              \
    "COALESCE(("                                                                                     \
    "SELECT c.tenant_id FROM client_account c "                                                      \
    "WHERE c.rowid = connection_record.client_id LIMIT 1"                                            \
    "), ("                                                                                           \
    "SELECT c.tenant_id FROM client_account c "                                                      \
    "WHERE connection_record.client_id IS NULL AND c.client_name = connection_record.client_name LIMIT 1" \
    "), tenant_id, 'default')"

/* A configured name as Java reads it: trimmed, the fallback when unset or blank. */
static void storage_configured_text(const char *name, const char *fallback, char *out, size_t out_len)
{
    const char *value = getenv(name);
    while (value != NULL && *value != '\0' && (unsigned char)*value <= ' ') ++value;
    size_t len = value == NULL ? 0U : strlen(value);
    while (len > 0U && (unsigned char)value[len - 1U] <= ' ') --len;
    if (len == 0U) {
        snprintf(out, out_len, "%s", fallback);
    } else {
        snprintf(out, out_len, "%.*s", (int)len, value);
    }
}

/*
 * Java DatabaseInitializer's demo seed: a "Demo client" in tenant_id, owned by owner, unless the
 * tenant has one. Client names are unique across tenants, so when another tenant holds the name
 * Java's insert fails on the unique column: 1 here. 0 when the tenant has it afterwards, -1 on a
 * storage error.
 */
static int seed_demo_client_on_db(sqlite3 *db, const char *tenant_id, const char *owner)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "SELECT tenant_id FROM client_account WHERE client_name = 'Demo client'",
                           -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    int step = sqlite3_step(stmt);
    int result = step == SQLITE_ROW
        ? (strcmp((const char *)sqlite3_column_text(stmt, 0) == NULL ? ""
                  : (const char *)sqlite3_column_text(stmt, 0), tenant_id) == 0 ? 0 : 1)
        : (step == SQLITE_DONE ? 2 : -1);
    sqlite3_finalize(stmt);
    if (result != 2) {
        return result;
    }
    if (sqlite3_prepare_v2(db,
            "INSERT OR IGNORE INTO client_account(tenant_id, client_name, owner_username, enabled) "
            "VALUES(?,'Demo client',?,1)",
            -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, tenant_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, owner, -1, SQLITE_TRANSIENT);
    result = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    sqlite3_finalize(stmt);
    return result;
}

int st_storage_init(const char *path, int seed_demo_client)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    /*
     * A new database gets its whole schema in one write transaction: one journal and one round of
     * syncs instead of one per statement, about a hundred. An existing database runs every step on
     * its own as before, since a transaction around a migration with nothing to do would only hold
     * the other writers off.
     */
    int fresh = database_is_empty(db);
    if (fresh < 0 || (fresh && exec_sql(db, "BEGIN IMMEDIATE") != 0)) {
        sqlite3_close(db);
        return -1;
    }

    int rc = exec_sql(db,
        "CREATE TABLE IF NOT EXISTS client_account (" CLIENT_ACCOUNT_COLUMNS ");"
        "CREATE TABLE IF NOT EXISTS client_owner_transfer_audit ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id TEXT NOT NULL,actor_username TEXT NOT NULL,"
        "scope TEXT NOT NULL,resource_id INTEGER NOT NULL,credential_id INTEGER,"
        "target_username TEXT NOT NULL,payload_json TEXT NOT NULL,occurred_at_ms INTEGER NOT NULL);"
        "CREATE INDEX IF NOT EXISTS idx_owner_transfer_audit_tenant_id ON client_owner_transfer_audit(tenant_id,id);"
        "CREATE TABLE IF NOT EXISTS specus_management_user ("
        "username TEXT PRIMARY KEY,"
        "login_name TEXT,"
        "login_name_normalized TEXT,"
        "tenant_id TEXT NOT NULL DEFAULT 'default',"
        "password_hash TEXT NOT NULL,"
        "role TEXT NOT NULL DEFAULT 'USER',"
        "enabled INTEGER NOT NULL DEFAULT 1,"
        "created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "oidc_issuer TEXT,"
        "oidc_subject TEXT,"
        "oidc_identity_key TEXT"
        ");"
        "CREATE TABLE IF NOT EXISTS specus_management_user_email ("
        "username TEXT PRIMARY KEY,"
        "email TEXT NOT NULL COLLATE NOCASE UNIQUE,"
        "verified_at TEXT NOT NULL,"
        "created_at TEXT NOT NULL,"
        "updated_at TEXT NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS specus_management_registration_challenge ("
        "registration_id TEXT PRIMARY KEY,"
        "username TEXT NOT NULL COLLATE NOCASE UNIQUE,"
        "email TEXT NOT NULL COLLATE NOCASE UNIQUE,"
        "password_hash TEXT NOT NULL,"
        "code_hash TEXT NOT NULL,"
        "attempts_remaining INTEGER NOT NULL,"
        "expires_at TEXT NOT NULL,"
        "resend_available_at TEXT NOT NULL,"
        "created_at TEXT NOT NULL,"
        "updated_at TEXT NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS specus_client_credential ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "tenant_id TEXT NOT NULL DEFAULT 'default',"
        "owner_username TEXT,"
        "api_key TEXT NOT NULL UNIQUE,"
        "secret_hash TEXT NOT NULL,"
        "enabled INTEGER NOT NULL DEFAULT 1,"
        "max_online_instances INTEGER NOT NULL DEFAULT 2,"
        "created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP"
        ");"
        "CREATE TABLE IF NOT EXISTS client_download_link ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "implementation TEXT NOT NULL,"
        "platform TEXT NOT NULL,"
        "arch TEXT NOT NULL,"
        "display_name TEXT NOT NULL,"
        "download_url TEXT NOT NULL,"
        "description TEXT,"
        "display_order INTEGER NOT NULL DEFAULT 0,"
        "enabled INTEGER NOT NULL DEFAULT 1,"
        "version TEXT,"
        "sha256 TEXT,"
        "file_size INTEGER NOT NULL DEFAULT 0,"
        "is_latest INTEGER NOT NULL DEFAULT 0,"
        "changelog_url TEXT,"
        "min_supported_version TEXT,"
        "hosted INTEGER NOT NULL DEFAULT 0,"
        "package_path TEXT,"
        "package_file_name TEXT,"
        "created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP"
        ");"
        "CREATE TABLE IF NOT EXISTS user_diagram_document ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "tenant_id TEXT NOT NULL,"
        "owner_username TEXT NOT NULL,"
        "name TEXT NOT NULL,"
        "snapshot_data BLOB NOT NULL,"
        "size_bytes INTEGER NOT NULL,"
        "revision INTEGER NOT NULL DEFAULT 0,"
        "created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP"
        ");"
        "CREATE TABLE IF NOT EXISTS specus_client_identity ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "tenant_id TEXT NOT NULL DEFAULT 'default',"
        "credential_id INTEGER NOT NULL,"
        "client_id INTEGER NOT NULL,"
        "client_name TEXT NOT NULL,"
        "machine_fingerprint TEXT NOT NULL,"
        "os_user TEXT NOT NULL,"
        "hostname TEXT,"
        "first_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "UNIQUE(credential_id, machine_fingerprint, os_user)"
        ");");
    if (rc == 0) {
        rc = exec_sql(db,
        "CREATE TABLE IF NOT EXISTS specus_client_session ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "tenant_id TEXT NOT NULL DEFAULT 'default',"
        "credential_id INTEGER NOT NULL,"
        "identity_id INTEGER NOT NULL,"
        "client_id INTEGER NOT NULL,"
        "client_name TEXT NOT NULL,"
        "token_hash TEXT NOT NULL,"
        "status TEXT NOT NULL,"
        "machine_fingerprint TEXT NOT NULL,"
        "os_user TEXT NOT NULL,"
        "hostname TEXT,"
        "os_name TEXT,"
        "os_version TEXT,"
        "os_arch TEXT,"
        "client_version TEXT,"
        "java_version TEXT,"
        "local_addresses TEXT,"
        "message_send_capable INTEGER NOT NULL DEFAULT 0,"
        "message_receive_capable INTEGER NOT NULL DEFAULT 0,"
        "message_attachments_capable INTEGER NOT NULL DEFAULT 0,"
        "message_media_preview_capable INTEGER NOT NULL DEFAULT 0,"
        "message_max_attachment_bytes INTEGER NOT NULL DEFAULT 0,"
        "peer_service_discovery_version INTEGER NOT NULL DEFAULT 0,"
        "peer_service_applications TEXT,"
        "http_login_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "netty_connected_at TEXT,"
        "disconnected_at TEXT,"
        "expires_at TEXT NOT NULL,"
        "channel_id TEXT,"
        "remote_address TEXT,"
        "client_egress_version INTEGER NOT NULL DEFAULT 0,"
        "client_egress_domain_targets INTEGER NOT NULL DEFAULT 0,"
        "client_egress_ipv6_targets INTEGER NOT NULL DEFAULT 0,"
        "client_http_route_version INTEGER NOT NULL DEFAULT 0"
        ");");
    }
    if (rc == 0) {
        rc = exec_sql(db,
        "CREATE TABLE IF NOT EXISTS public_transfer_room ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "room_name TEXT NOT NULL,"
        "owner_token_hash TEXT NOT NULL,"
        "created_by_peer_id TEXT NOT NULL,"
        "created_at TEXT NOT NULL,"
        "updated_at TEXT NOT NULL,"
        "UNIQUE(room_name, owner_token_hash)"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_public_transfer_room_name "
        "ON public_transfer_room(room_name);"
        "CREATE TABLE IF NOT EXISTS public_transfer_room_access ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "room_id INTEGER NOT NULL,"
        "token_hash TEXT NOT NULL UNIQUE,"
        "role TEXT NOT NULL,"
        "label TEXT NOT NULL,"
        "created_at TEXT NOT NULL,"
        "expires_at TEXT,"
        "revoked_at TEXT"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_public_transfer_access_room "
        "ON public_transfer_room_access(room_id);"
        "CREATE TABLE IF NOT EXISTS public_transfer_room_pairing_code ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "room_id INTEGER NOT NULL,"
        "code_hash TEXT NOT NULL UNIQUE,"
        "role TEXT NOT NULL,"
        "label TEXT NOT NULL,"
        "created_at TEXT NOT NULL,"
        "expires_at TEXT NOT NULL,"
        "max_uses INTEGER NOT NULL,"
        "used_count INTEGER NOT NULL DEFAULT 0,"
        "revoked_at TEXT"
        ");"
        "CREATE TABLE IF NOT EXISTS public_transfer_diagram_version ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "room_id INTEGER NOT NULL,"
        "name TEXT NOT NULL,"
        "author_peer_id TEXT NOT NULL,"
        "snapshot_data BLOB NOT NULL,"
        "size_bytes INTEGER NOT NULL,"
        "created_at TEXT NOT NULL"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_public_transfer_version_room "
        "ON public_transfer_diagram_version(room_id);"
        "CREATE INDEX IF NOT EXISTS idx_public_transfer_version_created "
        "ON public_transfer_diagram_version(created_at);");
    }
    if (rc == 0) {
        rc = exec_sql(db,
        "CREATE TABLE IF NOT EXISTS specus_mapping ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "client_name TEXT NOT NULL,"
        "listen_port INTEGER NOT NULL,"
        "target_address TEXT NOT NULL,"
        "target_port INTEGER NOT NULL,"
        "enabled INTEGER NOT NULL DEFAULT 1,"
        "detail_capture_enabled INTEGER NOT NULL DEFAULT 0,"
        "created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "UNIQUE(client_name, listen_port)"
        ");"
        "CREATE TABLE IF NOT EXISTS http_route_mapping ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "client_name TEXT NOT NULL,"
        "route TEXT NOT NULL,"
        "target_base_url TEXT NOT NULL,"
        "enabled INTEGER NOT NULL DEFAULT 1,"
        "detail_capture_enabled INTEGER NOT NULL DEFAULT 0,"
        "media_capture_enabled INTEGER NOT NULL DEFAULT 0,"
        "path_rewrite_enabled INTEGER NOT NULL DEFAULT 0,"
        "insecure_skip_verify INTEGER NOT NULL DEFAULT 0,"
        "auth_enabled INTEGER NOT NULL DEFAULT 0,"
        "auth_username TEXT NOT NULL DEFAULT '',"
        "auth_password_hash TEXT NOT NULL DEFAULT '',"
        "created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "UNIQUE(client_name, route)"
        ");"
        "CREATE TABLE IF NOT EXISTS connection_record ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "tenant_id TEXT NOT NULL DEFAULT 'default',"
        "client_id INTEGER,"
        "client_name TEXT NOT NULL,"
        "channel_id TEXT,"
        "remote_address TEXT,"
        "success INTEGER NOT NULL,"
        "reason TEXT,"
        "disconnect_reason TEXT,"
        "connected_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "disconnected_at TEXT"
        ");"
        "CREATE TABLE IF NOT EXISTS traffic_usage ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "client_id INTEGER,"
        "client_name TEXT NOT NULL,"
        "usage_date TEXT NOT NULL,"
        "upload_bytes INTEGER NOT NULL DEFAULT 0,"
        "download_bytes INTEGER NOT NULL DEFAULT 0,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "UNIQUE(client_name, usage_date)"
        ");"
        "CREATE TABLE IF NOT EXISTS resource_traffic_usage ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "client_id INTEGER,"
        "client_name TEXT NOT NULL,"
        "resource_type TEXT NOT NULL,"
        "resource_key TEXT NOT NULL,"
        "resource_id INTEGER,"
        "resource_name TEXT,"
        "usage_date TEXT NOT NULL,"
        "upload_bytes INTEGER NOT NULL DEFAULT 0,"
        "download_bytes INTEGER NOT NULL DEFAULT 0,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "UNIQUE(client_name, resource_type, resource_key, usage_date)"
        ");"
        "CREATE TABLE IF NOT EXISTS peer_mesh_device ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "tenant_id TEXT NOT NULL DEFAULT 'default',"
        "owner_username TEXT NOT NULL DEFAULT 'admin',"
        "client_id INTEGER NOT NULL,"
        "client_name TEXT NOT NULL,"
        "enabled INTEGER NOT NULL DEFAULT 0,"
        "virtual_ip TEXT,"
        "cidr TEXT NOT NULL DEFAULT '100.96.0.0/11',"
        "public_key TEXT,"
        "nat_type TEXT NOT NULL DEFAULT 'UNKNOWN',"
        "nat_mapping_behavior TEXT,"
        "nat_filtering_behavior TEXT,"
        "nat_behavior_discovery TEXT,"
        "last_endpoint TEXT,"
        "virtual_device_mode TEXT NOT NULL DEFAULT 'UNSUPPORTED',"
        "virtual_device_name TEXT,"
        "virtual_device_status TEXT NOT NULL DEFAULT 'UNSUPPORTED',"
        "virtual_device_error TEXT,"
        "virtual_device_updated_at TEXT,"
        "last_seen_at TEXT,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "UNIQUE(tenant_id, client_id)"
        ");"
        "CREATE TABLE IF NOT EXISTS peer_mesh_session ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "tenant_id TEXT NOT NULL DEFAULT 'default',"
        "source_client_id INTEGER NOT NULL,"
        "source_client_name TEXT NOT NULL,"
        "target_client_id INTEGER NOT NULL,"
        "target_client_name TEXT NOT NULL,"
        "path_type TEXT NOT NULL DEFAULT 'DIRECT',"
        "status TEXT NOT NULL DEFAULT 'NEGOTIATING',"
        "token_hash TEXT,"
        "started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "expires_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "closed_at TEXT,"
        "rtt_millis INTEGER,"
        "local_endpoint TEXT,"
        "remote_endpoint TEXT,"
        "direct_bytes INTEGER NOT NULL DEFAULT 0,"
        "relay_bytes INTEGER NOT NULL DEFAULT 0,"
        "last_traffic_at TEXT,"
        "last_keepalive_at TEXT"
        ");");
    }
    if (rc == 0) {
        rc = exec_sql(db,
        "CREATE TABLE IF NOT EXISTS peer_mesh_service_sharing ("
        "tenant_id TEXT NOT NULL PRIMARY KEY,enabled INTEGER NOT NULL DEFAULT 0,"
        "mdns_import_enabled INTEGER NOT NULL DEFAULT 0,updated_by TEXT,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);"
        "CREATE TABLE IF NOT EXISTS peer_mesh_shared_service ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id TEXT NOT NULL,client_id INTEGER NOT NULL,"
        "client_name TEXT NOT NULL,service_id TEXT NOT NULL,name TEXT NOT NULL,description TEXT,"
        "transport TEXT NOT NULL,application TEXT NOT NULL,target_host TEXT NOT NULL,"
        "target_port INTEGER NOT NULL,published_port INTEGER NOT NULL,path TEXT,"
        "enabled INTEGER NOT NULL DEFAULT 0,visibility TEXT NOT NULL DEFAULT 'OWNER',"
        "allowed_client_ids TEXT,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(tenant_id,client_id,service_id));"
        "CREATE TABLE IF NOT EXISTS peer_mesh_service_audit ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "action TEXT NOT NULL,tenant_id TEXT NOT NULL,client_id INTEGER,session_id INTEGER,"
        "service_id TEXT,reason TEXT);"
        "CREATE INDEX IF NOT EXISTS idx_peer_shared_service_tenant_client "
        "ON peer_mesh_shared_service(tenant_id,client_id);"
        "CREATE INDEX IF NOT EXISTS idx_peer_service_audit_tenant_id "
        "ON peer_mesh_service_audit(tenant_id,id DESC);"
        "CREATE TABLE IF NOT EXISTS peer_mesh_egress_policy ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id TEXT NOT NULL,owner_username TEXT NOT NULL,"
        "egress_client_id INTEGER NOT NULL,egress_client_name TEXT NOT NULL,"
        "enabled INTEGER NOT NULL DEFAULT 0,scope TEXT NOT NULL DEFAULT 'PUBLIC',"
        "allowed_consumer_client_ids TEXT,destination_rules TEXT,"
        "domain_rules TEXT NOT NULL DEFAULT '[]',"
        "max_concurrent_flows INTEGER NOT NULL DEFAULT 256,"
        "max_flows_per_consumer INTEGER NOT NULL DEFAULT 64,"
        "idle_timeout_seconds INTEGER NOT NULL DEFAULT 60,"
        "created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "UNIQUE(tenant_id,egress_client_id));"
        "CREATE INDEX IF NOT EXISTS idx_peer_egress_policy_enabled "
        "ON peer_mesh_egress_policy(tenant_id,enabled);"
        "CREATE TABLE IF NOT EXISTS peer_mesh_egress_activity ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id TEXT NOT NULL,egress_client_id INTEGER NOT NULL,"
        "egress_client_name TEXT NOT NULL,session_id INTEGER NOT NULL DEFAULT 0,"
        "revision INTEGER NOT NULL DEFAULT 0,active_flows INTEGER NOT NULL DEFAULT 0,"
        "total_flows INTEGER NOT NULL DEFAULT 0,rejected_flows TEXT,"
        "bytes_in INTEGER NOT NULL DEFAULT 0,bytes_out INTEGER NOT NULL DEFAULT 0,"
        "reported_at TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "UNIQUE(tenant_id,egress_client_id));"
        "CREATE TABLE IF NOT EXISTS peer_mesh_egress_switch ("
        "tenant_id TEXT NOT NULL PRIMARY KEY,enabled INTEGER NOT NULL DEFAULT 0,"
        "updated_by TEXT,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);"
        );
    }
    if (rc == 0) {
        rc = exec_sql(db,
        "CREATE TABLE IF NOT EXISTS specus_http_media_capture ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "tenant_id TEXT NOT NULL,"
        "client_id INTEGER NOT NULL,"
        "client_name TEXT NOT NULL,"
        "route TEXT NOT NULL,"
        "resource_id INTEGER,"
        "source_url TEXT NOT NULL,"
        "resource_key TEXT NOT NULL,"
        "deduplication_key TEXT UNIQUE,"
        "method TEXT NOT NULL,"
        "status_code INTEGER NOT NULL,"
        "content_type TEXT,"
        "content_encoding TEXT,"
        "media_kind TEXT NOT NULL,"
        "entity_tag TEXT,"
        "last_modified TEXT,"
        "content_range_start INTEGER,"
        "content_range_end INTEGER,"
        "total_bytes INTEGER,"
        "captured_bytes INTEGER NOT NULL DEFAULT 0,"
        "segment_sequence INTEGER,"
        "initialization_segment INTEGER NOT NULL DEFAULT 0,"
        "live_stream INTEGER NOT NULL DEFAULT 0,"
        "object_key TEXT NOT NULL,"
        "upload_id TEXT,"
        "object_etag TEXT,"
        "state TEXT NOT NULL,"
        "failure_reason TEXT,"
        "response_headers TEXT,"
        "captured_at TEXT NOT NULL,"
        "completed_at TEXT,"
        "expires_at TEXT NOT NULL"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_http_media_tenant_id ON specus_http_media_capture(tenant_id,id);"
        "CREATE INDEX IF NOT EXISTS idx_http_media_tenant_client_id ON specus_http_media_capture(tenant_id,client_id,id);"
        "CREATE INDEX IF NOT EXISTS idx_http_media_resource ON specus_http_media_capture(tenant_id,resource_key,id);"
        "CREATE INDEX IF NOT EXISTS idx_http_media_source ON specus_http_media_capture(tenant_id,client_id,route,id);"
        "CREATE INDEX IF NOT EXISTS idx_http_media_expiry ON specus_http_media_capture(state,expires_at);"
        "CREATE TABLE IF NOT EXISTS specus_http_media_reference ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "tenant_id TEXT NOT NULL,"
        "manifest_capture_id INTEGER NOT NULL,"
        "relation_type TEXT NOT NULL,"
        "sequence_index INTEGER,"
        "original_uri TEXT NOT NULL,"
        "resolved_source_url TEXT NOT NULL,"
        "created_at TEXT NOT NULL"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_http_media_ref_manifest ON specus_http_media_reference(tenant_id,manifest_capture_id,sequence_index);"
        "CREATE INDEX IF NOT EXISTS idx_http_media_ref_source ON specus_http_media_reference(tenant_id,manifest_capture_id);"
        );
    }
    if (rc == 0) {
        rc = exec_sql(db,
        "CREATE TABLE IF NOT EXISTS specus_http_traffic_exchange ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "tenant_id TEXT NOT NULL DEFAULT 'default',"
        "client_id INTEGER NOT NULL,"
        "client_name TEXT NOT NULL,"
        "route TEXT NOT NULL,"
        "resource_id INTEGER,"
        "resource_name TEXT NOT NULL,"
        "method TEXT NOT NULL,"
        "relative_path TEXT NOT NULL,"
        "raw_query TEXT,"
        "status_code INTEGER NOT NULL,"
        "success INTEGER NOT NULL,"
        "error TEXT,"
        "remote_address TEXT,"
        "request_bytes INTEGER NOT NULL DEFAULT 0,"
        "response_bytes INTEGER NOT NULL DEFAULT 0,"
        "elapsed_ms INTEGER NOT NULL DEFAULT 0,"
        "request_content_type TEXT,"
        "response_content_type TEXT,"
        "response_body_type TEXT,"
        "request_headers TEXT,"
        "response_headers TEXT,"
        "request_preview_hex TEXT,"
        "request_preview_text TEXT,"
        "response_preview_hex TEXT,"
        "response_preview_text TEXT,"
        "request_truncated INTEGER NOT NULL DEFAULT 0,"
        "response_truncated INTEGER NOT NULL DEFAULT 0,"
        "captured_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "request_body_data BLOB,"
        "response_body_data BLOB"
        ");"
        "CREATE TABLE IF NOT EXISTS specus_tcp_traffic_frame ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "tenant_id TEXT NOT NULL DEFAULT 'default',"
        "client_id INTEGER NOT NULL,"
        "client_name TEXT NOT NULL,"
        "listen_port INTEGER NOT NULL,"
        "resource_id INTEGER,"
        "resource_name TEXT NOT NULL,"
        "channel_id TEXT NOT NULL,"
        "frame_direction TEXT NOT NULL,"
        "remote_address TEXT,"
        "source_address TEXT,"
        "source_port INTEGER,"
        "destination_address TEXT,"
        "destination_port INTEGER,"
        "stream_offset INTEGER,"
        "stream_end_offset INTEGER,"
        "frame_index INTEGER,"
        "payload_bytes INTEGER NOT NULL DEFAULT 0,"
        "payload_data BLOB,"
        "payload_preview_hex TEXT,"
        "payload_preview_text TEXT,"
        "truncated INTEGER NOT NULL DEFAULT 0,"
        "frame_time TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP"
        ");"
        "CREATE TABLE IF NOT EXISTS peer_mesh_acl ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "tenant_id TEXT NOT NULL DEFAULT 'default',"
        "owner_username TEXT NOT NULL DEFAULT 'admin',"
        "source_client_id INTEGER NOT NULL,"
        "source_client_name TEXT NOT NULL,"
        "target_client_id INTEGER NOT NULL,"
        "target_client_name TEXT NOT NULL,"
        "allowed INTEGER NOT NULL DEFAULT 1,"
        "direction TEXT NOT NULL DEFAULT 'OUTBOUND',"
        "created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "UNIQUE(tenant_id, source_client_id, target_client_id)"
        ");"
        "CREATE TABLE IF NOT EXISTS connection_stat ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "client_id INTEGER,"
        "client_name TEXT NOT NULL,"
        "stat_date TEXT NOT NULL,"
        "success_count INTEGER NOT NULL DEFAULT 0,"
        "failure_count INTEGER NOT NULL DEFAULT 0,"
        "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "UNIQUE(client_name, stat_date)"
        ");");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "client_account", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "client_account", "owner_username", "TEXT NOT NULL DEFAULT 'admin'");
    }
    if (rc == 0) {
        rc = migrate_client_account_ids(db);
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "client_download_link", "version", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "client_download_link", "sha256", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "client_download_link", "file_size", "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "client_download_link", "is_latest", "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "client_download_link", "changelog_url", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "client_download_link", "min_supported_version", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "client_download_link", "hosted", "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "client_download_link", "package_path", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "client_download_link", "package_file_name", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_management_user", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_management_user", "password_hash", "TEXT NOT NULL DEFAULT ''");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_management_user", "role", "TEXT NOT NULL DEFAULT 'USER'");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_management_user", "enabled", "INTEGER NOT NULL DEFAULT 1");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_management_user", "created_at", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_management_user", "updated_at", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_management_user", "oidc_issuer", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_management_user", "oidc_subject", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_management_user", "oidc_identity_key", "TEXT");
    }
    if (rc == 0) {
        /* Java uq_management_user_oidc_identity_key: one local account per issuer/subject pair. */
        rc = exec_sql(db,
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_management_user_oidc_identity_key "
            "ON specus_management_user(oidc_identity_key) "
            "WHERE oidc_identity_key IS NOT NULL AND oidc_identity_key <> '';");
    }
    if (rc == 0) {
        char error[160];
        rc = migrate_management_login_names(db, error, sizeof(error));
        if (rc != 0) {
            fprintf(stderr, "[schema] management login-name migration failed: %s\n", error);
        }
    }
    if (rc == 0) {
        rc = remove_orphaned_management_emails(db);
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_mapping", "detail_capture_enabled", "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "http_route_mapping", "detail_capture_enabled", "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "http_route_mapping", "media_capture_enabled", "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "http_route_mapping", "path_rewrite_enabled", "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "http_route_mapping", "insecure_skip_verify", "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "http_route_mapping", "auth_enabled", "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "http_route_mapping", "auth_username", "TEXT NOT NULL DEFAULT ''");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "http_route_mapping", "auth_password_hash", "TEXT NOT NULL DEFAULT ''");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_client_session", "message_send_capable", "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_client_session", "message_receive_capable", "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_client_session", "message_attachments_capable", "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_client_session", "message_media_preview_capable", "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_client_session", "message_max_attachment_bytes", "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_client_session", "peer_service_discovery_version", "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_client_session", "peer_service_applications", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_client_session", "client_egress_version", "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        /* Sessions stored before the catalog carried it never declared domain targets. */
        rc = add_column_if_missing(db, "specus_client_session", "client_egress_domain_targets",
                                   "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        /* Never infer an IPv6 declaration for an older session. */
        rc = add_column_if_missing(db, "specus_client_session", "client_egress_ipv6_targets",
                                   "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        /* Sessions stored before the connectivity check are older clients: their RSTs stay unclassified. */
        rc = add_column_if_missing(db, "specus_client_session", "client_http_route_version",
                                   "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        /* Policies saved before domain rules grant no name. */
        rc = add_column_if_missing(db, "peer_mesh_egress_policy", "domain_rules",
                                   "TEXT NOT NULL DEFAULT '[]'");
    }
    /*
     * Java PeerServiceDiscoverySchemaMigrator: sharing tables written before mDNS import and the
     * per-service allow list gain both columns switched off, and a row whose enabled flag is NULL
     * (an older schema without the NOT NULL default) is forced off rather than read as on.
     */
    if (rc == 0) {
        rc = add_column_if_missing(db, "peer_mesh_service_sharing", "mdns_import_enabled",
                                   "INTEGER NOT NULL DEFAULT 0");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "peer_mesh_shared_service", "allowed_client_ids", "TEXT");
    }
    if (rc == 0) {
        rc = exec_sql(db,
            "UPDATE peer_mesh_service_sharing SET enabled = 0 WHERE enabled IS NULL;"
            "UPDATE peer_mesh_shared_service SET enabled = 0 WHERE enabled IS NULL;");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "connection_record", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "connection_record", "client_id", "INTEGER");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "connection_record", "channel_id", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "connection_record", "remote_address", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "connection_record", "disconnect_reason", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_http_traffic_exchange", "request_body_data", "BLOB");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "specus_http_traffic_exchange", "response_body_data", "BLOB");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "connection_stat", "client_id", "INTEGER");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "connection_stat", "updated_at", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "traffic_usage", "client_id", "INTEGER");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "traffic_usage", "updated_at", "TEXT");
    }
    if (rc == 0) {
        rc = add_usage_tenant_column(db, "traffic_usage");
    }
    if (rc == 0) {
        rc = add_usage_tenant_column(db, "resource_traffic_usage");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "peer_mesh_acl", "direction", "TEXT NOT NULL DEFAULT 'OUTBOUND'");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "peer_mesh_device", "cidr", "TEXT NOT NULL DEFAULT '100.96.0.0/11'");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "peer_mesh_device", "nat_mapping_behavior", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "peer_mesh_device", "nat_filtering_behavior", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "peer_mesh_device", "nat_behavior_discovery", "TEXT");
    }
    if (rc == 0) {
        rc = add_column_if_missing(db, "peer_mesh_session", "last_keepalive_at", "TEXT");
    }
    if (rc == 0) {
        /*
         * Only rows whose tenant changes are written: setting a row to the tenant it already has
         * is still a write, and every Direct HTTP request runs this function, so each one would
         * otherwise rewrite every default-tenant record and wait for its journal syncs.
         */
        rc = exec_sql(db,
            "UPDATE connection_record "
            "SET tenant_id = " CONNECTION_RECORD_CLIENT_TENANT " "
            "WHERE (tenant_id IS NULL OR tenant_id = '' OR tenant_id = 'default') "
            "AND tenant_id IS NOT " CONNECTION_RECORD_CLIENT_TENANT ";");
    }
    if (rc == 0) {
        rc = exec_sql(db,
            "CREATE INDEX IF NOT EXISTS idx_connection_record_tenant ON connection_record(tenant_id);"
            "CREATE INDEX IF NOT EXISTS idx_connection_record_tenant_client_time ON connection_record(tenant_id, client_id, connected_at);"
            "CREATE INDEX IF NOT EXISTS idx_http_traffic_tenant ON specus_http_traffic_exchange(tenant_id);"
            "CREATE INDEX IF NOT EXISTS idx_http_traffic_client ON specus_http_traffic_exchange(client_id);"
            "CREATE INDEX IF NOT EXISTS idx_http_traffic_route ON specus_http_traffic_exchange(route);"
            "CREATE INDEX IF NOT EXISTS idx_http_traffic_body_type ON specus_http_traffic_exchange(response_body_type);"
            "CREATE INDEX IF NOT EXISTS idx_tcp_traffic_tenant ON specus_tcp_traffic_frame(tenant_id);"
            "CREATE INDEX IF NOT EXISTS idx_tcp_traffic_client ON specus_tcp_traffic_frame(client_id);"
            "CREATE INDEX IF NOT EXISTS idx_tcp_traffic_port ON specus_tcp_traffic_frame(listen_port);"
            "CREATE INDEX IF NOT EXISTS idx_tcp_traffic_stream ON specus_tcp_traffic_frame(tenant_id, channel_id, frame_direction, stream_offset);"
            "CREATE INDEX IF NOT EXISTS idx_client_credential_tenant ON specus_client_credential(tenant_id);"
            "CREATE INDEX IF NOT EXISTS idx_client_credential_owner ON specus_client_credential(tenant_id, owner_username);"
            "CREATE INDEX IF NOT EXISTS idx_client_download_impl ON client_download_link(implementation);"
            "CREATE INDEX IF NOT EXISTS idx_client_download_order ON client_download_link(display_order);"
            "CREATE INDEX IF NOT EXISTS idx_user_diagram_owner ON user_diagram_document(tenant_id,owner_username);"
            "CREATE INDEX IF NOT EXISTS idx_user_diagram_updated ON user_diagram_document(updated_at);"
            "CREATE INDEX IF NOT EXISTS idx_registration_challenge_expiry "
            "ON specus_management_registration_challenge(expires_at);"
            "CREATE INDEX IF NOT EXISTS idx_client_identity_tenant ON specus_client_identity(tenant_id);"
            "CREATE INDEX IF NOT EXISTS idx_client_identity_client ON specus_client_identity(client_id);"
            "CREATE INDEX IF NOT EXISTS idx_client_session_token ON specus_client_session(token_hash);"
            "CREATE INDEX IF NOT EXISTS idx_client_session_credential_status ON specus_client_session(credential_id, status);"
            "CREATE INDEX IF NOT EXISTS idx_client_session_channel_status ON specus_client_session(channel_id, status);"
            "CREATE INDEX IF NOT EXISTS idx_connection_channel_open ON connection_record(channel_id, disconnected_at);"
            "CREATE INDEX IF NOT EXISTS idx_client_session_machine_status ON specus_client_session(credential_id, machine_fingerprint, os_user, status);"
            "CREATE INDEX IF NOT EXISTS idx_peer_mesh_acl_source ON peer_mesh_acl(tenant_id, source_client_id);"
            "CREATE INDEX IF NOT EXISTS idx_peer_mesh_acl_target ON peer_mesh_acl(tenant_id, target_client_id);"
            "CREATE INDEX IF NOT EXISTS idx_peer_mesh_acl_owner ON peer_mesh_acl(tenant_id, owner_username);"
            "CREATE INDEX IF NOT EXISTS idx_peer_mesh_device_client ON peer_mesh_device(tenant_id, client_id);"
            "CREATE INDEX IF NOT EXISTS idx_peer_mesh_device_owner ON peer_mesh_device(tenant_id, owner_username);"
            "CREATE INDEX IF NOT EXISTS idx_peer_mesh_session_tenant ON peer_mesh_session(tenant_id);"
            "CREATE INDEX IF NOT EXISTS idx_peer_mesh_session_source ON peer_mesh_session(tenant_id, source_client_id);"
            "CREATE INDEX IF NOT EXISTS idx_peer_mesh_session_target ON peer_mesh_session(tenant_id, target_client_id);"
            "CREATE INDEX IF NOT EXISTS idx_peer_mesh_session_status ON peer_mesh_session(status);");
    }
    if (rc == 0) {
        /*
         * Service workbench: one row per (identity, list, reference), nothing but the reference
         * and an epoch-millisecond time. No foreign keys, like every other table: the deletions
         * of routes, mappings, Peer services, clients and accounts remove their rows themselves.
         */
        rc = exec_sql(db,
            "CREATE TABLE IF NOT EXISTS management_workbench_item ("
            "tenant_id TEXT NOT NULL,"
            "username TEXT NOT NULL,"
            "list TEXT NOT NULL,"
            "kind TEXT NOT NULL,"
            "object_id INTEGER NOT NULL,"
            "at_ms INTEGER NOT NULL,"
            "PRIMARY KEY(tenant_id, username, list, kind, object_id)"
            ");"
            "CREATE INDEX IF NOT EXISTS idx_mwi_object ON management_workbench_item(tenant_id, kind, object_id);"
            "CREATE INDEX IF NOT EXISTS idx_mwi_list_at ON management_workbench_item(list, at_ms);");
    }
    if (rc == 0) {
        /*
         * Consumed client-login nonces (protocol/spec/client-auth.md), Java's table and columns:
         * the id is SHA-256(hex(SHA-256(apiKey)) + "\n" + nonce), expires_at UTC ISO-8601 text.
         */
        rc = exec_sql(db,
            "CREATE TABLE IF NOT EXISTS specus_client_auth_nonce ("
            "id VARCHAR(64) NOT NULL PRIMARY KEY,"
            "api_key_hash VARCHAR(64) NOT NULL,"
            "expires_at VARCHAR(40) NOT NULL"
            ");"
            "CREATE INDEX IF NOT EXISTS idx_client_auth_nonce_expires ON specus_client_auth_nonce(expires_at);");
    }
    if (rc == 0) {
        /*
         * Opt-in product metrics (protocol/spec/product-metrics.md section 6), the same four tables
         * as the Go, Java and .NET servers: the per-tenant switch, onboarding progress per account
         * (only for the 14-day window) and two daily counters without any user column. Times are
         * epoch milliseconds, days UTC "YYYY-MM-DD" text. No foreign keys, no other indexes. Every
         * read and write lives in product_metrics.c.
         */
        rc = exec_sql(db,
            "CREATE TABLE IF NOT EXISTS product_metrics_switch ("
            "tenant_id VARCHAR(80) NOT NULL PRIMARY KEY,"
            "enabled INTEGER NOT NULL DEFAULT 0,"
            "updated_by VARCHAR(80),"
            "updated_at BIGINT,"
            "purged_at BIGINT"
            ");"
            "CREATE TABLE IF NOT EXISTS product_metrics_onboarding_progress ("
            "tenant_id VARCHAR(80) NOT NULL,"
            "username VARCHAR(80) NOT NULL,"
            "started_at BIGINT NOT NULL,"
            "signed_in_at BIGINT,"
            "credential_created_at BIGINT,"
            "client_online_at BIGINT,"
            "PRIMARY KEY (tenant_id, username)"
            ");"
            "CREATE TABLE IF NOT EXISTS product_metrics_onboarding_daily ("
            "tenant_id VARCHAR(80) NOT NULL,"
            "cohort_day VARCHAR(10) NOT NULL,"
            "reached_step VARCHAR(32) NOT NULL,"
            "duration_bucket VARCHAR(16) NOT NULL,"
            "users BIGINT NOT NULL,"
            "PRIMARY KEY (tenant_id, cohort_day, reached_step, duration_bucket)"
            ");"
            "CREATE TABLE IF NOT EXISTS product_metrics_transfer_daily ("
            "tenant_id VARCHAR(80) NOT NULL,"
            "day VARCHAR(10) NOT NULL,"
            "mode VARCHAR(16) NOT NULL,"
            "path VARCHAR(16) NOT NULL,"
            "size_bucket VARCHAR(16) NOT NULL,"
            "attempt VARCHAR(32) NOT NULL,"
            "outcome VARCHAR(16) NOT NULL,"
            "count BIGINT NOT NULL,"
            "PRIMARY KEY (tenant_id, day, mode, path, size_bucket, attempt, outcome)"
            ");");
    }
    if (rc == 0) {
        /*
         * Temporary HTTP shares and the audit of who changed access to a route
         * (protocol/spec/temporary-http-share.md). The names and columns are shared by every
         * server; times are integer epoch seconds and only the token's SHA-256 is stored.
         */
        rc = exec_sql(db,
            "CREATE TABLE IF NOT EXISTS http_share ("
            "share_id VARCHAR(16) PRIMARY KEY,"
            "tenant_id VARCHAR(80) NOT NULL,"
            "route_id BIGINT NOT NULL,"
            "token_sha256 VARCHAR(64) NOT NULL,"
            "access VARCHAR(8) NOT NULL,"
            "path_prefix VARCHAR(256) NOT NULL,"
            "label VARCHAR(255),"
            "created_by VARCHAR(120) NOT NULL,"
            "created_at BIGINT NOT NULL,"
            "expires_at BIGINT NOT NULL,"
            "revoked_at BIGINT,"
            "revoked_by VARCHAR(120),"
            "revoke_reason VARCHAR(40),"
            "expiry_recorded INTEGER NOT NULL DEFAULT 0"
            ");"
            "CREATE INDEX IF NOT EXISTS idx_http_share_route ON http_share(route_id);"
            "CREATE INDEX IF NOT EXISTS idx_http_share_creator ON http_share(tenant_id, created_by);"
            "CREATE INDEX IF NOT EXISTS idx_http_share_expires ON http_share(expires_at);"
            "CREATE TABLE IF NOT EXISTS http_access_audit ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "tenant_id VARCHAR(80) NOT NULL,"
            "occurred_at BIGINT NOT NULL,"
            "actor VARCHAR(120),"
            "action VARCHAR(40) NOT NULL,"
            "route_id BIGINT NOT NULL,"
            "share_id VARCHAR(16),"
            "detail_json VARCHAR(512) NOT NULL"
            ");"
            "CREATE INDEX IF NOT EXISTS idx_http_access_audit_at ON http_access_audit(occurred_at);"
            "CREATE INDEX IF NOT EXISTS idx_http_access_audit_route ON http_access_audit(tenant_id, route_id, id);");
    }
    if (rc == 0 && seed_demo_client) {
        /* Java DatabaseInitializer at startup: the default tenant, owned by the built-in administrator. */
        char tenant_id[81];
        char owner[81];
        storage_configured_text("SPECUS_AUTH_TENANT_ID", "default", tenant_id, sizeof(tenant_id));
        storage_configured_text("SPECUS_AUTH_USERNAME", "admin", owner, sizeof(owner));
        rc = seed_demo_client_on_db(db, tenant_id, owner) < 0 ? -1 : 0;
    }
    if (fresh && rc == 0) {
        rc = exec_sql(db, "COMMIT");
    }
    if (fresh && rc != 0) {
        (void)exec_sql(db, "ROLLBACK");
    }

    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

int st_storage_seed_demo_client(const char *path, const char *tenant_id, const char *owner_username)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    int rc = seed_demo_client_on_db(db, normalize_tenant_id(tenant_id), owner_username == NULL ? "" : owner_username);
    sqlite3_close(db);
    return rc;
}

int st_storage_client_enabled(const char *path, const char *client_name)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT 1 FROM client_account WHERE client_name = ? AND enabled = 1",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_ROW ? 0 : -1;
}

int st_storage_count_clients_by_tenant(const char *path, const char *tenant_id, long long *count)
{
    if (count == NULL) {
        return -1;
    }
    *count = 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
                                "SELECT COUNT(*) FROM client_account WHERE COALESCE(tenant_id, 'default') = ?",
                                -1,
                                &stmt,
                                NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        *count = sqlite3_column_int64(stmt, 0);
        rc = 0;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc;
}

typedef struct {
    int64_t seconds;
    int nanoseconds;
} storage_session_instant;

static int session_time_digits(const char *text, size_t start, size_t count, int *number)
{
    *number = 0;
    for (size_t i = start; i < start + count; ++i) {
        if (text[i] < '0' || text[i] > '9') return 0;
        *number = *number * 10 + text[i] - '0';
    }
    return 1;
}

/* Exact Gregorian seconds and nanoseconds; no floating point, local timezone or
 * lexical comparison. Byte lengths ensure an embedded NUL cannot hide a suffix. */
static int parse_session_instant(const char *text, size_t length, storage_session_instant *instant)
{
    int year, month, day, hour, minute, second;
    if (text == NULL || length < 19U || text[4] != '-' || text[7] != '-'
        || (text[10] != 'T' && text[10] != ' ') || text[13] != ':' || text[16] != ':'
        || !session_time_digits(text, 0, 4, &year) || year < 1
        || !session_time_digits(text, 5, 2, &month) || month < 1 || month > 12
        || !session_time_digits(text, 8, 2, &day)
        || !session_time_digits(text, 11, 2, &hour) || hour > 23
        || !session_time_digits(text, 14, 2, &minute) || minute > 59
        || !session_time_digits(text, 17, 2, &second) || second > 59) return 0;
    static const int month_days[] = {31,28,31,30,31,30,31,31,30,31,30,31};
    int leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    if (day < 1 || day > month_days[month - 1] + (month == 2 && leap)) return 0;
    size_t position = 19U;
    int nanos = 0;
    if (position < length && text[position] == '.') {
        position++;
        int digits = 0;
        while (position < length && text[position] >= '0' && text[position] <= '9') {
            if (digits == 9) return 0;
            nanos = nanos * 10 + text[position++] - '0';
            digits++;
        }
        if (digits == 0) return 0;
        while (digits++ < 9) nanos *= 10;
    }
    int offset = 0;
    if (text[10] == ' ') {
        if (position != length) return 0;
    } else if (position + 1U != length || text[position] != 'Z') {
        int hours, minutes;
        if (length - position != 6U || (text[position] != '+' && text[position] != '-')
            || text[position + 3U] != ':'
            || !session_time_digits(text, position + 1U, 2, &hours) || hours > 23
            || !session_time_digits(text, position + 4U, 2, &minutes) || minutes > 59) return 0;
        offset = (hours * 60 + minutes) * 60;
        if (text[position] == '-') offset = -offset;
    }
    int64_t previous_year = year - 1;
    int64_t days = previous_year * 365 + previous_year / 4 - previous_year / 100 + previous_year / 400 + day - 1;
    for (int i = 0; i < month - 1; ++i) days += month_days[i] + (i == 1 && leap);
    const int64_t epoch_days = 365 * INT64_C(1969) + 1969 / 4 - 1969 / 100 + 1969 / 400;
    instant->seconds = (days - epoch_days) * 86400 + hour * 3600 + minute * 60 + second - offset;
    instant->nanoseconds = nanos;
    return 1;
}

static int load_current_egress_announcement(sqlite3 *db, st_storage_client *client)
{
    sqlite3_stmt *statement = NULL;
    if (sqlite3_prepare_v2(db,
        "SELECT id,client_egress_version,client_egress_domain_targets,client_egress_ipv6_targets,"
        "netty_connected_at,http_login_at,tenant_id,client_id,status FROM specus_client_session "
        "WHERE tenant_id=? AND client_id=? AND status='NETTY_ONLINE'", -1, &statement, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_text(statement, 1, client->tenant_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(statement, 2, client->id);
    int rc, found = 0, unknown = 0, version = 0, domain = 0, ipv6 = 0;
    long long newest_id = 0;
    storage_session_instant newest = {0};
    while ((rc = sqlite3_step(statement)) == SQLITE_ROW) {
        const unsigned char *tenant = sqlite3_column_text(statement, 6);
        const unsigned char *status = sqlite3_column_text(statement, 8);
        static const char online[] = "NETTY_ONLINE";
        size_t tenant_length = strlen(client->tenant_id);
        /* A shared/custom SQLite collation can broaden SQL equality. Require
         * exact identity before a row can supply or invalidate metadata. */
        if (sqlite3_column_int64(statement, 7) != client->id || tenant == NULL || status == NULL
            || sqlite3_column_bytes(statement, 6) != (int)tenant_length
            || memcmp(tenant, client->tenant_id, tenant_length) != 0
            || sqlite3_column_bytes(statement, 8) != (int)(sizeof(online) - 1U)
            || memcmp(status, online, sizeof(online) - 1U) != 0) continue;
        int column = sqlite3_column_type(statement, 4) != SQLITE_NULL && sqlite3_column_bytes(statement, 4) != 0 ? 4 : 5;
        const char *timestamp = (const char *)sqlite3_column_text(statement, column);
        storage_session_instant at;
        if (!parse_session_instant(timestamp, (size_t)sqlite3_column_bytes(statement, column), &at)) {
            unknown = 1;
            break; /* Cannot order this matching online row; never borrow another one's capabilities. */
        }
        long long id = sqlite3_column_int64(statement, 0);
        if (!found || at.seconds > newest.seconds
            || (at.seconds == newest.seconds && (at.nanoseconds > newest.nanoseconds
                || (at.nanoseconds == newest.nanoseconds && id > newest_id)))) {
            found = 1;
            newest = at;
            newest_id = id;
            version = sqlite3_column_int(statement, 1);
            domain = sqlite3_column_int(statement, 2) != 0;
            ipv6 = sqlite3_column_int(statement, 3) != 0;
        }
    }
    sqlite3_finalize(statement);
    if (!unknown && rc != SQLITE_DONE) return -1;
    if (unknown || !found || version < 1) version = domain = ipv6 = 0;
    client->client_egress_version = version;
    client->client_egress_domain_targets = domain;
    client->client_egress_ipv6_targets = ipv6;
    return 0;
}

static int scan_client(sqlite3_stmt *stmt, st_storage_client *client)
{
    client->id = sqlite3_column_int64(stmt, 0);
    if (copy_text_column(stmt, 1, client->tenant_id, sizeof(client->tenant_id)) != 0
        || copy_text_column(stmt, 2, client->client_name, sizeof(client->client_name)) != 0
        || copy_text_column(stmt, 3, client->owner_username, sizeof(client->owner_username)) != 0
        || copy_text_column(stmt, 6, client->created_at, sizeof(client->created_at)) != 0
        || copy_text_column(stmt, 7, client->updated_at, sizeof(client->updated_at)) != 0) {
        return -1;
    }
    client->enabled = sqlite3_column_int(stmt, 4) != 0;
    client->connection_rate_limit_per_minute = sqlite3_column_int(stmt, 5);
    client->message_send_capable = sqlite3_column_int(stmt, 8) != 0;
    client->message_receive_capable = sqlite3_column_int(stmt, 9) != 0;
    client->message_attachments_capable = sqlite3_column_int(stmt, 10) != 0;
    client->message_media_preview_capable = sqlite3_column_int(stmt, 11) != 0;
    client->message_max_attachment_bytes = sqlite3_column_int64(stmt, 12);
    client->peer_service_discovery_version = sqlite3_column_int(stmt, 13);
    if (copy_text_column(stmt, 14, client->peer_service_applications, sizeof(client->peer_service_applications)) != 0
        || copy_text_column(stmt, 15, client->client_version, sizeof(client->client_version)) != 0) {
        return -1;
    }
    client->upload_bytes = sqlite3_column_int64(stmt, 16);
    client->download_bytes = sqlite3_column_int64(stmt, 17);
    client->client_egress_version = sqlite3_column_int(stmt, 18);
    client->client_egress_domain_targets = sqlite3_column_int(stmt, 19) != 0;
    client->client_egress_ipv6_targets = sqlite3_column_int(stmt, 20) != 0;
    return load_current_egress_announcement(sqlite3_db_handle(stmt), client);
}

/*
 * The columns scan_management_user reads, in its order. The login name falls back to the account
 * key for a row the login-name migration has not reached.
 */
#define MANAGEMENT_USER_COLUMNS \
    "COALESCE(NULLIF(login_name, ''), username), tenant_id, password_hash, role, enabled, " \
    "created_at, updated_at, username"

static int scan_management_user(sqlite3_stmt *stmt, st_storage_management_user *user)
{
    if (copy_text_column(stmt, 0, user->username, sizeof(user->username)) != 0
        || copy_text_column(stmt, 1, user->tenant_id, sizeof(user->tenant_id)) != 0
        || copy_text_column(stmt, 2, user->password_hash, sizeof(user->password_hash)) != 0
        || copy_text_column(stmt, 3, user->role, sizeof(user->role)) != 0
        || copy_text_column(stmt, 5, user->created_at, sizeof(user->created_at)) != 0
        || copy_text_column(stmt, 6, user->updated_at, sizeof(user->updated_at)) != 0
        || copy_text_column(stmt, 7, user->account_key, sizeof(user->account_key)) != 0) {
        return -1;
    }
    user->enabled = sqlite3_column_int(stmt, 4) != 0;
    return 0;
}

static int scan_client_credential(sqlite3_stmt *stmt, st_storage_client_credential *credential)
{
    credential->id = sqlite3_column_int64(stmt, 0);
    if (copy_text_column(stmt, 1, credential->tenant_id, sizeof(credential->tenant_id)) != 0
        || copy_text_column(stmt, 2, credential->owner_username, sizeof(credential->owner_username)) != 0
        || copy_text_column(stmt, 3, credential->api_key, sizeof(credential->api_key)) != 0
        || copy_text_column(stmt, 4, credential->secret_hash, sizeof(credential->secret_hash)) != 0
        || copy_text_column(stmt, 7, credential->created_at, sizeof(credential->created_at)) != 0
        || copy_text_column(stmt, 8, credential->updated_at, sizeof(credential->updated_at)) != 0) {
        return -1;
    }
    credential->enabled = sqlite3_column_int(stmt, 5) != 0;
    credential->max_online_instances = sqlite3_column_int(stmt, 6);
    return 0;
}

static int scan_client_download_link(sqlite3_stmt *stmt, st_storage_client_download_link *link)
{
    link->id = sqlite3_column_int64(stmt, 0);
    if (copy_text_column(stmt, 1, link->implementation, sizeof(link->implementation)) != 0
        || copy_text_column(stmt, 2, link->platform, sizeof(link->platform)) != 0
        || copy_text_column(stmt, 3, link->arch, sizeof(link->arch)) != 0
        || copy_text_column(stmt, 4, link->display_name, sizeof(link->display_name)) != 0
        || copy_text_column(stmt, 5, link->download_url, sizeof(link->download_url)) != 0
        || copy_text_column(stmt, 6, link->description, sizeof(link->description)) != 0
        || copy_text_column(stmt, 9, link->version, sizeof(link->version)) != 0
        || copy_text_column(stmt, 10, link->sha256, sizeof(link->sha256)) != 0
        || copy_text_column(stmt, 13, link->changelog_url, sizeof(link->changelog_url)) != 0
        || copy_text_column(stmt, 14, link->min_supported_version, sizeof(link->min_supported_version)) != 0
        || copy_text_column(stmt, 16, link->package_path, sizeof(link->package_path)) != 0
        || copy_text_column(stmt, 17, link->package_file_name, sizeof(link->package_file_name)) != 0
        || copy_text_column(stmt, 18, link->created_at, sizeof(link->created_at)) != 0
        || copy_text_column(stmt, 19, link->updated_at, sizeof(link->updated_at)) != 0) {
        return -1;
    }
    link->display_order = sqlite3_column_int(stmt, 7);
    link->enabled = sqlite3_column_int(stmt, 8) != 0;
    link->file_size = sqlite3_column_int64(stmt, 11);
    link->is_latest = sqlite3_column_int(stmt, 12) != 0;
    link->hosted = sqlite3_column_int(stmt, 15) != 0;
    return 0;
}

static int scan_client_identity(sqlite3_stmt *stmt, st_storage_client_identity *identity)
{
    identity->id = sqlite3_column_int64(stmt, 0);
    identity->credential_id = sqlite3_column_int64(stmt, 2);
    identity->client_id = sqlite3_column_int64(stmt, 3);
    if (copy_text_column(stmt, 1, identity->tenant_id, sizeof(identity->tenant_id)) != 0
        || copy_text_column(stmt, 4, identity->client_name, sizeof(identity->client_name)) != 0
        || copy_text_column(stmt, 5, identity->machine_fingerprint, sizeof(identity->machine_fingerprint)) != 0
        || copy_text_column(stmt, 6, identity->os_user, sizeof(identity->os_user)) != 0
        || copy_text_column(stmt, 7, identity->hostname, sizeof(identity->hostname)) != 0
        || copy_text_column(stmt, 8, identity->first_seen_at, sizeof(identity->first_seen_at)) != 0
        || copy_text_column(stmt, 9, identity->last_seen_at, sizeof(identity->last_seen_at)) != 0) {
        return -1;
    }
    return 0;
}

static int scan_client_session(sqlite3_stmt *stmt, st_storage_client_session *session)
{
    session->id = sqlite3_column_int64(stmt, 0);
    session->credential_id = sqlite3_column_int64(stmt, 2);
    session->identity_id = sqlite3_column_int64(stmt, 3);
    session->client_id = sqlite3_column_int64(stmt, 4);
    if (copy_text_column(stmt, 1, session->tenant_id, sizeof(session->tenant_id)) != 0
        || copy_text_column(stmt, 5, session->client_name, sizeof(session->client_name)) != 0
        || copy_text_column(stmt, 6, session->token_hash, sizeof(session->token_hash)) != 0
        || copy_text_column(stmt, 7, session->status, sizeof(session->status)) != 0
        || copy_text_column(stmt, 8, session->machine_fingerprint, sizeof(session->machine_fingerprint)) != 0
        || copy_text_column(stmt, 9, session->os_user, sizeof(session->os_user)) != 0
        || copy_text_column(stmt, 10, session->hostname, sizeof(session->hostname)) != 0
        || copy_text_column(stmt, 11, session->os_name, sizeof(session->os_name)) != 0
        || copy_text_column(stmt, 12, session->os_version, sizeof(session->os_version)) != 0
        || copy_text_column(stmt, 13, session->os_arch, sizeof(session->os_arch)) != 0
        || copy_text_column(stmt, 14, session->client_version, sizeof(session->client_version)) != 0
        || copy_text_column(stmt, 15, session->java_version, sizeof(session->java_version)) != 0
        || copy_text_column(stmt, 16, session->local_addresses, sizeof(session->local_addresses)) != 0
        || copy_text_column(stmt, 23, session->peer_service_applications, sizeof(session->peer_service_applications)) != 0
        || copy_text_column(stmt, 24, session->http_login_at, sizeof(session->http_login_at)) != 0
        || copy_text_column(stmt, 25, session->netty_connected_at, sizeof(session->netty_connected_at)) != 0
        || copy_text_column(stmt, 26, session->disconnected_at, sizeof(session->disconnected_at)) != 0
        || copy_text_column(stmt, 27, session->expires_at, sizeof(session->expires_at)) != 0
        || copy_text_column(stmt, 28, session->channel_id, sizeof(session->channel_id)) != 0
        || copy_text_column(stmt, 29, session->remote_address, sizeof(session->remote_address)) != 0) {
        return -1;
    }
    session->message_send_capable = sqlite3_column_int(stmt, 17) != 0;
    session->message_receive_capable = sqlite3_column_int(stmt, 18) != 0;
    session->message_attachments_capable = sqlite3_column_int(stmt, 19) != 0;
    session->message_media_preview_capable = sqlite3_column_int(stmt, 20) != 0;
    session->message_max_attachment_bytes = sqlite3_column_int64(stmt, 21);
    session->peer_service_discovery_version = sqlite3_column_int(stmt, 22);
    session->client_egress_version = sqlite3_column_int(stmt, 30);
    session->client_egress_domain_targets = sqlite3_column_int(stmt, 31) != 0;
    session->client_http_route_version = sqlite3_column_int(stmt, 32);
    session->client_egress_ipv6_targets = sqlite3_column_int(stmt, 33) != 0;
    return 0;
}

static int scan_mapping(sqlite3_stmt *stmt, st_storage_mapping *mapping)
{
    mapping->id = sqlite3_column_int64(stmt, 0);
    mapping->client_id = sqlite3_column_int64(stmt, 1);
    if (copy_text_column(stmt, 2, mapping->client_name, sizeof(mapping->client_name)) != 0
        || copy_text_column(stmt, 4, mapping->target_address, sizeof(mapping->target_address)) != 0
        || copy_text_column(stmt, 8, mapping->created_at, sizeof(mapping->created_at)) != 0
        || copy_text_column(stmt, 9, mapping->updated_at, sizeof(mapping->updated_at)) != 0) {
        return -1;
    }
    mapping->listen_port = sqlite3_column_int(stmt, 3);
    mapping->target_port = sqlite3_column_int(stmt, 5);
    mapping->enabled = sqlite3_column_int(stmt, 6) != 0;
    mapping->detail_capture_enabled = sqlite3_column_int(stmt, 7) != 0;
    return 0;
}

static int scan_http_route(sqlite3_stmt *stmt, st_storage_http_route *route)
{
    route->id = sqlite3_column_int64(stmt, 0);
    route->client_id = sqlite3_column_int64(stmt, 1);
    if (copy_text_column(stmt, 2, route->client_name, sizeof(route->client_name)) != 0
        || copy_text_column(stmt, 3, route->route, sizeof(route->route)) != 0
        || copy_text_column(stmt, 4, route->target_base_url, sizeof(route->target_base_url)) != 0
        || copy_text_column(stmt, 11, route->auth_username, sizeof(route->auth_username)) != 0
        || copy_text_column(stmt, 12, route->auth_password_hash, sizeof(route->auth_password_hash)) != 0
        || copy_text_column(stmt, 13, route->created_at, sizeof(route->created_at)) != 0
        || copy_text_column(stmt, 14, route->updated_at, sizeof(route->updated_at)) != 0) {
        return -1;
    }
    route->enabled = sqlite3_column_int(stmt, 5) != 0;
    route->detail_capture_enabled = sqlite3_column_int(stmt, 6) != 0;
    route->media_capture_enabled = sqlite3_column_int(stmt, 7) != 0;
    route->path_rewrite_enabled = sqlite3_column_int(stmt, 8) != 0;
    route->insecure_skip_verify = sqlite3_column_int(stmt, 9) != 0;
    route->auth_enabled = sqlite3_column_int(stmt, 10) != 0;
    return 0;
}

/* Every row of stmt as a mapping, in a heap array that grows with the rows; NULL when none. */
static int collect_mappings(sqlite3_stmt *stmt, st_storage_mapping **mappings, size_t *mapping_count)
{
    st_storage_mapping *items = NULL;
    size_t count = 0U;
    size_t capacity = 0U;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (count == capacity) {
            size_t next = capacity == 0U ? 16U : capacity * 2U;
            st_storage_mapping *grown = next > SIZE_MAX / sizeof(*items)
                ? NULL
                : (st_storage_mapping *)realloc(items, next * sizeof(*items));
            if (grown == NULL) {
                free(items);
                return -1;
            }
            items = grown;
            capacity = next;
        }
        if (scan_mapping(stmt, &items[count]) != 0) {
            free(items);
            return -1;
        }
        ++count;
    }
    if (rc != SQLITE_DONE) {
        free(items);
        return -1;
    }
    *mappings = items;
    *mapping_count = count;
    return 0;
}

/* Every row of stmt as an HTTP route, in a heap array that grows with the rows; NULL when none. */
static int collect_http_routes(sqlite3_stmt *stmt, st_storage_http_route **routes, size_t *route_count)
{
    st_storage_http_route *items = NULL;
    size_t count = 0U;
    size_t capacity = 0U;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (count == capacity) {
            size_t next = capacity == 0U ? 16U : capacity * 2U;
            st_storage_http_route *grown = next > SIZE_MAX / sizeof(*items)
                ? NULL
                : (st_storage_http_route *)realloc(items, next * sizeof(*items));
            if (grown == NULL) {
                free(items);
                return -1;
            }
            items = grown;
            capacity = next;
        }
        if (scan_http_route(stmt, &items[count]) != 0) {
            free(items);
            return -1;
        }
        ++count;
    }
    if (rc != SQLITE_DONE) {
        free(items);
        return -1;
    }
    *routes = items;
    *route_count = count;
    return 0;
}

static int scan_connection(sqlite3_stmt *stmt, st_storage_connection *connection)
{
    connection->id = sqlite3_column_int64(stmt, 0);
    if (copy_text_column(stmt, 1, connection->tenant_id, sizeof(connection->tenant_id)) != 0) {
        return -1;
    }
    connection->client_id = sqlite3_column_type(stmt, 2) == SQLITE_NULL ? 0 : sqlite3_column_int64(stmt, 2);
    if (copy_text_column(stmt, 3, connection->client_name, sizeof(connection->client_name)) != 0
        || copy_text_column(stmt, 4, connection->channel_id, sizeof(connection->channel_id)) != 0
        || copy_text_column(stmt, 5, connection->remote_address, sizeof(connection->remote_address)) != 0
        || copy_text_column(stmt, 7, connection->failure_reason, sizeof(connection->failure_reason)) != 0
        || copy_text_column(stmt, 8, connection->disconnect_reason, sizeof(connection->disconnect_reason)) != 0
        || copy_text_column(stmt, 9, connection->connected_at, sizeof(connection->connected_at)) != 0
        || copy_text_column(stmt, 10, connection->disconnected_at, sizeof(connection->disconnected_at)) != 0) {
        return -1;
    }
    connection->success = sqlite3_column_int(stmt, 6) != 0;
    return 0;
}

static int scan_connection_stat(sqlite3_stmt *stmt, st_storage_connection_stat *stat)
{
    stat->id = sqlite3_column_int64(stmt, 0);
    stat->client_id = sqlite3_column_type(stmt, 1) == SQLITE_NULL ? 0 : sqlite3_column_int64(stmt, 1);
    if (copy_text_column(stmt, 2, stat->client_name, sizeof(stat->client_name)) != 0
        || copy_text_column(stmt, 3, stat->month, sizeof(stat->month)) != 0
        || copy_text_column(stmt, 7, stat->updated_at, sizeof(stat->updated_at)) != 0) {
        return -1;
    }
    stat->success = sqlite3_column_int64(stmt, 4);
    stat->failure = sqlite3_column_int64(stmt, 5);
    stat->total = sqlite3_column_int64(stmt, 6);
    return 0;
}

static int scan_traffic_usage(sqlite3_stmt *stmt, st_storage_traffic_usage *usage)
{
    usage->id = sqlite3_column_int64(stmt, 0);
    usage->client_id = sqlite3_column_type(stmt, 1) == SQLITE_NULL ? 0 : sqlite3_column_int64(stmt, 1);
    if (copy_text_column(stmt, 2, usage->client_name, sizeof(usage->client_name)) != 0
        || copy_text_column(stmt, 3, usage->usage_date, sizeof(usage->usage_date)) != 0
        || copy_text_column(stmt, 6, usage->updated_at, sizeof(usage->updated_at)) != 0) {
        return -1;
    }
    usage->upload_bytes = sqlite3_column_int64(stmt, 4);
    usage->download_bytes = sqlite3_column_int64(stmt, 5);
    return 0;
}

static int scan_resource_traffic_usage(sqlite3_stmt *stmt, st_storage_resource_traffic_usage *usage)
{
    usage->id = sqlite3_column_int64(stmt, 0);
    usage->client_id = sqlite3_column_type(stmt, 1) == SQLITE_NULL ? 0 : sqlite3_column_int64(stmt, 1);
    usage->resource_id = sqlite3_column_type(stmt, 5) == SQLITE_NULL ? 0 : sqlite3_column_int64(stmt, 5);
    if (copy_text_column(stmt, 2, usage->client_name, sizeof(usage->client_name)) != 0
        || copy_text_column(stmt, 3, usage->resource_type, sizeof(usage->resource_type)) != 0
        || copy_text_column(stmt, 4, usage->resource_key, sizeof(usage->resource_key)) != 0
        || copy_text_column(stmt, 6, usage->resource_name, sizeof(usage->resource_name)) != 0
        || copy_text_column(stmt, 7, usage->usage_date, sizeof(usage->usage_date)) != 0
        || copy_text_column(stmt, 10, usage->updated_at, sizeof(usage->updated_at)) != 0) {
        return -1;
    }
    usage->upload_bytes = sqlite3_column_int64(stmt, 8);
    usage->download_bytes = sqlite3_column_int64(stmt, 9);
    return 0;
}

static int scan_peer_mesh_device(sqlite3_stmt *stmt, st_storage_peer_mesh_device *device)
{
    device->id = sqlite3_column_int64(stmt, 0);
    device->client_id = sqlite3_column_int64(stmt, 3);
    if (copy_text_column(stmt, 1, device->tenant_id, sizeof(device->tenant_id)) != 0
        || copy_text_column(stmt, 2, device->owner_username, sizeof(device->owner_username)) != 0
        || copy_text_column(stmt, 4, device->client_name, sizeof(device->client_name)) != 0
        || copy_text_column(stmt, 6, device->virtual_ip, sizeof(device->virtual_ip)) != 0
        || copy_text_column(stmt, 7, device->cidr, sizeof(device->cidr)) != 0
        || copy_text_column(stmt, 8, device->public_key, sizeof(device->public_key)) != 0
        || copy_text_column(stmt, 9, device->nat_type, sizeof(device->nat_type)) != 0
        || copy_text_column(stmt, 10, device->nat_mapping_behavior, sizeof(device->nat_mapping_behavior)) != 0
        || copy_text_column(stmt, 11, device->nat_filtering_behavior, sizeof(device->nat_filtering_behavior)) != 0
        || copy_text_column(stmt, 12, device->nat_behavior_discovery, sizeof(device->nat_behavior_discovery)) != 0
        || copy_text_column(stmt, 13, device->last_endpoint, sizeof(device->last_endpoint)) != 0
        || copy_text_column(stmt, 14, device->virtual_device_mode, sizeof(device->virtual_device_mode)) != 0
        || copy_text_column(stmt, 15, device->virtual_device_name, sizeof(device->virtual_device_name)) != 0
        || copy_text_column(stmt, 16, device->virtual_device_status, sizeof(device->virtual_device_status)) != 0
        || copy_text_column(stmt, 17, device->virtual_device_error, sizeof(device->virtual_device_error)) != 0
        || copy_text_column(stmt, 18, device->virtual_device_updated_at, sizeof(device->virtual_device_updated_at)) != 0
        || copy_text_column(stmt, 19, device->last_seen_at, sizeof(device->last_seen_at)) != 0
        || copy_text_column(stmt, 20, device->updated_at, sizeof(device->updated_at)) != 0) {
        return -1;
    }
    device->enabled = sqlite3_column_int(stmt, 5) != 0;
    return 0;
}

static int scan_peer_mesh_acl(sqlite3_stmt *stmt, st_storage_peer_mesh_acl *acl)
{
    acl->id = sqlite3_column_int64(stmt, 0);
    acl->source_client_id = sqlite3_column_int64(stmt, 3);
    acl->target_client_id = sqlite3_column_int64(stmt, 5);
    if (copy_text_column(stmt, 1, acl->tenant_id, sizeof(acl->tenant_id)) != 0
        || copy_text_column(stmt, 2, acl->owner_username, sizeof(acl->owner_username)) != 0
        || copy_text_column(stmt, 4, acl->source_client_name, sizeof(acl->source_client_name)) != 0
        || copy_text_column(stmt, 6, acl->target_client_name, sizeof(acl->target_client_name)) != 0
        || copy_text_column(stmt, 8, acl->direction, sizeof(acl->direction)) != 0
        || copy_text_column(stmt, 9, acl->created_at, sizeof(acl->created_at)) != 0
        || copy_text_column(stmt, 10, acl->updated_at, sizeof(acl->updated_at)) != 0) {
        return -1;
    }
    acl->allowed = sqlite3_column_int(stmt, 7) != 0;
    return 0;
}

static int scan_peer_mesh_session(sqlite3_stmt *stmt, st_storage_peer_mesh_session *session)
{
    session->id = sqlite3_column_int64(stmt, 0);
    session->source_client_id = sqlite3_column_int64(stmt, 2);
    session->target_client_id = sqlite3_column_int64(stmt, 4);
    session->rtt_millis = sqlite3_column_type(stmt, 12) == SQLITE_NULL ? -1 : sqlite3_column_int64(stmt, 12);
    session->direct_bytes = sqlite3_column_int64(stmt, 15);
    session->relay_bytes = sqlite3_column_int64(stmt, 16);
    if (copy_text_column(stmt, 1, session->tenant_id, sizeof(session->tenant_id)) != 0
        || copy_text_column(stmt, 3, session->source_client_name, sizeof(session->source_client_name)) != 0
        || copy_text_column(stmt, 5, session->target_client_name, sizeof(session->target_client_name)) != 0
        || copy_text_column(stmt, 6, session->path_type, sizeof(session->path_type)) != 0
        || copy_text_column(stmt, 7, session->status, sizeof(session->status)) != 0
        || copy_text_column(stmt, 8, session->started_at, sizeof(session->started_at)) != 0
        || copy_text_column(stmt, 9, session->updated_at, sizeof(session->updated_at)) != 0
        || copy_text_column(stmt, 10, session->expires_at, sizeof(session->expires_at)) != 0
        || copy_text_column(stmt, 11, session->closed_at, sizeof(session->closed_at)) != 0
        || copy_text_column(stmt, 13, session->local_endpoint, sizeof(session->local_endpoint)) != 0
        || copy_text_column(stmt, 14, session->remote_endpoint, sizeof(session->remote_endpoint)) != 0
        || copy_text_column(stmt, 17, session->last_traffic_at, sizeof(session->last_traffic_at)) != 0
        || copy_text_column(stmt, 18, session->last_keepalive_at, sizeof(session->last_keepalive_at)) != 0) {
        return -1;
    }
    return 0;
}

static void bind_nullable_text(sqlite3_stmt *stmt, int index, const char *value)
{
    if (value == NULL || *value == '\0') {
        sqlite3_bind_null(stmt, index);
    } else {
        sqlite3_bind_text(stmt, index, value, -1, SQLITE_TRANSIENT);
    }
}

static void bind_nullable_text_limit(sqlite3_stmt *stmt, int index, const char *value, int max_len)
{
    if (value == NULL || *value == '\0') {
        sqlite3_bind_null(stmt, index);
        return;
    }
    int len = (int)strlen(value);
    if (len > max_len) {
        len = max_len;
    }
    sqlite3_bind_text(stmt, index, value, len, SQLITE_TRANSIENT);
}

static int scan_http_exchange(sqlite3_stmt *stmt, st_storage_http_exchange *item)
{
    item->request_body_data = NULL;
    item->request_body_data_len = 0U;
    item->response_body_data = NULL;
    item->response_body_data_len = 0U;
    item->id = sqlite3_column_int64(stmt, 0);
    if (copy_text_column(stmt, 1, item->tenant_id, sizeof(item->tenant_id)) != 0
        || copy_text_column(stmt, 3, item->client_name, sizeof(item->client_name)) != 0
        || copy_text_column(stmt, 4, item->route, sizeof(item->route)) != 0
        || copy_text_column(stmt, 6, item->resource_name, sizeof(item->resource_name)) != 0
        || copy_text_column(stmt, 7, item->method, sizeof(item->method)) != 0
        || copy_text_column(stmt, 8, item->relative_path, sizeof(item->relative_path)) != 0
        || copy_text_column(stmt, 9, item->raw_query, sizeof(item->raw_query)) != 0
        || copy_text_column(stmt, 12, item->error, sizeof(item->error)) != 0
        || copy_text_column(stmt, 13, item->remote_address, sizeof(item->remote_address)) != 0
        || copy_text_column(stmt, 17, item->request_content_type, sizeof(item->request_content_type)) != 0
        || copy_text_column(stmt, 18, item->response_content_type, sizeof(item->response_content_type)) != 0
        || copy_text_column(stmt, 19, item->response_body_type, sizeof(item->response_body_type)) != 0
        || copy_text_column(stmt, 20, item->request_headers, sizeof(item->request_headers)) != 0
        || copy_text_column(stmt, 21, item->response_headers, sizeof(item->response_headers)) != 0
        || copy_text_column(stmt, 22, item->request_preview_hex, sizeof(item->request_preview_hex)) != 0
        || copy_text_column(stmt, 23, item->request_preview_text, sizeof(item->request_preview_text)) != 0
        || copy_text_column(stmt, 24, item->response_preview_hex, sizeof(item->response_preview_hex)) != 0
        || copy_text_column(stmt, 25, item->response_preview_text, sizeof(item->response_preview_text)) != 0
        || copy_text_column(stmt, 28, item->captured_at, sizeof(item->captured_at)) != 0) {
        return -1;
    }
    item->client_id = sqlite3_column_int64(stmt, 2);
    item->resource_id = sqlite3_column_type(stmt, 5) == SQLITE_NULL ? 0 : sqlite3_column_int64(stmt, 5);
    item->status_code = sqlite3_column_int(stmt, 10);
    item->success = sqlite3_column_int(stmt, 11) != 0;
    item->request_bytes = sqlite3_column_int64(stmt, 14);
    item->response_bytes = sqlite3_column_int64(stmt, 15);
    item->elapsed_ms = sqlite3_column_int64(stmt, 16);
    item->request_truncated = sqlite3_column_int(stmt, 26) != 0;
    item->response_truncated = sqlite3_column_int(stmt, 27) != 0;
    return 0;
}

/* Copies a BLOB column into *out (NULL when empty or NULL); -1 when out of memory. */
static int copy_blob_column(sqlite3_stmt *stmt, int column, uint8_t **out, size_t *out_len)
{
    *out = NULL;
    *out_len = 0U;
    const void *blob = sqlite3_column_blob(stmt, column);
    int len = sqlite3_column_bytes(stmt, column);
    if (blob == NULL || len <= 0) return 0;
    *out = (uint8_t *)malloc((size_t)len);
    if (*out == NULL) return -1;
    memcpy(*out, blob, (size_t)len);
    *out_len = (size_t)len;
    return 0;
}

void st_storage_http_exchange_free_bodies(st_storage_http_exchange *item)
{
    if (item == NULL) return;
    free(item->request_body_data);
    free(item->response_body_data);
    item->request_body_data = NULL;
    item->request_body_data_len = 0U;
    item->response_body_data = NULL;
    item->response_body_data_len = 0U;
}

static int scan_tcp_frame(sqlite3_stmt *stmt, st_storage_tcp_frame *frame, int include_payload)
{
    frame->id = sqlite3_column_int64(stmt, 0);
    if (copy_text_column(stmt, 1, frame->tenant_id, sizeof(frame->tenant_id)) != 0
        || copy_text_column(stmt, 3, frame->client_name, sizeof(frame->client_name)) != 0
        || copy_text_column(stmt, 6, frame->resource_name, sizeof(frame->resource_name)) != 0
        || copy_text_column(stmt, 7, frame->channel_id, sizeof(frame->channel_id)) != 0
        || copy_text_column(stmt, 8, frame->direction, sizeof(frame->direction)) != 0
        || copy_text_column(stmt, 9, frame->remote_address, sizeof(frame->remote_address)) != 0
        || copy_text_column(stmt, 10, frame->source_address, sizeof(frame->source_address)) != 0
        || copy_text_column(stmt, 12, frame->destination_address, sizeof(frame->destination_address)) != 0
        || copy_text_column(stmt, 19, frame->payload_preview_hex, sizeof(frame->payload_preview_hex)) != 0
        || copy_text_column(stmt, 20, frame->payload_preview_text, sizeof(frame->payload_preview_text)) != 0
        || copy_text_column(stmt, 22, frame->frame_time, sizeof(frame->frame_time)) != 0) {
        return -1;
    }
    frame->client_id = sqlite3_column_int64(stmt, 2);
    frame->listen_port = sqlite3_column_int(stmt, 4);
    frame->resource_id = sqlite3_column_type(stmt, 5) == SQLITE_NULL ? 0 : sqlite3_column_int64(stmt, 5);
    frame->source_port = sqlite3_column_type(stmt, 11) == SQLITE_NULL ? 0 : sqlite3_column_int(stmt, 11);
    frame->destination_port = sqlite3_column_type(stmt, 13) == SQLITE_NULL ? 0 : sqlite3_column_int(stmt, 13);
    frame->stream_offset = sqlite3_column_type(stmt, 14) == SQLITE_NULL ? 0 : sqlite3_column_int64(stmt, 14);
    frame->stream_end_offset = sqlite3_column_type(stmt, 15) == SQLITE_NULL ? 0 : sqlite3_column_int64(stmt, 15);
    frame->frame_index = sqlite3_column_type(stmt, 16) == SQLITE_NULL ? 0 : sqlite3_column_int64(stmt, 16);
    frame->payload_bytes = sqlite3_column_int64(stmt, 17);
    frame->truncated = sqlite3_column_int(stmt, 21) != 0;
    frame->payload_data = NULL;
    frame->payload_data_len = 0;
    if (include_payload && sqlite3_column_type(stmt, 18) != SQLITE_NULL) {
        const void *blob = sqlite3_column_blob(stmt, 18);
        int len = sqlite3_column_bytes(stmt, 18);
        if (blob != NULL && len > 0) {
            frame->payload_data = (uint8_t *)malloc((size_t)len);
            if (frame->payload_data == NULL) {
                return -1;
            }
            memcpy(frame->payload_data, blob, (size_t)len);
            frame->payload_data_len = (size_t)len;
        }
    }
    return 0;
}

/* Grows *items (each item_size bytes) so that one more fits; 0 on success. */
static int storage_reserve(void **items, size_t count, size_t *capacity, size_t item_size)
{
    if (count < *capacity) return 0;
    size_t next = *capacity == 0U ? 8U : *capacity * 2U;
    if (next > SIZE_MAX / item_size) return -1;
    void *grown = realloc(*items, next * item_size);
    if (grown == NULL) return -1;
    memset((char *)grown + *capacity * item_size, 0, (next - *capacity) * item_size);
    *items = grown;
    *capacity = next;
    return 0;
}

/* Every client with what its latest online session announced, by name (scan_client's columns). */
static const char storage_client_list_sql[] =
        "SELECT rowid, tenant_id, client_name, owner_username, enabled, "
        "connection_limit_per_minute, created_at, updated_at, "
        "COALESCE((SELECT message_send_capable FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT message_receive_capable FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT message_attachments_capable FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT message_media_preview_capable FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT message_max_attachment_bytes FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT peer_service_discovery_version FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT peer_service_applications FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), ''), "
        "COALESCE((SELECT client_version FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), ''), "
        "COALESCE((SELECT SUM(upload_bytes) FROM traffic_usage t WHERE t.client_id = client_account.rowid), 0), "
        "COALESCE((SELECT SUM(download_bytes) FROM traffic_usage t WHERE t.client_id = client_account.rowid), 0), "
        "0, 0, 0 "
        "FROM client_account ORDER BY client_name";

int st_storage_list_clients(const char *path,
                            st_storage_client *clients,
                            size_t max_clients,
                            size_t *client_count)
{
    *client_count = 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, storage_client_list_sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (*client_count >= max_clients || scan_client(stmt, &clients[*client_count]) != 0) {
            sqlite3_finalize(stmt);
            sqlite3_close(db);
            return -1;
        }
        ++*client_count;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE ? 0 : -1;
}

int st_storage_list_all_clients(const char *path, st_storage_client **clients, size_t *client_count)
{
    *clients = NULL;
    *client_count = 0U;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, storage_client_list_sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    st_storage_client *items = NULL;
    size_t count = 0U;
    size_t capacity = 0U;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (storage_reserve((void **)&items, count, &capacity, sizeof(*items)) != 0
            || scan_client(stmt, &items[count]) != 0) {
            rc = SQLITE_ERROR;
            break;
        }
        ++count;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    if (rc != SQLITE_DONE) {
        free(items);
        return -1;
    }
    *clients = items;
    *client_count = count;
    return 0;
}

static int load_client(sqlite3 *db, long long id, st_storage_client *client)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT rowid, tenant_id, client_name, owner_username, enabled, "
        "connection_limit_per_minute, created_at, updated_at, "
        "COALESCE((SELECT message_send_capable FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT message_receive_capable FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT message_attachments_capable FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT message_media_preview_capable FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT message_max_attachment_bytes FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT peer_service_discovery_version FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT peer_service_applications FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), ''), "
        "COALESCE((SELECT client_version FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), ''), "
        "COALESCE((SELECT SUM(upload_bytes) FROM traffic_usage t WHERE t.client_id = client_account.rowid), 0), "
        "COALESCE((SELECT SUM(download_bytes) FROM traffic_usage t WHERE t.client_id = client_account.rowid), 0), "
        "0, 0, 0 "
        "FROM client_account WHERE rowid = ?",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, id);
    rc = sqlite3_step(stmt);
    int ok = rc == SQLITE_ROW && scan_client(stmt, client) == 0;
    sqlite3_finalize(stmt);
    return ok ? 0 : -1;
}

int st_storage_get_client(const char *path, long long id, st_storage_client *client)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    int rc = load_client(db, id, client);
    sqlite3_close(db);
    return rc;
}

int st_storage_get_client_by_name(const char *path, const char *client_name, st_storage_client *client)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT rowid, tenant_id, client_name, owner_username, enabled, "
        "connection_limit_per_minute, created_at, updated_at, "
        "COALESCE((SELECT message_send_capable FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT message_receive_capable FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT message_attachments_capable FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT message_media_preview_capable FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT message_max_attachment_bytes FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT peer_service_discovery_version FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), 0), "
        "COALESCE((SELECT peer_service_applications FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), ''), "
        "COALESCE((SELECT client_version FROM specus_client_session s WHERE s.client_id = client_account.rowid AND s.status = 'NETTY_ONLINE' ORDER BY s.id DESC LIMIT 1), ''), "
        "COALESCE((SELECT SUM(upload_bytes) FROM traffic_usage t WHERE t.client_id = client_account.rowid), 0), "
        "COALESCE((SELECT SUM(download_bytes) FROM traffic_usage t WHERE t.client_id = client_account.rowid), 0), "
        "0, 0, 0 "
        "FROM client_account WHERE client_name = ?",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    int ok = rc == SQLITE_ROW && scan_client(stmt, client) == 0;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return ok ? 0 : -1;
}

int st_storage_client_has_online_receive_capability(const char *path,
                                                    long long client_id,
                                                    int *capable)
{
    if (client_id <= 0 || capable == NULL) {
        return -1;
    }
    *capable = 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT EXISTS(SELECT 1 FROM specus_client_session "
        "WHERE client_id = ? AND status = 'NETTY_ONLINE' AND message_receive_capable = 1)",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, client_id);
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            *capable = sqlite3_column_int(stmt, 0) != 0;
        }
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_ROW ? 0 : -1;
}

int st_storage_list_management_users(const char *path,
                                     const char *tenant_id,
                                     st_storage_management_user *users,
                                     size_t max_users,
                                     size_t *user_count)
{
    *user_count = 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT " MANAGEMENT_USER_COLUMNS " FROM specus_management_user WHERE tenant_id = ? "
        "ORDER BY login_name_normalized, username",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (*user_count >= max_users || scan_management_user(stmt, &users[*user_count]) != 0) {
            sqlite3_finalize(stmt);
            sqlite3_close(db);
            return -1;
        }
        ++*user_count;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE ? 0 : -1;
}

/*
 * Called after the first row was scanned: whether another row matches too. An error counts as a
 * match, so a caller that treats two matches as no one fails closed.
 */
static int another_user_matches(sqlite3_stmt *stmt)
{
    return sqlite3_step(stmt) != SQLITE_DONE;
}

/*
 * The one-row lookup behind the st_storage_*_management_user_* functions, on an open handle:
 * by_login selects the login name of tenant_id (tenant scoped, case-insensitive); otherwise name is
 * an account key, matched exactly or, with legacy, ignoring case. 0 with *user filled when exactly
 * one row matches, 1 when none or (for legacy) several do, -1 when the store cannot be read.
 */
static int management_user_lookup(sqlite3 *db,
                                  int by_login,
                                  int legacy,
                                  const char *tenant_id,
                                  const char *name,
                                  st_storage_management_user *user)
{
    char key[256];
    if (name == NULL || (by_login && management_login_name_key(name, key, sizeof(key)) != 0)) {
        return 1;
    }
    const char *sql = by_login
        ? "SELECT " MANAGEMENT_USER_COLUMNS " FROM specus_management_user "
          "WHERE tenant_id = ? AND login_name_normalized = ?"
        : legacy
        ? "SELECT " MANAGEMENT_USER_COLUMNS " FROM specus_management_user WHERE lower(username) = lower(?)"
        : "SELECT " MANAGEMENT_USER_COLUMNS " FROM specus_management_user WHERE username = ?";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    if (by_login) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, key, -1, SQLITE_TRANSIENT);
    } else {
        sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT);
    }
    int rc = sqlite3_step(stmt);
    int result = -1;
    if (rc == SQLITE_ROW) {
        /* Login names and account keys are unique; only the case-insensitive legacy key can repeat. */
        result = scan_management_user(stmt, user) != 0 ? -1 : legacy && another_user_matches(stmt) ? 1 : 0;
    } else if (rc == SQLITE_DONE) {
        result = 1;
    }
    sqlite3_finalize(stmt);
    return result;
}

/* management_user_lookup on a read-only handle: nothing per request may create or migrate the file. */
static int management_user_lookup_read_only(const char *path,
                                            int by_login,
                                            int legacy,
                                            const char *tenant_id,
                                            const char *name,
                                            st_storage_management_user *user)
{
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 5000);
    int result = management_user_lookup(db, by_login, legacy, tenant_id, name, user);
    sqlite3_close(db);
    return result;
}

int st_storage_get_management_user_in_tenant(const char *path,
                                             const char *tenant_id,
                                             const char *username,
                                             st_storage_management_user *user)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    int result = management_user_lookup(db, 1, 0, tenant_id, username, user);
    sqlite3_close(db);
    return result == 0 ? 0 : -1;
}

int st_storage_find_management_user_in_tenant(const char *path,
                                              const char *tenant_id,
                                              const char *username,
                                              st_storage_management_user *user)
{
    return management_user_lookup_read_only(path, 1, 0, tenant_id, username, user);
}

int st_storage_find_management_user_by_account_key(const char *path,
                                                    const char *account_key,
                                                    st_storage_management_user *user)
{
    return management_user_lookup_read_only(path, 0, 0, NULL, account_key, user);
}

int st_storage_find_legacy_management_user(const char *path,
                                           const char *name,
                                           st_storage_management_user *user)
{
    return management_user_lookup_read_only(path, 0, 1, NULL, name, user);
}

/*
 * Inserts an account with a fresh random key, unless tenant_id already has the login name: one
 * statement checks and inserts, and the unique index backs it. 0 on success, -1 otherwise.
 */
static int insert_management_user_on_db(sqlite3 *db,
                                        const char *username,
                                        const char *tenant_id,
                                        const char *password_hash,
                                        const char *role,
                                        int enabled,
                                        const char *created_at,
                                        const char *oidc_issuer,
                                        const char *oidc_subject,
                                        const char *oidc_identity_key,
                                        char account_key[37])
{
    char key[256];
    if (username == NULL || management_login_name_key(username, key, sizeof(key)) != 0 || key[0] == '\0'
        || new_management_account_key(account_key) != 0) {
        return -1;
    }
    char login_name[256];
    const char *start = username;
    while (*start != '\0' && isspace((unsigned char)*start)) {
        ++start;
    }
    snprintf(login_name, sizeof(login_name), "%s", start);
    size_t len = strlen(login_name);
    while (len > 0U && isspace((unsigned char)login_name[len - 1U])) {
        login_name[--len] = '\0';
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO specus_management_user(username, login_name, login_name_normalized, tenant_id, "
        "password_hash, role, enabled, created_at, updated_at, oidc_issuer, oidc_subject, oidc_identity_key) "
        "SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, COALESCE(?8, CURRENT_TIMESTAMP), COALESCE(?8, CURRENT_TIMESTAMP), "
        "?9, ?10, ?11 "
        "WHERE NOT EXISTS (SELECT 1 FROM specus_management_user "
        "WHERE tenant_id = ?4 AND login_name_normalized = ?3)",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, account_key, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, login_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, key, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, password_hash, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 6, role == NULL || *role == '\0' ? "USER" : role, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 7, enabled ? 1 : 0);
        const char *optional[] = {created_at, oidc_issuer, oidc_subject, oidc_identity_key};
        for (int i = 0; i < 4; ++i) {
            if (optional[i] == NULL) {
                sqlite3_bind_null(stmt, 8 + i);
            } else {
                sqlite3_bind_text(stmt, 8 + i, optional[i], -1, SQLITE_TRANSIENT);
            }
        }
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    return rc;
}

int st_storage_create_management_user(const char *path,
                                      const char *username,
                                      const char *tenant_id,
                                      const char *password_hash,
                                      const char *role,
                                      int enabled,
                                      st_storage_management_user *out_user)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    char account_key[37];
    int rc = insert_management_user_on_db(db, username, tenant_id, password_hash, role, enabled,
                                          NULL, NULL, NULL, NULL, account_key);
    sqlite3_close(db);
    if (rc != 0) {
        return -1;
    }
    return out_user == NULL ? 0 : st_storage_get_management_user_in_tenant(path, tenant_id, username, out_user);
}

static int update_management_user_on_db(sqlite3 *db,
                                        const char *tenant_id,
                                        const char *username,
                                        const char *password_hash,
                                        const char *role,
                                        int enabled)
{
    char key[256];
    if (username == NULL || management_login_name_key(username, key, sizeof(key)) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE specus_management_user SET "
        "password_hash = COALESCE(?, password_hash), "
        "role = COALESCE(?, role), "
        "enabled = ?, updated_at = CURRENT_TIMESTAMP "
        "WHERE tenant_id = ? AND login_name_normalized = ?",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        if (password_hash == NULL || *password_hash == '\0') {
            sqlite3_bind_null(stmt, 1);
        } else {
            sqlite3_bind_text(stmt, 1, password_hash, -1, SQLITE_TRANSIENT);
        }
        if (role == NULL || *role == '\0') {
            sqlite3_bind_null(stmt, 2);
        } else {
            sqlite3_bind_text(stmt, 2, role, -1, SQLITE_TRANSIENT);
        }
        sqlite3_bind_int(stmt, 3, enabled ? 1 : 0);
        sqlite3_bind_text(stmt, 4, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, key, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    return rc;
}

int st_storage_update_management_user(const char *path,
                                      const char *tenant_id,
                                      const char *username,
                                      const char *password_hash,
                                      const char *role,
                                      int enabled,
                                      st_storage_management_user *out_user)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    int rc = update_management_user_on_db(db, tenant_id, username, password_hash, role, enabled);
    sqlite3_close(db);
    if (rc != 0) {
        return -1;
    }
    return out_user == NULL ? 0 : st_storage_get_management_user_in_tenant(path, tenant_id, username, out_user);
}

/* Runs sql with up to four text parameters (a NULL ends the list); 0 when it completes. */
static int account_data_exec(sqlite3 *db, const char *sql, const char *a, const char *b, const char *c,
                             const char *d)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    const char *values[4] = {a, b, c, d};
    for (int i = 0; i < 4 && values[i] != NULL; ++i) {
        sqlite3_bind_text(stmt, i + 1, values[i], -1, SQLITE_TRANSIENT);
    }
    int rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    sqlite3_finalize(stmt);
    return rc;
}

static int account_data_count(sqlite3 *db, const char *sql, const char *tenant_id, const char *owner,
                              long long *out)
{
    sqlite3_stmt *stmt = NULL;
    int rc = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, tenant_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, owner, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            *out = sqlite3_column_int64(stmt, 0);
            rc = 0;
        }
    }
    sqlite3_finalize(stmt);
    return rc;
}

/* 1 when the table exists: the attachment tables appear only once object storage first opens them. */
static int account_data_table_exists(sqlite3 *db, const char *table)
{
    sqlite3_stmt *stmt = NULL;
    int exists = 0;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", -1, &stmt,
                           NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, table, -1, SQLITE_TRANSIENT);
        exists = sqlite3_step(stmt) == SQLITE_ROW;
    }
    sqlite3_finalize(stmt);
    return exists;
}

/*
 * What the identity (tenant, login name as the account record spells it) owns besides its account
 * row, in the caller's transaction (management-accounts.md section 7.1). ST_STORAGE_ACCOUNT_STILL_OWNS
 * while clients or credentials remain, with *owned filled and nothing changed: they carry tunnels in
 * use, and a later account of the same name would own them. Otherwise diagram documents, download
 * grants and download usage go; attachments expire now, so nothing can complete, download or count
 * them any more and the expiry scan deletes their objects (the row is the only record of the object);
 * Peer device rows of clients that no longer exist go; Peer ACLs and egress policies, which decide how
 * other people's clients connect, stay and are owned by actor from now on.
 */
static int forget_account_data_on_db(sqlite3 *db,
                                     const char *tenant_id,
                                     const char *key,
                                     const char *actor,
                                     st_storage_account_owned *owned)
{
    char login_name[256] = {0};
    sqlite3_stmt *stmt = NULL;
    int rc = -1;
    if (sqlite3_prepare_v2(db,
            "SELECT COALESCE(NULLIF(login_name, ''), username) FROM specus_management_user "
            "WHERE tenant_id = ? AND login_name_normalized = ?",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, tenant_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, key, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_text(stmt, 0) != NULL) {
            snprintf(login_name, sizeof(login_name), "%s", (const char *)sqlite3_column_text(stmt, 0));
            rc = 0;
        }
    }
    sqlite3_finalize(stmt);
    if (rc != 0 || login_name[0] == '\0' || actor == NULL || *actor == '\0') {
        return -1;
    }
    st_storage_account_owned counted = {0};
    if (account_data_count(db, "SELECT COUNT(*) FROM client_account WHERE tenant_id = ? AND owner_username = ?",
                           tenant_id, login_name, &counted.clients) != 0
        || account_data_count(db,
                              "SELECT COUNT(*) FROM specus_client_credential "
                              "WHERE tenant_id = ? AND owner_username = ?",
                              tenant_id, login_name, &counted.credentials) != 0) {
        return -1;
    }
    if (owned != NULL) {
        *owned = counted;
    }
    if (counted.clients > 0 || counted.credentials > 0) {
        return ST_STORAGE_ACCOUNT_STILL_OWNS;
    }
    rc = account_data_exec(db, "DELETE FROM user_diagram_document WHERE tenant_id = ? AND owner_username = ?",
                           tenant_id, login_name, NULL, NULL);
    if (rc == 0 && account_data_table_exists(db, "transfer_attachment")) {
        /* Object storage writes these columns in this form, which compares as the time order. */
        rc = account_data_exec(db,
            "UPDATE transfer_attachment SET expires_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), "
            "upload_expires_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), "
            "updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') "
            "WHERE tenant_id = ? AND owner_username = ? AND status <> 'EXPIRED' "
            "AND expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')",
            tenant_id, login_name, NULL, NULL);
    }
    if (rc == 0 && account_data_table_exists(db, "transfer_attachment_download_grant")) {
        rc = account_data_exec(db,
            "DELETE FROM transfer_attachment_download_grant WHERE tenant_id = ? AND username = ?",
            tenant_id, login_name, NULL, NULL);
    }
    if (rc == 0 && account_data_table_exists(db, "transfer_attachment_download_usage")) {
        rc = account_data_exec(db,
            "DELETE FROM transfer_attachment_download_usage WHERE tenant_id = ? AND username = ?",
            tenant_id, login_name, NULL, NULL);
    }
    if (rc == 0) {
        rc = account_data_exec(db,
            "DELETE FROM peer_mesh_device WHERE tenant_id = ? AND owner_username = ? "
            "AND NOT EXISTS (SELECT 1 FROM client_account c WHERE c.id = peer_mesh_device.client_id)",
            tenant_id, login_name, NULL, NULL);
    }
    if (rc == 0) {
        rc = account_data_exec(db,
            "UPDATE peer_mesh_acl SET owner_username = ? WHERE tenant_id = ? AND owner_username = ?",
            actor, tenant_id, login_name, NULL);
    }
    if (rc == 0) {
        rc = account_data_exec(db,
            "UPDATE peer_mesh_egress_policy SET owner_username = ? WHERE tenant_id = ? AND owner_username = ?",
            actor, tenant_id, login_name, NULL);
    }
    return rc;
}

static int delete_management_user_on_db(sqlite3 *db,
                                        const char *tenant_id,
                                        const char *username,
                                        const char *actor,
                                        st_storage_account_owned *owned)
{
    char key[256];
    if (username == NULL || management_login_name_key(username, key, sizeof(key)) != 0) {
        return -1;
    }
    int forgotten = forget_account_data_on_db(db, normalize_tenant_id(tenant_id), key, actor, owned);
    if (forgotten != 0) {
        return forgotten;
    }
    /*
     * The account's workbench rows go in the caller's transaction: favourites and recent opens are
     * personal history, and an account created later under the same name must start empty. Their
     * identity is the tenant and the login name as the account record spells it.
     */
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "DELETE FROM management_workbench_item WHERE (tenant_id, username) IN ("
        "SELECT tenant_id, COALESCE(NULLIF(login_name, ''), username) FROM specus_management_user "
        "WHERE tenant_id = ? AND login_name_normalized = ?)",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, key, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;
    /* The registered email points at the account key and goes with the account, in the same
     * transaction, so the address can register again once the delete commits. */
    if (rc == 0) {
        rc = sqlite3_prepare_v2(db,
            "DELETE FROM specus_management_user_email WHERE username IN ("
            "SELECT username FROM specus_management_user WHERE tenant_id = ? AND login_name_normalized = ?)",
            -1,
            &stmt,
            NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, key, -1, SQLITE_TRANSIENT);
            rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        } else {
            rc = -1;
        }
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
    if (rc == 0) {
        rc = sqlite3_prepare_v2(db,
            "DELETE FROM specus_management_user WHERE tenant_id = ? AND login_name_normalized = ?",
            -1,
            &stmt,
            NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, key, -1, SQLITE_TRANSIENT);
            rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
        } else {
            rc = -1;
        }
        sqlite3_finalize(stmt);
    }
    return rc;
}

int st_storage_delete_management_user(const char *path,
                                      const char *tenant_id,
                                      const char *username,
                                      const char *actor)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) {
        sqlite3_close(db);
        return -1;
    }
    int rc = delete_management_user_on_db(db, tenant_id, username, actor, NULL);
    if (rc == 0) {
        rc = exec_sql(db, "COMMIT");
    } else {
        (void)exec_sql(db, "ROLLBACK");
    }
    sqlite3_close(db);
    return rc == ST_STORAGE_ACCOUNT_STILL_OWNS ? rc : rc == 0 ? 0 : -1;
}

/* 0 with *user filled when a user is bound to identity_key, 1 when none is, -1 on a read failure. */
static int oidc_user_by_identity_key(sqlite3 *db, const char *identity_key, st_storage_management_user *user)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT " MANAGEMENT_USER_COLUMNS " FROM specus_management_user WHERE oidc_identity_key = ?",
            -1,
            &stmt,
            NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, identity_key, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    int result = rc == SQLITE_ROW ? (scan_management_user(stmt, user) == 0 ? 0 : -1)
        : rc == SQLITE_DONE ? 1 : -1;
    sqlite3_finalize(stmt);
    return result;
}

/*
 * Like oidc_user_by_identity_key, by the login name of one tenant. *bound is set when any OIDC
 * column already has text, and bound_key receives the stored identity key.
 */
static int oidc_user_by_login(sqlite3 *db,
                              const char *tenant_id,
                              const char *username,
                              st_storage_management_user *user,
                              int *bound,
                              char *bound_key,
                              size_t bound_key_len)
{
    *bound = 0;
    char key[256];
    if (management_login_name_key(username, key, sizeof(key)) != 0) {
        return 1;
    }
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT " MANAGEMENT_USER_COLUMNS ", "
            "COALESCE(oidc_issuer, ''), COALESCE(oidc_subject, ''), COALESCE(oidc_identity_key, '') "
            "FROM specus_management_user WHERE tenant_id = ? AND login_name_normalized = ?",
            -1,
            &stmt,
            NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, key, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    int result = rc == SQLITE_DONE ? 1 : -1;
    if (rc == SQLITE_ROW && scan_management_user(stmt, user) == 0
        && copy_text_column(stmt, 10, bound_key, bound_key_len) == 0) {
        const unsigned char *issuer = sqlite3_column_text(stmt, 8);
        const unsigned char *subject = sqlite3_column_text(stmt, 9);
        *bound = (issuer != NULL && *issuer != '\0')
            || (subject != NULL && *subject != '\0')
            || *bound_key != '\0';
        result = 0;
    }
    sqlite3_finalize(stmt);
    return result;
}

int st_storage_resolve_oidc_user(const char *path,
                                 const char *issuer,
                                 const char *subject,
                                 const char *identity_key,
                                 const char *username,
                                 const char *tenant_id,
                                 const char *password_hash,
                                 st_storage_management_user *out_user)
{
    if (path == NULL || issuer == NULL || subject == NULL || identity_key == NULL
        || *identity_key == '\0' || username == NULL || *username == '\0') {
        return -1;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    /* IMMEDIATE takes the write lock before the first read, so two first logins racing for one
     * account are serialized; the loser then sees the winner's binding, as Java's conditional
     * update followed by a re-read has it. */
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) {
        sqlite3_close(db);
        return -1;
    }
    st_storage_management_user user;
    memset(&user, 0, sizeof(user));
    int result = -1;
    int found = oidc_user_by_identity_key(db, identity_key, &user);
    if (found == 0) {
        result = user.enabled ? 0 : 1;
    } else if (found == 1) {
        int bound = 0;
        char bound_key[80];
        /* Only this tenant's login name is linked; a same-named user of another tenant takes no part
         * and does not stop a new account here. */
        found = oidc_user_by_login(db, tenant_id, username, &user, &bound, bound_key, sizeof(bound_key));
        if (found == 0) {
            if (!user.enabled) {
                result = 1;
            } else if (bound) {
                result = strcmp(bound_key, identity_key) == 0 ? 0 : 1;
            } else {
                sqlite3_stmt *stmt = NULL;
                int rc = sqlite3_prepare_v2(db,
                    "UPDATE specus_management_user SET oidc_issuer = ?, oidc_subject = ?, "
                    "oidc_identity_key = ?, updated_at = CURRENT_TIMESTAMP "
                    "WHERE username = ? AND enabled = 1 "
                    "AND COALESCE(oidc_issuer, '') = '' AND COALESCE(oidc_subject, '') = '' "
                    "AND COALESCE(oidc_identity_key, '') = ''",
                    -1,
                    &stmt,
                    NULL);
                if (rc == SQLITE_OK) {
                    sqlite3_bind_text(stmt, 1, issuer, -1, SQLITE_TRANSIENT);
                    sqlite3_bind_text(stmt, 2, subject, -1, SQLITE_TRANSIENT);
                    sqlite3_bind_text(stmt, 3, identity_key, -1, SQLITE_TRANSIENT);
                    sqlite3_bind_text(stmt, 4, user.account_key, -1, SQLITE_TRANSIENT);
                    rc = sqlite3_step(stmt);
                }
                sqlite3_finalize(stmt);
                if (rc == SQLITE_DONE) {
                    /* Accept only the exact identity that is now stored, whoever wrote it. */
                    found = oidc_user_by_identity_key(db, identity_key, &user);
                    result = found == 0 ? (user.enabled ? 0 : 1) : found == 1 ? 1 : -1;
                }
            }
        } else if (found == 1 && password_hash == NULL) {
            result = 2;
        } else if (found == 1) {
            char account_key[37];
            if (insert_management_user_on_db(db, username, tenant_id, password_hash, "USER", 1, NULL,
                                             issuer, subject, identity_key, account_key) == 0) {
                result = oidc_user_by_identity_key(db, identity_key, &user) == 0 ? 0 : -1;
            }
        }
    }
    if (result >= 0) {
        if (exec_sql(db, "COMMIT") != 0) {
            result = -1;
        }
    }
    if (result < 0) {
        (void)exec_sql(db, "ROLLBACK");
    }
    sqlite3_close(db);
    if (result == 0 && out_user != NULL) {
        *out_user = user;
    }
    return result;
}

int st_storage_find_oidc_user(const char *path, const char *identity_key, st_storage_management_user *user)
{
    if (path == NULL || identity_key == NULL || *identity_key == '\0') {
        return -1;
    }
    /* Read-only, like st_storage_find_management_user: this runs on every OIDC bearer request. */
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 5000);
    st_storage_management_user found_user;
    memset(&found_user, 0, sizeof(found_user));
    int found = oidc_user_by_identity_key(db, identity_key, &found_user);
    sqlite3_close(db);
    if (found == 0 && !found_user.enabled) {
        return 1;
    }
    if (found == 0 && user != NULL) {
        *user = found_user;
    }
    return found;
}

static int scan_registration_challenge(sqlite3_stmt *stmt,
                                       st_storage_registration_challenge *challenge)
{
    memset(challenge, 0, sizeof(*challenge));
    return copy_text_column(stmt, 0, challenge->registration_id, sizeof(challenge->registration_id))
        || copy_text_column(stmt, 1, challenge->username, sizeof(challenge->username))
        || copy_text_column(stmt, 2, challenge->email, sizeof(challenge->email))
        || copy_text_column(stmt, 3, challenge->password_hash, sizeof(challenge->password_hash))
        || copy_text_column(stmt, 4, challenge->code_hash, sizeof(challenge->code_hash))
        || ((challenge->attempts_remaining = sqlite3_column_int(stmt, 5)), 0)
        || copy_text_column(stmt, 6, challenge->expires_at, sizeof(challenge->expires_at))
        || copy_text_column(stmt, 7, challenge->resend_available_at, sizeof(challenge->resend_available_at))
        || copy_text_column(stmt, 8, challenge->created_at, sizeof(challenge->created_at))
        || copy_text_column(stmt, 9, challenge->updated_at, sizeof(challenge->updated_at));
}

int st_storage_management_email_exists(const char *path, const char *email)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT 1 FROM specus_management_user_email WHERE email = ? COLLATE NOCASE LIMIT 1",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, email, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt);
    }
    int result = rc == SQLITE_ROW ? 1 : (rc == SQLITE_DONE ? 0 : -1);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return result;
}

static int get_registration_challenge_with_sql(const char *path,
                                               const char *sql,
                                               const char *first,
                                               const char *second,
                                               st_storage_registration_challenge *challenge)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, first, -1, SQLITE_TRANSIENT);
        if (second != NULL) sqlite3_bind_text(stmt, 2, second, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt);
    }
    int result = rc == SQLITE_ROW && scan_registration_challenge(stmt, challenge) == 0 ? 0 : -1;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return result;
}

int st_storage_get_registration_challenge(const char *path,
                                          const char *registration_id,
                                          st_storage_registration_challenge *challenge)
{
    return get_registration_challenge_with_sql(path,
        "SELECT registration_id,username,email,password_hash,code_hash,attempts_remaining,"
        "expires_at,resend_available_at,created_at,updated_at "
        "FROM specus_management_registration_challenge WHERE registration_id = ?",
        registration_id, NULL, challenge);
}

int st_storage_find_registration_challenge(const char *path,
                                           const char *username,
                                           const char *email,
                                           st_storage_registration_challenge *challenge)
{
    return get_registration_challenge_with_sql(path,
        "SELECT registration_id,username,email,password_hash,code_hash,attempts_remaining,"
        "expires_at,resend_available_at,created_at,updated_at "
        "FROM specus_management_registration_challenge "
        "WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE LIMIT 1",
        username, email, challenge);
}

int st_storage_create_registration_challenge(const char *path,
                                             const st_storage_registration_challenge *challenge)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO specus_management_registration_challenge("
        "registration_id,username,email,password_hash,code_hash,attempts_remaining,"
        "expires_at,resend_available_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, challenge->registration_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, challenge->username, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, challenge->email, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, challenge->password_hash, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, challenge->code_hash, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 6, challenge->attempts_remaining);
        sqlite3_bind_text(stmt, 7, challenge->expires_at, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 8, challenge->resend_available_at, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 9, challenge->created_at, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 10, challenge->updated_at, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else rc = -1;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc;
}

int st_storage_update_registration_attempts(const char *path,
                                            const char *registration_id,
                                            int attempts_remaining,
                                            const char *updated_at)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE specus_management_registration_challenge SET attempts_remaining=?,updated_at=? "
        "WHERE registration_id=?", -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int(stmt, 1, attempts_remaining);
        sqlite3_bind_text(stmt, 2, updated_at, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, registration_id, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    } else rc = -1;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc;
}

int st_storage_delete_registration_challenge(const char *path, const char *registration_id)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "DELETE FROM specus_management_registration_challenge WHERE registration_id=?",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, registration_id, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else rc = -1;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc;
}

int st_storage_delete_expired_registration_challenges(const char *path, const char *expires_before)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "DELETE FROM specus_management_registration_challenge WHERE expires_at < ?",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, expires_before, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else rc = -1;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc;
}

int st_storage_consume_client_auth_nonce(const char *path,
                                         const char *nonce_id,
                                         const char *api_key_hash,
                                         long long now_ms,
                                         long long ttl_ms)
{
    if (path == NULL || nonce_id == NULL || api_key_hash == NULL || now_ms < 0 || ttl_ms <= 0
        || now_ms > LLONG_MAX - ttl_ms) {
        return -1;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) {
        sqlite3_close(db);
        return -1;
    }
    /*
     * Java ClientAuthNonceService: drop what expired, then insert-if-absent decides. expires_at is
     * Java's text form, "2026-10-07T01:02:03.004Z" here: fixed width, so text order is time order.
     */
    sqlite3_stmt *stmt = NULL;
    int result = -1;
    int rc = sqlite3_prepare_v2(db,
        "DELETE FROM specus_client_auth_nonce "
        "WHERE expires_at < strftime('%Y-%m-%dT%H:%M:%S', ?1 / 1000, 'unixepoch') || printf('.%03dZ', ?1 % 1000)",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, now_ms);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? SQLITE_OK : SQLITE_ERROR;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc == SQLITE_OK
        && sqlite3_prepare_v2(db,
               "INSERT OR IGNORE INTO specus_client_auth_nonce(id, api_key_hash, expires_at) "
               "VALUES(?1, ?2, strftime('%Y-%m-%dT%H:%M:%S', ?3 / 1000, 'unixepoch') || printf('.%03dZ', ?3 % 1000))",
               -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, nonce_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, api_key_hash, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 3, now_ms + ttl_ms);
        if (sqlite3_step(stmt) == SQLITE_DONE) {
            result = sqlite3_changes(db) == 1 ? 0 : 1;
        }
    }
    sqlite3_finalize(stmt);
    if (result >= 0 && exec_sql(db, "COMMIT") != 0) result = -1;
    if (result < 0) (void)exec_sql(db, "ROLLBACK");
    sqlite3_close(db);
    return result;
}

int st_storage_complete_registration(const char *path,
                                     const st_storage_registration_challenge *challenge,
                                     const char *tenant_id,
                                     st_storage_management_user *out_user)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0 || exec_sql(db, "BEGIN IMMEDIATE") != 0) {
        if (db != NULL) sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    /* A new account of tenant_id with a random key, unless the tenant already has the login name;
     * the verified email points at the account key, as Java's RegistrationService stores it. */
    char account_key[37];
    int rc = insert_management_user_on_db(db, challenge->username, tenant_id, challenge->password_hash, "USER", 1,
                                          challenge->updated_at, NULL, NULL, NULL, account_key);
    if (rc == 0) rc = sqlite3_prepare_v2(db,
        "INSERT INTO specus_management_user_email(username,email,verified_at,created_at,updated_at) "
        "VALUES(?,?,?,?,?)", -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, account_key, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, challenge->email, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, challenge->updated_at, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, challenge->updated_at, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, challenge->updated_at, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else if (rc != 0) rc = -1;
    sqlite3_finalize(stmt);
    if (rc == 0) rc = sqlite3_prepare_v2(db,
        "DELETE FROM specus_management_registration_challenge "
        "WHERE registration_id=? AND code_hash=?", -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, challenge->registration_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, challenge->code_hash, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    } else if (rc != 0) rc = -1;
    sqlite3_finalize(stmt);
    if (rc == 0) rc = exec_sql(db, "COMMIT"); else (void)exec_sql(db, "ROLLBACK");
    sqlite3_close(db);
    if (rc != 0) return -1;
    return out_user == NULL ? 0
        : st_storage_get_management_user_in_tenant(path, tenant_id, challenge->username, out_user);
}

int st_storage_get_client_credential_by_api_key(const char *path,
                                                const char *api_key,
                                                st_storage_client_credential *credential)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT id, tenant_id, owner_username, api_key, secret_hash, enabled, "
        "max_online_instances, created_at, updated_at "
        "FROM specus_client_credential WHERE api_key = ?",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, api_key, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    int ok = rc == SQLITE_ROW && scan_client_credential(stmt, credential) == 0;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return ok ? 0 : -1;
}

/* 0 found, 1 absent, -1 store/shape failure. Also used inside the identity write transaction. */
static int load_client_credential(sqlite3 *db, long long id, st_storage_client_credential *credential)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT id, tenant_id, owner_username, api_key, secret_hash, enabled, "
        "max_online_instances, created_at, updated_at "
        "FROM specus_client_credential WHERE id = ?",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, id);
    rc = sqlite3_step(stmt);
    int result = rc == SQLITE_DONE ? 1
        : rc == SQLITE_ROW && scan_client_credential(stmt, credential) == 0 ? 0 : -1;
    sqlite3_finalize(stmt);
    return result;
}

int st_storage_get_client_credential(const char *path,
                                     long long id,
                                     st_storage_client_credential *credential)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    int result = load_client_credential(db, id, credential);
    sqlite3_close(db);
    return result == 0 ? 0 : -1;
}

int st_storage_list_client_credentials(const char *path,
                                       const char *tenant_id,
                                       st_storage_client_credential *credentials,
                                       size_t max_credentials,
                                       size_t *credential_count)
{
    *credential_count = 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT id, tenant_id, owner_username, api_key, secret_hash, enabled, "
        "max_online_instances, created_at, updated_at "
        "FROM specus_client_credential WHERE tenant_id = ? ORDER BY id DESC",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, tenant_id == NULL || *tenant_id == '\0' ? "default" : tenant_id, -1, SQLITE_TRANSIENT);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (*credential_count >= max_credentials) {
            break;
        }
        if (scan_client_credential(stmt, &credentials[*credential_count]) != 0) {
            sqlite3_finalize(stmt);
            sqlite3_close(db);
            return -1;
        }
        ++(*credential_count);
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE || *credential_count == max_credentials ? 0 : -1;
}

int st_storage_upsert_client_credential(const char *path,
                                        long long id,
                                        const char *tenant_id,
                                        const char *owner_username,
                                        const char *api_key,
                                        const char *secret_hash,
                                        int enabled,
                                        int max_online_instances,
                                        st_storage_client_credential *out_credential)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    if (tenant_id == NULL || *tenant_id == '\0') {
        tenant_id = "default";
    }
    if (owner_username == NULL) {
        owner_username = "";
    }
    if (max_online_instances <= 0) {
        max_online_instances = 2;
    }
    sqlite3_stmt *stmt = NULL;
    const char *sql_insert =
        "INSERT INTO specus_client_credential(tenant_id, owner_username, api_key, secret_hash, enabled, max_online_instances, created_at, updated_at) "
        "VALUES(?,?,?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP) "
        "ON CONFLICT(api_key) DO UPDATE SET "
        "tenant_id = excluded.tenant_id,"
        "owner_username = excluded.owner_username,"
        "secret_hash = excluded.secret_hash,"
        "enabled = excluded.enabled,"
        "max_online_instances = excluded.max_online_instances,"
        "updated_at = CURRENT_TIMESTAMP";
    const char *sql_update =
        "UPDATE specus_client_credential SET tenant_id = ?, owner_username = ?, api_key = ?, secret_hash = ?, "
        "enabled = ?, max_online_instances = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?";
    int rc = sqlite3_prepare_v2(db, id > 0 ? sql_update : sql_insert, -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, tenant_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, owner_username, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, api_key, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, secret_hash, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 5, enabled ? 1 : 0);
        sqlite3_bind_int(stmt, 6, max_online_instances);
        if (id > 0) {
            sqlite3_bind_int64(stmt, 7, id);
        }
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        if (id > 0 && sqlite3_changes(db) != 1) {
            rc = -1;
        }
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    if (rc != 0) {
        return -1;
    }
    return out_credential == NULL ? 0 : st_storage_get_client_credential_by_api_key(path, api_key, out_credential);
}

/* Plain insert shared by bootstrap callers and the current-actor transaction below. */
static int insert_client_credential_on_db(sqlite3 *db,
                                        const char *tenant_id,
                                        const char *owner_username,
                                        const char *api_key,
                                        const char *secret_hash,
                                        int enabled,
                                        int max_online_instances,
                                        long long *inserted_id)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO specus_client_credential(tenant_id, owner_username, api_key, secret_hash, enabled, "
        "max_online_instances, created_at, updated_at) VALUES(?,?,?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, owner_username == NULL ? "" : owner_username, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, api_key, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, secret_hash, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 5, enabled ? 1 : 0);
        sqlite3_bind_int(stmt, 6, max_online_instances);
        int step = sqlite3_step(stmt);
        rc = step == SQLITE_DONE ? 0
            : (sqlite3_extended_errcode(db) == SQLITE_CONSTRAINT_UNIQUE ? 1 : -1);
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    if (rc == 0 && inserted_id != NULL) *inserted_id = sqlite3_last_insert_rowid(db);
    return rc;
}

int st_storage_insert_client_credential(const char *path,
                                        const char *tenant_id,
                                        const char *owner_username,
                                        const char *api_key,
                                        const char *secret_hash,
                                        int enabled,
                                        int max_online_instances,
                                        st_storage_client_credential *out_credential)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    int rc = insert_client_credential_on_db(db, tenant_id, owner_username, api_key,
                                          secret_hash, enabled, max_online_instances, NULL);
    sqlite3_close(db);
    if (rc != 0) {
        return rc;
    }
    return out_credential == NULL || st_storage_get_client_credential_by_api_key(path, api_key, out_credential) == 0
        ? 0 : -1;
}

int st_storage_delete_client_credential(const char *path, long long id)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "DELETE FROM specus_client_credential WHERE id = ?",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, id);
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

static int management_actor_is_admin(const char *role)
{
    while (*role != '\0' && isspace((unsigned char)*role)) ++role;
    size_t length = strlen(role);
    while (length > 0 && isspace((unsigned char)role[length - 1])) --length;
    return length == 5 && sqlite3_strnicmp(role, "ADMIN", 5) == 0;
}

static int load_management_actor(sqlite3 *db, const st_storage_management_actor *actor,
    const st_storage_share_builtin_admin *builtin, st_storage_management_user *current)
{
    memset(current, 0, sizeof(*current));
    if (actor == NULL || actor->username == NULL || actor->tenant_id == NULL
        || *actor->username == '\0' || *actor->tenant_id == '\0') return ST_STORAGE_MANAGEMENT_ACTOR_CHANGED;
    if (actor->account_key == NULL || *actor->account_key == '\0') {
        if (builtin == NULL || !builtin->accepted || builtin->username == NULL || builtin->tenant_id == NULL
            || sqlite3_stricmp(actor->username, builtin->username) != 0
            || strcmp(actor->tenant_id, builtin->tenant_id) != 0
            || strlen(builtin->username) >= sizeof(current->username)
            || strlen(builtin->tenant_id) >= sizeof(current->tenant_id)) return ST_STORAGE_MANAGEMENT_ACTOR_CHANGED;
        strcpy(current->username, builtin->username);
        strcpy(current->tenant_id, builtin->tenant_id);
        strcpy(current->role, "ADMIN");
        current->enabled = 1;
        return 0;
    }
    int found = management_user_lookup(db, 0, 0, NULL, actor->account_key, current);
    if (found < 0) return -1;
    if (found != 0 || !current->enabled || strcmp(current->tenant_id, actor->tenant_id) != 0
        || strcmp(current->username, actor->username) != 0) return ST_STORAGE_MANAGEMENT_ACTOR_CHANGED;
    return 0;
}

static int load_visible_client(sqlite3 *db, long long id,
    const st_storage_management_actor *actor, const st_storage_share_builtin_admin *builtin,
    st_storage_management_user *current_actor, st_storage_client *client)
{
    int rc = load_management_actor(db, actor, builtin, current_actor);
    if (rc != 0) return rc;
    if (load_client(db, id, client) != 0 || strcmp(client->tenant_id, current_actor->tenant_id) != 0
        || (!management_actor_is_admin(current_actor->role) && strcmp(client->owner_username, current_actor->username) != 0))
        return ST_STORAGE_CLIENT_NOT_VISIBLE;
    return 0;
}

int st_storage_create_client_current_actor(const char *path,
    const st_storage_management_actor *actor, const st_storage_share_builtin_admin *builtin,
    const char *client_name, int enabled, int connection_rate_limit_per_minute,
    st_storage_client *out_client)
{
    if (out_client != NULL) memset(out_client, 0, sizeof(*out_client));
    if (client_name == NULL || *client_name == '\0'
        || strlen(client_name) >= sizeof(((st_storage_client *)0)->client_name)) return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    int result = -1, transaction = 0;
    int rate = connection_rate_limit_per_minute <= 0 ? 30 : connection_rate_limit_per_minute;
    st_storage_management_user current_actor;
    st_storage_client staged = {0};
    sqlite3_stmt *stmt = NULL;
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) goto done;
    transaction = 1;
    result = load_management_actor(db, actor, builtin, &current_actor);
    if (result != 0) goto done;
    result = -1;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM client_account WHERE client_name = ?", -1, &stmt, NULL) != SQLITE_OK) goto done;
    sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
    int step = sqlite3_step(stmt);
    sqlite3_finalize(stmt); stmt = NULL;
    if (step == SQLITE_ROW) { result = ST_STORAGE_CLIENT_NAME_EXISTS; goto done; }
    if (step != SQLITE_DONE) goto done;
    /* Names are globally unique. Never reuse or overwrite another account's row. */
    if (sqlite3_prepare_v2(db,
        "INSERT INTO client_account(tenant_id, client_name, owner_username, enabled, connection_limit_per_minute) VALUES(?,?,?,?,?)",
        -1, &stmt, NULL) != SQLITE_OK) goto done;
    sqlite3_bind_text(stmt, 1, current_actor.tenant_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, client_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, current_actor.username, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 4, enabled != 0);
    sqlite3_bind_int(stmt, 5, rate);
    step = sqlite3_step(stmt);
    sqlite3_finalize(stmt); stmt = NULL;
    if (step != SQLITE_DONE) goto done;
    long long id = sqlite3_last_insert_rowid(db);
    /* Validate even without an output pointer: a malformed trigger result must roll back. */
    if (id <= 0 || load_client(db, id, &staged) != 0 || staged.id != id
        || strcmp(staged.tenant_id, current_actor.tenant_id) != 0
        || strcmp(staged.owner_username, current_actor.username) != 0
        || strcmp(staged.client_name, client_name) != 0 || staged.enabled != (enabled != 0)
        || staged.connection_rate_limit_per_minute != rate
        || staged.created_at[0] == '\0' || staged.updated_at[0] == '\0') goto done;
    result = 0;
done:
    sqlite3_finalize(stmt);
    if (transaction && result == 0) {
        if (exec_sql(db, "COMMIT") == 0) transaction = 0;
        else result = -1;
    }
    if (transaction) (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    sqlite3_close(db);
    if (result == 0 && out_client != NULL) *out_client = staged;
    return result;
}

int st_storage_create_client_credential_current_actor(const char *path,
    const st_storage_management_actor *actor, const st_storage_share_builtin_admin *builtin,
    const char *api_key, const char *secret_hash, int enabled, int max_online_instances,
    st_storage_client_credential *out_credential)
{
    if (out_credential != NULL) memset(out_credential, 0, sizeof(*out_credential));
    if (api_key == NULL || *api_key == '\0' || strlen(api_key) >= sizeof(((st_storage_client_credential *)0)->api_key)
        || secret_hash == NULL || strlen(secret_hash) != ST_SHA256_HEX_LEN
        || max_online_instances < 1 || max_online_instances > 10000) return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    int result = -1, transaction = 0;
    st_storage_management_user current_actor;
    st_storage_client_credential staged = {0};
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) goto done;
    transaction = 1;
    result = load_management_actor(db, actor, builtin, &current_actor);
    if (result != 0) goto done;
    long long inserted_id = 0;
    result = insert_client_credential_on_db(db, current_actor.tenant_id, current_actor.username,
                                          api_key, secret_hash, enabled, max_online_instances, &inserted_id);
    if (result == 1) { result = ST_STORAGE_CREDENTIAL_KEY_EXISTS; goto done; }
    if (result != 0) goto done;
    result = -1;
    /* Validate on the same connection before COMMIT, even when no output was requested.
     * A malformed row/trigger failure must not commit an orphan or report a partial success. */
    if (load_client_credential(db, inserted_id, &staged) != 0
        || staged.id <= 0 || strcmp(staged.tenant_id, current_actor.tenant_id) != 0
        || strcmp(staged.owner_username, current_actor.username) != 0
        || strcmp(staged.api_key, api_key) != 0 || strcmp(staged.secret_hash, secret_hash) != 0
        || staged.enabled != (enabled != 0) || staged.max_online_instances != max_online_instances
        || staged.created_at[0] == '\0' || staged.updated_at[0] == '\0') goto done;
    result = 0;
done:
    if (transaction && result == 0) {
        if (exec_sql(db, "COMMIT") == 0) transaction = 0;
        else result = -1;
    }
    if (transaction) (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    sqlite3_close(db);
    if (result == 0 && out_credential != NULL) *out_credential = staged;
    return result;
}

static int mutate_client_credential_visible(const char *path, long long id,
    const st_storage_management_actor *actor, const st_storage_share_builtin_admin *builtin,
    const st_storage_credential_patch *patch, int deleting, st_storage_client_credential *out_credential)
{
    if (out_credential != NULL) memset(out_credential, 0, sizeof(*out_credential));
    if (id <= 0 || (!deleting && (patch == NULL
        || (patch->api_key != NULL && (*patch->api_key == '\0' || strlen(patch->api_key) >= sizeof(((st_storage_client_credential *)0)->api_key)))
        || (patch->secret_hash != NULL && strlen(patch->secret_hash) != ST_SHA256_HEX_LEN)
        || (patch->max_online_provided && (patch->max_online_instances < 1 || patch->max_online_instances > 10000))))) return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    int result = -1, transaction = 0;
    st_storage_management_user current_actor;
    st_storage_client_credential current = {0}, staged = {0};
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) goto done;
    transaction = 1;
    result = load_management_actor(db, actor, builtin, &current_actor);
    if (result != 0) goto done;
    result = -1;
    int found = load_client_credential(db, id, &current);
    if (found < 0) goto done;
    if (found > 0 || strcmp(current.tenant_id, current_actor.tenant_id) != 0
        || (!management_actor_is_admin(current_actor.role) && strcmp(current.owner_username, current_actor.username) != 0)) {
        result = ST_STORAGE_CREDENTIAL_NOT_VISIBLE;
        goto done;
    }
    sqlite3_stmt *stmt = NULL;
    if (!deleting && patch->api_key != NULL && strcmp(patch->api_key, current.api_key) != 0) {
        if (sqlite3_prepare_v2(db, "SELECT 1 FROM specus_client_credential WHERE api_key = ? AND id <> ?", -1, &stmt, NULL) != SQLITE_OK) goto done;
        sqlite3_bind_text(stmt, 1, patch->api_key, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, id);
        int step = sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        stmt = NULL;
        if (step == SQLITE_ROW) { result = ST_STORAGE_CREDENTIAL_KEY_EXISTS; goto done; }
        if (step != SQLITE_DONE) goto done;
    }
    const char *sql = deleting ? "DELETE FROM specus_client_credential WHERE id = ?"
        : "UPDATE specus_client_credential SET api_key=COALESCE(?,api_key),secret_hash=COALESCE(?,secret_hash),"
          "enabled=CASE WHEN ? THEN ? ELSE enabled END,"
          "max_online_instances=CASE WHEN ? THEN ? ELSE max_online_instances END,updated_at=CURRENT_TIMESTAMP WHERE id=?";
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) goto done;
    if (deleting) sqlite3_bind_int64(stmt, 1, id);
    else {
        if (patch->api_key != NULL) sqlite3_bind_text(stmt, 1, patch->api_key, -1, SQLITE_TRANSIENT);
        else sqlite3_bind_null(stmt, 1);
        if (patch->secret_hash != NULL) sqlite3_bind_text(stmt, 2, patch->secret_hash, -1, SQLITE_TRANSIENT);
        else sqlite3_bind_null(stmt, 2);
        sqlite3_bind_int(stmt, 3, patch->enabled_provided != 0);
        sqlite3_bind_int(stmt, 4, patch->enabled != 0);
        sqlite3_bind_int(stmt, 5, patch->max_online_provided != 0);
        sqlite3_bind_int(stmt, 6, patch->max_online_instances);
        sqlite3_bind_int64(stmt, 7, id);
    }
    int written = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1;
    sqlite3_finalize(stmt);
    if (!written) goto done;
    found = load_client_credential(db, id, &staged);
    if (deleting) {
        if (found != 1) goto done;
    } else if (found != 0 || strcmp(staged.tenant_id, current.tenant_id) != 0
        || strcmp(staged.owner_username, current.owner_username) != 0
        || strcmp(staged.created_at, current.created_at) != 0
        || strcmp(staged.api_key, patch->api_key == NULL ? current.api_key : patch->api_key) != 0
        || strcmp(staged.secret_hash, patch->secret_hash == NULL ? current.secret_hash : patch->secret_hash) != 0
        || staged.enabled != (patch->enabled_provided ? patch->enabled != 0 : current.enabled)
        || staged.max_online_instances != (patch->max_online_provided ? patch->max_online_instances : current.max_online_instances)) goto done;
    result = 0;
done:
    if (transaction && result == 0) {
        if (exec_sql(db, "COMMIT") == 0) transaction = 0;
        else result = -1;
    }
    if (transaction) (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    sqlite3_close(db);
    if (result == 0 && out_credential != NULL) *out_credential = staged;
    return result;
}

int st_storage_patch_client_credential_visible(const char *path, long long id,
    const st_storage_management_actor *actor, const st_storage_share_builtin_admin *builtin,
    const st_storage_credential_patch *patch, st_storage_client_credential *out_credential)
{
    return mutate_client_credential_visible(path, id, actor, builtin, patch, 0, out_credential);
}

int st_storage_delete_client_credential_visible(const char *path, long long id,
    const st_storage_management_actor *actor, const st_storage_share_builtin_admin *builtin)
{
    return mutate_client_credential_visible(path, id, actor, builtin, NULL, 1, NULL);
}

int st_storage_list_client_download_links(const char *path,
                                          int enabled_only,
                                          st_storage_client_download_link *links,
                                          size_t max_links,
                                          size_t *link_count)
{
    *link_count = 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    const char *sql_admin =
        "SELECT id, implementation, platform, arch, display_name, download_url, description, "
        "display_order, enabled, version, sha256, file_size, is_latest, changelog_url, "
        "min_supported_version, hosted, package_path, package_file_name, created_at, updated_at "
        "FROM client_download_link ORDER BY display_order ASC, id ASC";
    const char *sql_public =
        "SELECT id, implementation, platform, arch, display_name, download_url, description, "
        "display_order, enabled, version, sha256, file_size, is_latest, changelog_url, "
        "min_supported_version, hosted, package_path, package_file_name, created_at, updated_at "
        "FROM client_download_link WHERE enabled = 1 ORDER BY implementation ASC, display_order ASC, id ASC";
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, enabled_only ? sql_public : sql_admin, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (*link_count >= max_links) {
            break;
        }
        if (scan_client_download_link(stmt, &links[*link_count]) != 0) {
            sqlite3_finalize(stmt);
            sqlite3_close(db);
            return -1;
        }
        ++(*link_count);
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE || *link_count == max_links ? 0 : -1;
}

int st_storage_get_client_download_link(const char *path,
                                        long long id,
                                        st_storage_client_download_link *link)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT id, implementation, platform, arch, display_name, download_url, description, "
        "display_order, enabled, version, sha256, file_size, is_latest, changelog_url, "
        "min_supported_version, hosted, package_path, package_file_name, created_at, updated_at "
        "FROM client_download_link WHERE id = ?",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, id);
    rc = sqlite3_step(stmt);
    int ok = rc == SQLITE_ROW && scan_client_download_link(stmt, link) == 0;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return ok ? 0 : -1;
}

int st_storage_upsert_client_download_link(const char *path,
                                           long long id,
                                           const char *implementation,
                                           const char *platform,
                                           const char *arch,
                                           const char *display_name,
                                           const char *download_url,
                                           const char *description,
                                           int display_order,
                                           int enabled,
                                           st_storage_client_download_link *out_link)
{
    st_storage_client_download_link existing;
    memset(&existing, 0, sizeof(existing));
    if (id > 0) (void)st_storage_get_client_download_link(path, id, &existing);
    return st_storage_upsert_client_download_link_extended(path, id, implementation, platform, arch,
        display_name, download_url, description, display_order, enabled, existing.version,
        existing.sha256, existing.file_size, existing.is_latest, existing.changelog_url,
        existing.min_supported_version, existing.hosted, existing.package_path,
        existing.package_file_name, out_link);
}

int st_storage_upsert_client_download_link_extended(const char *path,
                                                    long long id,
                                                    const char *implementation,
                                                    const char *platform,
                                                    const char *arch,
                                                    const char *display_name,
                                                    const char *download_url,
                                                    const char *description,
                                                    int display_order,
                                                    int enabled,
                                                    const char *version,
                                                    const char *sha256,
                                                    long long file_size,
                                                    int is_latest,
                                                    const char *changelog_url,
                                                    const char *min_supported_version,
                                                    int hosted,
                                                    const char *package_path,
                                                    const char *package_file_name,
                                                    st_storage_client_download_link *out_link)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    const char *sql_insert =
        "INSERT INTO client_download_link(implementation, platform, arch, display_name, download_url, "
        "description, display_order, enabled, version, sha256, file_size, is_latest, changelog_url, "
        "min_supported_version, hosted, package_path, package_file_name, created_at, updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)";
    const char *sql_update =
        "UPDATE client_download_link SET implementation = ?, platform = ?, arch = ?, display_name = ?, "
        "download_url = ?, description = ?, display_order = ?, enabled = ?, version = ?, sha256 = ?, "
        "file_size = ?, is_latest = ?, changelog_url = ?, min_supported_version = ?, hosted = ?, "
        "package_path = ?, package_file_name = ?, updated_at = CURRENT_TIMESTAMP "
        "WHERE id = ?";
    int rc = sqlite3_prepare_v2(db, id > 0 ? sql_update : sql_insert, -1, &stmt, NULL);
    long long written_id = id;
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, implementation, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, platform, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, arch, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, display_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, download_url, -1, SQLITE_TRANSIENT);
        bind_nullable_text_limit(stmt, 6, description, 512);
        sqlite3_bind_int(stmt, 7, display_order);
        sqlite3_bind_int(stmt, 8, enabled ? 1 : 0);
        bind_nullable_text_limit(stmt, 9, version, 80);
        bind_nullable_text_limit(stmt, 10, sha256, 64);
        sqlite3_bind_int64(stmt, 11, file_size < 0 ? 0 : file_size);
        sqlite3_bind_int(stmt, 12, is_latest ? 1 : 0);
        bind_nullable_text_limit(stmt, 13, changelog_url, 1024);
        bind_nullable_text_limit(stmt, 14, min_supported_version, 80);
        sqlite3_bind_int(stmt, 15, hosted ? 1 : 0);
        bind_nullable_text_limit(stmt, 16, package_path, 1024);
        bind_nullable_text_limit(stmt, 17, package_file_name, 255);
        if (id > 0) {
            sqlite3_bind_int64(stmt, 18, id);
        }
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        if (id > 0 && sqlite3_changes(db) != 1) {
            rc = -1;
        }
        if (rc == 0 && id <= 0) {
            written_id = sqlite3_last_insert_rowid(db);
        }
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    if (rc == 0 && is_latest) {
        rc = sqlite3_prepare_v2(db,
            "UPDATE client_download_link SET is_latest = 0, updated_at = CURRENT_TIMESTAMP "
            "WHERE implementation = ? AND platform = ? AND arch = ? AND id <> ?",
            -1, &stmt, NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, implementation, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, platform, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 3, arch, -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(stmt, 4, written_id);
            rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        } else {
            rc = -1;
        }
        sqlite3_finalize(stmt);
    }
    if (rc == 0) rc = exec_sql(db, "COMMIT");
    else (void)exec_sql(db, "ROLLBACK");
    sqlite3_close(db);
    if (rc != 0) {
        return -1;
    }
    return out_link == NULL ? 0 : st_storage_get_client_download_link(path, written_id, out_link);
}

int st_storage_mark_client_download_latest(const char *path,
                                           long long id,
                                           st_storage_client_download_link *out_link)
{
    st_storage_client_download_link link;
    if (st_storage_get_client_download_link(path, id, &link) != 0) return -1;
    return st_storage_upsert_client_download_link_extended(path, id, link.implementation,
        link.platform, link.arch, link.display_name, link.download_url, link.description,
        link.display_order, link.enabled, link.version, link.sha256, link.file_size, 1,
        link.changelog_url, link.min_supported_version, link.hosted, link.package_path,
        link.package_file_name, out_link);
}

int st_storage_delete_client_download_link(const char *path, long long id)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "DELETE FROM client_download_link WHERE id = ?",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, id);
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

static int scan_user_diagram(sqlite3_stmt *stmt,
                             st_storage_user_diagram *diagram,
                             int include_snapshot)
{
    memset(diagram, 0, sizeof(*diagram));
    diagram->id = sqlite3_column_int64(stmt, 0);
    if (copy_text_column(stmt, 1, diagram->tenant_id, sizeof(diagram->tenant_id)) != 0
        || copy_text_column(stmt, 2, diagram->owner_username, sizeof(diagram->owner_username)) != 0
        || copy_text_column(stmt, 3, diagram->name, sizeof(diagram->name)) != 0
        || copy_text_column(stmt, include_snapshot ? 7 : 6, diagram->created_at,
                            sizeof(diagram->created_at)) != 0
        || copy_text_column(stmt, include_snapshot ? 8 : 7, diagram->updated_at,
                            sizeof(diagram->updated_at)) != 0) return -1;
    if (include_snapshot) {
        const void *blob = sqlite3_column_blob(stmt, 4);
        int bytes = sqlite3_column_bytes(stmt, 4);
        if (blob == NULL || bytes <= 0) return -1;
        diagram->snapshot_data = (uint8_t *)malloc((size_t)bytes);
        if (diagram->snapshot_data == NULL) return -1;
        memcpy(diagram->snapshot_data, blob, (size_t)bytes);
        diagram->snapshot_len = (size_t)bytes;
        diagram->size_bytes = sqlite3_column_int64(stmt, 5);
        diagram->revision = sqlite3_column_int64(stmt, 6);
    } else {
        diagram->size_bytes = sqlite3_column_int64(stmt, 4);
        diagram->revision = sqlite3_column_int64(stmt, 5);
    }
    return 0;
}

int st_storage_list_user_diagrams(const char *path,
                                  const char *tenant_id,
                                  const char *owner_username,
                                  st_storage_user_diagram *items,
                                  size_t capacity,
                                  size_t *out_count)
{
    if (items == NULL || out_count == NULL) return -1;
    *out_count = 0U;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT id,tenant_id,owner_username,name,size_bytes,revision,created_at,updated_at "
        "FROM user_diagram_document WHERE tenant_id=? AND owner_username=? "
        "ORDER BY updated_at DESC,id DESC", -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, owner_username, -1, SQLITE_TRANSIENT);
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW && *out_count < capacity) {
            if (scan_user_diagram(stmt, &items[*out_count], 0) != 0) {
                rc = SQLITE_ERROR;
                break;
            }
            ++(*out_count);
        }
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE || (*out_count == capacity && capacity > 0U) ? 0 : -1;
}

int st_storage_get_user_diagram(const char *path,
                                long long id,
                                const char *tenant_id,
                                const char *owner_username,
                                st_storage_user_diagram *out)
{
    sqlite3 *db = NULL;
    if (out == NULL || open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT id,tenant_id,owner_username,name,snapshot_data,size_bytes,revision,created_at,updated_at "
        "FROM user_diagram_document WHERE id=? AND tenant_id=? AND owner_username=?",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, id);
        sqlite3_bind_text(stmt, 2, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, owner_username, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt);
    }
    int ok = rc == SQLITE_ROW && scan_user_diagram(stmt, out, 1) == 0;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return ok ? 0 : -1;
}

int st_storage_create_user_diagram(const char *path,
                                   const char *tenant_id,
                                   const char *owner_username,
                                   const char *name,
                                   const uint8_t *snapshot,
                                   size_t snapshot_len,
                                   st_storage_user_diagram *out)
{
    if (snapshot == NULL || snapshot_len == 0U || snapshot_len > (size_t)INT_MAX) return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0 || exec_sql(db, "BEGIN IMMEDIATE") != 0) {
        if (db != NULL) sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT COUNT(*) FROM user_diagram_document WHERE tenant_id=? AND owner_username=?",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, owner_username, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt);
    }
    long long count = rc == SQLITE_ROW ? sqlite3_column_int64(stmt, 0) : 100;
    sqlite3_finalize(stmt);
    if (count >= 100) {
        (void)exec_sql(db, "ROLLBACK");
        sqlite3_close(db);
        return 1;
    }
    rc = sqlite3_prepare_v2(db,
        "INSERT INTO user_diagram_document(tenant_id,owner_username,name,snapshot_data,size_bytes,"
        "revision,created_at,updated_at) VALUES(?,?,?,?,?,0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)",
        -1, &stmt, NULL);
    long long id = 0;
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, owner_username, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_blob(stmt, 4, snapshot, (int)snapshot_len, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 5, (long long)snapshot_len);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        if (rc == 0) id = sqlite3_last_insert_rowid(db);
    } else rc = -1;
    sqlite3_finalize(stmt);
    if (rc == 0) rc = exec_sql(db, "COMMIT"); else (void)exec_sql(db, "ROLLBACK");
    sqlite3_close(db);
    if (rc != 0) return -1;
    return out == NULL ? 0 : st_storage_get_user_diagram(path, id, tenant_id, owner_username, out);
}

int st_storage_update_user_diagram(const char *path,
                                   long long id,
                                   const char *tenant_id,
                                   const char *owner_username,
                                   long long expected_revision,
                                   const char *name,
                                   const uint8_t *snapshot,
                                   size_t snapshot_len,
                                   st_storage_user_diagram *out)
{
    if (snapshot == NULL || snapshot_len == 0U || snapshot_len > (size_t)INT_MAX) return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE user_diagram_document SET name=?,snapshot_data=?,size_bytes=?,revision=revision+1,"
        "updated_at=CURRENT_TIMESTAMP WHERE id=? AND tenant_id=? AND owner_username=? AND revision=?",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_blob(stmt, 2, snapshot, (int)snapshot_len, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 3, (long long)snapshot_len);
        sqlite3_bind_int64(stmt, 4, id);
        sqlite3_bind_text(stmt, 5, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 6, owner_username, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 7, expected_revision);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        if (rc == 0 && sqlite3_changes(db) != 1) rc = 1;
    } else rc = -1;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    if (rc != 0) return rc;
    return out == NULL ? 0 : st_storage_get_user_diagram(path, id, tenant_id, owner_username, out);
}

int st_storage_delete_user_diagram(const char *path,
                                   long long id,
                                   const char *tenant_id,
                                   const char *owner_username)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "DELETE FROM user_diagram_document WHERE id=? AND tenant_id=? AND owner_username=?",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, id);
        sqlite3_bind_text(stmt, 2, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, owner_username, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    } else rc = -1;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc;
}

void st_storage_user_diagram_free(st_storage_user_diagram *diagram)
{
    if (diagram == NULL) return;
    free(diagram->snapshot_data);
    diagram->snapshot_data = NULL;
    diagram->snapshot_len = 0U;
}

static void slug_text(const char *value, const char *fallback, char *out, size_t out_len)
{
    if (out_len == 0) {
        return;
    }
    size_t w = 0;
    const char *source = value != NULL && *value != '\0' ? value : fallback;
    for (const unsigned char *p = (const unsigned char *)source; *p != '\0' && w + 1U < out_len && w < 50U; ++p) {
        int ch = tolower(*p);
        if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-') {
            out[w++] = (char)ch;
        } else if (w > 0 && out[w - 1U] != '-') {
            out[w++] = '-';
        }
    }
    while (w > 0 && out[w - 1U] == '-') {
        --w;
    }
    if (w == 0) {
        snprintf(out, out_len, "%s", fallback == NULL || *fallback == '\0' ? "client" : fallback);
        return;
    }
    out[w] = '\0';
}

static int client_name_exists(sqlite3 *db, const char *client_name)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, "SELECT 1 FROM client_account WHERE client_name = ?", -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_ROW ? 1 : (rc == SQLITE_DONE ? 0 : -1);
}

static int build_client_name(sqlite3 *db,
                             const st_storage_client_credential *credential,
                             const char *machine_fingerprint,
                             const char *os_user,
                             const char *hostname,
                             char *out,
                             size_t out_len)
{
    char host_slug[64];
    char user_slug[64];
    slug_text(hostname, "client", host_slug, sizeof(host_slug));
    slug_text(os_user, "user", user_slug, sizeof(user_slug));
    char seed[512];
    int written = snprintf(seed,
                           sizeof(seed),
                           "%lld\n%s\n%s",
                           credential->id,
                           machine_fingerprint == NULL ? "" : machine_fingerprint,
                           os_user == NULL ? "" : os_user);
    if (written < 0 || (size_t)written >= sizeof(seed)) {
        return -1;
    }
    uint8_t digest[ST_SHA256_LEN];
    char hex[ST_SHA256_HEX_LEN + 1];
    st_sha256((const uint8_t *)seed, strlen(seed), digest);
    st_hex_encode(digest, sizeof(digest), hex);
    char base[121];
    snprintf(base, sizeof(base), "%.50s-%.50s-%.8s", host_slug, user_slug, hex);
    for (unsigned int i = 1U; i < 1000U; ++i) {
        if (i == 1U) {
            snprintf(out, out_len, "%s", base);
        } else {
            snprintf(out, out_len, "%.112s-%u", base, i);
        }
        int exists = client_name_exists(db, out);
        if (exists == 0) {
            return 0;
        }
        if (exists < 0) {
            return -1;
        }
    }
    return -1;
}

static int load_identity_by_machine(sqlite3 *db,
                                    long long credential_id,
                                    const char *machine_fingerprint,
                                    const char *os_user,
                                    st_storage_client_identity *identity)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT id, tenant_id, credential_id, client_id, client_name, machine_fingerprint, os_user, "
        "hostname, first_seen_at, last_seen_at "
        "FROM specus_client_identity WHERE credential_id = ? AND machine_fingerprint = ? AND os_user = ?",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, credential_id);
    sqlite3_bind_text(stmt, 2, machine_fingerprint, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, os_user, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    int result = rc == SQLITE_DONE ? 1
        : rc == SQLITE_ROW && scan_client_identity(stmt, identity) == 0 ? 0 : -1;
    sqlite3_finalize(stmt);
    return result;
}

/* The caller's HMAC check ran before the write boundary. Preserve that exact key/tenant/hash
 * identity, but take ownership and current policy from the locked credential row. */
static int credential_snapshot_matches(const st_storage_client_credential *authenticated,
                                        const st_storage_client_credential *current)
{
    size_t a_len = strlen(authenticated->secret_hash), c_len = strlen(current->secret_hash);
    return authenticated->id == current->id
        && strcmp(normalize_tenant_id(authenticated->tenant_id), normalize_tenant_id(current->tenant_id)) == 0
        && strcmp(authenticated->api_key, current->api_key) == 0
        && a_len == c_len
        && st_constant_time_eq((const uint8_t *)authenticated->secret_hash,
                               (const uint8_t *)current->secret_hash, a_len);
}

static int identity_account_matches(sqlite3 *db, const st_storage_client_identity *identity,
                                    const st_storage_client_credential *credential)
{
    if (identity->id <= 0 || identity->client_id <= 0
        || strcmp(normalize_tenant_id(identity->tenant_id), normalize_tenant_id(credential->tenant_id)) != 0) return 0;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, "SELECT tenant_id FROM client_account WHERE rowid = ?", -1, &stmt, NULL);
    int matches = 0;
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, identity->client_id);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *tenant = (const char *)sqlite3_column_text(stmt, 0);
            matches = tenant != NULL && strcmp(normalize_tenant_id(tenant), normalize_tenant_id(credential->tenant_id)) == 0;
        }
    }
    sqlite3_finalize(stmt);
    return matches;
}

int st_storage_find_or_create_client_identity_current(const char *path,
                                              const st_storage_client_credential *credential,
                                              const char *machine_fingerprint,
                                              const char *os_user,
                                              const char *hostname,
                                              st_storage_client_identity *identity,
                                              st_storage_client_credential *effective_credential)
{
    if (identity == NULL) return -1;
    if (effective_credential != NULL && effective_credential == credential) return -1;
    memset(identity, 0, sizeof(*identity));
    if (effective_credential != NULL) memset(effective_credential, 0, sizeof(*effective_credential));
    if (credential == NULL || credential->id <= 0 || machine_fingerprint == NULL || os_user == NULL) return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    /* SQLite's database write lock coordinates independent connections and server processes,
     * not just this process. No old credential read can cross it and create an old-owner row. */
    int result = -1, transaction = 0;
    st_storage_client_credential current = {0};
    st_storage_client_identity staged = {0};
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) goto done;
    transaction = 1;
    int found = load_client_credential(db, credential->id, &current);
    if (found < 0) goto done;
    if (found > 0 || !credential_snapshot_matches(credential, &current)) {
        result = ST_STORAGE_IDENTITY_AUTH_CHANGED; goto done;
    }
    if (!current.enabled) { result = ST_STORAGE_IDENTITY_AUTH_DISABLED; goto done; }
    found = load_identity_by_machine(db, current.id, machine_fingerprint, os_user, &staged);
    if (found < 0) goto done;
    if (found == 0) {
        if (!identity_account_matches(db, &staged, &current)) goto done;
        sqlite3_stmt *update = NULL;
        int rc = sqlite3_prepare_v2(db,
            "UPDATE specus_client_identity SET hostname = ?, last_seen_at = CURRENT_TIMESTAMP WHERE id = ?",
            -1,
            &update,
            NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_text(update, 1, hostname == NULL ? "" : hostname, -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(update, 2, staged.id);
            rc = sqlite3_step(update) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
        } else {
            rc = -1;
        }
        sqlite3_finalize(update);
        if (rc != 0 || load_identity_by_machine(db, current.id, machine_fingerprint, os_user, &staged) != 0
            || !identity_account_matches(db, &staged, &current)) goto done;
        result = 0;
        goto done;
    }

    char client_name[121];
    if (build_client_name(db, &current, machine_fingerprint, os_user, hostname, client_name, sizeof(client_name)) != 0) goto done;
    sqlite3_stmt *client_stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO client_account(tenant_id, client_name, owner_username, enabled, connection_limit_per_minute, created_at, updated_at) "
        "VALUES(?,?,?,?,30,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)",
        -1,
        &client_stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(client_stmt, 1, normalize_tenant_id(current.tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(client_stmt, 2, client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(client_stmt, 3, current.owner_username, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(client_stmt, 4, 1);
        rc = sqlite3_step(client_stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(client_stmt);
    long long client_id = sqlite3_last_insert_rowid(db);
    if (rc != 0 || client_id <= 0) goto done;

    sqlite3_stmt *identity_stmt = NULL;
    rc = sqlite3_prepare_v2(db,
        "INSERT INTO specus_client_identity(tenant_id, credential_id, client_id, client_name, machine_fingerprint, os_user, hostname, first_seen_at, last_seen_at) "
        "VALUES(?,?,?,?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)",
        -1,
        &identity_stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(identity_stmt, 1, normalize_tenant_id(current.tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(identity_stmt, 2, current.id);
        sqlite3_bind_int64(identity_stmt, 3, client_id);
        sqlite3_bind_text(identity_stmt, 4, client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(identity_stmt, 5, machine_fingerprint, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(identity_stmt, 6, os_user, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(identity_stmt, 7, hostname == NULL ? "" : hostname, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(identity_stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(identity_stmt);
    if (rc == 0 && load_identity_by_machine(db, current.id, machine_fingerprint, os_user, &staged) == 0
        && identity_account_matches(db, &staged, &current)) result = 0;
done:
    if (transaction && result == 0) {
        if (exec_sql(db, "COMMIT") == 0) transaction = 0;
        else result = -1;
    }
    if (transaction) (void)exec_sql(db, "ROLLBACK");
    sqlite3_close(db);
    /* Nothing, including allocated ids, is published to callers before successful commit. */
    if (result == 0) {
        *identity = staged;
        if (effective_credential != NULL) *effective_credential = current;
    }
    return result;
}

int st_storage_find_or_create_client_identity(const char *path,
                                              const st_storage_client_credential *credential,
                                              const char *machine_fingerprint,
                                              const char *os_user,
                                              const char *hostname,
                                              st_storage_client_identity *identity)
{
    return st_storage_find_or_create_client_identity_current(path, credential, machine_fingerprint,
                                                            os_user, hostname, identity, NULL);
}

int st_storage_close_http_authenticated_sessions(const char *path,
                                                 long long credential_id,
                                                 const char *machine_fingerprint,
                                                 const char *os_user,
                                                 const char *disconnected_at)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE specus_client_session SET status = 'DISCONNECTED', disconnected_at = ? "
        "WHERE credential_id = ? AND machine_fingerprint = ? AND os_user = ? AND status = 'HTTP_AUTHENTICATED'",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, disconnected_at == NULL ? "" : disconnected_at, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, credential_id);
        sqlite3_bind_text(stmt, 3, machine_fingerprint, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, os_user, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

static int load_client_session_by_id(const char *path, long long id, st_storage_client_session *session)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT id, tenant_id, credential_id, identity_id, client_id, client_name, token_hash, status, "
        "machine_fingerprint, os_user, hostname, os_name, os_version, os_arch, client_version, java_version, "
        "local_addresses, message_send_capable, message_receive_capable, message_attachments_capable, "
        "message_media_preview_capable, message_max_attachment_bytes, peer_service_discovery_version, "
        "peer_service_applications, http_login_at, netty_connected_at, "
        "disconnected_at, expires_at, channel_id, remote_address, client_egress_version, "
        "client_egress_domain_targets, client_http_route_version, client_egress_ipv6_targets "
        "FROM specus_client_session WHERE id = ?",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, id);
    rc = sqlite3_step(stmt);
    int ok = rc == SQLITE_ROW && scan_client_session(stmt, session) == 0;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return ok ? 0 : -1;
}

int st_storage_create_client_session(const char *path,
                                     const st_storage_client_session *session,
                                     st_storage_client_session *out_session)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO specus_client_session(tenant_id, credential_id, identity_id, client_id, client_name, token_hash, status, "
        "machine_fingerprint, os_user, hostname, os_name, os_version, os_arch, client_version, java_version, local_addresses, "
        "message_send_capable, message_receive_capable, message_attachments_capable, message_media_preview_capable, "
        "message_max_attachment_bytes, peer_service_discovery_version, peer_service_applications, "
        "http_login_at, expires_at, client_egress_version, client_egress_domain_targets, client_http_route_version, client_egress_ipv6_targets) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, session->tenant_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, session->credential_id);
        sqlite3_bind_int64(stmt, 3, session->identity_id);
        sqlite3_bind_int64(stmt, 4, session->client_id);
        sqlite3_bind_text(stmt, 5, session->client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 6, session->token_hash, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 7, session->status, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 8, session->machine_fingerprint, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 9, session->os_user, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 10, session->hostname, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 11, session->os_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 12, session->os_version, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 13, session->os_arch, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 14, session->client_version, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 15, session->java_version, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 16, session->local_addresses, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 17, session->message_send_capable ? 1 : 0);
        sqlite3_bind_int(stmt, 18, session->message_receive_capable ? 1 : 0);
        sqlite3_bind_int(stmt, 19, session->message_attachments_capable ? 1 : 0);
        sqlite3_bind_int(stmt, 20, session->message_media_preview_capable ? 1 : 0);
        sqlite3_bind_int64(stmt, 21, session->message_max_attachment_bytes < 0 ? 0 : session->message_max_attachment_bytes);
        sqlite3_bind_int(stmt, 22, session->peer_service_discovery_version);
        bind_nullable_text_limit(stmt, 23, session->peer_service_applications, 127);
        sqlite3_bind_text(stmt, 24, session->http_login_at, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 25, session->expires_at, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 26, session->client_egress_version);
        sqlite3_bind_int(stmt, 27, session->client_egress_domain_targets ? 1 : 0);
        sqlite3_bind_int(stmt, 28, session->client_http_route_version < 0 ? 0 : session->client_http_route_version);
        sqlite3_bind_int(stmt, 29, session->client_egress_ipv6_targets ? 1 : 0);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    long long id = sqlite3_last_insert_rowid(db);
    sqlite3_close(db);
    if (rc != 0 || id <= 0) {
        return -1;
    }
    return out_session == NULL ? 0 : load_client_session_by_id(path, id, out_session);
}

int st_storage_get_client_session_for_login(const char *path,
                                            long long id,
                                            const char *token_hash,
                                            st_storage_client_session *session)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT id, tenant_id, credential_id, identity_id, client_id, client_name, token_hash, status, "
        "machine_fingerprint, os_user, hostname, os_name, os_version, os_arch, client_version, java_version, "
        "local_addresses, message_send_capable, message_receive_capable, message_attachments_capable, "
        "message_media_preview_capable, message_max_attachment_bytes, peer_service_discovery_version, "
        "peer_service_applications, http_login_at, netty_connected_at, "
        "disconnected_at, expires_at, channel_id, remote_address, client_egress_version, "
        "client_egress_domain_targets, client_http_route_version, client_egress_ipv6_targets "
        "FROM specus_client_session WHERE id = ? AND token_hash = ?",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, id);
    sqlite3_bind_text(stmt, 2, token_hash, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    int result = rc == SQLITE_ROW
        ? (scan_client_session(stmt, session) == 0 ? 0 : -1)
        : (rc == SQLITE_DONE ? 1 : -1);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return result;
}

static int count_online_client_sessions(const char *path,
                                        const char *sql,
                                        long long credential_id,
                                        const char *machine_fingerprint,
                                        const char *os_user,
                                        long long exclude_session_id,
                                        int *count)
{
    *count = 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, credential_id);
        int next = 2;
        if (machine_fingerprint != NULL) {
            sqlite3_bind_text(stmt, next++, machine_fingerprint, -1, SQLITE_TRANSIENT);
        }
        if (os_user != NULL) {
            sqlite3_bind_text(stmt, next++, os_user, -1, SQLITE_TRANSIENT);
        }
        sqlite3_bind_int64(stmt, next, exclude_session_id);
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            *count = sqlite3_column_int(stmt, 0);
            rc = 0;
        } else {
            rc = -1;
        }
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

int st_storage_count_online_sessions_by_machine(const char *path,
                                                long long credential_id,
                                                const char *machine_fingerprint,
                                                const char *os_user,
                                                long long exclude_session_id,
                                                int *count)
{
    return count_online_client_sessions(path,
        "SELECT COUNT(*) FROM specus_client_session "
        "WHERE credential_id = ? AND machine_fingerprint = ? AND os_user = ? "
        "AND id <> ? AND status = 'NETTY_ONLINE'",
        credential_id,
        machine_fingerprint,
        os_user,
        exclude_session_id,
        count);
}

int st_storage_count_online_sessions_by_credential(const char *path,
                                                   long long credential_id,
                                                   long long exclude_session_id,
                                                   int *count)
{
    return count_online_client_sessions(path,
        "SELECT COUNT(*) FROM specus_client_session "
        "WHERE credential_id = ? AND id <> ? AND status = 'NETTY_ONLINE'",
        credential_id,
        NULL,
        NULL,
        exclude_session_id,
        count);
}

int st_storage_client_session_superseded(const char *path,
                                         long long credential_id,
                                         const char *machine_fingerprint,
                                         const char *os_user,
                                         long long session_id,
                                         int *superseded)
{
    /* Session ids are AUTOINCREMENT, so a larger id for the same machine user is a later HTTP login. */
    int newer = 0;
    int rc = count_online_client_sessions(path,
        "SELECT COUNT(*) FROM specus_client_session "
        "WHERE credential_id = ? AND machine_fingerprint = ? AND os_user = ? AND id > ?",
        credential_id,
        machine_fingerprint == NULL ? "" : machine_fingerprint,
        os_user == NULL ? "" : os_user,
        session_id,
        &newer);
    *superseded = rc == 0 && newer > 0;
    return rc;
}

int st_storage_list_online_session_ids_by_credential(const char *path,
                                                     long long credential_id,
                                                     long long *ids,
                                                     size_t max_ids,
                                                     size_t *id_count)
{
    *id_count = 0U;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT id FROM specus_client_session WHERE credential_id = ? AND status = 'NETTY_ONLINE' "
        "ORDER BY id",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, credential_id);
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            if (*id_count < max_ids) {
                ids[(*id_count)++] = sqlite3_column_int64(stmt, 0);
            }
        }
        rc = rc == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

int st_storage_mark_client_session_online(const char *path,
                                          long long id,
                                          const char *channel_id,
                                          const char *remote_address,
                                          const char *connected_at)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE specus_client_session SET status = 'NETTY_ONLINE', netty_connected_at = ?, "
        "disconnected_at = NULL, channel_id = ?, remote_address = ? WHERE id = ?",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, connected_at == NULL ? "" : connected_at, -1, SQLITE_TRANSIENT);
        if (channel_id == NULL || *channel_id == '\0') {
            sqlite3_bind_null(stmt, 2);
        } else {
            sqlite3_bind_text(stmt, 2, channel_id, -1, SQLITE_TRANSIENT);
        }
        if (remote_address == NULL || *remote_address == '\0') {
            sqlite3_bind_null(stmt, 3);
        } else {
            sqlite3_bind_text(stmt, 3, remote_address, -1, SQLITE_TRANSIENT);
        }
        sqlite3_bind_int64(stmt, 4, id);
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

int st_storage_mark_client_session_disconnected(const char *path,
                                                long long id,
                                                const char *disconnected_at)
{
    if (id <= 0) {
        return 0;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE specus_client_session SET status = 'DISCONNECTED', disconnected_at = COALESCE(disconnected_at, ?) "
        "WHERE id = ?",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, disconnected_at == NULL ? "" : disconnected_at, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, id);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

int st_storage_mark_client_session_disconnected_if_channel(const char *path, long long id,
    const char *channel_id, const char *disconnected_at, int *changed)
{
    if (changed != NULL) *changed = 0;
    if (id <= 0 || channel_id == NULL || *channel_id == '\0') return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE specus_client_session SET status = 'DISCONNECTED', disconnected_at = COALESCE(disconnected_at, ?) "
        "WHERE id = ? AND channel_id = ? AND status = 'NETTY_ONLINE'", -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, disconnected_at == NULL ? "" : disconnected_at, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, id);
        sqlite3_bind_text(stmt, 3, channel_id, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        if (rc == 0 && changed != NULL) *changed = sqlite3_changes(db);
    } else rc = -1;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc;
}

int st_storage_close_client_sessions_by_status(const char *path,
                                               const char *from_status,
                                               const char *disconnected_at)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE specus_client_session SET status = 'DISCONNECTED', disconnected_at = COALESCE(disconnected_at, ?) "
        "WHERE status = ?",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, disconnected_at == NULL ? "" : disconnected_at, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, from_status == NULL ? "" : from_status, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

/* Updates client rowid id; previous_name (NULL when unknown) moves its mappings and routes along. */
static int update_client_on_db(sqlite3 *db,
                               long long id,
                               const char *previous_name,
                               const char *tenant_id,
                               const char *client_name,
                               const char *owner_username,
                               int enabled,
                               int connection_rate_limit_per_minute)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE client_account SET tenant_id = ?, client_name = ?, owner_username = ?, "
        "enabled = ?, connection_limit_per_minute = ?, updated_at = CURRENT_TIMESTAMP "
        "WHERE rowid = ?",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, tenant_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, owner_username, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 4, enabled ? 1 : 0);
        sqlite3_bind_int(stmt, 5, connection_rate_limit_per_minute);
        sqlite3_bind_int64(stmt, 6, id);
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    if (rc == 0 && previous_name != NULL && strcmp(previous_name, client_name) != 0) {
        rc = sqlite3_prepare_v2(db,
            "UPDATE specus_mapping SET client_name = ?, updated_at = CURRENT_TIMESTAMP WHERE client_name = ?",
            -1,
            &stmt,
            NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, previous_name, -1, SQLITE_TRANSIENT);
            rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        } else {
            rc = -1;
        }
        sqlite3_finalize(stmt);
    }
    if (rc == 0 && previous_name != NULL && strcmp(previous_name, client_name) != 0) {
        rc = sqlite3_prepare_v2(db,
            "UPDATE http_route_mapping SET client_name = ?, updated_at = CURRENT_TIMESTAMP WHERE client_name = ?",
            -1,
            &stmt,
            NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, previous_name, -1, SQLITE_TRANSIENT);
            rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        } else {
            rc = -1;
        }
        sqlite3_finalize(stmt);
    }
    /*
     * The other operational records that carry the name follow the account, as Java
     * ClientNameReferenceRepository.rename does; history (connection records, traffic detail)
     * keeps the name it was captured under. Traffic usage is keyed by name here, so a row a deleted
     * client of the new name left for the same day gives way to the renamed client's row. Logins
     * resolve the account by id, so the runtime sessions' name is only what they show; it follows
     * the account too, as Go renames it.
     */
    static const char *const references_sql[] = {
        "UPDATE specus_client_identity SET client_name = ?1 WHERE client_id = ?2",
        "UPDATE specus_client_session SET client_name = ?1 WHERE client_id = ?2",
        "UPDATE peer_mesh_device SET client_name = ?1, updated_at = CURRENT_TIMESTAMP WHERE client_id = ?2",
        "UPDATE peer_mesh_acl SET source_client_name = ?1, updated_at = CURRENT_TIMESTAMP "
        "WHERE source_client_id = ?2",
        "UPDATE peer_mesh_acl SET target_client_name = ?1, updated_at = CURRENT_TIMESTAMP "
        "WHERE target_client_id = ?2",
        "UPDATE OR REPLACE traffic_usage SET client_name = ?1 "
        "WHERE client_id = ?2 OR (client_id IS NULL AND client_name = ?3)",
        "UPDATE OR REPLACE resource_traffic_usage SET client_name = ?1 "
        "WHERE client_id = ?2 OR (client_id IS NULL AND client_name = ?3)"
    };
    for (size_t i = 0; rc == 0 && previous_name != NULL && strcmp(previous_name, client_name) != 0
                       && i < sizeof(references_sql) / sizeof(references_sql[0]); ++i) {
        if (sqlite3_prepare_v2(db, references_sql[i], -1, &stmt, NULL) != SQLITE_OK) {
            rc = -1;
        } else {
            sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(stmt, 2, id);
            if (sqlite3_bind_parameter_count(stmt) >= 3) {
                sqlite3_bind_text(stmt, 3, previous_name, -1, SQLITE_TRANSIENT);
            }
            rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        }
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
    return rc;
}

int st_storage_upsert_client(const char *path,
                             long long id,
                             const char *tenant_id,
                             const char *client_name,
                             const char *owner_username,
                             int enabled,
                             int connection_rate_limit_per_minute,
                             st_storage_client *out_client)
{
    st_storage_client existing;
    int has_existing = id > 0 && st_storage_get_client(path, id, &existing) == 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    if (tenant_id == NULL || *tenant_id == '\0') {
        tenant_id = "default";
    }
    if (owner_username == NULL || *owner_username == '\0') {
        owner_username = "admin";
    }
    if (connection_rate_limit_per_minute <= 0) {
        connection_rate_limit_per_minute = 30;
    }
    int rc;
    if (id > 0) {
        rc = update_client_on_db(db, id, has_existing ? existing.client_name : NULL, tenant_id, client_name,
                                 owner_username, enabled, connection_rate_limit_per_minute);
    } else {
        sqlite3_stmt *stmt = NULL;
        rc = sqlite3_prepare_v2(db,
            "INSERT INTO client_account(tenant_id, client_name, owner_username, enabled, connection_limit_per_minute) "
            "VALUES(?,?,?,?,?)",
            -1,
            &stmt,
            NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, tenant_id, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, client_name, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 3, owner_username, -1, SQLITE_TRANSIENT);
            sqlite3_bind_int(stmt, 4, enabled ? 1 : 0);
            sqlite3_bind_int(stmt, 5, connection_rate_limit_per_minute);
            rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
            id = sqlite3_last_insert_rowid(db);
        } else {
            rc = -1;
        }
        sqlite3_finalize(stmt);
    }
    sqlite3_close(db);
    if (rc != 0) {
        return -1;
    }
    return out_client == NULL ? 0 : st_storage_get_client(path, id, out_client);
}

/* Return a filtered CSV without granting any recipient that was not already listed. */
static int delete_peer_id_from_csv(const char *raw, long long id, char **filtered)
{
    size_t length = strlen(raw);
    char *copy = malloc(length + 1U);
    char *out = malloc(length + 1U);
    if (copy == NULL || out == NULL) {
        free(copy);
        free(out);
        return -1;
    }
    memcpy(copy, raw, length + 1U);
    out[0] = '\0';
    size_t used = 0U;
    int changed = 0;
    char *part = copy;
    while (part != NULL) {
        char *next = strchr(part, ',');
        if (next != NULL) *next++ = '\0';
        char *end = NULL;
        errno = 0;
        long long value = strtoll(part, &end, 10);
        int valid = errno != ERANGE && end != part && *end == '\0' && value > 0;
        if (valid && value == id) {
            changed = 1;
        } else if (valid) {
            size_t size = strlen(part);
            if (used != 0U) out[used++] = ',';
            memcpy(out + used, part, size);
            used += size;
            out[used] = '\0';
        }
        part = next;
    }
    free(copy);
    *filtered = out;
    return changed;
}

static int delete_peer_allowlist_references(sqlite3 *db, const char *tenant, long long id, int services)
{
    const char *table = services ? "peer_mesh_shared_service" : "peer_mesh_egress_policy";
    const char *column = services ? "allowed_client_ids" : "allowed_consumer_client_ids";
    char sql[320];
    snprintf(sql, sizeof(sql), "SELECT id, COALESCE(%s, ''), %s FROM %s WHERE tenant_id = ?",
             column, services ? "visibility" : "'OWNER'", table);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_text(stmt, 1, tenant, -1, SQLITE_TRANSIENT);
    typedef struct { long long id; char *csv; int disable; } peer_list_update;
    peer_list_update *updates = NULL;
    size_t count = 0U;
    int step = SQLITE_DONE;
    int rc = 0;
    while ((step = sqlite3_step(stmt)) == SQLITE_ROW) {
        char *csv = NULL;
        int changed = delete_peer_id_from_csv((const char *)sqlite3_column_text(stmt, 1), id, &csv);
        if (changed < 0) { rc = -1; break; }
        if (!changed) { free(csv); continue; }
        if (count >= SIZE_MAX / sizeof(*updates) - 1U) { free(csv); rc = -1; break; }
        peer_list_update *grown = realloc(updates, (count + 1U) * sizeof(*updates));
        if (grown == NULL) { free(csv); rc = -1; break; }
        updates = grown;
        updates[count].id = sqlite3_column_int64(stmt, 0);
        updates[count].csv = csv;
        const char *visibility = (const char *)sqlite3_column_text(stmt, 2);
        updates[count].disable = services && *csv == '\0' && (visibility == NULL || strcmp(visibility, "OWNER") != 0);
        ++count;
    }
    if (step != SQLITE_DONE) rc = -1;
    sqlite3_finalize(stmt);
    snprintf(sql, sizeof(sql), "UPDATE %s SET %s = ?, updated_at = strftime('%%Y-%%m-%%dT%%H:%%M:%%SZ', 'now')%s"
             " WHERE tenant_id = ? AND id = ?", table, column,
             services ? ", enabled = CASE WHEN ? THEN 0 ELSE enabled END" : "");
    stmt = NULL;
    if (rc == 0 && sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) rc = -1;
    for (size_t i = 0U; rc == 0 && i < count; ++i) {
        sqlite3_reset(stmt);
        sqlite3_clear_bindings(stmt);
        sqlite3_bind_text(stmt, 1, updates[i].csv, -1, SQLITE_TRANSIENT);
        int index = 2;
        if (services) sqlite3_bind_int(stmt, index++, updates[i].disable);
        sqlite3_bind_text(stmt, index++, tenant, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, index, updates[i].id);
        if (sqlite3_step(stmt) != SQLITE_DONE) rc = -1;
    }
    sqlite3_finalize(stmt);
    for (size_t i = 0U; i < count; ++i) free(updates[i].csv);
    free(updates);
    return rc;
}

static int delete_client_peer_references(sqlite3 *db, const char *tenant, long long id)
{
    static const struct { const char *sql; int both; } statements[] = {
        {"UPDATE peer_mesh_session SET status = 'CLOSED', updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),"
         " closed_at = COALESCE(NULLIF(closed_at, ''), strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))"
         " WHERE tenant_id = ? AND status <> 'CLOSED' AND (source_client_id = ? OR target_client_id = ?)", 1},
        {"DELETE FROM peer_mesh_acl WHERE tenant_id = ? AND (source_client_id = ? OR target_client_id = ?)", 1},
        {"DELETE FROM peer_mesh_device WHERE tenant_id = ? AND client_id = ?", 0},
        {"DELETE FROM peer_mesh_egress_policy WHERE tenant_id = ? AND egress_client_id = ?", 0},
        {"DELETE FROM peer_mesh_shared_service WHERE tenant_id = ? AND client_id = ?", 0}
    };
    for (size_t i = 0U; i < sizeof(statements) / sizeof(statements[0]); ++i) {
        sqlite3_stmt *stmt = NULL;
        if (sqlite3_prepare_v2(db, statements[i].sql, -1, &stmt, NULL) != SQLITE_OK) return -1;
        sqlite3_bind_text(stmt, 1, tenant, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, id);
        if (statements[i].both) sqlite3_bind_int64(stmt, 3, id);
        int ok = sqlite3_step(stmt) == SQLITE_DONE;
        sqlite3_finalize(stmt);
        if (!ok) return -1;
    }
    return delete_peer_allowlist_references(db, tenant, id, 0) == 0
        && delete_peer_allowlist_references(db, tenant, id, 1) == 0 ? 0 : -1;
}

static int collect_deleted_peer_sessions(sqlite3 *db, const char *tenant, long long id,
                                         st_storage_peer_close **closed, size_t *count)
{
    if (closed == NULL) return 0;
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "SELECT id, tenant_id, source_client_id, source_client_name,"
        " target_client_id, target_client_name FROM peer_mesh_session WHERE tenant_id = ?"
        " AND status <> 'CLOSED' AND (source_client_id = ? OR target_client_id = ?)", -1, &stmt, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_text(stmt, 1, tenant, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, id);
    sqlite3_bind_int64(stmt, 3, id);
    int step;
    int rc = 0;
    while ((step = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (*count >= SIZE_MAX / sizeof(**closed) - 1U) { rc = -1; break; }
        st_storage_peer_close *grown = realloc(*closed, (*count + 1U) * sizeof(**closed));
        if (grown == NULL) { rc = -1; break; }
        *closed = grown;
        st_storage_peer_close *item = &grown[*count];
        memset(item, 0, sizeof(*item));
        item->id = sqlite3_column_int64(stmt, 0);
        item->source_client_id = sqlite3_column_int64(stmt, 2);
        item->target_client_id = sqlite3_column_int64(stmt, 4);
        if (copy_text_column(stmt, 1, item->tenant_id, sizeof(item->tenant_id)) != 0
            || copy_text_column(stmt, 3, item->source_client_name, sizeof(item->source_client_name)) != 0
            || copy_text_column(stmt, 5, item->target_client_name, sizeof(item->target_client_name)) != 0) { rc = -1; break; }
        ++*count;
    }
    if (step != SQLITE_DONE) rc = -1;
    sqlite3_finalize(stmt);
    return rc;
}

/* Deletes operational rows in the caller's transaction; historical sessions and usage remain. */
static int delete_client_on_db(sqlite3 *db, long long id, const char *client_name, const char *tenant,
                               st_storage_peer_close **closed, size_t *closed_count)
{
    /*
     * Workbench references to everything the client carries go first, in the caller's transaction:
     * its routes and mappings below, and its Peer services, before their rows are removed.
     */
    static const char *const workbench_refs_sql[] = {
        "DELETE FROM management_workbench_item WHERE kind = 'http-route' AND object_id IN ("
        "SELECT id FROM http_route_mapping WHERE client_name = ?)",
        "DELETE FROM management_workbench_item WHERE kind = 'tcp-mapping' AND object_id IN ("
        "SELECT id FROM specus_mapping WHERE client_name = ?)",
        "DELETE FROM management_workbench_item WHERE kind = 'peer-service' AND object_id IN ("
        "SELECT id FROM peer_mesh_shared_service WHERE client_id = ?)"
    };
    sqlite3_stmt *stmt = NULL;
    int rc = 0;
    for (size_t i = 0; rc == 0 && i < sizeof(workbench_refs_sql) / sizeof(workbench_refs_sql[0]); ++i) {
        if (sqlite3_prepare_v2(db, workbench_refs_sql[i], -1, &stmt, NULL) != SQLITE_OK) {
            rc = -1;
        } else {
            if (i < 2U) {
                sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
            } else {
                sqlite3_bind_int64(stmt, 1, id);
            }
            rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        }
        sqlite3_finalize(stmt);
        stmt = NULL;
    }
    if (rc == 0) rc = collect_deleted_peer_sessions(db, tenant, id, closed, closed_count);
    if (rc == 0) rc = delete_client_peer_references(db, tenant, id);
    if (rc == 0) {
        rc = sqlite3_prepare_v2(db, "DELETE FROM specus_mapping WHERE client_name = ?", -1, &stmt, NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
            rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        } else {
            rc = -1;
        }
        sqlite3_finalize(stmt);
    }
    if (rc == 0) {
        rc = sqlite3_prepare_v2(db, "DELETE FROM http_route_mapping WHERE client_name = ?", -1, &stmt, NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
            rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        } else {
            rc = -1;
        }
        sqlite3_finalize(stmt);
    }
    if (rc == 0) {
        /*
         * Its runtime tokens end with it. Logins resolve the account by an id that is never handed
         * out again, so this is defense in depth: no reconnect of its machines logs in again,
         * whichever account later takes its name.
         */
        rc = sqlite3_prepare_v2(db,
            "UPDATE specus_client_session SET status = 'DISCONNECTED', "
            "disconnected_at = COALESCE(disconnected_at, strftime('%Y-%m-%dT%H:%M:%SZ', 'now')), "
            "expires_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') "
            "WHERE client_id = ? AND (expires_at = '' OR expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))",
            -1, &stmt, NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_int64(stmt, 1, id);
            rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        } else {
            rc = -1;
        }
        sqlite3_finalize(stmt);
    }
    if (rc == 0) {
        rc = sqlite3_prepare_v2(db, "DELETE FROM client_account WHERE rowid = ?", -1, &stmt, NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_int64(stmt, 1, id);
            rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
        } else {
            rc = -1;
        }
        sqlite3_finalize(stmt);
    }
    return rc;
}

int st_storage_delete_client(const char *path, long long id)
{
    st_storage_client client;
    if (st_storage_get_client(path, id, &client) != 0) {
        return -1;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) {
        sqlite3_close(db);
        return -1;
    }
    int rc = delete_client_on_db(db, id, client.client_name, client.tenant_id, NULL, NULL);
    if (rc == 0) {
        rc = exec_sql(db, "COMMIT");
    } else {
        (void)exec_sql(db, "ROLLBACK");
    }
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

int st_storage_load_mappings(const char *path,
                             const char *client_name,
                             st_storage_mapping **mappings,
                             size_t *mapping_count)
{
    *mappings = NULL;
    *mapping_count = 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT m.id, c.rowid, m.client_name, m.listen_port, m.target_address, m.target_port, "
        "m.enabled, m.detail_capture_enabled, m.created_at, m.updated_at "
        "FROM specus_mapping m JOIN client_account c ON c.client_name = m.client_name "
        "WHERE m.client_name = ? AND m.enabled = 1 ORDER BY m.listen_port",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
    rc = collect_mappings(stmt, mappings, mapping_count);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc;
}

int st_storage_list_mappings(const char *path,
                             long long client_id,
                             st_storage_mapping **mappings,
                             size_t *mapping_count)
{
    *mappings = NULL;
    *mapping_count = 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    const char *sql_all =
        "SELECT m.id, c.rowid, m.client_name, m.listen_port, m.target_address, m.target_port, "
        "m.enabled, m.detail_capture_enabled, m.created_at, m.updated_at "
        "FROM specus_mapping m JOIN client_account c ON c.client_name = m.client_name "
        "ORDER BY m.id DESC";
    const char *sql_filtered =
        "SELECT m.id, c.rowid, m.client_name, m.listen_port, m.target_address, m.target_port, "
        "m.enabled, m.detail_capture_enabled, m.created_at, m.updated_at "
        "FROM specus_mapping m JOIN client_account c ON c.client_name = m.client_name "
        "WHERE c.rowid = ? ORDER BY m.id DESC";
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, client_id > 0 ? sql_filtered : sql_all, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    if (client_id > 0) {
        sqlite3_bind_int64(stmt, 1, client_id);
    }
    rc = collect_mappings(stmt, mappings, mapping_count);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc;
}

static int load_mapping_by_id(const char *path, long long id, st_storage_mapping *mapping)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT m.id, c.rowid, m.client_name, m.listen_port, m.target_address, m.target_port, "
        "m.enabled, m.detail_capture_enabled, m.created_at, m.updated_at "
        "FROM specus_mapping m JOIN client_account c ON c.client_name = m.client_name "
        "WHERE m.id = ?",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, id);
    rc = sqlite3_step(stmt);
    int ok = rc == SQLITE_ROW && scan_mapping(stmt, mapping) == 0;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return ok ? 0 : -1;
}

int st_storage_get_mapping(const char *path, long long id, st_storage_mapping *mapping)
{
    return load_mapping_by_id(path, id, mapping);
}

static int load_mapping_by_client_port(const char *path,
                                       const char *client_name,
                                       int listen_port,
                                       st_storage_mapping *mapping)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT m.id, c.rowid, m.client_name, m.listen_port, m.target_address, m.target_port, "
        "m.enabled, m.detail_capture_enabled, m.created_at, m.updated_at "
        "FROM specus_mapping m JOIN client_account c ON c.client_name = m.client_name "
        "WHERE m.client_name = ? AND m.listen_port = ?",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 2, listen_port);
    rc = sqlite3_step(stmt);
    int ok = rc == SQLITE_ROW && scan_mapping(stmt, mapping) == 0;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return ok ? 0 : -1;
}

int st_storage_get_mapping_by_client_port(const char *path,
                                          const char *client_name,
                                          int listen_port,
                                          st_storage_mapping *mapping)
{
    return load_mapping_by_client_port(path, client_name, listen_port, mapping);
}

int st_storage_find_mapping_by_listen_port(const char *path, int listen_port, st_storage_mapping *mapping)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT m.id, COALESCE(c.rowid, 0), m.client_name, m.listen_port, m.target_address, m.target_port, "
        "m.enabled, m.detail_capture_enabled, m.created_at, m.updated_at "
        "FROM specus_mapping m LEFT JOIN client_account c ON c.client_name = m.client_name "
        "WHERE m.listen_port = ? ORDER BY m.id LIMIT 1",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_int(stmt, 1, listen_port);
    rc = sqlite3_step(stmt);
    int result = rc == SQLITE_ROW ? (scan_mapping(stmt, mapping) == 0 ? 0 : -1) : (rc == SQLITE_DONE ? 1 : -1);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return result;
}

int st_storage_upsert_mapping(const char *path,
                              const char *client_name,
                              int listen_port,
                              const char *target_address,
                              int target_port,
                              int enabled)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO specus_mapping(client_name, listen_port, target_address, target_port, enabled) "
        "VALUES(?,?,?,?,?) "
        "ON CONFLICT(client_name, listen_port) DO UPDATE SET "
        "target_address = excluded.target_address,"
        "target_port = excluded.target_port,"
        "enabled = excluded.enabled,"
        "updated_at = CURRENT_TIMESTAMP",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 2, listen_port);
        sqlite3_bind_text(stmt, 3, target_address, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 4, target_port);
        sqlite3_bind_int(stmt, 5, enabled ? 1 : 0);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

int st_storage_create_mapping_for_client(const char *path,
                                         long long client_id,
                                         int listen_port,
                                         const char *target_address,
                                         int target_port,
                                         int enabled,
                                         int detail_capture_enabled,
                                         st_storage_mapping *out_mapping)
{
    st_storage_client client;
    if (st_storage_get_client(path, client_id, &client) != 0) {
        return -1;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    /* A new mapping, never a replacement: Java's create refuses a public port any mapping holds. */
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO specus_mapping(client_name, listen_port, target_address, target_port, enabled, detail_capture_enabled) "
        "VALUES(?,?,?,?,?,?)",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, client.client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 2, listen_port);
        sqlite3_bind_text(stmt, 3, target_address, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 4, target_port);
        sqlite3_bind_int(stmt, 5, enabled ? 1 : 0);
        sqlite3_bind_int(stmt, 6, detail_capture_enabled ? 1 : 0);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    if (rc != 0) {
        return -1;
    }
    return out_mapping == NULL ? 0 : load_mapping_by_client_port(path, client.client_name, listen_port, out_mapping);
}

int st_storage_update_mapping_by_id(const char *path,
                                    long long id,
                                    int listen_port,
                                    const char *target_address,
                                    int target_port,
                                    int enabled,
                                    int detail_capture_enabled,
                                    st_storage_mapping *out_mapping)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE specus_mapping SET listen_port = ?, target_address = ?, target_port = ?, "
        "enabled = ?, detail_capture_enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int(stmt, 1, listen_port);
        sqlite3_bind_text(stmt, 2, target_address, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 3, target_port);
        sqlite3_bind_int(stmt, 4, enabled ? 1 : 0);
        sqlite3_bind_int(stmt, 5, detail_capture_enabled ? 1 : 0);
        sqlite3_bind_int64(stmt, 6, id);
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    if (rc != 0) {
        return -1;
    }
    return out_mapping == NULL ? 0 : load_mapping_by_id(path, id, out_mapping);
}

/* Deletes one route or mapping by id together with every workbench reference to it. */
static int delete_object_by_id_with_workbench_refs(const char *path,
                                                   const char *delete_sql,
                                                   const char *workbench_kind,
                                                   long long id)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, delete_sql, -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, id);
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    if (rc == 0) {
        rc = workbench_delete_object_refs(db, workbench_kind, id);
    }
    if (rc == 0) {
        rc = exec_sql(db, "COMMIT");
    } else {
        (void)exec_sql(db, "ROLLBACK");
    }
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

int st_storage_delete_mapping_by_id(const char *path, long long id)
{
    return delete_object_by_id_with_workbench_refs(path,
                                                   "DELETE FROM specus_mapping WHERE id = ?",
                                                   "tcp-mapping",
                                                   id);
}

int st_storage_load_http_routes(const char *path,
                                const char *client_name,
                                st_storage_http_route **routes,
                                size_t *route_count)
{
    *routes = NULL;
    *route_count = 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT r.id, c.rowid, r.client_name, r.route, r.target_base_url, "
        "r.enabled, r.detail_capture_enabled, r.media_capture_enabled, r.path_rewrite_enabled, r.insecure_skip_verify, r.auth_enabled, "
        "r.auth_username, r.auth_password_hash, r.created_at, r.updated_at "
        "FROM http_route_mapping r JOIN client_account c ON c.client_name = r.client_name "
        "WHERE r.client_name = ? AND r.enabled = 1 ORDER BY r.route",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
    rc = collect_http_routes(stmt, routes, route_count);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc;
}

int st_storage_list_http_routes(const char *path,
                                long long client_id,
                                st_storage_http_route **routes,
                                size_t *route_count)
{
    *routes = NULL;
    *route_count = 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    const char *sql_all =
        "SELECT r.id, c.rowid, r.client_name, r.route, r.target_base_url, "
        "r.enabled, r.detail_capture_enabled, r.media_capture_enabled, r.path_rewrite_enabled, r.insecure_skip_verify, r.auth_enabled, "
        "r.auth_username, r.auth_password_hash, r.created_at, r.updated_at "
        "FROM http_route_mapping r JOIN client_account c ON c.client_name = r.client_name "
        "ORDER BY r.id DESC";
    const char *sql_filtered =
        "SELECT r.id, c.rowid, r.client_name, r.route, r.target_base_url, "
        "r.enabled, r.detail_capture_enabled, r.media_capture_enabled, r.path_rewrite_enabled, r.insecure_skip_verify, r.auth_enabled, "
        "r.auth_username, r.auth_password_hash, r.created_at, r.updated_at "
        "FROM http_route_mapping r JOIN client_account c ON c.client_name = r.client_name "
        "WHERE c.rowid = ? ORDER BY r.id DESC";
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, client_id > 0 ? sql_filtered : sql_all, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    if (client_id > 0) {
        sqlite3_bind_int64(stmt, 1, client_id);
    }
    rc = collect_http_routes(stmt, routes, route_count);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc;
}

/* Returns -1 when the row could not be read, otherwise 0 with *found telling whether it exists. */
static int find_http_route_by_id(const char *path, long long id, st_storage_http_route *route, int *found)
{
    *found = 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT r.id, c.rowid, r.client_name, r.route, r.target_base_url, "
        "r.enabled, r.detail_capture_enabled, r.media_capture_enabled, r.path_rewrite_enabled, r.insecure_skip_verify, r.auth_enabled, "
        "r.auth_username, r.auth_password_hash, r.created_at, r.updated_at "
        "FROM http_route_mapping r JOIN client_account c ON c.client_name = r.client_name "
        "WHERE r.id = ?",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, id);
    rc = sqlite3_step(stmt);
    int result = 0;
    if (rc == SQLITE_ROW) {
        result = scan_http_route(stmt, route) == 0 ? 0 : -1;
        *found = result == 0;
    } else if (rc != SQLITE_DONE) {
        result = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return result;
}

static int load_http_route_by_id(const char *path, long long id, st_storage_http_route *route)
{
    int found = 0;
    return find_http_route_by_id(path, id, route, &found) == 0 && found ? 0 : -1;
}

int st_storage_find_http_route_by_id(const char *path, long long id, st_storage_http_route *route, int *found)
{
    if (route == NULL || found == NULL) {
        return -1;
    }
    return find_http_route_by_id(path, id, route, found);
}

int st_storage_get_http_route(const char *path, long long id, st_storage_http_route *route)
{
    return load_http_route_by_id(path, id, route);
}

int st_storage_find_http_route_by_client_route(const char *path,
                                               const char *client_name,
                                               const char *route_name,
                                               st_storage_http_route *route,
                                               int *found)
{
    if (route == NULL || found == NULL) {
        return -1;
    }
    *found = 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT r.id, c.rowid, r.client_name, r.route, r.target_base_url, "
        "r.enabled, r.detail_capture_enabled, r.media_capture_enabled, r.path_rewrite_enabled, r.insecure_skip_verify, r.auth_enabled, "
        "r.auth_username, r.auth_password_hash, r.created_at, r.updated_at "
        "FROM http_route_mapping r JOIN client_account c ON c.client_name = r.client_name "
        "WHERE r.client_name = ? AND r.route = ?",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, route_name, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    int result = 0;
    if (rc == SQLITE_ROW) {
        result = scan_http_route(stmt, route);
        *found = result == 0;
    } else if (rc != SQLITE_DONE) {
        result = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return result;
}

int st_storage_get_http_route_by_client_route(const char *path,
                                              const char *client_name,
                                              const char *route_name,
                                              st_storage_http_route *route)
{
    int found = 0;
    return st_storage_find_http_route_by_client_route(path,
                                                      client_name,
                                                      route_name,
                                                      route,
                                                      &found) == 0 && found
        ? 0
        : -1;
}

/* Creates the route, or updates it when the client already has a route of that name. */
static int upsert_http_route_on_db(sqlite3 *db,
                                   const char *client_name,
                                   const char *route,
                                   const char *target_base_url,
                                   int enabled,
                                   int detail_capture_enabled,
                                   int media_capture_enabled,
                                   int path_rewrite_enabled,
                                   int insecure_skip_verify,
                                   int auth_enabled,
                                   const char *auth_username,
                                   const char *auth_password_hash)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO http_route_mapping(client_name, route, target_base_url, enabled, detail_capture_enabled, media_capture_enabled, "
        "path_rewrite_enabled, insecure_skip_verify, auth_enabled, auth_username, auth_password_hash) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(client_name, route) DO UPDATE SET "
        "target_base_url = excluded.target_base_url,"
        "enabled = excluded.enabled,"
        "detail_capture_enabled = excluded.detail_capture_enabled,"
        "media_capture_enabled = excluded.media_capture_enabled,"
        "path_rewrite_enabled = excluded.path_rewrite_enabled,"
        "insecure_skip_verify = excluded.insecure_skip_verify,"
        "auth_enabled = excluded.auth_enabled,"
        "auth_username = excluded.auth_username,"
        "auth_password_hash = excluded.auth_password_hash,"
        "updated_at = CURRENT_TIMESTAMP",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, route, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, target_base_url, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 4, enabled ? 1 : 0);
        sqlite3_bind_int(stmt, 5, detail_capture_enabled ? 1 : 0);
        sqlite3_bind_int(stmt, 6, media_capture_enabled ? 1 : 0);
        sqlite3_bind_int(stmt, 7, path_rewrite_enabled ? 1 : 0);
        sqlite3_bind_int(stmt, 8, insecure_skip_verify ? 1 : 0);
        sqlite3_bind_int(stmt, 9, auth_enabled ? 1 : 0);
        sqlite3_bind_text(stmt, 10, auth_username == NULL ? "" : auth_username, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 11, auth_password_hash == NULL ? "" : auth_password_hash, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    return rc;
}

int st_storage_create_http_route_for_client(const char *path,
                                            long long client_id,
                                            const char *route,
                                            const char *target_base_url,
                                            int enabled,
                                            int detail_capture_enabled,
                                            int media_capture_enabled,
                                            int path_rewrite_enabled,
                                            int insecure_skip_verify,
                                            int auth_enabled,
                                            const char *auth_username,
                                            const char *auth_password_hash,
                                            st_storage_http_route *out_route)
{
    st_storage_client client;
    if (st_storage_get_client(path, client_id, &client) != 0) {
        return -1;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    int rc = upsert_http_route_on_db(db, client.client_name, route, target_base_url, enabled,
                                     detail_capture_enabled, media_capture_enabled, path_rewrite_enabled,
                                     insecure_skip_verify, auth_enabled, auth_username, auth_password_hash);
    sqlite3_close(db);
    if (rc != 0) {
        return -1;
    }
    return out_route == NULL
        ? 0
        : st_storage_get_http_route_by_client_route(path, client.client_name, route, out_route);
}

static int update_http_route_on_db(sqlite3 *db,
                                   long long id,
                                   const char *route,
                                   const char *target_base_url,
                                   int enabled,
                                   int detail_capture_enabled,
                                   int media_capture_enabled,
                                   int path_rewrite_enabled,
                                   int insecure_skip_verify,
                                   int auth_enabled,
                                   const char *auth_username,
                                   const char *auth_password_hash)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE http_route_mapping SET route = ?, target_base_url = ?, enabled = ?, "
        "detail_capture_enabled = ?, media_capture_enabled = ?, path_rewrite_enabled = ?, insecure_skip_verify = ?, auth_enabled = ?, "
        "auth_username = ?, auth_password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, route, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, target_base_url, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 3, enabled ? 1 : 0);
        sqlite3_bind_int(stmt, 4, detail_capture_enabled ? 1 : 0);
        sqlite3_bind_int(stmt, 5, media_capture_enabled ? 1 : 0);
        sqlite3_bind_int(stmt, 6, path_rewrite_enabled ? 1 : 0);
        sqlite3_bind_int(stmt, 7, insecure_skip_verify ? 1 : 0);
        sqlite3_bind_int(stmt, 8, auth_enabled ? 1 : 0);
        sqlite3_bind_text(stmt, 9, auth_username == NULL ? "" : auth_username, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 10, auth_password_hash == NULL ? "" : auth_password_hash, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 11, id);
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    return rc;
}

int st_storage_update_http_route_by_id(const char *path,
                                       long long id,
                                       const char *route,
                                       const char *target_base_url,
                                       int enabled,
                                       int detail_capture_enabled,
                                       int media_capture_enabled,
                                       int path_rewrite_enabled,
                                       int insecure_skip_verify,
                                       int auth_enabled,
                                       const char *auth_username,
                                       const char *auth_password_hash,
                                       st_storage_http_route *out_route)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    int rc = update_http_route_on_db(db, id, route, target_base_url, enabled, detail_capture_enabled,
                                     media_capture_enabled, path_rewrite_enabled, insecure_skip_verify,
                                     auth_enabled, auth_username, auth_password_hash);
    sqlite3_close(db);
    if (rc != 0) {
        return -1;
    }
    return out_route == NULL ? 0 : load_http_route_by_id(path, id, out_route);
}

static int delete_http_route_on_db(sqlite3 *db, long long id)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, "DELETE FROM http_route_mapping WHERE id = ?", -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, id);
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    /* Every workbench reference to the route goes with it, in the caller's transaction. */
    if (rc == 0) {
        rc = workbench_delete_object_refs(db, "http-route", id);
    }
    return rc;
}

int st_storage_delete_http_route_by_id(const char *path, long long id)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) {
        sqlite3_close(db);
        return -1;
    }
    int rc = delete_http_route_on_db(db, id);
    if (rc == 0) {
        rc = exec_sql(db, "COMMIT");
    } else {
        (void)exec_sql(db, "ROLLBACK");
    }
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

int st_storage_record_connection(const char *path,
                                 const char *client_name,
                                 int success,
                                 const char *reason,
                                 const char *connected_at)
{
    return st_storage_record_connection_detail(path,
                                               0,
                                               client_name,
                                               NULL,
                                               NULL,
                                               success,
                                               reason,
                                               success ? NULL : "LOGIN_FAILURE",
                                               connected_at,
                                               success ? NULL : connected_at);
}

int st_storage_record_connection_detail(const char *path,
                                        long long client_id,
                                        const char *client_name,
                                        const char *channel_id,
                                        const char *remote_address,
                                        int success,
                                        const char *failure_reason,
                                        const char *disconnect_reason,
                                        const char *connected_at,
                                        const char *disconnected_at)
{
    return st_storage_record_connection_detail_with_id(path,
                                                       client_id,
                                                       client_name,
                                                       channel_id,
                                                       remote_address,
                                                       success,
                                                       failure_reason,
                                                       disconnect_reason,
                                                       connected_at,
                                                       disconnected_at,
                                                       NULL);
}

int st_storage_record_connection_detail_with_id(const char *path,
                                                long long client_id,
                                                const char *client_name,
                                                const char *channel_id,
                                                const char *remote_address,
                                                int success,
                                                const char *failure_reason,
                                                const char *disconnect_reason,
                                                const char *connected_at,
                                                const char *disconnected_at,
                                                long long *record_id)
{
    return st_storage_record_connection_detail_with_tenant_and_id(path,
                                                                  NULL,
                                                                  client_id,
                                                                  client_name,
                                                                  channel_id,
                                                                  remote_address,
                                                                  success,
                                                                  failure_reason,
                                                                  disconnect_reason,
                                                                  connected_at,
                                                                  disconnected_at,
                                                                  record_id);
}

int st_storage_record_connection_detail_with_tenant_and_id(const char *path,
                                                           const char *tenant_id,
                                                           long long client_id,
                                                           const char *client_name,
                                                           const char *channel_id,
                                                           const char *remote_address,
                                                           int success,
                                                           const char *failure_reason,
                                                           const char *disconnect_reason,
                                                           const char *connected_at,
                                                           const char *disconnected_at,
                                                           long long *record_id)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO connection_record(tenant_id, client_id, client_name, channel_id, remote_address, success, reason, "
        "disconnect_reason, connected_at, disconnected_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        if (client_id > 0) {
            sqlite3_bind_int64(stmt, 2, client_id);
        } else {
            sqlite3_bind_null(stmt, 2);
        }
        sqlite3_bind_text(stmt, 3, client_name, -1, SQLITE_TRANSIENT);
        if (channel_id == NULL) {
            sqlite3_bind_null(stmt, 4);
        } else {
            sqlite3_bind_text(stmt, 4, channel_id, -1, SQLITE_TRANSIENT);
        }
        if (remote_address == NULL) {
            sqlite3_bind_null(stmt, 5);
        } else {
            sqlite3_bind_text(stmt, 5, remote_address, -1, SQLITE_TRANSIENT);
        }
        sqlite3_bind_int(stmt, 6, success ? 1 : 0);
        if (failure_reason == NULL) {
            sqlite3_bind_null(stmt, 7);
        } else {
            sqlite3_bind_text(stmt, 7, failure_reason, -1, SQLITE_TRANSIENT);
        }
        if (disconnect_reason == NULL) {
            sqlite3_bind_null(stmt, 8);
        } else {
            sqlite3_bind_text(stmt, 8, disconnect_reason, -1, SQLITE_TRANSIENT);
        }
        sqlite3_bind_text(stmt, 9, connected_at, -1, SQLITE_TRANSIENT);
        if (disconnected_at == NULL) {
            sqlite3_bind_null(stmt, 10);
        } else {
            sqlite3_bind_text(stmt, 10, disconnected_at, -1, SQLITE_TRANSIENT);
        }
        if (sqlite3_step(stmt) == SQLITE_DONE) {
            rc = 0;
            if (record_id != NULL) {
                *record_id = sqlite3_last_insert_rowid(db);
            }
        } else {
            rc = -1;
        }
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

int st_storage_mark_connection_disconnected(const char *path,
                                            long long id,
                                            const char *disconnect_reason,
                                            const char *disconnected_at)
{
    if (id <= 0) {
        return -1;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
                                "UPDATE connection_record SET disconnect_reason=?, disconnected_at=? WHERE id=?",
                                -1,
                                &stmt,
                                NULL);
    if (rc == SQLITE_OK) {
        if (disconnect_reason == NULL) {
            sqlite3_bind_null(stmt, 1);
        } else {
            sqlite3_bind_text(stmt, 1, disconnect_reason, -1, SQLITE_TRANSIENT);
        }
        if (disconnected_at == NULL) {
            sqlite3_bind_null(stmt, 2);
        } else {
            sqlite3_bind_text(stmt, 2, disconnected_at, -1, SQLITE_TRANSIENT);
        }
        sqlite3_bind_int64(stmt, 3, id);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

int st_storage_close_open_connections(const char *path,
                                      const char *disconnect_reason,
                                      const char *disconnected_at,
                                      int *closed_count)
{
    if (closed_count != NULL) {
        *closed_count = 0;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    /* A reason already stamped on an open row is kept, as Java and Go do; only the end time is missing. */
    int rc = sqlite3_prepare_v2(db,
        "UPDATE connection_record SET disconnected_at = ?, "
        "disconnect_reason = COALESCE(NULLIF(disconnect_reason, ''), ?) "
        "WHERE disconnected_at IS NULL OR disconnected_at = ''",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, disconnected_at == NULL ? "" : disconnected_at, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, disconnect_reason == NULL ? "" : disconnect_reason, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        if (rc == 0 && closed_count != NULL) {
            *closed_count = sqlite3_changes(db);
        }
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

static int append_connection_filters(sqlite3 *db,
                                     sqlite3_stmt *stmt,
                                     long long client_id,
                                     int success_filter,
                                     const char *from,
                                     const char *to,
                                     int *index)
{
    (void)db;
    if (client_id > 0) {
        sqlite3_bind_int64(stmt, (*index)++, client_id);
    }
    if (success_filter == 0 || success_filter == 1) {
        sqlite3_bind_int(stmt, (*index)++, success_filter);
    }
    if (from != NULL && *from != '\0') {
        sqlite3_bind_text(stmt, (*index)++, from, -1, SQLITE_TRANSIENT);
    }
    if (to != NULL && *to != '\0') {
        sqlite3_bind_text(stmt, (*index)++, to, -1, SQLITE_TRANSIENT);
    }
    return 0;
}

static int build_connection_where(char *where,
                                  size_t where_len,
                                  long long client_id,
                                  int success_filter,
                                  const char *from,
                                  const char *to)
{
    int written = snprintf(where, where_len, " WHERE 1=1");
    if (written < 0 || (size_t)written >= where_len) {
        return -1;
    }
    if (client_id > 0) {
        strncat(where, " AND client_id = ?", where_len - strlen(where) - 1U);
    }
    if (success_filter == 0 || success_filter == 1) {
        strncat(where, " AND success = ?", where_len - strlen(where) - 1U);
    }
    if (from != NULL && *from != '\0') {
        strncat(where, " AND connected_at >= ?", where_len - strlen(where) - 1U);
    }
    if (to != NULL && *to != '\0') {
        strncat(where, " AND connected_at <= ?", where_len - strlen(where) - 1U);
    }
    return 0;
}

static const char *normalize_tenant_id(const char *tenant_id)
{
    return tenant_id == NULL || *tenant_id == '\0' ? "default" : tenant_id;
}

static const char *normalize_owner_username(const char *owner_username)
{
    return owner_username == NULL || *owner_username == '\0' ? "" : owner_username;
}

static int append_visible_connection_filters(sqlite3_stmt *stmt,
                                             const char *tenant_id,
                                             const char *owner_username,
                                             int include_all_clients,
                                             long long client_id,
                                             int success_filter,
                                             const char *from,
                                             const char *to,
                                             int *index)
{
    sqlite3_bind_text(stmt, (*index)++, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
    if (!include_all_clients) {
        sqlite3_bind_text(stmt, (*index)++, normalize_owner_username(owner_username), -1, SQLITE_TRANSIENT);
    }
    if (client_id > 0) {
        sqlite3_bind_int64(stmt, (*index)++, client_id);
    }
    if (success_filter == 0 || success_filter == 1) {
        sqlite3_bind_int(stmt, (*index)++, success_filter);
    }
    if (from != NULL && *from != '\0') {
        sqlite3_bind_text(stmt, (*index)++, from, -1, SQLITE_TRANSIENT);
    }
    if (to != NULL && *to != '\0') {
        sqlite3_bind_text(stmt, (*index)++, to, -1, SQLITE_TRANSIENT);
    }
    return 0;
}

static int build_visible_connection_where(char *where,
                                          size_t where_len,
                                          const char *record_alias,
                                          int include_all_clients,
                                          long long client_id,
                                          int success_filter,
                                          const char *from,
                                          const char *to)
{
    int written = snprintf(where,
                           where_len,
                           " WHERE COALESCE(NULLIF(%s.tenant_id, ''), c.tenant_id, 'default') = ?%s",
                           record_alias,
                           include_all_clients ? "" : " AND c.owner_username = ?");
    if (written < 0 || (size_t)written >= where_len) {
        return -1;
    }
    if (client_id > 0) {
        strncat(where, " AND ", where_len - strlen(where) - 1U);
        strncat(where, record_alias, where_len - strlen(where) - 1U);
        strncat(where, ".client_id = ?", where_len - strlen(where) - 1U);
    }
    if (success_filter == 0 || success_filter == 1) {
        strncat(where, " AND ", where_len - strlen(where) - 1U);
        strncat(where, record_alias, where_len - strlen(where) - 1U);
        strncat(where, ".success = ?", where_len - strlen(where) - 1U);
    }
    if (from != NULL && *from != '\0') {
        strncat(where, " AND ", where_len - strlen(where) - 1U);
        strncat(where, record_alias, where_len - strlen(where) - 1U);
        strncat(where, ".connected_at >= ?", where_len - strlen(where) - 1U);
    }
    if (to != NULL && *to != '\0') {
        strncat(where, " AND ", where_len - strlen(where) - 1U);
        strncat(where, record_alias, where_len - strlen(where) - 1U);
        strncat(where, ".connected_at <= ?", where_len - strlen(where) - 1U);
    }
    return 0;
}

int st_storage_list_connections(const char *path,
                                long long client_id,
                                int success_filter,
                                const char *from,
                                const char *to,
                                int page,
                                int size,
                                st_storage_connection *connections,
                                size_t max_connections,
                                size_t *connection_count,
                                long long *total_count)
{
    *connection_count = 0;
    *total_count = 0;
    if (page < 0) {
        page = 0;
    }
    if (size <= 0) {
        size = 100;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    char where[256];
    if (build_connection_where(where, sizeof(where), client_id, success_filter, from, to) != 0) {
        sqlite3_close(db);
        return -1;
    }
    char sql[768];
    int written = snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM connection_record%s", where);
    if (written < 0 || (size_t)written >= sizeof(sql)) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    int bind_index = 1;
    append_connection_filters(db, stmt, client_id, success_filter, from, to, &bind_index);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        *total_count = sqlite3_column_int64(stmt, 0);
        rc = SQLITE_DONE;
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        sqlite3_close(db);
        return -1;
    }

    written = snprintf(sql,
                       sizeof(sql),
                       "SELECT id, COALESCE(NULLIF(tenant_id, ''), 'default'), client_id, client_name, channel_id, remote_address, success, reason, "
                       "disconnect_reason, connected_at, disconnected_at FROM connection_record%s "
                       "ORDER BY id DESC LIMIT ? OFFSET ?",
                       where);
    if (written < 0 || (size_t)written >= sizeof(sql)) {
        sqlite3_close(db);
        return -1;
    }
    rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    bind_index = 1;
    append_connection_filters(db, stmt, client_id, success_filter, from, to, &bind_index);
    sqlite3_bind_int(stmt, bind_index++, size);
    sqlite3_bind_int64(stmt, bind_index, (sqlite3_int64)page * size);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (*connection_count >= max_connections || scan_connection(stmt, &connections[*connection_count]) != 0) {
            sqlite3_finalize(stmt);
            sqlite3_close(db);
            return -1;
        }
        ++*connection_count;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE ? 0 : -1;
}

int st_storage_list_connections_visible(const char *path,
                                        long long client_id,
                                        int success_filter,
                                        const char *from,
                                        const char *to,
                                        const char *tenant_id,
                                        const char *owner_username,
                                        int include_all_clients,
                                        int page,
                                        int size,
                                        st_storage_connection *connections,
                                        size_t max_connections,
                                        size_t *connection_count,
                                        long long *total_count)
{
    *connection_count = 0;
    *total_count = 0;
    if (page < 0) {
        page = 0;
    }
    if (size <= 0) {
        size = 100;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    char where[384];
    if (build_visible_connection_where(where,
                                       sizeof(where),
                                       "r",
                                       include_all_clients,
                                       client_id,
                                       success_filter,
                                       from,
                                       to) != 0) {
        sqlite3_close(db);
        return -1;
    }
    /*
     * Java filters an administrator's view by the record's tenant only, so records whose client was
     * deleted, and failed logins under names no account has, stay listed (and counted); a record
     * without a tenant takes it from the client of that name. Everyone else sees the records whose
     * clientId is a client they own (Java's clientId IN visibleClientIds): a failed login recorded
     * under an owned client's name but without its id is not among them.
     */
    const char *client_join = include_all_clients
        ? "LEFT JOIN client_account c ON c.rowid = r.client_id OR "
          "(r.client_id IS NULL AND c.client_name = r.client_name "
          "AND c.tenant_id = COALESCE(NULLIF(r.tenant_id, ''), c.tenant_id, 'default'))"
        : "JOIN client_account c ON c.rowid = r.client_id";
    char sql[1024];
    int written = snprintf(sql,
                           sizeof(sql),
                           "SELECT COUNT(*) FROM connection_record r %s%s",
                           client_join,
                           where);
    if (written < 0 || (size_t)written >= sizeof(sql)) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    int bind_index = 1;
    append_visible_connection_filters(stmt,
                                      tenant_id,
                                      owner_username,
                                      include_all_clients,
                                      client_id,
                                      success_filter,
                                      from,
                                      to,
                                      &bind_index);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        *total_count = sqlite3_column_int64(stmt, 0);
        rc = SQLITE_DONE;
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        sqlite3_close(db);
        return -1;
    }

    written = snprintf(sql,
                       sizeof(sql),
                       "SELECT r.id, COALESCE(NULLIF(r.tenant_id, ''), c.tenant_id, 'default'), "
                       "r.client_id, r.client_name, r.channel_id, r.remote_address, "
                       "r.success, r.reason, r.disconnect_reason, r.connected_at, r.disconnected_at "
                       "FROM connection_record r %s%s "
                       "ORDER BY r.id DESC LIMIT ? OFFSET ?",
                       client_join,
                       where);
    if (written < 0 || (size_t)written >= sizeof(sql)) {
        sqlite3_close(db);
        return -1;
    }
    rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    bind_index = 1;
    append_visible_connection_filters(stmt,
                                      tenant_id,
                                      owner_username,
                                      include_all_clients,
                                      client_id,
                                      success_filter,
                                      from,
                                      to,
                                      &bind_index);
    sqlite3_bind_int(stmt, bind_index++, size);
    sqlite3_bind_int64(stmt, bind_index, (sqlite3_int64)page * size);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (*connection_count >= max_connections || scan_connection(stmt, &connections[*connection_count]) != 0) {
            sqlite3_finalize(stmt);
            sqlite3_close(db);
            return -1;
        }
        ++*connection_count;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE ? 0 : -1;
}

/*
 * Java ConnectionArchiveService.archive: detail rows older than the cutoff are rolled up into one
 * row per client and natural month (stat_date holds "yyyy-MM"), added to what earlier runs
 * archived, and deleted, all in one transaction so a month is never counted twice.
 */
int st_storage_archive_connections(const char *path, const char *before_timestamp)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO connection_stat(client_id, client_name, stat_date, success_count, failure_count, updated_at) "
        "SELECT MAX(client_id), client_name, substr(connected_at, 1, 7), "
        "SUM(CASE WHEN success = 1 THEN 1 ELSE 0 END), "
        "SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END), "
        "CURRENT_TIMESTAMP "
        "FROM connection_record WHERE connected_at < ? "
        "GROUP BY client_name, substr(connected_at, 1, 7) "
        "ON CONFLICT(client_name, stat_date) DO UPDATE SET "
        "client_id = COALESCE(connection_stat.client_id, excluded.client_id), "
        "success_count = success_count + excluded.success_count, "
        "failure_count = failure_count + excluded.failure_count, "
        "updated_at = excluded.updated_at",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, before_timestamp, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    if (rc == 0) {
        rc = sqlite3_prepare_v2(db,
            "DELETE FROM connection_record WHERE connected_at < ?",
            -1,
            &stmt,
            NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, before_timestamp, -1, SQLITE_TRANSIENT);
            rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        } else {
            rc = -1;
        }
        sqlite3_finalize(stmt);
    }
    if (rc == 0) rc = exec_sql(db, "COMMIT");
    else (void)exec_sql(db, "ROLLBACK");
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

int st_storage_connection_archive_cutoff(int retention_days, long long now_epoch_seconds, char out[11])
{
    if (retention_days <= 0 || out == NULL) return -1;
    /* LocalDate.now(UTC).minusDays(retention_days), converted with the civil-from-days algorithm. */
    long long day = now_epoch_seconds / 86400LL - (now_epoch_seconds % 86400LL < 0 ? 1 : 0)
        - (long long)retention_days + 719468LL;
    long long era = (day >= 0 ? day : day - 146096LL) / 146097LL;
    long long day_of_era = day - era * 146097LL;
    long long year_of_era = (day_of_era - day_of_era / 1460LL + day_of_era / 36524LL
                             - day_of_era / 146096LL) / 365LL;
    long long day_of_year = day_of_era - (365LL * year_of_era + year_of_era / 4LL - year_of_era / 100LL);
    long long month_index = (5LL * day_of_year + 2LL) / 153LL;
    long long day_of_month = day_of_year - (153LL * month_index + 2LL) / 5LL + 1LL;
    long long month = month_index < 10LL ? month_index + 3LL : month_index - 9LL;
    long long year = year_of_era + era * 400LL + (month <= 2LL ? 1LL : 0LL);
    if (year < 0 || year > 9999) return -1;
    const long long fields[3] = {year, month, day_of_month};
    const int widths[3] = {4, 2, 2};
    size_t position = 0U;
    for (int field = 0; field < 3; ++field) {
        if (field > 0) out[position++] = '-';
        long long value = fields[field];
        for (int digit = widths[field] - 1; digit >= 0; --digit) {
            out[position + (size_t)digit] = (char)('0' + value % 10LL);
            value /= 10LL;
        }
        position += (size_t)widths[field];
    }
    out[position] = '\0';
    return 0;
}

int st_storage_archive_expired_connections(const char *path, int retention_days, long long now)
{
    char cutoff[11];
    if (retention_days <= 0) return 0;
    if (st_storage_connection_archive_cutoff(retention_days, now, cutoff) != 0) return -1;
    return st_storage_archive_connections(path, cutoff);
}

int st_storage_load_connection_stat(const char *path,
                                    const char *client_name,
                                    const char *stat_date,
                                    int *success_count,
                                    int *failure_count)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT success_count, failure_count FROM connection_stat "
        "WHERE client_name = ? AND stat_date = ?",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, stat_date, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        sqlite3_close(db);
        return -1;
    }
    *success_count = sqlite3_column_int(stmt, 0);
    *failure_count = sqlite3_column_int(stmt, 1);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return 0;
}

int st_storage_list_connection_stats(const char *path,
                                     const char *client_name,
                                     int limit,
                                     st_storage_connection_stat *stats,
                                     size_t max_stats,
                                     size_t *stat_count)
{
    *stat_count = 0;
    if (limit <= 0) {
        limit = 100;
    } else if (limit > 500) {
        limit = 500;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    int has_client_filter = client_name != NULL && *client_name != '\0';
    const char *sql = has_client_filter
        ? "SELECT id, client_id, client_name, stat_date, success_count, failure_count, "
          "(success_count + failure_count), updated_at FROM connection_stat "
          "WHERE client_name = ? ORDER BY stat_date DESC, client_name ASC LIMIT ?"
        : "SELECT id, client_id, client_name, stat_date, success_count, failure_count, "
          "(success_count + failure_count), updated_at FROM connection_stat "
          "ORDER BY stat_date DESC, client_name ASC LIMIT ?";
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    int bind_index = 1;
    if (has_client_filter) {
        sqlite3_bind_text(stmt, bind_index++, client_name, -1, SQLITE_TRANSIENT);
    }
    sqlite3_bind_int(stmt, bind_index, limit);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (*stat_count >= max_stats || scan_connection_stat(stmt, &stats[*stat_count]) != 0) {
            sqlite3_finalize(stmt);
            sqlite3_close(db);
            return -1;
        }
        ++*stat_count;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE ? 0 : -1;
}

int st_storage_list_connection_stats_visible(const char *path,
                                             const char *client_name,
                                             const char *tenant_id,
                                             const char *owner_username,
                                             int include_all_clients,
                                             int limit,
                                             st_storage_connection_stat *stats,
                                             size_t max_stats,
                                             size_t *stat_count)
{
    *stat_count = 0;
    if (limit <= 0) {
        limit = 100;
    } else if (limit > 500) {
        limit = 500;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    int has_client_filter = client_name != NULL && *client_name != '\0';
    char sql[1024];
    int written = snprintf(sql,
                           sizeof(sql),
                           "SELECT s.id, s.client_id, s.client_name, s.stat_date, s.success_count, "
                           "s.failure_count, (s.success_count + s.failure_count), s.updated_at "
                           "FROM connection_stat s "
                           "JOIN client_account c ON c.rowid = s.client_id OR "
                           "(s.client_id IS NULL AND c.client_name = s.client_name) "
                           "WHERE c.tenant_id = ?%s%s "
                           "ORDER BY s.stat_date DESC, s.client_name ASC LIMIT ?",
                           include_all_clients ? "" : " AND c.owner_username = ?",
                           has_client_filter ? " AND s.client_name = ?" : "");
    if (written < 0 || (size_t)written >= sizeof(sql)) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    int bind_index = 1;
    sqlite3_bind_text(stmt, bind_index++, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
    if (!include_all_clients) {
        sqlite3_bind_text(stmt, bind_index++, normalize_owner_username(owner_username), -1, SQLITE_TRANSIENT);
    }
    if (has_client_filter) {
        sqlite3_bind_text(stmt, bind_index++, client_name, -1, SQLITE_TRANSIENT);
    }
    sqlite3_bind_int(stmt, bind_index, limit);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (*stat_count >= max_stats || scan_connection_stat(stmt, &stats[*stat_count]) != 0) {
            sqlite3_finalize(stmt);
            sqlite3_close(db);
            return -1;
        }
        ++*stat_count;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE ? 0 : -1;
}

int st_storage_record_traffic_usage(const char *path,
                                    long long client_id,
                                    const char *client_name,
                                    const char *usage_date,
                                    long long upload_bytes,
                                    long long download_bytes)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO traffic_usage(client_id, client_name, usage_date, upload_bytes, download_bytes, updated_at, "
        "tenant_id) "
        "VALUES(?1,?2,?3,?4,?5,CURRENT_TIMESTAMP,(SELECT tenant_id FROM client_account WHERE client_name = ?2)) "
        "ON CONFLICT(client_name, usage_date) DO UPDATE SET "
        "client_id = COALESCE(traffic_usage.client_id, excluded.client_id), "
        "tenant_id = COALESCE(traffic_usage.tenant_id, excluded.tenant_id), "
        "upload_bytes = upload_bytes + excluded.upload_bytes, "
        "download_bytes = download_bytes + excluded.download_bytes, "
        "updated_at = excluded.updated_at",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        if (client_id > 0) {
            sqlite3_bind_int64(stmt, 1, client_id);
        } else {
            sqlite3_bind_null(stmt, 1);
        }
        sqlite3_bind_text(stmt, 2, client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, usage_date, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 4, upload_bytes);
        sqlite3_bind_int64(stmt, 5, download_bytes);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

int st_storage_list_traffic_usage(const char *path,
                                  long long client_id,
                                  int limit,
                                  st_storage_traffic_usage *items,
                                  size_t max_items,
                                  size_t *item_count)
{
    *item_count = 0;
    if (limit <= 0) {
        limit = 100;
    } else if (limit > 1000) {
        limit = 100;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    const char *sql = client_id > 0
        ? "SELECT id, client_id, client_name, usage_date, upload_bytes, download_bytes, updated_at "
          "FROM traffic_usage WHERE client_id = ? ORDER BY usage_date DESC, id DESC LIMIT ?"
        : "SELECT id, client_id, client_name, usage_date, upload_bytes, download_bytes, updated_at "
          "FROM traffic_usage ORDER BY usage_date DESC, id DESC LIMIT ?";
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    int bind_index = 1;
    if (client_id > 0) {
        sqlite3_bind_int64(stmt, bind_index++, client_id);
    }
    sqlite3_bind_int(stmt, bind_index, limit);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (*item_count >= max_items || scan_traffic_usage(stmt, &items[*item_count]) != 0) {
            sqlite3_finalize(stmt);
            sqlite3_close(db);
            return -1;
        }
        ++*item_count;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE ? 0 : -1;
}

int st_storage_list_traffic_usage_visible(const char *path,
                                          long long client_id,
                                          const char *tenant_id,
                                          const char *owner_username,
                                          int include_all_clients,
                                          int limit,
                                          st_storage_traffic_usage *items,
                                          size_t max_items,
                                          size_t *item_count)
{
    *item_count = 0;
    if (limit <= 0) {
        limit = 100;
    } else if (limit > 1000) {
        limit = 100;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    /* An administrator reads the tenant's rows (Java findByTenantId…), deleted clients' included;
     * anyone else the rows of the clients they own. */
    char sql[1024];
    int written = snprintf(sql,
                           sizeof(sql),
                           "SELECT t.id, t.client_id, t.client_name, t.usage_date, "
                           "t.upload_bytes, t.download_bytes, t.updated_at "
                           "FROM traffic_usage t %s%s "
                           "ORDER BY t.usage_date DESC, t.id DESC LIMIT ?",
                           include_all_clients
                               ? "WHERE t.tenant_id = ?"
                               : "JOIN client_account c ON c.rowid = t.client_id OR "
                                 "(t.client_id IS NULL AND c.client_name = t.client_name) "
                                 "WHERE c.tenant_id = ? AND c.owner_username = ?",
                           client_id > 0 ? " AND t.client_id = ?" : "");
    if (written < 0 || (size_t)written >= sizeof(sql)) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    int bind_index = 1;
    sqlite3_bind_text(stmt, bind_index++, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
    if (!include_all_clients) {
        sqlite3_bind_text(stmt, bind_index++, normalize_owner_username(owner_username), -1, SQLITE_TRANSIENT);
    }
    if (client_id > 0) {
        sqlite3_bind_int64(stmt, bind_index++, client_id);
    }
    sqlite3_bind_int(stmt, bind_index, limit);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (*item_count >= max_items || scan_traffic_usage(stmt, &items[*item_count]) != 0) {
            sqlite3_finalize(stmt);
            sqlite3_close(db);
            return -1;
        }
        ++*item_count;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE ? 0 : -1;
}

int st_storage_record_resource_traffic_usage(const char *path,
                                             long long client_id,
                                             const char *client_name,
                                             const char *resource_type,
                                             const char *resource_key,
                                             long long resource_id,
                                             const char *resource_name,
                                             const char *usage_date,
                                             long long upload_bytes,
                                             long long download_bytes)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO resource_traffic_usage(client_id, client_name, resource_type, resource_key, resource_id, "
        "resource_name, usage_date, upload_bytes, download_bytes, updated_at, tenant_id) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,CURRENT_TIMESTAMP,"
        "(SELECT tenant_id FROM client_account WHERE client_name = ?2)) "
        "ON CONFLICT(client_name, resource_type, resource_key, usage_date) DO UPDATE SET "
        "client_id = COALESCE(resource_traffic_usage.client_id, excluded.client_id), "
        "tenant_id = COALESCE(resource_traffic_usage.tenant_id, excluded.tenant_id), "
        "resource_id = COALESCE(resource_traffic_usage.resource_id, excluded.resource_id), "
        "resource_name = excluded.resource_name, "
        "upload_bytes = upload_bytes + excluded.upload_bytes, "
        "download_bytes = download_bytes + excluded.download_bytes, "
        "updated_at = excluded.updated_at",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        if (client_id > 0) {
            sqlite3_bind_int64(stmt, 1, client_id);
        } else {
            sqlite3_bind_null(stmt, 1);
        }
        sqlite3_bind_text(stmt, 2, client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, resource_type, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, resource_key, -1, SQLITE_TRANSIENT);
        if (resource_id > 0) {
            sqlite3_bind_int64(stmt, 5, resource_id);
        } else {
            sqlite3_bind_null(stmt, 5);
        }
        if (resource_name == NULL) {
            sqlite3_bind_null(stmt, 6);
        } else {
            sqlite3_bind_text(stmt, 6, resource_name, -1, SQLITE_TRANSIENT);
        }
        sqlite3_bind_text(stmt, 7, usage_date, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 8, upload_bytes);
        sqlite3_bind_int64(stmt, 9, download_bytes);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

int st_storage_list_resource_traffic_usage(const char *path,
                                           const char *resource_type,
                                           long long client_id,
                                           int limit,
                                           st_storage_resource_traffic_usage *items,
                                           size_t max_items,
                                           size_t *item_count)
{
    *item_count = 0;
    if (limit <= 0) {
        limit = 200;
    } else if (limit > 1000) {
        limit = 200;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    char sql[512];
    int written = snprintf(sql,
                           sizeof(sql),
                           "SELECT id, client_id, client_name, resource_type, resource_key, resource_id, "
                           "resource_name, usage_date, upload_bytes, download_bytes, updated_at "
                           "FROM resource_traffic_usage WHERE 1=1%s%s "
                           "ORDER BY usage_date DESC, id DESC LIMIT ?",
                           client_id > 0 ? " AND client_id = ?" : "",
                           resource_type != NULL && *resource_type != '\0' ? " AND resource_type = ?" : "");
    if (written < 0 || (size_t)written >= sizeof(sql)) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    int bind_index = 1;
    if (client_id > 0) {
        sqlite3_bind_int64(stmt, bind_index++, client_id);
    }
    if (resource_type != NULL && *resource_type != '\0') {
        sqlite3_bind_text(stmt, bind_index++, resource_type, -1, SQLITE_TRANSIENT);
    }
    sqlite3_bind_int(stmt, bind_index, limit);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (*item_count >= max_items || scan_resource_traffic_usage(stmt, &items[*item_count]) != 0) {
            sqlite3_finalize(stmt);
            sqlite3_close(db);
            return -1;
        }
        ++*item_count;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE ? 0 : -1;
}

int st_storage_list_resource_traffic_usage_visible(const char *path,
                                                   const char *resource_type,
                                                   long long client_id,
                                                   const char *tenant_id,
                                                   const char *owner_username,
                                                   int include_all_clients,
                                                   int limit,
                                                   st_storage_resource_traffic_usage *items,
                                                   size_t max_items,
                                                   size_t *item_count)
{
    *item_count = 0;
    if (limit <= 0) {
        limit = 200;
    } else if (limit > 1000) {
        limit = 200;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    int has_type_filter = resource_type != NULL && *resource_type != '\0';
    /* As st_storage_list_traffic_usage_visible. */
    char sql[1200];
    int written = snprintf(sql,
                           sizeof(sql),
                           "SELECT r.id, r.client_id, r.client_name, r.resource_type, r.resource_key, "
                           "r.resource_id, r.resource_name, r.usage_date, r.upload_bytes, "
                           "r.download_bytes, r.updated_at "
                           "FROM resource_traffic_usage r %s%s%s "
                           "ORDER BY r.usage_date DESC, r.id DESC LIMIT ?",
                           include_all_clients
                               ? "WHERE r.tenant_id = ?"
                               : "JOIN client_account c ON c.rowid = r.client_id OR "
                                 "(r.client_id IS NULL AND c.client_name = r.client_name) "
                                 "WHERE c.tenant_id = ? AND c.owner_username = ?",
                           client_id > 0 ? " AND r.client_id = ?" : "",
                           has_type_filter ? " AND r.resource_type = ?" : "");
    if (written < 0 || (size_t)written >= sizeof(sql)) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    int bind_index = 1;
    sqlite3_bind_text(stmt, bind_index++, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
    if (!include_all_clients) {
        sqlite3_bind_text(stmt, bind_index++, normalize_owner_username(owner_username), -1, SQLITE_TRANSIENT);
    }
    if (client_id > 0) {
        sqlite3_bind_int64(stmt, bind_index++, client_id);
    }
    if (has_type_filter) {
        sqlite3_bind_text(stmt, bind_index++, resource_type, -1, SQLITE_TRANSIENT);
    }
    sqlite3_bind_int(stmt, bind_index, limit);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (*item_count >= max_items || scan_resource_traffic_usage(stmt, &items[*item_count]) != 0) {
            sqlite3_finalize(stmt);
            sqlite3_close(db);
            return -1;
        }
        ++*item_count;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE ? 0 : -1;
}

int st_storage_list_peer_mesh_acls_visible(const char *path,
                                           const char *tenant_id,
                                           const char *owner_username,
                                           int include_all_clients,
                                           st_storage_peer_mesh_acl **acls,
                                           size_t *acl_count)
{
    *acls = NULL;
    *acl_count = 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    char sql[512];
    int written = snprintf(sql,
                           sizeof(sql),
                           "SELECT id, tenant_id, owner_username, source_client_id, source_client_name, "
                            "target_client_id, target_client_name, allowed, direction, created_at, updated_at "
                           "FROM peer_mesh_acl WHERE tenant_id COLLATE BINARY = ?%s ORDER BY id DESC",
                           include_all_clients ? "" : " AND owner_username COLLATE BINARY = ?");
    if (written < 0 || (size_t)written >= sizeof(sql)) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
    if (!include_all_clients) {
        sqlite3_bind_text(stmt, 2, normalize_owner_username(owner_username), -1, SQLITE_TRANSIENT);
    }
    st_storage_peer_mesh_acl *items = NULL;
    size_t count = 0U;
    size_t capacity = 0U;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (storage_reserve((void **)&items, count, &capacity, sizeof(*items)) != 0
            || scan_peer_mesh_acl(stmt, &items[count]) != 0) {
            rc = SQLITE_ERROR;
            break;
        }
        ++count;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    if (rc != SQLITE_DONE) {
        free(items);
        return -1;
    }
    *acls = items;
    *acl_count = count;
    return 0;
}

static int read_peer_mesh_device(sqlite3 *db,
                                 const char *tenant_id,
                                 long long client_id,
                                 st_storage_peer_mesh_device *device)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
                                "SELECT id, tenant_id, owner_username, client_id, client_name, enabled, "
                                "virtual_ip, cidr, public_key, nat_type, nat_mapping_behavior, "
                                "nat_filtering_behavior, nat_behavior_discovery, last_endpoint, virtual_device_mode, "
                                "virtual_device_name, virtual_device_status, virtual_device_error, "
                                "virtual_device_updated_at, last_seen_at, updated_at "
                                "FROM peer_mesh_device WHERE tenant_id = ? AND client_id = ?",
                                -1,
                                &stmt,
                                NULL);
    if (rc != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, client_id);
    rc = sqlite3_step(stmt);
    int ok = rc == SQLITE_ROW && device != NULL && scan_peer_mesh_device(stmt, device) == 0;
    sqlite3_finalize(stmt);
    return ok ? 0 : -1;
}

static uint32_t peer_mesh_java_string_hash(const char *value)
{
    uint32_t hash = 0U;
    const unsigned char *cursor = (const unsigned char *)(value == NULL ? "" : value);
    while (*cursor != '\0') {
        uint32_t codepoint;
        if (*cursor < 0x80U) {
            codepoint = *cursor++;
        } else if ((*cursor & 0xe0U) == 0xc0U && cursor[1] != '\0') {
            codepoint = ((uint32_t)(cursor[0] & 0x1fU) << 6U) | (uint32_t)(cursor[1] & 0x3fU);
            cursor += 2;
        } else if ((*cursor & 0xf0U) == 0xe0U && cursor[1] != '\0' && cursor[2] != '\0') {
            codepoint = ((uint32_t)(cursor[0] & 0x0fU) << 12U)
                | ((uint32_t)(cursor[1] & 0x3fU) << 6U) | (uint32_t)(cursor[2] & 0x3fU);
            cursor += 3;
        } else if ((*cursor & 0xf8U) == 0xf0U
                   && cursor[1] != '\0' && cursor[2] != '\0' && cursor[3] != '\0') {
            codepoint = ((uint32_t)(cursor[0] & 0x07U) << 18U)
                | ((uint32_t)(cursor[1] & 0x3fU) << 12U)
                | ((uint32_t)(cursor[2] & 0x3fU) << 6U) | (uint32_t)(cursor[3] & 0x3fU);
            cursor += 4;
        } else {
            codepoint = *cursor++;
        }
        if (codepoint <= 0xffffU) {
            hash = hash * 31U + codepoint;
        } else {
            codepoint -= 0x10000U;
            hash = hash * 31U + (0xd800U + (codepoint >> 10U));
            hash = hash * 31U + (0xdc00U + (codepoint & 0x3ffU));
        }
    }
    return hash;
}

static int peer_mesh_allocate_virtual_ip(sqlite3 *db,
                                         const st_storage_client *client,
                                         const char *cidr,
                                         char out[64])
{
    char cidr_copy[64];
    if (db == NULL || client == NULL || cidr == NULL || strlen(cidr) >= sizeof(cidr_copy)) return -1;
    strcpy(cidr_copy, cidr);
    char *slash = strrchr(cidr_copy, '/');
    if (slash == NULL) return -1;
    *slash++ = '\0';
    char *end = NULL;
    long prefix = strtol(slash, &end, 10);
    struct in_addr address;
    if (end == slash || *end != '\0' || prefix < 1 || prefix > 30
        || inet_pton(AF_INET, cidr_copy, &address) != 1) return -1;
    uint64_t capacity = 1ULL << (32U - (unsigned int)prefix);
    uint32_t mask = UINT32_MAX << (32U - (unsigned int)prefix);
    uint32_t base = ntohl(address.s_addr) & mask;
    uint64_t usable = capacity - 2U;

    char identity[512];
    int written = snprintf(identity, sizeof(identity), "%s:%s:%lld",
                           normalize_tenant_id(client->tenant_id),
                           normalize_owner_username(client->owner_username), client->id);
    if (written < 0 || (size_t)written >= sizeof(identity)) return -1;
    uint32_t raw_hash = peer_mesh_java_string_hash(identity);
    uint64_t seed = (raw_hash & 0x80000000U) != 0U
        ? (uint64_t)(0U - raw_hash) : (uint64_t)raw_hash;

    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT 1 FROM peer_mesh_device WHERE tenant_id=? AND virtual_ip=? LIMIT 1",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;
    for (uint64_t i = 1U; i <= usable; ++i) {
        uint64_t host = ((seed + i) % usable) + 1U;
        struct in_addr candidate;
        candidate.s_addr = htonl(base + (uint32_t)host);
        if (inet_ntop(AF_INET, &candidate, out, 64) == NULL) break;
        sqlite3_reset(stmt);
        sqlite3_clear_bindings(stmt);
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(client->tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, out, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_DONE) {
            sqlite3_finalize(stmt);
            return 0;
        }
        if (rc != SQLITE_ROW) break;
    }
    sqlite3_finalize(stmt);
    return -1;
}

/* Called only with the current client row under the caller's database write transaction. */
static int ensure_peer_mesh_device_on_db(sqlite3 *db, const st_storage_client *client)
{
    const char *cidr = getenv("SPECUS_PEER_MESH_CIDR");
    if (cidr == NULL || *cidr == '\0') cidr = "100.96.0.0/11";
    char virtual_ip[64];
    st_storage_peer_mesh_device existing;
    if (read_peer_mesh_device(db, client->tenant_id, client->id, &existing) == 0
        && existing.virtual_ip[0] != '\0') {
        snprintf(virtual_ip, sizeof(virtual_ip), "%s", existing.virtual_ip);
    } else if (peer_mesh_allocate_virtual_ip(db, client, cidr, virtual_ip) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(
        db,
        "INSERT INTO peer_mesh_device(tenant_id, owner_username, client_id, client_name, enabled, "
        "virtual_ip, cidr, nat_type, virtual_device_mode, virtual_device_status, updated_at) "
        /* Nothing reported yet: Java leaves the NAT type and virtual device fields null. */
        "VALUES (?, ?, ?, ?, 0, ?, ?, '', '', '', CURRENT_TIMESTAMP) "
        "ON CONFLICT(tenant_id, client_id) DO UPDATE SET "
        "owner_username = excluded.owner_username, client_name = excluded.client_name, "
        "virtual_ip = CASE WHEN peer_mesh_device.virtual_ip IS NULL OR peer_mesh_device.virtual_ip='' "
        "THEN excluded.virtual_ip ELSE peer_mesh_device.virtual_ip END, "
        "cidr=excluded.cidr, updated_at=CURRENT_TIMESTAMP",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(client->tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, normalize_owner_username(client->owner_username), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 3, client->id);
        sqlite3_bind_text(stmt, 4, client->client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, virtual_ip, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 6, cidr, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    return rc;
}

/* The caller already owns BEGIN IMMEDIATE when mutation follows this check. Reading the
 * source in another connection, or only before waiting for the SQLite writer, is not authority. */
static int control_source_on_db(sqlite3 *db, const st_storage_control_source *source,
                                 long long client_id, const char *tenant_id)
{
    if (source == NULL || source->client_id <= 0 || source->session_id <= 0
        || source->client_id != client_id || tenant_id == NULL
        || !memchr(source->tenant_id, '\0', sizeof(source->tenant_id))
        || !memchr(source->client_name, '\0', sizeof(source->client_name))
        || !memchr(source->channel_id, '\0', sizeof(source->channel_id))
        || !memchr(source->token_hash, '\0', sizeof(source->token_hash))
        || !*source->tenant_id || !*source->client_name || !*source->channel_id
        || strlen(source->token_hash) != 64U || strcmp(source->tenant_id, tenant_id) != 0)
        return ST_STORAGE_CONTROL_SOURCE_RETIRED;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT c.enabled,k.enabled FROM specus_client_session s JOIN client_account c ON c.rowid=s.client_id "
        "JOIN specus_client_credential k ON k.id=s.credential_id "
        "WHERE s.id=? AND s.client_id=? AND s.tenant_id COLLATE BINARY=? "
        "AND s.channel_id COLLATE BINARY=? AND s.token_hash COLLATE BINARY=? AND s.status='NETTY_ONLINE' "
        "AND (s.expires_at='' OR s.expires_at>strftime('%Y-%m-%dT%H:%M:%SZ','now')) "
        "AND c.tenant_id COLLATE BINARY=s.tenant_id "
        "AND c.client_name COLLATE BINARY=? AND k.tenant_id COLLATE BINARY=s.tenant_id",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, source->session_id); sqlite3_bind_int64(stmt, 2, source->client_id);
        sqlite3_bind_text(stmt, 3, source->tenant_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, source->channel_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, source->token_hash, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 6, source->client_name, -1, SQLITE_TRANSIENT);
        int step = sqlite3_step(stmt);
        rc = step == SQLITE_ROW
            ? (sqlite3_column_int(stmt, 0) == 1 && sqlite3_column_int(stmt, 1) == 1
                ? 0 : ST_STORAGE_CONTROL_SOURCE_UNAVAILABLE)
            : step == SQLITE_DONE ? ST_STORAGE_CONTROL_SOURCE_RETIRED : -1;
    } else rc = -1;
    sqlite3_finalize(stmt);
    return rc;
}

int st_storage_control_source_validate(const char *path, const st_storage_control_source *source)
{
    if (source == NULL) return ST_STORAGE_CONTROL_SOURCE_RETIRED;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    int rc = control_source_on_db(db, source, source->client_id, source->tenant_id);
    sqlite3_close(db);
    return rc;
}

int st_storage_control_sources_validate(const char *path, const st_storage_control_source *sources,
                                        size_t count, int *results)
{
    if (count == 0U) return 0;
    if (count > ST_STORAGE_CONTROL_SOURCE_BATCH || sources == NULL || results == NULL) return -1;
    for (size_t i = 0; i < count; ++i) results[i] = -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    int rc = sqlite3_busy_timeout(db, 25) == SQLITE_OK
        && sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK ? 0 : -1;
    for (size_t i = 0; rc == 0 && i < count; ++i) {
        results[i] = control_source_on_db(db, &sources[i], sources[i].client_id, sources[i].tenant_id);
        if (results[i] == -1) rc = -1;
    }
    if (rc == 0 && sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) rc = -1;
    if (rc != 0) {
        (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        for (size_t i = 0; i < count; ++i) results[i] = -1;
    }
    sqlite3_close(db);
    return rc;
}

int st_storage_control_channel_unused(const char *path, const char *channel, int *unused)
{
    if (!unused || !channel) return -1;
    *unused = 0;
    sqlite3 *db = NULL; sqlite3_stmt *stmt = NULL;
    if (open_db(path, &db) != 0) return -1;
    int rc = sqlite3_prepare_v2(db,
        "SELECT NOT EXISTS(SELECT 1 FROM specus_client_session WHERE channel_id=?1 AND status='NETTY_ONLINE') "
        "AND NOT EXISTS(SELECT 1 FROM connection_record WHERE channel_id=?1 AND (disconnected_at IS NULL OR disconnected_at=''))",
        -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
    if (rc == 0) {
        sqlite3_bind_text(stmt, 1, channel, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) *unused = sqlite3_column_int(stmt, 0);
        else rc = -1;
    }
    sqlite3_finalize(stmt); sqlite3_close(db); return rc;
}

typedef struct { long long id; int valid; char channel[161]; } dead_control_candidate;
static int read_dead_control_page(const char *path, int audits, long long credential,
                                  long long excluded, long long after, long long *upper,
                                  dead_control_candidate rows[64], size_t *count)
{
    *count = 0;
    sqlite3 *db = NULL; sqlite3_stmt *stmt = NULL;
    if (open_db(path, &db) != 0) return -1;
    int rc = 0;
    if (*upper < 0) {
        rc = sqlite3_prepare_v2(db, audits ? "SELECT COALESCE(MAX(id),0) FROM connection_record"
            : "SELECT COALESCE(MAX(id),0) FROM specus_client_session", -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
        if (rc == 0 && sqlite3_step(stmt) == SQLITE_ROW) *upper = sqlite3_column_int64(stmt, 0);
        else rc = -1;
        sqlite3_finalize(stmt); stmt = NULL;
    }
    if (rc == 0) rc = sqlite3_prepare_v2(db, audits
        ? "SELECT id,COALESCE(channel_id,'') FROM connection_record WHERE id>?1 AND id<=?2 "
          "AND (disconnected_at IS NULL OR disconnected_at='') ORDER BY id LIMIT 64"
        : "SELECT id,COALESCE(channel_id,'') FROM specus_client_session WHERE id>?1 AND id<=?2 "
          "AND status='NETTY_ONLINE' AND (?3=0 OR credential_id=?3) AND id<>?4 ORDER BY id LIMIT 64",
        -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
    if (rc == 0) {
        sqlite3_bind_int64(stmt, 1, after); sqlite3_bind_int64(stmt, 2, *upper);
        if (!audits) { sqlite3_bind_int64(stmt, 3, credential); sqlite3_bind_int64(stmt, 4, excluded); }
        int step;
        while ((step = sqlite3_step(stmt)) == SQLITE_ROW && *count < 64U) {
            dead_control_candidate *row = &rows[(*count)++]; memset(row, 0, sizeof(*row));
            row->id = sqlite3_column_int64(stmt, 0);
            const char *channel = (const char *)sqlite3_column_text(stmt, 1);
            int bytes = sqlite3_column_bytes(stmt, 1);
            if (channel && bytes >= 0 && (size_t)bytes < sizeof(row->channel) && !memchr(channel, '\0', (size_t)bytes)) {
                memcpy(row->channel, channel, (size_t)bytes); row->valid = 1;
            }
        }
        if (step != SQLITE_DONE) rc = -1;
    }
    sqlite3_finalize(stmt); sqlite3_close(db); return rc;
}

static int reap_dead_control_row(const char *path, int audit_only, const dead_control_candidate *row,
                                 const char *now, const char *reason, int *closed)
{
    sqlite3 *db = NULL; sqlite3_stmt *stmt = NULL; int changed = 0;
    if (open_db(path, &db) != 0) return -1;
    int rc = exec_sql(db, "BEGIN IMMEDIATE");
    if (rc == 0 && !audit_only) {
        rc = sqlite3_prepare_v2(db, "UPDATE specus_client_session SET status='DISCONNECTED',"
            "disconnected_at=COALESCE(NULLIF(disconnected_at,''),?1) "
            "WHERE id=?2 AND status='NETTY_ONLINE' AND COALESCE(channel_id,'')=?3 COLLATE BINARY", -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
        if (rc == 0) {
            sqlite3_bind_text(stmt, 1, now, -1, SQLITE_TRANSIENT); sqlite3_bind_int64(stmt, 2, row->id);
            sqlite3_bind_text(stmt, 3, row->channel, -1, SQLITE_TRANSIENT);
            if (sqlite3_step(stmt) != SQLITE_DONE) rc = -1;
        }
        sqlite3_finalize(stmt); stmt = NULL;
    }
    if (rc == 0) rc = sqlite3_prepare_v2(db, audit_only
        ? "UPDATE connection_record SET disconnected_at=?1,disconnect_reason=COALESCE(NULLIF(disconnect_reason,''),?2) "
          "WHERE id=?4 AND COALESCE(channel_id,'')=?3 COLLATE BINARY AND (disconnected_at IS NULL OR disconnected_at='')"
        : "UPDATE connection_record SET disconnected_at=?1,disconnect_reason=COALESCE(NULLIF(disconnect_reason,''),?2) "
          "WHERE COALESCE(channel_id,'')=?3 COLLATE BINARY AND (disconnected_at IS NULL OR disconnected_at='')",
        -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
    if (rc == 0) {
        sqlite3_bind_text(stmt, 1, now, -1, SQLITE_TRANSIENT); sqlite3_bind_text(stmt, 2, reason, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, row->channel, -1, SQLITE_TRANSIENT);
        if (audit_only) sqlite3_bind_int64(stmt, 4, row->id);
        if (sqlite3_step(stmt) == SQLITE_DONE) changed = sqlite3_changes(db); else rc = -1;
    }
    sqlite3_finalize(stmt);
    if (rc == 0) rc = exec_sql(db, "COMMIT");
    if (rc != 0) (void)exec_sql(db, "ROLLBACK");
    sqlite3_close(db);
    if (rc == 0) {
        *closed += changed;
        int unused = 0;
        if (st_storage_control_channel_unused(path, row->channel, &unused) == 0 && unused)
            st_control_presence_forget_dead(path, row->channel);
    }
    return rc;
}

int st_storage_reap_dead_control_channels(const char *path, long long credential_id,
                                          long long exclude_session_id, const char *now,
                                          const char *reason, int *closed_audits)
{
    if (closed_audits) *closed_audits = 0;
    if (!now || !reason || credential_id < 0) return -1;
    int closed = 0;
    for (int audits = 0; audits < (credential_id == 0 ? 2 : 1); ++audits) {
        long long after = 0, upper = -1;
        for (;;) {
            dead_control_candidate rows[64]; size_t count = 0;
            if (read_dead_control_page(path, audits, credential_id, exclude_session_id, after, &upper, rows, &count) != 0) return -1;
            if (!count) break;
            /* The entire native read is closed before any filesystem probe. No registry lock,
             * socket wait or advisory lock wait is taken while owning a SQLite transaction. */
            for (size_t i = 0; i < count; ++i) {
                after = rows[i].id;
                if (!rows[i].valid || st_control_presence_probe(path, rows[i].channel) != ST_CONTROL_PRESENCE_DEAD) continue;
                if (reap_dead_control_row(path, audits, &rows[i], now, reason, &closed) != 0) return -1;
            }
            if (after >= upper) break;
        }
    }
    if (closed_audits) *closed_audits = closed;
    return 0;
}

static int peer_control_write_check(sqlite3 *db, const st_storage_control_source *control,
                                     long long client_id, const char *tenant_id)
{
    if (control == NULL) return 0; /* Only explicit pre-existing trusted service entrypoints. */
    return control_source_on_db(db, control, client_id, tenant_id);
}

/* A trigger may change authority within our own transaction. Roll it all back, but do not
 * classify a rolled-back change as permanent retirement of the physical CONTROL. */
static int peer_control_write_postcheck(sqlite3 *db, const st_storage_control_source *control,
                                       long long client_id, const char *tenant_id, int rc)
{
    return rc == 0 && peer_control_write_check(db, control, client_id, tenant_id) != 0 ? -1 : rc;
}

static int peer_client_write_begin(const char *path, const st_storage_client *cached,
                                  sqlite3 **db, st_storage_client *current,
                                  st_storage_peer_mesh_device *out_device)
{
    if (out_device != NULL) memset(out_device, 0, sizeof(*out_device));
    *db = NULL;
    if (cached == NULL || cached->id <= 0 || open_db(path, db) != 0) return -1;
    /* A cached owner/name/capability is not authority. The SQLite writer lock also fences
     * independent connections/processes, including future ownership transfer transactions. */
    if (exec_sql(*db, "BEGIN IMMEDIATE") != 0) {
        sqlite3_close(*db);
        *db = NULL;
        return -1;
    }
    if (load_client(*db, cached->id, current) != 0
        || strcmp(normalize_tenant_id(current->tenant_id), normalize_tenant_id(cached->tenant_id)) != 0) {
        (void)exec_sql(*db, "ROLLBACK");
        sqlite3_close(*db);
        *db = NULL;
        return -1;
    }
    return 0;
}

static int peer_client_write_end(sqlite3 *db, const st_storage_client *current, int rc,
                                st_storage_peer_mesh_device *out_device)
{
    st_storage_peer_mesh_device staged = {0};
    if (rc == 0) rc = read_peer_mesh_device(db, current->tenant_id, current->id, &staged);
    if (rc == 0) rc = exec_sql(db, "COMMIT");
    if (rc != 0) (void)exec_sql(db, "ROLLBACK");
    sqlite3_close(db);
    if (rc == 0 && out_device != NULL) {
        staged.message_send_capable = current->message_send_capable;
        staged.message_receive_capable = current->message_receive_capable;
        staged.message_attachments_capable = current->message_attachments_capable;
        staged.message_media_preview_capable = current->message_media_preview_capable;
        staged.message_max_attachment_bytes = current->message_max_attachment_bytes;
        *out_device = staged;
    }
    return rc == 0 ? 0 : -1;
}

static int ensure_peer_mesh_device_impl(const char *path, const st_storage_client *client,
                                       st_storage_peer_mesh_device *out_device,
                                       const st_storage_control_source *control)
{
    sqlite3 *db = NULL;
    st_storage_client current;
    if (peer_client_write_begin(path, client, &db, &current, out_device) != 0) return -1;
    int guard = peer_control_write_check(db, control, current.id, current.tenant_id);
    if (guard != 0) { (void)exec_sql(db, "ROLLBACK"); sqlite3_close(db); return guard; }
    int rc = ensure_peer_mesh_device_on_db(db, &current);
    rc = peer_control_write_postcheck(db, control, current.id, current.tenant_id, rc);
    return peer_client_write_end(db, &current, rc, out_device);
}

int st_storage_ensure_peer_mesh_device(const char *path, const st_storage_client *client,
                                       st_storage_peer_mesh_device *out_device)
{ return ensure_peer_mesh_device_impl(path, client, out_device, NULL); }

int st_storage_ensure_peer_mesh_device_from_control(const char *path, const st_storage_control_source *control,
                                                    const st_storage_client *client, st_storage_peer_mesh_device *out_device)
{
    if (control == NULL) { if (out_device != NULL) memset(out_device, 0, sizeof(*out_device)); return ST_STORAGE_CONTROL_SOURCE_RETIRED; }
    return ensure_peer_mesh_device_impl(path, client, out_device, control);
}

int st_storage_update_peer_mesh_device_enabled(const char *path,
                                               const st_storage_client *client,
                                               int enabled,
                                               st_storage_peer_mesh_device *out_device)
{
    sqlite3 *db = NULL;
    st_storage_client current;
    if (peer_client_write_begin(path, client, &db, &current, out_device) != 0) return -1;
    if (ensure_peer_mesh_device_on_db(db, &current) != 0)
        return peer_client_write_end(db, &current, -1, out_device);
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
                                "UPDATE peer_mesh_device SET enabled = ?, owner_username = ?, "
                                "client_name = ?, updated_at = CURRENT_TIMESTAMP "
                                "WHERE tenant_id = ? AND client_id = ?",
                                -1,
                                &stmt,
                                NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int(stmt, 1, enabled ? 1 : 0);
        sqlite3_bind_text(stmt, 2, normalize_owner_username(current.owner_username), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, current.client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, normalize_tenant_id(current.tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 5, current.id);
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    return peer_client_write_end(db, &current, rc, out_device);
}

int st_storage_get_peer_mesh_device_by_client(const char *path,
                                              const char *tenant_id,
                                              long long client_id,
                                              st_storage_peer_mesh_device *out_device)
{
    sqlite3 *db = NULL;
    if (out_device == NULL || open_db(path, &db) != 0) return -1;
    int rc = read_peer_mesh_device(db, tenant_id, client_id, out_device);
    sqlite3_close(db);
    return rc;
}

/*
 * Java PeerMeshService.listDevices: the devices of the tenant, or of the tenant and owner, by client
 * name. Only clients that have a device row are listed: one is made when a client logs in or talks
 * Peer Mesh, never by listing.
 */
int st_storage_list_peer_mesh_devices_visible(const char *path,
                                              const char *tenant_id,
                                              const char *owner_username,
                                              int include_all_clients,
                                              st_storage_peer_mesh_device **devices,
                                              size_t *device_count)
{
    if (devices == NULL || device_count == NULL) return -1;
    *devices = NULL;
    *device_count = 0U;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    char sql[1024];
    int written = snprintf(sql, sizeof(sql),
        "SELECT id, tenant_id, owner_username, client_id, client_name, enabled, "
        "virtual_ip, cidr, public_key, nat_type, nat_mapping_behavior, "
        "nat_filtering_behavior, nat_behavior_discovery, last_endpoint, virtual_device_mode, "
        "virtual_device_name, virtual_device_status, virtual_device_error, "
        "virtual_device_updated_at, last_seen_at, updated_at "
        "FROM peer_mesh_device WHERE tenant_id = ?%s ORDER BY client_name, id",
        include_all_clients ? "" : " AND owner_username = ?");
    sqlite3_stmt *stmt = NULL;
    int rc = written > 0 && (size_t)written < sizeof(sql)
        ? sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) : SQLITE_ERROR;
    st_storage_peer_mesh_device *items = NULL;
    size_t count = 0U;
    size_t capacity = 0U;
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        if (!include_all_clients) {
            sqlite3_bind_text(stmt, 2, normalize_owner_username(owner_username), -1, SQLITE_TRANSIENT);
        }
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            if (storage_reserve((void **)&items, count, &capacity, sizeof(*items)) != 0) {
                rc = SQLITE_NOMEM;
                break;
            }
            memset(&items[count], 0, sizeof(items[count]));
            if (scan_peer_mesh_device(stmt, &items[count]) != 0) {
                rc = SQLITE_ERROR;
                break;
            }
            ++count;
        }
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    if (rc != SQLITE_DONE) {
        free(items);
        return -1;
    }
    *devices = items;
    *device_count = count;
    return 0;
}

/*
 * Java PeerMeshService.updateDevice on an existing device row: enabled < 0 leaves the flag as it is,
 * and the update time moves either way. 1 when the tenant has no device for the client.
 */
int st_storage_set_peer_mesh_device_enabled(const char *path,
                                            const char *tenant_id,
                                            long long client_id,
                                            int enabled,
                                            st_storage_peer_mesh_device *out_device)
{
    sqlite3 *db = NULL;
    if (client_id <= 0 || open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE peer_mesh_device SET enabled = CASE WHEN ? < 0 THEN enabled ELSE ? END, "
        "updated_at = CURRENT_TIMESTAMP WHERE tenant_id = ? AND client_id = ?",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int(stmt, 1, enabled);
        sqlite3_bind_int(stmt, 2, enabled > 0 ? 1 : 0);
        sqlite3_bind_text(stmt, 3, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 4, client_id);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? (sqlite3_changes(db) == 1 ? 0 : 1) : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    if (rc == 0 && out_device != NULL) {
        rc = read_peer_mesh_device(db, tenant_id, client_id, out_device);
    }
    sqlite3_close(db);
    return rc;
}

/* The tenant's sessions that are not closed, most recently updated first. */
int st_storage_list_open_peer_mesh_sessions(const char *path,
                                            const char *tenant_id,
                                            st_storage_peer_mesh_session **sessions,
                                            size_t *session_count)
{
    if (sessions == NULL || session_count == NULL) return -1;
    *sessions = NULL;
    *session_count = 0U;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT s.id, s.tenant_id, s.source_client_id, s.source_client_name, "
        "s.target_client_id, s.target_client_name, s.path_type, s.status, "
        "s.started_at, s.updated_at, s.expires_at, s.closed_at, s.rtt_millis, "
        "s.local_endpoint, s.remote_endpoint, s.direct_bytes, s.relay_bytes, "
        "s.last_traffic_at, s.last_keepalive_at FROM peer_mesh_session s "
        "WHERE s.tenant_id = ? AND s.status <> 'CLOSED' ORDER BY s.updated_at DESC, s.id DESC",
        -1, &stmt, NULL);
    st_storage_peer_mesh_session *items = NULL;
    size_t count = 0U;
    size_t capacity = 0U;
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            if (storage_reserve((void **)&items, count, &capacity, sizeof(*items)) != 0) {
                rc = SQLITE_NOMEM;
                break;
            }
            memset(&items[count], 0, sizeof(items[count]));
            if (scan_peer_mesh_session(stmt, &items[count]) != 0) {
                rc = SQLITE_ERROR;
                break;
            }
            ++count;
        }
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    if (rc != SQLITE_DONE) {
        free(items);
        return -1;
    }
    *sessions = items;
    *session_count = count;
    return 0;
}

static int update_peer_mesh_device_report_impl(const char *path,
                                              const st_storage_client *client,
                                              const char *public_key,
                                              const char *nat_type,
                                              const char *nat_mapping_behavior,
                                              const char *nat_filtering_behavior,
                                              const char *nat_behavior_discovery,
                                              const char *last_endpoint,
                                              const char *virtual_device_mode,
                                              const char *virtual_device_name,
                                              const char *virtual_device_status,
                                              const char *virtual_device_error,
                                              st_storage_peer_mesh_device *out_device,
                                              const st_storage_control_source *control)
{
    sqlite3 *db = NULL;
    st_storage_client current;
    if (peer_client_write_begin(path, client, &db, &current, out_device) != 0) return -1;
    int guard = peer_control_write_check(db, control, current.id, current.tenant_id);
    if (guard != 0) { (void)exec_sql(db, "ROLLBACK"); sqlite3_close(db); return guard; }
    if (ensure_peer_mesh_device_on_db(db, &current) != 0)
        return peer_client_write_end(db, &current, -1, out_device);
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE peer_mesh_device SET public_key=COALESCE(?,public_key),nat_type=COALESCE(?,nat_type),"
        "nat_mapping_behavior=COALESCE(?,nat_mapping_behavior),"
        "nat_filtering_behavior=COALESCE(?,nat_filtering_behavior),"
        "nat_behavior_discovery=COALESCE(?,nat_behavior_discovery),"
        "last_endpoint=COALESCE(?,last_endpoint),virtual_device_mode=COALESCE(?,virtual_device_mode),"
        "virtual_device_name=COALESCE(?,virtual_device_name),virtual_device_status=COALESCE(?,virtual_device_status),"
        "virtual_device_error=COALESCE(?,virtual_device_error),virtual_device_updated_at=CASE WHEN ? IS NULL AND ? IS NULL AND ? IS NULL AND ? IS NULL THEN virtual_device_updated_at ELSE CURRENT_TIMESTAMP END,"
        "last_seen_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE tenant_id=? AND client_id=?",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        bind_nullable_text_limit(stmt, 1, public_key, 256);
        bind_nullable_text_limit(stmt, 2, nat_type, 63);
        bind_nullable_text_limit(stmt, 3, nat_mapping_behavior, 63);
        bind_nullable_text_limit(stmt, 4, nat_filtering_behavior, 63);
        bind_nullable_text_limit(stmt, 5, nat_behavior_discovery, 40);
        bind_nullable_text_limit(stmt, 6, last_endpoint, 127);
        bind_nullable_text_limit(stmt, 7, virtual_device_mode, 31);
        bind_nullable_text_limit(stmt, 8, virtual_device_name, 127);
        bind_nullable_text_limit(stmt, 9, virtual_device_status, 31);
        bind_nullable_text_limit(stmt, 10, virtual_device_error, 255);
        bind_nullable_text_limit(stmt, 11, virtual_device_mode, 31);
        bind_nullable_text_limit(stmt, 12, virtual_device_name, 127);
        bind_nullable_text_limit(stmt, 13, virtual_device_status, 31);
        bind_nullable_text_limit(stmt, 14, virtual_device_error, 255);
        sqlite3_bind_text(stmt, 15, normalize_tenant_id(current.tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 16, current.id);
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    } else rc = -1;
    sqlite3_finalize(stmt);
    rc = peer_control_write_postcheck(db, control, current.id, current.tenant_id, rc);
    return peer_client_write_end(db, &current, rc, out_device);
}

int st_storage_update_peer_mesh_device_report(const char *path, const st_storage_client *client,
    const char *public_key, const char *nat_type, const char *nat_mapping_behavior, const char *nat_filtering_behavior,
    const char *nat_behavior_discovery, const char *last_endpoint, const char *virtual_device_mode,
    const char *virtual_device_name, const char *virtual_device_status, const char *virtual_device_error,
    st_storage_peer_mesh_device *out_device)
{ return update_peer_mesh_device_report_impl(path, client, public_key, nat_type, nat_mapping_behavior,
    nat_filtering_behavior, nat_behavior_discovery, last_endpoint, virtual_device_mode, virtual_device_name,
    virtual_device_status, virtual_device_error, out_device, NULL); }

int st_storage_update_peer_mesh_device_report_from_control(const char *path,
    const st_storage_control_source *control, const st_storage_client *client, const char *public_key,
    const char *nat_type, const char *nat_mapping_behavior, const char *nat_filtering_behavior,
    const char *nat_behavior_discovery, const char *last_endpoint, const char *virtual_device_mode,
    const char *virtual_device_name, const char *virtual_device_status, const char *virtual_device_error,
    st_storage_peer_mesh_device *out_device)
{
    if (control == NULL) { if (out_device != NULL) memset(out_device, 0, sizeof(*out_device)); return ST_STORAGE_CONTROL_SOURCE_RETIRED; }
    return update_peer_mesh_device_report_impl(path, client,
    public_key, nat_type, nat_mapping_behavior, nat_filtering_behavior, nat_behavior_discovery, last_endpoint,
    virtual_device_mode, virtual_device_name, virtual_device_status, virtual_device_error, out_device, control);
}

/* Caller supplies current rows under one SQLite transaction, not caller snapshots. */
static int can_peer_on_db(sqlite3 *db, const st_storage_client *source,
                         const st_storage_client *target, int *allowed)
{
    *allowed = 0;
    if (!source->enabled || !target->enabled
        || strcmp(source->tenant_id, target->tenant_id) != 0) {
        return 0;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT COUNT(*) FROM peer_mesh_device "
        "WHERE tenant_id COLLATE BINARY = ? AND enabled = 1 AND client_id IN (?, ?)",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, source->tenant_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, source->id);
    sqlite3_bind_int64(stmt, 3, target->id);
    rc = sqlite3_step(stmt);
    int enabled_devices = rc == SQLITE_ROW ? sqlite3_column_int(stmt, 0) : 0;
    sqlite3_finalize(stmt);
    if (rc != SQLITE_ROW) {
        return -1;
    }
    if (enabled_devices != 2) {
        return 0;
    }
    if (strcmp(normalize_owner_username(source->owner_username),
               normalize_owner_username(target->owner_username)) == 0) {
        *allowed = 1;
        return 0;
    }

    rc = sqlite3_prepare_v2(
        db,
        "SELECT 1 FROM peer_mesh_acl WHERE tenant_id COLLATE BINARY = ? AND allowed = 1 AND ("
        "(source_client_id = ? AND target_client_id = ? AND direction IN ('OUTBOUND','BOTH')) OR "
        "(source_client_id = ? AND target_client_id = ? AND direction IN ('INBOUND','BOTH'))) LIMIT 1",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, source->tenant_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, source->id);
    sqlite3_bind_int64(stmt, 3, target->id);
    sqlite3_bind_int64(stmt, 4, target->id);
    sqlite3_bind_int64(stmt, 5, source->id);
    rc = sqlite3_step(stmt);
    *allowed = rc == SQLITE_ROW;
    sqlite3_finalize(stmt);
    return rc == SQLITE_ROW || rc == SQLITE_DONE ? 0 : -1;
}

int st_storage_can_peer(const char *path, const st_storage_client *source,
                        const st_storage_client *target, int *allowed)
{
    if (allowed != NULL) *allowed = 0;
    if (source == NULL || target == NULL || allowed == NULL
        || source->id <= 0 || target->id <= 0 || source->id == target->id) return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    st_storage_client current_source = {0}, current_target = {0};
    int staged = 0;
    int rc = exec_sql(db, "BEGIN");
    if (rc == 0 && (load_client(db, source->id, &current_source) != 0
        || load_client(db, target->id, &current_target) != 0
        || strcmp(current_source.tenant_id, source->tenant_id) != 0
        || strcmp(current_target.tenant_id, target->tenant_id) != 0)) rc = -1;
    if (rc == 0) rc = can_peer_on_db(db, &current_source, &current_target, &staged);
    if (rc == 0) rc = exec_sql(db, "COMMIT");
    if (rc != 0) (void)exec_sql(db, "ROLLBACK");
    sqlite3_close(db);
    if (rc == 0) *allowed = staged;
    return rc;
}

int st_storage_get_peer_mesh_acl(const char *path, long long id, st_storage_peer_mesh_acl *acl)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT id, tenant_id, owner_username, source_client_id, source_client_name, "
        "target_client_id, target_client_name, allowed, direction, created_at, updated_at "
        "FROM peer_mesh_acl WHERE id = ?",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, id);
    rc = sqlite3_step(stmt);
    int ok = rc == SQLITE_ROW && scan_peer_mesh_acl(stmt, acl) == 0;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return ok ? 0 : -1;
}

int st_storage_upsert_peer_mesh_acl(const char *path,
                                    const char *tenant_id,
                                    const char *owner_username,
                                    const st_storage_client *source,
                                    const st_storage_client *target,
                                    int allowed,
                                    const char *direction,
                                    st_storage_peer_mesh_acl *out_acl)
{
    const char *normalized_tenant_id = normalize_tenant_id(tenant_id);
    if (source == NULL || target == NULL || source->id <= 0 || target->id <= 0 || source->id == target->id) {
        return -1;
    }
    if (strcmp(source->tenant_id, normalized_tenant_id) != 0
        || strcmp(target->tenant_id, normalized_tenant_id) != 0) {
        return -1;
    }
    if (direction != NULL
        && strcmp(direction, "OUTBOUND") != 0
        && strcmp(direction, "INBOUND") != 0
        && strcmp(direction, "BOTH") != 0) {
        return -1;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO peer_mesh_acl(tenant_id, owner_username, source_client_id, source_client_name, "
        "target_client_id, target_client_name, allowed, direction, created_at, updated_at) "
        "VALUES(?,?,?,?,?,?,?,COALESCE(?, 'OUTBOUND'),CURRENT_TIMESTAMP,CURRENT_TIMESTAMP) "
        "ON CONFLICT(tenant_id, source_client_id, target_client_id) DO UPDATE SET "
        "owner_username=excluded.owner_username, "
        "source_client_name=excluded.source_client_name, "
        "target_client_name=excluded.target_client_name, "
        "allowed=excluded.allowed, "
        "direction=COALESCE(?, peer_mesh_acl.direction), "
        "updated_at=CURRENT_TIMESTAMP",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, normalized_tenant_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, normalize_owner_username(owner_username), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 3, source->id);
    sqlite3_bind_text(stmt, 4, source->client_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 5, target->id);
    sqlite3_bind_text(stmt, 6, target->client_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 7, allowed ? 1 : 0);
    if (direction == NULL) {
        sqlite3_bind_null(stmt, 8);
        sqlite3_bind_null(stmt, 9);
    } else {
        sqlite3_bind_text(stmt, 8, direction, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 9, direction, -1, SQLITE_TRANSIENT);
    }
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    if (rc != SQLITE_DONE) {
        return -1;
    }
    if (out_acl == NULL) {
        return 0;
    }
    sqlite3 *read_db = NULL;
    if (open_db(path, &read_db) != 0) {
        return -1;
    }
    sqlite3_stmt *read_stmt = NULL;
    rc = sqlite3_prepare_v2(read_db,
        "SELECT id, tenant_id, owner_username, source_client_id, source_client_name, "
        "target_client_id, target_client_name, allowed, direction, created_at, updated_at "
        "FROM peer_mesh_acl WHERE tenant_id COLLATE BINARY = ? AND source_client_id = ? AND target_client_id = ?",
        -1,
        &read_stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(read_db);
        return -1;
    }
    sqlite3_bind_text(read_stmt, 1, normalized_tenant_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(read_stmt, 2, source->id);
    sqlite3_bind_int64(read_stmt, 3, target->id);
    rc = sqlite3_step(read_stmt);
    int ok = rc == SQLITE_ROW && scan_peer_mesh_acl(read_stmt, out_acl) == 0;
    sqlite3_finalize(read_stmt);
    sqlite3_close(read_db);
    return ok ? 0 : -1;
}

int st_storage_delete_peer_mesh_acl_visible(const char *path,
                                            long long id,
                                            const char *tenant_id,
                                            const char *owner_username,
                                            int include_all_clients)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    char sql[256];
    int written = snprintf(sql,
                           sizeof(sql),
                           "DELETE FROM peer_mesh_acl WHERE id = ? AND tenant_id COLLATE BINARY = ?%s",
                           include_all_clients ? "" : " AND owner_username COLLATE BINARY = ?");
    if (written < 0 || (size_t)written >= sizeof(sql)) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, id);
    sqlite3_bind_text(stmt, 2, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
    if (!include_all_clients) {
        sqlite3_bind_text(stmt, 3, normalize_owner_username(owner_username), -1, SQLITE_TRANSIENT);
    }
    rc = sqlite3_step(stmt);
    int changed = sqlite3_changes(db);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE && changed > 0 ? 0 : -1;
}

static int append_peer_mesh_session_visible_where(char *out,
                                                  size_t out_len,
                                                  int include_all_clients,
                                                  int include_closed,
                                                  const char *prefix)
{
    const char *alias = prefix == NULL ? "s" : prefix;
    int written = snprintf(out,
                           out_len,
                           " WHERE %s.tenant_id = ?%s%s",
                           alias,
                           include_all_clients
                               ? ""
                               : " AND EXISTS (SELECT 1 FROM client_account c "
                                 "WHERE c.tenant_id = s.tenant_id AND c.owner_username = ? "
                                 "AND (c.rowid = s.source_client_id OR c.rowid = s.target_client_id))",
                           include_closed ? "" : " AND s.status <> 'CLOSED'");
    return written < 0 || (size_t)written >= out_len ? -1 : 0;
}

static void bind_peer_mesh_session_visible(sqlite3_stmt *stmt,
                                           const char *tenant_id,
                                           const char *owner_username,
                                           int include_all_clients,
                                           int *bind_index)
{
    sqlite3_bind_text(stmt, (*bind_index)++, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
    if (!include_all_clients) {
        sqlite3_bind_text(stmt, (*bind_index)++, normalize_owner_username(owner_username), -1, SQLITE_TRANSIENT);
    }
}

static int read_peer_mesh_session_visible(sqlite3 *db,
                                          long long id,
                                          const char *tenant_id,
                                          const char *owner_username,
                                          int include_all_clients,
                                          st_storage_peer_mesh_session *session)
{
    char where[512];
    if (append_peer_mesh_session_visible_where(where, sizeof(where), include_all_clients, 1, "s") != 0) {
        return -1;
    }
    char sql[1024];
    int written = snprintf(sql,
                           sizeof(sql),
                           "SELECT s.id, s.tenant_id, s.source_client_id, s.source_client_name, "
                           "s.target_client_id, s.target_client_name, s.path_type, s.status, "
                           "s.started_at, s.updated_at, s.expires_at, s.closed_at, s.rtt_millis, "
                           "s.local_endpoint, s.remote_endpoint, s.direct_bytes, s.relay_bytes, "
                           "s.last_traffic_at, s.last_keepalive_at FROM peer_mesh_session s%s AND s.id = ?",
                           where);
    if (written < 0 || (size_t)written >= sizeof(sql)) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        return -1;
    }
    int bind_index = 1;
    bind_peer_mesh_session_visible(stmt, tenant_id, owner_username, include_all_clients, &bind_index);
    sqlite3_bind_int64(stmt, bind_index, id);
    rc = sqlite3_step(stmt);
    int ok = rc == SQLITE_ROW && session != NULL && scan_peer_mesh_session(stmt, session) == 0;
    sqlite3_finalize(stmt);
    return ok ? 0 : -1;
}

int st_storage_list_peer_mesh_sessions_visible(const char *path,
                                               const char *tenant_id,
                                               const char *owner_username,
                                               int include_all_clients,
                                               int include_closed,
                                               int limit,
                                               st_storage_peer_mesh_session *sessions,
                                               size_t max_sessions,
                                               size_t *session_count)
{
    if (session_count == NULL || sessions == NULL) {
        return -1;
    }
    *session_count = 0;
    if (limit <= 0 || limit > 200) {
        limit = 100;
    }
    if ((size_t)limit > max_sessions) {
        limit = (int)max_sessions;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    char where[512];
    if (append_peer_mesh_session_visible_where(where, sizeof(where), include_all_clients, include_closed, "s") != 0) {
        sqlite3_close(db);
        return -1;
    }
    char sql[1024];
    int written = snprintf(sql,
                           sizeof(sql),
                           "SELECT s.id, s.tenant_id, s.source_client_id, s.source_client_name, "
                           "s.target_client_id, s.target_client_name, s.path_type, s.status, "
                           "s.started_at, s.updated_at, s.expires_at, s.closed_at, s.rtt_millis, "
                           "s.local_endpoint, s.remote_endpoint, s.direct_bytes, s.relay_bytes, "
                           "s.last_traffic_at, s.last_keepalive_at FROM peer_mesh_session s%s "
                           "ORDER BY s.updated_at DESC, s.id DESC LIMIT ?",
                           where);
    if (written < 0 || (size_t)written >= sizeof(sql)) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    int bind_index = 1;
    bind_peer_mesh_session_visible(stmt, tenant_id, owner_username, include_all_clients, &bind_index);
    sqlite3_bind_int(stmt, bind_index, limit);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (*session_count >= max_sessions || scan_peer_mesh_session(stmt, &sessions[*session_count]) != 0) {
            sqlite3_finalize(stmt);
            sqlite3_close(db);
            return -1;
        }
        ++*session_count;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE ? 0 : -1;
}

/* Java expireIfStale, for the tenant: its open sessions past their expiry are closed. */
static int close_expired_peer_mesh_sessions(sqlite3 *db, const char *tenant_id)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE peer_mesh_session SET status = 'CLOSED', "
        "closed_at = COALESCE(NULLIF(closed_at, ''), CURRENT_TIMESTAMP), updated_at = CURRENT_TIMESTAMP "
        "WHERE tenant_id = ? AND status <> 'CLOSED' AND expires_at <= CURRENT_TIMESTAMP",
        -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
    if (rc == 0) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    }
    sqlite3_finalize(stmt);
    return rc;
}

int st_storage_page_peer_mesh_sessions_visible(const char *path,
                                               const char *tenant_id,
                                               const char *owner_username,
                                               int include_all_clients,
                                               int open_only,
                                               int page,
                                               int size,
                                               st_storage_peer_mesh_session *sessions,
                                               size_t max_sessions,
                                               size_t *session_count,
                                               long long *total_count)
{
    if (sessions == NULL || session_count == NULL || total_count == NULL || page < 0 || size < 1
        || (size_t)size > max_sessions) {
        return -1;
    }
    *session_count = 0U;
    *total_count = 0;
    char where[512];
    char count_sql[1024];
    char page_sql[1024];
    if (append_peer_mesh_session_visible_where(where, sizeof(where), include_all_clients, !open_only, "s") != 0) {
        return -1;
    }
    int count_written = snprintf(count_sql, sizeof(count_sql), "SELECT COUNT(*) FROM peer_mesh_session s%s", where);
    int page_written = snprintf(page_sql,
                                sizeof(page_sql),
                                "SELECT s.id, s.tenant_id, s.source_client_id, s.source_client_name, "
                                "s.target_client_id, s.target_client_name, s.path_type, s.status, "
                                "s.started_at, s.updated_at, s.expires_at, s.closed_at, s.rtt_millis, "
                                "s.local_endpoint, s.remote_endpoint, s.direct_bytes, s.relay_bytes, "
                                "s.last_traffic_at, s.last_keepalive_at FROM peer_mesh_session s%s "
                                "ORDER BY s.updated_at DESC, s.id DESC LIMIT ? OFFSET ?",
                                where);
    if (count_written < 0 || (size_t)count_written >= sizeof(count_sql)
        || page_written < 0 || (size_t)page_written >= sizeof(page_sql)) {
        return -1;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    if (close_expired_peer_mesh_sessions(db, tenant_id) != 0) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, count_sql, -1, &stmt, NULL) == SQLITE_OK ? SQLITE_OK : SQLITE_ERROR;
    if (rc == SQLITE_OK) {
        int bind_index = 1;
        bind_peer_mesh_session_visible(stmt, tenant_id, owner_username, include_all_clients, &bind_index);
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            *total_count = sqlite3_column_int64(stmt, 0);
            rc = SQLITE_DONE;
        }
    }
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc == SQLITE_DONE) {
        rc = sqlite3_prepare_v2(db, page_sql, -1, &stmt, NULL) == SQLITE_OK ? SQLITE_DONE : SQLITE_ERROR;
    }
    if (rc == SQLITE_DONE) {
        int bind_index = 1;
        bind_peer_mesh_session_visible(stmt, tenant_id, owner_username, include_all_clients, &bind_index);
        sqlite3_bind_int(stmt, bind_index++, size);
        sqlite3_bind_int64(stmt, bind_index, (sqlite3_int64)page * size);
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            if (*session_count >= max_sessions || scan_peer_mesh_session(stmt, &sessions[*session_count]) != 0) {
                rc = SQLITE_ERROR;
                break;
            }
            ++*session_count;
        }
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE ? 0 : -1;
}

/* Text of a column, "" for NULL, cut to fit. */
static void peer_mesh_stats_text(sqlite3_stmt *stmt, int column, char *out, size_t out_len)
{
    const unsigned char *value = sqlite3_column_text(stmt, column);
    snprintf(out, out_len, "%s", value == NULL ? "" : (const char *)value);
}

/* SQL for the snprintf formats below, so '%' is written '%%'. */
#define ST_PEER_MESH_EFFECTIVE_PATH \
    "CASE WHEN s.relay_bytes > s.direct_bytes THEN 'RELAY' " \
    "WHEN s.direct_bytes > s.relay_bytes THEN 'DIRECT' ELSE s.path_type END"
#define ST_PEER_MESH_ADDRESS_FAMILY \
    "CASE WHEN s.remote_endpoint IS NULL OR TRIM(s.remote_endpoint) = '' THEN 'UNKNOWN' " \
    "WHEN s.remote_endpoint LIKE '[%%' THEN 'IPv6' ELSE 'IPv4' END"

static int peer_mesh_stats_sessions(sqlite3 *db,
                                    const char *tenant_id,
                                    const char *owner_username,
                                    int include_all_clients,
                                    st_storage_peer_mesh_stats *stats)
{
    char where[512];
    char sql[1536];
    if (append_peer_mesh_session_visible_where(where, sizeof(where), include_all_clients, 1, "s") != 0) return -1;
    int written = snprintf(sql, sizeof(sql),
        "SELECT " ST_PEER_MESH_EFFECTIVE_PATH " AS effective_path, s.status, COUNT(*), COUNT(s.rtt_millis), "
        "AVG(s.rtt_millis), COALESCE(SUM(s.direct_bytes), 0), COALESCE(SUM(s.relay_bytes), 0) "
        "FROM peer_mesh_session s%s GROUP BY effective_path, s.status ORDER BY effective_path, s.status",
        where);
    if (written < 0 || (size_t)written >= sizeof(sql)) return -1;
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;
    int bind_index = 1;
    bind_peer_mesh_session_visible(stmt, tenant_id, owner_username, include_all_clients, &bind_index);
    size_t capacity = 0U;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (storage_reserve((void **)&stats->paths, stats->path_count, &capacity,
                                    sizeof(*stats->paths)) != 0) {
            rc = SQLITE_NOMEM;
            break;
        }
        st_storage_peer_mesh_path_aggregate *item = &stats->paths[stats->path_count++];
        peer_mesh_stats_text(stmt, 0, item->path_type, sizeof(item->path_type));
        peer_mesh_stats_text(stmt, 1, item->status, sizeof(item->status));
        item->sessions = sqlite3_column_int64(stmt, 2);
        item->reported_sessions = sqlite3_column_int64(stmt, 3);
        item->has_avg_rtt = sqlite3_column_type(stmt, 4) != SQLITE_NULL;
        item->avg_rtt_millis = item->has_avg_rtt ? sqlite3_column_double(stmt, 4) : 0.0;
        item->direct_bytes = sqlite3_column_int64(stmt, 5);
        item->relay_bytes = sqlite3_column_int64(stmt, 6);
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) return -1;

    written = snprintf(sql, sizeof(sql),
        "SELECT " ST_PEER_MESH_ADDRESS_FAMILY " AS family, s.status, " ST_PEER_MESH_EFFECTIVE_PATH " AS effective_path, "
        "COUNT(*), COUNT(s.rtt_millis) FROM peer_mesh_session s%s "
        "GROUP BY family, s.status, effective_path ORDER BY family, s.status, effective_path",
        where);
    if (written < 0 || (size_t)written >= sizeof(sql)) return -1;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;
    bind_index = 1;
    bind_peer_mesh_session_visible(stmt, tenant_id, owner_username, include_all_clients, &bind_index);
    capacity = 0U;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (storage_reserve((void **)&stats->families, stats->family_count, &capacity,
                                    sizeof(*stats->families)) != 0) {
            rc = SQLITE_NOMEM;
            break;
        }
        st_storage_peer_mesh_family_aggregate *item = &stats->families[stats->family_count++];
        peer_mesh_stats_text(stmt, 0, item->address_family, sizeof(item->address_family));
        peer_mesh_stats_text(stmt, 1, item->status, sizeof(item->status));
        peer_mesh_stats_text(stmt, 2, item->path_type, sizeof(item->path_type));
        item->sessions = sqlite3_column_int64(stmt, 3);
        item->reported_sessions = sqlite3_column_int64(stmt, 4);
    }
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : -1;
}

static int peer_mesh_stats_devices(sqlite3 *db,
                                   const char *tenant_id,
                                   const char *owner_username,
                                   int include_all_clients,
                                   st_storage_peer_mesh_stats *stats)
{
    const char *owner = include_all_clients ? "" : " AND owner_username = ?";
    char sql[512];
    snprintf(sql, sizeof(sql),
             "SELECT nat_type, COUNT(*) FROM peer_mesh_device WHERE tenant_id = ?%s "
             "GROUP BY nat_type ORDER BY nat_type", owner);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
    if (!include_all_clients) {
        sqlite3_bind_text(stmt, 2, normalize_owner_username(owner_username), -1, SQLITE_TRANSIENT);
    }
    size_t capacity = 0U;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (storage_reserve((void **)&stats->nat_types, stats->nat_type_count, &capacity,
                                    sizeof(*stats->nat_types)) != 0) {
            rc = SQLITE_NOMEM;
            break;
        }
        st_storage_peer_mesh_nat_aggregate *item = &stats->nat_types[stats->nat_type_count++];
        item->has_value = sqlite3_column_type(stmt, 0) != SQLITE_NULL;
        peer_mesh_stats_text(stmt, 0, item->nat_type, sizeof(item->nat_type));
        item->devices = sqlite3_column_int64(stmt, 1);
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) return -1;

    snprintf(sql, sizeof(sql),
             "SELECT nat_mapping_behavior, nat_filtering_behavior, nat_behavior_discovery, COUNT(*) "
             "FROM peer_mesh_device WHERE tenant_id = ?%s "
             "GROUP BY nat_mapping_behavior, nat_filtering_behavior, nat_behavior_discovery "
             "ORDER BY nat_mapping_behavior, nat_filtering_behavior, nat_behavior_discovery", owner);
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
    if (!include_all_clients) {
        sqlite3_bind_text(stmt, 2, normalize_owner_username(owner_username), -1, SQLITE_TRANSIENT);
    }
    capacity = 0U;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (storage_reserve((void **)&stats->behaviors, stats->behavior_count, &capacity,
                                    sizeof(*stats->behaviors)) != 0) {
            rc = SQLITE_NOMEM;
            break;
        }
        st_storage_peer_mesh_behavior_aggregate *item = &stats->behaviors[stats->behavior_count++];
        peer_mesh_stats_text(stmt, 0, item->mapping, sizeof(item->mapping));
        peer_mesh_stats_text(stmt, 1, item->filtering, sizeof(item->filtering));
        peer_mesh_stats_text(stmt, 2, item->discovery, sizeof(item->discovery));
        item->devices = sqlite3_column_int64(stmt, 3);
    }
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : -1;
}

int st_storage_peer_mesh_stats_visible(const char *path,
                                       const char *tenant_id,
                                       const char *owner_username,
                                       int include_all_clients,
                                       st_storage_peer_mesh_stats *stats)
{
    if (stats == NULL) return -1;
    memset(stats, 0, sizeof(*stats));
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) {
        sqlite3_close(db);
        return -1;
    }
    int rc = close_expired_peer_mesh_sessions(db, tenant_id);
    if (rc == 0) rc = peer_mesh_stats_sessions(db, tenant_id, owner_username, include_all_clients, stats);
    if (rc == 0) rc = peer_mesh_stats_devices(db, tenant_id, owner_username, include_all_clients, stats);
    if (rc == 0) rc = exec_sql(db, "COMMIT");
    if (rc != 0) {
        (void)exec_sql(db, "ROLLBACK");
        st_storage_peer_mesh_stats_free(stats);
    }
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

void st_storage_peer_mesh_stats_free(st_storage_peer_mesh_stats *stats)
{
    if (stats == NULL) return;
    free(stats->paths);
    free(stats->families);
    free(stats->nat_types);
    free(stats->behaviors);
    memset(stats, 0, sizeof(*stats));
}

int st_storage_close_peer_mesh_session_visible(const char *path,
                                               long long id,
                                               const char *tenant_id,
                                               const char *owner_username,
                                               int include_all_clients,
                                               st_storage_peer_mesh_session *out_session)
{
    if (id <= 0 || out_session == NULL) {
        return -1;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    if (read_peer_mesh_session_visible(db, id, tenant_id, owner_username, include_all_clients, out_session) != 0) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(
        db,
        "UPDATE peer_mesh_session SET status = 'CLOSED', "
        "closed_at = COALESCE(NULLIF(closed_at, ''), CURRENT_TIMESTAMP), "
        "updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, id);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    if (rc == 0) {
        rc = read_peer_mesh_session_visible(db, id, tenant_id, owner_username, include_all_clients, out_session);
    }
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

/* Java PeerMeshService.closeOpenSessions: every visible session not yet closed, in one transaction. */
int st_storage_close_open_peer_mesh_sessions_visible(const char *path,
                                                     const char *tenant_id,
                                                     const char *owner_username,
                                                     int include_all_clients,
                                                     st_storage_peer_mesh_session **sessions,
                                                     size_t *session_count)
{
    if (sessions == NULL || session_count == NULL) {
        return -1;
    }
    *sessions = NULL;
    *session_count = 0U;
    char where[512];
    char sql[1024];
    if (append_peer_mesh_session_visible_where(where, sizeof(where), include_all_clients, 0, "s") != 0) {
        return -1;
    }
    int written = snprintf(sql, sizeof(sql),
                           "SELECT s.id FROM peer_mesh_session s%s ORDER BY s.updated_at DESC, s.id DESC", where);
    if (written < 0 || (size_t)written >= sizeof(sql)) {
        return -1;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) {
        sqlite3_close(db);
        return -1;
    }
    long long *ids = NULL;
    size_t id_count = 0U;
    size_t id_capacity = 0U;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK ? SQLITE_OK : SQLITE_ERROR;
    if (rc == SQLITE_OK) {
        int bind_index = 1;
        bind_peer_mesh_session_visible(stmt, tenant_id, owner_username, include_all_clients, &bind_index);
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            if (storage_reserve((void **)&ids, id_count, &id_capacity, sizeof(*ids)) != 0) {
                rc = SQLITE_NOMEM;
                break;
            }
            ids[id_count++] = sqlite3_column_int64(stmt, 0);
        }
    }
    sqlite3_finalize(stmt);
    stmt = NULL;
    st_storage_peer_mesh_session *closed = NULL;
    if (rc == SQLITE_DONE && id_count > 0U) {
        closed = (st_storage_peer_mesh_session *)calloc(id_count, sizeof(*closed));
        rc = closed != NULL
            && sqlite3_prepare_v2(db,
                                  "UPDATE peer_mesh_session SET status = 'CLOSED', "
                                  "closed_at = COALESCE(NULLIF(closed_at, ''), CURRENT_TIMESTAMP), "
                                  "updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                                  -1, &stmt, NULL) == SQLITE_OK
            ? SQLITE_DONE : SQLITE_ERROR;
    }
    for (size_t i = 0; rc == SQLITE_DONE && i < id_count; ++i) {
        sqlite3_reset(stmt);
        sqlite3_bind_int64(stmt, 1, ids[i]);
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_DONE
            && read_peer_mesh_session_visible(db, ids[i], tenant_id, owner_username, include_all_clients,
                                              &closed[i]) != 0) {
            rc = SQLITE_ERROR;
        }
    }
    sqlite3_finalize(stmt);
    free(ids);
    if (rc == SQLITE_DONE && exec_sql(db, "COMMIT") != 0) {
        rc = SQLITE_ERROR;
    }
    if (rc != SQLITE_DONE) {
        (void)exec_sql(db, "ROLLBACK");
        sqlite3_close(db);
        free(closed);
        return -1;
    }
    sqlite3_close(db);
    *sessions = closed;
    *session_count = id_count;
    return 0;
}

int st_storage_record_http_exchange(const char *path, const st_storage_http_exchange_record *record)
{
    if (st_elasticsearch_traffic_enabled_current()) {
        return st_elasticsearch_record_http(record);
    }
    if (record == NULL || record->client_id <= 0 || record->client_name == NULL || record->route == NULL) {
        return -1;
    }
    /* Previews as Java TrafficInspectionService builds them (traffic_capture.c). */
    size_t preview_bytes = st_traffic_preview_bytes();
    char request_hex[ST_TRAFFIC_PREVIEW_HEX_CAP];
    char request_text[ST_TRAFFIC_PREVIEW_TEXT_CAP];
    char response_hex[ST_TRAFFIC_PREVIEW_HEX_CAP];
    char response_text[ST_TRAFFIC_PREVIEW_TEXT_CAP];
    st_traffic_hex_preview(record->request_body, record->request_body_len, preview_bytes,
                           request_hex, sizeof(request_hex));
    st_traffic_http_text_preview(record->request_body, record->request_body_len, record->request_content_type,
                                 record->request_content_encoding, preview_bytes,
                                 request_text, sizeof(request_text));
    st_traffic_hex_preview(record->response_body, record->response_body_len, preview_bytes,
                           response_hex, sizeof(response_hex));
    st_traffic_http_text_preview(record->response_body, record->response_body_len, record->response_content_type,
                                 record->response_content_encoding, preview_bytes,
                                 response_text, sizeof(response_text));
    const char *body_type = st_traffic_body_type_or_classify(record->response_body_type,
                                                             record->response_content_type,
                                                             record->response_bytes);
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO specus_http_traffic_exchange("
        "tenant_id, client_id, client_name, route, resource_id, resource_name, method, relative_path, raw_query, "
        "status_code, success, error, remote_address, request_bytes, response_bytes, elapsed_ms, "
        "request_content_type, response_content_type, response_body_type, request_headers, response_headers, "
        "request_preview_hex, request_preview_text, response_preview_hex, response_preview_text, "
        "request_truncated, response_truncated, captured_at, request_body_data, response_body_data) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(record->tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, record->client_id);
        sqlite3_bind_text(stmt, 3, record->client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, record->route, -1, SQLITE_TRANSIENT);
        if (record->resource_id > 0) {
            sqlite3_bind_int64(stmt, 5, record->resource_id);
        } else {
            sqlite3_bind_null(stmt, 5);
        }
        bind_nullable_text_limit(stmt, 6, record->resource_name == NULL ? record->route : record->resource_name, 511);
        bind_nullable_text_limit(stmt, 7, record->method == NULL ? "" : record->method, 15);
        bind_nullable_text_limit(stmt, 8, record->relative_path == NULL ? "/" : record->relative_path, 1023);
        bind_nullable_text_limit(stmt, 9, record->raw_query, 2047);
        sqlite3_bind_int(stmt, 10, record->status_code);
        sqlite3_bind_int(stmt, 11, record->success ? 1 : 0);
        bind_nullable_text_limit(stmt, 12, record->error, 2047);
        bind_nullable_text_limit(stmt, 13, record->remote_address, 255);
        sqlite3_bind_int64(stmt, 14, record->request_bytes);
        sqlite3_bind_int64(stmt, 15, record->response_bytes);
        sqlite3_bind_int64(stmt, 16, record->elapsed_ms);
        bind_nullable_text_limit(stmt, 17, record->request_content_type, 255);
        bind_nullable_text_limit(stmt, 18, record->response_content_type, 255);
        bind_nullable_text_limit(stmt, 19, body_type, 31);
        bind_nullable_text_limit(stmt, 20, record->request_headers, 8191);
        bind_nullable_text_limit(stmt, 21, record->response_headers, 8191);
        bind_nullable_text(stmt, 22, request_hex);
        bind_nullable_text(stmt, 23, request_text);
        bind_nullable_text(stmt, 24, response_hex);
        bind_nullable_text(stmt, 25, response_text);
        /*
         * The first ST_TRAFFIC_BODY_CAPTURE_BYTES of each body; truncated says the body was longer
         * than what was kept. A body handed over as nothing (one media capture took) is not.
         */
        size_t request_kept = record->request_body_len < ST_TRAFFIC_BODY_CAPTURE_BYTES
            ? record->request_body_len : ST_TRAFFIC_BODY_CAPTURE_BYTES;
        size_t response_kept = record->response_body_len < ST_TRAFFIC_BODY_CAPTURE_BYTES
            ? record->response_body_len : ST_TRAFFIC_BODY_CAPTURE_BYTES;
        sqlite3_bind_int(stmt, 26, request_kept > 0U && record->request_bytes > (long long)request_kept ? 1 : 0);
        sqlite3_bind_int(stmt, 27, response_kept > 0U && record->response_bytes > (long long)response_kept ? 1 : 0);
        sqlite3_bind_text(stmt, 28, record->captured_at == NULL ? "" : record->captured_at, -1, SQLITE_TRANSIENT);
        if (request_kept > 0U) {
            sqlite3_bind_blob(stmt, 29, record->request_body, (int)request_kept, SQLITE_TRANSIENT);
        } else {
            sqlite3_bind_null(stmt, 29);
        }
        if (response_kept > 0U) {
            sqlite3_bind_blob(stmt, 30, record->response_body, (int)response_kept, SQLITE_TRANSIENT);
        } else {
            sqlite3_bind_null(stmt, 30);
        }
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

static int read_peer_mesh_session(sqlite3 *db,
                                  const char *tenant_id,
                                  long long id,
                                  st_storage_peer_mesh_session *session)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT id,tenant_id,source_client_id,source_client_name,target_client_id,target_client_name,"
        "path_type,status,started_at,updated_at,expires_at,closed_at,rtt_millis,local_endpoint,"
        "remote_endpoint,direct_bytes,relay_bytes,last_traffic_at,last_keepalive_at FROM peer_mesh_session "
        "WHERE tenant_id=? AND id=?", -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;
    sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, id);
    rc = sqlite3_step(stmt);
    int ok = rc == SQLITE_ROW && session != NULL && scan_peer_mesh_session(stmt, session) == 0;
    sqlite3_finalize(stmt);
    return ok ? 0 : -1;
}

static int create_peer_mesh_session_impl(const char *path,
                                        const st_storage_client *source,
                                        const st_storage_client *target,
                                        const char *path_type,
                                        const char *token_hash,
                                        long long ttl_seconds,
                                        st_storage_peer_mesh_session *out_session,
                                        const st_storage_control_source *control)
{
    if (source == NULL || target == NULL || source->id <= 0 || target->id <= 0
        || source->id == target->id || token_hash == NULL || ttl_seconds <= 0) {
        if (out_session != NULL) memset(out_session, 0, sizeof(*out_session));
        return -1;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        if (out_session != NULL) memset(out_session, 0, sizeof(*out_session));
        return -1;
    }
    /* Transfer and session creation must share the database writer fence: a
     * separate permission read followed by an insert can resurrect a lost grant. */
    st_storage_client current_source = {0}, current_target = {0};
    st_storage_client checked_source = {0}, checked_target = {0};
    st_storage_peer_mesh_session staged = {0};
    int allowed = 0, rc = exec_sql(db, "BEGIN IMMEDIATE");
    if (rc == 0) rc = peer_control_write_check(db, control, source->id, source->tenant_id);
    if (rc == 0 && (load_client(db, source->id, &current_source) != 0
        || load_client(db, target->id, &current_target) != 0
        || strcmp(current_source.tenant_id, source->tenant_id) != 0
        || strcmp(current_target.tenant_id, target->tenant_id) != 0)) rc = -1;
    if (rc == 0 && (can_peer_on_db(db, &current_source, &current_target, &allowed) != 0 || !allowed)) rc = -1;
    sqlite3_stmt *stmt = NULL;
    const char *selected_path = path_type == NULL || *path_type == '\0' ? "DIRECT" : path_type;
    if (rc == 0) rc = sqlite3_prepare_v2(db,
        "INSERT INTO peer_mesh_session(tenant_id,source_client_id,source_client_name,target_client_id,"
        "target_client_name,path_type,status,token_hash,started_at,updated_at,expires_at) "
        "VALUES(?,?,?,?,?,?, 'NEGOTIATING',?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,datetime('now',?))",
        -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
    char ttl[64];
    snprintf(ttl, sizeof(ttl), "+%lld seconds", ttl_seconds);
    if (rc == 0) {
        sqlite3_bind_text(stmt, 1, current_source.tenant_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, current_source.id);
        sqlite3_bind_text(stmt, 3, current_source.client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 4, current_target.id);
        sqlite3_bind_text(stmt, 5, current_target.client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 6, selected_path, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 7, token_hash, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 8, ttl, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    }
    sqlite3_finalize(stmt); stmt = NULL;
    long long id = rc == 0 ? sqlite3_last_insert_rowid(db) : 0;
    /* Even callers that discard the result must reject malformed/deleted rows or
     * an insert trigger changing the grant, token or initial session state. */
    if (rc == 0 && (id <= 0 || read_peer_mesh_session(db, current_source.tenant_id, id, &staged) != 0
        || staged.source_client_id != current_source.id || staged.target_client_id != current_target.id
        || strcmp(staged.source_client_name, current_source.client_name) != 0
        || strcmp(staged.target_client_name, current_target.client_name) != 0
        || strcmp(staged.path_type, selected_path) != 0 || strcmp(staged.status, "NEGOTIATING") != 0)) rc = -1;
    if (rc == 0) {
        rc = sqlite3_prepare_v2(db,
            "SELECT 1 FROM peer_mesh_session WHERE id=? AND token_hash=? AND closed_at IS NULL "
            "AND started_at=updated_at AND expires_at=datetime(started_at,?) "
            "AND rtt_millis IS NULL AND local_endpoint IS NULL AND remote_endpoint IS NULL "
            "AND direct_bytes=0 AND relay_bytes=0 AND last_traffic_at IS NULL AND last_keepalive_at IS NULL",
            -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
        if (rc == 0) {
            sqlite3_bind_int64(stmt, 1, id); sqlite3_bind_text(stmt, 2, token_hash, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 3, ttl, -1, SQLITE_TRANSIENT);
            rc = sqlite3_step(stmt) == SQLITE_ROW ? 0 : -1;
        }
        sqlite3_finalize(stmt);
    }
    if (rc == 0 && (load_client(db, current_source.id, &checked_source) != 0
        || load_client(db, current_target.id, &checked_target) != 0
        || strcmp(checked_source.tenant_id, current_source.tenant_id) != 0
        || strcmp(checked_target.tenant_id, current_target.tenant_id) != 0
        || strcmp(checked_source.client_name, current_source.client_name) != 0
        || strcmp(checked_target.client_name, current_target.client_name) != 0
        || can_peer_on_db(db, &checked_source, &checked_target, &allowed) != 0 || !allowed)) rc = -1;
    rc = peer_control_write_postcheck(db, control, source->id, source->tenant_id, rc);
    if (rc == 0) rc = exec_sql(db, "COMMIT");
    if (rc != 0) (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    sqlite3_close(db);
    if (out_session != NULL) {
        if (rc == 0) *out_session = staged;
        else memset(out_session, 0, sizeof(*out_session));
    }
    return rc;
}

int st_storage_create_peer_mesh_session(const char *path, const st_storage_client *source,
    const st_storage_client *target, const char *path_type, const char *token_hash,
    long long ttl_seconds, st_storage_peer_mesh_session *out_session)
{ return create_peer_mesh_session_impl(path, source, target, path_type, token_hash, ttl_seconds, out_session, NULL); }

int st_storage_create_peer_mesh_session_from_control(const char *path, const st_storage_control_source *control,
    const st_storage_client *source, const st_storage_client *target, const char *path_type,
    const char *token_hash, long long ttl_seconds, st_storage_peer_mesh_session *out_session)
{
    if (control == NULL) { if (out_session != NULL) memset(out_session, 0, sizeof(*out_session)); return ST_STORAGE_CONTROL_SOURCE_RETIRED; }
    return create_peer_mesh_session_impl(path, source, target, path_type, token_hash, ttl_seconds, out_session, control);
}

int st_storage_get_peer_mesh_session(const char *path,
                                     const char *tenant_id,
                                     long long id,
                                     st_storage_peer_mesh_session *out_session)
{
    sqlite3 *db = NULL;
    if (out_session == NULL || open_db(path, &db) != 0) return -1;
    int rc = read_peer_mesh_session(db, tenant_id, id, out_session);
    sqlite3_close(db);
    return rc;
}

/*
 * A peer session as the report and relay paths judge it (Java PeerMeshService). expired follows
 * isExpired there: an expiry that is missing or does not parse never expires.
 */
typedef struct {
    long long source_client_id;
    long long target_client_id;
    char status[41];
    int expired;
    char token_hash[ST_SHA256_HEX_LEN + 1U];
} peer_session_state;

#define PEER_SESSION_EXPIRED_SQL \
    "(datetime(expires_at) IS NOT NULL AND datetime(expires_at) <= CURRENT_TIMESTAMP)"

/* 1 when found, 0 when there is no such session (in the tenant, when one is given), -1 on error. */
static int read_peer_session_state(sqlite3 *db,
                                   long long id,
                                   const char *tenant_id,
                                   peer_session_state *state)
{
    memset(state, 0, sizeof(*state));
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        tenant_id == NULL
            ? "SELECT source_client_id,target_client_id,status," PEER_SESSION_EXPIRED_SQL ","
              "COALESCE(token_hash,'') FROM peer_mesh_session WHERE id=?"
            : "SELECT source_client_id,target_client_id,status," PEER_SESSION_EXPIRED_SQL ","
              "COALESCE(token_hash,'') FROM peer_mesh_session WHERE id=? AND tenant_id=?",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;
    sqlite3_bind_int64(stmt, 1, id);
    if (tenant_id != NULL) sqlite3_bind_text(stmt, 2, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    int found = rc == SQLITE_ROW ? 1 : (rc == SQLITE_DONE ? 0 : -1);
    if (found == 1) {
        state->source_client_id = sqlite3_column_int64(stmt, 0);
        state->target_client_id = sqlite3_column_int64(stmt, 1);
        const unsigned char *status = sqlite3_column_text(stmt, 2);
        snprintf(state->status, sizeof(state->status), "%s", status == NULL ? "" : (const char *)status);
        state->expired = sqlite3_column_int(stmt, 3) != 0;
        const unsigned char *hash = sqlite3_column_text(stmt, 4);
        snprintf(state->token_hash, sizeof(state->token_hash), "%s", hash == NULL ? "" : (const char *)hash);
    }
    sqlite3_finalize(stmt);
    return found;
}

/* Java markClosed: the first close keeps its time. */
static int close_peer_session(sqlite3 *db, long long id)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE peer_mesh_session SET status='CLOSED',"
        "closed_at=COALESCE(NULLIF(closed_at,''),CURRENT_TIMESTAMP),updated_at=CURRENT_TIMESTAMP "
        "WHERE id=? AND status<>'CLOSED'",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, id);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else rc = -1;
    sqlite3_finalize(stmt);
    return rc;
}

/*
 * Java closeIfExpired: 1 when the session is closed, either already or because it has expired and
 * is closed now; 0 when it is still open; -1 on error. Nothing is recorded on a closed session.
 */
static int peer_session_closed_or_expire(sqlite3 *db, long long id, const peer_session_state *state)
{
    if (strcmp(state->status, "CLOSED") == 0) return 1;
    if (!state->expired) return 0;
    return close_peer_session(db, id) == 0 ? 1 : -1;
}

static int peer_session_pair_matches(const peer_session_state *state, long long from, long long to)
{
    return (from == state->source_client_id && to == state->target_client_id)
        || (from == state->target_client_id && to == state->source_client_id);
}

/*
 * The path type a session shows once its byte counters are what they are (Java
 * effectivePathType): whichever path carried more, the current one on a tie.
 */
#define PEER_SESSION_EFFECTIVE_PATH_SQL(direct, relay, tie) \
    "CASE WHEN " relay " > " direct " THEN 'RELAY' WHEN " direct " > " relay " THEN 'DIRECT' " \
    "ELSE " tie " END"
#define PEER_SESSION_CURRENT_PATH_SQL "COALESCE(NULLIF(path_type,''),'DIRECT')"
#define PEER_SESSION_ADD_DIRECT_SQL \
    "(CASE WHEN direct_bytes>9223372036854775807-?1 THEN 9223372036854775807 ELSE direct_bytes+?1 END)"
#define PEER_SESSION_ADD_RELAY_SQL \
    "(CASE WHEN relay_bytes>9223372036854775807-?2 THEN 9223372036854775807 ELSE relay_bytes+?2 END)"

/*
 * A path-report, traffic-report or close from one of the session's two clients, with Java
 * PeerMeshService's rules (reportPath, reportTraffic, closeSession):
 *
 * - a close only closes; the report's other fields are not recorded;
 * - a session that is closed, or has expired (which closes it now), records nothing more: a
 *   path-report cannot reopen it and a traffic report adds no bytes;
 * - traffic adds to the counters and sets the effective path type;
 * - a reported path type is taken as is only while nothing has been counted, and is the effective
 *   one after that.
 */
static int report_peer_mesh_session_impl(const char *path,
                                        const st_storage_client *reporter,
                                        long long id,
                                        const char *path_type,
                                        const char *status,
                                        long long rtt_millis,
                                        const char *local_endpoint,
                                        const char *remote_endpoint,
                                        long long direct_bytes,
                                        long long relay_bytes,
                                        int close_session,
                                        st_storage_peer_mesh_session *out_session,
                                        const st_storage_control_source *control)
{
    if (out_session != NULL) memset(out_session, 0, sizeof(*out_session));
    if (reporter == NULL || id <= 0) return -1;
    if (direct_bytes < 0) direct_bytes = 0;
    if (relay_bytes < 0) relay_bytes = 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    int rc = exec_sql(db, "BEGIN IMMEDIATE");
    if (rc == 0) rc = peer_control_write_check(db, control, reporter->id, reporter->tenant_id);
    peer_session_state state;
    if (rc == 0) {
        int found = read_peer_session_state(db, id, reporter->tenant_id, &state);
        rc = found == 1 && (state.source_client_id == reporter->id || state.target_client_id == reporter->id) ? 0 : -1;
    }
    if (rc == 0 && close_session) {
        rc = close_peer_session(db, id);
    } else if (rc == 0) {
        int closed = peer_session_closed_or_expire(db, id, &state);
        if (closed < 0) rc = -1;
        if (closed == 0) {
            char next_path[41];
            char next_status[41];
            snprintf(next_path, sizeof(next_path), "%s", path_type == NULL ? "" : path_type);
            snprintf(next_status, sizeof(next_status), "%s", status == NULL ? "" : status);
            sqlite3_stmt *stmt = NULL;
            rc = sqlite3_prepare_v2(db,
                "UPDATE peer_mesh_session SET path_type=CASE "
                "WHEN ?1>0 OR ?2>0 THEN "
                PEER_SESSION_EFFECTIVE_PATH_SQL(PEER_SESSION_ADD_DIRECT_SQL, PEER_SESSION_ADD_RELAY_SQL,
                                                PEER_SESSION_CURRENT_PATH_SQL) " "
                "WHEN ?3='' THEN path_type "
                "WHEN direct_bytes<=0 AND relay_bytes<=0 THEN ?3 "
                "ELSE " PEER_SESSION_EFFECTIVE_PATH_SQL("direct_bytes", "relay_bytes",
                                                        PEER_SESSION_CURRENT_PATH_SQL) " END,"
                "status=CASE WHEN ?4='' THEN status ELSE ?4 END,"
                "rtt_millis=CASE WHEN ?5<0 THEN rtt_millis ELSE ?5 END,"
                "local_endpoint=COALESCE(?6,local_endpoint),remote_endpoint=COALESCE(?7,remote_endpoint),"
                "direct_bytes=" PEER_SESSION_ADD_DIRECT_SQL ",relay_bytes=" PEER_SESSION_ADD_RELAY_SQL ","
                "last_traffic_at=CASE WHEN ?1>0 OR ?2>0 THEN CURRENT_TIMESTAMP ELSE last_traffic_at END,"
                /* Java: every path-report is a keepalive; a traffic report is one when it counts bytes. */
                "last_keepalive_at=CASE WHEN ?4<>'' OR ?1>0 OR ?2>0 THEN CURRENT_TIMESTAMP "
                "ELSE last_keepalive_at END,"
                "updated_at=CURRENT_TIMESTAMP "
                "WHERE id=?8 AND status<>'CLOSED' AND NOT " PEER_SESSION_EXPIRED_SQL,
                -1, &stmt, NULL);
            if (rc == SQLITE_OK) {
                sqlite3_bind_int64(stmt, 1, direct_bytes);
                sqlite3_bind_int64(stmt, 2, relay_bytes);
                sqlite3_bind_text(stmt, 3, next_path, -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(stmt, 4, next_status, -1, SQLITE_TRANSIENT);
                sqlite3_bind_int64(stmt, 5, rtt_millis);
                bind_nullable_text_limit(stmt, 6, local_endpoint, 255);
                bind_nullable_text_limit(stmt, 7, remote_endpoint, 255);
                sqlite3_bind_int64(stmt, 8, id);
                rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
            } else rc = -1;
            sqlite3_finalize(stmt);
        }
    }
    st_storage_peer_mesh_session staged = {0};
    if (rc == 0 && out_session != NULL) rc = read_peer_mesh_session(db, reporter->tenant_id, id, &staged);
    rc = peer_control_write_postcheck(db, control, reporter->id, reporter->tenant_id, rc);
    if (rc == 0) rc = exec_sql(db, "COMMIT");
    if (rc != 0) (void)exec_sql(db, "ROLLBACK");
    sqlite3_close(db);
    if (rc == 0 && out_session != NULL) *out_session = staged;
    return rc;
}

int st_storage_report_peer_mesh_session(const char *path, const st_storage_client *reporter,
    long long id, const char *path_type, const char *status, long long rtt_millis,
    const char *local_endpoint, const char *remote_endpoint, long long direct_bytes, long long relay_bytes,
    int close_session, st_storage_peer_mesh_session *out_session)
{ return report_peer_mesh_session_impl(path, reporter, id, path_type, status, rtt_millis, local_endpoint,
    remote_endpoint, direct_bytes, relay_bytes, close_session, out_session, NULL); }

int st_storage_report_peer_mesh_session_from_control(const char *path, const st_storage_control_source *control,
    const st_storage_client *reporter, long long id, const char *path_type, const char *status,
    long long rtt_millis, const char *local_endpoint, const char *remote_endpoint,
    long long direct_bytes, long long relay_bytes, int close_session, st_storage_peer_mesh_session *out_session)
{
    if (control == NULL) { if (out_session != NULL) memset(out_session, 0, sizeof(*out_session)); return ST_STORAGE_CONTROL_SOURCE_RETIRED; }
    return report_peer_mesh_session_impl(path, reporter, id, path_type, status, rtt_millis, local_endpoint,
        remote_endpoint, direct_bytes, relay_bytes, close_session, out_session, control);
}

/*
 * Authorizes one relayed SPM2 frame against its session (Java PeerMeshService
 * authorizeRelayFrameForRelay and validateRelayFrameForRelay): the session must be open and not
 * expired, and the two clients must be its two ends. An expired session is closed here.
 *
 * Both client ids are 0 when TURN authentication is off and the allocations carry no identity:
 * then only the session itself is checked. One id alone is a caller error.
 *
 * The first frame through a NEGOTIATING session activates it on the relay path: probes cross while
 * it negotiates, and a client flushes its first data frames as soon as a probe succeeds, before
 * its path-report can arrive. With account_traffic the frame's bytes are counted too.
 */
int st_storage_authorize_peer_mesh_relay(const char *path,
                                         long long session_id,
                                         long long from_client_id,
                                         long long to_client_id,
                                         long long relay_bytes,
                                         int account_traffic)
{
    int identified = from_client_id > 0 && to_client_id > 0;
    if (session_id <= 0 || relay_bytes < 0
        || (!identified && (from_client_id != 0 || to_client_id != 0))
        || (identified && from_client_id == to_client_id)) return 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    peer_session_state state;
    int allowed = read_peer_session_state(db, session_id, NULL, &state);
    if (allowed == 1) {
        int closed = peer_session_closed_or_expire(db, session_id, &state);
        allowed = closed < 0 ? -1
            : (closed == 0 && (!identified || peer_session_pair_matches(&state, from_client_id, to_client_id)));
    }
    if (allowed == 1 && (account_traffic || strcmp(state.status, "ACTIVE") != 0)) {
        sqlite3_stmt *stmt = NULL;
        int rc = sqlite3_prepare_v2(db,
            account_traffic
                ? "UPDATE peer_mesh_session SET path_type="
                  PEER_SESSION_EFFECTIVE_PATH_SQL("direct_bytes", PEER_SESSION_ADD_RELAY_SQL,
                      "CASE WHEN status<>'ACTIVE' THEN 'RELAY' ELSE " PEER_SESSION_CURRENT_PATH_SQL " END") ","
                  "status='ACTIVE',relay_bytes=" PEER_SESSION_ADD_RELAY_SQL ","
                  "last_traffic_at=CASE WHEN ?2>0 THEN CURRENT_TIMESTAMP ELSE last_traffic_at END,"
                  "last_keepalive_at=CASE WHEN ?2>0 OR status<>'ACTIVE' THEN CURRENT_TIMESTAMP "
                  "ELSE last_keepalive_at END,"
                  "updated_at=CURRENT_TIMESTAMP "
                  "WHERE id=?3 AND status<>'CLOSED' AND NOT " PEER_SESSION_EXPIRED_SQL
                : "UPDATE peer_mesh_session SET path_type='RELAY',status='ACTIVE',"
                  "last_keepalive_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP "
                  "WHERE id=?3 AND status<>'CLOSED' AND status<>'ACTIVE' AND NOT " PEER_SESSION_EXPIRED_SQL,
            -1, &stmt, NULL);
        if (rc == SQLITE_OK) {
            if (account_traffic) sqlite3_bind_int64(stmt, 2, relay_bytes);
            sqlite3_bind_int64(stmt, 3, session_id);
            rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        } else rc = -1;
        sqlite3_finalize(stmt);
        if (rc != 0) allowed = -1;
        /* Closed or expired between the read and this write: the frame is not covered any more. */
        else if (account_traffic && sqlite3_changes(db) != 1) allowed = 0;
    }
    sqlite3_close(db);
    return allowed;
}

/*
 * A connectivity check relayed while the session negotiates (Java authorizeRelayProbe): both ids
 * are named in the probe and must be the session's ends, the session must be open and not expired
 * (an expired one is closed here), and the token must be the session's.
 */
int st_storage_verify_peer_mesh_probe(const char *path,
                                      long long session_id,
                                      long long from_client_id,
                                      long long to_client_id,
                                      const char *token)
{
    if (token == NULL || *token == '\0' || session_id <= 0
        || from_client_id <= 0 || to_client_id <= 0) return 0;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    peer_session_state state;
    int allowed = read_peer_session_state(db, session_id, NULL, &state);
    if (allowed == 1) {
        int closed = peer_session_closed_or_expire(db, session_id, &state);
        allowed = closed < 0 ? -1
            : (closed == 0 && peer_session_pair_matches(&state, from_client_id, to_client_id));
    }
    sqlite3_close(db);
    if (allowed != 1 || strlen(state.token_hash) != ST_SHA256_HEX_LEN) return allowed < 0 ? -1 : 0;
    uint8_t actual[ST_SHA256_LEN];
    uint8_t expected[ST_SHA256_LEN];
    st_sha256((const uint8_t *)token, strlen(token), actual);
    if (st_hex_decode_32(state.token_hash, expected) != 0) return 0;
    return st_constant_time_eq(actual, expected, sizeof(actual)) ? 1 : 0;
}

/*
 * The open sessions between two clients, in either direction, most recently updated first, as
 * Java reusableSessionGrant reads them; the expired ones met on the way are closed and left out.
 */
int st_storage_open_peer_mesh_sessions_between(const char *path,
                                               const char *tenant_id,
                                               long long first_client_id,
                                               long long second_client_id,
                                               st_storage_peer_mesh_session *sessions,
                                               size_t max_sessions,
                                               size_t *session_count)
{
    if (sessions == NULL || session_count == NULL) return -1;
    *session_count = 0U;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    long long ids[64];
    int expired[64];
    size_t found = 0U;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT id," PEER_SESSION_EXPIRED_SQL " FROM peer_mesh_session WHERE tenant_id=? "
        "AND status<>'CLOSED' AND ((source_client_id=? AND target_client_id=?) "
        "OR (source_client_id=? AND target_client_id=?)) ORDER BY updated_at DESC, id DESC LIMIT 64",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, first_client_id);
        sqlite3_bind_int64(stmt, 3, second_client_id);
        sqlite3_bind_int64(stmt, 4, second_client_id);
        sqlite3_bind_int64(stmt, 5, first_client_id);
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW && found < 64U) {
            ids[found] = sqlite3_column_int64(stmt, 0);
            expired[found++] = sqlite3_column_int(stmt, 1) != 0;
        }
        rc = rc == SQLITE_ROW || rc == SQLITE_DONE ? 0 : -1;
    } else rc = -1;
    sqlite3_finalize(stmt);
    for (size_t i = 0U; rc == 0 && i < found; ++i) {
        if (expired[i]) rc = close_peer_session(db, ids[i]);
        else if (*session_count < max_sessions) {
            rc = read_peer_mesh_session(db, tenant_id, ids[i], &sessions[*session_count]);
            if (rc == 0) ++*session_count;
        }
    }
    sqlite3_close(db);
    return rc;
}

static int read_peer_mesh_service_sharing(sqlite3 *db, const char *tenant_id,
                                         st_storage_peer_mesh_service_sharing *out_sharing)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT enabled,mdns_import_enabled,updated_by,updated_at FROM peer_mesh_service_sharing WHERE tenant_id=?",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            memset(out_sharing, 0, sizeof(*out_sharing));
            out_sharing->enabled = sqlite3_column_int(stmt, 0) != 0;
            out_sharing->mdns_import_enabled = sqlite3_column_int(stmt, 1) != 0;
            if (copy_text_column(stmt, 2, out_sharing->updated_by, sizeof(out_sharing->updated_by)) != 0
                || copy_text_column(stmt, 3, out_sharing->updated_at, sizeof(out_sharing->updated_at)) != 0) rc = SQLITE_ERROR;
        }
    }
    sqlite3_finalize(stmt);
    return rc == SQLITE_ROW ? 0 : (rc == SQLITE_DONE ? 1 : -1);
}

int st_storage_get_peer_mesh_service_sharing(const char *path, const char *tenant_id,
                                             st_storage_peer_mesh_service_sharing *out_sharing)
{
    if (out_sharing == NULL) return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    int rc = read_peer_mesh_service_sharing(db, tenant_id, out_sharing);
    sqlite3_close(db);
    return rc;
}

int st_storage_upsert_peer_mesh_service_sharing(const char *path,
                                                const char *tenant_id,
                                                int enabled,
                                                int mdns_import_enabled,
                                                const char *updated_by,
                                                st_storage_peer_mesh_service_sharing *out_sharing)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO peer_mesh_service_sharing(tenant_id,enabled,mdns_import_enabled,updated_by,updated_at) "
        "VALUES(?,?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(tenant_id) DO UPDATE SET enabled=excluded.enabled,"
        "mdns_import_enabled=excluded.mdns_import_enabled,updated_by=excluded.updated_by,updated_at=CURRENT_TIMESTAMP",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 2, enabled ? 1 : 0);
        sqlite3_bind_int(stmt, 3, mdns_import_enabled ? 1 : 0);
        bind_nullable_text_limit(stmt, 4, updated_by, 127);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else rc = -1;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 && out_sharing != NULL
        ? st_storage_get_peer_mesh_service_sharing(path, tenant_id, out_sharing) : rc;
}

static int scan_peer_mesh_service(sqlite3_stmt *stmt, st_storage_peer_mesh_service *service)
{
    memset(service, 0, sizeof(*service));
    service->id = sqlite3_column_int64(stmt, 0);
    service->client_id = sqlite3_column_int64(stmt, 2);
    service->target_port = sqlite3_column_int(stmt, 10);
    service->published_port = sqlite3_column_int(stmt, 11);
    service->enabled = sqlite3_column_int(stmt, 13) != 0;
    return copy_text_column(stmt, 1, service->tenant_id, sizeof(service->tenant_id)) == 0
        && copy_text_column(stmt, 3, service->client_name, sizeof(service->client_name)) == 0
        && copy_text_column(stmt, 4, service->service_id, sizeof(service->service_id)) == 0
        && copy_text_column(stmt, 5, service->name, sizeof(service->name)) == 0
        && copy_text_column(stmt, 6, service->description, sizeof(service->description)) == 0
        && copy_text_column(stmt, 7, service->transport, sizeof(service->transport)) == 0
        && copy_text_column(stmt, 8, service->application, sizeof(service->application)) == 0
        && copy_text_column(stmt, 9, service->target_host, sizeof(service->target_host)) == 0
        && copy_text_column(stmt, 12, service->path, sizeof(service->path)) == 0
        && copy_text_column(stmt, 14, service->visibility, sizeof(service->visibility)) == 0
        && copy_text_column(stmt, 15, service->allowed_client_ids, sizeof(service->allowed_client_ids)) == 0
        && copy_text_column(stmt, 16, service->created_at, sizeof(service->created_at)) == 0
        && copy_text_column(stmt, 17, service->updated_at, sizeof(service->updated_at)) == 0 ? 0 : -1;
}

static const char *peer_mesh_service_select(void)
{
    return "SELECT s.id,s.tenant_id,s.client_id,s.client_name,s.service_id,s.name,s.description,"
        "s.transport,s.application,s.target_host,s.target_port,s.published_port,s.path,s.enabled,"
        "s.visibility,s.allowed_client_ids,s.created_at,s.updated_at FROM peer_mesh_shared_service s";
}

void st_storage_peer_mesh_config_free(st_storage_peer_mesh_config *config)
{
    if (config == NULL) return;
    for (size_t i = 0; i < config->service_count; ++i) free(config->services[i].allowed_peer_ips);
    free(config->services);
    memset(config, 0, sizeof(*config));
}

static int config_service_allows(const st_storage_peer_mesh_service *service, long long id)
{
    const char *nonspace = service->allowed_client_ids;
    while (isspace((unsigned char)*nonspace)) ++nonspace;
    if (*nonspace == '\0') return 1;
    char copy[sizeof(service->allowed_client_ids)];
    strcpy(copy, service->allowed_client_ids);
    int matched = 0;
    for (char *part = copy; part != NULL;) {
        char *next = strchr(part, ',');
        if (next != NULL) *next++ = '\0';
        while (isspace((unsigned char)*part)) ++part;
        char *last = part + strlen(part);
        while (last > part && isspace((unsigned char)last[-1])) *--last = '\0';
        char *end = NULL;
        errno = 0;
        long long value = strtoll(part, &end, 10);
        if (errno || end == part || *end != '\0' || value <= 0) return 0;
        matched |= value == id;
        part = next;
    }
    return matched;
}

static int catalog_service_allows(const st_storage_peer_mesh_service *service,
    const st_storage_client *publisher, const st_storage_client *recipient)
{
    if (!strcmp(service->visibility, "OWNER"))
        return !strcmp(normalize_owner_username(publisher->owner_username), normalize_owner_username(recipient->owner_username));
    return !strcmp(service->visibility, "ACL") && config_service_allows(service, recipient->id);
}

int st_storage_load_peer_mesh_config(const char *path, const st_storage_client *cached,
    int ensure_device, int include_services, st_storage_peer_mesh_config *out)
{
    if (out == NULL || out->services != NULL || out->service_count != 0) return -1;
    memset(out, 0, sizeof(*out));
    if (cached == NULL || cached->id <= 0) return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    st_storage_peer_mesh_config staged = {0};
    typedef struct { st_storage_client client; char ip[64]; } config_recipient;
    config_recipient *recipients = NULL;
    size_t recipient_count = 0, recipient_capacity = 0, service_capacity = 0;
    sqlite3_stmt *stmt = NULL;
    int rc = exec_sql(db, ensure_device ? "BEGIN IMMEDIATE" : "BEGIN");
    int transaction = rc == 0;
    if (rc != 0) goto done;
    if (load_client(db, cached->id, &staged.client) != 0 || !staged.client.enabled
        || strcmp(staged.client.tenant_id, cached->tenant_id) != 0) { rc = -1; goto done; }
    if (ensure_device) {
        rc = ensure_peer_mesh_device_on_db(db, &staged.client);
        st_storage_client checked = {0};
        if (rc == 0 && (load_client(db, cached->id, &checked) != 0 || !checked.enabled
            || strcmp(checked.tenant_id, staged.client.tenant_id) != 0
            || strcmp(checked.owner_username, staged.client.owner_username) != 0
            || strcmp(checked.client_name, staged.client.client_name) != 0)) rc = -1;
        if (rc == 0) rc = read_peer_mesh_device(db, staged.client.tenant_id, staged.client.id, &staged.device);
        if (rc == 0 && (strcmp(staged.device.owner_username, staged.client.owner_username) != 0
            || strcmp(staged.device.client_name, staged.client.client_name) != 0)) rc = -1;
        if (rc != 0) goto done;
        staged.has_device = 1;
        staged.device.message_send_capable = staged.client.message_send_capable;
        staged.device.message_receive_capable = staged.client.message_receive_capable;
        staged.device.message_attachments_capable = staged.client.message_attachments_capable;
        staged.device.message_media_preview_capable = staged.client.message_media_preview_capable;
        staged.device.message_max_attachment_bytes = staged.client.message_max_attachment_bytes;
    }
    rc = read_peer_mesh_service_sharing(db, staged.client.tenant_id, &staged.sharing);
    if (rc < 0) goto done;
    rc = 0; /* Missing tenant settings mean disabled, just as before. */
    if (!include_services) goto done;
    char sql[1024];
    int written = snprintf(sql, sizeof(sql), "%s WHERE s.tenant_id=? AND s.client_id=? ORDER BY s.client_name,s.name",
                           peer_mesh_service_select());
    if (written <= 0 || (size_t)written >= sizeof(sql)
        || sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) { rc = -1; goto done; }
    sqlite3_bind_text(stmt, 1, staged.client.tenant_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, staged.client.id);
    int step;
    while ((step = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (storage_reserve((void **)&staged.services, staged.service_count, &service_capacity, sizeof(*staged.services)) != 0) { rc = -1; break; }
        st_storage_peer_mesh_config_service *service = &staged.services[staged.service_count++];
        memset(service, 0, sizeof(*service));
        if (scan_peer_mesh_service(stmt, &service->service) != 0) { rc = -1; break; }
    }
    if (step != SQLITE_DONE) rc = -1;
    sqlite3_finalize(stmt); stmt = NULL;
    if (rc != 0 || staged.service_count == 0) goto done;
    if (sqlite3_prepare_v2(db,
        "SELECT c.rowid FROM client_account c JOIN peer_mesh_device d ON d.client_id=c.rowid AND d.tenant_id=c.tenant_id "
        "WHERE c.tenant_id=? AND c.enabled<>0 AND d.enabled=1 AND c.rowid<>? ORDER BY c.client_name",
        -1, &stmt, NULL) != SQLITE_OK) { rc = -1; goto done; }
    sqlite3_bind_text(stmt, 1, staged.client.tenant_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, staged.client.id);
    while ((step = sqlite3_step(stmt)) == SQLITE_ROW) {
        st_storage_client client = {0};
        st_storage_peer_mesh_device device = {0};
        int allowed = 0;
        if (load_client(db, sqlite3_column_int64(stmt, 0), &client) != 0
            || can_peer_on_db(db, &client, &staged.client, &allowed) != 0) { rc = -1; break; }
        if (!allowed) continue;
        if (read_peer_mesh_device(db, client.tenant_id, client.id, &device) != 0) { rc = -1; break; }
        if (device.virtual_ip[0] == '\0') continue;
        if (storage_reserve((void **)&recipients, recipient_count, &recipient_capacity, sizeof(*recipients)) != 0) { rc = -1; break; }
        recipients[recipient_count].client = client;
        strcpy(recipients[recipient_count++].ip, device.virtual_ip);
    }
    if (step != SQLITE_DONE) rc = -1;
    sqlite3_finalize(stmt); stmt = NULL;
    for (size_t i = 0; rc == 0 && i < staged.service_count; ++i) {
        st_storage_peer_mesh_config_service *service = &staged.services[i];
        size_t capacity = 0;
        for (size_t j = 0; service->service.enabled && j < recipient_count; ++j) {
            const config_recipient *recipient = &recipients[j];
            if (!catalog_service_allows(&service->service, &staged.client, &recipient->client)) continue;
            if (storage_reserve((void **)&service->allowed_peer_ips, service->allowed_peer_count, &capacity,
                                sizeof(*service->allowed_peer_ips)) != 0) { rc = -1; break; }
            strcpy(service->allowed_peer_ips[service->allowed_peer_count++], recipient->ip);
        }
    }
done:
    sqlite3_finalize(stmt);
    free(recipients);
    if (transaction && rc == 0) {
        if (exec_sql(db, "COMMIT") == 0) transaction = 0;
        else rc = -1;
    }
    if (transaction) (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    sqlite3_close(db);
    if (rc == 0) { *out = staged; memset(&staged, 0, sizeof(staged)); }
    st_storage_peer_mesh_config_free(&staged);
    return rc;
}

/*
 * The visible services, by client name and service name; id > 0 keeps the one with that id. Every
 * match lands in a heap array that grows with the rows (NULL when there is none).
 */
static int list_peer_mesh_services(const char *path,
                                   const char *tenant_id,
                                   const char *owner_username,
                                   int include_all_clients,
                                   long long id,
                                   st_storage_peer_mesh_service **services,
                                   size_t *service_count)
{
    *services = NULL;
    *service_count = 0U;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    char sql[1024];
    int written = snprintf(sql, sizeof(sql), "%s %s WHERE s.tenant_id=?%s%s ORDER BY s.client_name,s.name",
        peer_mesh_service_select(), include_all_clients ? "" : "JOIN client_account c ON c.rowid=s.client_id",
        include_all_clients ? "" : " AND c.owner_username=?", id > 0 ? " AND s.id=?" : "");
    sqlite3_stmt *stmt = NULL;
    int rc = written > 0 && (size_t)written < sizeof(sql)
        ? sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) : SQLITE_ERROR;
    st_storage_peer_mesh_service *items = NULL;
    size_t count = 0U;
    size_t capacity = 0U;
    if (rc == SQLITE_OK) {
        int bind_index = 1;
        sqlite3_bind_text(stmt, bind_index++, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        if (!include_all_clients) {
            sqlite3_bind_text(stmt, bind_index++, normalize_owner_username(owner_username), -1, SQLITE_TRANSIENT);
        }
        if (id > 0) sqlite3_bind_int64(stmt, bind_index, id);
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            if (storage_reserve((void **)&items, count, &capacity, sizeof(*items)) != 0
                || scan_peer_mesh_service(stmt, &items[count]) != 0) { rc = SQLITE_ERROR; break; }
            ++count;
        }
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    if (rc != SQLITE_DONE) {
        free(items);
        return -1;
    }
    *services = items;
    *service_count = count;
    return 0;
}

int st_storage_list_peer_mesh_services_visible(const char *path,
                                               const char *tenant_id,
                                               const char *owner_username,
                                               int include_all_clients,
                                               st_storage_peer_mesh_service **services,
                                               size_t *service_count)
{
    if (services == NULL || service_count == NULL) return -1;
    return list_peer_mesh_services(path, tenant_id, owner_username, include_all_clients, 0, services,
                                   service_count);
}

int st_storage_get_peer_mesh_service_visible(const char *path,
                                             long long id,
                                             const char *tenant_id,
                                             const char *owner_username,
                                             int include_all_clients,
                                             st_storage_peer_mesh_service *out_service)
{
    if (out_service == NULL || id <= 0) return -1;
    st_storage_peer_mesh_service *items = NULL;
    size_t count = 0U;
    if (list_peer_mesh_services(path, tenant_id, owner_username, include_all_clients, id, &items, &count) != 0) {
        return -1;
    }
    if (count > 0U) *out_service = items[0];
    free(items);
    return count > 0U ? 0 : 1;
}

int st_storage_upsert_peer_mesh_service(const char *path,
                                        const st_storage_peer_mesh_service *service,
                                        st_storage_peer_mesh_service *out_service)
{
    if (service == NULL || service->client_id <= 0) return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    const char *sql = service->id > 0
        ? "UPDATE peer_mesh_shared_service SET name=?,description=?,transport=?,application=?,target_host=?,"
          "target_port=?,published_port=?,path=?,enabled=?,visibility=?,allowed_client_ids=?,updated_at=CURRENT_TIMESTAMP "
          "WHERE id=? AND tenant_id=?"
        : "INSERT INTO peer_mesh_shared_service(tenant_id,client_id,client_name,service_id,name,description,transport,"
          "application,target_host,target_port,published_port,path,enabled,visibility,allowed_client_ids,created_at,updated_at) "
          "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)";
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc == SQLITE_OK && service->id > 0) {
        sqlite3_bind_text(stmt, 1, service->name, -1, SQLITE_TRANSIENT);
        bind_nullable_text_limit(stmt, 2, service->description, 200);
        sqlite3_bind_text(stmt, 3, service->transport, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, service->application, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, service->target_host, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 6, service->target_port);
        sqlite3_bind_int(stmt, 7, service->published_port);
        bind_nullable_text_limit(stmt, 8, service->path, 255);
        sqlite3_bind_int(stmt, 9, service->enabled ? 1 : 0);
        sqlite3_bind_text(stmt, 10, service->visibility, -1, SQLITE_TRANSIENT);
        bind_nullable_text_limit(stmt, 11, service->allowed_client_ids, 511);
        sqlite3_bind_int64(stmt, 12, service->id);
        sqlite3_bind_text(stmt, 13, normalize_tenant_id(service->tenant_id), -1, SQLITE_TRANSIENT);
    } else if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(service->tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, service->client_id);
        sqlite3_bind_text(stmt, 3, service->client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, service->service_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, service->name, -1, SQLITE_TRANSIENT);
        bind_nullable_text_limit(stmt, 6, service->description, 200);
        sqlite3_bind_text(stmt, 7, service->transport, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 8, service->application, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 9, service->target_host, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 10, service->target_port);
        sqlite3_bind_int(stmt, 11, service->published_port);
        bind_nullable_text_limit(stmt, 12, service->path, 255);
        sqlite3_bind_int(stmt, 13, service->enabled ? 1 : 0);
        sqlite3_bind_text(stmt, 14, service->visibility, -1, SQLITE_TRANSIENT);
        bind_nullable_text_limit(stmt, 15, service->allowed_client_ids, 511);
    }
    if (rc == SQLITE_OK) rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    else rc = -1;
    sqlite3_finalize(stmt);
    long long id = service->id > 0 ? service->id : sqlite3_last_insert_rowid(db);
    sqlite3_close(db);
    return rc == 0 && out_service != NULL
        ? st_storage_get_peer_mesh_service_visible(path, id, service->tenant_id, "", 1, out_service) : rc;
}

int st_storage_delete_peer_mesh_service(const char *path,
                                        long long id,
                                        const char *tenant_id)
{
    sqlite3 *db = NULL;
    if (id <= 0 || open_db(path, &db) != 0) return -1;
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "DELETE FROM peer_mesh_shared_service WHERE id=? AND tenant_id=?", -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, id);
        sqlite3_bind_text(stmt, 2, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) != SQLITE_DONE) rc = -1;
        else rc = sqlite3_changes(db) == 1 ? 0 : 1;
    } else rc = -1;
    sqlite3_finalize(stmt);
    /* The service's workbench references go with it, in the same transaction. */
    if (rc == 0 && workbench_delete_object_refs(db, "peer-service", id) != 0) rc = -1;
    if (rc == 0) {
        if (exec_sql(db, "COMMIT") != 0) rc = -1;
    }
    if (rc != 0) (void)exec_sql(db, "ROLLBACK");
    sqlite3_close(db);
    return rc;
}

static const char *peer_mesh_egress_policy_select(void)
{
    return "SELECT id,tenant_id,owner_username,egress_client_id,egress_client_name,enabled,scope,"
        "allowed_consumer_client_ids,destination_rules,max_concurrent_flows,max_flows_per_consumer,"
        "idle_timeout_seconds,created_at,updated_at,domain_rules FROM peer_mesh_egress_policy";
}

static int scan_peer_mesh_egress_policy(sqlite3_stmt *stmt, st_storage_peer_mesh_egress_policy *policy)
{
    memset(policy, 0, sizeof(*policy));
    policy->id = sqlite3_column_int64(stmt, 0);
    policy->egress_client_id = sqlite3_column_int64(stmt, 3);
    policy->enabled = sqlite3_column_int(stmt, 5) != 0;
    policy->max_concurrent_flows = sqlite3_column_int(stmt, 9);
    policy->max_flows_per_consumer = sqlite3_column_int(stmt, 10);
    policy->idle_timeout_seconds = sqlite3_column_int(stmt, 11);
    return copy_text_column(stmt, 1, policy->tenant_id, sizeof(policy->tenant_id)) == 0
        && copy_text_column(stmt, 2, policy->owner_username, sizeof(policy->owner_username)) == 0
        && copy_text_column(stmt, 4, policy->egress_client_name, sizeof(policy->egress_client_name)) == 0
        && copy_text_column(stmt, 6, policy->scope, sizeof(policy->scope)) == 0
        && copy_text_column(stmt, 7, policy->allowed_consumer_client_ids,
                            sizeof(policy->allowed_consumer_client_ids)) == 0
        && copy_text_column(stmt, 8, policy->destination_rules, sizeof(policy->destination_rules)) == 0
        && copy_text_column(stmt, 12, policy->created_at, sizeof(policy->created_at)) == 0
        && copy_text_column(stmt, 13, policy->updated_at, sizeof(policy->updated_at)) == 0
        && copy_text_column(stmt, 14, policy->domain_rules, sizeof(policy->domain_rules)) == 0 ? 0 : -1;
}

int st_storage_list_peer_mesh_egress_policies(const char *path,
                                              const char *tenant_id,
                                              int enabled_only,
                                              st_storage_peer_mesh_egress_policy **policies,
                                              size_t *policy_count)
{
    if (policies == NULL || policy_count == NULL) return -1;
    *policies = NULL;
    *policy_count = 0U;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    char sql[768];
    int written = snprintf(sql, sizeof(sql), "%s WHERE tenant_id=?%s ORDER BY egress_client_name",
        peer_mesh_egress_policy_select(), enabled_only ? " AND enabled=1" : "");
    sqlite3_stmt *stmt = NULL;
    int rc = written > 0 && (size_t)written < sizeof(sql)
        ? sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) : SQLITE_ERROR;
    st_storage_peer_mesh_egress_policy *items = NULL;
    size_t count = 0U;
    size_t capacity = 0U;
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            if (storage_reserve((void **)&items, count, &capacity, sizeof(*items)) != 0
                || scan_peer_mesh_egress_policy(stmt, &items[count]) != 0) {
                rc = SQLITE_ERROR;
                break;
            }
            ++count;
        }
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    if (rc != SQLITE_DONE) {
        free(items);
        return -1;
    }
    *policies = items;
    *policy_count = count;
    return 0;
}

/* Returns 0 on a hit, 1 when the row is absent, -1 on a storage failure. */
static int peer_mesh_egress_policy_lookup(const char *path,
                                          const char *column,
                                          long long key,
                                          const char *tenant_id,
                                          st_storage_peer_mesh_egress_policy *out_policy)
{
    if (out_policy == NULL || key <= 0) return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    char sql[768];
    int written = snprintf(sql, sizeof(sql), "%s WHERE tenant_id=? AND %s=?",
        peer_mesh_egress_policy_select(), column);
    sqlite3_stmt *stmt = NULL;
    int rc = written > 0 && (size_t)written < sizeof(sql)
        ? sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) : SQLITE_ERROR;
    int result = -1;
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, key);
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) result = scan_peer_mesh_egress_policy(stmt, out_policy) == 0 ? 0 : -1;
        else if (rc == SQLITE_DONE) result = 1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return result;
}

int st_storage_get_peer_mesh_egress_policy(const char *path,
                                           long long id,
                                           const char *tenant_id,
                                           st_storage_peer_mesh_egress_policy *out_policy)
{
    return peer_mesh_egress_policy_lookup(path, "id", id, tenant_id, out_policy);
}

int st_storage_find_peer_mesh_egress_policy_by_client(const char *path,
                                                      const char *tenant_id,
                                                      long long egress_client_id,
                                                      st_storage_peer_mesh_egress_policy *out_policy)
{
    return peer_mesh_egress_policy_lookup(path, "egress_client_id", egress_client_id, tenant_id, out_policy);
}

int st_storage_upsert_peer_mesh_egress_policy(const char *path,
                                              const st_storage_peer_mesh_egress_policy *policy,
                                              st_storage_peer_mesh_egress_policy *out_policy)
{
    if (policy == NULL || policy->egress_client_id <= 0) return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    const char *sql = policy->id > 0
        ? "UPDATE peer_mesh_egress_policy SET owner_username=?,egress_client_name=?,enabled=?,scope=?,"
          "allowed_consumer_client_ids=?,destination_rules=?,max_concurrent_flows=?,"
          "max_flows_per_consumer=?,idle_timeout_seconds=?,domain_rules=?,updated_at=CURRENT_TIMESTAMP "
          "WHERE id=? AND tenant_id=?"
        : "INSERT INTO peer_mesh_egress_policy(tenant_id,owner_username,egress_client_id,egress_client_name,"
          "enabled,scope,allowed_consumer_client_ids,destination_rules,max_concurrent_flows,"
          "max_flows_per_consumer,idle_timeout_seconds,domain_rules,created_at,updated_at) "
          "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)";
    /* The column is NOT NULL: a caller that left the rules unset stores none. */
    const char *domain_rules = policy->domain_rules[0] == '\0' ? "[]" : policy->domain_rules;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc == SQLITE_OK && policy->id > 0) {
        sqlite3_bind_text(stmt, 1, normalize_owner_username(policy->owner_username), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, policy->egress_client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 3, policy->enabled ? 1 : 0);
        sqlite3_bind_text(stmt, 4, policy->scope, -1, SQLITE_TRANSIENT);
        bind_nullable_text_limit(stmt, 5, policy->allowed_consumer_client_ids, 511);
        bind_nullable_text_limit(stmt, 6, policy->destination_rules, 4096);
        sqlite3_bind_int(stmt, 7, policy->max_concurrent_flows);
        sqlite3_bind_int(stmt, 8, policy->max_flows_per_consumer);
        sqlite3_bind_int(stmt, 9, policy->idle_timeout_seconds);
        sqlite3_bind_text(stmt, 10, domain_rules, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 11, policy->id);
        sqlite3_bind_text(stmt, 12, normalize_tenant_id(policy->tenant_id), -1, SQLITE_TRANSIENT);
    } else if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(policy->tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, normalize_owner_username(policy->owner_username), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 3, policy->egress_client_id);
        sqlite3_bind_text(stmt, 4, policy->egress_client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 5, policy->enabled ? 1 : 0);
        sqlite3_bind_text(stmt, 6, policy->scope, -1, SQLITE_TRANSIENT);
        bind_nullable_text_limit(stmt, 7, policy->allowed_consumer_client_ids, 511);
        bind_nullable_text_limit(stmt, 8, policy->destination_rules, 4096);
        sqlite3_bind_int(stmt, 9, policy->max_concurrent_flows);
        sqlite3_bind_int(stmt, 10, policy->max_flows_per_consumer);
        sqlite3_bind_int(stmt, 11, policy->idle_timeout_seconds);
        sqlite3_bind_text(stmt, 12, domain_rules, -1, SQLITE_TRANSIENT);
    }
    if (rc == SQLITE_OK) rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
    else rc = -1;
    sqlite3_finalize(stmt);
    long long id = policy->id > 0 ? policy->id : sqlite3_last_insert_rowid(db);
    sqlite3_close(db);
    return rc == 0 && out_policy != NULL
        ? st_storage_get_peer_mesh_egress_policy(path, id, policy->tenant_id, out_policy) : rc;
}

int st_storage_delete_peer_mesh_egress_policy(const char *path,
                                              long long id,
                                              const char *tenant_id)
{
    sqlite3 *db = NULL;
    if (id <= 0 || open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "DELETE FROM peer_mesh_egress_policy WHERE id=? AND tenant_id=?", -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, id);
        sqlite3_bind_text(stmt, 2, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : 1;
    } else rc = -1;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc;
}

static const char *peer_mesh_egress_activity_select(void)
{
    return "SELECT id,tenant_id,egress_client_id,egress_client_name,session_id,revision,active_flows,"
        "total_flows,rejected_flows,bytes_in,bytes_out,reported_at,created_at,updated_at "
        "FROM peer_mesh_egress_activity";
}

static int scan_peer_mesh_egress_activity(sqlite3_stmt *stmt, st_storage_peer_mesh_egress_activity *row)
{
    memset(row, 0, sizeof(*row));
    row->id = sqlite3_column_int64(stmt, 0);
    row->egress_client_id = sqlite3_column_int64(stmt, 2);
    row->session_id = sqlite3_column_int64(stmt, 4);
    row->revision = sqlite3_column_int64(stmt, 5);
    row->active_flows = sqlite3_column_int64(stmt, 6);
    row->total_flows = sqlite3_column_int64(stmt, 7);
    row->bytes_in = sqlite3_column_int64(stmt, 9);
    row->bytes_out = sqlite3_column_int64(stmt, 10);
    return copy_text_column(stmt, 1, row->tenant_id, sizeof(row->tenant_id)) == 0
        && copy_text_column(stmt, 3, row->egress_client_name, sizeof(row->egress_client_name)) == 0
        && copy_text_column(stmt, 8, row->rejected_flows, sizeof(row->rejected_flows)) == 0
        && copy_text_column(stmt, 11, row->reported_at, sizeof(row->reported_at)) == 0
        && copy_text_column(stmt, 12, row->created_at, sizeof(row->created_at)) == 0
        && copy_text_column(stmt, 13, row->updated_at, sizeof(row->updated_at)) == 0 ? 0 : -1;
}

int st_storage_list_peer_mesh_egress_activity(const char *path,
                                              const char *tenant_id,
                                              st_storage_peer_mesh_egress_activity **rows,
                                              size_t *row_count)
{
    if (rows == NULL || row_count == NULL) return -1;
    *rows = NULL;
    *row_count = 0U;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    char sql[768];
    int written = snprintf(sql, sizeof(sql), "%s WHERE tenant_id=? ORDER BY egress_client_name",
        peer_mesh_egress_activity_select());
    sqlite3_stmt *stmt = NULL;
    int rc = written > 0 && (size_t)written < sizeof(sql)
        ? sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) : SQLITE_ERROR;
    st_storage_peer_mesh_egress_activity *items = NULL;
    size_t count = 0U;
    size_t capacity = 0U;
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            if (storage_reserve((void **)&items, count, &capacity, sizeof(*items)) != 0
                || scan_peer_mesh_egress_activity(stmt, &items[count]) != 0) {
                rc = SQLITE_ERROR;
                break;
            }
            ++count;
        }
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    if (rc != SQLITE_DONE) {
        free(items);
        return -1;
    }
    *rows = items;
    *row_count = count;
    return 0;
}

/* Returns 0 on a hit, 1 when the device has never reported, -1 on a storage failure. */
int st_storage_find_peer_mesh_egress_activity(const char *path,
                                              const char *tenant_id,
                                              long long egress_client_id,
                                              st_storage_peer_mesh_egress_activity *out_row)
{
    if (out_row == NULL || egress_client_id <= 0) return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    char sql[768];
    int written = snprintf(sql, sizeof(sql), "%s WHERE tenant_id=? AND egress_client_id=?",
        peer_mesh_egress_activity_select());
    sqlite3_stmt *stmt = NULL;
    int rc = written > 0 && (size_t)written < sizeof(sql)
        ? sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) : SQLITE_ERROR;
    int result = -1;
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, egress_client_id);
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) result = scan_peer_mesh_egress_activity(stmt, out_row) == 0 ? 0 : -1;
        else if (rc == SQLITE_DONE) result = 1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return result;
}

static int upsert_peer_mesh_egress_activity_impl(const char *path,
    const st_storage_peer_mesh_egress_activity *row, const st_storage_control_source *control)
{
    if (row == NULL || row->egress_client_id <= 0) return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    if (control != NULL) {
        int guard = exec_sql(db, "BEGIN IMMEDIATE");
        if (guard == 0) guard = peer_control_write_check(db, control, row->egress_client_id, row->tenant_id);
        if (guard == 0 && row->session_id != control->session_id) guard = ST_STORAGE_CONTROL_SOURCE_RETIRED;
        if (guard != 0) { (void)exec_sql(db, "ROLLBACK"); sqlite3_close(db); return guard; }
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO peer_mesh_egress_activity(tenant_id,egress_client_id,egress_client_name,session_id,"
        "revision,active_flows,total_flows,rejected_flows,bytes_in,bytes_out,reported_at,created_at,updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP) "
        "ON CONFLICT(tenant_id,egress_client_id) DO UPDATE SET egress_client_name=excluded.egress_client_name,"
        "session_id=excluded.session_id,revision=excluded.revision,active_flows=excluded.active_flows,"
        "total_flows=excluded.total_flows,rejected_flows=excluded.rejected_flows,bytes_in=excluded.bytes_in,"
        "bytes_out=excluded.bytes_out,reported_at=excluded.reported_at,updated_at=CURRENT_TIMESTAMP",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(row->tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, row->egress_client_id);
        sqlite3_bind_text(stmt, 3, control == NULL ? row->egress_client_name : control->client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 4, row->session_id);
        sqlite3_bind_int64(stmt, 5, row->revision);
        sqlite3_bind_int64(stmt, 6, row->active_flows);
        sqlite3_bind_int64(stmt, 7, row->total_flows);
        bind_nullable_text_limit(stmt, 8, row->rejected_flows, 1023);
        sqlite3_bind_int64(stmt, 9, row->bytes_in);
        sqlite3_bind_int64(stmt, 10, row->bytes_out);
        sqlite3_bind_text(stmt, 11, row->reported_at, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else rc = -1;
    sqlite3_finalize(stmt);
    if (control != NULL) {
        rc = peer_control_write_postcheck(db, control, row->egress_client_id, row->tenant_id, rc);
        if (rc == 0) rc = exec_sql(db, "COMMIT");
        if (rc != 0) (void)exec_sql(db, "ROLLBACK");
    }
    sqlite3_close(db);
    return rc;
}

int st_storage_upsert_peer_mesh_egress_activity(const char *path, const st_storage_peer_mesh_egress_activity *row)
{ return upsert_peer_mesh_egress_activity_impl(path, row, NULL); }

int st_storage_upsert_peer_mesh_egress_activity_from_control(const char *path,
    const st_storage_control_source *control, const st_storage_peer_mesh_egress_activity *row)
{ return control == NULL ? ST_STORAGE_CONTROL_SOURCE_RETIRED : upsert_peer_mesh_egress_activity_impl(path, row, control); }

int st_storage_get_peer_mesh_egress_switch(const char *path,
                                           const char *tenant_id,
                                           st_storage_peer_mesh_egress_switch *out_row)
{
    if (out_row == NULL) return -1;
    memset(out_row, 0, sizeof(*out_row));
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT tenant_id,enabled,updated_by,updated_at FROM peer_mesh_egress_switch WHERE tenant_id=?",
        -1, &stmt, NULL);
    int result = -1;
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            out_row->enabled = sqlite3_column_int(stmt, 1) != 0;
            result = copy_text_column(stmt, 0, out_row->tenant_id, sizeof(out_row->tenant_id)) == 0
                && copy_text_column(stmt, 2, out_row->updated_by, sizeof(out_row->updated_by)) == 0
                && copy_text_column(stmt, 3, out_row->updated_at, sizeof(out_row->updated_at)) == 0 ? 0 : -1;
        } else if (rc == SQLITE_DONE) {
            result = 1;
        }
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return result;
}

int st_storage_upsert_peer_mesh_egress_switch(const char *path,
                                              const st_storage_peer_mesh_egress_switch *row)
{
    if (row == NULL) return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO peer_mesh_egress_switch(tenant_id,enabled,updated_by,updated_at) "
        "VALUES(?,?,?,CURRENT_TIMESTAMP) "
        "ON CONFLICT(tenant_id) DO UPDATE SET enabled=excluded.enabled,"
        "updated_by=excluded.updated_by,updated_at=CURRENT_TIMESTAMP",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(row->tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 2, row->enabled ? 1 : 0);
        bind_nullable_text_limit(stmt, 3, row->updated_by, 127);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else rc = -1;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc;
}

static int record_peer_mesh_service_audit_on_db(sqlite3 *db,
                                              const char *action,
                                              const char *tenant_id,
                                              long long client_id,
                                              long long session_id,
                                              const char *service_id,
                                              const char *reason)
{
    if (action == NULL || *action == '\0') return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO peer_mesh_service_audit(action,tenant_id,client_id,session_id,service_id,reason) "
        "VALUES(?,?,?,?,?,?)", -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, action, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        if (client_id > 0) sqlite3_bind_int64(stmt, 3, client_id); else sqlite3_bind_null(stmt, 3);
        if (session_id > 0) sqlite3_bind_int64(stmt, 4, session_id); else sqlite3_bind_null(stmt, 4);
        bind_nullable_text_limit(stmt, 5, service_id, 64);
        bind_nullable_text_limit(stmt, 6, reason, 255);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else rc = -1;
    sqlite3_finalize(stmt);
    if (rc == 0) {
        rc = sqlite3_prepare_v2(db,
            "DELETE FROM peer_mesh_service_audit WHERE tenant_id=? AND id NOT IN "
            "(SELECT id FROM peer_mesh_service_audit WHERE tenant_id=? ORDER BY id DESC LIMIT 80)",
            -1, &stmt, NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
            rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        } else rc = -1;
        sqlite3_finalize(stmt);
    }
    return rc;
}

int st_storage_record_peer_mesh_service_audit(const char *path, const char *action,
    const char *tenant_id, long long client_id, long long session_id,
    const char *service_id, const char *reason)
{
    if (action == NULL || *action == '\0') return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    int rc = record_peer_mesh_service_audit_on_db(db, action, tenant_id, client_id,
        session_id, service_id, reason);
    sqlite3_close(db);
    return rc;
}

static int service_report_policy_on_db(sqlite3 *db, const st_storage_client *client,
    st_storage_peer_mesh_device *device, st_storage_peer_mesh_service_sharing *sharing)
{
    memset(device, 0, sizeof(*device)); memset(sharing, 0, sizeof(*sharing));
    if (!client->enabled || read_peer_mesh_device(db, client->tenant_id, client->id, device) != 0
        || strcmp(device->owner_username, client->owner_username) != 0
        || strcmp(device->client_name, client->client_name) != 0) return -1;
    return read_peer_mesh_service_sharing(db, client->tenant_id, sharing) < 0 ? -1 : 0;
}

static int catalog_source_discovery_on_db(sqlite3 *db, const st_storage_control_source *source, int *enabled);

static int commit_peer_service_report_impl(const char *path, const st_storage_control_source *control,
    const st_storage_client *cached, long long session_id, st_storage_peer_service_report_stage_fn stage,
    void *context, st_storage_client *committed_client)
{
    if (committed_client != NULL) memset(committed_client, 0, sizeof(*committed_client));
    if (stage == NULL || session_id <= 0) return -1;
    if (control != NULL && session_id != control->session_id) return ST_STORAGE_CONTROL_SOURCE_RETIRED;
    sqlite3 *db = NULL; st_storage_client current = {0}, checked = {0};
    st_storage_peer_mesh_device device = {0}, checked_device = {0};
    st_storage_peer_mesh_service_sharing sharing = {0}, checked_sharing = {0};
    if (peer_client_write_begin(path, cached, &db, &current, NULL) != 0) return -1;
    int rc = peer_control_write_check(db, control, current.id, current.tenant_id);
    if (rc == 0 && control != NULL) {
        int discovery = 0;
        rc = catalog_source_discovery_on_db(db, control, &discovery);
        if (rc == 0 && !discovery) rc = ST_STORAGE_CONTROL_SOURCE_UNAVAILABLE;
    }
    if (rc == 0) rc = service_report_policy_on_db(db, &current, &device, &sharing);
    const char *reason = NULL;
    if (rc == 0) rc = stage(context, &current, &device, &sharing, &reason);
    if (rc == 0 && (reason == NULL || *reason == '\0')) rc = -1;
    if (rc == 0) rc = record_peer_mesh_service_audit_on_db(db, "service-report", current.tenant_id,
        current.id, session_id, NULL, reason);
    /* A trigger is part of our transaction too. Do not publish a stage computed under a
     * different policy, nor misclassify our rolled-back trigger as permanent source loss. */
    if (rc == 0 && (load_client(db, current.id, &checked) != 0
        || strcmp(checked.tenant_id, current.tenant_id) != 0
        || strcmp(checked.client_name, current.client_name) != 0
        || strcmp(checked.owner_username, current.owner_username) != 0
        || checked.enabled != current.enabled
        || service_report_policy_on_db(db, &checked, &checked_device, &checked_sharing) != 0
        || checked_device.enabled != device.enabled || checked_sharing.enabled != sharing.enabled
        || checked_sharing.mdns_import_enabled != sharing.mdns_import_enabled)) rc = -1;
    if (rc == 0 && control != NULL) {
        int discovery = 0;
        if (catalog_source_discovery_on_db(db, control, &discovery) != 0 || !discovery) rc = -1;
    }
    rc = peer_control_write_postcheck(db, control, current.id, current.tenant_id, rc);
    if (rc == 0) rc = exec_sql(db, "COMMIT");
    if (rc != 0) (void)exec_sql(db, "ROLLBACK");
    sqlite3_close(db);
    if (rc == 0 && committed_client != NULL) *committed_client = checked;
    return rc;
}

int st_storage_commit_peer_service_report(const char *path, const st_storage_client *cached,
    long long session_id, st_storage_peer_service_report_stage_fn stage, void *context,
    st_storage_client *committed_client)
{ return commit_peer_service_report_impl(path, NULL, cached, session_id, stage, context, committed_client); }

int st_storage_commit_peer_service_report_from_control(const char *path,
    const st_storage_control_source *control, const st_storage_client *cached,
    long long session_id, st_storage_peer_service_report_stage_fn stage, void *context,
    st_storage_client *committed_client)
{
    if (control == NULL) {
        if (committed_client != NULL) memset(committed_client, 0, sizeof(*committed_client));
        return ST_STORAGE_CONTROL_SOURCE_RETIRED;
    }
    return commit_peer_service_report_impl(path, control, cached, session_id, stage, context, committed_client);
}

void st_storage_peer_catalog_view_free(st_storage_peer_catalog_view *view)
{
    if (view == NULL) return;
    free(view->services); memset(view, 0, sizeof(*view));
}

/* Unlike load_client's legacy API, distinguish absence from a failed read. */
static int catalog_client_on_db(sqlite3 *db, const char *tenant, long long id, st_storage_client *client)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, "SELECT 1 FROM client_account WHERE rowid=? AND tenant_id COLLATE BINARY=?", -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;
    sqlite3_bind_int64(stmt, 1, id); sqlite3_bind_text(stmt, 2, tenant, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt); sqlite3_finalize(stmt);
    return rc == SQLITE_ROW ? load_client(db, id, client) : rc == SQLITE_DONE ? 1 : -1;
}

static int catalog_device_on_db(sqlite3 *db, const st_storage_client *client, int *enabled)
{
    *enabled = 0; sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, "SELECT 1 FROM peer_mesh_device WHERE tenant_id COLLATE BINARY=? "
        "AND client_id=? AND owner_username COLLATE BINARY=? AND client_name COLLATE BINARY=? AND enabled=1", -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;
    sqlite3_bind_text(stmt, 1, client->tenant_id, -1, SQLITE_TRANSIENT); sqlite3_bind_int64(stmt, 2, client->id);
    sqlite3_bind_text(stmt, 3, client->owner_username, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, client->client_name, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt); *enabled = rc == SQLITE_ROW; sqlite3_finalize(stmt);
    return rc == SQLITE_ROW || rc == SQLITE_DONE ? 0 : -1;
}

static int catalog_source_discovery_on_db(sqlite3 *db, const st_storage_control_source *source, int *enabled)
{
    *enabled = 0; sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, "SELECT peer_service_discovery_version FROM specus_client_session WHERE id=?", -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;
    sqlite3_bind_int64(stmt, 1, source->session_id); rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) *enabled = sqlite3_column_int(stmt, 0) >= 2;
    sqlite3_finalize(stmt); return rc == SQLITE_ROW || rc == SQLITE_DONE ? 0 : -1;
}

static int read_peer_catalog_impl(const char *path, const char *tenant_id, long long publisher_id,
    const st_storage_peer_catalog_source *sources, size_t source_count, int *source_visible,
    long long recipient_id, const st_storage_peer_catalog_source *recipient_source,
    const char (*service_ids)[65], size_t service_count,
    st_storage_peer_catalog_view *view, st_storage_peer_catalog_delivery_stage_fn stage, void *context)
{
    if (view == NULL) return -1;
    memset(view, 0, sizeof(*view));
    if (source_count && source_visible && source_count <= 4096U) memset(source_visible, 0, source_count * sizeof(*source_visible));
    if (path == NULL || !*path || source_count > 4096U || service_count > 32U || publisher_id <= 0 || tenant_id == NULL || !*tenant_id
        || (source_count && (sources == NULL || source_visible == NULL)) || (service_count && service_ids == NULL)) return -1;
    int *visible = source_count ? calloc(source_count, sizeof(*visible)) : NULL;
    if (source_count && visible == NULL) return -1;
    st_storage_peer_catalog_view staged = {0}; st_storage_peer_mesh_service_sharing sharing = {0};
    sqlite3 *db = NULL; int rc = open_db(path, &db);
    if (rc == 0) rc = exec_sql(db, stage ? "BEGIN IMMEDIATE" : "BEGIN");
    int present = 1, device = 0;
    if (rc == 0) { present = catalog_client_on_db(db, tenant_id, publisher_id, &staged.publisher); if (present < 0) rc = -1; }
    if (rc == 0 && present == 0) {
        rc = catalog_device_on_db(db, &staged.publisher, &device);
        if (rc == 0 && read_peer_mesh_service_sharing(db, tenant_id, &sharing) < 0) rc = -1;
        staged.publisher_current = staged.publisher.enabled && device;
        staged.sharing_enabled = sharing.enabled; staged.mdns_enabled = sharing.enabled && sharing.mdns_import_enabled;
    }
    for (size_t i = 0; rc == 0 && i < source_count; ++i) {
        if (!staged.publisher_current || !staged.sharing_enabled) continue;
        if (!sources[i].guarded) { visible[i] = 1; continue; }
        int check = control_source_on_db(db, &sources[i].control, publisher_id, tenant_id);
        if (check == 0) rc = catalog_source_discovery_on_db(db, &sources[i].control, &visible[i]);
        else if (check != ST_STORAGE_CONTROL_SOURCE_RETIRED && check != ST_STORAGE_CONTROL_SOURCE_UNAVAILABLE) rc = -1;
    }
    int any_source = source_count == 0;
    for (size_t i = 0; i < source_count; ++i) any_source |= visible[i];
    if (rc == 0 && recipient_id > 0) {
        present = catalog_client_on_db(db, tenant_id, recipient_id, &staged.recipient);
        if (present < 0) rc = -1;
        if (rc == 0 && present == 0) {
            staged.recipient_authenticated = staged.recipient.enabled;
            if (recipient_source != NULL && recipient_source->guarded) {
                int check = control_source_on_db(db, &recipient_source->control, recipient_id, tenant_id);
                if (check == 0) rc = catalog_source_discovery_on_db(db, &recipient_source->control, &staged.recipient_authenticated);
                else if (check == ST_STORAGE_CONTROL_SOURCE_RETIRED || check == ST_STORAGE_CONTROL_SOURCE_UNAVAILABLE)
                    staged.recipient_authenticated = 0;
                else rc = -1;
            }
            device = 0; if (rc == 0) rc = catalog_device_on_db(db, &staged.recipient, &device);
            staged.recipient_current = staged.recipient_authenticated && staged.recipient.enabled && device;
            if (rc == 0 && any_source && staged.recipient_current && staged.publisher_current && staged.sharing_enabled
                && recipient_id != publisher_id) rc = can_peer_on_db(db, &staged.recipient, &staged.publisher, &staged.allowed);
        }
    }
    if (rc == 0 && staged.allowed && service_count) {
        staged.services = calloc(service_count, sizeof(*staged.services));
        if (staged.services == NULL) rc = -1;
        sqlite3_stmt *stmt = NULL; char sql[1024];
        int length = snprintf(sql, sizeof(sql), "%s WHERE s.tenant_id COLLATE BINARY=? AND s.client_id=? AND s.service_id COLLATE BINARY=?", peer_mesh_service_select());
        if (rc == 0 && (length < 0 || (size_t)length >= sizeof(sql) || sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)) rc = -1;
        for (size_t i = 0; rc == 0 && i < service_count; ++i) {
            if (memchr(service_ids[i], '\0', 65) == NULL) { rc = -1; break; }
            sqlite3_reset(stmt); sqlite3_clear_bindings(stmt);
            sqlite3_bind_text(stmt, 1, tenant_id, -1, SQLITE_TRANSIENT); sqlite3_bind_int64(stmt, 2, publisher_id);
            sqlite3_bind_text(stmt, 3, service_ids[i], -1, SQLITE_TRANSIENT);
            int step = sqlite3_step(stmt);
            if (step == SQLITE_DONE) continue;
            st_storage_peer_mesh_service service;
            if (step != SQLITE_ROW || scan_peer_mesh_service(stmt, &service) != 0 || sqlite3_step(stmt) != SQLITE_DONE) { rc = -1; break; }
            int permitted = catalog_service_allows(&service, &staged.publisher, &staged.recipient);
            if (service.enabled && permitted) staged.services[staged.service_count++] = service;
        }
        sqlite3_finalize(stmt);
    }
    if (rc == 0 && stage) {
        if (!staged.recipient_authenticated) rc = 1;
        else {
            int result = stage(context, &staged, source_count ? visible[0] : 0);
            rc = result == 0 ? 0 : result == 1 ? 1 : -1;
        }
    }
    if (rc == 0) rc = exec_sql(db, "COMMIT");
    if (rc != 0 && db != NULL) (void)exec_sql(db, "ROLLBACK");
    if (db != NULL) sqlite3_close(db);
    if (rc == 0) { *view = staged; memset(&staged, 0, sizeof(staged)); if (source_count) memcpy(source_visible, visible, source_count * sizeof(*visible)); }
    free(visible); st_storage_peer_catalog_view_free(&staged); return rc;
}

int st_storage_read_peer_catalog(const char *path, const char *tenant_id, long long publisher_id,
    const st_storage_peer_catalog_source *sources, size_t source_count, int *source_visible,
    long long recipient_id, const st_storage_peer_catalog_source *recipient_source,
    const char (*service_ids)[65], size_t service_count, st_storage_peer_catalog_view *view)
{
    return read_peer_catalog_impl(path, tenant_id, publisher_id, sources, source_count, source_visible,
        recipient_id, recipient_source, service_ids, service_count, view, NULL, NULL);
}

int st_storage_commit_peer_catalog_delivery(const char *path, const char *tenant_id,
    long long publisher_id, const st_storage_peer_catalog_source *publisher_source,
    long long recipient_id, const st_storage_peer_catalog_source *recipient_source,
    const char (*service_ids)[65], size_t service_count,
    st_storage_peer_catalog_delivery_stage_fn stage, void *context)
{
    if (!stage || !recipient_source || recipient_id <= 0 || (!publisher_source && service_count)) return -1;
    st_storage_peer_catalog_view view = {0}; int visible = 0;
    int rc = read_peer_catalog_impl(path, tenant_id, publisher_id, publisher_source,
        publisher_source ? 1U : 0U, &visible, recipient_id, recipient_source,
        service_ids, service_count, &view, stage, context);
    st_storage_peer_catalog_view_free(&view);
    return rc;
}

int st_storage_list_peer_mesh_service_audits(const char *path,
                                             const char *tenant_id,
                                             st_storage_peer_mesh_service_audit *events,
                                             size_t max_events,
                                             size_t *event_count)
{
    if (events == NULL || event_count == NULL) return -1;
    *event_count = 0U;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT at,action,tenant_id,client_id,session_id,service_id,reason "
        "FROM peer_mesh_service_audit WHERE tenant_id=? ORDER BY id DESC LIMIT ?",
        -1, &stmt, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, (sqlite3_int64)max_events);
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            if (*event_count >= max_events) { rc = SQLITE_ERROR; break; }
            st_storage_peer_mesh_service_audit *event = &events[(*event_count)++];
            memset(event, 0, sizeof(*event));
            event->client_id = sqlite3_column_type(stmt, 3) == SQLITE_NULL ? 0 : sqlite3_column_int64(stmt, 3);
            event->session_id = sqlite3_column_type(stmt, 4) == SQLITE_NULL ? 0 : sqlite3_column_int64(stmt, 4);
            if (copy_text_column(stmt, 0, event->at, sizeof(event->at)) != 0
                || copy_text_column(stmt, 1, event->action, sizeof(event->action)) != 0
                || copy_text_column(stmt, 2, event->tenant_id, sizeof(event->tenant_id)) != 0
                || copy_text_column(stmt, 5, event->service_id, sizeof(event->service_id)) != 0
                || copy_text_column(stmt, 6, event->reason, sizeof(event->reason)) != 0) {
                rc = SQLITE_ERROR;
                break;
            }
        }
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == SQLITE_DONE ? 0 : -1;
}

static char *storage_dup_text(const char *text)
{
    const char *value = text == NULL ? "" : text;
    size_t len = strlen(value);
    char *copy = (char *)malloc(len + 1U);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, value, len + 1U);
    return copy;
}

/* The next run of non-space characters at *cursor, NUL-terminated in place; NULL at the end. */
static char *next_search_token(char **cursor)
{
    char *p = *cursor;
    while (*p != '\0' && isspace((unsigned char)*p)) {
        ++p;
    }
    if (*p == '\0') {
        *cursor = p;
        return NULL;
    }
    char *token = p;
    while (*p != '\0' && !isspace((unsigned char)*p)) {
        ++p;
    }
    if (*p != '\0') {
        *p++ = '\0';
    }
    *cursor = p;
    return token;
}

/* Whether the len bytes at text equal word, ignoring ASCII case. */
static int storage_equals_ignore_case(const char *text, size_t len, const char *word)
{
    if (strlen(word) != len) return 0;
    for (size_t i = 0; i < len; ++i) {
        if (tolower((unsigned char)text[i]) != tolower((unsigned char)word[i])) return 0;
    }
    return 1;
}

/*
 * SQL text that grows as a query is put together, with the values of its placeholders in order:
 * the HTTP exchange search has as many predicates as the search text has tokens.
 */
typedef struct {
    int is_text;
    long long number;
    char *text;
} storage_query_value;

typedef struct {
    char *sql;
    size_t len;
    size_t cap;
    storage_query_value *values;
    size_t value_count;
    size_t value_cap;
    int failed;
} storage_query;

static void storage_query_append(storage_query *query, const char *text)
{
    size_t text_len = strlen(text);
    if (query->failed) return;
    if (query->len + text_len + 1U > query->cap) {
        size_t next = query->cap == 0U ? 512U : query->cap;
        while (query->len + text_len + 1U > next) next *= 2U;
        char *grown = (char *)realloc(query->sql, next);
        if (grown == NULL) {
            query->failed = 1;
            return;
        }
        query->sql = grown;
        query->cap = next;
    }
    memcpy(query->sql + query->len, text, text_len + 1U);
    query->len += text_len;
}

static storage_query_value *storage_query_value_slot(storage_query *query)
{
    if (query->failed
        || storage_reserve((void **)&query->values, query->value_count, &query->value_cap,
                           sizeof(*query->values)) != 0) {
        query->failed = 1;
        return NULL;
    }
    return &query->values[query->value_count++];
}

/* Appends sql, whose one placeholder takes text. */
static void storage_query_text(storage_query *query, const char *sql, const char *text)
{
    storage_query_append(query, sql);
    storage_query_value *value = storage_query_value_slot(query);
    if (value == NULL) return;
    value->is_text = 1;
    value->text = storage_dup_text(text);
    if (value->text == NULL) query->failed = 1;
}

/* Appends sql, whose one placeholder takes number. */
static void storage_query_number(storage_query *query, const char *sql, long long number)
{
    storage_query_append(query, sql);
    storage_query_value *value = storage_query_value_slot(query);
    if (value == NULL) return;
    value->is_text = 0;
    value->number = number;
}

/* Binds the values from placeholder 1 on; the next free placeholder index. */
static int storage_query_bind(const storage_query *query, sqlite3_stmt *stmt)
{
    int index = 1;
    for (size_t i = 0; i < query->value_count; ++i, ++index) {
        if (query->values[i].is_text) {
            sqlite3_bind_text(stmt, index, query->values[i].text, -1, SQLITE_TRANSIENT);
        } else {
            sqlite3_bind_int64(stmt, index, query->values[i].number);
        }
    }
    return index;
}

static void storage_query_free(storage_query *query)
{
    for (size_t i = 0; i < query->value_count; ++i) {
        free(query->values[i].text);
    }
    free(query->values);
    free(query->sql);
    memset(query, 0, sizeof(*query));
}

/*
 * Java HttpTrafficSearchField with the columns its JPA store searches: a string column matches as
 * lower(column) LIKE pattern, a CLOB column (the previews) as column LIKE pattern, since Hibernate
 * maps those to CLOB where lower() is not portable; numbers match the id, client id, status code or
 * resource id as the field says.
 */
typedef struct {
    const char *code;
    const char *name;
    const char *const *string_columns;
    const char *const *clob_columns;
    int search_id;
    int search_client_id;
    int search_status_code;
    int search_resource_id;
} storage_http_search_field;

static const char *const storage_no_columns[] = {NULL};
static const char *const storage_summary_columns[] = {
    "h.client_name", "h.route", "h.resource_name", "h.method", "h.relative_path", "h.raw_query", "h.error",
    "h.remote_address", "h.request_content_type", "h.response_content_type", "h.response_body_type",
    "h.captured_at", NULL
};
static const char *const storage_all_columns[] = {
    "h.client_name", "h.route", "h.resource_name", "h.method", "h.relative_path", "h.raw_query", "h.error",
    "h.remote_address", "h.request_content_type", "h.response_content_type", "h.response_body_type",
    "h.request_headers", "h.response_headers", "h.captured_at", NULL
};
static const char *const storage_preview_columns[] = {"h.request_preview_text", "h.response_preview_text", NULL};
static const char *const storage_method_columns[] = {"h.method", NULL};
static const char *const storage_path_columns[] = {"h.relative_path", "h.raw_query", NULL};
static const char *const storage_route_columns[] = {"h.route", NULL};
static const char *const storage_client_columns[] = {"h.client_name", NULL};
static const char *const storage_resource_columns[] = {"h.resource_name", NULL};
static const char *const storage_remote_columns[] = {"h.remote_address", NULL};
static const char *const storage_content_type_columns[] = {
    "h.request_content_type", "h.response_content_type", "h.response_body_type", NULL
};
static const char *const storage_error_columns[] = {"h.error", NULL};
static const char *const storage_request_headers_columns[] = {"h.request_headers", NULL};
static const char *const storage_response_headers_columns[] = {"h.response_headers", NULL};
static const char *const storage_request_body_columns[] = {"h.request_preview_text", NULL};
static const char *const storage_response_body_columns[] = {"h.response_preview_text", NULL};

static const storage_http_search_field storage_http_search_fields[] = {
    {"summary", "SUMMARY", storage_summary_columns, storage_no_columns, 1, 1, 1, 0},
    {"all", "ALL", storage_all_columns, storage_preview_columns, 1, 1, 1, 1},
    {"id", "ID", storage_no_columns, storage_no_columns, 1, 0, 0, 0},
    {"method", "METHOD", storage_method_columns, storage_no_columns, 0, 0, 0, 0},
    {"status", "STATUS", storage_no_columns, storage_no_columns, 0, 0, 1, 0},
    {"path", "PATH", storage_path_columns, storage_no_columns, 0, 0, 0, 0},
    {"route", "ROUTE", storage_route_columns, storage_no_columns, 0, 0, 0, 0},
    {"client", "CLIENT", storage_client_columns, storage_no_columns, 0, 1, 0, 0},
    {"resource", "RESOURCE", storage_resource_columns, storage_no_columns, 0, 0, 0, 1},
    {"remote", "REMOTE", storage_remote_columns, storage_no_columns, 0, 0, 0, 0},
    {"contentType", "CONTENT_TYPE", storage_content_type_columns, storage_no_columns, 0, 0, 0, 0},
    {"error", "ERROR", storage_error_columns, storage_no_columns, 0, 0, 0, 0},
    {"requestHeaders", "REQUEST_HEADERS", storage_request_headers_columns, storage_no_columns, 0, 0, 0, 0},
    {"responseHeaders", "RESPONSE_HEADERS", storage_response_headers_columns, storage_no_columns, 0, 0, 0, 0},
    {"requestBody", "REQUEST_BODY", storage_no_columns, storage_request_body_columns, 0, 0, 0, 0},
    {"responseBody", "RESPONSE_BODY", storage_no_columns, storage_response_body_columns, 0, 0, 0, 0},
};

/* HttpTrafficSearchField.fromCode: the code or the constant name, any case; anything else is summary. */
static const storage_http_search_field *storage_http_search_field_from_code(const char *code)
{
    const char *start = code == NULL ? "" : code;
    while (*start != '\0' && (unsigned char)*start <= ' ') ++start;
    size_t len = strlen(start);
    while (len > 0U && (unsigned char)start[len - 1U] <= ' ') --len;
    for (size_t i = 0; len > 0U && i < sizeof(storage_http_search_fields) / sizeof(storage_http_search_fields[0]); ++i) {
        const storage_http_search_field *field = &storage_http_search_fields[i];
        if (storage_equals_ignore_case(start, len, field->code) || storage_equals_ignore_case(start, len, field->name)) {
            return field;
        }
    }
    return &storage_http_search_fields[0];
}

/* Java Long.parseLong: an optional sign and decimal digits only, within 64 bits. */
static int storage_parse_long(const char *value, long long *out)
{
    int negative = *value == '-';
    const char *digits = value + (*value == '+' || *value == '-' ? 1 : 0);
    if (*digits == '\0') return 0;
    for (const char *cursor = digits; *cursor != '\0'; ++cursor) {
        if (*cursor < '0' || *cursor > '9') return 0;
    }
    while (digits[0] == '0' && digits[1] != '\0') ++digits;
    size_t len = strlen(digits);
    if (len > 19U
        || (len == 19U && strcmp(digits, negative ? "9223372036854775808" : "9223372036854775807") > 0)) {
        return 0;
    }
    *out = strtoll(value, NULL, 10);
    return 1;
}

/*
 * Java likePattern: the token lower-cased, with \, % and _ escaped by a backslash, between two %.
 * Lower-casing covers ASCII letters, as SQLite's own LOWER and LIKE do.
 */
static char *storage_like_pattern(const char *token)
{
    size_t len = strlen(token);
    char *pattern = (char *)malloc(len * 2U + 3U);
    if (pattern == NULL) return NULL;
    size_t used = 0U;
    pattern[used++] = '%';
    for (const unsigned char *cursor = (const unsigned char *)token; *cursor != '\0'; ++cursor) {
        if (*cursor == '\\' || *cursor == '%' || *cursor == '_') pattern[used++] = '\\';
        pattern[used++] = (char)tolower(*cursor);
    }
    pattern[used++] = '%';
    pattern[used] = '\0';
    return pattern;
}

/* Java JpaHttpTrafficExchangeStore's predicate for one whitespace separated token. */
static void storage_http_token_predicate(storage_query *query,
                                         const storage_http_search_field *field,
                                         const char *token)
{
    int any = 0;
    storage_query_append(query, " AND (");
    if (strcmp(field->code, "method") == 0) {
        char *lower = storage_dup_text(token);
        if (lower == NULL) {
            query->failed = 1;
            return;
        }
        for (char *cursor = lower; *cursor != '\0'; ++cursor) *cursor = (char)tolower((unsigned char)*cursor);
        storage_query_text(query, "LOWER(h.method) = ?", lower);
        free(lower);
        any = 1;
    } else {
        char *pattern = storage_like_pattern(token);
        if (pattern == NULL) {
            query->failed = 1;
            return;
        }
        for (size_t i = 0; field->string_columns[i] != NULL; ++i) {
            storage_query_append(query, any ? " OR LOWER(" : "LOWER(");
            storage_query_append(query, field->string_columns[i]);
            storage_query_text(query, ") LIKE ? ESCAPE '\\'", pattern);
            any = 1;
        }
        for (size_t i = 0; field->clob_columns[i] != NULL; ++i) {
            storage_query_append(query, any ? " OR " : "");
            storage_query_append(query, field->clob_columns[i]);
            storage_query_text(query, " LIKE ? ESCAPE '\\'", pattern);
            any = 1;
        }
        free(pattern);
    }
    long long number = 0;
    if (storage_parse_long(token, &number)) {
        const struct {
            int wanted;
            const char *sql;
        } numbers[] = {
            {field->search_id, "h.id = ?"},
            {field->search_client_id, "h.client_id = ?"},
            {field->search_status_code && number >= INT_MIN && number <= INT_MAX, "h.status_code = ?"},
            {field->search_resource_id, "h.resource_id = ?"},
        };
        for (size_t i = 0; i < sizeof(numbers) / sizeof(numbers[0]); ++i) {
            if (!numbers[i].wanted) continue;
            storage_query_append(query, any ? " OR " : "");
            storage_query_number(query, numbers[i].sql, number);
            any = 1;
        }
    }
    /* No field can hold the token: Java's disjunction, which matches nothing. */
    storage_query_append(query, any ? ")" : "0)");
}

/*
 * Java JpaHttpTrafficExchangeStore.responseBodyTypePredicate: the stored body type, an empty body
 * for "empty", or a response Content-Type of that kind. body_type is already normalized.
 */
static void storage_http_body_type_predicate(storage_query *query, const char *body_type)
{
    static const struct {
        const char *type;
        const char *patterns[6];
    } table[] = {
        {"json", {"%application/json%", "%+json%", NULL}},
        {"html", {"%text/html%", NULL}},
        {"xml", {"%application/xml%", "%text/xml%", "%+xml%", NULL}},
        {"image", {"image/%", NULL}},
        {"video", {"video/%", NULL}},
        {"audio", {"audio/%", NULL}},
        {"form", {"%application/x-www-form-urlencoded%", "%multipart/form-data%", NULL}},
        {"script", {"%javascript%", "%ecmascript%", NULL}},
        {"text", {"text/%", NULL}},
        {"binary", {"%application/octet-stream%", "%application/pdf%", "%application/zip%",
                    "%application/x-%", "%application/vnd.%", NULL}},
    };
    storage_query_text(query, " AND (h.response_body_type = ?", body_type);
    if (strcmp(body_type, "empty") == 0) {
        storage_query_append(query, " OR h.response_bytes = 0");
    }
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); ++i) {
        if (strcmp(table[i].type, body_type) != 0) continue;
        for (size_t j = 0; table[i].patterns[j] != NULL; ++j) {
            storage_query_text(query, " OR LOWER(h.response_content_type) LIKE ? ESCAPE '\\'", table[i].patterns[j]);
        }
    }
    storage_query_append(query, ")");
}

/*
 * The scope of Java's traffic stores: the record's tenant, and for anyone but an administrator the
 * clients they own (TrafficViewService.visibleClientIds). An administrator's view is the tenant's
 * records, also of clients deleted since.
 */
static void storage_traffic_scope(storage_query *query,
                                  const char *alias,
                                  const char *tenant_id,
                                  const char *owner_username,
                                  int include_all_clients)
{
    char sql[256];
    snprintf(sql, sizeof(sql), " WHERE %s.tenant_id = ?", alias);
    storage_query_text(query, sql, normalize_tenant_id(tenant_id));
    if (!include_all_clients) {
        snprintf(sql, sizeof(sql),
                 " AND %s.client_id IN (SELECT c.rowid FROM client_account c WHERE c.tenant_id = ?", alias);
        storage_query_text(query, sql, normalize_tenant_id(tenant_id));
        storage_query_text(query, " AND c.owner_username = ?)", normalize_owner_username(owner_username));
    }
}

/* Runs a COUNT(*) query; 0 with *count set, -1 on failure. */
static int storage_query_count(sqlite3 *db, const storage_query *query, long long *count)
{
    sqlite3_stmt *stmt = NULL;
    if (query->failed || sqlite3_prepare_v2(db, query->sql, -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    (void)storage_query_bind(query, stmt);
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        *count = sqlite3_column_int64(stmt, 0);
    }
    sqlite3_finalize(stmt);
    return rc == SQLITE_ROW ? 0 : -1;
}

int st_storage_list_http_exchanges_visible(const char *path,
                                           long long client_id,
                                           const char *route,
                                           const char *response_body_type,
                                           const char *field,
                                           const char *query,
                                           const char *tenant_id,
                                           const char *owner_username,
                                           int include_all_clients,
                                           int page,
                                           int size,
                                           st_storage_http_exchange *items,
                                           size_t max_items,
                                           size_t *item_count,
                                           long long *total_count)
{
    if (st_elasticsearch_traffic_enabled_current()) {
        return st_elasticsearch_list_http(path,
                                          client_id,
                                          route,
                                          response_body_type,
                                          field,
                                          query,
                                          tenant_id,
                                          owner_username,
                                          include_all_clients,
                                          page,
                                          size,
                                          items,
                                          max_items,
                                          item_count,
                                          total_count);
    }
    *item_count = 0;
    *total_count = 0;
    if (page < 0) {
        page = 0;
    }
    if (size <= 0) {
        size = 50;
    } else if (size > 500) {
        size = 500;
    }
    /* As Java: the route is trimmed, and a body type Java does not support filters nothing. */
    char trimmed_route[512];
    if (route != NULL) {
        while (isspace((unsigned char)*route)) {
            ++route;
        }
        size_t route_len = strlen(route);
        while (route_len > 0U && isspace((unsigned char)route[route_len - 1U])) {
            --route_len;
        }
        if (route_len >= sizeof(trimmed_route)) {
            route_len = sizeof(trimmed_route) - 1U;
        }
        memcpy(trimmed_route, route, route_len);
        trimmed_route[route_len] = '\0';
        route = trimmed_route[0] == '\0' ? NULL : trimmed_route;
    }
    response_body_type = st_traffic_body_type_normalize(response_body_type);

    /* The filter of JpaHttpTrafficExchangeStore.httpExchangePredicate, shared by both queries. */
    storage_query where = {0};
    storage_traffic_scope(&where, "h", tenant_id, owner_username, include_all_clients);
    if (client_id > 0) {
        storage_query_number(&where, " AND h.client_id = ?", client_id);
    }
    if (route != NULL) {
        storage_query_text(&where, " AND h.route = ?", route);
    }
    if (response_body_type != NULL) {
        storage_http_body_type_predicate(&where, response_body_type);
    }
    if (query != NULL) {
        /* Java keywordTokens: every whitespace separated token must match. */
        const storage_http_search_field *search_field = storage_http_search_field_from_code(field);
        char *copy = storage_dup_text(query);
        if (copy == NULL) {
            where.failed = 1;
        }
        char *cursor = copy;
        char *token = NULL;
        while (copy != NULL && (token = next_search_token(&cursor)) != NULL) {
            storage_http_token_predicate(&where, search_field, token);
        }
        free(copy);
    }
    storage_query count_query = {0};
    storage_query page_query = {0};
    storage_query *queries[] = {&count_query, &page_query};
    for (size_t q = 0; q < 2U; ++q) {
        storage_query_append(queries[q],
                             q == 0U
                                 ? "SELECT COUNT(*) FROM specus_http_traffic_exchange h"
                                 /* Summary projection: the headers, previews and bodies stay unread
                                  * (Java summarySourceFilter and the JPA summary tuple). */
                                 : "SELECT h.id, h.tenant_id, h.client_id, h.client_name, h.route, h.resource_id, "
                                   "h.resource_name, h.method, h.relative_path, h.raw_query, h.status_code, h.success, "
                                   "h.error, h.remote_address, h.request_bytes, h.response_bytes, h.elapsed_ms, "
                                   "h.request_content_type, h.response_content_type, h.response_body_type, "
                                   "NULL, NULL, NULL, NULL, NULL, NULL, h.request_truncated, "
                                   "h.response_truncated, h.captured_at FROM specus_http_traffic_exchange h");
        storage_query_append(queries[q], where.sql == NULL ? "" : where.sql);
        queries[q]->failed |= where.failed;
        for (size_t i = 0; i < where.value_count; ++i) {
            storage_query_value *value = storage_query_value_slot(queries[q]);
            if (value == NULL) break;
            *value = where.values[i];
            if (value->is_text && (value->text = storage_dup_text(where.values[i].text)) == NULL) {
                queries[q]->failed = 1;
            }
        }
    }
    storage_query_append(&page_query, " ORDER BY h.id DESC LIMIT ? OFFSET ?");
    storage_query_free(&where);

    sqlite3 *db = NULL;
    int rc = count_query.failed || page_query.failed || open_db(path, &db) != 0 ? -1 : 0;
    if (rc == 0) {
        rc = storage_query_count(db, &count_query, total_count);
    }
    sqlite3_stmt *stmt = NULL;
    if (rc == 0 && sqlite3_prepare_v2(db, page_query.sql, -1, &stmt, NULL) != SQLITE_OK) {
        rc = -1;
    }
    if (rc == 0) {
        int bind_index = storage_query_bind(&page_query, stmt);
        sqlite3_bind_int(stmt, bind_index++, size);
        sqlite3_bind_int64(stmt, bind_index, (sqlite3_int64)page * size);
        int step;
        while ((step = sqlite3_step(stmt)) == SQLITE_ROW) {
            if (*item_count >= max_items || scan_http_exchange(stmt, &items[*item_count]) != 0) {
                step = SQLITE_ERROR;
                break;
            }
            ++*item_count;
        }
        rc = step == SQLITE_DONE ? 0 : -1;
    }
    sqlite3_finalize(stmt);
    if (db != NULL) {
        sqlite3_close(db);
    }
    storage_query_free(&count_query);
    storage_query_free(&page_query);
    return rc;
}

int st_storage_get_http_exchange_visible(const char *path,
                                         long long exchange_id,
                                         const char *tenant_id,
                                         const char *owner_username,
                                         int include_all_clients,
                                         st_storage_http_exchange *item,
                                         int *found)
{
    if (st_elasticsearch_traffic_enabled_current()) {
        return st_elasticsearch_get_http(path, exchange_id, tenant_id, owner_username, include_all_clients,
                                         item, found);
    }
    *found = 0;
    if (exchange_id <= 0) {
        return 0;
    }
    /* Java findById: by tenant and id, and for anyone but an administrator among the owned clients. */
    storage_query query = {0};
    storage_query_append(&query,
                         "SELECT h.id, h.tenant_id, h.client_id, h.client_name, h.route, h.resource_id, "
                         "h.resource_name, h.method, h.relative_path, h.raw_query, h.status_code, h.success, "
                         "h.error, h.remote_address, h.request_bytes, h.response_bytes, h.elapsed_ms, "
                         "h.request_content_type, h.response_content_type, h.response_body_type, "
                         "h.request_headers, h.response_headers, h.request_preview_hex, h.request_preview_text, "
                         "h.response_preview_hex, h.response_preview_text, h.request_truncated, "
                         "h.response_truncated, h.captured_at, h.request_body_data, h.response_body_data "
                         "FROM specus_http_traffic_exchange h");
    storage_traffic_scope(&query, "h", tenant_id, owner_username, include_all_clients);
    storage_query_number(&query, " AND h.id = ?", exchange_id);
    sqlite3 *db = NULL;
    if (query.failed || open_db(path, &db) != 0) {
        storage_query_free(&query);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, query.sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        storage_query_free(&query);
        sqlite3_close(db);
        return -1;
    }
    (void)storage_query_bind(&query, stmt);
    storage_query_free(&query);
    rc = sqlite3_step(stmt);
    int result = 0;
    if (rc == SQLITE_ROW) {
        result = scan_http_exchange(stmt, item) == 0
            && copy_blob_column(stmt, 29, &item->request_body_data, &item->request_body_data_len) == 0
            && copy_blob_column(stmt, 30, &item->response_body_data, &item->response_body_data_len) == 0
            ? 0 : -1;
        if (result != 0) st_storage_http_exchange_free_bodies(item);
        *found = result == 0;
    } else if (rc != SQLITE_DONE) {
        result = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return result;
}

int st_storage_record_tcp_frame(const char *path, const st_storage_tcp_frame_record *record)
{
    if (st_elasticsearch_traffic_enabled_current()) {
        return st_elasticsearch_record_tcp(record);
    }
    if (record == NULL || record->client_id <= 0 || record->client_name == NULL
        || record->channel_id == NULL || record->direction == NULL) {
        return -1;
    }
    size_t preview_bytes = st_traffic_preview_bytes();
    char payload_hex[ST_TRAFFIC_PREVIEW_HEX_CAP];
    char payload_text[ST_TRAFFIC_PREVIEW_TEXT_CAP];
    st_traffic_hex_preview(record->payload_data, record->payload_data_len, preview_bytes,
                           payload_hex, sizeof(payload_hex));
    st_traffic_tcp_text_preview(record->payload_data, record->payload_data_len, preview_bytes,
                                payload_text, sizeof(payload_text));
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO specus_tcp_traffic_frame("
        "tenant_id, client_id, client_name, listen_port, resource_id, resource_name, channel_id, "
        "frame_direction, remote_address, source_address, source_port, destination_address, destination_port, "
        "stream_offset, stream_end_offset, frame_index, payload_bytes, payload_data, payload_preview_hex, "
        "payload_preview_text, truncated, frame_time) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, normalize_tenant_id(record->tenant_id), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, record->client_id);
        sqlite3_bind_text(stmt, 3, record->client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 4, record->listen_port);
        if (record->resource_id > 0) {
            sqlite3_bind_int64(stmt, 5, record->resource_id);
        } else {
            sqlite3_bind_null(stmt, 5);
        }
        sqlite3_bind_text(stmt, 6, record->resource_name == NULL ? "" : record->resource_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 7, record->channel_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 8, record->direction, -1, SQLITE_TRANSIENT);
        bind_nullable_text(stmt, 9, record->remote_address);
        bind_nullable_text(stmt, 10, record->source_address);
        if (record->source_port > 0) {
            sqlite3_bind_int(stmt, 11, record->source_port);
        } else {
            sqlite3_bind_null(stmt, 11);
        }
        bind_nullable_text(stmt, 12, record->destination_address);
        if (record->destination_port > 0) {
            sqlite3_bind_int(stmt, 13, record->destination_port);
        } else {
            sqlite3_bind_null(stmt, 13);
        }
        sqlite3_bind_int64(stmt, 14, record->stream_offset);
        sqlite3_bind_int64(stmt, 15, record->stream_offset + (long long)record->payload_data_len);
        sqlite3_bind_int64(stmt, 16, record->frame_index);
        sqlite3_bind_int64(stmt, 17, (long long)record->payload_data_len);
        if (record->payload_data != NULL && record->payload_data_len > 0) {
            sqlite3_bind_blob(stmt, 18, record->payload_data, (int)record->payload_data_len, SQLITE_TRANSIENT);
        } else {
            sqlite3_bind_null(stmt, 18);
        }
        bind_nullable_text(stmt, 19, payload_hex);
        bind_nullable_text(stmt, 20, payload_text);
        sqlite3_bind_int(stmt, 21, 0);
        sqlite3_bind_text(stmt, 22, record->frame_time == NULL ? "" : record->frame_time, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

static int list_tcp_frames_internal(const char *path,
                                    long long client_id,
                                    int listen_port,
                                    const char *channel_id,
                                    const char *tenant_id,
                                    const char *owner_username,
                                    int include_all_clients,
                                    int page,
                                    int size,
                                    int include_payload,
                                    st_storage_tcp_frame *items,
                                    size_t max_items,
                                    size_t *item_count,
                                    long long *total_count)
{
    *item_count = 0;
    if (total_count != NULL) {
        *total_count = 0;
    }
    if (page < 0) {
        page = 0;
    }
    if (size <= 0) {
        size = 50;
    } else if (size > 1000) {
        size = 1000;
    }
    /* Java JpaTcpTrafficFrameStore: the record's tenant (and the owned clients), then the filters. */
    storage_query where = {0};
    storage_traffic_scope(&where, "f", tenant_id, owner_username, include_all_clients);
    if (client_id > 0) {
        storage_query_number(&where, " AND f.client_id = ?", client_id);
    }
    if (listen_port != ST_STORAGE_ANY_LISTEN_PORT) {
        storage_query_number(&where, " AND f.listen_port = ?", listen_port);
    }
    if (channel_id != NULL && *channel_id != '\0') {
        storage_query_text(&where, " AND f.channel_id = ?", channel_id);
    }
    char select[1024];
    snprintf(select, sizeof(select),
             "SELECT f.id, f.tenant_id, f.client_id, f.client_name, f.listen_port, f.resource_id, "
             "f.resource_name, f.channel_id, f.frame_direction, f.remote_address, f.source_address, "
             "f.source_port, f.destination_address, f.destination_port, f.stream_offset, "
             "f.stream_end_offset, f.frame_index, f.payload_bytes, %s, f.payload_preview_hex, "
             "f.payload_preview_text, f.truncated, f.frame_time FROM specus_tcp_traffic_frame f",
             include_payload ? "f.payload_data" : "NULL");
    storage_query count_query = {0};
    storage_query page_query = {0};
    storage_query *queries[] = {&count_query, &page_query};
    for (size_t q = 0; q < 2U; ++q) {
        storage_query_append(queries[q], q == 0U ? "SELECT COUNT(*) FROM specus_tcp_traffic_frame f" : select);
        storage_query_append(queries[q], where.sql == NULL ? "" : where.sql);
        queries[q]->failed |= where.failed;
        for (size_t i = 0; i < where.value_count; ++i) {
            storage_query_value *value = storage_query_value_slot(queries[q]);
            if (value == NULL) break;
            *value = where.values[i];
            if (value->is_text && (value->text = storage_dup_text(where.values[i].text)) == NULL) {
                queries[q]->failed = 1;
            }
        }
    }
    /* A channel reads in capture order, both directions interleaved (Java sorts the stream by id;
     * frame indexes count each direction on its own). */
    storage_query_append(&page_query, channel_id != NULL && *channel_id != '\0'
                                          ? " ORDER BY f.id ASC LIMIT ? OFFSET ?"
                                          : " ORDER BY f.id DESC LIMIT ? OFFSET ?");
    storage_query_free(&where);

    sqlite3 *db = NULL;
    int rc = count_query.failed || page_query.failed || open_db(path, &db) != 0 ? -1 : 0;
    long long total = 0;
    if (rc == 0) {
        rc = storage_query_count(db, &count_query, &total);
    }
    if (rc == 0 && total_count != NULL) {
        *total_count = total;
    }
    sqlite3_stmt *stmt = NULL;
    if (rc == 0 && sqlite3_prepare_v2(db, page_query.sql, -1, &stmt, NULL) != SQLITE_OK) {
        rc = -1;
    }
    if (rc == 0) {
        int bind_index = storage_query_bind(&page_query, stmt);
        sqlite3_bind_int(stmt, bind_index++, size);
        sqlite3_bind_int64(stmt, bind_index, (sqlite3_int64)page * size);
        int step;
        while ((step = sqlite3_step(stmt)) == SQLITE_ROW) {
            if (*item_count >= max_items || scan_tcp_frame(stmt, &items[*item_count], include_payload) != 0) {
                step = SQLITE_ERROR;
                break;
            }
            ++*item_count;
        }
        rc = step == SQLITE_DONE ? 0 : -1;
    }
    sqlite3_finalize(stmt);
    if (db != NULL) {
        sqlite3_close(db);
    }
    storage_query_free(&count_query);
    storage_query_free(&page_query);
    return rc;
}

int st_storage_list_tcp_frames_visible(const char *path,
                                       long long client_id,
                                       int listen_port,
                                       const char *tenant_id,
                                       const char *owner_username,
                                       int include_all_clients,
                                       int page,
                                       int size,
                                       st_storage_tcp_frame *items,
                                       size_t max_items,
                                       size_t *item_count,
                                       long long *total_count)
{
    if (st_elasticsearch_traffic_enabled_current()) {
        return st_elasticsearch_list_tcp(path,
                                         client_id,
                                         listen_port,
                                         tenant_id,
                                         owner_username,
                                         include_all_clients,
                                         page,
                                         size,
                                         items,
                                         max_items,
                                         item_count,
                                         total_count);
    }
    return list_tcp_frames_internal(path,
                                    client_id,
                                    listen_port,
                                    NULL,
                                    tenant_id,
                                    owner_username,
                                    include_all_clients,
                                    page,
                                    size,
                                    0,
                                    items,
                                    max_items,
                                    item_count,
                                    total_count);
}

int st_storage_get_tcp_frame_visible(const char *path,
                                     long long id,
                                     const char *tenant_id,
                                     const char *owner_username,
                                     int include_all_clients,
                                     st_storage_tcp_frame *frame)
{
    if (st_elasticsearch_traffic_enabled_current()) {
        return st_elasticsearch_get_tcp(path,
                                        id,
                                        tenant_id,
                                        owner_username,
                                        include_all_clients,
                                        frame);
    }
    if (frame == NULL || id <= 0) {
        return -1;
    }
    /* Java findById: by tenant and id, and for anyone but an administrator among the owned clients. */
    storage_query query = {0};
    storage_query_append(&query,
                         "SELECT f.id, f.tenant_id, f.client_id, f.client_name, f.listen_port, f.resource_id, "
                         "f.resource_name, f.channel_id, f.frame_direction, f.remote_address, f.source_address, "
                         "f.source_port, f.destination_address, f.destination_port, f.stream_offset, "
                         "f.stream_end_offset, f.frame_index, f.payload_bytes, f.payload_data, "
                         "f.payload_preview_hex, f.payload_preview_text, f.truncated, f.frame_time "
                         "FROM specus_tcp_traffic_frame f");
    storage_traffic_scope(&query, "f", tenant_id, owner_username, include_all_clients);
    storage_query_number(&query, " AND f.id = ?", id);
    sqlite3 *db = NULL;
    if (query.failed || open_db(path, &db) != 0) {
        storage_query_free(&query);
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, query.sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        storage_query_free(&query);
        sqlite3_close(db);
        return -1;
    }
    (void)storage_query_bind(&query, stmt);
    storage_query_free(&query);
    rc = sqlite3_step(stmt);
    int ok = rc == SQLITE_ROW && scan_tcp_frame(stmt, frame, 1) == 0;
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return ok ? 0 : -1;
}

int st_storage_list_tcp_stream_visible(const char *path,
                                       const char *channel_id,
                                       const char *tenant_id,
                                       const char *owner_username,
                                       int include_all_clients,
                                       int page,
                                       int size,
                                       st_storage_tcp_frame *items,
                                       size_t max_items,
                                       size_t *item_count,
                                       long long *total_count)
{
    if (st_elasticsearch_traffic_enabled_current()) {
        return st_elasticsearch_list_tcp_stream(path,
                                                channel_id,
                                                tenant_id,
                                                owner_username,
                                                include_all_clients,
                                                page,
                                                size,
                                                items,
                                                max_items,
                                                item_count,
                                                total_count);
    }
    *item_count = 0;
    *total_count = 0;
    /* Java findStream: the channel id is trimmed, and a blank one is an empty page. */
    char trimmed[256];
    if (channel_id == NULL) {
        return 0;
    }
    while (isspace((unsigned char)*channel_id)) {
        ++channel_id;
    }
    size_t channel_len = strlen(channel_id);
    while (channel_len > 0U && isspace((unsigned char)channel_id[channel_len - 1U])) {
        --channel_len;
    }
    if (channel_len == 0U || channel_len >= sizeof(trimmed)) {
        return 0;
    }
    memcpy(trimmed, channel_id, channel_len);
    trimmed[channel_len] = '\0';
    return list_tcp_frames_internal(path,
                                    0,
                                    ST_STORAGE_ANY_LISTEN_PORT,
                                    trimmed,
                                    tenant_id,
                                    owner_username,
                                    include_all_clients,
                                    page,
                                    size,
                                    1,
                                    items,
                                    max_items,
                                    item_count,
                                    total_count);
}

void st_storage_tcp_frame_free(st_storage_tcp_frame *frame)
{
    if (frame != NULL) {
        free(frame->payload_data);
        frame->payload_data = NULL;
        frame->payload_data_len = 0;
    }
}

/* ---- Service workbench --------------------------------------------------------------------- */

/* The fixed kind order that breaks ties: http-route, tcp-mapping, peer-service. */
#define ST_WORKBENCH_KIND_ORDER_SQL \
    "CASE kind WHEN 'http-route' THEN 0 WHEN 'tcp-mapping' THEN 1 ELSE 2 END"

void st_storage_workbench_document_free(st_storage_workbench_document *doc)
{
    if (doc == NULL) {
        return;
    }
    free(doc->favorites);
    memset(doc, 0, sizeof(*doc));
}

static int workbench_scan_entry(sqlite3_stmt *stmt, st_storage_workbench_entry *entry)
{
    memset(entry, 0, sizeof(*entry));
    entry->object_id = sqlite3_column_int64(stmt, 1);
    entry->at_ms = sqlite3_column_int64(stmt, 2);
    return copy_text_column(stmt, 0, entry->kind, sizeof(entry->kind));
}

/* Prepares sql and binds the identity to ?1 (tenant_id) and ?2 (username). */
static int workbench_prepare(sqlite3 *db,
                             const char *sql,
                             const char *tenant_id,
                             const char *username,
                             sqlite3_stmt **stmt)
{
    *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, stmt, NULL) != SQLITE_OK
        || sqlite3_bind_text(*stmt, 1, tenant_id, -1, SQLITE_TRANSIENT) != SQLITE_OK
        || sqlite3_bind_text(*stmt, 2, username, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
        sqlite3_finalize(*stmt);
        *stmt = NULL;
        return -1;
    }
    return 0;
}

static int workbench_read_document(sqlite3 *db,
                                   const char *tenant_id,
                                   const char *username,
                                   long long now_ms,
                                   st_storage_workbench_document *doc)
{
    memset(doc, 0, sizeof(*doc));
    sqlite3_stmt *stmt = NULL;
    if (workbench_prepare(db,
            "SELECT kind, object_id, at_ms FROM management_workbench_item "
            "WHERE tenant_id = ?1 AND username = ?2 AND list = 'favorite' "
            "ORDER BY at_ms ASC, " ST_WORKBENCH_KIND_ORDER_SQL " ASC, object_id ASC",
            tenant_id, username, &stmt) != 0) {
        return -1;
    }
    size_t capacity = 0U;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (doc->favorites_len == capacity) {
            size_t next = capacity == 0U ? 16U : capacity * 2U;
            st_storage_workbench_entry *grown = (st_storage_workbench_entry *)realloc(
                doc->favorites, next * sizeof(st_storage_workbench_entry));
            if (grown == NULL) {
                rc = SQLITE_NOMEM;
                break;
            }
            doc->favorites = grown;
            capacity = next;
        }
        if (workbench_scan_entry(stmt, &doc->favorites[doc->favorites_len]) != 0) {
            rc = SQLITE_ERROR;
            break;
        }
        ++doc->favorites_len;
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        st_storage_workbench_document_free(doc);
        return -1;
    }
    /* A recent entry is visible while now - visitedAt < 30 days, i.e. visitedAt > now - 30 days. */
    if (workbench_prepare(db,
            "SELECT kind, object_id, at_ms FROM management_workbench_item "
            "WHERE tenant_id = ?1 AND username = ?2 AND list = 'recent' AND at_ms > ?3 "
            "ORDER BY at_ms DESC, " ST_WORKBENCH_KIND_ORDER_SQL " ASC, object_id ASC LIMIT ?4",
            tenant_id, username, &stmt) != 0
        || sqlite3_bind_int64(stmt, 3, now_ms - ST_STORAGE_WORKBENCH_RECENT_RETENTION_MS) != SQLITE_OK
        || sqlite3_bind_int(stmt, 4, ST_STORAGE_WORKBENCH_MAX_RECENTS) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        st_storage_workbench_document_free(doc);
        return -1;
    }
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (doc->recents_len >= ST_STORAGE_WORKBENCH_MAX_RECENTS
            || workbench_scan_entry(stmt, &doc->recents[doc->recents_len]) != 0) {
            rc = SQLITE_ERROR;
            break;
        }
        ++doc->recents_len;
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        st_storage_workbench_document_free(doc);
        return -1;
    }
    return 0;
}

int st_storage_workbench_read(const char *path,
                              const char *tenant_id,
                              const char *username,
                              long long now_ms,
                              st_storage_workbench_document *doc)
{
    if (doc == NULL) {
        return -1;
    }
    memset(doc, 0, sizeof(*doc));
    if (path == NULL || tenant_id == NULL || username == NULL) {
        return -1;
    }
    /* Read-only, like the account lookup: reading the workbench never creates or changes anything. */
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_busy_timeout(db, 5000);
    /* One read transaction, so both lists come from the same snapshot. */
    int rc = exec_sql(db, "BEGIN");
    if (rc == 0) {
        rc = workbench_read_document(db, tenant_id, username, now_ms, doc);
        if (rc == 0) {
            rc = exec_sql(db, "COMMIT");
        } else {
            (void)exec_sql(db, "ROLLBACK");
        }
    }
    sqlite3_close(db);
    if (rc != 0) {
        st_storage_workbench_document_free(doc);
        return -1;
    }
    return 0;
}

/*
 * The client that carries the object, as the kind's list endpoint sees it: 0 when found, 1 when
 * there is no such object (or its route or mapping has no client), -1 when the store failed.
 */
static int workbench_object_client(sqlite3 *db, const char *kind, long long object_id, st_storage_client *client)
{
    const char *sql = NULL;
    if (strcmp(kind, "http-route") == 0) {
        sql = "SELECT c.rowid, c.tenant_id, c.owner_username FROM http_route_mapping r "
              "JOIN client_account c ON c.client_name = r.client_name WHERE r.id = ?";
    } else if (strcmp(kind, "tcp-mapping") == 0) {
        sql = "SELECT c.rowid, c.tenant_id, c.owner_username FROM specus_mapping m "
              "JOIN client_account c ON c.client_name = m.client_name WHERE m.id = ?";
    } else if (strcmp(kind, "peer-service") == 0) {
        /* Peer services are listed by their own tenant; the owner is that of the client. */
        sql = "SELECT COALESCE(c.rowid, 0), s.tenant_id, COALESCE(c.owner_username, '') "
              "FROM peer_mesh_shared_service s LEFT JOIN client_account c ON c.rowid = s.client_id "
              "WHERE s.id = ?";
    } else {
        return 1;
    }
    memset(client, 0, sizeof(*client));
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, object_id);
    int rc = sqlite3_step(stmt);
    int result;
    if (rc == SQLITE_ROW) {
        client->id = sqlite3_column_int64(stmt, 0);
        result = copy_text_column(stmt, 1, client->tenant_id, sizeof(client->tenant_id)) == 0
                && copy_text_column(stmt, 2, client->owner_username, sizeof(client->owner_username)) == 0
            ? 0 : -1;
    } else {
        result = rc == SQLITE_DONE ? 1 : -1;
    }
    sqlite3_finalize(stmt);
    return result;
}

static int workbench_count_favorites(sqlite3 *db, const char *tenant_id, const char *username, long long *count)
{
    sqlite3_stmt *stmt = NULL;
    if (workbench_prepare(db,
            "SELECT COUNT(*) FROM management_workbench_item "
            "WHERE tenant_id = ?1 AND username = ?2 AND list = 'favorite'",
            tenant_id, username, &stmt) != 0) {
        return -1;
    }
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        *count = sqlite3_column_int64(stmt, 0);
    }
    sqlite3_finalize(stmt);
    return rc == SQLITE_ROW ? 0 : -1;
}

static int workbench_favorite_exists(sqlite3 *db,
                                     const st_storage_workbench_write_request *request,
                                     int *exists)
{
    sqlite3_stmt *stmt = NULL;
    if (workbench_prepare(db,
            "SELECT 1 FROM management_workbench_item WHERE tenant_id = ?1 AND username = ?2 "
            "AND list = 'favorite' AND kind = ?3 AND object_id = ?4",
            request->tenant_id, request->username, &stmt) != 0
        || sqlite3_bind_text(stmt, 3, request->kind, -1, SQLITE_TRANSIENT) != SQLITE_OK
        || sqlite3_bind_int64(stmt, 4, request->object_id) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    *exists = rc == SQLITE_ROW;
    return rc == SQLITE_ROW || rc == SQLITE_DONE ? 0 : -1;
}

/*
 * Writes one reference at now. A row that is already there keeps the later of the two times, so
 * an instance whose clock is behind never moves a recent entry back.
 */
static int workbench_upsert(sqlite3 *db, const st_storage_workbench_write_request *request, const char *list)
{
    sqlite3_stmt *stmt = NULL;
    if (workbench_prepare(db,
            "INSERT INTO management_workbench_item(tenant_id, username, list, kind, object_id, at_ms) "
            "VALUES(?1, ?2, ?3, ?4, ?5, ?6) "
            "ON CONFLICT(tenant_id, username, list, kind, object_id) "
            "DO UPDATE SET at_ms = max(at_ms, excluded.at_ms)",
            request->tenant_id, request->username, &stmt) != 0
        || sqlite3_bind_text(stmt, 3, list, -1, SQLITE_STATIC) != SQLITE_OK
        || sqlite3_bind_text(stmt, 4, request->kind, -1, SQLITE_TRANSIENT) != SQLITE_OK
        || sqlite3_bind_int64(stmt, 5, request->object_id) != SQLITE_OK
        || sqlite3_bind_int64(stmt, 6, request->now_ms) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : -1;
}

/* Deletes one reference of a list, or the whole list when request->kind is NULL. */
static int workbench_delete(sqlite3 *db, const st_storage_workbench_write_request *request, const char *list)
{
    sqlite3_stmt *stmt = NULL;
    int single = request->kind != NULL;
    if (workbench_prepare(db,
            single
                ? "DELETE FROM management_workbench_item WHERE tenant_id = ?1 AND username = ?2 "
                  "AND list = ?3 AND kind = ?4 AND object_id = ?5"
                : "DELETE FROM management_workbench_item WHERE tenant_id = ?1 AND username = ?2 "
                  "AND list = ?3",
            request->tenant_id, request->username, &stmt) != 0
        || sqlite3_bind_text(stmt, 3, list, -1, SQLITE_STATIC) != SQLITE_OK
        || (single && sqlite3_bind_text(stmt, 4, request->kind, -1, SQLITE_TRANSIENT) != SQLITE_OK)
        || (single && sqlite3_bind_int64(stmt, 5, request->object_id) != SQLITE_OK)) {
        sqlite3_finalize(stmt);
        return -1;
    }
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : -1;
}

/*
 * After every successful write the identity's recents are kept within the contract: expired rows
 * (now - at >= 30 days) are deleted, then every row ranked after the 20th. Deleted, not hidden.
 */
static int workbench_normalize_recents(sqlite3 *db, const st_storage_workbench_write_request *request)
{
    sqlite3_stmt *stmt = NULL;
    if (workbench_prepare(db,
            "DELETE FROM management_workbench_item WHERE tenant_id = ?1 AND username = ?2 "
            "AND list = 'recent' AND at_ms <= ?3",
            request->tenant_id, request->username, &stmt) != 0
        || sqlite3_bind_int64(stmt, 3, request->now_ms - ST_STORAGE_WORKBENCH_RECENT_RETENTION_MS)
            != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        return -1;
    }
    if (workbench_prepare(db,
            "DELETE FROM management_workbench_item WHERE tenant_id = ?1 AND username = ?2 "
            "AND list = 'recent' AND rowid NOT IN ("
            "SELECT rowid FROM management_workbench_item WHERE tenant_id = ?1 AND username = ?2 "
            "AND list = 'recent' "
            "ORDER BY at_ms DESC, " ST_WORKBENCH_KIND_ORDER_SQL " ASC, object_id ASC LIMIT ?3)",
            request->tenant_id, request->username, &stmt) != 0
        || sqlite3_bind_int(stmt, 3, ST_STORAGE_WORKBENCH_MAX_RECENTS) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : -1;
}

int st_storage_workbench_write(const char *path,
                               const st_storage_workbench_write_request *request,
                               st_storage_workbench_document *doc)
{
    if (doc == NULL) {
        return -1;
    }
    memset(doc, 0, sizeof(*doc));
    if (path == NULL || request == NULL || request->tenant_id == NULL || request->username == NULL) {
        return -1;
    }
    st_storage_workbench_write_op op = request->op;
    int growth = op == ST_STORAGE_WORKBENCH_ADD_FAVORITE || op == ST_STORAGE_WORKBENCH_RECORD_VISIT;
    int clearing = op == ST_STORAGE_WORKBENCH_CLEAR_FAVORITES || op == ST_STORAGE_WORKBENCH_CLEAR_RECENTS;
    if ((!clearing && request->kind == NULL) || (clearing && request->kind != NULL)
        || (growth && request->visible == NULL)) {
        return -1;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    /* IMMEDIATE serialises writers, so the favourite bound holds under concurrent adds. */
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) {
        sqlite3_close(db);
        return -1;
    }
    /*
     * The identity's rows are read first: a store that cannot be read fails here, before the
     * visibility of the target is looked at, so it answers as unavailable even for an object
     * that does not exist.
     */
    long long favorites = 0;
    int result = workbench_count_favorites(db, request->tenant_id, request->username, &favorites);
    if (result == 0 && growth) {
        st_storage_client client;
        int found = workbench_object_client(db, request->kind, request->object_id, &client);
        if (found < 0) {
            result = -1;
        } else if (found > 0 || !request->visible(request->visible_ctx, &client)) {
            result = ST_STORAGE_WORKBENCH_TARGET_NOT_FOUND;
        }
    }
    if (result == 0) {
        switch (op) {
        case ST_STORAGE_WORKBENCH_ADD_FAVORITE: {
            /* Adding one that is there changes nothing, its addedAt included, even at the bound. */
            int exists = 0;
            result = workbench_favorite_exists(db, request, &exists);
            if (result == 0 && !exists) {
                result = favorites >= ST_STORAGE_WORKBENCH_MAX_FAVORITES
                    ? ST_STORAGE_WORKBENCH_FAVORITES_FULL
                    : workbench_upsert(db, request, "favorite");
            }
            break;
        }
        case ST_STORAGE_WORKBENCH_RECORD_VISIT:
            result = workbench_upsert(db, request, "recent");
            break;
        case ST_STORAGE_WORKBENCH_REMOVE_FAVORITE:
        case ST_STORAGE_WORKBENCH_CLEAR_FAVORITES:
            result = workbench_delete(db, request, "favorite");
            break;
        case ST_STORAGE_WORKBENCH_REMOVE_RECENT:
        case ST_STORAGE_WORKBENCH_CLEAR_RECENTS:
            result = workbench_delete(db, request, "recent");
            break;
        default:
            result = -1;
            break;
        }
    }
    if (result == 0) {
        result = workbench_normalize_recents(db, request);
    }
    if (result == 0) {
        result = workbench_read_document(db, request->tenant_id, request->username, request->now_ms, doc);
    }
    if (result == 0 && exec_sql(db, "COMMIT") != 0) {
        result = -1;
    }
    if (result != 0) {
        (void)exec_sql(db, "ROLLBACK");
        st_storage_workbench_document_free(doc);
    }
    sqlite3_close(db);
    return result;
}

int st_storage_workbench_sweep(const char *path, long long now_ms)
{
    sqlite3 *db = NULL;
    if (path == NULL || open_db(path, &db) != 0) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "DELETE FROM management_workbench_item WHERE list = 'recent' AND at_ms <= ?",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, now_ms - ST_STORAGE_WORKBENCH_RECENT_RETENTION_MS);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return rc;
}

/* ------------------------------------------------------------------------------------------------
 * Temporary HTTP shares (protocol/spec/temporary-http-share.md): share rows and the access audit.
 * "now" arrives in epoch milliseconds so expiry (now >= expires_at) is exact at full precision;
 * rows keep whole seconds. Every decision reads the share, route, client and creator afresh.
 */

#define ST_SHARE_COLUMNS \
    "share_id, tenant_id, route_id, token_sha256, access, path_prefix, label, created_by, " \
    "created_at, expires_at, revoked_at, revoked_by, revoke_reason, expiry_recorded"

static atomic_int share_store_failing;

void st_storage_http_share_fail_for_testing(int failing)
{
    atomic_store(&share_store_failing, failing ? 1 : 0);
}

static int share_open_db(const char *path, sqlite3 **db)
{
    *db = NULL;
    if (path == NULL || atomic_load(&share_store_failing)) {
        return -1;
    }
    return open_db(path, db);
}

static int share_begin(sqlite3 *db)
{
    return exec_sql(db, "BEGIN IMMEDIATE");
}

/* Commits when rc is 0 and rolls back otherwise; a failed commit turns into -1. */
static int share_end(sqlite3 *db, int rc)
{
    if (rc == 0) {
        if (exec_sql(db, "COMMIT") == 0) {
            return 0;
        }
        rc = -1;
    }
    (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    return rc;
}

int st_storage_share_ids_add(st_storage_share_ids *ids, const char *share_id)
{
    if (ids == NULL) {
        return 0;
    }
    if (ids->len == ids->cap) {
        size_t next = ids->cap == 0U ? 8U : ids->cap * 2U;
        char (*grown)[17] = realloc(ids->ids, next * sizeof(*grown));
        if (grown == NULL) {
            return -1;
        }
        ids->ids = grown;
        ids->cap = next;
    }
    snprintf(ids->ids[ids->len], sizeof(ids->ids[ids->len]), "%s", share_id);
    ++ids->len;
    return 0;
}

void st_storage_share_ids_free(st_storage_share_ids *ids)
{
    if (ids == NULL) {
        return;
    }
    free(ids->ids);
    ids->ids = NULL;
    ids->len = 0U;
    ids->cap = 0U;
}

static const char *share_exposure(int enabled, int auth_enabled)
{
    return !enabled ? "disabled" : (auth_enabled ? "protected" : "public");
}

/* One audit row (spec 8); it never carries a token, hash, label, credential or visitor data. */
static int share_audit(sqlite3 *db,
                       const char *tenant_id,
                       long long at,
                       const char *actor,
                       const char *action,
                       long long route_id,
                       const char *share_id,
                       const char *detail_json)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "INSERT INTO http_access_audit(tenant_id, occurred_at, actor, action, route_id, share_id, detail_json) "
        "VALUES(?,?,?,?,?,?,?)",
        -1,
        &stmt,
        NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, tenant_id == NULL ? "" : tenant_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, at);
        bind_nullable_text(stmt, 3, actor);
        sqlite3_bind_text(stmt, 4, action, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 5, route_id);
        bind_nullable_text(stmt, 6, share_id);
        sqlite3_bind_text(stmt, 7, detail_json, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    } else {
        rc = -1;
    }
    sqlite3_finalize(stmt);
    return rc;
}

static int share_scan(sqlite3_stmt *stmt, st_storage_http_share *share)
{
    memset(share, 0, sizeof(*share));
    if (copy_text_column(stmt, 0, share->share_id, sizeof(share->share_id)) != 0
        || copy_text_column(stmt, 1, share->tenant_id, sizeof(share->tenant_id)) != 0
        || copy_text_column(stmt, 3, share->token_sha256, sizeof(share->token_sha256)) != 0
        || copy_text_column(stmt, 4, share->access, sizeof(share->access)) != 0
        || copy_text_column(stmt, 5, share->path_prefix, sizeof(share->path_prefix)) != 0
        || copy_text_column(stmt, 7, share->created_by, sizeof(share->created_by)) != 0) {
        return -1;
    }
    share->route_id = sqlite3_column_int64(stmt, 2);
    if (sqlite3_column_type(stmt, 6) != SQLITE_NULL) {
        if (copy_text_column(stmt, 6, share->label, sizeof(share->label)) != 0) {
            return -1;
        }
        share->has_label = share->label[0] != '\0';
    }
    share->created_at = sqlite3_column_int64(stmt, 8);
    share->expires_at = sqlite3_column_int64(stmt, 9);
    if (sqlite3_column_type(stmt, 10) != SQLITE_NULL) {
        share->revoked = 1;
        share->revoked_at = sqlite3_column_int64(stmt, 10);
    }
    if (sqlite3_column_type(stmt, 11) != SQLITE_NULL) {
        if (copy_text_column(stmt, 11, share->revoked_by, sizeof(share->revoked_by)) != 0) {
            return -1;
        }
        share->has_revoked_by = 1;
    }
    if (sqlite3_column_type(stmt, 12) != SQLITE_NULL
        && copy_text_column(stmt, 12, share->revoke_reason, sizeof(share->revoke_reason)) != 0) {
        return -1;
    }
    share->expiry_recorded = sqlite3_column_int(stmt, 13) != 0;
    return 0;
}

/* Steps a prepared share query into a malloc'd array and finalizes it. */
static int share_collect(sqlite3_stmt *stmt, st_storage_http_share **shares, size_t *count)
{
    *shares = NULL;
    *count = 0U;
    size_t capacity = 0U;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (*count == capacity) {
            size_t next = capacity == 0U ? 8U : capacity * 2U;
            st_storage_http_share *grown = realloc(*shares, next * sizeof(*grown));
            if (grown == NULL) {
                rc = SQLITE_NOMEM;
                break;
            }
            *shares = grown;
            capacity = next;
        }
        if (share_scan(stmt, &(*shares)[*count]) != 0) {
            rc = SQLITE_ERROR;
            break;
        }
        ++*count;
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        free(*shares);
        *shares = NULL;
        *count = 0U;
        return -1;
    }
    return 0;
}

/* 0 found, 1 missing, -1 on error. */
static int share_load(sqlite3 *db, const char *share_id, st_storage_http_share *share)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "SELECT " ST_SHARE_COLUMNS " FROM http_share WHERE share_id = ?",
                           -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, share_id, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    int result = rc == SQLITE_ROW ? (share_scan(stmt, share) == 0 ? 0 : -1) : (rc == SQLITE_DONE ? 1 : -1);
    sqlite3_finalize(stmt);
    return result;
}

static int share_is_active(const st_storage_http_share *share, long long now_ms)
{
    return !share->revoked && share->expires_at * 1000LL > now_ms;
}

/* Active shares selected by one bound value (route id or client name), oldest first. */
static int share_select_active(sqlite3 *db,
                               const char *sql,
                               long long route_id,
                               const char *text,
                               const char *text2,
                               long long now_ms,
                               st_storage_http_share **shares,
                               size_t *count)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    int index = 1;
    if (text != NULL) {
        sqlite3_bind_text(stmt, index++, text, -1, SQLITE_TRANSIENT);
    }
    if (text2 != NULL) {
        sqlite3_bind_text(stmt, index++, text2, -1, SQLITE_TRANSIENT);
    }
    if (route_id > 0) {
        sqlite3_bind_int64(stmt, index++, route_id);
    }
    sqlite3_bind_int64(stmt, index, now_ms);
    return share_collect(stmt, shares, count);
}

static int share_active_of_route(sqlite3 *db, long long route_id, long long now_ms,
                                 st_storage_http_share **shares, size_t *count)
{
    return share_select_active(db,
        "SELECT " ST_SHARE_COLUMNS " FROM http_share WHERE route_id = ? "
        "AND revoked_at IS NULL AND expires_at * 1000 > ? ORDER BY created_at, share_id",
        route_id, NULL, NULL, now_ms, shares, count);
}

static int share_active_of_client(sqlite3 *db, const char *client_name, long long now_ms,
                                  st_storage_http_share **shares, size_t *count)
{
    return share_select_active(db,
        "SELECT " ST_SHARE_COLUMNS " FROM http_share "
        "WHERE route_id IN (SELECT id FROM http_route_mapping WHERE client_name = ?) "
        "AND revoked_at IS NULL AND expires_at * 1000 > ? ORDER BY created_at, share_id",
        0, client_name, NULL, now_ms, shares, count);
}

typedef struct {
    int route_found;
    int client_found;
    long long route_id;
    char route_name[128];
    char client_name[256];
    int route_enabled;
    int auth_enabled;
    int path_rewrite_enabled;
    long long client_id;
    char tenant_id[128];
    char owner_username[128];
    int client_enabled;
    char target_base_url[512];
} share_target;

/* The route by id with its client, which a route reaches by name and may have lost. */
static int share_load_target(sqlite3 *db, long long route_id, share_target *target)
{
    memset(target, 0, sizeof(*target));
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT r.id, r.route, r.client_name, r.enabled, r.auth_enabled, r.path_rewrite_enabled, "
            "c.rowid, c.tenant_id, c.owner_username, c.enabled, r.target_base_url "
            "FROM http_route_mapping r LEFT JOIN client_account c ON c.client_name = r.client_name "
            "WHERE r.id = ?",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, route_id);
    int rc = sqlite3_step(stmt);
    int result = 0;
    if (rc == SQLITE_ROW) {
        target->route_found = 1;
        target->route_id = sqlite3_column_int64(stmt, 0);
        if (copy_text_column(stmt, 1, target->route_name, sizeof(target->route_name)) != 0
            || copy_text_column(stmt, 2, target->client_name, sizeof(target->client_name)) != 0
            || copy_text_column(stmt, 10, target->target_base_url, sizeof(target->target_base_url)) != 0) {
            result = -1;
        }
        target->route_enabled = sqlite3_column_int(stmt, 3) != 0;
        target->auth_enabled = sqlite3_column_int(stmt, 4) != 0;
        target->path_rewrite_enabled = sqlite3_column_int(stmt, 5) != 0;
        if (sqlite3_column_type(stmt, 6) != SQLITE_NULL) {
            target->client_found = 1;
            target->client_id = sqlite3_column_int64(stmt, 6);
            if (copy_text_column(stmt, 7, target->tenant_id, sizeof(target->tenant_id)) != 0
                || copy_text_column(stmt, 8, target->owner_username, sizeof(target->owner_username)) != 0) {
                result = -1;
            }
            target->client_enabled = sqlite3_column_int(stmt, 9) != 0;
        }
    } else if (rc != SQLITE_DONE) {
        result = -1;
    }
    sqlite3_finalize(stmt);
    return result;
}

typedef struct {
    int exists;
    int enabled;
    int admin;
    char username[128];
    char tenant_id[128];
} share_principal;

static int share_ascii_casecmp(const char *left, const char *right)
{
    while (*left != '\0' && *right != '\0') {
        int a = tolower((unsigned char)*left++);
        int b = tolower((unsigned char)*right++);
        if (a != b) {
            return a - b;
        }
    }
    return tolower((unsigned char)*left) - tolower((unsigned char)*right);
}

static int share_role_is_admin(const char *role)
{
    while (*role == ' ' || *role == '\t') {
        ++role;
    }
    size_t len = strlen(role);
    while (len > 0U && (role[len - 1U] == ' ' || role[len - 1U] == '\t')) {
        --len;
    }
    char trimmed[16];
    if (len >= sizeof(trimmed)) {
        return 0;
    }
    memcpy(trimmed, role, len);
    trimmed[len] = '\0';
    return share_ascii_casecmp(trimmed, "ADMIN") == 0;
}

/*
 * A user as the management API sees it now: the login name username of tenant_hint (the default
 * tenant when NULL or empty), since login names are unique only inside a tenant. The built-in admin
 * has no row: under its configured tenant it is an ADMIN that is enabled while it may sign in, as
 * admin_resolve_token_user treats it.
 */
static int share_load_principal(sqlite3 *db,
                                const st_storage_share_builtin_admin *builtin,
                                const char *username,
                                const char *tenant_hint,
                                share_principal *principal)
{
    memset(principal, 0, sizeof(*principal));
    if (username == NULL || *username == '\0') {
        return 0;
    }
    if (builtin != NULL && builtin->username != NULL && builtin->username[0] != '\0'
        && builtin->tenant_id != NULL && share_ascii_casecmp(username, builtin->username) == 0
        && (tenant_hint == NULL || tenant_hint[0] == '\0'
            || share_ascii_casecmp(tenant_hint, builtin->tenant_id) == 0)) {
        principal->exists = 1;
        principal->enabled = builtin->accepted != 0;
        principal->admin = 1;
        snprintf(principal->username, sizeof(principal->username), "%s", builtin->username);
        snprintf(principal->tenant_id, sizeof(principal->tenant_id), "%s", builtin->tenant_id);
        return 0;
    }
    st_storage_management_user user;
    int found = management_user_lookup(db, 1, 0, tenant_hint, username, &user);
    if (found < 0) {
        return -1;
    }
    if (found == 0) {
        snprintf(principal->username, sizeof(principal->username), "%s", user.username);
        snprintf(principal->tenant_id, sizeof(principal->tenant_id), "%s", user.tenant_id);
        principal->exists = 1;
        principal->admin = share_role_is_admin(user.role);
        principal->enabled = user.enabled;
    }
    return 0;
}

/* The route management rule, evaluated now: same tenant, and an admin or the client's owner. */
static int share_can_manage(const share_principal *principal, const share_target *target)
{
    return principal->exists && principal->enabled && target->route_found && target->client_found
        && strcmp(principal->tenant_id, target->tenant_id) == 0
        && (principal->admin || strcmp(target->owner_username, principal->username) == 0);
}

/* Spec 7.2: why an active share can no longer be honoured, first match wins; NULL when it can. */
static int share_lapse_reason(sqlite3 *db,
                              const st_storage_share_builtin_admin *builtin,
                              const st_storage_http_share *share,
                              const share_target *target,
                              const char **reason)
{
    *reason = NULL;
    if (!target->route_found || (target->client_found && strcmp(target->tenant_id, share->tenant_id) != 0)) {
        *reason = "route-deleted";
    } else if (!target->client_found) {
        *reason = "client-deleted";
    } else if (!target->client_enabled) {
        *reason = "client-disabled";
    } else if (!target->route_enabled) {
        *reason = "route-disabled";
    } else if (!target->auth_enabled) {
        *reason = "route-made-public";
    } else {
        share_principal creator;
        if (share_load_principal(db, builtin, share->created_by, share->tenant_id, &creator) != 0) {
            return -1;
        }
        if (!share_can_manage(&creator, target)) {
            *reason = "creator-lost-access";
        }
    }
    return 0;
}

/*
 * The conditional revoke of spec 7.4: only a share that is neither revoked nor expired changes,
 * so concurrent instances write one audit row. 1 when this call ended it, 0 when it had already
 * ended, -1 on error. Runs inside the caller's transaction.
 */
static int share_revoke_row(sqlite3 *db,
                            const st_storage_http_share *share,
                            const char *actor,
                            const char *reason,
                            long long now_ms)
{
    long long now_s = now_ms / 1000LL;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE http_share SET revoked_at = ?, revoked_by = ?, revoke_reason = ? "
        "WHERE share_id = ? AND revoked_at IS NULL AND expires_at * 1000 > ?",
        -1,
        &stmt,
        NULL);
    if (rc != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, now_s);
    bind_nullable_text(stmt, 2, actor);
    sqlite3_bind_text(stmt, 3, reason, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, share->share_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 5, now_ms);
    rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
    int changed = rc == 0 && sqlite3_changes(db) == 1;
    sqlite3_finalize(stmt);
    if (rc != 0) {
        return -1;
    }
    if (!changed) {
        return 0;
    }
    char detail[96];
    snprintf(detail, sizeof(detail), "{\"reason\":\"%s\"}", reason);
    return share_audit(db, share->tenant_id, now_s, actor, "share.revoked", share->route_id,
                       share->share_id, detail) == 0 ? 1 : -1;
}

static int share_revoke_each(sqlite3 *db,
                             const st_storage_http_share *shares,
                             size_t count,
                             const char *actor,
                             const char *reason,
                             long long now_ms,
                             st_storage_share_ids *revoked)
{
    for (size_t i = 0U; i < count; ++i) {
        int changed = share_revoke_row(db, &shares[i], actor, reason, now_ms);
        if (changed < 0 || (changed == 1 && st_storage_share_ids_add(revoked, shares[i].share_id) != 0)) {
            return -1;
        }
    }
    return 0;
}

/* Revokes in place, each in its own transaction, the given active shares that have lapsed. */
static int share_revoke_lapsed_list(sqlite3 *db,
                                    const st_storage_share_builtin_admin *builtin,
                                    const st_storage_http_share *shares,
                                    size_t count,
                                    long long now_ms,
                                    st_storage_share_ids *revoked)
{
    for (size_t i = 0U; i < count; ++i) {
        share_target target;
        const char *reason = NULL;
        if (share_load_target(db, shares[i].route_id, &target) != 0
            || share_lapse_reason(db, builtin, &shares[i], &target, &reason) != 0) {
            return -1;
        }
        if (reason == NULL) {
            continue;
        }
        int rc = share_begin(db);
        int changed = rc == 0 ? share_revoke_row(db, &shares[i], NULL, reason, now_ms) : -1;
        if (share_end(db, changed < 0 ? -1 : 0) != 0) {
            return -1;
        }
        if (changed == 1 && st_storage_share_ids_add(revoked, shares[i].share_id) != 0) {
            return -1;
        }
    }
    return 0;
}

int st_storage_http_share_caller_can_manage(const char *path,
                                            const st_storage_share_builtin_admin *builtin,
                                            const char *caller,
                                            const char *caller_tenant,
                                            long long route_id,
                                            int *allowed)
{
    *allowed = 0;
    sqlite3 *db = NULL;
    if (share_open_db(path, &db) != 0) {
        return -1;
    }
    share_target target;
    share_principal principal;
    int rc = share_load_target(db, route_id, &target);
    if (rc == 0) {
        rc = share_load_principal(db, builtin, caller, caller_tenant, &principal);
    }
    if (rc == 0) {
        *allowed = share_can_manage(&principal, &target);
    }
    sqlite3_close(db);
    return rc;
}

int st_storage_http_share_caller_is_admin(const char *path,
                                          const st_storage_share_builtin_admin *builtin,
                                          const char *caller,
                                          const char *caller_tenant,
                                          int *admin,
                                          char tenant_id[128])
{
    *admin = 0;
    tenant_id[0] = '\0';
    sqlite3 *db = NULL;
    if (share_open_db(path, &db) != 0) {
        return -1;
    }
    share_principal principal;
    int rc = share_load_principal(db, builtin, caller, caller_tenant, &principal);
    if (rc == 0 && principal.exists && principal.enabled) {
        *admin = principal.admin;
        snprintf(tenant_id, 128U, "%s", principal.tenant_id);
    }
    sqlite3_close(db);
    return rc;
}

int st_storage_http_share_create(const char *path,
                                 const st_storage_share_builtin_admin *builtin,
                                 const char *caller,
                                 const char *caller_tenant,
                                 long long route_id,
                                 const st_storage_http_share *draft,
                                 int max_active,
                                 long long now_ms,
                                 st_storage_http_share *out)
{
    sqlite3 *db = NULL;
    if (share_open_db(path, &db) != 0) {
        return -1;
    }
    share_target target;
    share_principal principal;
    st_storage_http_share row = *draft;
    int rc = share_begin(db);
    if (rc == 0) {
        rc = share_load_target(db, route_id, &target);
    }
    if (rc == 0) {
        rc = share_load_principal(db, builtin, caller, caller_tenant, &principal);
    }
    if (rc == 0) {
        if (!share_can_manage(&principal, &target)) {
            rc = ST_STORAGE_SHARE_ROUTE_NOT_FOUND;
        } else if (!target.route_enabled) {
            rc = ST_STORAGE_SHARE_ROUTE_DISABLED;
        } else if (!target.client_enabled) {
            rc = ST_STORAGE_SHARE_CLIENT_DISABLED;
        } else if (!target.auth_enabled) {
            rc = ST_STORAGE_SHARE_ROUTE_PUBLIC;
        }
    }
    if (rc == 0) {
        /* Only active shares count; the count and the insert share one transaction. */
        sqlite3_stmt *stmt = NULL;
        rc = sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM http_share WHERE route_id = ? AND revoked_at IS NULL AND expires_at * 1000 > ?",
            -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
        if (rc == 0) {
            sqlite3_bind_int64(stmt, 1, target.route_id);
            sqlite3_bind_int64(stmt, 2, now_ms);
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                rc = sqlite3_column_int64(stmt, 0) >= max_active ? ST_STORAGE_SHARE_LIMIT_REACHED : 0;
            } else {
                rc = -1;
            }
        }
        sqlite3_finalize(stmt);
    }
    if (rc == 0) {
        snprintf(row.tenant_id, sizeof(row.tenant_id), "%s", target.tenant_id);
        snprintf(row.created_by, sizeof(row.created_by), "%s", principal.username);
        row.route_id = target.route_id;
        row.revoked = 0;
        row.has_revoked_by = 0;
        row.revoke_reason[0] = '\0';
        row.expiry_recorded = 0;
        sqlite3_stmt *stmt = NULL;
        rc = sqlite3_prepare_v2(db,
            "INSERT INTO http_share(share_id, tenant_id, route_id, token_sha256, access, path_prefix, label, "
            "created_by, created_at, expires_at, expiry_recorded) VALUES(?,?,?,?,?,?,?,?,?,?,0)",
            -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
        if (rc == 0) {
            sqlite3_bind_text(stmt, 1, row.share_id, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, row.tenant_id, -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(stmt, 3, row.route_id);
            sqlite3_bind_text(stmt, 4, row.token_sha256, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 5, row.access, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 6, row.path_prefix, -1, SQLITE_TRANSIENT);
            bind_nullable_text(stmt, 7, row.has_label ? row.label : NULL);
            sqlite3_bind_text(stmt, 8, row.created_by, -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(stmt, 9, row.created_at);
            sqlite3_bind_int64(stmt, 10, row.expires_at);
            int step = sqlite3_step(stmt);
            rc = step == SQLITE_DONE ? 0 : (step == SQLITE_CONSTRAINT ? ST_STORAGE_SHARE_ID_TAKEN : -1);
        }
        sqlite3_finalize(stmt);
    }
    if (rc == 0) {
        char expires[32];
        st_http_share_format_time(row.expires_at, expires);
        char *prefix = st_json_escape(row.path_prefix);
        char detail[512];
        int written = prefix == NULL ? -1 : snprintf(detail, sizeof(detail),
                                                     "{\"access\":\"%s\",\"pathPrefix\":\"%s\",\"expiresAt\":\"%s\"}",
                                                     row.access, prefix, expires);
        free(prefix);
        rc = written > 0 && (size_t)written < sizeof(detail)
            ? share_audit(db, row.tenant_id, now_ms / 1000LL, row.created_by, "share.created",
                          row.route_id, row.share_id, detail)
            : -1;
    }
    rc = share_end(db, rc);
    sqlite3_close(db);
    if (rc == 0 && out != NULL) {
        *out = row;
    }
    return rc;
}

int st_storage_http_share_list(const char *path,
                               const st_storage_share_builtin_admin *builtin,
                               long long route_id,
                               const char *share_id,
                               long long now_ms,
                               st_storage_http_share **shares,
                               size_t *count,
                               st_storage_share_ids *revoked)
{
    *shares = NULL;
    *count = 0U;
    sqlite3 *db = NULL;
    if (share_open_db(path, &db) != 0) {
        return -1;
    }
    /* Read-time revoke first, so a share that cannot be used is never listed as active. */
    st_storage_http_share *active = NULL;
    size_t active_count = 0U;
    int rc = share_id == NULL
        ? share_active_of_route(db, route_id, now_ms, &active, &active_count)
        : share_select_active(db,
                              "SELECT " ST_SHARE_COLUMNS " FROM http_share WHERE share_id = ? AND route_id = ? "
                              "AND revoked_at IS NULL AND expires_at * 1000 > ? ORDER BY created_at, share_id",
                              route_id, share_id, NULL, now_ms, &active, &active_count);
    if (rc == 0) {
        rc = share_revoke_lapsed_list(db, builtin, active, active_count, now_ms, revoked);
    }
    free(active);
    if (rc == 0) {
        sqlite3_stmt *stmt = NULL;
        rc = sqlite3_prepare_v2(db,
            share_id == NULL
                ? "SELECT " ST_SHARE_COLUMNS " FROM http_share WHERE route_id = ? ORDER BY created_at DESC, share_id DESC"
                : "SELECT " ST_SHARE_COLUMNS " FROM http_share WHERE route_id = ? AND share_id = ?",
            -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
        if (rc == 0) {
            sqlite3_bind_int64(stmt, 1, route_id);
            if (share_id != NULL) {
                sqlite3_bind_text(stmt, 2, share_id, -1, SQLITE_TRANSIENT);
            }
            rc = share_collect(stmt, shares, count);
        } else {
            sqlite3_finalize(stmt);
        }
    }
    sqlite3_close(db);
    return rc;
}

int st_storage_http_share_revoke(const char *path,
                                 const st_storage_share_builtin_admin *builtin,
                                 const char *caller,
                                 const char *caller_tenant,
                                 long long route_id,
                                 const char *share_id,
                                 long long now_ms,
                                 st_storage_http_share *out,
                                 int *changed)
{
    *changed = 0;
    sqlite3 *db = NULL;
    if (share_open_db(path, &db) != 0) {
        return -1;
    }
    share_target target;
    share_principal principal;
    st_storage_http_share share;
    int rc = share_begin(db);
    if (rc == 0) {
        rc = share_load_target(db, route_id, &target);
    }
    if (rc == 0) {
        rc = share_load_principal(db, builtin, caller, caller_tenant, &principal);
    }
    if (rc == 0 && !share_can_manage(&principal, &target)) {
        rc = ST_STORAGE_SHARE_ROUTE_NOT_FOUND;
    }
    if (rc == 0) {
        int loaded = share_load(db, share_id, &share);
        rc = loaded < 0 ? -1 : (loaded == 1 || share.route_id != route_id ? ST_STORAGE_SHARE_NOT_FOUND : 0);
    }
    /* Idempotent: an ended share is answered as it is, nothing is written. */
    if (rc == 0 && share_is_active(&share, now_ms)) {
        int revoked = share_revoke_row(db, &share, principal.username, "revoked-by-user", now_ms);
        rc = revoked < 0 ? -1 : 0;
        *changed = revoked == 1;
        if (rc == 0 && revoked == 1) {
            rc = share_load(db, share_id, &share) == 0 ? 0 : -1;
        }
    }
    rc = share_end(db, rc);
    sqlite3_close(db);
    if (rc != 0) {
        *changed = 0;
    } else if (out != NULL) {
        *out = share;
    }
    return rc;
}

int st_storage_http_share_resolve(const char *path,
                                  const st_storage_share_builtin_admin *builtin,
                                  const char *share_id,
                                  long long now_ms,
                                  st_storage_http_share_resolution *out)
{
    memset(out, 0, sizeof(*out));
    sqlite3 *db = NULL;
    if (share_open_db(path, &db) != 0) {
        return -1;
    }
    int loaded = share_load(db, share_id, &out->share);
    int rc = loaded < 0 ? -1 : 0;
    if (loaded == 0) {
        out->found = 1;
        share_target target;
        rc = share_load_target(db, out->share.route_id, &target);
        if (rc == 0) {
            out->route_found = target.route_found;
            out->client_found = target.client_found;
            out->client_id = target.client_id;
            out->path_rewrite_enabled = target.path_rewrite_enabled;
            snprintf(out->client_name, sizeof(out->client_name), "%s", target.client_name);
            snprintf(out->route_name, sizeof(out->route_name), "%s", target.route_name);
            snprintf(out->target_base_url, sizeof(out->target_base_url), "%s", target.target_base_url);
            if (share_is_active(&out->share, now_ms)) {
                rc = share_lapse_reason(db, builtin, &out->share, &target, &out->lapse_reason);
            }
        }
    }
    sqlite3_close(db);
    return rc;
}

int st_storage_http_share_revoke_lapsed(const char *path,
                                        const char *share_id,
                                        const char *reason,
                                        long long now_ms,
                                        int *changed)
{
    *changed = 0;
    sqlite3 *db = NULL;
    if (share_open_db(path, &db) != 0) {
        return -1;
    }
    st_storage_http_share share;
    int rc = share_begin(db);
    int loaded = rc == 0 ? share_load(db, share_id, &share) : -1;
    int revoked = 0;
    if (loaded < 0) {
        rc = -1;
    } else if (loaded == 0) {
        revoked = share_revoke_row(db, &share, NULL, reason, now_ms);
        rc = revoked < 0 ? -1 : 0;
    }
    rc = share_end(db, rc);
    sqlite3_close(db);
    *changed = rc == 0 && revoked == 1;
    return rc;
}

int st_storage_http_share_sweep(const char *path,
                                const st_storage_share_builtin_admin *builtin,
                                long long now_ms,
                                st_storage_share_ids *revoked)
{
    sqlite3 *db = NULL;
    if (share_open_db(path, &db) != 0) {
        return -1;
    }
    /* 1. Each expiry is recorded once, stamped with expiresAt, in expiry order. */
    st_storage_http_share *expired = NULL;
    size_t expired_count = 0U;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT " ST_SHARE_COLUMNS " FROM http_share WHERE revoked_at IS NULL AND expiry_recorded = 0 "
        "AND expires_at * 1000 <= ? ORDER BY expires_at, share_id",
        -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
    if (rc == 0) {
        sqlite3_bind_int64(stmt, 1, now_ms);
        rc = share_collect(stmt, &expired, &expired_count);
    } else {
        sqlite3_finalize(stmt);
    }
    for (size_t i = 0U; rc == 0 && i < expired_count; ++i) {
        rc = share_begin(db);
        int changed = 0;
        if (rc == 0) {
            stmt = NULL;
            rc = sqlite3_prepare_v2(db,
                "UPDATE http_share SET expiry_recorded = 1 "
                "WHERE share_id = ? AND revoked_at IS NULL AND expiry_recorded = 0",
                -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
            if (rc == 0) {
                sqlite3_bind_text(stmt, 1, expired[i].share_id, -1, SQLITE_TRANSIENT);
                rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
                changed = rc == 0 && sqlite3_changes(db) == 1;
            }
            sqlite3_finalize(stmt);
        }
        if (rc == 0 && changed) {
            rc = share_audit(db, expired[i].tenant_id, expired[i].expires_at, NULL, "share.expired",
                             expired[i].route_id, expired[i].share_id, "{}");
        }
        rc = share_end(db, rc);
    }
    free(expired);
    /* 2. The safety net: active shares whose route, client or creator no longer allows them. */
    if (rc == 0) {
        st_storage_http_share *active = NULL;
        size_t active_count = 0U;
        stmt = NULL;
        rc = sqlite3_prepare_v2(db,
            "SELECT " ST_SHARE_COLUMNS " FROM http_share WHERE revoked_at IS NULL AND expires_at * 1000 > ? "
            "ORDER BY created_at, share_id",
            -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
        if (rc == 0) {
            sqlite3_bind_int64(stmt, 1, now_ms);
            rc = share_collect(stmt, &active, &active_count);
        } else {
            sqlite3_finalize(stmt);
        }
        if (rc == 0) {
            rc = share_revoke_lapsed_list(db, builtin, active, active_count, now_ms, revoked);
        }
        free(active);
    }
    /* 3. Retention: ended shares for 30 days, audit for 180 days. */
    if (rc == 0) {
        long long now_s = now_ms / 1000LL;
        long long share_horizon = now_s - ST_HTTP_SHARE_RETENTION_DAYS * 86400LL;
        long long audit_horizon = now_s - ST_HTTP_SHARE_AUDIT_RETENTION_DAYS * 86400LL;
        stmt = NULL;
        rc = sqlite3_prepare_v2(db,
            "DELETE FROM http_share WHERE (revoked_at IS NOT NULL AND revoked_at < ?1) "
            "OR (revoked_at IS NULL AND expires_at < ?1)",
            -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
        if (rc == 0) {
            sqlite3_bind_int64(stmt, 1, share_horizon);
            rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        }
        sqlite3_finalize(stmt);
        if (rc == 0) {
            stmt = NULL;
            rc = sqlite3_prepare_v2(db, "DELETE FROM http_access_audit WHERE occurred_at < ?",
                                    -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
            if (rc == 0) {
                sqlite3_bind_int64(stmt, 1, audit_horizon);
                rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
            }
            sqlite3_finalize(stmt);
        }
    }
    sqlite3_close(db);
    return rc;
}

int st_storage_http_access_audit_list(const char *path,
                                      const char *tenant_id,
                                      long long route_id,
                                      long long before,
                                      int limit,
                                      st_storage_http_access_audit **entries,
                                      size_t *count,
                                      int *more)
{
    *entries = NULL;
    *count = 0U;
    *more = 0;
    if (limit <= 0) {
        return -1;
    }
    sqlite3 *db = NULL;
    if (share_open_db(path, &db) != 0) {
        return -1;
    }
    char sql[384];
    snprintf(sql, sizeof(sql),
             "SELECT id, occurred_at, actor, action, route_id, share_id, detail_json FROM http_access_audit "
             "WHERE tenant_id = ?%s%s ORDER BY id DESC LIMIT ?",
             route_id > 0 ? " AND route_id = ?" : "",
             before > 0 ? " AND id < ?" : "");
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        sqlite3_close(db);
        return -1;
    }
    int index = 1;
    sqlite3_bind_text(stmt, index++, tenant_id, -1, SQLITE_TRANSIENT);
    if (route_id > 0) {
        sqlite3_bind_int64(stmt, index++, route_id);
    }
    if (before > 0) {
        sqlite3_bind_int64(stmt, index++, before);
    }
    sqlite3_bind_int(stmt, index, limit + 1);
    st_storage_http_access_audit *items = calloc((size_t)limit, sizeof(*items));
    int rc = items == NULL ? SQLITE_NOMEM : SQLITE_OK;
    size_t got = 0U;
    while (items != NULL && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (got == (size_t)limit) {
            *more = 1;
            continue;
        }
        st_storage_http_access_audit *item = &items[got];
        item->id = sqlite3_column_int64(stmt, 0);
        item->occurred_at = sqlite3_column_int64(stmt, 1);
        if (sqlite3_column_type(stmt, 2) != SQLITE_NULL) {
            item->has_actor = copy_text_column(stmt, 2, item->actor, sizeof(item->actor)) == 0;
        }
        item->route_id = sqlite3_column_int64(stmt, 4);
        if (sqlite3_column_type(stmt, 5) != SQLITE_NULL) {
            item->has_share_id = copy_text_column(stmt, 5, item->share_id, sizeof(item->share_id)) == 0;
        }
        if (copy_text_column(stmt, 3, item->action, sizeof(item->action)) != 0
            || copy_text_column(stmt, 6, item->detail_json, sizeof(item->detail_json)) != 0) {
            rc = SQLITE_ERROR;
            break;
        }
        ++got;
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    if (rc != SQLITE_DONE) {
        free(items);
        *more = 0;
        return -1;
    }
    *entries = items;
    *count = got;
    return 0;
}

/* Spec 7.3 and 8 after a route change: exposure and credentials audit, then the share hooks. */
static int share_route_changed(sqlite3 *db,
                               const char *tenant_id,
                               long long route_id,
                               const char *before,
                               const char *after,
                               int credentials_changed,
                               const char *actor,
                               long long now_ms,
                               st_storage_share_ids *revoked)
{
    long long at = now_ms / 1000LL;
    int rc = 0;
    if (strcmp(before, after) != 0) {
        char detail[96];
        snprintf(detail, sizeof(detail), "{\"from\":\"%s\",\"to\":\"%s\"}", before, after);
        rc = share_audit(db, tenant_id, at, actor, "route.exposure-changed", route_id, NULL, detail);
    }
    if (rc == 0 && credentials_changed) {
        rc = share_audit(db, tenant_id, at, actor, "route.credentials-changed", route_id, NULL, "{}");
    }
    if (rc == 0 && strcmp(after, "protected") != 0) {
        st_storage_http_share *shares = NULL;
        size_t count = 0U;
        rc = share_active_of_route(db, route_id, now_ms, &shares, &count);
        if (rc == 0) {
            rc = share_revoke_each(db, shares, count, actor,
                                   strcmp(after, "disabled") == 0 ? "route-disabled" : "route-made-public",
                                   now_ms, revoked);
        }
        free(shares);
    }
    return rc;
}

typedef struct {
    int found;
    long long id;
    int enabled;
    int auth_enabled;
    char auth_username[121];
    char tenant_id[128];
} share_route_state;

static int share_load_route_state(sqlite3 *db, const char *sql, long long id, const char *client_name,
                                  const char *route, share_route_state *state)
{
    memset(state, 0, sizeof(*state));
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    if (id > 0) {
        sqlite3_bind_int64(stmt, 1, id);
    } else {
        sqlite3_bind_text(stmt, 1, client_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, route, -1, SQLITE_TRANSIENT);
    }
    int rc = sqlite3_step(stmt);
    int result = 0;
    if (rc == SQLITE_ROW) {
        state->found = 1;
        state->id = sqlite3_column_int64(stmt, 0);
        state->enabled = sqlite3_column_int(stmt, 1) != 0;
        state->auth_enabled = sqlite3_column_int(stmt, 2) != 0;
        if (copy_text_column(stmt, 3, state->auth_username, sizeof(state->auth_username)) != 0
            || copy_text_column(stmt, 4, state->tenant_id, sizeof(state->tenant_id)) != 0) {
            result = -1;
        }
    } else if (rc != SQLITE_DONE) {
        result = -1;
    }
    sqlite3_finalize(stmt);
    return result;
}

#define ST_SHARE_ROUTE_STATE_COLUMNS \
    "SELECT r.id, r.enabled, r.auth_enabled, r.auth_username, COALESCE(c.tenant_id, '') " \
    "FROM http_route_mapping r LEFT JOIN client_account c ON c.client_name = r.client_name "

int st_storage_create_http_route_audited(const char *path,
                                         long long client_id,
                                         const char *route,
                                         const char *target_base_url,
                                         int enabled,
                                         int detail_capture_enabled,
                                         int media_capture_enabled,
                                         int path_rewrite_enabled,
                                         int insecure_skip_verify,
                                         int auth_enabled,
                                         const char *auth_username,
                                         const char *auth_password_hash,
                                         int password_set,
                                         const char *actor,
                                         long long now_ms,
                                         st_storage_http_route *out_route,
                                         st_storage_share_ids *revoked)
{
    st_storage_client client;
    if (st_storage_get_client(path, client_id, &client) != 0) {
        return -1;
    }
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    share_route_state existing;
    share_route_state created;
    (void)password_set;
    (void)revoked;
    int rc = share_begin(db);
    if (rc == 0) {
        rc = share_load_route_state(db, ST_SHARE_ROUTE_STATE_COLUMNS "WHERE r.client_name = ? AND r.route = ?",
                                    0, client.client_name, route, &existing);
    }
    /* A second route of the same name is refused; it used to overwrite the first one. */
    if (rc == 0 && existing.found) {
        rc = ST_STORAGE_HTTP_ROUTE_EXISTS;
    }
    if (rc == 0) {
        rc = upsert_http_route_on_db(db, client.client_name, route, target_base_url, enabled,
                                     detail_capture_enabled, media_capture_enabled, path_rewrite_enabled,
                                     insecure_skip_verify, auth_enabled, auth_username, auth_password_hash);
    }
    if (rc == 0) {
        rc = share_load_route_state(db, ST_SHARE_ROUTE_STATE_COLUMNS "WHERE r.client_name = ? AND r.route = ?",
                                    0, client.client_name, route, &created);
        if (rc == 0 && !created.found) {
            rc = -1;
        }
    }
    if (rc == 0) {
        char detail[64];
        snprintf(detail, sizeof(detail), "{\"exposure\":\"%s\"}", share_exposure(enabled, auth_enabled));
        rc = share_audit(db, client.tenant_id, now_ms / 1000LL, actor, "route.created", created.id, NULL, detail);
    }
    rc = share_end(db, rc);
    sqlite3_close(db);
    if (rc != 0) {
        return rc == ST_STORAGE_HTTP_ROUTE_EXISTS ? rc : -1;
    }
    return out_route == NULL
        ? 0
        : st_storage_get_http_route_by_client_route(path, client.client_name, route, out_route);
}

int st_storage_update_http_route_audited(const char *path,
                                         long long id,
                                         const char *route,
                                         const char *target_base_url,
                                         int enabled,
                                         int detail_capture_enabled,
                                         int media_capture_enabled,
                                         int path_rewrite_enabled,
                                         int insecure_skip_verify,
                                         int auth_enabled,
                                         const char *auth_username,
                                         const char *auth_password_hash,
                                         int password_set,
                                         const char *actor,
                                         long long now_ms,
                                         st_storage_http_route *out_route,
                                         st_storage_share_ids *revoked)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    share_route_state before;
    int rc = share_begin(db);
    if (rc == 0) {
        rc = share_load_route_state(db, ST_SHARE_ROUTE_STATE_COLUMNS "WHERE r.id = ?", id, NULL, NULL, &before);
        if (rc == 0 && !before.found) {
            rc = -1;
        }
    }
    if (rc == 0) {
        /* Another route of the client already has the new name (its own name is no conflict). */
        sqlite3_stmt *stmt = NULL;
        rc = sqlite3_prepare_v2(db,
                                "SELECT 1 FROM http_route_mapping self JOIN http_route_mapping other "
                                "ON other.client_name = self.client_name AND other.route = ? AND other.id <> self.id "
                                "WHERE self.id = ?",
                                -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
        if (rc == 0) {
            sqlite3_bind_text(stmt, 1, route, -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(stmt, 2, id);
            int step = sqlite3_step(stmt);
            rc = step == SQLITE_ROW ? ST_STORAGE_HTTP_ROUTE_EXISTS : step == SQLITE_DONE ? 0 : -1;
        }
        sqlite3_finalize(stmt);
    }
    if (rc == 0) {
        rc = update_http_route_on_db(db, id, route, target_base_url, enabled, detail_capture_enabled,
                                     media_capture_enabled, path_rewrite_enabled, insecure_skip_verify,
                                     auth_enabled, auth_username, auth_password_hash);
    }
    if (rc == 0) {
        /* A new Basic username, or a new password, while the route asks for Basic. */
        const char *username = auth_username == NULL ? "" : auth_username;
        int credentials_changed = auth_enabled && (strcmp(username, before.auth_username) != 0 || password_set);
        rc = share_route_changed(db, before.tenant_id, id, share_exposure(before.enabled, before.auth_enabled),
                                 share_exposure(enabled, auth_enabled), credentials_changed, actor, now_ms,
                                 revoked);
    }
    rc = share_end(db, rc);
    sqlite3_close(db);
    if (rc != 0) {
        return rc == ST_STORAGE_HTTP_ROUTE_EXISTS ? rc : -1;
    }
    return out_route == NULL ? 0 : load_http_route_by_id(path, id, out_route);
}

int st_storage_delete_http_route_audited(const char *path,
                                         long long id,
                                         const char *actor,
                                         long long now_ms,
                                         st_storage_share_ids *revoked)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    share_route_state before;
    st_storage_http_share *shares = NULL;
    size_t count = 0U;
    int rc = share_begin(db);
    if (rc == 0) {
        rc = share_load_route_state(db, ST_SHARE_ROUTE_STATE_COLUMNS "WHERE r.id = ?", id, NULL, NULL, &before);
        if (rc == 0 && !before.found) {
            rc = -1;
        }
    }
    if (rc == 0) {
        rc = share_active_of_route(db, id, now_ms, &shares, &count);
    }
    if (rc == 0) {
        rc = delete_http_route_on_db(db, id);
    }
    if (rc == 0) {
        char detail[64];
        snprintf(detail, sizeof(detail), "{\"exposure\":\"%s\"}", share_exposure(before.enabled, before.auth_enabled));
        rc = share_audit(db, before.tenant_id, now_ms / 1000LL, actor, "route.deleted", id, NULL, detail);
    }
    if (rc == 0) {
        rc = share_revoke_each(db, shares, count, actor, "route-deleted", now_ms, revoked);
    }
    free(shares);
    rc = share_end(db, rc);
    sqlite3_close(db);
    return rc == 0 ? 0 : -1;
}

typedef struct {
    char tenant_id[128];
    char client_name[256];
    char owner_username[128];
    int enabled;
} share_client_state;

static int share_load_client_state(sqlite3 *db, long long id, share_client_state *state)
{
    memset(state, 0, sizeof(*state));
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT tenant_id, client_name, owner_username, enabled FROM client_account WHERE rowid = ?",
            -1, &stmt, NULL) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, id);
    int result = sqlite3_step(stmt) == SQLITE_ROW
        && copy_text_column(stmt, 0, state->tenant_id, sizeof(state->tenant_id)) == 0
        && copy_text_column(stmt, 1, state->client_name, sizeof(state->client_name)) == 0
        && copy_text_column(stmt, 2, state->owner_username, sizeof(state->owner_username)) == 0
        ? 0 : -1;
    if (result == 0) {
        state->enabled = sqlite3_column_int(stmt, 3) != 0;
    }
    sqlite3_finalize(stmt);
    return result;
}

int st_storage_update_client_audited(const char *path,
                                     long long id,
                                     const char *client_name,
                                     int enabled,
                                     int connection_rate_limit_per_minute,
                                     const char *actor,
                                     long long now_ms,
                                     st_storage_client *out_client,
                                     st_storage_share_ids *revoked)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    if (connection_rate_limit_per_minute <= 0) {
        connection_rate_limit_per_minute = 30;
    }
    share_client_state before;
    int rc = share_begin(db);
    if (rc == 0) {
        rc = share_load_client_state(db, id, &before);
    }
    if (rc == 0) {
        rc = update_client_on_db(db, id, before.client_name, before.tenant_id, client_name,
                                 before.owner_username, enabled, connection_rate_limit_per_minute);
    }
    if (rc == 0 && before.enabled && !enabled) {
        st_storage_http_share *shares = NULL;
        size_t count = 0U;
        rc = share_active_of_client(db, client_name, now_ms, &shares, &count);
        if (rc == 0) {
            rc = share_revoke_each(db, shares, count, actor, "client-disabled", now_ms, revoked);
        }
        free(shares);
    }
    rc = share_end(db, rc);
    sqlite3_close(db);
    if (rc != 0) {
        return -1;
    }
    return out_client == NULL ? 0 : st_storage_get_client(path, id, out_client);
}

int st_storage_patch_client_visible_audited(const char *path, long long id,
    const st_storage_management_actor *actor, const st_storage_share_builtin_admin *builtin,
    const st_storage_client_patch *patch, long long now_ms, st_storage_client *out_before,
    st_storage_client *out_client, st_storage_share_ids *revoked)
{
    if (out_before != NULL) memset(out_before, 0, sizeof(*out_before));
    if (out_client != NULL) memset(out_client, 0, sizeof(*out_client));
    if (id <= 0 || patch == NULL
        || (patch->client_name != NULL && (*patch->client_name == '\0' || strlen(patch->client_name) >= sizeof(((st_storage_client *)0)->client_name)))
        || (revoked != NULL && (revoked->ids != NULL || revoked->len != 0 || revoked->cap != 0))) return -1;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return -1;
    st_storage_management_user current_actor;
    st_storage_client before = {0}, staged = {0};
    st_storage_share_ids pending_revoked = {0};
    int rc = share_begin(db);
    if (rc == 0) rc = load_visible_client(db, id, actor, builtin, &current_actor, &before);
    const char *name = patch->client_name == NULL ? before.client_name : patch->client_name;
    int enabled = patch->enabled_provided ? patch->enabled != 0 : before.enabled;
    int rate = patch->rate_limit_provided
        ? (patch->connection_rate_limit_per_minute <= 0 ? 30 : patch->connection_rate_limit_per_minute)
        : before.connection_rate_limit_per_minute;
    if (rc == 0 && strcmp(name, before.client_name) != 0) {
        sqlite3_stmt *stmt = NULL;
        rc = sqlite3_prepare_v2(db, "SELECT 1 FROM client_account WHERE client_name = ? AND rowid <> ?", -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
        if (rc == 0) {
            sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(stmt, 2, id);
            int step = sqlite3_step(stmt);
            rc = step == SQLITE_ROW ? ST_STORAGE_CLIENT_NAME_EXISTS : step == SQLITE_DONE ? 0 : -1;
        }
        sqlite3_finalize(stmt);
    }
    if (rc == 0) rc = update_client_on_db(db, id, before.client_name, before.tenant_id, name,
                                         before.owner_username, enabled, rate);
    if (rc == 0 && before.enabled && !enabled) {
        st_storage_http_share *shares = NULL;
        size_t count = 0U;
        rc = share_active_of_client(db, name, now_ms, &shares, &count);
        if (rc == 0) rc = share_revoke_each(db, shares, count, current_actor.username, "client-disabled", now_ms, &pending_revoked);
        free(shares);
    }
    if (rc == 0 && (load_client(db, id, &staged) != 0 || staged.id != before.id
        || strcmp(staged.tenant_id, before.tenant_id) != 0 || strcmp(staged.owner_username, before.owner_username) != 0
        || strcmp(staged.created_at, before.created_at) != 0 || strcmp(staged.client_name, name) != 0
        || staged.enabled != enabled || staged.connection_rate_limit_per_minute != rate)) rc = -1;
    rc = share_end(db, rc);
    sqlite3_close(db);
    if (rc == 0) {
        if (out_before != NULL) *out_before = before;
        if (out_client != NULL) *out_client = staged;
        if (revoked != NULL) { *revoked = pending_revoked; memset(&pending_revoked, 0, sizeof(pending_revoked)); }
    }
    st_storage_share_ids_free(&pending_revoked);
    return rc;
}

int st_storage_delete_client_audited(const char *path,
                                     long long id,
                                     const char *actor,
                                     long long now_ms,
                                     st_storage_share_ids *revoked)
{
    return st_storage_delete_client_audited_with_peers(path, id, actor, now_ms, revoked, NULL, NULL);
}

static int delete_client_audited_with_peers(const char *path, long long id,
                                               const char *actor, long long now_ms,
                                               st_storage_share_ids *revoked,
                                               st_storage_peer_close **closed, size_t *closed_count,
                                               const st_storage_management_actor *management_actor,
                                               const st_storage_share_builtin_admin *builtin,
                                               st_storage_client *out_before)
{
    if (out_before != NULL) memset(out_before, 0, sizeof(*out_before));
    if ((closed == NULL) != (closed_count == NULL)) return -1;
    if (closed != NULL) { *closed = NULL; *closed_count = 0U; }
    st_storage_peer_close *pending_closed = NULL;
    size_t pending_count = 0U;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    share_client_state client;
    long long *route_ids = NULL;
    char (*exposures)[16] = NULL;
    size_t route_count = 0U;
    st_storage_http_share *shares = NULL;
    size_t share_count = 0U;
    st_storage_client before = {0};
    st_storage_management_user current_actor;
    int rc = share_begin(db);
    if (rc == 0 && management_actor != NULL) {
        rc = load_visible_client(db, id, management_actor, builtin, &current_actor, &before);
        if (rc == 0) actor = current_actor.username;
    }
    if (rc == 0) {
        rc = share_load_client_state(db, id, &client);
    }
    if (rc == 0) {
        /* Its routes go with it; each gets route.deleted, in ascending id, before the shares end. */
        sqlite3_stmt *stmt = NULL;
        rc = sqlite3_prepare_v2(db,
            "SELECT id, enabled, auth_enabled FROM http_route_mapping WHERE client_name = ? ORDER BY id",
            -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
        if (rc == 0) {
            sqlite3_bind_text(stmt, 1, client.client_name, -1, SQLITE_TRANSIENT);
            size_t capacity = 0U;
            int step;
            while ((step = sqlite3_step(stmt)) == SQLITE_ROW) {
                if (route_count == capacity) {
                    size_t next = capacity == 0U ? 8U : capacity * 2U;
                    long long *grown_ids = realloc(route_ids, next * sizeof(*grown_ids));
                    if (grown_ids == NULL) {
                        step = SQLITE_NOMEM;
                        break;
                    }
                    route_ids = grown_ids;
                    char (*grown_exposures)[16] = realloc(exposures, next * sizeof(*grown_exposures));
                    if (grown_exposures == NULL) {
                        step = SQLITE_NOMEM;
                        break;
                    }
                    exposures = grown_exposures;
                    capacity = next;
                }
                route_ids[route_count] = sqlite3_column_int64(stmt, 0);
                snprintf(exposures[route_count], sizeof(exposures[route_count]), "%s",
                         share_exposure(sqlite3_column_int(stmt, 1) != 0, sqlite3_column_int(stmt, 2) != 0));
                ++route_count;
            }
            rc = step == SQLITE_DONE ? 0 : -1;
        }
        sqlite3_finalize(stmt);
    }
    if (rc == 0) {
        rc = share_active_of_client(db, client.client_name, now_ms, &shares, &share_count);
    }
    if (rc == 0) {
        rc = delete_client_on_db(db, id, client.client_name, client.tenant_id,
                                  closed == NULL ? NULL : &pending_closed, &pending_count);
    }
    for (size_t i = 0U; rc == 0 && i < route_count; ++i) {
        char detail[64];
        snprintf(detail, sizeof(detail), "{\"exposure\":\"%s\"}", exposures[i]);
        rc = share_audit(db, client.tenant_id, now_ms / 1000LL, actor, "route.deleted", route_ids[i], NULL, detail);
    }
    if (rc == 0) {
        rc = share_revoke_each(db, shares, share_count, actor, "client-deleted", now_ms, revoked);
    }
    if (rc == 0 && management_actor != NULL) {
        sqlite3_stmt *stmt = NULL;
        rc = sqlite3_prepare_v2(db, "SELECT 1 FROM client_account WHERE rowid = ?", -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
        if (rc == 0) {
            sqlite3_bind_int64(stmt, 1, id);
            rc = sqlite3_step(stmt) == SQLITE_DONE ? 0 : -1;
        }
        sqlite3_finalize(stmt);
    }
    free(route_ids);
    free(exposures);
    free(shares);
    rc = share_end(db, rc);
    sqlite3_close(db);
    if (rc == 0 && closed != NULL) {
        *closed = pending_closed;
        *closed_count = pending_count;
    } else {
        free(pending_closed);
        if (rc != 0) st_storage_share_ids_free(revoked);
    }
    if (rc == 0 && out_before != NULL) *out_before = before;
    return rc;
}

int st_storage_delete_client_audited_with_peers(const char *path, long long id,
    const char *actor, long long now_ms, st_storage_share_ids *revoked,
    st_storage_peer_close **closed, size_t *closed_count)
{
    return delete_client_audited_with_peers(path, id, actor, now_ms, revoked, closed, closed_count, NULL, NULL, NULL) == 0 ? 0 : -1;
}

int st_storage_delete_client_visible_audited(const char *path, long long id,
    const st_storage_management_actor *actor, const st_storage_share_builtin_admin *builtin,
    long long now_ms, st_storage_client *out_before, st_storage_share_ids *revoked,
    st_storage_peer_close **closed, size_t *closed_count)
{
    if (out_before != NULL) memset(out_before, 0, sizeof(*out_before));
    if ((closed == NULL) != (closed_count == NULL)
        || (revoked != NULL && (revoked->ids != NULL || revoked->len != 0 || revoked->cap != 0))) return -1;
    if (closed != NULL) { *closed = NULL; *closed_count = 0U; }
    if (id <= 0) return -1;
    if (actor == NULL) return ST_STORAGE_MANAGEMENT_ACTOR_CHANGED;
    st_storage_client before = {0};
    st_storage_share_ids pending_revoked = {0};
    st_storage_peer_close *pending_closed = NULL;
    size_t pending_count = 0U;
    int rc = delete_client_audited_with_peers(path, id, NULL, now_ms, &pending_revoked, &pending_closed,
                                             &pending_count, actor, builtin, &before);
    if (rc == 0) {
        if (out_before != NULL) *out_before = before;
        if (revoked != NULL) { *revoked = pending_revoked; memset(&pending_revoked, 0, sizeof(pending_revoked)); }
        if (closed != NULL) { *closed = pending_closed; *closed_count = pending_count; pending_closed = NULL; }
    }
    st_storage_share_ids_free(&pending_revoked);
    free(pending_closed);
    return rc;
}

typedef struct {
    char username[128];
    char tenant_id[128];
    char role[32];
    int enabled;
} share_user_state;

/* The login name username of tenant_id: 0 found, 1 missing, -1 on error. */
static int share_load_user_state(sqlite3 *db, const char *tenant_id, const char *username, share_user_state *state)
{
    memset(state, 0, sizeof(*state));
    st_storage_management_user user;
    int found = management_user_lookup(db, 1, 0, tenant_id, username, &user);
    if (found == 0) {
        snprintf(state->username, sizeof(state->username), "%s", user.username);
        snprintf(state->tenant_id, sizeof(state->tenant_id), "%s", user.tenant_id);
        snprintf(state->role, sizeof(state->role), "%s", user.role);
        state->enabled = user.enabled;
    }
    return found;
}

/* The user's own active shares whose creator may no longer manage their route (spec 7.3). */
static int share_revoke_lost_creator(sqlite3 *db,
                                     const st_storage_share_builtin_admin *builtin,
                                     const char *tenant_id,
                                     const char *username,
                                     const char *actor,
                                     long long now_ms,
                                     st_storage_share_ids *revoked)
{
    st_storage_http_share *shares = NULL;
    size_t count = 0U;
    int rc = share_select_active(db,
                                 "SELECT " ST_SHARE_COLUMNS " FROM http_share WHERE tenant_id = ? "
                                 "AND lower(created_by) = lower(?) AND revoked_at IS NULL AND expires_at * 1000 > ? "
                                 "ORDER BY created_at, share_id",
                                 0, tenant_id, username, now_ms, &shares, &count);
    for (size_t i = 0U; rc == 0 && i < count; ++i) {
        share_target target;
        const char *reason = NULL;
        rc = share_load_target(db, shares[i].route_id, &target);
        if (rc == 0) {
            rc = share_lapse_reason(db, builtin, &shares[i], &target, &reason);
        }
        if (rc == 0 && reason != NULL && strcmp(reason, "creator-lost-access") == 0) {
            rc = share_revoke_each(db, &shares[i], 1U, actor, reason, now_ms, revoked);
        }
    }
    free(shares);
    return rc;
}

int st_storage_update_management_user_audited(const char *path,
                                              const st_storage_share_builtin_admin *builtin,
                                              const char *tenant_id,
                                              const char *username,
                                              const char *password_hash,
                                              const char *role,
                                              int enabled,
                                              const char *actor,
                                              long long now_ms,
                                              st_storage_management_user *out_user,
                                              st_storage_share_ids *revoked)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    share_user_state before;
    share_user_state after;
    int rc = share_begin(db);
    if (rc == 0) {
        rc = share_load_user_state(db, tenant_id, username, &before) == 0 ? 0 : -1;
    }
    if (rc == 0) {
        rc = update_management_user_on_db(db, tenant_id, username, password_hash, role, enabled);
    }
    if (rc == 0) {
        rc = share_load_user_state(db, tenant_id, username, &after) == 0 ? 0 : -1;
    }
    /* Disabling a user or changing its role may end the shares it created. */
    if (rc == 0 && (before.enabled != after.enabled || strcmp(before.role, after.role) != 0)) {
        rc = share_revoke_lost_creator(db, builtin, before.tenant_id, before.username, actor, now_ms, revoked);
    }
    rc = share_end(db, rc);
    sqlite3_close(db);
    if (rc != 0) {
        return -1;
    }
    return out_user == NULL ? 0 : st_storage_get_management_user_in_tenant(path, tenant_id, username, out_user);
}

int st_storage_delete_management_user_audited(const char *path,
                                              const st_storage_share_builtin_admin *builtin,
                                              const char *tenant_id,
                                              const char *username,
                                              const char *actor,
                                              long long now_ms,
                                              st_storage_share_ids *revoked,
                                              st_storage_account_owned *owned)
{
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) {
        return -1;
    }
    share_user_state before;
    int rc = share_begin(db);
    if (rc == 0) {
        rc = share_load_user_state(db, tenant_id, username, &before) == 0 ? 0 : -1;
    }
    int refused = 0;
    if (rc == 0) {
        rc = delete_management_user_on_db(db, tenant_id, username, actor, owned);
        refused = rc == ST_STORAGE_ACCOUNT_STILL_OWNS;
    }
    if (rc == 0) {
        rc = share_revoke_lost_creator(db, builtin, before.tenant_id, before.username, actor, now_ms, revoked);
    }
    rc = share_end(db, rc);
    sqlite3_close(db);
    if (refused) {
        return ST_STORAGE_ACCOUNT_STILL_OWNS;
    }
    return rc == 0 ? 0 : -1;
}

void st_storage_owner_transfer_result_free(st_storage_owner_transfer_result *result)
{
    if (result == NULL) return;
    free(result->json); free(result->client_ids); free(result->closed);
    memset(result, 0, sizeof(*result));
}

void st_storage_owner_transfer_event_free(st_storage_owner_transfer_event *event)
{
    if (event == NULL) return;
    free(event->closed); memset(event, 0, sizeof(*event));
}

int st_storage_owner_transfer_last_id(const char *path, long long *id)
{
    if (id == NULL) return -1;
    *id = 0; sqlite3 *db = NULL; sqlite3_stmt *stmt = NULL;
    if (open_db(path, &db) != 0) return -1;
    int rc = sqlite3_prepare_v2(db, "SELECT COALESCE(MAX(id),0) FROM client_owner_transfer_audit", -1, &stmt, NULL) == SQLITE_OK
        && sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_type(stmt, 0) == SQLITE_INTEGER ? 0 : -1;
    long long staged = rc == 0 ? sqlite3_column_int64(stmt, 0) : -1;
    sqlite3_finalize(stmt); sqlite3_close(db);
    if (rc == 0 && staged >= 0) *id = staged;
    else rc = -1;
    return rc;
}

static int owner_transfer_event_text(const char *json, const char *field, char *out, size_t capacity)
{
    char *raw = st_json_get_top_level_raw(json, field); size_t length = 0;
    char *decoded = raw == NULL ? NULL : st_json_decode_string(raw, &length);
    int rc = decoded != NULL && length < capacity && memchr(decoded, '\0', length) == NULL ? 0 : -1;
    if (rc == 0) memcpy(out, decoded, length + 1U);
    free(raw); free(decoded); return rc;
}

int st_storage_owner_transfer_next(const char *path, long long after, st_storage_owner_transfer_event *event)
{
    if (event == NULL || event->closed != NULL || event->closed_count != 0) return -1;
    memset(event, 0, sizeof(*event));
    if (after < 0) return -1;
    sqlite3 *db = NULL; sqlite3_stmt *stmt = NULL;
    if (open_db(path, &db) != 0) return -1;
    st_storage_owner_transfer_event staged = {0}; char **rows = NULL; size_t count = 0;
    int rc = sqlite3_prepare_v2(db, "SELECT id,tenant_id,payload_json FROM client_owner_transfer_audit WHERE id>? ORDER BY id LIMIT 1", -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
    if (rc != 0) goto done;
    sqlite3_bind_int64(stmt, 1, after);
    int step = sqlite3_step(stmt);
    if (step == SQLITE_DONE) goto done;
    rc = -1;
    if (step != SQLITE_ROW || sqlite3_column_type(stmt, 0) != SQLITE_INTEGER) goto done;
    staged.id = sqlite3_column_int64(stmt, 0);
    if (staged.id <= after || copy_text_column(stmt, 1, staged.tenant_id, sizeof(staged.tenant_id)) != 0
        || staged.tenant_id[0] == '\0') goto done;
    const char *payload = (const char *)sqlite3_column_text(stmt, 2);
    int payload_length = sqlite3_column_bytes(stmt, 2); char tenant[64];
    if (payload == NULL || payload_length <= 0 || memchr(payload, '\0', (size_t)payload_length) != NULL
        || !st_json_is_valid_object(payload)
        || owner_transfer_event_text(payload, "tenantId", tenant, sizeof(tenant)) != 0
        || strcmp(tenant, staged.tenant_id) != 0
        || st_json_get_raw_array(payload, "closedPeerSessions", &rows, &count) != 0
        || count > SIZE_MAX / sizeof(*staged.closed)) goto done;
    if (count != 0 && (staged.closed = calloc(count, sizeof(*staged.closed))) == NULL) goto done;
    staged.closed_count = count;
    for (size_t i = 0; i < count; ++i) {
        st_storage_peer_close *closed = &staged.closed[i];
        if (!st_json_is_valid_object(rows[i]) || st_json_get_i64(rows[i], "id", &closed->id) != 0
            || st_json_get_i64(rows[i], "sourceClientId", &closed->source_client_id) != 0
            || st_json_get_i64(rows[i], "targetClientId", &closed->target_client_id) != 0
            || closed->id <= 0 || (i != 0 && closed->id <= staged.closed[i-1].id)
            || closed->source_client_id <= 0 || closed->target_client_id <= 0
            || closed->source_client_id == closed->target_client_id
            || owner_transfer_event_text(rows[i], "sourceClientName", closed->source_client_name, sizeof(closed->source_client_name)) != 0
            || owner_transfer_event_text(rows[i], "targetClientName", closed->target_client_name, sizeof(closed->target_client_name)) != 0) goto done;
        strcpy(closed->tenant_id, staged.tenant_id);
    }
    *event = staged; memset(&staged, 0, sizeof(staged)); rc = 1;
done:
    st_json_free_string_array(rows, count); st_storage_owner_transfer_event_free(&staged);
    sqlite3_finalize(stmt); sqlite3_close(db); return rc;
}

static int owner_transfer_scalar(sqlite3 *db, const char *sql, long long *value)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK
        && sqlite3_step(stmt) == SQLITE_ROW ? 0 : -1;
    if (rc == 0) *value = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt); return rc;
}

static int owner_transfer_target(sqlite3 *db, const char *tenant, const char *name,
    const st_storage_share_builtin_admin *builtin, st_storage_management_user *target)
{
    if (builtin != NULL && builtin->accepted && builtin->username != NULL && builtin->tenant_id != NULL
        && strcmp(tenant, builtin->tenant_id) == 0 && sqlite3_stricmp(name, builtin->username) == 0) {
        st_storage_management_actor descriptor = {name, tenant, ""};
        return load_management_actor(db, &descriptor, builtin, target) == 0 ? 0 : 1;
    }
    int found = management_user_lookup(db, 1, 0, tenant, name, target);
    return found < 0 ? -1 : found != 0 || !target->enabled ? 1 : 0;
}

static int owner_transfer_compare_id(const void *a, const void *b)
{
    long long x = *(const long long *)a, y = *(const long long *)b;
    return (x > y) - (x < y);
}

static int owner_transfer_capture(sqlite3 *db, const st_owner_snapshot *before)
{
    if (exec_sql(db, "CREATE TEMP TABLE st_owner_ids(id INTEGER PRIMARY KEY);"
                     "CREATE TEMP TABLE st_owner_credentials(id INTEGER PRIMARY KEY);"
                     "CREATE TEMP TABLE st_owner_peer_ids(id INTEGER PRIMARY KEY);"
                     "CREATE TEMP TABLE st_owner_closed(id INTEGER PRIMARY KEY);") != 0) return -1;
    const st_owner_rows *rows[] = {&before->clients, &before->credentials, &before->peers};
    const char *sql[] = {"INSERT INTO st_owner_ids VALUES(?)", "INSERT INTO st_owner_credentials VALUES(?)",
                         "INSERT INTO st_owner_peer_ids VALUES(?)"};
    for (size_t n = 0; n < 3; ++n) {
        sqlite3_stmt *stmt = NULL;
        int rc = sqlite3_prepare_v2(db, sql[n], -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
        for (size_t i = 0; rc == 0 && i < rows[n]->len; ++i) {
            sqlite3_bind_int64(stmt, 1, rows[n]->items[i].id);
            if (sqlite3_step(stmt) != SQLITE_DONE) rc = -1;
            sqlite3_reset(stmt); sqlite3_clear_bindings(stmt);
        }
        sqlite3_finalize(stmt); if (rc != 0) return -1;
    }
    return exec_sql(db,
        "CREATE TEMP TABLE st_owner_before_clients AS SELECT * FROM client_account WHERE rowid IN (SELECT id FROM st_owner_ids);"
        "CREATE TEMP TABLE st_owner_before_credentials AS SELECT * FROM specus_client_credential WHERE id IN (SELECT id FROM st_owner_credentials);"
        "CREATE TEMP TABLE st_owner_before_peers AS SELECT * FROM peer_mesh_device WHERE client_id IN (SELECT id FROM st_owner_ids);"
        "CREATE TEMP TABLE st_owner_foreign_peers AS SELECT * FROM st_owner_before_peers WHERE id NOT IN (SELECT id FROM st_owner_peer_ids);"
        "CREATE TEMP TABLE st_owner_before_identities AS SELECT * FROM specus_client_identity WHERE client_id IN (SELECT id FROM st_owner_ids) OR credential_id IN (SELECT id FROM st_owner_credentials);"
        "CREATE TEMP TABLE st_owner_before_access AS SELECT * FROM specus_client_session WHERE client_id IN (SELECT id FROM st_owner_ids) OR credential_id IN (SELECT id FROM st_owner_credentials);"
        "CREATE TEMP TABLE st_owner_before_sessions AS SELECT * FROM peer_mesh_session WHERE source_client_id IN (SELECT id FROM st_owner_ids) OR target_client_id IN (SELECT id FROM st_owner_ids);"
        "CREATE TEMP TABLE st_owner_kept_sessions AS SELECT * FROM st_owner_before_sessions;");
}

static int owner_transfer_update_rows(sqlite3 *db, const st_owner_rows *rows, const char *sql,
    const char *tenant, const char *target)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
    for (size_t i = 0; rc == 0 && i < rows->len; ++i) {
        const st_owner_row *row = &rows->items[i];
        if (row->owner_username != NULL && strcmp(row->owner_username, target) == 0) continue;
        sqlite3_bind_text(stmt, 1, target, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 2, row->id);
        sqlite3_bind_text(stmt, 3, tenant, -1, SQLITE_TRANSIENT);
        if (row->owner_username == NULL) sqlite3_bind_null(stmt, 4);
        else sqlite3_bind_text(stmt, 4, row->owner_username, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) != SQLITE_DONE || sqlite3_changes(db) != 1) rc = -1;
        sqlite3_reset(stmt); sqlite3_clear_bindings(stmt);
    }
    sqlite3_finalize(stmt); return rc;
}

static int owner_transfer_close_lost(sqlite3 *db, const char *tenant, st_storage_owner_transfer_result *result)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT id,tenant_id,source_client_id,source_client_name,target_client_id,target_client_name "
        "FROM peer_mesh_session WHERE tenant_id=? AND status<>'CLOSED' AND "
        "(source_client_id IN (SELECT id FROM st_owner_ids) OR target_client_id IN (SELECT id FROM st_owner_ids)) ORDER BY id",
        -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
    if (rc != 0) return -1;
    sqlite3_bind_text(stmt, 1, tenant, -1, SQLITE_TRANSIENT);
    size_t capacity = 0; int step;
    while ((step = sqlite3_step(stmt)) == SQLITE_ROW) {
        st_storage_client source = {0}, target = {0}; int allowed = 0;
        /* Missing/corrupt endpoints cannot keep an effective grant. */
        if (load_client(db, sqlite3_column_int64(stmt, 2), &source) == 0
            && load_client(db, sqlite3_column_int64(stmt, 4), &target) == 0
            && strcmp(source.tenant_id, tenant) == 0 && strcmp(target.tenant_id, tenant) == 0) {
            if (can_peer_on_db(db, &source, &target, &allowed) != 0) { rc = -1; break; }
        }
        if (allowed) continue;
        if (storage_reserve((void **)&result->closed, result->closed_count, &capacity, sizeof(*result->closed)) != 0) { rc = -1; break; }
        st_storage_peer_close *closed = &result->closed[result->closed_count]; memset(closed, 0, sizeof(*closed));
        closed->id = sqlite3_column_int64(stmt, 0);
        closed->source_client_id = sqlite3_column_int64(stmt, 2); closed->target_client_id = sqlite3_column_int64(stmt, 4);
        if (copy_text_column(stmt, 1, closed->tenant_id, sizeof(closed->tenant_id)) != 0
            || copy_text_column(stmt, 3, closed->source_client_name, sizeof(closed->source_client_name)) != 0
            || copy_text_column(stmt, 5, closed->target_client_name, sizeof(closed->target_client_name)) != 0) { rc = -1; break; }
        ++result->closed_count;
    }
    if (step != SQLITE_DONE) rc = -1;
    sqlite3_finalize(stmt);
    for (size_t i = 0; rc == 0 && i < result->closed_count; ++i) {
        if (close_peer_session(db, result->closed[i].id) != 0) { rc = -1; break; }
        sqlite3_stmt *insert = NULL;
        rc = sqlite3_prepare_v2(db, "INSERT INTO st_owner_closed VALUES(?)", -1, &insert, NULL) == SQLITE_OK ? 0 : -1;
        if (rc == 0) { sqlite3_bind_int64(insert, 1, result->closed[i].id); rc = sqlite3_step(insert) == SQLITE_DONE ? 0 : -1; }
        sqlite3_finalize(insert);
    }
    if (rc == 0) rc = exec_sql(db, "DELETE FROM st_owner_kept_sessions WHERE id IN (SELECT id FROM st_owner_closed)");
    return rc;
}

static int owner_transfer_validate_preserved(sqlite3 *db)
{
    static const char *const ownership[] = {"owner_username", "updated_at"};
    static const char *const session_state[] = {"status", "closed_at", "updated_at"};
    const char *client_scope = "rowid IN (SELECT id FROM st_owner_ids)";
    const char *credential_scope = "id IN (SELECT id FROM st_owner_credentials)";
    const char *peer_scope = "client_id IN (SELECT id FROM st_owner_ids)";
    const char *identity_scope = "client_id IN (SELECT id FROM st_owner_ids) OR credential_id IN (SELECT id FROM st_owner_credentials)";
    const char *session_scope = "source_client_id IN (SELECT id FROM st_owner_ids) OR target_client_id IN (SELECT id FROM st_owner_ids)";
    if (st_owner_transfer_rows_preserved(db, "client_account", "st_owner_before_clients", client_scope, ownership, 2) != 0
        || st_owner_transfer_rows_preserved(db, "specus_client_credential", "st_owner_before_credentials", credential_scope, ownership, 2) != 0
        || st_owner_transfer_rows_preserved(db, "peer_mesh_device", "st_owner_before_peers", peer_scope, ownership, 2) != 0
        || st_owner_transfer_rows_preserved(db, "peer_mesh_device", "st_owner_foreign_peers",
            "client_id IN (SELECT id FROM st_owner_ids) AND id NOT IN (SELECT id FROM st_owner_peer_ids)", NULL, 0) != 0
        || st_owner_transfer_rows_preserved(db, "specus_client_identity", "st_owner_before_identities", identity_scope, NULL, 0) != 0
        || st_owner_transfer_rows_preserved(db, "specus_client_session", "st_owner_before_access", identity_scope, NULL, 0) != 0
        || st_owner_transfer_rows_preserved(db, "peer_mesh_session", "st_owner_before_sessions", session_scope, session_state, 3) != 0
        || st_owner_transfer_rows_preserved(db, "peer_mesh_session", "st_owner_kept_sessions",
            "id IN (SELECT id FROM st_owner_kept_sessions)", NULL, 0) != 0) return -1;
    long long invalid = 0;
    if (owner_transfer_scalar(db, "SELECT COUNT(*) FROM peer_mesh_session WHERE id IN (SELECT id FROM st_owner_closed) "
        "AND (status<>'CLOSED' OR COALESCE(closed_at,'')='')", &invalid) != 0 || invalid != 0) return -1;
    return 0;
}

int st_storage_transfer_owner(const char *path, const st_storage_management_actor *actor,
    const st_storage_share_builtin_admin *builtin, int group, long long id,
    const char *request, long long now_ms, st_storage_owner_transfer_result *out, const char **code)
{
    const char *local_code = NULL;
    if (code == NULL) code = &local_code;
    *code = "INTERNAL_SERVER_ERROR";
    if (out != NULL) {
        if (out->json != NULL || out->client_ids != NULL || out->closed != NULL
            || out->client_count != 0 || out->closed_count != 0) return 500;
        memset(out, 0, sizeof(*out));
    }
    if (path == NULL || *path == '\0') return 500;
    sqlite3 *db = NULL;
    if (open_db(path, &db) != 0) return 500;
    st_owner_snapshot before = {0}, after = {0};
    st_storage_management_user current_actor = {0}, target = {0}, checked = {0};
    st_storage_owner_transfer_result staged = {0};
    char *preview = NULL, *requested_target = NULL, *audit = NULL, *after_json = NULL;
    int status = 500, transaction = 0;
    if (exec_sql(db, "BEGIN IMMEDIATE") != 0) goto done;
    transaction = 1;
    int actor_status = load_management_actor(db, actor, builtin, &current_actor);
    if (actor_status != 0 || !management_actor_is_admin(current_actor.role)) {
        if (actor_status >= 0) { status = 403; *code = "FORBIDDEN"; } goto done;
    }
    if ((group != 0 && group != 1) || id <= 0 || id > 9007199254740991LL
        || request == NULL || !st_json_is_valid_object(request)) { status = 400; *code = "INVALID_TRANSFER_REQUEST"; goto done; }
    if (st_owner_snapshot_load_on_db(db, current_actor.tenant_id, group, id, &before) != 0) goto done;
    status = st_owner_transfer_prepare(current_actor.tenant_id, 1, group, id, &before, request, &preview, &requested_target, code);
    if (status != 200) goto done;
    status = 500; *code = "INTERNAL_SERVER_ERROR";
    int found = owner_transfer_target(db, current_actor.tenant_id, requested_target, builtin, &target);
    if (found != 0) { if (found > 0) { status = 400; *code = "INVALID_TARGET_OWNER"; } goto done; }
    if (before.credentials.len > 1 || before.clients.len > SIZE_MAX / sizeof(*staged.client_ids)) goto done;
    long long credential_id = before.credentials.len == 0 ? 0 : before.credentials.items[0].id;
    staged.client_count = before.clients.len;
    if (staged.client_count != 0) {
        staged.client_ids = malloc(staged.client_count * sizeof(*staged.client_ids));
        if (staged.client_ids == NULL) goto done;
        for (size_t i = 0; i < staged.client_count; ++i) staged.client_ids[i] = before.clients.items[i].id;
        qsort(staged.client_ids, staged.client_count, sizeof(*staged.client_ids), owner_transfer_compare_id);
    }
    strcpy(staged.tenant_id, current_actor.tenant_id); strcpy(staged.target_username, target.username);
    const st_owner_rows *lists[] = {&before.clients, &before.credentials, &before.peers};
    for (size_t n = 0; n < 3; ++n) for (size_t i = 0; i < lists[n]->len; ++i)
        if (lists[n]->items[i].owner_username == NULL || strcmp(lists[n]->items[i].owner_username, target.username) != 0) staged.changed = 1;
    long long audit_before = 0;
    if (staged.changed) {
        if (owner_transfer_scalar(db, "SELECT COUNT(*) FROM client_owner_transfer_audit", &audit_before) != 0
            || owner_transfer_capture(db, &before) != 0
            || owner_transfer_update_rows(db, &before.clients,
                "UPDATE client_account SET owner_username=?1,updated_at=CURRENT_TIMESTAMP WHERE rowid=?2 AND tenant_id=?3 AND owner_username IS ?4", current_actor.tenant_id, target.username) != 0
            || owner_transfer_update_rows(db, &before.credentials,
                "UPDATE specus_client_credential SET owner_username=?1,updated_at=CURRENT_TIMESTAMP WHERE id=?2 AND tenant_id=?3 AND owner_username IS ?4", current_actor.tenant_id, target.username) != 0
            || owner_transfer_update_rows(db, &before.peers,
                "UPDATE peer_mesh_device SET owner_username=?1,updated_at=CURRENT_TIMESTAMP WHERE id=?2 AND tenant_id=?3 AND owner_username IS ?4", current_actor.tenant_id, target.username) != 0
            || owner_transfer_close_lost(db, current_actor.tenant_id, &staged) != 0) goto done;
    }
    if (st_owner_transfer_encode_result(current_actor.tenant_id, current_actor.username, group, id, target.username,
        credential_id, &before, preview, staged.client_ids, staged.client_count, staged.changed,
        staged.closed, staged.closed_count, &staged.json, &audit) != 0) goto done;
    if (staged.changed) {
        sqlite3_stmt *stmt = NULL;
        int rc = sqlite3_prepare_v2(db, "INSERT INTO client_owner_transfer_audit(tenant_id,actor_username,scope,resource_id,credential_id,target_username,payload_json,occurred_at_ms) VALUES(?,?,?,?,?,?,?,?)", -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
        if (rc == 0) {
            sqlite3_bind_text(stmt, 1, current_actor.tenant_id, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, current_actor.username, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 3, group ? "credential-group" : "single", -1, SQLITE_STATIC);
            sqlite3_bind_int64(stmt, 4, id);
            if (credential_id == 0) sqlite3_bind_null(stmt, 5); else sqlite3_bind_int64(stmt, 5, credential_id);
            sqlite3_bind_text(stmt, 6, target.username, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 7, audit, -1, SQLITE_TRANSIENT); sqlite3_bind_int64(stmt, 8, now_ms);
            rc = sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
        }
        sqlite3_finalize(stmt); if (rc != 0) goto done;
        staged.audit_id = sqlite3_last_insert_rowid(db);
        long long audit_after = 0;
        if (staged.audit_id <= 0 || owner_transfer_scalar(db, "SELECT COUNT(*) FROM client_owner_transfer_audit", &audit_after) != 0
            || audit_after != audit_before + 1 || owner_transfer_validate_preserved(db) != 0) goto done;
        rc = sqlite3_prepare_v2(db, "SELECT 1 FROM client_owner_transfer_audit WHERE id=? AND tenant_id=? AND actor_username=? AND scope=? AND resource_id=? AND credential_id IS ? AND target_username=? AND payload_json=? AND occurred_at_ms=?", -1, &stmt, NULL) == SQLITE_OK ? 0 : -1;
        if (rc == 0) {
            sqlite3_bind_int64(stmt, 1, staged.audit_id); sqlite3_bind_text(stmt, 2, current_actor.tenant_id, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 3, current_actor.username, -1, SQLITE_TRANSIENT); sqlite3_bind_text(stmt, 4, group ? "credential-group" : "single", -1, SQLITE_STATIC);
            sqlite3_bind_int64(stmt, 5, id); if (credential_id == 0) sqlite3_bind_null(stmt, 6); else sqlite3_bind_int64(stmt, 6, credential_id);
            sqlite3_bind_text(stmt, 7, target.username, -1, SQLITE_TRANSIENT); sqlite3_bind_text(stmt, 8, audit, -1, SQLITE_TRANSIENT); sqlite3_bind_int64(stmt, 9, now_ms);
            rc = sqlite3_step(stmt) == SQLITE_ROW ? 0 : -1;
        }
        sqlite3_finalize(stmt); if (rc != 0) goto done;
    }
    /* Re-read after all DML, including audit triggers. Current target/account identity,
     * complete group and final owners must still be valid before any output is published. */
    if (load_management_actor(db, actor, builtin, &checked) != 0 || !management_actor_is_admin(checked.role)) goto done;
    st_storage_management_actor target_descriptor = {target.username, target.tenant_id, target.account_key};
    if (load_management_actor(db, &target_descriptor, builtin, &checked) != 0) goto done;
    if (st_owner_snapshot_load_on_db(db, current_actor.tenant_id, group, id, &after) != 0) goto done;
    char after_revision[65]; const char *after_code = NULL;
    if (st_owner_transfer_preview(current_actor.tenant_id, 1, group, id, &after, &after_json, after_revision, &after_code) != 200
        || after_revision[0] == '\0' || after.clients.len != before.clients.len
        || after.credentials.len != before.credentials.len || after.peers.len != before.peers.len) goto done;
    const st_owner_rows *final[] = {&after.clients, &after.credentials, &after.peers};
    for (size_t n = 0; n < 3; ++n) for (size_t i = 0; i < final[n]->len; ++i)
        if (final[n]->items[i].owner_username == NULL || strcmp(final[n]->items[i].owner_username, target.username) != 0) goto done;
    if (exec_sql(db, "COMMIT") != 0) goto done;
    transaction = 0; status = 200; *code = NULL;
    if (out != NULL) { *out = staged; memset(&staged, 0, sizeof(staged)); }
done:
    if (transaction) (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    sqlite3_close(db); st_owner_snapshot_free(&before); st_owner_snapshot_free(&after);
    free(preview); free(requested_target); free(audit); free(after_json);
    st_storage_owner_transfer_result_free(&staged);
    return status;
}
