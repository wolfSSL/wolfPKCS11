/* custom_store_test.c
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfPKCS11.
 *
 * wolfPKCS11 is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfPKCS11 is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 *
 * The library sources are built into this test with WOLFPKCS11_CUSTOM_STORE,
 * and the test implements the store in memory. It is built twice:
 *  - custom_store_test, with WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT, checks that
 *    a record whose commit fails, with any code, or whose write fails, fails
 *    the create, that a failed write closes the record with commit set to 0,
 *    that a failed commit fails a destroy, and that the next store writes the
 *    records of every object again,
 *  - custom_store_legacy_test, without it, checks that a store implementing
 *    only wolfPKCS11_Store_Close() still builds and keeps token objects.
 * Both check that a record that fails to open for writing fails the create
 * with CKR_FUNCTION_FAILED, whatever code the store returns, that a failed
 * remove fails the destroy, that any failed read or open for reading fails
 * loading the token, and that a record that fails to open, for writing or
 * reading, is not closed.
 */

#ifdef HAVE_CONFIG_H
    #include <wolfpkcs11/config.h>
#endif

#ifndef WOLFSSL_USER_SETTINGS
    #include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>

#ifndef WOLFPKCS11_USER_SETTINGS
    #include <wolfpkcs11/options.h>
#endif
#include <wolfpkcs11/pkcs11.h>
#include <wolfpkcs11/store.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The library turns storage off without AES (wolfpkcs11/internal.h). */
#if !defined(WOLFPKCS11_NO_STORE) && !defined(WOLFPKCS11_TPM_STORE) && \
    !defined(NO_AES)
#define RUN_TEST
#endif

/* Store status codes, as in wolfpkcs11/internal.h. */
#define NOT_AVAILABLE_E     -4
/* Failure code of the store. The same value as PIN_INVALID_E, so a failed
 * create only reports CKR_FUNCTION_FAILED when the code is not passed on. */
#define STORE_FAIL_E        -1

/* ---- Store kept in memory ---- */

#define STORE_RECORDS       64

typedef struct StoreRecord {
    int used;
    int type;
    CK_ULONG id1;
    CK_ULONG id2;
    unsigned char* data;
    int len;
    int commits;                /* Times the record was committed */
} StoreRecord;

typedef struct StoreHandle {
    int read;
    int type;
    CK_ULONG id1;
    CK_ULONG id2;
    unsigned char* data;        /* Record read, or data written */
    int len;
    int pos;                    /* Read position */
} StoreHandle;

static StoreRecord records[STORE_RECORDS];
static int commitCnt;           /* Commits tried */
static int openCnt;             /* Opens for writing tried */
static int writeCnt;            /* Writes tried */
static int readOpenCnt;         /* Opens for reading tried */
static int readCnt;             /* Reads tried */
static int removeCnt;           /* Removes tried */
static int discardCnt;          /* Written records closed without commit */
static int nullCloseCnt;        /* Closes of a store that was not opened */
static int injectCnt;           /* Failures injected */
static int failCommitAt = -1;   /* Commit to fail, counted by commitCnt */
static int failOpenAt = -1;     /* Open to fail, counted by openCnt */
static int failWriteAt = -1;    /* Write to fail, counted by writeCnt */
static int failReadOpenAt = -1; /* Open to fail, counted by readOpenCnt */
static int failReadAt = -1;     /* Read to fail, counted by readCnt */
static int failRemoveAt = -1;   /* Remove to fail, counted by removeCnt */
static int failRemoveHssId = -1;   /* HSS key record id whose remove fails */
static int failReadOpenHssId = -1; /* HSS key record id whose open fails */
static int failKeepHssId = -1;  /* HSS key record id that can't be changed */
static int hssRemoveCnt;        /* Removes of HSS key records tried */
static int rejectReserved;       /* Remove fails for reserved types */
static int failCommitCode = STORE_FAIL_E;   /* Code of a failed commit */
static int failOpenCode = STORE_FAIL_E;     /* Code of a failed write open */

static StoreRecord* store_find(int type, CK_ULONG id1, CK_ULONG id2)
{
    int i;

    for (i = 0; i < STORE_RECORDS; i++) {
        if (records[i].used && records[i].type == type &&
                records[i].id1 == id1 && records[i].id2 == id2) {
            return &records[i];
        }
    }
    return NULL;
}

static int store_commit(StoreHandle* handle)
{
    StoreRecord* rec = store_find(handle->type, handle->id1, handle->id2);
    int i;

    for (i = 0; rec == NULL && i < STORE_RECORDS; i++) {
        if (!records[i].used) {
            rec = &records[i];
            XMEMSET(rec, 0, sizeof(*rec));
            rec->used = 1;
            rec->type = handle->type;
            rec->id1 = handle->id1;
            rec->id2 = handle->id2;
        }
    }
    if (rec == NULL)
        return STORE_FAIL_E;

    free(rec->data);
    rec->data = handle->data;
    rec->len = handle->len;
    rec->commits++;
    handle->data = NULL;
    return 0;
}

static int store_close(void* store, int commit)
{
    StoreHandle* handle = (StoreHandle*)store;
    int ret = 0;

    if (handle == NULL) {
        nullCloseCnt++;
        return 0;
    }
    if (!handle->read) {
        if (!commit) {
            discardCnt++;
        }
        else if (commitCnt++ == failCommitAt ||
                (handle->type == WOLFPKCS11_STORE_HSSKEY_PRIV &&
                 (int)handle->id2 == failKeepHssId)) {
            /* As a failed flash commit: the record keeps its old data. */
            injectCnt++;
            ret = failCommitCode;
        }
        else {
            ret = store_commit(handle);
        }
        free(handle->data);
    }
    free(handle);
    return ret;
}

int wolfPKCS11_Store_Open(int type, CK_ULONG id1, CK_ULONG id2, int read,
    void** store)
{
    StoreRecord* rec = store_find(type, id1, id2);
    StoreHandle* handle;

    *store = NULL;
    if (read && (readOpenCnt++ == failReadOpenAt ||
            (type == WOLFPKCS11_STORE_HSSKEY_PRIV &&
             (int)id2 == failReadOpenHssId))) {
        injectCnt++;
        return STORE_FAIL_E;
    }
    if (read && rec == NULL)
        return NOT_AVAILABLE_E;
    if (!read && openCnt++ == failOpenAt) {
        injectCnt++;
        return failOpenCode;
    }
    handle = (StoreHandle*)calloc(1, sizeof(*handle));
    if (handle == NULL)
        return STORE_FAIL_E;
    handle->read = read;
    handle->type = type;
    handle->id1 = id1;
    handle->id2 = id2;
    if (read) {
        /* Reads use the record's data, which no write changes while open. */
        handle->data = rec->data;
        handle->len = rec->len;
    }
    *store = handle;
    return 0;
}

int wolfPKCS11_Store_Remove(int type, CK_ULONG id1, CK_ULONG id2)
{
    StoreRecord* rec = store_find(type, id1, id2);

    if (type == WOLFPKCS11_STORE_HSSKEY_PRIV)
        hssRemoveCnt++;
    if (removeCnt++ == failRemoveAt ||
            (type == WOLFPKCS11_STORE_HSSKEY_PRIV &&
             ((int)id2 == failRemoveHssId || (int)id2 == failKeepHssId))) {
        injectCnt++;
        return STORE_FAIL_E;
    }
#ifndef WOLFPKCS11_LMS_PRIVATE
    if (rejectReserved && type == WOLFPKCS11_STORE_HSSKEY_PRIV)
        return STORE_FAIL_E;
#endif
#ifndef WOLFPKCS11_XMSS_PRIVATE
    if (rejectReserved && type == WOLFPKCS11_STORE_XMSSKEY_PRIV)
        return STORE_FAIL_E;
#endif
    if (rec == NULL)
        return NOT_AVAILABLE_E;
    free(rec->data);
    XMEMSET(rec, 0, sizeof(*rec));
    return 0;
}

void wolfPKCS11_Store_Close(void* store)
{
    (void)store_close(store, 1);
}

#ifdef WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT
int wolfPKCS11_Store_CloseCommit(void* store, int commit)
{
    return store_close(store, commit);
}
#endif

int wolfPKCS11_Store_Read(void* store, unsigned char* buffer, int len)
{
    StoreHandle* handle = (StoreHandle*)store;

    if (handle == NULL || !handle->read || len < 0)
        return STORE_FAIL_E;
    if (readCnt++ == failReadAt) {
        injectCnt++;
        return STORE_FAIL_E;
    }
    if (len > handle->len - handle->pos)
        len = handle->len - handle->pos;
    if (len > 0)
        XMEMCPY(buffer, handle->data + handle->pos, len);
    handle->pos += len;
    return len;
}

int wolfPKCS11_Store_Write(void* store, unsigned char* buffer, int len)
{
    StoreHandle* handle = (StoreHandle*)store;
    unsigned char* data;

    if (handle == NULL || handle->read || len < 0)
        return STORE_FAIL_E;
    if (writeCnt++ == failWriteAt) {
        injectCnt++;
        return STORE_FAIL_E;
    }
    data = (unsigned char*)realloc(handle->data, handle->len + len + 1);
    if (data == NULL)
        return STORE_FAIL_E;
    if (len > 0)
        XMEMCPY(data + handle->len, buffer, len);
    handle->data = data;
    handle->len += len;
    return len;
}

#ifdef RUN_TEST

#define CHECK(cond, msg)                                                   \
    do {                                                                   \
        if (!(cond)) {                                                     \
            fprintf(stderr, "%s:%d - %s - FAIL\n", __FILE__, __LINE__,     \
                    msg);                                                  \
            return -1;                                                     \
        }                                                                  \
    }                                                                      \
    while (0)
#define CHECK_RV(rv, msg)                                                  \
    do {                                                                   \
        if ((rv) != CKR_OK) {                                              \
            fprintf(stderr, "%s:%d - %s: 0x%lx - FAIL\n", __FILE__,        \
                    __LINE__, msg, (unsigned long)(rv));                   \
            return -1;                                                     \
        }                                                                  \
    }                                                                      \
    while (0)

static CK_FUNCTION_LIST* funcList;
static CK_SLOT_ID slot;
static unsigned char tokenName[32] = "wolfpkcs11";
static byte* soPin = (byte*)"password123456";
static int soPinLen = 14;
static byte* userPin = (byte*)"wolfpkcs11-test";
static int userPinLen = 15;

static CK_BBOOL ckTrue = CK_TRUE;
static CK_BBOOL ckFalse = CK_FALSE;

static void store_free(void)
{
    int i;

    for (i = 0; i < STORE_RECORDS; i++)
        free(records[i].data);
    XMEMSET(records, 0, sizeof(records));
}

/* Remove the record of the given type for the object with the given store id.
 * Returns 1 when removed. */
static int store_drop(int type, CK_ULONG id)
{
    int i;

    for (i = 0; i < STORE_RECORDS; i++) {
        if (records[i].used && records[i].type == type &&
                records[i].id2 == id) {
            free(records[i].data);
            XMEMSET(&records[i], 0, sizeof(records[i]));
            return 1;
        }
    }
    return 0;
}

/* Commits of the records of the object with the given store id. */
static int object_commits(CK_ULONG id)
{
    int i;
    int cnt = 0;

    for (i = 0; i < STORE_RECORDS; i++) {
        if (records[i].used && records[i].type != WOLFPKCS11_STORE_TOKEN &&
                records[i].id2 == id) {
            cnt += records[i].commits;
        }
    }
    return cnt;
}

static CK_RV pkcs11_init(void)
{
    CK_RV rv;
    CK_C_INITIALIZE_ARGS args;
    CK_SLOT_ID slotList[16];
    CK_ULONG slotCount = sizeof(slotList) / sizeof(slotList[0]);

    rv = C_GetFunctionList(&funcList);
    if (rv != CKR_OK)
        return rv;

    XMEMSET(&args, 0, sizeof(args));
    args.flags = CKF_OS_LOCKING_OK;
    rv = funcList->C_Initialize(&args);
    if (rv == CKR_OK)
        rv = funcList->C_GetSlotList(CK_TRUE, slotList, &slotCount);
    if (rv == CKR_OK && slotCount == 0)
        rv = CKR_GENERAL_ERROR;
    if (rv == CKR_OK)
        slot = slotList[0];
    return rv;
}

static CK_RV provision(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;

    rv = funcList->C_InitToken(slot, soPin, soPinLen, tokenName);
    if (rv == CKR_OK) {
        rv = funcList->C_OpenSession(slot,
            CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &session);
    }
    if (rv == CKR_OK) {
        rv = funcList->C_Login(session, CKU_SO, soPin, soPinLen);
        if (rv == CKR_OK)
            rv = funcList->C_InitPIN(session, userPin, userPinLen);
        (void)funcList->C_Logout(session);
        (void)funcList->C_CloseSession(session);
    }
    return rv;
}

static CK_RV open_user_session(CK_SESSION_HANDLE* session)
{
    CK_RV rv;

    rv = funcList->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                                 NULL, NULL, session);
    if (rv == CKR_OK)
        rv = funcList->C_Login(*session, CKU_USER, userPin, userPinLen);
    return rv;
}

/* Create a token data object whose label and value are the name. */
static CK_RV create_obj(CK_SESSION_HANDLE session, const char* name)
{
    CK_OBJECT_CLASS dataClass = CKO_DATA;
    CK_OBJECT_HANDLE obj;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,       &dataClass,      sizeof(dataClass)   },
        { CKA_TOKEN,       &ckTrue,         sizeof(ckTrue)      },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)     },
        { CKA_LABEL,       (void*)name,     strlen(name)        },
        { CKA_VALUE,       (void*)name,     strlen(name)        },
    };

    return funcList->C_CreateObject(session, tmpl,
        sizeof(tmpl) / sizeof(tmpl[0]), &obj);
}

/* Destroy the token object with the name as label. */
static CK_RV destroy_obj(CK_SESSION_HANDLE session, const char* name)
{
    CK_ATTRIBUTE tmpl[] = {
        { CKA_TOKEN, &ckTrue,      sizeof(ckTrue) },
        { CKA_LABEL, (void*)name,  strlen(name)   },
    };
    CK_OBJECT_HANDLE obj;
    CK_ULONG cnt = 0;
    CK_RV rv;

    rv = funcList->C_FindObjectsInit(session, tmpl, 2);
    if (rv == CKR_OK) {
        rv = funcList->C_FindObjects(session, &obj, 1, &cnt);
        (void)funcList->C_FindObjectsFinal(session);
    }
    if (rv == CKR_OK && cnt != 1)
        rv = CKR_OBJECT_HANDLE_INVALID;
    if (rv == CKR_OK)
        rv = funcList->C_DestroyObject(session, obj);
    return rv;
}

/* Find the token object with the name as label, and check its value.
 * Returns the number found, or -1 on a wrong value. */
static int find_obj(CK_SESSION_HANDLE session, const char* name)
{
    CK_ATTRIBUTE tmpl[] = {
        { CKA_TOKEN, &ckTrue,      sizeof(ckTrue) },
        { CKA_LABEL, (void*)name,  strlen(name)   },
    };
    CK_OBJECT_HANDLE found[4];
    CK_ULONG cnt = 0;
    byte value[32];
    CK_ATTRIBUTE attr = { CKA_VALUE, value, sizeof(value) };

    if (funcList->C_FindObjectsInit(session, tmpl, 2) != CKR_OK)
        return -1;
    if (funcList->C_FindObjects(session, found, 4, &cnt) != CKR_OK)
        cnt = 0;
    (void)funcList->C_FindObjectsFinal(session);
    if (cnt > 0) {
        if (funcList->C_GetAttributeValue(session, found[0], &attr, 1) !=
                CKR_OK) {
            return -1;
        }
        if (attr.ulValueLen != strlen(name) ||
                XMEMCMP(value, name, attr.ulValueLen) != 0) {
            return -1;
        }
    }
    return (int)cnt;
}

static int count_token_objects(CK_SESSION_HANDLE session)
{
    CK_ATTRIBUTE tmpl[] = { { CKA_TOKEN, &ckTrue, sizeof(ckTrue) } };
    CK_OBJECT_HANDLE found[16];
    CK_ULONG cnt = 0;

    if (funcList->C_FindObjectsInit(session, tmpl, 1) != CKR_OK)
        return -1;
    if (funcList->C_FindObjects(session, found, 16, &cnt) != CKR_OK)
        cnt = 0;
    (void)funcList->C_FindObjectsFinal(session);
    return (int)cnt;
}

/* Load the token and check that exactly the kept objects load back. Returns
 * the number of reads and of opens for reading that loading took. */
static int load_kept(const char** kept, int keptCnt, int* reads, int* opens)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    int startReads = readCnt;
    int startOpens = readOpenCnt;
    int i;

    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize again");
    *reads = readCnt - startReads;
    *opens = readOpenCnt - startOpens;
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session again");
    CHECK(count_token_objects(session) == keptCnt, "Object count");
    for (i = 0; i < keptCnt; i++)
        CHECK(find_obj(session, kept[i]) == 1, "Object loaded");
    (void)funcList->C_Logout(session);
    (void)funcList->C_CloseSession(session);
    (void)funcList->C_Finalize(NULL);
    return 0;
}

/* Fail each of the store calls that loading the token makes, one per load,
 * and check that every load fails. */
static int load_fails(int* failAt, const int* callCnt, int calls,
    const char* msg)
{
    CK_RV rv;
    int i;

    for (i = 0; i < calls; i++) {
        injectCnt = 0;
        *failAt = *callCnt + i;
        rv = pkcs11_init();
        *failAt = -1;
        if (rv == CKR_OK)
            (void)funcList->C_Finalize(NULL);
        CHECK(injectCnt == 1, "Failure injected while loading");
        if (rv == CKR_OK)
            fprintf(stderr, "Store call %d of %d while loading\n", i, calls);
        CHECK(rv != CKR_OK, msg);
    }
    return 0;
}

static int custom_store_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    /* Objects that exist at the end. */
    const char* kept[] = { "objA", "objB", "objD", "objG" };
    int keptCnt;
    int commits;
    int discards = 0;
    int reads;
    int opens;

    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = provision();
    CHECK_RV(rv, "Provision token");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");

    /* objA takes store id 0. Creating objB writes only objB and the token. */
    rv = create_obj(session, "objA");
    CHECK_RV(rv, "Create objA");
    commits = object_commits(0);
    CHECK(commits > 0, "objA stored");
    rv = create_obj(session, "objB");
    CHECK_RV(rv, "Create objB");
    CHECK(object_commits(0) == commits, "Create leaves objA's records");
    keptCnt = 2;

    /* objX's first record does not open for writing, so the create fails. */
    failOpenAt = openCnt;
    rv = create_obj(session, "objX");
    failOpenAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed open fails the create");
    CHECK(find_obj(session, "objX") == 0, "Failed create not added");

    /* objY's object record is written, then its data record does not open. */
    failOpenAt = openCnt + 1;
    rv = create_obj(session, "objY");
    failOpenAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed open fails the create");
    CHECK(find_obj(session, "objY") == 0, "Failed create not added");
    CHECK(nullCloseCnt == 0, "Record that did not open not closed");

    /* NOT_AVAILABLE_E from an open for writing fails the create too, rather
     * than reading as storage turned off. */
    failOpenAt = openCnt;
    failOpenCode = NOT_AVAILABLE_E;
    rv = create_obj(session, "objZ");
    failOpenAt = -1;
    failOpenCode = STORE_FAIL_E;
    CHECK(rv == CKR_FUNCTION_FAILED, "Unavailable open fails the create");
    CHECK(find_obj(session, "objZ") == 0, "Failed create not added");

    /* objR's records fail to be removed when it is destroyed. */
    rv = create_obj(session, "objR");
    CHECK_RV(rv, "Create objR");
    failRemoveAt = removeCnt;
    rv = destroy_obj(session, "objR");
    failRemoveAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed remove fails the destroy");
    CHECK(find_obj(session, "objR") == 0, "Destroyed object removed");
    /* Creating objR wrote every object, after the failures above. */
    commits = object_commits(0);

#ifdef WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT
    /* The first record of objC does not commit, so the create fails. */
    failCommitAt = commitCnt;
    rv = create_obj(session, "objC");
    failCommitAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed commit fails the create");

    /* The next create writes every object again, then only its own. */
    rv = create_obj(session, "objD");
    CHECK_RV(rv, "Create objD");
    CHECK(object_commits(0) > commits, "objA rewritten after failure");
    commits = object_commits(0);
    rv = create_obj(session, "objE");
    CHECK_RV(rv, "Create objE");
    CHECK(object_commits(0) == commits, "objA not rewritten again");

    /* A failed write fails the create, and the record is not committed. */
    failWriteAt = writeCnt;
    rv = create_obj(session, "objF");
    failWriteAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed write fails the create");
    discards++;
    CHECK(discardCnt == discards, "Record closed with commit of 0");

    rv = create_obj(session, "objG");
    CHECK_RV(rv, "Create objG");
    CHECK(object_commits(0) > commits, "objA rewritten after failure");
    keptCnt = (int)(sizeof(kept) / sizeof(kept[0]));

    CHECK(find_obj(session, "objC") == 0, "Failed create not added");
    CHECK(find_obj(session, "objF") == 0, "Failed create not added");

    /* A destroy whose commit fails reports it. The object is gone, and the
     * token is written in full when finalized. */
    failCommitAt = commitCnt;
    rv = destroy_obj(session, "objE");
    failCommitAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed commit fails the destroy");
    CHECK(find_obj(session, "objE") == 0, "Destroyed object removed");

    /* NOT_AVAILABLE_E from a commit fails the create too, rather than
     * reading as storage turned off. */
    failCommitAt = commitCnt;
    failCommitCode = NOT_AVAILABLE_E;
    rv = create_obj(session, "objH");
    failCommitAt = -1;
    failCommitCode = STORE_FAIL_E;
    CHECK(rv == CKR_FUNCTION_FAILED, "Unavailable commit fails the create");
    CHECK(find_obj(session, "objH") == 0, "Failed create not added");
#endif
    /* Records written without a failure are closed with commit of 1. */
    CHECK(discardCnt == discards, "No other record discarded");

    (void)funcList->C_Logout(session);
    (void)funcList->C_CloseSession(session);
    (void)funcList->C_Finalize(NULL);

    /* The objects load back from the store. */
    if (load_kept(kept, keptCnt, &reads, &opens) != 0)
        return -1;

    /* Any read, or open for reading, that fails while loading fails the
     * load. A failed read must not read as the end of a record in an older
     * format, which would load it without the fields after that point. */
    if (load_fails(&failReadAt, &readCnt, reads,
            "Failed read fails the load") != 0) {
        return -1;
    }
    if (load_fails(&failReadOpenAt, &readOpenCnt, opens,
            "Failed open fails the load") != 0) {
        return -1;
    }
    CHECK(nullCloseCnt == 0, "Record that did not open not closed");
    /* The failed loads left the store as it was. */
    if (load_kept(kept, keptCnt, &reads, &opens) != 0)
        return -1;

    /* A data record that is missing does not open for reading. Loading the
     * token fails, and the record is not closed. */
    CHECK(store_drop(WOLFPKCS11_STORE_DATA, 0), "Data record removed");
    rv = pkcs11_init();
    if (rv == CKR_OK)
        (void)funcList->C_Finalize(NULL);
    CHECK(rv != CKR_OK, "Missing record fails the load");
    CHECK(nullCloseCnt == 0, "Record that did not open not closed");

    /* A token reset only removes record types the library writes. */
    store_free();
    rejectReserved = 1;
    rv = pkcs11_init();
    if (rv == CKR_OK) {
        rv = funcList->C_InitToken(slot, soPin, soPinLen, tokenName);
        (void)funcList->C_Finalize(NULL);
    }
    rejectReserved = 0;
    CHECK_RV(rv, "Token reset with a store that rejects reserved types");

    return 0;
}

/* An SO PIN change whose token record write fails after the SO PIN seed keeps
 * the old SO PIN, in storage, in this process and when loaded again. */
static int so_pin_store_fail_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    StoreRecord* rec;
    unsigned char* old;
    int oldLen;
    int same;
    static byte newSoPin[] = "so-pin-changed-1";

    store_free();
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = provision();
    CHECK_RV(rv, "Provision token");
    rv = funcList->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                                 NULL, NULL, &session);
    CHECK_RV(rv, "Open session");
    rv = funcList->C_Login(session, CKU_SO, soPin, soPinLen);
    CHECK_RV(rv, "SO login");

    rec = store_find(WOLFPKCS11_STORE_TOKEN, slot, 0);
    CHECK(rec != NULL, "Token record stored");
    oldLen = rec->len;
    old = (unsigned char*)malloc(oldLen);
    CHECK(old != NULL, "Allocate token record copy");
    XMEMCPY(old, rec->data, oldLen);
    /* With no objects, writes 0 to 3 are the token label, SO PIN length, SO PIN
     * and SO PIN seed. */
    failWriteAt = writeCnt + 4;
    rv = funcList->C_SetPIN(session, soPin, soPinLen, newSoPin,
                            sizeof(newSoPin) - 1);
    failWriteAt = -1;
    rec = store_find(WOLFPKCS11_STORE_TOKEN, slot, 0);
    same = rec != NULL && rec->len == oldLen &&
           XMEMCMP(rec->data, old, oldLen) == 0;
    free(old);
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed store fails the SO PIN change");
    CHECK(same, "Token record stored before the change is back in storage");
    (void)funcList->C_Logout(session);
    rv = funcList->C_Login(session, CKU_SO, soPin, soPinLen);
    CHECK_RV(rv, "Old SO PIN logs in");
    (void)funcList->C_Logout(session);
    (void)funcList->C_CloseSession(session);
    (void)funcList->C_Finalize(NULL);

    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize again");
    rv = funcList->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                                 NULL, NULL, &session);
    if (rv == CKR_OK)
        rv = funcList->C_Login(session, CKU_SO, soPin, soPinLen);
    (void)funcList->C_Finalize(NULL);
    CHECK_RV(rv, "Old SO PIN logs in after loading");

    return 0;
}

#endif /* RUN_TEST */

/* Most a key record that holds no state has. */
#define DEAD_LEN        16

#if defined(WOLFPKCS11_LMS_PRIVATE) && \
    defined(WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT)
/* Sign once with the HSS private key priv. */
static CK_RV hss_sign(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE priv)
{
    CK_RV rv;
    CK_MECHANISM mech = { CKM_HSS, NULL, 0 };
    static CK_BYTE msg[] = "custom store";
    static CK_BYTE sig[8192];
    CK_ULONG sigLen = sizeof(sig);

    rv = funcList->C_SignInit(session, &mech, priv);
    if (rv == CKR_OK) {
        rv = funcList->C_Sign(session, msg, sizeof(msg) - 1, sig, &sigLen);
    }
    return rv;
}

static CK_RV hss_find(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE* priv)
{
    CK_RV rv;
    CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE tmpl = { CKA_CLASS, &privClass, sizeof(privClass) };
    CK_ULONG cnt = 0;

    rv = funcList->C_FindObjectsInit(session, &tmpl, 1);
    if (rv == CKR_OK)
        rv = funcList->C_FindObjects(session, priv, 1, &cnt);
    (void)funcList->C_FindObjectsFinal(session);
    if (rv == CKR_OK && cnt != 1)
        rv = CKR_GENERAL_ERROR;
    return rv;
}

/* An HSS key signs after a destroy moved it and the token record of that
 * pass failed to commit, when every other record of the pass committed. */
static int hss_store_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub, priv;
    CK_ULONG levels = 1;
    CK_ULONG lmsType = CKL_LMS_SHA256_M32_H5;
    CK_ULONG lmotsType = CKL_LMOTS_SHA256_N32_W4;
    CK_MECHANISM mech = { CKM_HSS_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_TOKEN,          &ckTrue,    sizeof(ckTrue)    },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_TOKEN, &ckTrue, sizeof(ckTrue) },
        { CKA_HSS_LEVELS,      &levels, sizeof(levels) },
        { CKA_HSS_LMS_TYPES,   &lmsType, sizeof(lmsType) },
        { CKA_HSS_LMOTS_TYPES, &lmotsType, sizeof(lmotsType) },
    };
    int injected;

    store_free();
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = provision();
    CHECK_RV(rv, "Provision token");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = create_obj(session, "hssOld");
    CHECK_RV(rv, "Create the object at id 0");
    rv = funcList->C_GenerateKeyPair(session, &mech, pubTmpl,
        sizeof(pubTmpl) / sizeof(pubTmpl[0]), privTmpl,
        sizeof(privTmpl) / sizeof(privTmpl[0]), &pub, &priv);
    CHECK_RV(rv, "HSS keygen");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign");

    /* The key moves into id 0: its object record, its key record and the
     * old record's overwrite commit, then the token record does not. */
    injected = injectCnt;
    failCommitAt = commitCnt + 3;
    rv = destroy_obj(session, "hssOld");
    failCommitAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed commit fails the destroy");
    CHECK(injectCnt == injected + 1, "Token record commit failed");
    CHECK(store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, 0) != NULL,
          "Key record stored at the new id");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign after the failed pass");

    (void)funcList->C_Logout(session);
    (void)funcList->C_CloseSession(session);
    (void)funcList->C_Finalize(NULL);
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize again");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = hss_find(session, &priv);
    CHECK_RV(rv, "Find the HSS key");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign after a reload");
    (void)funcList->C_Logout(session);
    (void)funcList->C_CloseSession(session);
    (void)funcList->C_Finalize(NULL);
    return 0;
}

/* A loaded HSS key whose record is lost and that a destroy then moves stops
 * signing, and the token keeps storing. */
static int hss_lost_record_test(void)
{
    CK_RV rv;
    int removes;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub, priv;
    CK_ULONG levels = 1;
    CK_ULONG lmsType = CKL_LMS_SHA256_M32_H5;
    CK_ULONG lmotsType = CKL_LMOTS_SHA256_N32_W4;
    CK_MECHANISM mech = { CKM_HSS_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_TOKEN,          &ckTrue,    sizeof(ckTrue)    },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_TOKEN, &ckTrue, sizeof(ckTrue) },
        { CKA_HSS_LEVELS,      &levels, sizeof(levels) },
        { CKA_HSS_LMS_TYPES,   &lmsType, sizeof(lmsType) },
        { CKA_HSS_LMOTS_TYPES, &lmotsType, sizeof(lmotsType) },
    };

    store_free();
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = provision();
    CHECK_RV(rv, "Provision token");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = create_obj(session, "hssLostOld");
    CHECK_RV(rv, "Create the object at id 0");
    rv = funcList->C_GenerateKeyPair(session, &mech, pubTmpl,
        sizeof(pubTmpl) / sizeof(pubTmpl[0]), privTmpl,
        sizeof(privTmpl) / sizeof(privTmpl[0]), &pub, &priv);
    CHECK_RV(rv, "HSS keygen");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign");
    CHECK(store_drop(WOLFPKCS11_STORE_HSSKEY_PRIV, 2), "Drop the key record");

    rv = destroy_obj(session, "hssLostOld");
    CHECK_RV(rv, "Destroy moves the key with a lost record");
    CHECK(store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, 0) == NULL,
          "No key record at the new id");
    rv = hss_sign(session, priv);
    CHECK(rv == CKR_DEVICE_ERROR, "Key with a lost record does not sign");
    removes = hssRemoveCnt;
    rv = create_obj(session, "hssLostNew");
    CHECK_RV(rv, "Create after the move");
    rv = destroy_obj(session, "hssLostNew");
    CHECK_RV(rv, "Destroy after the move");
    /* A failed pass makes the next one store every object. */
    failCommitAt = commitCnt;
    (void)create_obj(session, "hssLostFail");
    failCommitAt = -1;
    rv = create_obj(session, "hssLostRetry");
    CHECK_RV(rv, "Create after a failed pass");
    CHECK(hssRemoveCnt == removes, "Cleared id is not cleared again");

    (void)funcList->C_Logout(session);
    (void)funcList->C_CloseSession(session);
    (void)funcList->C_Finalize(NULL);
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize again");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = hss_find(session, &priv);
    CHECK_RV(rv, "Find the HSS key");
    rv = hss_sign(session, priv);
    CHECK(rv == CKR_DEVICE_ERROR, "Key does not sign after a reload");
    (void)funcList->C_Logout(session);
    (void)funcList->C_CloseSession(session);
    (void)funcList->C_Finalize(NULL);
    return 0;
}

/* A record-less HSS key moved into a destroyed HSS key's id never signs from
 * that key's record: it is overwritten when it can't be removed, and the pass
 * fails while neither works. */
static int hss_clear_remove_test(int keep)
{
    StoreRecord* rec;
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pubD, privD, pubK, privK;
    CK_ULONG levels = 1;
    CK_ULONG lmsType = CKL_LMS_SHA256_M32_H5;
    CK_ULONG lmotsType = CKL_LMOTS_SHA256_N32_W4;
    CK_MECHANISM mech = { CKM_HSS_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_TOKEN,          &ckTrue,    sizeof(ckTrue)    },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_TOKEN, &ckTrue, sizeof(ckTrue) },
        { CKA_HSS_LEVELS,      &levels, sizeof(levels) },
        { CKA_HSS_LMS_TYPES,   &lmsType, sizeof(lmsType) },
        { CKA_HSS_LMOTS_TYPES, &lmotsType, sizeof(lmotsType) },
    };

    store_free();
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = provision();
    CHECK_RV(rv, "Provision token");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = funcList->C_GenerateKeyPair(session, &mech, pubTmpl,
        sizeof(pubTmpl) / sizeof(pubTmpl[0]), privTmpl,
        sizeof(privTmpl) / sizeof(privTmpl[0]), &pubD, &privD);
    CHECK_RV(rv, "HSS keygen of the destroyed key");
    rv = funcList->C_GenerateKeyPair(session, &mech, pubTmpl,
        sizeof(pubTmpl) / sizeof(pubTmpl[0]), privTmpl,
        sizeof(privTmpl) / sizeof(privTmpl[0]), &pubK, &privK);
    CHECK_RV(rv, "HSS keygen of the moved key");
    rv = hss_sign(session, privK);
    CHECK_RV(rv, "HSS sign");
    CHECK(store_drop(WOLFPKCS11_STORE_HSSKEY_PRIV, 3), "Drop the key record");

    if (keep)
        failKeepHssId = 1;
    else
        failRemoveHssId = 1;
    rv = funcList->C_DestroyObject(session, privD);
    failRemoveHssId = failKeepHssId = -1;
    CHECK(rv == (keep ? CKR_FUNCTION_FAILED : CKR_OK),
          "Destroy fails only when the record can't be changed");
    rv = create_obj(session, "hssClearNew");
    CHECK_RV(rv, "Create redoes the pass");
    rec = store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, 1);
    CHECK(keep ? rec == NULL : (rec != NULL && rec->len <= DEAD_LEN),
          "Destroyed key's state gone");
    rv = hss_sign(session, privK);
    CHECK(rv == CKR_DEVICE_ERROR, "Moved key does not sign");

    (void)funcList->C_Logout(session);
    (void)funcList->C_CloseSession(session);
    (void)funcList->C_Finalize(NULL);
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize again");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = hss_find(session, &privK);
    CHECK_RV(rv, "Find the moved key");
    rv = hss_sign(session, privK);
    CHECK(rv == CKR_DEVICE_ERROR, "Moved key does not sign after a reload");
    (void)funcList->C_Logout(session);
    (void)funcList->C_CloseSession(session);
    (void)funcList->C_Finalize(NULL);
    return 0;
}

/* A destroy that moves an HSS key fails while the key's record cannot be
 * opened, and the key keeps its state. */
static int hss_read_open_fail_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub, priv;
    CK_ULONG levels = 1;
    CK_ULONG lmsType = CKL_LMS_SHA256_M32_H5;
    CK_ULONG lmotsType = CKL_LMOTS_SHA256_N32_W4;
    CK_MECHANISM mech = { CKM_HSS_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_TOKEN,          &ckTrue,    sizeof(ckTrue)    },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_TOKEN, &ckTrue, sizeof(ckTrue) },
        { CKA_HSS_LEVELS,      &levels, sizeof(levels) },
        { CKA_HSS_LMS_TYPES,   &lmsType, sizeof(lmsType) },
        { CKA_HSS_LMOTS_TYPES, &lmotsType, sizeof(lmotsType) },
    };

    store_free();
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = provision();
    CHECK_RV(rv, "Provision token");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = create_obj(session, "hssOpenOld");
    CHECK_RV(rv, "Create the object at id 0");
    rv = funcList->C_GenerateKeyPair(session, &mech, pubTmpl,
        sizeof(pubTmpl) / sizeof(pubTmpl[0]), privTmpl,
        sizeof(privTmpl) / sizeof(privTmpl[0]), &pub, &priv);
    CHECK_RV(rv, "HSS keygen");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign");

    failReadOpenHssId = 2;
    rv = destroy_obj(session, "hssOpenOld");
    failReadOpenHssId = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed open fails the move");
    CHECK(store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, 2) != NULL,
          "Key record kept at the old id");
    rv = create_obj(session, "hssOpenNew");
    CHECK_RV(rv, "Create redoes the pass");
    CHECK(store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, 0) != NULL,
          "Key record stored at the new id");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign after the move");

    (void)funcList->C_Logout(session);
    (void)funcList->C_CloseSession(session);
    (void)funcList->C_Finalize(NULL);
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize again");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = hss_find(session, &priv);
    CHECK_RV(rv, "Find the HSS key");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign after a reload");
    (void)funcList->C_Logout(session);
    (void)funcList->C_CloseSession(session);
    (void)funcList->C_Finalize(NULL);
    return 0;
}

/* After a failed move, a new key stored over the moved key's old id does not
 * make the moved key drop its state. */
static int hss_failed_move_keygen_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub, priv, privN;
    CK_ULONG levels = 1;
    CK_ULONG lmsType = CKL_LMS_SHA256_M32_H5;
    CK_ULONG lmotsType = CKL_LMOTS_SHA256_N32_W4;
    CK_MECHANISM mech = { CKM_HSS_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_TOKEN,          &ckTrue,    sizeof(ckTrue)    },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_TOKEN, &ckTrue, sizeof(ckTrue) },
        { CKA_HSS_LEVELS,      &levels, sizeof(levels) },
        { CKA_HSS_LMS_TYPES,   &lmsType, sizeof(lmsType) },
        { CKA_HSS_LMOTS_TYPES, &lmotsType, sizeof(lmotsType) },
    };

    store_free();
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = provision();
    CHECK_RV(rv, "Provision token");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = create_obj(session, "hssMoveOld");
    CHECK_RV(rv, "Create the object at id 0");
    rv = funcList->C_GenerateKeyPair(session, &mech, pubTmpl,
        sizeof(pubTmpl) / sizeof(pubTmpl[0]), privTmpl,
        sizeof(privTmpl) / sizeof(privTmpl[0]), &pub, &priv);
    CHECK_RV(rv, "HSS keygen");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign");

    failCommitAt = commitCnt;
    rv = destroy_obj(session, "hssMoveOld");
    failCommitAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed commit fails the move");
    /* Only the new private key is a token object; it takes id 2. */
    pubTmpl[0].pValue = &ckFalse;
    rv = funcList->C_GenerateKeyPair(session, &mech, pubTmpl,
        sizeof(pubTmpl) / sizeof(pubTmpl[0]), privTmpl,
        sizeof(privTmpl) / sizeof(privTmpl[0]), &pub, &privN);
    CHECK_RV(rv, "HSS keygen over the old id");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "Moved key signs");

    (void)funcList->C_Logout(session);
    (void)funcList->C_CloseSession(session);
    (void)funcList->C_Finalize(NULL);
    return 0;
}
#endif

#if defined(WOLFPKCS11_XMSS_PRIVATE) && \
    defined(WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT)
static CK_RV xmss_sign(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE priv)
{
    CK_RV rv;
    CK_MECHANISM mech = { CKM_XMSS, NULL, 0 };
    static CK_BYTE msg[] = "custom store";
    static CK_BYTE sig[8192];
    CK_ULONG sigLen = sizeof(sig);

    rv = funcList->C_SignInit(session, &mech, priv);
    if (rv == CKR_OK) {
        rv = funcList->C_Sign(session, msg, sizeof(msg) - 1, sig, &sigLen);
    }
    return rv;
}

static CK_RV xmss_find(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE* priv)
{
    CK_RV rv;
    CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE tmpl = { CKA_CLASS, &privClass, sizeof(privClass) };
    CK_ULONG cnt = 0;

    rv = funcList->C_FindObjectsInit(session, &tmpl, 1);
    if (rv == CKR_OK)
        rv = funcList->C_FindObjects(session, priv, 1, &cnt);
    (void)funcList->C_FindObjectsFinal(session);
    if (rv == CKR_OK && cnt != 1)
        rv = CKR_GENERAL_ERROR;
    return rv;
}

/* An XMSS key record is written, moved by a destroy whose token record fails
 * to commit, and still signs, also after a reload. */
static int xmss_store_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub, priv;
    CK_ULONG paramSet = 0x00000001UL; /* XMSS-SHA2_10_256 */
    CK_MECHANISM mech = { CKM_XMSS_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_TOKEN,         &ckTrue,   sizeof(ckTrue)   },
        { CKA_PARAMETER_SET, &paramSet, sizeof(paramSet) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_TOKEN, &ckTrue, sizeof(ckTrue) },
    };
    int injected;

    store_free();
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = provision();
    CHECK_RV(rv, "Provision token");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = create_obj(session, "xmssOld");
    CHECK_RV(rv, "Create the object at id 0");
    rv = funcList->C_GenerateKeyPair(session, &mech, pubTmpl,
        sizeof(pubTmpl) / sizeof(pubTmpl[0]), privTmpl,
        sizeof(privTmpl) / sizeof(privTmpl[0]), &pub, &priv);
    CHECK_RV(rv, "XMSS keygen");
    CHECK(store_find(WOLFPKCS11_STORE_XMSSKEY_PRIV, slot, 2) != NULL,
          "Key record stored");
    rv = xmss_sign(session, priv);
    CHECK_RV(rv, "XMSS sign");

    injected = injectCnt;
    failCommitAt = commitCnt + 3;
    rv = destroy_obj(session, "xmssOld");
    failCommitAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed commit fails the destroy");
    CHECK(injectCnt == injected + 1, "Token record commit failed");
    CHECK(store_find(WOLFPKCS11_STORE_XMSSKEY_PRIV, slot, 0) != NULL,
          "Key record stored at the new id");
    CHECK(store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, 0) == NULL,
          "No HSS record at the new id");
    rv = xmss_sign(session, priv);
    CHECK_RV(rv, "XMSS sign after the failed pass");

    (void)funcList->C_Logout(session);
    (void)funcList->C_CloseSession(session);
    (void)funcList->C_Finalize(NULL);
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize again");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = xmss_find(session, &priv);
    CHECK_RV(rv, "Find the XMSS key");
    rv = xmss_sign(session, priv);
    CHECK_RV(rv, "XMSS sign after a reload");
    (void)funcList->C_Logout(session);
    (void)funcList->C_CloseSession(session);
    (void)funcList->C_Finalize(NULL);
    return 0;
}
#endif

#if (defined(WOLFPKCS11_LMS_PRIVATE) || defined(WOLFPKCS11_XMSS_PRIVATE)) && \
    defined(WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT)
/* ---- One key's state in the records of two objects ---- */

/* Store ids in the token of two_setup(). */
#define ID_DATA         0
#define ID_OTHER        1       /* Where the key moves to */
#define ID_KEY          2       /* Where the key was */

typedef struct SavedRecord {
    unsigned char data[8192];
    int len;
} SavedRecord;

static int twoXmss;             /* The keys are XMSS keys, not HSS keys */
static int twoPublic;           /* The keys are not CKA_PRIVATE */
static int twoKeyType;          /* Store type of their records */
static SavedRecord twoObj;      /* Object record of the key */
static SavedRecord twoObjPolicy;    /* As before, with another policy */
static SavedRecord twoKey;      /* Key record after one signature */
static SavedRecord twoKeyAhead;     /* As before, after two */
static SavedRecord twoOtherKey;     /* Key record of the other key */
static CK_OBJECT_HANDLE twoHandle;  /* Handle of the key */

static int record_save(int type, CK_ULONG id, SavedRecord* copy)
{
    StoreRecord* rec = store_find(type, slot, id);

    if (rec == NULL || rec->len > (int)sizeof(copy->data))
        return 0;
    XMEMCPY(copy->data, rec->data, rec->len);
    copy->len = rec->len;
    return 1;
}

static int record_put(int type, CK_ULONG id, const SavedRecord* copy)
{
    StoreHandle handle;

    XMEMSET(&handle, 0, sizeof(handle));
    handle.type = type;
    handle.id1 = slot;
    handle.id2 = id;
    handle.len = copy->len;
    handle.data = (unsigned char*)malloc(copy->len + 1);
    if (handle.data == NULL)
        return 0;
    XMEMCPY(handle.data, copy->data, copy->len);
    if (store_commit(&handle) != 0) {
        free(handle.data);
        return 0;
    }
    return 1;
}

static int record_dead(int type, CK_ULONG id)
{
    StoreRecord* rec = store_find(type, slot, id);

    return rec == NULL || rec->len <= DEAD_LEN;
}

static CK_RV two_gen(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE* priv)
{
    CK_OBJECT_HANDLE pub;
    CK_ULONG levels = 1;
    CK_ULONG lmsType = CKL_LMS_SHA256_M32_H5;
    CK_ULONG lmotsType = CKL_LMOTS_SHA256_N32_W4;
    CK_ULONG paramSet = 0x00000001UL; /* XMSS-SHA2_10_256 */
    CK_MECHANISM mech = { CKM_HSS_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_TOKEN,         &ckFalse,  sizeof(ckFalse)  },
        { CKA_PARAMETER_SET, &paramSet, sizeof(paramSet) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_TOKEN,   &ckTrue, sizeof(ckTrue) },
        { CKA_PRIVATE, twoPublic ? &ckFalse : &ckTrue, sizeof(ckTrue) },
        { CKA_HSS_LEVELS,      &levels, sizeof(levels) },
        { CKA_HSS_LMS_TYPES,   &lmsType, sizeof(lmsType) },
        { CKA_HSS_LMOTS_TYPES, &lmotsType, sizeof(lmotsType) },
    };

    if (twoXmss)
        mech.mechanism = CKM_XMSS_KEY_PAIR_GEN;
    return funcList->C_GenerateKeyPair(session, &mech, pubTmpl,
        twoXmss ? 2 : 1, privTmpl, twoXmss ? 2 : 5, &pub, priv);
}

/* Sign once. Returns the leaf used, or -1 with CKR_DEVICE_ERROR and -2 with
 * any other error. */
static int two_sign(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE priv)
{
    CK_RV rv;
    CK_MECHANISM mech = { CKM_HSS, NULL, 0 };
    static CK_BYTE msg[] = "custom store";
    static CK_BYTE sig[8192];
    CK_ULONG sigLen = sizeof(sig);

    if (twoXmss)
        mech.mechanism = CKM_XMSS;
    rv = funcList->C_SignInit(session, &mech, priv);
    if (rv == CKR_OK)
        rv = funcList->C_Sign(session, msg, sizeof(msg) - 1, sig, &sigLen);
    if (rv != CKR_OK)
        return (rv == CKR_DEVICE_ERROR) ? -1 : -2;
    /* HSS with one level: [u32 0][u32 leaf]..., XMSS: [u32 leaf]... */
    return twoXmss ? (sig[2] << 8) | sig[3] : (sig[6] << 8) | sig[7];
}

static void two_close(CK_SESSION_HANDLE session)
{
    (void)funcList->C_Logout(session);
    (void)funcList->C_CloseSession(session);
    (void)funcList->C_Finalize(NULL);
}

/* Load the token and find its two stateful private keys, newest first. */
static int two_open(CK_SESSION_HANDLE* session, CK_OBJECT_HANDLE* priv)
{
    CK_RV rv;
    CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE tmpl = { CKA_CLASS, &privClass, sizeof(privClass) };
    CK_OBJECT_HANDLE found[3];
    CK_ULONG cnt = 0;

    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize after a reset");
    rv = open_user_session(session);
    CHECK_RV(rv, "Open user session after a reset");
    rv = funcList->C_FindObjectsInit(*session, &tmpl, 1);
    CHECK_RV(rv, "Find init");
    rv = funcList->C_FindObjects(*session, found, 3, &cnt);
    CHECK_RV(rv, "Find the private keys");
    (void)funcList->C_FindObjectsFinal(*session);
    CHECK(cnt == 2, "Two private keys");
    priv[0] = found[0];
    priv[1] = found[1];
    return 0;
}

/* Make a token of a data object and two keys, and save the records of the
 * newest key. Leaves the token closed, with the records as a destroy of the
 * other key does before it overwrites the key record at the old id. */
static int two_setup(int xmss, int newer)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE other, priv;
    CK_ATTRIBUTE tmpl = { CKA_DERIVE, &ckTrue, sizeof(ckTrue) };

    twoXmss = xmss;
    twoKeyType = xmss ? WOLFPKCS11_STORE_XMSSKEY_PRIV :
                        WOLFPKCS11_STORE_HSSKEY_PRIV;
    store_free();
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = provision();
    CHECK_RV(rv, "Provision token");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = create_obj(session, "twoData");
    CHECK_RV(rv, "Create the data object");
    rv = two_gen(session, &other);
    CHECK_RV(rv, "Keygen of the destroyed key");
    rv = two_gen(session, &priv);
    CHECK_RV(rv, "Keygen of the moved key");
    twoHandle = priv;
    CHECK(two_sign(session, priv) == 0, "First leaf used");
    CHECK(record_save(WOLFPKCS11_STORE_OBJECT, ID_KEY, &twoObj) &&
          record_save(twoKeyType, ID_KEY, &twoKey) &&
          record_save(twoKeyType, ID_OTHER, &twoOtherKey), "Save the records");
    CHECK(two_sign(session, priv) == 1, "Second leaf used");
    CHECK(record_save(twoKeyType, ID_KEY, &twoKeyAhead), "Save the state");
    rv = funcList->C_SetAttributeValue(session, priv, &tmpl, 1);
    CHECK_RV(rv, "Change the policy");
    CHECK(record_save(WOLFPKCS11_STORE_OBJECT, ID_KEY, &twoObjPolicy),
          "Save the object record");
    if (newer) {
        rv = create_obj(session, "twoNewer");
        CHECK_RV(rv, "Create an object newer than the key");
    }
    two_close(session);
    CHECK(record_put(WOLFPKCS11_STORE_OBJECT, ID_KEY, &twoObj) &&
          record_put(twoKeyType, ID_KEY, &twoKey) &&
          record_put(WOLFPKCS11_STORE_OBJECT, ID_OTHER, &twoObj) &&
          record_put(twoKeyType, ID_OTHER, &twoKey), "Lay out the records");
    return 0;
}

enum {
    TWO_SAME,           /* Equal states: the newest object signs */
    TWO_NEWER_OBJECT,   /* As before, with an object newer than the key */
    TWO_NEWEST_AHEAD,   /* The newest object's is further on: it signs */
    TWO_OTHER_AHEAD,    /* The other object's is further on: that signs */
    TWO_POLICY,         /* Equal, the newest has another policy: other signs */
    TWO_POLICY_AHEAD,   /* The newest is further on but can't sign: none does */
    TWO_CLEARED,        /* The newest has no state left: the other signs */
    TWO_KINDS
};

/* A reset in the middle of a destroy that moves a key over another one can
 * leave the key's state in two objects. Only one of them may sign, and never
 * with a leaf the other one used. With destroyFirst the newest object moves
 * before that, and when it is 2 the token is loaded again too. */
static int two_records_test(int xmss, int kind, int destroyFirst)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE priv[2], signs, other;
    static const SavedRecord dead = { { 0 }, 12 };
    int commits, removes, otherId, leaf = 1;
    CK_ULONG left = 0;
    CK_ATTRIBUTE leftTmpl = { CKA_HSS_KEYS_REMAINING, &left, sizeof(left) };

    if (two_setup(xmss, kind == TWO_NEWER_OBJECT) != 0)
        return -1;
    if (kind == TWO_NEWEST_AHEAD || kind == TWO_POLICY_AHEAD)
        CHECK(record_put(twoKeyType, ID_KEY, &twoKeyAhead), "Newest ahead");
    if (kind == TWO_OTHER_AHEAD)
        CHECK(record_put(twoKeyType, ID_OTHER, &twoKeyAhead), "Other ahead");
    if (kind == TWO_POLICY || kind == TWO_POLICY_AHEAD) {
        CHECK(record_put(WOLFPKCS11_STORE_OBJECT, ID_KEY, &twoObjPolicy),
              "Newest has another policy");
    }
    if (kind == TWO_CLEARED)
        CHECK(record_put(twoKeyType, ID_KEY, &dead), "Newest cleared");

    commits = commitCnt;
    removes = removeCnt;
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize after a reset");
    CHECK(commitCnt == commits && removeCnt == removes,
          "Loading the token leaves storage alone");
    (void)funcList->C_Finalize(NULL);
    if (two_open(&session, priv) != 0)
        return -1;
    CHECK(priv[0] != priv[1], "Each object has its own handle");
    if (kind == TWO_OTHER_AHEAD || kind == TWO_POLICY || kind == TWO_CLEARED) {
        signs = priv[1];
        other = priv[0];
        otherId = ID_KEY;
    }
    else {
        signs = priv[0];
        other = priv[1];
        otherId = ID_OTHER;
    }
    CHECK(signs == twoHandle, "The key that signs keeps the handle");
    if (kind == TWO_NEWEST_AHEAD || kind == TWO_OTHER_AHEAD)
        leaf = 2;

    CHECK(two_sign(session, other) == -1, "The other object does not sign");
    CHECK(funcList->C_GetAttributeValue(session, other, &leftTmpl, 1) !=
          CKR_OK, "Nor does it report signatures left");
    if (destroyFirst) {
        rv = destroy_obj(session, "twoData");
        CHECK_RV(rv, "Destroy moves the newest object");
        if (kind != TWO_NEWER_OBJECT && otherId == ID_KEY)
            otherId = ID_DATA;
    }
    if (destroyFirst == 2) {
        two_close(session);
        rv = pkcs11_init();
        CHECK_RV(rv, "Initialize after the move");
        rv = open_user_session(&session);
        CHECK_RV(rv, "Open user session");
        CHECK(two_sign(session, other) == -1, "The choice stays the same");
    }
    if (kind == TWO_POLICY_AHEAD) {
        CHECK(two_sign(session, signs) == -1 && two_sign(session, other) == -1,
              "Neither object signs");
        two_close(session);
        if (two_open(&session, priv) != 0)
            return -1;
        CHECK(two_sign(session, priv[0]) == -1 &&
              two_sign(session, priv[1]) == -1, "Nor after a reload");
        two_close(session);
        return 0;
    }
    CHECK(two_sign(session, signs) == leaf++, "Next leaf used");
    CHECK(record_dead(twoKeyType, otherId), "Other state cleared");
    commits = commitCnt;
    removes = removeCnt;
    CHECK(two_sign(session, signs) == leaf++, "Leaf after that used");
    CHECK(commitCnt == commits + 1 && removeCnt == removes,
          "Only the state is stored");
    if (!destroyFirst) {
        rv = destroy_obj(session, "twoData");
        CHECK_RV(rv, "Destroy moves the newest object");
        CHECK(two_sign(session, signs) == leaf++, "Moved key signs");
    }

    rv = funcList->C_DestroyObject(session, signs);
    CHECK_RV(rv, "Destroy the key that signs");
    CHECK(two_sign(session, other) == -1, "The other one does not take over");
    two_close(session);
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize again");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    CHECK(two_sign(session, other) == -1, "Nor does it after a reload");
    rv = funcList->C_DestroyObject(session, other);
    CHECK_RV(rv, "Destroy it");
    two_close(session);
    return 0;
}

#ifdef WOLFPKCS11_LMS_PRIVATE
static int record_is(int type, CK_ULONG id, const SavedRecord* copy)
{
    StoreRecord* rec = store_find(type, slot, id);

    return rec != NULL && rec->len == copy->len &&
        XMEMCMP(rec->data, copy->data, rec->len) == 0;
}

/* While the other object's state can't be cleared, the key does not sign and
 * can't be destroyed, but the token can be changed and other keys sign. */
static int two_records_keep_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE priv[2], newKey;

    if (two_setup(0, 0) != 0 || two_open(&session, priv) != 0)
        return -1;
    failRemoveHssId = ID_OTHER;
    CHECK(two_sign(session, priv[0]) == 1, "Overwritten when not removed");
    failRemoveHssId = -1;
    CHECK(record_dead(twoKeyType, ID_OTHER), "Other state cleared");
    two_close(session);

    if (two_setup(0, 0) != 0 || two_open(&session, priv) != 0)
        return -1;
    failKeepHssId = ID_OTHER;
    CHECK(two_sign(session, priv[0]) == -1, "No sign with the other state");
    rv = funcList->C_DestroyObject(session, priv[0]);
    CHECK(rv == CKR_FUNCTION_FAILED, "Nor a destroy");
    rv = create_obj(session, "twoNew");
    CHECK_RV(rv, "Create an object");
    rv = two_gen(session, &newKey);
    CHECK_RV(rv, "Create another key");
    CHECK(two_sign(session, newKey) == 0, "Another key signs");
    CHECK(record_is(twoKeyType, ID_OTHER, &twoKey), "Other state still there");
    two_close(session);
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize again");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    CHECK(two_sign(session, priv[0]) == -1 && two_sign(session, priv[1]) == -1,
          "Nor after a reload");
    CHECK(record_is(twoKeyType, ID_OTHER, &twoKey), "Other state still there");
    failKeepHssId = -1;
    CHECK(two_sign(session, priv[0]) == 1, "Key signs once it is cleared");
    CHECK(record_dead(twoKeyType, ID_OTHER), "Other state cleared");
    two_close(session);

    /* A destroy clears the other state first. */
    if (two_setup(0, 0) != 0 || two_open(&session, priv) != 0)
        return -1;
    rv = funcList->C_DestroyObject(session, priv[0]);
    CHECK_RV(rv, "Destroy the key before it signs");
    CHECK(record_dead(twoKeyType, ID_OTHER), "Other state cleared");
    CHECK(two_sign(session, priv[1]) == -1, "The other one does not take over");
    two_close(session);

    /* Also when the other object was to move and is still at its old id. */
    if (two_setup(0, 0) != 0)
        return -1;
    CHECK(record_put(twoKeyType, ID_OTHER, &twoKeyAhead), "Other ahead");
    if (two_open(&session, priv) != 0)
        return -1;
    failCommitAt = commitCnt;
    rv = destroy_obj(session, "twoData");
    failCommitAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed commit fails the destroy");
    failCommitAt = commitCnt;
    rv = funcList->C_DestroyObject(session, priv[1]);
    failCommitAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "So does one while the ids don't match");
    rv = funcList->C_DestroyObject(session, priv[1]);
    CHECK_RV(rv, "Destroy the key before it signs");
    CHECK(record_dead(twoKeyType, ID_DATA) &&
          record_dead(twoKeyType, ID_OTHER) &&
          record_dead(twoKeyType, ID_KEY), "No state left");
    two_close(session);
    return 0;
}

/* The state of the object that should sign is damaged, or another process
 * clears it once the token is loaded. The other state is left alone, unless
 * the damaged one claims to be further on and is destroyed. */
static int two_records_damaged_test(int ahead)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE priv[2];
    static SavedRecord bad;
    static const SavedRecord dead = { { 0 }, 12 };
    int i;

    if (two_setup(0, 0) != 0)
        return -1;
    bad = ahead ? twoKeyAhead : twoKey;
    bad.data[bad.len - 1] ^= 1;
    CHECK(record_put(twoKeyType, ID_KEY, &bad), "Damage the record");
    for (i = 0; i < 2; i++) {
        if (two_open(&session, priv) != 0)
            return -1;
        CHECK(two_sign(session, priv[0]) == -1, "Damaged key does not sign");
        CHECK(two_sign(session, priv[1]) == -1, "Nor does the other object");
        CHECK(record_is(twoKeyType, ID_OTHER, &twoKey), "Good record kept");
        if (i == 0)
            two_close(session);
        CHECK(record_is(twoKeyType, ID_OTHER, &twoKey) &&
              record_is(twoKeyType, ID_KEY, &bad), "Both records kept");
    }
    rv = funcList->C_DestroyObject(session, priv[0]);
    CHECK_RV(rv, "Destroy the damaged key");
    CHECK(two_sign(session, priv[1]) == -1, "Not before a reload");
    two_close(session);
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize again");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    CHECK(two_sign(session, priv[1]) == (ahead ? -1 : 1),
          "Good state signs unless it may be behind");
    two_close(session);

    if (two_setup(0, 0) != 0 || two_open(&session, priv) != 0)
        return -1;
    CHECK(record_put(twoKeyType, ID_KEY, &dead), "Other process clears it");
    CHECK(two_sign(session, priv[0]) == -1, "Cleared key does not sign");
    CHECK(record_is(twoKeyType, ID_OTHER, &twoKey), "Moved state kept");
    two_close(session);
    if (two_open(&session, priv) != 0)
        return -1;
    CHECK(two_sign(session, priv[1]) == 1, "Moved key signs");
    two_close(session);
    return 0;
}

/* A reset right after the first write of the move: the object record at the new
 * id is the moved key's, and the state there still the destroyed key's. The
 * handle keeps finding the moved key when that moves again. */
static int two_records_handle_test(int cleared)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE priv[2];

    if (two_setup(0, 0) != 0)
        return -1;
    CHECK(record_put(twoKeyType, ID_OTHER, &twoOtherKey), "Other key's state");
    if (cleared)
        CHECK(store_drop(twoKeyType, ID_OTHER), "Other key without a state");
    if (two_open(&session, priv) != 0)
        return -1;
    CHECK(priv[0] != priv[1], "Each object has its own handle");
    rv = destroy_obj(session, "twoData");
    CHECK_RV(rv, "Destroy moves the newest object");
    CHECK(two_sign(session, priv[0]) == 1, "Moved key signs");
    CHECK(two_sign(session, priv[1]) == (cleared ? -1 : 0),
          "The other one signs with its own state");
    two_close(session);
    return 0;
}

#ifdef HAVE_ECC
/* As above when the moved key is an EC key: its handle finds it, and not the
 * HSS key whose destroy did not finish. */
static int two_records_ec_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE priv[2], ecPub, ecPriv, found[4];
    CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    CK_KEY_TYPE keyType = CKK_HSS;
    CK_ATTRIBUTE findTmpl = { CKA_CLASS, &privClass, sizeof(privClass) };
    CK_ATTRIBUTE typeTmpl = { CKA_KEY_TYPE, &keyType, sizeof(keyType) };
    static byte p256[] = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
                           0x01, 0x07 };
    CK_MECHANISM mech = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_TOKEN,     &ckFalse, sizeof(ckFalse) },
        { CKA_EC_PARAMS, p256,     sizeof(p256)    },
    };
    CK_ATTRIBUTE privTmpl = { CKA_TOKEN, &ckTrue, sizeof(ckTrue) };
    static SavedRecord ecObj;
    CK_ULONG i, cnt = 0;

    if (two_setup(0, 0) != 0)
        return -1;
    /* The destroyed HSS key still has its own state. */
    CHECK(record_put(twoKeyType, ID_OTHER, &twoOtherKey), "Other key's state");
    if (two_open(&session, priv) != 0)
        return -1;
    rv = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 2, &privTmpl, 1,
        &ecPub, &ecPriv);
    CHECK_RV(rv, "EC keygen");
    two_close(session);
    CHECK(record_save(WOLFPKCS11_STORE_OBJECT, ID_KEY + 1, &ecObj) &&
          record_put(WOLFPKCS11_STORE_OBJECT, ID_OTHER, &ecObj),
          "Start to move the EC key over the HSS key");

    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize after a reset");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session after a reset");
    rv = funcList->C_GetAttributeValue(session, ecPriv, &typeTmpl, 1);
    CHECK_RV(rv, "Get the key type");
    CHECK(keyType == CKK_EC, "The handle finds the EC key");
    rv = funcList->C_FindObjectsInit(session, &findTmpl, 1);
    CHECK_RV(rv, "Find init");
    rv = funcList->C_FindObjects(session, found, 4, &cnt);
    CHECK_RV(rv, "Find the private keys");
    (void)funcList->C_FindObjectsFinal(session);
    CHECK(cnt == 3 && found[0] == ecPriv && found[1] != ecPriv &&
          found[2] != ecPriv, "Only the EC key has it");
    for (i = 0; i < cnt; i++) {
        if (found[i] != ecPriv && found[i] != priv[0]) {
            rv = funcList->C_DestroyObject(session, found[i]);
            CHECK_RV(rv, "Destroy the HSS key again");
        }
    }
    rv = funcList->C_GetAttributeValue(session, ecPriv, &typeTmpl, 1);
    CHECK_RV(rv, "The EC key is still there");
    CHECK(two_sign(session, priv[0]) == 1, "The other HSS key signs");
    two_close(session);
    return 0;
}
#endif

/* A key that is not CKA_PRIVATE can be destroyed without a login, but not while
 * another object holds its state: its own is not checked yet. Before a login,
 * after a logout, or with the SO logged in. */
static int two_records_no_login_test(int logout, int so)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE priv[2];
    int ret;

    twoPublic = 1;
    ret = two_setup(0, 0);
    twoPublic = 0;
    if (ret != 0)
        return -1;
    if (logout) {
        if (two_open(&session, priv) != 0)
            return -1;
        rv = funcList->C_Logout(session);
        CHECK_RV(rv, "Logout");
    }
    else {
        rv = pkcs11_init();
        CHECK_RV(rv, "Initialize after a reset");
        rv = funcList->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
            NULL, NULL, &session);
        CHECK_RV(rv, "Open session without a login");
    }
    if (so) {
        rv = funcList->C_Login(session, CKU_SO, soPin, soPinLen);
        CHECK_RV(rv, "SO login");
    }
    rv = funcList->C_DestroyObject(session, twoHandle);
    CHECK(rv == CKR_FUNCTION_FAILED, "No destroy without a login");
    CHECK(record_is(twoKeyType, ID_KEY, &twoKey) &&
          record_is(twoKeyType, ID_OTHER, &twoKey), "Both records kept");
    if (so) {
        rv = funcList->C_Logout(session);
        CHECK_RV(rv, "SO logout");
    }
    rv = funcList->C_Login(session, CKU_USER, userPin, userPinLen);
    CHECK_RV(rv, "Login");
    rv = funcList->C_DestroyObject(session, twoHandle);
    CHECK_RV(rv, "Destroy the key after a login");
    CHECK(record_dead(twoKeyType, ID_KEY) && record_dead(twoKeyType, ID_OTHER),
          "No state left");
    two_close(session);

    /* Without the other object, no login is needed. */
    twoPublic = 1;
    ret = two_setup(0, 0);
    twoPublic = 0;
    if (ret != 0 || two_open(&session, priv) != 0)
        return -1;
    rv = funcList->C_Logout(session);
    CHECK_RV(rv, "Logout");
    rv = funcList->C_DestroyObject(session, priv[1]);
    CHECK_RV(rv, "Destroy the one that does not sign");
    CHECK(record_is(twoKeyType, ID_OTHER, &twoKey) &&
          record_dead(twoKeyType, ID_KEY), "The key moved");
    rv = funcList->C_DestroyObject(session, priv[0]);
    CHECK_RV(rv, "Destroy the key");
    CHECK(record_dead(twoKeyType, ID_OTHER), "No state left");
    two_close(session);
    return 0;
}

/* Three objects with one key's state, as two such resets can leave. The one
 * further on, neither the newest nor the oldest, signs, but not while either
 * of the others can't be cleared. */
static int three_records_test(int destroyFirst, int keepId)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE priv[2], newKey, found[4];
    CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE tmpl = { CKA_CLASS, &privClass, sizeof(privClass) };
    CK_ULONG i, id, cnt = 0;

    if (two_setup(0, 0) != 0 || two_open(&session, priv) != 0)
        return -1;
    rv = two_gen(session, &newKey);
    CHECK_RV(rv, "Create a third key");
    two_close(session);
    for (id = ID_OTHER; id <= ID_KEY + 1; id++) {
        CHECK(record_put(WOLFPKCS11_STORE_OBJECT, id, &twoObj) &&
              record_put(twoKeyType, id, (id == ID_KEY) ? &twoKeyAhead :
                         &twoKey), "Lay out the records");
    }
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize after a reset");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session after a reset");
    rv = funcList->C_FindObjectsInit(session, &tmpl, 1);
    CHECK_RV(rv, "Find init");
    rv = funcList->C_FindObjects(session, found, 4, &cnt);
    CHECK_RV(rv, "Find the private keys");
    (void)funcList->C_FindObjectsFinal(session);
    CHECK(cnt == 3 && found[1] == twoHandle && found[0] != found[1] &&
          found[1] != found[2] && found[0] != found[2],
          "Three keys with their own handles");
    i = 0;
    if (destroyFirst) {
        rv = funcList->C_DestroyObject(session, found[i++]);
        CHECK_RV(rv, "Destroy one that does not sign");
        CHECK(record_is(twoKeyType, ID_OTHER, &twoKey), "Other record kept");
    }
    if (keepId >= 0) {
        failKeepHssId = keepId;
        CHECK(two_sign(session, found[1]) == -1, "No sign with a state left");
        rv = funcList->C_DestroyObject(session, found[1]);
        CHECK(rv == CKR_FUNCTION_FAILED, "Nor a destroy");
        CHECK(record_is(twoKeyType, keepId, &twoKey), "State still there");
        failKeepHssId = -1;
    }
    for (; i < cnt; i++) {
        CHECK(two_sign(session, found[i]) == ((i == 1) ? 2 : -1),
              "Only the one further on signs");
    }
    for (id = ID_OTHER; id <= ID_KEY + 1; id++) {
        CHECK(record_dead(twoKeyType, id) == (id != ID_KEY),
              "Only that state is left");
    }
    two_close(session);
    return 0;
}
#endif /* WOLFPKCS11_LMS_PRIVATE */
#endif

int main(int argc, char* argv[])
{
#ifdef RUN_TEST
    int ret;
    int i = 0;

    (void)argc;
    (void)argv;
    (void)i;

#ifdef WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT
    printf("Custom store test (close with commit status)\n");
#else
    printf("Custom store test (close only)\n");
#endif
    ret = custom_store_test();
    if (ret == 0)
        ret = so_pin_store_fail_test();
#if defined(WOLFPKCS11_LMS_PRIVATE) && \
    defined(WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT)
    if (ret == 0)
        ret = hss_store_test();
    if (ret == 0)
        ret = hss_lost_record_test();
    if (ret == 0)
        ret = hss_clear_remove_test(0);
    if (ret == 0)
        ret = hss_clear_remove_test(1);
    if (ret == 0)
        ret = hss_failed_move_keygen_test();
    if (ret == 0)
        ret = hss_read_open_fail_test();
#endif
#if defined(WOLFPKCS11_XMSS_PRIVATE) && \
    defined(WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT)
    if (ret == 0)
        ret = xmss_store_test();
#endif
#if (defined(WOLFPKCS11_LMS_PRIVATE) || defined(WOLFPKCS11_XMSS_PRIVATE)) && \
    defined(WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT)
#ifdef WOLFPKCS11_LMS_PRIVATE
    for (i = 0; ret == 0 && i < 3 * TWO_KINDS; i++)
        ret = two_records_test(0, i % TWO_KINDS, i / TWO_KINDS);
    if (ret == 0)
        ret = two_records_keep_test();
    if (ret == 0)
        ret = two_records_damaged_test(0);
    if (ret == 0)
        ret = two_records_damaged_test(1);
    if (ret == 0)
        ret = three_records_test(0, -1);
    if (ret == 0)
        ret = three_records_test(1, -1);
    if (ret == 0)
        ret = three_records_test(0, ID_KEY + 1);
    if (ret == 0)
        ret = three_records_test(0, ID_OTHER);
    if (ret == 0)
        ret = two_records_no_login_test(0, 0);
    if (ret == 0)
        ret = two_records_no_login_test(1, 0);
    if (ret == 0)
        ret = two_records_no_login_test(1, 1);
#ifdef HAVE_ECC
    if (ret == 0)
        ret = two_records_ec_test();
#endif
    if (ret == 0)
        ret = two_records_handle_test(0);
    if (ret == 0)
        ret = two_records_handle_test(1);
#endif
#ifdef WOLFPKCS11_XMSS_PRIVATE
    for (i = 0; ret == 0 && i < 3; i++)
        ret = two_records_test(1, TWO_SAME, i);
#endif
#endif
    store_free();
    if (ret == 0)
        printf("All tests passed!\n");
    return (ret == 0) ? 0 : 1;
#else
    (void)argc;
    (void)argv;
    printf("Test not built for this configuration\n");
    return 77;
#endif
}
