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
 * reading, is not closed. With HAVE_ECC both also check, against a store with
 * room for a set number of records, that a token still loads after a reset
 * when a create or a destroy runs out of room.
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
static int hssRemoveCnt;        /* Removes of HSS key records tried */
static int rejectReserved;       /* Remove fails for reserved types */
static int storeLimit = STORE_RECORDS; /* Records the store has room for */
static int storeOff;            /* Nothing more is stored, as after a reset */
static int noRoomType = -1;     /* Type the store has no room for more of */
static int noRoomCnt;           /* New records refused for their type */
static int failTokenCnt;        /* Opens for writing the token record still
                                 * to fail */
static int failObjectCnt;       /* Commits of object records still to fail */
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

static int store_used(void)
{
    int i;
    int cnt = 0;

    for (i = 0; i < STORE_RECORDS; i++)
        cnt += records[i].used;
    return cnt;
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
        else if (commitCnt++ == failCommitAt) {
            /* As a failed flash commit: the record keeps its old data. */
            injectCnt++;
            ret = failCommitCode;
        }
        else if (handle->type == WOLFPKCS11_STORE_OBJECT &&
                failObjectCnt > 0) {
            failObjectCnt--;
            injectCnt++;
            ret = STORE_FAIL_E;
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
    if (!read && storeOff)
        return STORE_FAIL_E;
    if (!read && type == WOLFPKCS11_STORE_TOKEN && failTokenCnt > 0) {
        failTokenCnt--;
        injectCnt++;
        /* As a store that empties a record before it is written again. */
        if (rec != NULL)
            rec->len = 0;
        return STORE_FAIL_E;
    }
    /* Only a new record takes up room. */
    if (!read && rec == NULL && type == noRoomType) {
        noRoomCnt++;
        return STORE_FAIL_E;
    }
    if (!read && rec == NULL && store_used() >= storeLimit)
        return STORE_FAIL_E;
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

    if (storeOff)
        return STORE_FAIL_E;
    if (type == WOLFPKCS11_STORE_HSSKEY_PRIV)
        hssRemoveCnt++;
    if (removeCnt++ == failRemoveAt ||
            (type == WOLFPKCS11_STORE_HSSKEY_PRIV &&
             (int)id2 == failRemoveHssId)) {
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

    /* objY's data record is written, then its object record does not open. */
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

#if defined(HAVE_ECC) || (defined(WOLFPKCS11_LMS_PRIVATE) && \
    defined(WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT))
/* Find the token objects of a class. With an id of 0 or more only those that
 * have it. Returns the number found, or -1 on error. */
static int find_class(CK_SESSION_HANDLE session, CK_OBJECT_CLASS objClass,
    int id, CK_OBJECT_HANDLE* found, int max)
{
    byte idByte = (byte)id;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_TOKEN, &ckTrue,   sizeof(ckTrue)   },
        { CKA_CLASS, &objClass, sizeof(objClass) },
        { CKA_ID,    &idByte,   sizeof(idByte)   },
    };
    CK_ULONG cnt = 0;
    CK_RV rv;

    rv = funcList->C_FindObjectsInit(session, tmpl, (id < 0) ? 2 : 3);
    if (rv == CKR_OK) {
        rv = funcList->C_FindObjects(session, found, (CK_ULONG)max, &cnt);
        (void)funcList->C_FindObjectsFinal(session);
    }
    return (rv == CKR_OK) ? (int)cnt : -1;
}

static void full_store_end(void)
{
    (void)funcList->C_Finalize(NULL);
    storeLimit = STORE_RECORDS;
}

#endif

#ifdef HAVE_ECC
/* EC key pairs on the token of the full store tests. */
#define FULL_PAIRS          4
/* Records of that token: its own, and two for each of its objects, which are
 * an AES key and the EC key pairs. */
#define FULL_RECORDS        (1 + 2 * (1 + 2 * FULL_PAIRS))

static CK_RV gen_aes(CK_SESSION_HANDLE session)
{
    CK_MECHANISM mech = { CKM_AES_KEY_GEN, NULL, 0 };
    CK_ULONG keyLen = 32;
    CK_OBJECT_HANDLE key;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_TOKEN,     &ckTrue, sizeof(ckTrue) },
        { CKA_ENCRYPT,   &ckTrue, sizeof(ckTrue) },
        { CKA_VALUE_LEN, &keyLen, sizeof(keyLen) },
    };

    return funcList->C_GenerateKey(session, &mech, tmpl,
        sizeof(tmpl) / sizeof(tmpl[0]), &key);
}

static CK_RV gen_ecc(CK_SESSION_HANDLE session, byte id, CK_OBJECT_HANDLE* pub)
{
    CK_MECHANISM mech = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };
    static byte p256[] = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
                           0x01, 0x07 };
    CK_OBJECT_HANDLE priv;
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_TOKEN,     &ckTrue, sizeof(ckTrue) },
        { CKA_VERIFY,    &ckTrue, sizeof(ckTrue) },
        { CKA_EC_PARAMS, p256,    sizeof(p256)   },
        { CKA_ID,        &id,     sizeof(id)     },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_TOKEN, &ckTrue, sizeof(ckTrue) },
        { CKA_SIGN,  &ckTrue, sizeof(ckTrue) },
        { CKA_ID,    &id,     sizeof(id)     },
    };

    return funcList->C_GenerateKeyPair(session, &mech, pubTmpl,
        sizeof(pubTmpl) / sizeof(pubTmpl[0]), privTmpl,
        sizeof(privTmpl) / sizeof(privTmpl[0]), pub, &priv);
}

/* Provision a token holding an AES key and then the EC key pairs, in a store
 * with room for the given number of records. Returns the oldest EC public
 * key, which has store id 1. */
static int full_store_setup(int limit, CK_SESSION_HANDLE* session,
    CK_OBJECT_HANDLE* oldestPub)
{
    CK_RV rv;
    CK_OBJECT_HANDLE pub;
    byte i;

    store_free();
    storeLimit = limit;
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = provision();
    CHECK_RV(rv, "Provision token");
    rv = open_user_session(session);
    CHECK_RV(rv, "Open user session");
    rv = gen_aes(*session);
    CHECK_RV(rv, "Generate AES key");
    for (i = 0; i < FULL_PAIRS; i++) {
        rv = gen_ecc(*session, i, &pub);
        CHECK_RV(rv, "Generate EC key pair");
        if (i == 0)
            *oldestPub = pub;
    }
    CHECK(store_used() == FULL_RECORDS, "Records of the token");
    return 0;
}

/* Reset: nothing more reaches the store, and the token is loaded again. It
 * must hold the given objects, every EC private key must sign for its public
 * key, and the store must hold no other records. */
static int reset_and_check(CK_SESSION_HANDLE* session, int pubs, int secrets)
{
    CK_RV rv;
    CK_MECHANISM mech = { CKM_ECDSA, NULL, 0 };
    CK_OBJECT_HANDLE found[16];
    CK_OBJECT_HANDLE priv;
    byte hash[32];
    byte sig[64];
    CK_ULONG sigLen;
    int verified = 0;
    int i;

    storeOff = 1;
    (void)funcList->C_Finalize(NULL);
    storeOff = 0;
    noRoomType = -1;
    failTokenCnt = 0;

    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize after a reset");
    rv = open_user_session(session);
    CHECK_RV(rv, "Open user session after a reset");
    CHECK(find_class(*session, CKO_PUBLIC_KEY, -1, found, 16) == pubs,
          "Public keys after a reset");
    CHECK(find_class(*session, CKO_PRIVATE_KEY, -1, found, 16) == FULL_PAIRS,
          "Private keys after a reset");
    CHECK(find_class(*session, CKO_SECRET_KEY, -1, found, 16) == secrets,
          "Secret keys after a reset");
    CHECK(store_used() == 1 + 2 * (pubs + FULL_PAIRS + secrets),
          "No records left behind");

    XMEMSET(hash, 0x5a, sizeof(hash));
    for (i = 0; i < FULL_PAIRS; i++) {
        CHECK(find_class(*session, CKO_PRIVATE_KEY, i, &priv, 1) == 1,
              "Private key of the pair");
        rv = funcList->C_SignInit(*session, &mech, priv);
        CHECK_RV(rv, "Sign init");
        sigLen = sizeof(sig);
        rv = funcList->C_Sign(*session, hash, sizeof(hash), sig, &sigLen);
        CHECK_RV(rv, "Sign");
        if (find_class(*session, CKO_PUBLIC_KEY, i, found, 1) == 1) {
            rv = funcList->C_VerifyInit(*session, &mech, found[0]);
            CHECK_RV(rv, "Verify init");
            rv = funcList->C_Verify(*session, hash, sizeof(hash), sig, sigLen);
            CHECK_RV(rv, "Verify");
            verified++;
        }
    }
    CHECK(verified == pubs, "Public keys verify");
    return 0;
}

/* An object that finds room for only one of its records is not added and
 * leaves none behind, and a destroy after it works, whether or not the token
 * was loaded again in between. */
static int full_store_add_test(int reset)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub;

    if (full_store_setup(FULL_RECORDS + 1, &session, &pub) != 0)
        return -1;
    rv = gen_aes(session);
    CHECK(rv == CKR_FUNCTION_FAILED, "Create fails in a full store");
    CHECK(store_used() == FULL_RECORDS, "Failed create leaves no record");
    if (reset) {
        if (reset_and_check(&session, FULL_PAIRS, 1) != 0)
            return -1;
        CHECK(find_class(session, CKO_PUBLIC_KEY, 0, &pub, 1) == 1,
              "Oldest public key");
        rv = gen_aes(session);
        CHECK(rv == CKR_FUNCTION_FAILED, "Create fails after a reset");
    }
    /* Again, as the first failure leaves a full store pass pending. */
    rv = gen_aes(session);
    CHECK(rv == CKR_FUNCTION_FAILED, "Create fails again");
    CHECK(store_used() == FULL_RECORDS, "Failed create leaves no record");

    rv = funcList->C_DestroyObject(session, pub);
    CHECK_RV(rv, "Destroy after a failed create");
    if (reset_and_check(&session, FULL_PAIRS - 1, 1) != 0)
        return -1;
    rv = gen_aes(session);
    CHECK_RV(rv, "Create in the room of the destroyed object");
    if (reset_and_check(&session, FULL_PAIRS - 1, 2) != 0)
        return -1;
    full_store_end();
    return 0;
}

/* With no room for any record, a destroy whose object is replaced by one of
 * another store type uses the room of the destroyed object. */
static int full_store_destroy_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub;

    if (full_store_setup(FULL_RECORDS, &session, &pub) != 0)
        return -1;
    rv = funcList->C_DestroyObject(session, pub);
    CHECK_RV(rv, "Destroy in a full store");
    if (reset_and_check(&session, FULL_PAIRS - 1, 1) != 0)
        return -1;
    full_store_end();
    return 0;
}

/* A destroy that finds no room for the object that takes the freed id, even
 * in place of the destroyed one, fails and leaves a token that loads. So does
 * a create after it, which would otherwise write over records in use. */
static int no_room_destroy_test(int create)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub;

    if (full_store_setup(FULL_RECORDS + 2, &session, &pub) != 0)
        return -1;
    noRoomType = WOLFPKCS11_STORE_ECCKEY_PRIV;
    noRoomCnt = 0;
    rv = funcList->C_DestroyObject(session, pub);
    CHECK(rv == CKR_FUNCTION_FAILED, "Destroy without room fails");
    CHECK(noRoomCnt == 2, "Tried again in place of the destroyed object");
    if (create) {
        rv = gen_aes(session);
        CHECK(rv == CKR_FUNCTION_FAILED, "Create after a failed destroy");
    }
    /* The destroy did not reach the store. */
    if (reset_and_check(&session, FULL_PAIRS, 1) != 0)
        return -1;

    /* Once there is room, the next store finishes the destroy. */
    CHECK(find_class(session, CKO_PUBLIC_KEY, 0, &pub, 1) == 1,
          "Oldest public key");
    noRoomType = WOLFPKCS11_STORE_ECCKEY_PRIV;
    rv = funcList->C_DestroyObject(session, pub);
    noRoomType = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Destroy without room fails");
    rv = gen_aes(session);
    CHECK_RV(rv, "Create once there is room");
    if (reset_and_check(&session, FULL_PAIRS - 1, 2) != 0)
        return -1;
    full_store_end();
    return 0;
}

/* A create whose token record fails to be written puts the previous one back
 * and removes the new object's records. When it cannot, the next store does
 * both. */
static int token_record_fail_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub;

    if (full_store_setup(STORE_RECORDS, &session, &pub) != 0)
        return -1;
    failTokenCnt = 1;
    rv = gen_aes(session);
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed token record fails the create");
    CHECK(failTokenCnt == 0, "Token record failed");
    if (reset_and_check(&session, FULL_PAIRS, 1) != 0)
        return -1;

    failTokenCnt = 100;
    rv = gen_aes(session);
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed token record fails the create");
    failTokenCnt = 0;
    rv = gen_ecc(session, FULL_PAIRS, &pub);
    CHECK_RV(rv, "Create once the token record can be written");
    rv = funcList->C_DestroyObject(session, pub);
    CHECK_RV(rv, "Destroy the new public key");
    CHECK(find_class(session, CKO_PRIVATE_KEY, FULL_PAIRS, &pub, 1) == 1,
          "New private key");
    rv = funcList->C_DestroyObject(session, pub);
    CHECK_RV(rv, "Destroy the new private key");
    if (reset_and_check(&session, FULL_PAIRS, 1) != 0)
        return -1;
    full_store_end();
    return 0;
}
#endif /* HAVE_ECC */

#endif /* RUN_TEST */

#if defined(WOLFPKCS11_LMS_PRIVATE) && \
    defined(WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT)
static int hssLeaf = -1;        /* Leaf of the last HSS signature */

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
    /* A key of one level: [u32 0][u32 leaf]... */
    if (rv == CKR_OK)
        hssLeaf = (sig[6] << 8) | sig[7];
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

    /* The key moves into id 0: an empty key record, its object record, its
     * key record and the old record's overwrite commit, then the token record
     * does not. */
    injected = injectCnt;
    failCommitAt = commitCnt + 4;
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

/* A record-less HSS key moved into a destroyed HSS key's id fails the pass
 * while that key's record cannot be removed, so it never signs from it. */
static int hss_clear_remove_test(void)
{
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

    failRemoveHssId = 1;
    rv = funcList->C_DestroyObject(session, privD);
    failRemoveHssId = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed remove fails the destroy");
    rv = create_obj(session, "hssClearNew");
    CHECK_RV(rv, "Create redoes the pass");
    CHECK(store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, 1) == NULL,
          "Destroyed key's record removed");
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

    /* A failed commit would only fail the first of the two tries. */
    noRoomType = WOLFPKCS11_STORE_HSSKEY_PRIV;
    rv = destroy_obj(session, "hssMoveOld");
    noRoomType = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "No room for its record fails the move");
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

/* Generate an HSS key pair on the token with a CKA_ID. */
static CK_RV hss_gen(CK_SESSION_HANDLE session, byte id,
    CK_OBJECT_HANDLE* priv)
{
    CK_OBJECT_HANDLE pub;
    CK_ULONG levels = 1;
    CK_ULONG lmsType = CKL_LMS_SHA256_M32_H5;
    CK_ULONG lmotsType = CKL_LMOTS_SHA256_N32_W4;
    CK_MECHANISM mech = { CKM_HSS_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_TOKEN, &ckTrue, sizeof(ckTrue) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_TOKEN, &ckTrue, sizeof(ckTrue) },
        { CKA_ID,    &id,     sizeof(id)     },
        { CKA_HSS_LEVELS,      &levels, sizeof(levels) },
        { CKA_HSS_LMS_TYPES,   &lmsType, sizeof(lmsType) },
        { CKA_HSS_LMOTS_TYPES, &lmotsType, sizeof(lmotsType) },
    };

    return funcList->C_GenerateKeyPair(session, &mech, pubTmpl,
        sizeof(pubTmpl) / sizeof(pubTmpl[0]), privTmpl,
        sizeof(privTmpl) / sizeof(privTmpl[0]), &pub, priv);
}

/* Start on an empty store, with a provisioned token. */
static int hss_room_setup(CK_SESSION_HANDLE* session)
{
    CK_RV rv;

    store_free();
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = provision();
    CHECK_RV(rv, "Provision token");
    rv = open_user_session(session);
    CHECK_RV(rv, "Open user session");
    return 0;
}

/* Reset as reset_and_check() does. The HSS key with the CKA_ID must sign with
 * the leaf after the last one used. */
static int hss_reset_and_sign(CK_SESSION_HANDLE* session, byte id,
    CK_OBJECT_HANDLE* priv)
{
    CK_RV rv;
    int leaf = hssLeaf;

    storeOff = 1;
    (void)funcList->C_Finalize(NULL);
    storeOff = 0;
    noRoomType = -1;
    failObjectCnt = 0;

    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize after a reset");
    rv = open_user_session(session);
    CHECK_RV(rv, "Open user session after a reset");
    CHECK(find_class(*session, CKO_PRIVATE_KEY, id, priv, 1) == 1,
          "Find the HSS key after a reset");
    rv = hss_sign(*session, *priv);
    CHECK_RV(rv, "HSS sign after a reset");
    CHECK(hssLeaf == leaf + 1, "Next leaf used after a reset");
    return 0;
}

/* A destroy that can't store the object record of the HSS key it moves, on
 * either try, leaves the key's state where the stored token names it. */
static int hss_move_object_fail_test(int full)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE priv;
    int used;

    if (hss_room_setup(&session) != 0)
        return -1;
    rv = create_obj(session, "hssObjOld");
    CHECK_RV(rv, "Create the object at id 0");
    rv = hss_gen(session, 1, &priv);
    CHECK_RV(rv, "HSS keygen");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign");
    used = store_used();

    /* With no room the first try doesn't get as far as the object record. */
    if (full)
        storeLimit = used;
    failObjectCnt = full ? 1 : 2;
    rv = destroy_obj(session, "hssObjOld");
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed object record fails the destroy");
    CHECK(failObjectCnt == 0, "Object record failed on both tries");
    CHECK(store_used() == used, "Failed destroy leaves no record");
    if (hss_reset_and_sign(&session, 1, &priv) != 0)
        return -1;
    CHECK(find_obj(session, "hssObjOld") == 1, "Object still there");

    rv = destroy_obj(session, "hssObjOld");
    CHECK_RV(rv, "Destroy moves the HSS key");
    CHECK(store_used() == used - 2, "Records of the destroyed object gone");
    if (hss_reset_and_sign(&session, 1, &priv) != 0)
        return -1;
    CHECK(find_obj(session, "hssObjOld") == 0, "Object gone");
    full_store_end();
    return 0;
}

/* With no room for the HSS key's record at the freed id, nothing in use is
 * written over, so the token loads even when the destroyed object's record
 * can't be removed to make room. */
static int hss_move_refused_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE priv;

    if (hss_room_setup(&session) != 0)
        return -1;
    rv = create_obj(session, "hssRefOld");
    CHECK_RV(rv, "Create the object at id 0");
    rv = hss_gen(session, 1, &priv);
    CHECK_RV(rv, "HSS keygen");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign");

    storeLimit = store_used();
    failRemoveAt = removeCnt;
    rv = destroy_obj(session, "hssRefOld");
    failRemoveAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Destroy without room fails");
    if (hss_reset_and_sign(&session, 1, &priv) != 0)
        return -1;
    CHECK(find_obj(session, "hssRefOld") == 1, "Object still there");
    full_store_end();
    return 0;
}

/* The same when the destroyed object is an HSS key too, whose record the
 * moved one's would replace. */
static int hss_replace_object_fail_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE old, priv;

    if (hss_room_setup(&session) != 0)
        return -1;
    rv = hss_gen(session, 1, &old);
    CHECK_RV(rv, "HSS keygen of the destroyed key");
    rv = hss_gen(session, 2, &priv);
    CHECK_RV(rv, "HSS keygen of the moved key");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign");

    failObjectCnt = 1;
    rv = funcList->C_DestroyObject(session, old);
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed object record fails the destroy");
    CHECK(failObjectCnt == 0, "Object record failed");
    if (hss_reset_and_sign(&session, 2, &priv) != 0)
        return -1;
    full_store_end();
    return 0;
}

/* A destroy of an HSS key that finds no room for the object that takes its
 * id, even in place of the key's record, puts the key's state back. */
static int hss_no_room_destroy_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE priv;
    int used;

    if (hss_room_setup(&session) != 0)
        return -1;
    rv = hss_gen(session, 1, &priv);
    CHECK_RV(rv, "HSS keygen");
    rv = create_obj(session, "hssRoomNew");
    CHECK_RV(rv, "Create the object that is moved");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign");
    used = store_used();

    storeLimit = used;
    noRoomType = WOLFPKCS11_STORE_DATA;
    noRoomCnt = 0;
    rv = funcList->C_DestroyObject(session, priv);
    CHECK(rv == CKR_FUNCTION_FAILED, "Destroy without room fails");
    CHECK(noRoomCnt == 2, "Tried again in place of the HSS key");
    CHECK(store_used() == used, "Failed destroy leaves no record");
    if (hss_reset_and_sign(&session, 1, &priv) != 0)
        return -1;

    rv = funcList->C_DestroyObject(session, priv);
    CHECK_RV(rv, "Destroy in a full store");
    CHECK(store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, 1) == NULL,
          "State of the destroyed key gone");
    CHECK(store_used() == used - 2, "Records of the destroyed key gone");
    CHECK(find_obj(session, "hssRoomNew") == 1, "Moved object still there");
    full_store_end();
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
    failCommitAt = commitCnt + 4;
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

int main(int argc, char* argv[])
{
#ifdef RUN_TEST
    int ret;

    (void)argc;
    (void)argv;

#ifdef WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT
    printf("Custom store test (close with commit status)\n");
#else
    printf("Custom store test (close only)\n");
#endif
    ret = custom_store_test();
    if (ret == 0)
        ret = so_pin_store_fail_test();
#ifdef HAVE_ECC
    if (ret == 0)
        ret = full_store_add_test(0);
    if (ret == 0)
        ret = full_store_add_test(1);
    if (ret == 0)
        ret = full_store_destroy_test();
    if (ret == 0)
        ret = no_room_destroy_test(0);
    if (ret == 0)
        ret = no_room_destroy_test(1);
    if (ret == 0)
        ret = token_record_fail_test();
#endif
#if defined(WOLFPKCS11_LMS_PRIVATE) && \
    defined(WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT)
    if (ret == 0)
        ret = hss_store_test();
    if (ret == 0)
        ret = hss_lost_record_test();
    if (ret == 0)
        ret = hss_clear_remove_test();
    if (ret == 0)
        ret = hss_failed_move_keygen_test();
    if (ret == 0)
        ret = hss_read_open_fail_test();
    if (ret == 0)
        ret = hss_move_object_fail_test(0);
    if (ret == 0)
        ret = hss_move_object_fail_test(1);
    if (ret == 0)
        ret = hss_move_refused_test();
    if (ret == 0)
        ret = hss_replace_object_fail_test();
    if (ret == 0)
        ret = hss_no_room_destroy_test();
#endif
#if defined(WOLFPKCS11_XMSS_PRIVATE) && \
    defined(WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT)
    if (ret == 0)
        ret = xmss_store_test();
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
