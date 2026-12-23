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
 * when a create or a destroy runs out of room, or when any one of the store
 * calls of a destroy fails.
 */

#ifdef HAVE_CONFIG_H
    #include <wolfpkcs11/config.h>
#endif

#ifndef WOLFSSL_USER_SETTINGS
    #include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/memory.h>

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

/* The library allocates through hooks that the test can replace. */
#if defined(USE_WOLFSSL_MEMORY) && !defined(NO_WOLFSSL_MEMORY) && \
    !defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_DEBUG_MEMORY)
#define TEST_ALLOC_HOOKS
#endif

/* Store status codes, as in wolfpkcs11/internal.h. */
#define NOT_AVAILABLE_E     -4
/* Failure code of the store. The same value as PIN_INVALID_E, so a failed
 * create only reports CKR_FUNCTION_FAILED when the code is not passed on. */
#define STORE_FAIL_E        -1
/* No room for a new record (wolfpkcs11/store.h). */
#define STORE_FULL_E        -5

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
static int storeLimit = STORE_RECORDS; /* Records the store has room for */
static int storeOff;            /* Nothing more is stored, as after a reset */
static int noRoomType = -1;     /* Type the store has no room for more of */
static int noRoomCnt;           /* New records refused for their type */
static int writeOff;            /* No record opens for writing, but records
                                 * can still be removed */
static int failTokenCnt;        /* Opens for writing the token record still
                                 * to fail */
static int keepToken;           /* That failure leaves the record as it was */
static int failObjectCnt;       /* Commits of object records still to fail */
static int failObjectOpenCnt;   /* Opens for writing object records still to
                                 * fail */
static int failGrowCnt;         /* Records that have to grow still to be lost,
                                 * as when TPM NV has no room for them */
static int failLateCnt;         /* Commits still to fail once committed */
static int failHssWriteId = -1; /* HSS key record id whose commit fails */
static int failHssUndoId = -1;  /* As before, once the token record failed */
static int opCnt;               /* Changes tried: opens for writing, commits
                                 * and removes */
static int failOpAt = -1;       /* Change to fail, counted by opCnt */
static int failOpAgain = -1;    /* Changes after that to the next to fail */
static int failOpEmpties;       /* Those failures empty the record */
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

/* Whether this change to the store is the one to fail. */
static int store_fail_op(StoreRecord* rec)
{
    if (opCnt++ != failOpAt)
        return 0;
    injectCnt++;
    if (failOpAgain >= 0)
        failOpAt = opCnt + failOpAgain;
    failOpAgain = -1;
    if (rec != NULL && failOpEmpties)
        rec->len = 0;
    return 1;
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

    if (rec->commits > 0 && handle->len > rec->len && failGrowCnt > 0) {
        failGrowCnt--;
        injectCnt++;
        free(rec->data);
        XMEMSET(rec, 0, sizeof(*rec));
        return STORE_FULL_E;
    }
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
        else if (handle->type == WOLFPKCS11_STORE_OBJECT &&
                failObjectCnt > 0) {
            failObjectCnt--;
            injectCnt++;
            ret = STORE_FAIL_E;
        }
        else if (handle->type == WOLFPKCS11_STORE_HSSKEY_PRIV &&
                (int)handle->id2 == failHssWriteId) {
            StoreRecord* rec = store_find(handle->type, handle->id1,
                handle->id2);

            injectCnt++;
            if (rec != NULL && failOpEmpties)
                rec->len = 0;
            ret = STORE_FAIL_E;
        }
    #ifdef WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT
        else if (store_fail_op(store_find(handle->type, handle->id1,
                handle->id2))) {
            ret = STORE_FAIL_E;
        }
    #endif
        else {
            ret = store_commit(handle);
            if (failLateCnt > 0) {
                failLateCnt--;
                injectCnt++;
                ret = STORE_FAIL_E;
            }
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
    if (!read && (storeOff || writeOff || store_fail_op(rec)))
        return STORE_FAIL_E;
    if (!read && type == WOLFPKCS11_STORE_OBJECT && failObjectOpenCnt > 0) {
        failObjectOpenCnt--;
        injectCnt++;
        return STORE_FAIL_E;
    }
    if (!read && type == WOLFPKCS11_STORE_TOKEN && failTokenCnt > 0) {
        failTokenCnt--;
        injectCnt++;
        failHssWriteId = failHssUndoId;
        /* As a store that empties a record before it is written again. */
        if (rec != NULL && !keepToken)
            rec->len = 0;
        return STORE_FAIL_E;
    }
    /* Only a new record takes up room. */
    if (!read && rec == NULL && type == noRoomType) {
        noRoomCnt++;
        return STORE_FULL_E;
    }
    if (!read && rec == NULL && store_used() >= storeLimit)
        return STORE_FULL_E;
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

    if (storeOff || (rec != NULL && store_fail_op(NULL)))
        return STORE_FAIL_E;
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

static StoreRecord saved[STORE_RECORDS];

/* Copy the records from one store to another, in place of those there.
 * Returns 0 on success. */
static int records_copy(StoreRecord* to, const StoreRecord* from)
{
    int i;

    for (i = 0; i < STORE_RECORDS; i++) {
        free(to[i].data);
        to[i] = from[i];
        if (from[i].data != NULL) {
            to[i].data = (unsigned char*)malloc(from[i].len + 1);
            if (to[i].data == NULL)
                return -1;
            XMEMCPY(to[i].data, from[i].data, from[i].len);
        }
    }
    return 0;
}

#ifdef HAVE_ECC
/* Add a record that nothing names, as a reset can leave. */
static int store_leave(int type, CK_ULONG id)
{
    static unsigned char old[] = "left behind";
    void* store;

    if (wolfPKCS11_Store_Open(type, slot, id, 0, &store) != 0)
        return -1;
    (void)wolfPKCS11_Store_Write(store, old, sizeof(old));
    return store_close(store, 1);
}
#endif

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

    /* A destroy whose commit fails reports it, and the object stays. */
    failCommitAt = commitCnt;
    rv = destroy_obj(session, "objE");
    failCommitAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed commit fails the destroy");
    CHECK(find_obj(session, "objE") == 1, "Object still there");
    rv = destroy_obj(session, "objE");
    CHECK_RV(rv, "Destroy objE");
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

/* Reset: nothing more reaches the store, what made it fail is over, and the
 * token is loaded again. */
static int reset_token(CK_SESSION_HANDLE* session)
{
    CK_RV rv;

    storeOff = 1;
    (void)funcList->C_Finalize(NULL);
    storeOff = 0;
    writeOff = 0;
    noRoomType = -1;
    failTokenCnt = 0;
    failObjectCnt = 0;
    failObjectOpenCnt = 0;
    failGrowCnt = 0;
    failOpAt = -1;
    failOpAgain = -1;

    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize after a reset");
    rv = open_user_session(session);
    CHECK_RV(rv, "Open user session after a reset");
    return 0;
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

/* The newer of the two AES keys on the token, or CK_INVALID_HANDLE when there
 * are not two. */
static CK_OBJECT_HANDLE second_aes(CK_SESSION_HANDLE session)
{
    CK_OBJECT_HANDLE key[3];

    if (find_class(session, CKO_SECRET_KEY, -1, key, 3) != 2)
        return CK_INVALID_HANDLE;
    return (key[0] > key[1]) ? key[0] : key[1];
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

/* Encrypt a block with every secret key, when AES-CBC is there, and sign with
 * every EC private key, verifying with its public key when that is there too.
 * Counts the keys. */
static int check_keys(CK_SESSION_HANDLE session, int* pubs, int* privs,
    int* secrets)
{
    CK_RV rv;
    CK_MECHANISM ecdsa = { CKM_ECDSA, NULL, 0 };
#ifdef HAVE_AES_CBC
    byte iv[16];
    CK_MECHANISM cbc = { CKM_AES_CBC, iv, sizeof(iv) };
#endif
    CK_OBJECT_HANDLE found[16];
    CK_OBJECT_HANDLE priv;
    byte hash[32];
    byte sig[64];
    CK_ULONG len;
    int i;

    XMEMSET(hash, 0x5a, sizeof(hash));
    *pubs = find_class(session, CKO_PUBLIC_KEY, -1, found, 16);
    *privs = find_class(session, CKO_PRIVATE_KEY, -1, found, 16);
    *secrets = find_class(session, CKO_SECRET_KEY, -1, found, 16);
#ifdef HAVE_AES_CBC
    XMEMSET(iv, 0, sizeof(iv));
    for (i = 0; i < *secrets; i++) {
        rv = funcList->C_EncryptInit(session, &cbc, found[i]);
        CHECK_RV(rv, "Encrypt init");
        len = sizeof(sig);
        rv = funcList->C_Encrypt(session, hash, sizeof(hash), sig, &len);
        CHECK_RV(rv, "Encrypt");
    }
#endif
    for (i = 0; i <= FULL_PAIRS; i++) {
        if (find_class(session, CKO_PRIVATE_KEY, i, &priv, 1) != 1)
            continue;
        rv = funcList->C_SignInit(session, &ecdsa, priv);
        CHECK_RV(rv, "Sign init");
        len = sizeof(sig);
        rv = funcList->C_Sign(session, hash, sizeof(hash), sig, &len);
        CHECK_RV(rv, "Sign");
        if (find_class(session, CKO_PUBLIC_KEY, i, found, 1) == 1) {
            rv = funcList->C_VerifyInit(session, &ecdsa, found[0]);
            CHECK_RV(rv, "Verify init");
            rv = funcList->C_Verify(session, hash, sizeof(hash), sig, len);
            CHECK_RV(rv, "Verify");
        }
    }
    return 0;
}

/* Reset. The token must hold the given keys and every EC private key, which
 * must all work, and the store must hold no other records. */
static int reset_and_check(CK_SESSION_HANDLE* session, int pubs, int secrets)
{
    int gotPubs, gotPrivs, gotSecrets;

    if (reset_token(session) != 0 || check_keys(*session, &gotPubs, &gotPrivs,
            &gotSecrets) != 0) {
        return -1;
    }
    CHECK(gotPubs == pubs, "Public keys after a reset");
    CHECK(gotPrivs == FULL_PAIRS, "Private keys after a reset");
    CHECK(gotSecrets == secrets, "Secret keys after a reset");
    CHECK(store_used() == 1 + 2 * (pubs + FULL_PAIRS + secrets),
          "No records left behind");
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
 * in place of the destroyed one, fails and leaves the object where it was, in
 * memory too. So C_Finalize needs no room either, and with create of 1 other
 * creates and destroys go on working. */
static int no_room_destroy_test(int create)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub;
    int pubs, privs, secrets, commits;

    if (full_store_setup(FULL_RECORDS + 2, &session, &pub) != 0)
        return -1;
    noRoomType = WOLFPKCS11_STORE_ECCKEY_PRIV;
    noRoomCnt = 0;
    rv = funcList->C_DestroyObject(session, pub);
    CHECK(rv == CKR_FUNCTION_FAILED, "Destroy without room fails");
    CHECK(noRoomCnt == 2, "Tried again in place of the destroyed object");
    CHECK(check_keys(session, &pubs, &privs, &secrets) == 0 &&
          pubs == FULL_PAIRS && privs == FULL_PAIRS && secrets == 1,
          "Every object still there");
    commits = object_commits(0);
    if (create) {
        rv = gen_aes(session);
        CHECK_RV(rv, "Create after a failed destroy");
        rv = funcList->C_DestroyObject(session, second_aes(session));
        CHECK_RV(rv, "Destroy the newest object after a failed destroy");
        CHECK(object_commits(0) == commits, "Other records not stored again");
    }
    else {
        rv = funcList->C_Finalize(NULL);
        CHECK_RV(rv, "Finalize after a failed destroy");
        rv = pkcs11_init();
        CHECK_RV(rv, "Initialize");
        rv = open_user_session(&session);
        CHECK_RV(rv, "Open user session");
    }
    CHECK(noRoomCnt == 2, "Failed destroy not tried again");
    if (reset_and_check(&session, FULL_PAIRS, 1) != 0)
        return -1;

    /* The object can be destroyed with the same handle once there is room. */
    CHECK(find_class(session, CKO_PUBLIC_KEY, 0, &pub, 1) == 1,
          "Oldest public key");
    noRoomType = WOLFPKCS11_STORE_ECCKEY_PRIV;
    rv = funcList->C_DestroyObject(session, pub);
    noRoomType = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Destroy without room fails");
    rv = funcList->C_DestroyObject(session, pub);
    CHECK_RV(rv, "Destroy once there is room");
    if (reset_and_check(&session, FULL_PAIRS - 1, 1) != 0)
        return -1;
    full_store_end();
    return 0;
}

/* After a destroy that failed, C_Finalize with any one of its changes to the
 * store failing leaves a token that loads with every object. */
static int finalize_fail_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub;
    int i;

    if (full_store_setup(STORE_RECORDS, &session, &pub) != 0)
        return -1;
    (void)funcList->C_Finalize(NULL);
    CHECK(records_copy(saved, records) == 0, "Save the store");

    for (i = 0, injectCnt = 1; injectCnt != 0; i++) {
        CHECK(records_copy(records, saved) == 0, "Restore the store");
        rv = pkcs11_init();
        CHECK_RV(rv, "Initialize");
        rv = open_user_session(&session);
        CHECK_RV(rv, "Open user session");
        CHECK(find_class(session, CKO_PUBLIC_KEY, 0, &pub, 1) == 1,
              "Oldest public key");
        noRoomType = WOLFPKCS11_STORE_ECCKEY_PRIV;
        rv = funcList->C_DestroyObject(session, pub);
        noRoomType = -1;
        CHECK(rv == CKR_FUNCTION_FAILED, "Destroy without room fails");
        injectCnt = 0;
        failOpAt = opCnt + i;
        rv = funcList->C_Finalize(NULL);
        failOpAt = -1;
        CHECK((rv == CKR_OK) == (injectCnt == 0), "Finalize");
        rv = pkcs11_init();
        CHECK_RV(rv, "Initialize again");
        rv = open_user_session(&session);
        CHECK_RV(rv, "Open user session again");
        if (reset_and_check(&session, FULL_PAIRS, 1) != 0)
            return -1;
        (void)funcList->C_Finalize(NULL);
    }
    CHECK(i > FULL_RECORDS, "Every record failed");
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

/* Destroys of the token of full_store_setup(): the class and CKA_ID of the
 * object, and whether the newest object, the last EC private key, replaces one
 * of another store type. */
static const struct {
    CK_OBJECT_CLASS objClass;
    int id;
    const char* name;
} destroys[] = {
    { CKO_SECRET_KEY,  -1,             "AES key"           },
    { CKO_PUBLIC_KEY,  0,              "EC public key"     },
    { CKO_PRIVATE_KEY, 0,              "EC private key"    },
    { CKO_PRIVATE_KEY, FULL_PAIRS - 1, "newest object"     },
};

/* One run of destroy_fail_test(), with change i failing, and with j of 0 or
 * more another one j changes later. Returns the number of failures. */
static int destroy_fail_run(int d, int i, int j, int full, int empties,
    int carryOn)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE obj;
    CK_OBJECT_CLASS objClass;
    CK_ATTRIBUTE attr = { CKA_CLASS, &objClass, sizeof(objClass) };
    int pubs, privs, secrets, gone, kept;

    CHECK(records_copy(records, saved) == 0, "Restore the store");
    storeLimit = STORE_RECORDS;
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    CHECK(find_class(session, destroys[d].objClass, destroys[d].id, &obj, 1)
          == 1, "Object to destroy");
    if (full)
        storeLimit = FULL_RECORDS;
    injectCnt = 0;
    failOpEmpties = empties;
    failOpAgain = j;
    failOpAt = opCnt + i;
    rv = funcList->C_DestroyObject(session, obj);
    failOpAt = -1;
    failOpAgain = -1;
    failOpEmpties = 0;
    if (injectCnt == 0)
        CHECK_RV(rv, "Destroy");
    kept = funcList->C_GetAttributeValue(session, obj, &attr, 1) == CKR_OK;
    CHECK(!kept || rv == CKR_FUNCTION_FAILED, "Only a failed destroy keeps it");
    CHECK(check_keys(session, &pubs, &privs, &secrets) == 0 &&
          pubs + privs + secrets == 2 * FULL_PAIRS + kept,
          "Keys after the destroy");
    if (carryOn) {
        storeLimit = STORE_RECORDS;
        rv = gen_aes(session);
        CHECK_RV(rv, "Create after the destroy");
    }
    if (reset_token(&session) != 0 || check_keys(session, &pubs, &privs,
            &secrets) != 0) {
        return -1;
    }
    gone = 1 + 2 * FULL_PAIRS + carryOn - pubs - privs - secrets;
    CHECK(gone == !kept, "Object in the store when it is in memory");
    CHECK((destroys[d].objClass == CKO_PUBLIC_KEY || pubs == FULL_PAIRS) &&
          (destroys[d].objClass == CKO_PRIVATE_KEY || privs == FULL_PAIRS) &&
          (destroys[d].objClass == CKO_SECRET_KEY || secrets == 1 + carryOn),
          "Only the destroyed object is gone");
    CHECK((!carryOn && !kept) ||
          store_used() == 1 + 2 * (pubs + privs + secrets),
          "No records left behind");
    (void)funcList->C_Finalize(NULL);
    storeLimit = STORE_RECORDS;
    return injectCnt;
}

/* A destroy with any one of its changes to the store failing, or with twice
 * any two, leaves a token that loads, with every other key working. The object
 * is still there, in memory as in the store, unless only its old records could
 * not be removed. With carryOn, a create and not a reset follows, which leaves
 * no record behind. */
static int destroy_fail_test(int full, int empties, int carryOn, int twice)
{
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE obj;
    int d, i, j, ret;

    if (full_store_setup(STORE_RECORDS, &session, &obj) != 0)
        return -1;
    (void)funcList->C_Finalize(NULL);
    CHECK(records_copy(saved, records) == 0, "Save the store");

    for (d = 0; d < (int)(sizeof(destroys) / sizeof(destroys[0])); d++) {
        for (i = 0, ret = 1; ret > 0; i++) {
            j = twice ? 0 : -1;
            do {
                ret = destroy_fail_run(d, i, j, full, empties, carryOn);
                if (ret < 0) {
                    fprintf(stderr, "Destroy of %s, changes %d and %d fail\n",
                        destroys[d].name, i, j);
                    return -1;
                }
                j++;
            } while (ret == 2);
        }
        CHECK(i > 1, "Changes failed");
    }
    return 0;
}

/* A destroy in a store that takes no more writes but still removes records
 * removes none that the stored token names. */
static int write_off_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub;

    if (full_store_setup(STORE_RECORDS, &session, &pub) != 0)
        return -1;
    writeOff = 1;
    rv = funcList->C_DestroyObject(session, pub);
    CHECK(rv == CKR_FUNCTION_FAILED, "Destroy without writes fails");
    if (reset_and_check(&session, FULL_PAIRS, 1) != 0)
        return -1;
    full_store_end();
    return 0;
}

/* A change to a key that rewrites its key record too, whose object record then
 * fails, leaves the stored key as it was. With destroy of 1 a destroy fails
 * next, and the create after it still stores the change. */
static int change_fail_test(int destroy)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE key, pub;
    CK_ATTRIBUTE tmpl = { CKA_WRAP, &ckTrue, sizeof(ckTrue) };
    StoreRecord* rec;
    byte old[16];

    if (full_store_setup(STORE_RECORDS, &session, &pub) != 0)
        return -1;
    CHECK(find_class(session, CKO_SECRET_KEY, -1, &key, 1) == 1, "AES key");
    rec = store_find(WOLFPKCS11_STORE_SYMMKEY, slot, 0);
    CHECK(rec != NULL && rec->len > (int)sizeof(old), "AES key record");
    XMEMCPY(old, rec->data + rec->len - sizeof(old), sizeof(old));
    failObjectOpenCnt = 1;
    rv = funcList->C_SetAttributeValue(session, key, &tmpl, 1);
    /* The change is live, and stored by a later pass. */
    CHECK_RV(rv, "Change the key");
    CHECK(failObjectOpenCnt == 0, "Object record failed");
    if (destroy) {
        noRoomType = WOLFPKCS11_STORE_ECCKEY_PRIV;
        rv = funcList->C_DestroyObject(session, pub);
        noRoomType = -1;
        CHECK(rv == CKR_FUNCTION_FAILED, "Destroy without room fails");
        rv = gen_aes(session);
        CHECK_RV(rv, "Create after the failed destroy");
    }
    else {
        if (reset_and_check(&session, FULL_PAIRS, 1) != 0)
            return -1;
        CHECK(find_class(session, CKO_SECRET_KEY, -1, &key, 1) == 1, "AES key");
        rv = funcList->C_SetAttributeValue(session, key, &tmpl, 1);
        CHECK_RV(rv, "Change the key again");
    }
    rec = store_find(WOLFPKCS11_STORE_SYMMKEY, slot, 0);
    CHECK(XMEMCMP(old, rec->data + rec->len - sizeof(old), sizeof(old)) != 0,
          "Change rewrites the key record");
    if (reset_and_check(&session, FULL_PAIRS, 1 + destroy) != 0)
        return -1;
    full_store_end();
    return 0;
}

#ifdef WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT
/* A destroy whose replacement has a longer record, for which the store drops
 * the old one and then has no room, as TPM NV can, puts the object back. */
static int grow_fail_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    static const char* longName = "growNew, with a value longer";

    store_free();
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = provision();
    CHECK_RV(rv, "Provision token");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = create_obj(session, "growOld");
    CHECK_RV(rv, "Create the object at id 0");
    rv = create_obj(session, longName);
    CHECK_RV(rv, "Create the longer object");

    failGrowCnt = 1;
    rv = destroy_obj(session, "growOld");
    CHECK(rv == CKR_FUNCTION_FAILED, "Lost record fails the destroy");
    CHECK(failGrowCnt == 0, "Record lost");
    if (reset_token(&session) != 0)
        return -1;
    CHECK(find_obj(session, "growOld") == 1, "Destroyed object is back");
    CHECK(find_obj(session, longName) == 1, "Longer object still there");
    CHECK(store_used() == 5, "No records left behind");
    full_store_end();
    return 0;
}
#endif

/* Records left at the id after the last object, as by a reset, do not keep
 * their room. */
static int left_record_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub;

    if (full_store_setup(STORE_RECORDS, &session, &pub) != 0)
        return -1;
    (void)funcList->C_Finalize(NULL);
    CHECK(store_leave(WOLFPKCS11_STORE_DATA, 1 + 2 * FULL_PAIRS) == 0 &&
          store_leave(WOLFPKCS11_STORE_CERT, 2 + 2 * FULL_PAIRS) == 0,
          "Leave records");
    storeLimit = FULL_RECORDS + 2;
    if (reset_token(&session) != 0)
        return -1;
    rv = gen_aes(session);
    CHECK_RV(rv, "Create in the room of the records left");
    if (reset_and_check(&session, FULL_PAIRS, 2) != 0)
        return -1;
    full_store_end();
    return 0;
}

/* A create stores only its own records and the token's, right after a load
 * too, and removes the records it could not remove as soon as it can. */
static int add_undo_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub;
    int commits;

    if (full_store_setup(STORE_RECORDS, &session, &pub) != 0 ||
            reset_and_check(&session, FULL_PAIRS, 1) != 0) {
        return -1;
    }
    commits = object_commits(0);
    rv = gen_aes(session);
    CHECK_RV(rv, "Create after a load");
    CHECK(object_commits(0) == commits, "Create leaves other records");

    /* The object record fails, then the key record can't be removed. */
    failObjectOpenCnt = 1;
    failRemoveAt = removeCnt + 1;
    rv = gen_aes(session);
    failRemoveAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed object record fails the create");
    CHECK(store_used() == FULL_RECORDS + 3, "Key record left");
    rv = gen_ecc(session, FULL_PAIRS, &pub);
    CHECK_RV(rv, "Create at the same id");
    rv = funcList->C_DestroyObject(session, pub);
    CHECK_RV(rv, "Destroy the new public key");
    CHECK(store_used() == FULL_RECORDS + 4, "Key record removed");
    full_store_end();
    return 0;
}

/* A destroy after one that neither reached storage nor could be undone, which
 * fails as well, leaves the stored token as it was and its object in place. */
static int second_destroy_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub, key;

    if (full_store_setup(STORE_RECORDS, &session, &pub) != 0)
        return -1;
    keepToken = 1;
    failTokenCnt = 100;
    rv = funcList->C_DestroyObject(session, pub);
    failTokenCnt = 0;
    keepToken = 0;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed token record fails the destroy");
    noRoomType = WOLFPKCS11_STORE_ECCKEY_PRIV;
    CHECK(find_class(session, CKO_SECRET_KEY, -1, &key, 1) == 1, "AES key");
    rv = funcList->C_DestroyObject(session, key);
    CHECK(rv == CKR_FUNCTION_FAILED, "Destroy without room fails");
    CHECK(find_class(session, CKO_SECRET_KEY, -1, &key, 1) == 1,
          "Second key still there");
    if (reset_and_check(&session, FULL_PAIRS, 1) != 0)
        return -1;
    full_store_end();
    return 0;
}

/* While the stored token may name an object that a destroy took off, a create
 * does not write over that object's records before the token is stored. */
static int unknown_token_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE obj;

    if (full_store_setup(STORE_RECORDS, &session, &obj) != 0)
        return -1;
    CHECK(find_class(session, CKO_PRIVATE_KEY, FULL_PAIRS - 1, &obj, 1) == 1,
          "Newest object");
    /* The stored token stays as it is, but that is not known. */
    keepToken = 1;
    failTokenCnt = 100;
    rv = funcList->C_DestroyObject(session, obj);
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed token record fails the destroy");
    rv = gen_aes(session);
    keepToken = 0;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed token record fails the create");
    if (reset_and_check(&session, FULL_PAIRS, 1) != 0)
        return -1;
    full_store_end();
    return 0;
}

#ifndef WOLFPKCS11_NO_TIME
/* A destroy that can't get the stored token up to date first, after a failed
 * login count did not reach storage, leaves the object where it was. */
static int not_ready_destroy_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub, key;
    static byte badPin[] = "not-the-user-pin";

    if (full_store_setup(STORE_RECORDS, &session, &pub) != 0)
        return -1;
    rv = gen_aes(session);
    CHECK_RV(rv, "Create the newest object");
    rv = funcList->C_Logout(session);
    CHECK_RV(rv, "Logout");
    failTokenCnt = 100;
    rv = funcList->C_Login(session, CKU_USER, badPin, sizeof(badPin) - 1);
    CHECK(rv == CKR_PIN_INCORRECT, "Login with a wrong PIN");
    rv = funcList->C_Login(session, CKU_USER, userPin, userPinLen);
    CHECK_RV(rv, "Login");
    CHECK(failTokenCnt < 100, "Login count not stored");
    key = second_aes(session);
    failTokenCnt = 1;
    rv = funcList->C_DestroyObject(session, key);
    CHECK(rv == CKR_FUNCTION_FAILED && failTokenCnt == 0,
          "Failed token record fails the destroy");
    CHECK(second_aes(session) == key, "Object still there");

    rv = funcList->C_DestroyObject(session, key);
    CHECK_RV(rv, "Destroy once the token record can be written");
    CHECK(store_used() == FULL_RECORDS, "Records of the object gone");
    if (reset_and_check(&session, FULL_PAIRS, 1) != 0)
        return -1;
    full_store_end();
    return 0;
}

#endif

/* The records a destroy could not remove do not keep their room from a create
 * of another type of object. When they still can't be removed, a create that
 * has room works. */
static int purge_room_test(int fail)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub;

    if (full_store_setup(STORE_RECORDS, &session, &pub) != 0)
        return -1;
    rv = gen_aes(session);
    CHECK_RV(rv, "Create the object to destroy");
    /* Its object record is removed first. */
    failRemoveAt = removeCnt + 1;
    rv = funcList->C_DestroyObject(session, second_aes(session));
    failRemoveAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed remove fails the destroy");
    CHECK(store_used() == FULL_RECORDS + 1, "Key record left");

    if (fail)
        failOpAt = opCnt;
    else
        storeLimit = FULL_RECORDS + 2;
    injectCnt = 0;
    rv = create_obj(session, "purgeRoom");
    CHECK_RV(rv, "Create another type of object");
    CHECK(injectCnt == fail, "Remove failed");
    CHECK(store_used() == FULL_RECORDS + 2, "Key record removed");
    if (reset_token(&session) != 0)
        return -1;
    CHECK(find_obj(session, "purgeRoom") == 1, "New object after a reset");
    full_store_end();
    return 0;
}

/* A key pair whose private key finds no room is not added. When taking back the
 * public key fails too, the store still has it, and so has the token in memory.
 * The change to fail is counted from the start of the call. */
static int take_back_fail_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE pub;
    int i, kept, pubs, privs, secrets;
    int left = 0;

    if (full_store_setup(STORE_RECORDS, &session, &pub) != 0)
        return -1;
    (void)funcList->C_Finalize(NULL);
    CHECK(records_copy(saved, records) == 0, "Save the store");

    for (i = 0, injectCnt = 1; injectCnt != 0; i++) {
        CHECK(records_copy(records, saved) == 0, "Restore the store");
        rv = pkcs11_init();
        CHECK_RV(rv, "Initialize");
        rv = open_user_session(&session);
        CHECK_RV(rv, "Open user session");
        injectCnt = 0;
        noRoomType = WOLFPKCS11_STORE_ECCKEY_PRIV;
        failOpAt = opCnt + i;
        rv = gen_ecc(session, FULL_PAIRS, &pub);
        failOpAt = -1;
        noRoomType = -1;
        CHECK(rv != CKR_OK, "Key pair without room fails");
        CHECK(check_keys(session, &pubs, &privs, &secrets) == 0, "Keys");
        kept = pubs - FULL_PAIRS;
        CHECK((kept == 0 || kept == 1) && privs == FULL_PAIRS && secrets == 1,
              "At most the public key left");
        left += kept;
        if (reset_token(&session) != 0 || check_keys(session, &pubs, &privs,
                &secrets) != 0) {
            return -1;
        }
        CHECK(pubs == FULL_PAIRS + kept && privs == FULL_PAIRS && secrets == 1,
              "Same objects after a reset");
        (void)funcList->C_Finalize(NULL);
    }
    CHECK(left > 0, "Taking back the public key failed");
    full_store_end();
    return 0;
}
#endif /* HAVE_ECC */

#endif /* RUN_TEST */

/* Most a key record that holds no state has. */
#define DEAD_LEN        16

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

/* Generate an HSS key pair with a CKA_ID. The private key is a token object, as
 * it must be, and so is the public key when pubToken is CK_TRUE. */
static CK_RV hss_gen(CK_SESSION_HANDLE session, byte id, CK_BBOOL pubToken,
    CK_OBJECT_HANDLE* priv)
{
    CK_OBJECT_HANDLE pub;
    CK_ULONG levels = 1;
    CK_ULONG lmsType = CKL_LMS_SHA256_M32_H5;
    CK_ULONG lmotsType = CKL_LMOTS_SHA256_N32_W4;
    CK_MECHANISM mech = { CKM_HSS_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_TOKEN, &pubToken, sizeof(pubToken) },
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
 * pass failed to commit, when every other record of the pass committed, and
 * after the destroy is done again. */
static int hss_store_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE priv;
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
    rv = hss_gen(session, 1, CK_TRUE, &priv);
    CHECK_RV(rv, "HSS keygen");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign");

    /* The key moves into id 0: an empty key record, its object record, its
     * key record and the old record's overwrite commit, then the token record
     * does not, so the key goes back to id 2. */
    injected = injectCnt;
    failCommitAt = commitCnt + 4;
    rv = destroy_obj(session, "hssOld");
    failCommitAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed commit fails the destroy");
    CHECK(injectCnt == injected + 1, "Token record commit failed");
    CHECK(store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, 0) == NULL,
          "Key record at the new id removed");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign after the failed pass");
    rv = destroy_obj(session, "hssOld");
    CHECK_RV(rv, "Destroy again");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign after the move");
    CHECK(store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, 0) != NULL,
          "Key record stored at the new id");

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
    CK_OBJECT_HANDLE priv;

    store_free();
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = provision();
    CHECK_RV(rv, "Provision token");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = create_obj(session, "hssLostOld");
    CHECK_RV(rv, "Create the object at id 0");
    rv = hss_gen(session, 1, CK_TRUE, &priv);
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
    CK_OBJECT_HANDLE privD, privK;

    store_free();
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = provision();
    CHECK_RV(rv, "Provision token");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = hss_gen(session, 1, CK_TRUE, &privD);
    CHECK_RV(rv, "HSS keygen of the destroyed key");
    rv = hss_gen(session, 2, CK_TRUE, &privK);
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
    CK_OBJECT_HANDLE priv;

    store_free();
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = provision();
    CHECK_RV(rv, "Provision token");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = create_obj(session, "hssOpenOld");
    CHECK_RV(rv, "Create the object at id 0");
    rv = hss_gen(session, 1, CK_TRUE, &priv);
    CHECK_RV(rv, "HSS keygen");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign");

    failReadOpenHssId = 2;
    rv = destroy_obj(session, "hssOpenOld");
    failReadOpenHssId = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed open fails the move");
    CHECK(store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, 2) != NULL,
          "Key record kept at the old id");
    rv = destroy_obj(session, "hssOpenOld");
    CHECK_RV(rv, "Destroy once the record opens");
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
    CK_OBJECT_HANDLE priv, privN;

    store_free();
    rv = pkcs11_init();
    CHECK_RV(rv, "Initialize");
    rv = provision();
    CHECK_RV(rv, "Provision token");
    rv = open_user_session(&session);
    CHECK_RV(rv, "Open user session");
    rv = create_obj(session, "hssMoveOld");
    CHECK_RV(rv, "Create the object at id 0");
    rv = hss_gen(session, 1, CK_TRUE, &priv);
    CHECK_RV(rv, "HSS keygen");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign");

    /* A failed commit would only fail the first of the two tries. The object
     * can't be put back on either try, so it is gone from memory. */
    noRoomType = WOLFPKCS11_STORE_HSSKEY_PRIV;
    failObjectCnt = 2;
    rv = destroy_obj(session, "hssMoveOld");
    noRoomType = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "No room for its record fails the move");
    CHECK(failObjectCnt == 0 && find_obj(session, "hssMoveOld") == 0,
          "Object not put back");
    /* Only the new private key is a token object; it takes id 2. */
    rv = hss_gen(session, 2, CK_FALSE, &privN);
    CHECK_RV(rv, "HSS keygen over the old id");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "Moved key signs");

    (void)funcList->C_Logout(session);
    (void)funcList->C_CloseSession(session);
    (void)funcList->C_Finalize(NULL);
    return 0;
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

/* Reset the token. The HSS key with the CKA_ID must sign with
 * the leaf after the last one used. */
static int hss_reset_and_sign(CK_SESSION_HANDLE* session, byte id,
    CK_OBJECT_HANDLE* priv)
{
    CK_RV rv;
    int leaf = hssLeaf;

    if (reset_token(session) != 0)
        return -1;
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
    rv = hss_gen(session, 1, CK_TRUE, &priv);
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
    rv = hss_gen(session, 1, CK_TRUE, &priv);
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
    rv = hss_gen(session, 1, CK_TRUE, &old);
    CHECK_RV(rv, "HSS keygen of the destroyed key");
    rv = hss_gen(session, 2, CK_TRUE, &priv);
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
    rv = hss_gen(session, 1, CK_TRUE, &priv);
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

/* Token of two HSS keys, or one and a data object, of which the first is
 * destroyed and the second moves into its place. */
#define HSS_FOR_DATA        0
#define HSS_FOR_HSS         1
#define DATA_FOR_HSS        2

/* As destroy_fail_test() with HSS keys, each of which has signed once. After
 * the destroy those still there must sign with their next leaf. With carryOn
 * they sign before the reset too. */
static int hss_destroy_fail_test(int kind, int full, int empties, int carryOn)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE old = 0, priv = 0;
    int i, used, injected, kept;

    if (hss_room_setup(&session) != 0)
        return -1;
    if (kind == HSS_FOR_DATA) {
        rv = create_obj(session, "hssFail");
    }
    else {
        rv = hss_gen(session, 1, CK_FALSE, &old);
        if (rv == CKR_OK)
            rv = hss_sign(session, old);
    }
    CHECK_RV(rv, "Create the object at id 0");
    if (kind == DATA_FOR_HSS) {
        rv = create_obj(session, "hssFail");
    }
    else {
        rv = hss_gen(session, 2, CK_FALSE, &priv);
        if (rv == CKR_OK)
            rv = hss_sign(session, priv);
    }
    CHECK_RV(rv, "Create the object that is moved");
    (void)funcList->C_Finalize(NULL);
    CHECK(records_copy(saved, records) == 0, "Save the store");
    used = store_used();

    for (i = 0, injected = 1; injected; i++) {
        CHECK(records_copy(records, saved) == 0, "Restore the store");
        storeLimit = full ? used : STORE_RECORDS;
        rv = pkcs11_init();
        CHECK_RV(rv, "Initialize");
        rv = open_user_session(&session);
        CHECK_RV(rv, "Open user session");
        injectCnt = 0;
        failOpEmpties = empties;
        failOpAt = opCnt + i;
        if (kind == HSS_FOR_DATA) {
            rv = destroy_obj(session, "hssFail");
        }
        else {
            failOpAt = -1;
            CHECK(find_class(session, CKO_PRIVATE_KEY, 1, &old, 1) == 1,
                  "Key to destroy");
            failOpAt = opCnt + i;
            rv = funcList->C_DestroyObject(session, old);
        }
        failOpAt = -1;
        failOpEmpties = 0;
        injected = injectCnt;
        storeLimit = STORE_RECORDS;
        if (!injected)
            CHECK_RV(rv, "Destroy");
        kept = (kind == HSS_FOR_DATA) ? find_obj(session, "hssFail") :
            find_class(session, CKO_PRIVATE_KEY, 1, &old, 1);
        CHECK(kept == 0 || (kept == 1 && rv == CKR_FUNCTION_FAILED),
              "Only a failed destroy keeps the object");
        if (carryOn && kept && kind != HSS_FOR_DATA) {
            rv = hss_sign(session, old);
            CHECK_RV(rv, "Kept key signs");
            CHECK(hssLeaf == 1, "Next leaf of the kept key used");
        }
        hssLeaf = 0;
        if (carryOn && kind != DATA_FOR_HSS) {
            CHECK(find_class(session, CKO_PRIVATE_KEY, 2, &priv, 1) == 1,
                  "Moved key");
            rv = hss_sign(session, priv);
            CHECK_RV(rv, "Moved key signs");
            CHECK(hssLeaf == 1, "Next leaf used");
        }
        else if (carryOn) {
            rv = create_obj(session, "hssMore");
            CHECK_RV(rv, "Create after the destroy");
        }
        if (kind == DATA_FOR_HSS) {
            if (reset_token(&session) != 0)
                return -1;
            CHECK(find_obj(session, "hssFail") == 1, "Moved object");
        }
        else if (hss_reset_and_sign(&session, 2, &priv) != 0) {
            return -1;
        }
        CHECK(kept == ((kind == HSS_FOR_DATA) ? find_obj(session, "hssFail") :
              find_class(session, CKO_PRIVATE_KEY, 1, &old, 1)),
              "Object in the store when it is in memory");
        if (kept && kind != HSS_FOR_DATA) {
            rv = hss_sign(session, old);
            CHECK_RV(rv, "Kept key signs after a reset");
            CHECK(hssLeaf == 1 + carryOn, "Next leaf of the kept key used");
        }
        (void)funcList->C_Finalize(NULL);
    }
    CHECK(i > 1, "Changes failed");
    storeLimit = STORE_RECORDS;
    return 0;
}

/* When the state a moved HSS key left at its old id can't be overwritten, nor
 * the key put back there, the next store overwrites it. The key replaces a data
 * object, or another HSS key, with lost of 1 one whose record is missing. The
 * failures may empty the record they write. */
static int hss_retire_fail_test(int hss, int lost, int empties)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE old = 0, priv;
    StoreRecord* rec;

    if (hss_room_setup(&session) != 0)
        return -1;
    if (hss)
        rv = hss_gen(session, 2, CK_FALSE, &old);
    else
        rv = create_obj(session, "hssRetOld");
    CHECK_RV(rv, "Create the object at id 0");
    rv = hss_gen(session, 1, CK_FALSE, &priv);
    CHECK_RV(rv, "HSS keygen");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign");
    if (lost)
        CHECK(store_drop(WOLFPKCS11_STORE_HSSKEY_PRIV, 0), "Drop the record");

    failHssWriteId = 1;
    failOpEmpties = empties;
    if (hss)
        rv = funcList->C_DestroyObject(session, old);
    else
        rv = destroy_obj(session, "hssRetOld");
    failHssWriteId = -1;
    failOpEmpties = 0;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed overwrite fails the destroy");
    rec = store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, 1);
    CHECK(rec != NULL && (rec->len > 100) == !empties, "Record at the old id");

    if (!empties) {
        /* The state there goes only once the object record is stored. */
        failObjectCnt = 1;
        rv = create_obj(session, "hssRetNew");
        CHECK(rv == CKR_FUNCTION_FAILED, "Failed object record fails a create");
        rec = store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, 1);
        CHECK(rec != NULL && rec->len > 100, "State still at the old id");
    }

    /* Only the overwrite can clear it. */
    failRemoveHssId = 1;
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign moves the key");
    rec = store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, 1);
    CHECK(rec != NULL && rec->len < 100, "No state left at the old id");
    failRemoveHssId = -1;
    if (hss_reset_and_sign(&session, 1, &priv) != 0)
        return -1;
    full_store_end();
    return 0;
}

/* A destroyed HSS key that is put back over the key that replaced it has the
 * state of its last record, also when memory is behind that, or none when the
 * record is lost, before a reset as after it. */
static int hss_put_back_test(int lost, int reset)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE old, priv;

    if (hss_room_setup(&session) != 0)
        return -1;
    rv = hss_gen(session, 1, CK_FALSE, &old);
    CHECK_RV(rv, "HSS keygen of the destroyed key");
    rv = hss_gen(session, 2, CK_FALSE, &priv);
    CHECK_RV(rv, "HSS keygen of the moved key");
    rv = hss_sign(session, old);
    CHECK_RV(rv, "HSS sign");
    if (lost) {
        CHECK(store_drop(WOLFPKCS11_STORE_HSSKEY_PRIV, 0), "Drop the record");
    }
    else {
        failLateCnt = 1;
        rv = hss_sign(session, old);
        CHECK(rv != CKR_OK && failLateCnt == 0, "Failed commit fails the sign");
    }

    failTokenCnt = 1;
    rv = funcList->C_DestroyObject(session, old);
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed token record fails the destroy");
    if (reset && reset_token(&session) != 0)
        return -1;
    CHECK(find_class(session, CKO_PRIVATE_KEY, 1, &old, 1) == 1,
          "Destroyed key still there");
    rv = hss_sign(session, old);
    if (lost) {
        CHECK(rv == CKR_DEVICE_ERROR, "Key with a lost record does not sign");
    }
    else {
        CHECK_RV(rv, "Destroyed key signs");
        CHECK(hssLeaf == 2, "Leaf of the failed signature not used again");
    }
    CHECK(find_class(session, CKO_PRIVATE_KEY, 2, &priv, 1) == 1, "Moved key");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "Moved key signs");
    CHECK(hssLeaf == 0, "First leaf of the moved key used");
    full_store_end();
    return 0;
}

/* A failed destroy leaves no copy of the moved HSS key's state behind, even
 * when a remove fails as it is undone. */
static int hss_undo_remove_fail_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE priv;
    int used;

    if (hss_room_setup(&session) != 0)
        return -1;
    rv = create_obj(session, "hssUndoOld");
    CHECK_RV(rv, "Create the object at id 0");
    rv = hss_gen(session, 1, CK_FALSE, &priv);
    CHECK_RV(rv, "HSS keygen");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign");
    used = store_used();

    injectCnt = 0;
    failTokenCnt = 1;
    failRemoveAt = removeCnt;
    rv = destroy_obj(session, "hssUndoOld");
    failRemoveAt = -1;
    CHECK(rv == CKR_FUNCTION_FAILED, "Failed token record fails the destroy");
    CHECK(injectCnt == 2, "Remove failed too");
    CHECK(store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, 0) == NULL,
          "No state left at the freed id");
    CHECK(store_used() == used, "Failed destroy leaves no record");
    CHECK(find_obj(session, "hssUndoOld") == 1, "Object still there");
    if (hss_reset_and_sign(&session, 1, &priv) != 0)
        return -1;
    full_store_end();
    return 0;
}

/* A destroy of an HSS key whose record can't be read goes on. If it then fails,
 * the key is back without a state, as memory may be behind the record. The
 * object that is moved is another HSS key or a data object. */
static int hss_unread_destroy_test(int hss, int fail)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE old, priv = 0;
    int i;

    if (hss_room_setup(&session) != 0)
        return -1;
    rv = hss_gen(session, 1, CK_FALSE, &old);
    CHECK_RV(rv, "HSS keygen");
    rv = hss_sign(session, old);
    CHECK_RV(rv, "HSS sign");
    if (hss) {
        rv = hss_gen(session, 2, CK_FALSE, &priv);
        CHECK_RV(rv, "HSS keygen of the moved key");
        rv = hss_sign(session, priv);
        CHECK_RV(rv, "HSS sign");
    }
    else {
        rv = create_obj(session, "hssUnread");
        CHECK_RV(rv, "Create the object that is moved");
    }

    failReadOpenHssId = 0;
    failTokenCnt = fail;
    rv = funcList->C_DestroyObject(session, old);
    failReadOpenHssId = -1;
    CHECK(rv == (fail ? CKR_FUNCTION_FAILED : CKR_OK) && failTokenCnt == 0,
          "Only a failed token record fails the destroy");
    for (i = 0; i < 2; i++) {
        CHECK(find_class(session, CKO_PRIVATE_KEY, 1, &old, 1) == fail,
              "Key still there only when the destroy failed");
        if (fail) {
            rv = hss_sign(session, old);
            CHECK(rv == CKR_DEVICE_ERROR, "Its state is gone");
        }
        if (i == 0 && reset_token(&session) != 0)
            return -1;
    }
    if (fail) {
        rv = funcList->C_DestroyObject(session, old);
        CHECK_RV(rv, "Destroy again");
    }
    hssLeaf = 0;
    if (hss && hss_reset_and_sign(&session, 2, &priv) != 0)
        return -1;
    if (!hss)
        CHECK(find_obj(session, "hssUnread") == 1, "Other object still there");
    full_store_end();
    return 0;
}

/* A destroy that is undone after the HSS key it moves lost its record does not
 * write the state in memory instead, which is behind the lost one. */
static int hss_undo_lost_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE priv;
    int i;

    if (hss_room_setup(&session) != 0)
        return -1;
    rv = create_obj(session, "hssUndoLost");
    CHECK_RV(rv, "Create the object at id 0");
    rv = hss_gen(session, 1, CK_FALSE, &priv);
    CHECK_RV(rv, "HSS keygen");
    failLateCnt = 1;
    rv = hss_sign(session, priv);
    CHECK(rv != CKR_OK && failLateCnt == 0, "Failed commit fails the sign");
    CHECK(store_drop(WOLFPKCS11_STORE_HSSKEY_PRIV, 1), "Drop the key record");

    failTokenCnt = 1;
    rv = destroy_obj(session, "hssUndoLost");
    CHECK(rv == CKR_FUNCTION_FAILED && failTokenCnt == 0,
          "Failed token record fails the destroy");
    CHECK(find_obj(session, "hssUndoLost") == 1, "Object still there");
    for (i = 0; i < 2; i++) {
        CHECK(find_class(session, CKO_PRIVATE_KEY, 1, &priv, 1) == 1,
              "Moved key");
        rv = hss_sign(session, priv);
        CHECK(rv == CKR_DEVICE_ERROR, "Key with a lost record does not sign");
        if (i == 0 && reset_token(&session) != 0)
            return -1;
    }
    full_store_end();
    return 0;
}

/* When a destroyed HSS key can't be put back over the one that replaced it,
 * that one's state is not written at its old id as well: a reset would leave
 * two keys that use the same leaves. */
static int hss_undo_write_fail_test(void)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE old, priv, found[2];
    StoreRecord* rec[2];
    int i, cnt, signs = 0;

    if (hss_room_setup(&session) != 0)
        return -1;
    rv = hss_gen(session, 1, CK_FALSE, &old);
    CHECK_RV(rv, "HSS keygen of the destroyed key");
    rv = hss_gen(session, 2, CK_FALSE, &priv);
    CHECK_RV(rv, "HSS keygen of the moved key");
    rv = hss_sign(session, priv);
    CHECK_RV(rv, "HSS sign");

    failTokenCnt = 1;
    failHssUndoId = 0;
    injectCnt = 0;
    rv = funcList->C_DestroyObject(session, old);
    failHssWriteId = failHssUndoId = -1;
    CHECK(rv == CKR_FUNCTION_FAILED && injectCnt > 1,
          "Failed key record stops the undo");
    for (i = 0; i < 2; i++)
        rec[i] = store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, i);
    CHECK(rec[0] != NULL && (rec[1] == NULL || rec[1]->len != rec[0]->len ||
              XMEMCMP(rec[0]->data, rec[1]->data, rec[0]->len) != 0),
          "State only at the new id");
    if (reset_token(&session) != 0)
        return -1;
    cnt = find_class(session, CKO_PRIVATE_KEY, -1, found, 2);
    for (i = 0; i < cnt; i++)
        signs += hss_sign(session, found[i]) == CKR_OK;
    CHECK(signs <= 1, "At most one key signs with the state");
    full_store_end();
    return 0;
}

#ifdef TEST_ALLOC_HOOKS
static int allocCnt;            /* Allocations tried */
static int failAllocAt = -1;    /* Allocation to fail, counted by allocCnt */
static int failAllocAll;        /* All after that fail too */

static int alloc_fails(void)
{
    int at = allocCnt++;

    if (failAllocAt < 0 || at < failAllocAt ||
            (at > failAllocAt && !failAllocAll)) {
        return 0;
    }
    injectCnt++;
    return 1;
}

static void* fail_malloc(size_t sz)
{
    return alloc_fails() ? NULL : malloc(sz);
}

static void* fail_realloc(void* ptr, size_t sz)
{
    return alloc_fails() ? NULL : realloc(ptr, sz);
}

/* A destroy of an HSS key that fails as memory runs out, at any point and with
 * all for good, leaves the key there with its state. */
static int hss_no_memory_destroy_test(int all)
{
    CK_RV rv;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE old, priv;
    wolfSSL_Malloc_cb mallocCb;
    wolfSSL_Free_cb freeCb;
    wolfSSL_Realloc_cb reallocCb;
    int i, failed = 0;

    if (hss_room_setup(&session) != 0)
        return -1;
    rv = hss_gen(session, 1, CK_FALSE, &old);
    if (rv == CKR_OK)
        rv = hss_sign(session, old);
    CHECK_RV(rv, "Create the key to destroy");
    rv = hss_gen(session, 2, CK_FALSE, &priv);
    if (rv == CKR_OK)
        rv = hss_sign(session, priv);
    CHECK_RV(rv, "Create the key that is moved");
    (void)funcList->C_Finalize(NULL);
    CHECK(records_copy(saved, records) == 0, "Save the store");
    CHECK(wolfSSL_GetAllocators(&mallocCb, &freeCb, &reallocCb) == 0,
          "Get the allocators");

    for (i = 0, injectCnt = 1; injectCnt != 0; i++) {
        CHECK(records_copy(records, saved) == 0, "Restore the store");
        rv = pkcs11_init();
        CHECK_RV(rv, "Initialize");
        rv = open_user_session(&session);
        CHECK_RV(rv, "Open user session");
        CHECK(find_class(session, CKO_PRIVATE_KEY, 1, &old, 1) == 1,
              "Key to destroy");
        injectCnt = 0;
        failAllocAll = all;
        failAllocAt = allocCnt + i;
        CHECK(wolfSSL_SetAllocators(fail_malloc, free, fail_realloc) == 0,
              "Set the allocators");
        rv = funcList->C_DestroyObject(session, old);
        (void)wolfSSL_SetAllocators(mallocCb, freeCb, reallocCb);
        failAllocAt = -1;
        CHECK(find_class(session, CKO_PRIVATE_KEY, 1, &old, 1) ==
              (rv != CKR_OK), "Key still there when the destroy failed");
        if (rv != CKR_OK) {
            failed++;
            rv = hss_sign(session, old);
            CHECK_RV(rv, "It signs");
            CHECK(hssLeaf == 1, "Its next leaf used");
        }
        hssLeaf = 0;
        if (hss_reset_and_sign(&session, 2, &priv) != 0)
            return -1;
        (void)funcList->C_Finalize(NULL);
    }
    CHECK(failed > 0, "Destroys failed");
    return 0;
}
#endif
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
    CHECK(store_find(WOLFPKCS11_STORE_XMSSKEY_PRIV, slot, 0) == NULL,
          "Key record at the new id removed");
    rv = xmss_sign(session, priv);
    CHECK_RV(rv, "XMSS sign after the failed pass");
    rv = destroy_obj(session, "xmssOld");
    CHECK_RV(rv, "Destroy again");
    rv = xmss_sign(session, priv);
    CHECK_RV(rv, "XMSS sign after the move");
    CHECK(store_find(WOLFPKCS11_STORE_XMSSKEY_PRIV, slot, 0) != NULL,
          "Key record stored at the new id");
    CHECK(store_find(WOLFPKCS11_STORE_HSSKEY_PRIV, slot, 0) == NULL,
          "No HSS record at the new id");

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

    /* Also when the other object was to move and is still at its old id, as the
     * destroy that moves it could not be undone. */
    if (two_setup(0, 0) != 0)
        return -1;
    CHECK(record_put(twoKeyType, ID_OTHER, &twoKeyAhead), "Other ahead");
    if (two_open(&session, priv) != 0)
        return -1;
    failObjectCnt = 3;
    rv = destroy_obj(session, "twoData");
    CHECK(rv == CKR_FUNCTION_FAILED && failObjectCnt == 0,
          "Failed commit fails the destroy, and undoing it twice");
    failTokenCnt = 1;
    rv = funcList->C_DestroyObject(session, priv[1]);
    CHECK(rv == CKR_FUNCTION_FAILED && failTokenCnt == 0,
          "So does one while the ids don't match");
    CHECK(!record_dead(twoKeyType, ID_DATA), "Which clears no state");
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
    (void)i;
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
        ret = finalize_fail_test();
    if (ret == 0)
        ret = token_record_fail_test();
    if (ret == 0)
        ret = write_off_test();
    if (ret == 0)
        ret = change_fail_test(0);
    if (ret == 0)
        ret = change_fail_test(1);
#ifdef WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT
    if (ret == 0)
        ret = grow_fail_test();
#endif
    if (ret == 0)
        ret = left_record_test();
    if (ret == 0)
        ret = add_undo_test();
    if (ret == 0)
        ret = unknown_token_test();
    if (ret == 0)
        ret = second_destroy_test();
#ifndef WOLFPKCS11_NO_TIME
    /* Failed logins are not counted without the time. */
    if (ret == 0)
        ret = not_ready_destroy_test();
#endif
    if (ret == 0)
        ret = purge_room_test(0);
    if (ret == 0)
        ret = purge_room_test(1);
    if (ret == 0)
        ret = take_back_fail_test();
    for (i = 0; ret == 0 && i < 8; i++)
        ret = destroy_fail_test(i & 1, (i >> 1) & 1, i >> 2, 0);
    if (ret == 0)
        ret = destroy_fail_test(1, 1, 0, 1);
#endif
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
    for (i = 0; ret == 0 && i < 6; i++)
        ret = hss_retire_fail_test(i % 3 != 0, i % 3 == 2, i / 3);
    for (i = 0; ret == 0 && i < 4; i++)
        ret = hss_put_back_test(i & 1, i >> 1);
    if (ret == 0)
        ret = hss_undo_remove_fail_test();
    for (i = 0; ret == 0 && i < 4; i++)
        ret = hss_unread_destroy_test(i & 1, i >> 1);
    if (ret == 0)
        ret = hss_undo_lost_test();
    if (ret == 0)
        ret = hss_undo_write_fail_test();
#ifdef TEST_ALLOC_HOOKS
    if (ret == 0)
        ret = hss_no_memory_destroy_test(0);
    if (ret == 0)
        ret = hss_no_memory_destroy_test(1);
#endif
    for (i = 0; ret == 0 && i < 24; i++)
        ret = hss_destroy_fail_test(i % 3, (i / 3) & 1, (i / 6) & 1, i / 12);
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
    (void)records_copy(saved, records);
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
