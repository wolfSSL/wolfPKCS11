/* aes_keywrap_decrypt_len_test.c
 *
 * Copyright (C) 2026 wolfSSL Inc.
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
 * Regression test for issue F-3852: C_Decrypt with CKM_AES_KEY_WRAP and
 * CKM_AES_KEY_WRAP_PAD must reject ciphertext shorter than three semiblocks
 * (24 bytes, RFC 3394) and two semiblocks (16 bytes, RFC 5649) respectively
 * with CKR_ENCRYPTED_DATA_LEN_RANGE. Without that guard an undersized
 * ciphertext reaches the unwrap, and one under 8 bytes underflows the length
 * subtraction (decDataLen = ulEncryptedDataLen - 8).
 */

#ifdef HAVE_CONFIG_H
    #include <wolfpkcs11/config.h>
#endif

#include <stdio.h>

#ifndef WOLFSSL_USER_SETTINGS
    #include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/misc.h>

#ifndef WOLFPKCS11_USER_SETTINGS
    #include <wolfpkcs11/options.h>
#endif
#include <wolfpkcs11/pkcs11.h>

#ifndef HAVE_PKCS11_STATIC
#include <dlfcn.h>
#endif

#include "testdata.h"

#if !defined(NO_AES) && defined(HAVE_AES_KEYWRAP)

#define KW_LEN_TEST_DIR "./store/aes_keywrap_decrypt_len_test"
#define WOLFPKCS11_TOKEN_FILENAME "wp11_token_0000000000000001"

/* Minimum wrapped lengths: RFC 3394 three and RFC 5649 two 8-byte semiblocks */
#define KW_MIN_CT_LEN   24
#define KWP_MIN_CT_LEN  16

static int test_passed = 0;
static int test_failed = 0;

#define CHECK_CKR(rv, op, expected) do {                    \
    if (rv != expected) {                                   \
        fprintf(stderr, "FAIL: %s: expected %ld, got %ld\n", op, (long)expected, (long)rv); \
        test_failed++;                                      \
        result = -1;                                        \
        goto cleanup;                                       \
    } else {                                                \
        printf("PASS: %s\n", op);                           \
        test_passed++;                                      \
    }                                                       \
} while(0)

#ifndef HAVE_PKCS11_STATIC
static void* dlib;
#endif
static CK_FUNCTION_LIST* funcList;
static CK_SLOT_ID slot = 0;
static const char* tokenName = "wolfpkcs11";
static byte* soPin = (byte*)"password123456";
static int soPinLen = 14;
static byte* userPin = (byte*)"wolfpkcs11-test";
static int userPinLen = 15;

static CK_OBJECT_CLASS secretKeyClass = CKO_SECRET_KEY;
static CK_BBOOL ckTrue = CK_TRUE;
static CK_KEY_TYPE aesKeyType = CKK_AES;

static CK_RV pkcs11_init(void)
{
    CK_RV ret;
    CK_C_INITIALIZE_ARGS args;
    CK_INFO info;
    CK_SLOT_ID slotList[16];
    CK_ULONG slotCount = sizeof(slotList) / sizeof(slotList[0]);

#ifndef HAVE_PKCS11_STATIC
    CK_C_GetFunctionList func;

    dlib = dlopen(WOLFPKCS11_DLL_FILENAME, RTLD_NOW | RTLD_LOCAL);
    if (dlib == NULL) {
        fprintf(stderr, "dlopen error: %s\n", dlerror());
        return -1;
    }

    func = (CK_C_GetFunctionList)dlsym(dlib, "C_GetFunctionList");
    if (func == NULL) {
        fprintf(stderr, "Failed to get function list function\n");
        dlclose(dlib);
        return -1;
    }

    ret = func(&funcList);
    if (ret != CKR_OK) {
        fprintf(stderr, "Failed to get function list: 0x%lx\n",
            (unsigned long)ret);
        dlclose(dlib);
        return ret;
    }
#else
    ret = C_GetFunctionList(&funcList);
    if (ret != CKR_OK) {
        fprintf(stderr, "Failed to get function list: 0x%lx\n",
            (unsigned long)ret);
        return ret;
    }
#endif

    XMEMSET(&args, 0, sizeof(args));
    args.flags = CKF_OS_LOCKING_OK;
    ret = funcList->C_Initialize(&args);
    if (ret != CKR_OK)
        return ret;

    ret = funcList->C_GetInfo(&info);
    if (ret != CKR_OK)
        return ret;

    ret = funcList->C_GetSlotList(CK_TRUE, slotList, &slotCount);
    if (ret != CKR_OK)
        return ret;

    if (slotCount > 0) {
        slot = slotList[0];
    } else {
        fprintf(stderr, "No slots available\n");
        return CKR_GENERAL_ERROR;
    }

    return ret;
}

static CK_RV pkcs11_final(void)
{
    if (funcList != NULL) {
        funcList->C_Finalize(NULL);
        funcList = NULL;
    }
#ifndef HAVE_PKCS11_STATIC
    if (dlib) {
        dlclose(dlib);
        dlib = NULL;
    }
#endif
    return CKR_OK;
}

static CK_RV pkcs11_init_token(void)
{
    unsigned char label[32];

    XMEMSET(label, ' ', sizeof(label));
    XMEMCPY(label, tokenName, XSTRLEN(tokenName));

    return funcList->C_InitToken(slot, soPin, soPinLen, label);
}

static CK_RV pkcs11_open_session(CK_SESSION_HANDLE* session)
{
    CK_RV ret;
    int sessFlags = CKF_SERIAL_SESSION | CKF_RW_SESSION;

    ret = funcList->C_OpenSession(slot, sessFlags, NULL, NULL, session);
    if (ret != CKR_OK)
        return ret;

    ret = funcList->C_Login(*session, CKU_USER, userPin, userPinLen);
    if (ret != CKR_OK) {
        funcList->C_CloseSession(*session);
        return ret;
    }

    return CKR_OK;
}

static CK_RV pkcs11_close_session(CK_SESSION_HANDLE session)
{
    funcList->C_Logout(session);
    return funcList->C_CloseSession(session);
}

static void cleanup_test_files(const char* dir)
{
    char filepath[512];

    snprintf(filepath, sizeof(filepath), "%s" PATH_SEP "%s", dir,
             WOLFPKCS11_TOKEN_FILENAME);
    (void)remove(filepath);
}

static CK_RV create_aes_128_key(CK_SESSION_HANDLE session,
                                 CK_OBJECT_HANDLE* key)
{
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,       &secretKeyClass,   sizeof(secretKeyClass)   },
        { CKA_KEY_TYPE,    &aesKeyType,       sizeof(aesKeyType)       },
        { CKA_ENCRYPT,     &ckTrue,           sizeof(ckTrue)           },
        { CKA_DECRYPT,     &ckTrue,           sizeof(ckTrue)           },
        { CKA_VALUE,       aes_128_key,       sizeof(aes_128_key)      },
        { CKA_TOKEN,       &ckTrue,           sizeof(ckTrue)           },
    };
    CK_ULONG tmplCnt = sizeof(tmpl) / sizeof(*tmpl);

    return funcList->C_CreateObject(session, tmpl, tmplCnt, key);
}

/*
 * For a given key-wrap mechanism, verify:
 *  - ciphertext shorter than minLen (0, minLen - 8, minLen - 1 bytes) is
 *    rejected with CKR_ENCRYPTED_DATA_LEN_RANGE (operation re-initialized
 *    between attempts);
 *  - boundary length minLen is NOT rejected by the length check (catches a
 *    '<' -> '<=' mutation): a size query returns CKR_OK with a derived length
 *    of minLen - 8, and the real decrypt of garbage reaches the unwrap and
 *    fails the integrity check with CKR_ENCRYPTED_DATA_INVALID.
 */
static int test_keywrap_mech(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key,
                             CK_MECHANISM_TYPE mechType, const char* name,
                             CK_ULONG minLen)
{
    CK_RV ret;
    CK_MECHANISM mech;
    byte encBuf[KW_MIN_CT_LEN];
    byte dec[32];
    CK_ULONG decSz;
    CK_ULONG shortLens[3];
    int i;
    int result = 0;
    char msg[128];

    mech.mechanism      = mechType;
    mech.pParameter     = NULL;
    mech.ulParameterLen = 0;

    shortLens[0] = 0;
    shortLens[1] = minLen - 8;
    shortLens[2] = minLen - 1;
    XMEMSET(encBuf, 0, sizeof(encBuf));

    for (i = 0; i < 3; i++) {
        snprintf(msg, sizeof(msg), "%s: C_DecryptInit (short ciphertext)",
                 name);
        ret = funcList->C_DecryptInit(session, &mech, key);
        CHECK_CKR(ret, msg, CKR_OK);

        snprintf(msg, sizeof(msg), "%s: C_Decrypt short ciphertext rejected",
                 name);
        decSz = sizeof(dec);
        ret = funcList->C_Decrypt(session, encBuf, shortLens[i], dec, &decSz);
        CHECK_CKR(ret, msg, CKR_ENCRYPTED_DATA_LEN_RANGE);
    }

    snprintf(msg, sizeof(msg), "%s: C_DecryptInit (boundary)", name);
    ret = funcList->C_DecryptInit(session, &mech, key);
    CHECK_CKR(ret, msg, CKR_OK);

    snprintf(msg, sizeof(msg), "%s: C_Decrypt boundary len=%lu not "
             "length-rejected", name, (unsigned long)minLen);
    decSz = 0;
    ret = funcList->C_Decrypt(session, encBuf, minLen, NULL, &decSz);
    CHECK_CKR(ret, msg, CKR_OK);

    if (decSz != minLen - 8) {
        fprintf(stderr, "FAIL: %s: expected derived length %lu, got %lu\n",
                name, (unsigned long)(minLen - 8), (unsigned long)decSz);
        test_failed++;
        result = -1;
        goto cleanup;
    }
    printf("PASS: %s: boundary derived length is %lu\n", name,
           (unsigned long)(minLen - 8));
    test_passed++;

    snprintf(msg, sizeof(msg), "%s: C_Decrypt boundary reaches unwrap", name);
    decSz = sizeof(dec);
    ret = funcList->C_Decrypt(session, encBuf, minLen, dec, &decSz);
    CHECK_CKR(ret, msg, CKR_ENCRYPTED_DATA_INVALID);

cleanup:
    return result;
}

static int aes_keywrap_decrypt_len_test(void)
{
    CK_RV ret;
    CK_SESSION_HANDLE session = 0;
    CK_OBJECT_HANDLE key;
    int result = 0;

    printf("\n=== Testing AES-KEY-WRAP C_Decrypt minimum ciphertext length "
           "===\n");

    cleanup_test_files(KW_LEN_TEST_DIR);

    ret = pkcs11_init();
    if (ret != CKR_OK) {
        fprintf(stderr, "FAIL: pkcs11_init: 0x%lx\n", (unsigned long)ret);
        test_failed++;
        return -1;
    }

    ret = pkcs11_init_token();
    if (ret != CKR_OK) {
        fprintf(stderr, "FAIL: C_InitToken: 0x%lx\n", (unsigned long)ret);
        test_failed++;
        pkcs11_final();
        return -1;
    }

    /* Set user PIN via SO session */
    {
        CK_SESSION_HANDLE soSession;
        int sessFlags = CKF_SERIAL_SESSION | CKF_RW_SESSION;

        ret = funcList->C_OpenSession(slot, sessFlags, NULL, NULL, &soSession);
        if (ret != CKR_OK) {
            fprintf(stderr, "FAIL: C_OpenSession (SO): 0x%lx\n",
                    (unsigned long)ret);
            test_failed++;
            pkcs11_final();
            return -1;
        }

        ret = funcList->C_Login(soSession, CKU_SO, soPin, soPinLen);
        if (ret != CKR_OK) {
            fprintf(stderr, "FAIL: C_Login (SO): 0x%lx\n",
                    (unsigned long)ret);
            test_failed++;
            funcList->C_CloseSession(soSession);
            pkcs11_final();
            return -1;
        }

        ret = funcList->C_InitPIN(soSession, userPin, userPinLen);
        if (ret != CKR_OK) {
            fprintf(stderr, "FAIL: C_InitPIN: 0x%lx\n", (unsigned long)ret);
            test_failed++;
            funcList->C_Logout(soSession);
            funcList->C_CloseSession(soSession);
            pkcs11_final();
            return -1;
        }

        funcList->C_Logout(soSession);
        funcList->C_CloseSession(soSession);
    }

    ret = pkcs11_open_session(&session);
    if (ret != CKR_OK) {
        fprintf(stderr, "FAIL: pkcs11_open_session: 0x%lx\n",
                (unsigned long)ret);
        test_failed++;
        pkcs11_final();
        return -1;
    }

    ret = create_aes_128_key(session, &key);
    if (ret != CKR_OK) {
        fprintf(stderr, "FAIL: create_aes_128_key: 0x%lx\n",
                (unsigned long)ret);
        test_failed++;
        pkcs11_close_session(session);
        pkcs11_final();
        return -1;
    }

    if (test_keywrap_mech(session, key, CKM_AES_KEY_WRAP,
                          "AES_KEY_WRAP", KW_MIN_CT_LEN) != 0)
        result = -1;
    if (test_keywrap_mech(session, key, CKM_AES_KEY_WRAP_PAD,
                          "AES_KEY_WRAP_PAD", KWP_MIN_CT_LEN) != 0)
        result = -1;

    pkcs11_close_session(session);
    pkcs11_final();
    return result;
}

static void print_results(void)
{
    printf("\n=== Test Results ===\n");
    printf("Tests passed: %d\n", test_passed);
    printf("Tests failed: %d\n", test_failed);

    if (test_failed == 0) {
        printf("ALL TESTS PASSED!\n");
    } else {
        printf("SOME TESTS FAILED!\n");
    }
}

int main(int argc, char* argv[])
{
#ifndef WOLFPKCS11_NO_ENV
    XSETENV("WOLFPKCS11_TOKEN_PATH", KW_LEN_TEST_DIR, 1);
#endif

    (void)argc;
    (void)argv;

    printf("=== wolfPKCS11 AES-KEY-WRAP Decrypt Length Range Test ===\n");

    (void)aes_keywrap_decrypt_len_test();

    print_results();

    return (test_failed == 0) ? 0 : 1;
}

#else /* NO_AES || !HAVE_AES_KEYWRAP */

int main(int argc, char* argv[])
{
    (void)argc;
    (void)argv;

    printf("AES key wrap not available, skipping decrypt length range test\n");
    return 0;
}

#endif /* !NO_AES && HAVE_AES_KEYWRAP */
