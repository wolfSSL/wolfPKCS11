/* concurrent_key_use_test.c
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
 * Threads, each with its own session, use one key pair at the same time. Every
 * operation must give the same answer as when the key is used alone. All of it
 * is done with session keys and then with token keys, which share a lock.
 */

#ifdef HAVE_CONFIG_H
    #include <wolfpkcs11/config.h>
#endif

#include <stdio.h>
#include <stdlib.h>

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
#include "pkcs11_test_util.h"

#if defined(WOLFPKCS11_MLKEM) && defined(WOLFPKCS11_PKCS11_V3_2)
    #define MLKEM_TEST
#endif

#if !defined(SINGLE_THREADED) && !defined(WOLFPKCS11_SINGLE_THREADED) && \
    !defined(_WIN32) && (!defined(NO_RSA) || defined(HAVE_ECC) || \
    defined(WOLFPKCS11_MLDSA) || defined(MLKEM_TEST))

#include <pthread.h>
#include <unistd.h>

#define TEST_DIR        "./store/concurrent_key_use_test"
#define NUM_THREADS     4
#define DEFAULT_ROUNDS  50
#define MAX_OUT_LEN     8192

/* For the test that busy keys do not hold up another one. */
#define BUSY_THREADS    8
#define BUSY_SIGNS      100
#define BUSY_WRITES     20
#define BUSY_PAUSE_USEC 1000
#define BUSY_MAX_SECS   30

/* One worker's session and the first step that went wrong. */
typedef struct {
    CK_SESSION_HANDLE session;
    const char* failed;
    CK_RV rv;
} Worker;

static CK_BBOOL ckTrue = CK_TRUE;
static CK_BBOOL ckFalse = CK_FALSE;
/* CKA_TOKEN of the keys under test. */
static CK_BBOOL onToken = CK_FALSE;

static int rounds = DEFAULT_ROUNDS;
static Worker workers[NUM_THREADS];

/* Set before the workers start and only read by them. */
static CK_MECHANISM mech;
static CK_OBJECT_HANDLE pubKey;
static CK_OBJECT_HANDLE privKey;

static CK_BYTE msg[32] = "one key used by many sessions";

static int worker_check(Worker* w, const char* step, CK_RV rv, CK_RV expected)
{
    if (rv == expected)
        return 0;
    w->failed = step;
    w->rv = rv;
    return -1;
}

/* Run a worker in every thread and check that none of them failed. */
static void run_workers(const char* name, void* (*func)(void*))
{
    pthread_t threads[NUM_THREADS];
    char desc[80];
    int started = 0;
    int failed = 0;
    int i;

    snprintf(desc, sizeof(desc), "%s, %s keys", name,
             onToken ? "token" : "session");
    for (i = 0; i < NUM_THREADS; i++) {
        workers[i].failed = NULL;
        workers[i].rv = CKR_OK;
    }
    for (i = 0; i < NUM_THREADS; i++) {
        if (pthread_create(&threads[i], NULL, func, &workers[i]) != 0)
            break;
        started++;
    }
    for (i = 0; i < started; i++)
        pthread_join(threads[i], NULL);

    for (i = 0; i < started; i++) {
        if (workers[i].failed != NULL) {
            fprintf(stderr, "%s: thread %d: %s: 0x%lx\n", name, i,
                    workers[i].failed, (unsigned long)workers[i].rv);
            failed++;
        }
    }
    CHECK_TRUE(started == NUM_THREADS && failed == 0, desc);
}

static void destroy_keys(CK_SESSION_HANDLE session)
{
    funcList->C_DestroyObject(session, privKey);
    funcList->C_DestroyObject(session, pubKey);
}

#if !defined(NO_RSA) || defined(HAVE_ECC) || defined(WOLFPKCS11_MLDSA)
/* Sign, then verify the signature and a changed copy of it. */
static void* sign_verify_worker(void* arg)
{
    Worker* w = (Worker*)arg;
    CK_BYTE sig[MAX_OUT_LEN];
    CK_ULONG sigLen;
    CK_RV rv;
    int i;

    for (i = 0; i < rounds; i++) {
        sigLen = sizeof(sig);
        rv = funcList->C_SignInit(w->session, &mech, privKey);
        if (rv == CKR_OK)
            rv = funcList->C_Sign(w->session, msg, sizeof(msg), sig, &sigLen);
        if (worker_check(w, "sign", rv, CKR_OK) != 0)
            break;

        rv = funcList->C_VerifyInit(w->session, &mech, pubKey);
        if (rv == CKR_OK)
            rv = funcList->C_Verify(w->session, msg, sizeof(msg), sig, sigLen);
        if (worker_check(w, "verify", rv, CKR_OK) != 0)
            break;

        sig[sigLen / 2] ^= 0x01;
        rv = funcList->C_VerifyInit(w->session, &mech, pubKey);
        if (rv == CKR_OK)
            rv = funcList->C_Verify(w->session, msg, sizeof(msg), sig, sigLen);
        if (worker_check(w, "verify of a changed signature", rv,
                         CKR_SIGNATURE_INVALID) != 0)
            break;
    }

    return NULL;
}
#endif

#if defined(HAVE_ECC) || defined(WOLFPKCS11_MLDSA) || defined(MLKEM_TEST)
static CK_RV gen_keys(CK_SESSION_HANDLE session, CK_MECHANISM_TYPE type,
                      CK_ATTRIBUTE_TYPE paramType, void* param,
                      CK_ULONG paramLen, CK_ATTRIBUTE_TYPE pubUse,
                      CK_ATTRIBUTE_TYPE privUse)
{
    CK_MECHANISM genMech;
    CK_ATTRIBUTE pubTmpl[] = {
        { paramType,   param,    paramLen        },
        { pubUse,      &ckTrue,  sizeof(ckTrue)  },
        { CKA_TOKEN,   &onToken, sizeof(onToken) },
        { CKA_PRIVATE, &ckFalse, sizeof(ckFalse) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { privUse,         &ckTrue,  sizeof(ckTrue)  },
        { CKA_TOKEN,       &onToken, sizeof(onToken) },
        { CKA_PRIVATE,     &ckFalse, sizeof(ckFalse) },
        { CKA_SENSITIVE,   &ckFalse, sizeof(ckFalse) },
        { CKA_EXTRACTABLE, &ckTrue,  sizeof(ckTrue)  },
    };

    genMech.mechanism = type;
    genMech.pParameter = NULL;
    genMech.ulParameterLen = 0;
    return funcList->C_GenerateKeyPair(session, &genMech,
        pubTmpl, sizeof(pubTmpl) / sizeof(*pubTmpl),
        privTmpl, sizeof(privTmpl) / sizeof(*privTmpl), &pubKey, &privKey);
}
#endif

#ifndef NO_RSA
/* What encrypt_decrypt_worker encrypts. */
static CK_BYTE plain[sizeof(rsa_2048_modulus)];
static CK_ULONG plainLen;

/* Encrypt, then decrypt and compare. */
static void* encrypt_decrypt_worker(void* arg)
{
    Worker* w = (Worker*)arg;
    CK_BYTE enc[sizeof(rsa_2048_modulus)];
    CK_BYTE dec[sizeof(rsa_2048_modulus)];
    CK_ULONG encLen;
    CK_ULONG decLen;
    CK_RV rv;
    int i;

    for (i = 0; i < rounds; i++) {
        encLen = sizeof(enc);
        rv = funcList->C_EncryptInit(w->session, &mech, pubKey);
        if (rv == CKR_OK) {
            rv = funcList->C_Encrypt(w->session, plain, plainLen, enc,
                                     &encLen);
        }
        if (worker_check(w, "encrypt", rv, CKR_OK) != 0)
            break;

        decLen = sizeof(dec);
        rv = funcList->C_DecryptInit(w->session, &mech, privKey);
        if (rv == CKR_OK)
            rv = funcList->C_Decrypt(w->session, enc, encLen, dec, &decLen);
        if (rv == CKR_OK && (decLen != plainLen ||
                             XMEMCMP(dec, plain, plainLen) != 0)) {
            rv = CKR_ENCRYPTED_DATA_INVALID;
        }
        if (worker_check(w, "decrypt", rv, CKR_OK) != 0)
            break;
    }

    return NULL;
}

/* Sign, then recover the message from the signature. */
static void* verify_recover_worker(void* arg)
{
    Worker* w = (Worker*)arg;
    CK_BYTE sig[sizeof(rsa_2048_modulus)];
    CK_BYTE data[sizeof(rsa_2048_modulus)];
    CK_ULONG sigLen;
    CK_ULONG dataLen;
    CK_RV rv;
    int i;

    for (i = 0; i < rounds; i++) {
        sigLen = sizeof(sig);
        rv = funcList->C_SignInit(w->session, &mech, privKey);
        if (rv == CKR_OK)
            rv = funcList->C_Sign(w->session, msg, sizeof(msg), sig, &sigLen);
        if (worker_check(w, "sign", rv, CKR_OK) != 0)
            break;

        dataLen = sizeof(data);
        rv = funcList->C_VerifyRecoverInit(w->session, &mech, pubKey);
        if (rv == CKR_OK) {
            rv = funcList->C_VerifyRecover(w->session, sig, sigLen, data,
                                           &dataLen);
        }
        if (rv == CKR_OK && (dataLen != sizeof(msg) ||
                             XMEMCMP(data, msg, sizeof(msg)) != 0)) {
            rv = CKR_SIGNATURE_INVALID;
        }
        if (worker_check(w, "verify recover", rv, CKR_OK) != 0)
            break;
    }

    return NULL;
}

static CK_RV create_rsa_keys(CK_SESSION_HANDLE session)
{
    CK_RV rv;
    CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    CK_OBJECT_CLASS pubClass = CKO_PUBLIC_KEY;
    CK_KEY_TYPE rsaType = CKK_RSA;
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_CLASS,            &privClass,        sizeof(privClass)         },
        { CKA_KEY_TYPE,         &rsaType,          sizeof(rsaType)           },
        { CKA_TOKEN,            &onToken,          sizeof(onToken)           },
        { CKA_SIGN,             &ckTrue,           sizeof(ckTrue)            },
        { CKA_DECRYPT,          &ckTrue,           sizeof(ckTrue)            },
        { CKA_PRIVATE,          &ckFalse,          sizeof(ckFalse)           },
        { CKA_MODULUS,          rsa_2048_modulus,  sizeof(rsa_2048_modulus)  },
        { CKA_PRIVATE_EXPONENT, rsa_2048_priv_exp, sizeof(rsa_2048_priv_exp) },
        { CKA_PRIME_1,          rsa_2048_p,        sizeof(rsa_2048_p)        },
        { CKA_PRIME_2,          rsa_2048_q,        sizeof(rsa_2048_q)        },
        { CKA_EXPONENT_1,       rsa_2048_dP,       sizeof(rsa_2048_dP)       },
        { CKA_EXPONENT_2,       rsa_2048_dQ,       sizeof(rsa_2048_dQ)       },
        { CKA_COEFFICIENT,      rsa_2048_u,        sizeof(rsa_2048_u)        },
        { CKA_PUBLIC_EXPONENT,  rsa_2048_pub_exp,  sizeof(rsa_2048_pub_exp)  },
    };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_CLASS,            &pubClass,         sizeof(pubClass)          },
        { CKA_KEY_TYPE,         &rsaType,          sizeof(rsaType)           },
        { CKA_TOKEN,            &onToken,          sizeof(onToken)           },
        { CKA_VERIFY,           &ckTrue,           sizeof(ckTrue)            },
        { CKA_VERIFY_RECOVER,   &ckTrue,           sizeof(ckTrue)            },
        { CKA_ENCRYPT,          &ckTrue,           sizeof(ckTrue)            },
        { CKA_MODULUS,          rsa_2048_modulus,  sizeof(rsa_2048_modulus)  },
        { CKA_PUBLIC_EXPONENT,  rsa_2048_pub_exp,  sizeof(rsa_2048_pub_exp)  },
    };

    rv = funcList->C_CreateObject(session, privTmpl,
                                  sizeof(privTmpl) / sizeof(*privTmpl),
                                  &privKey);
    if (rv == CKR_OK) {
        rv = funcList->C_CreateObject(session, pubTmpl,
                                      sizeof(pubTmpl) / sizeof(*pubTmpl),
                                      &pubKey);
    }
    return rv;
}

static void test_rsa(CK_SESSION_HANDLE session)
{
    CK_RV rv;
#ifdef WC_RSA_PSS
    CK_RSA_PKCS_PSS_PARAMS pss = { CKM_SHA256, CKG_MGF1_SHA256, 32 };
#endif
#ifndef WC_NO_RSA_OAEP
    CK_RSA_PKCS_OAEP_PARAMS oaep = { CKM_SHA256, CKG_MGF1_SHA256,
                                     CKZ_DATA_SPECIFIED, NULL, 0 };
#endif

    rv = create_rsa_keys(session);
    CHECK_RV(rv, "create RSA keys", CKR_OK);
    if (rv != CKR_OK)
        return;

    mech.pParameter = NULL;
    mech.ulParameterLen = 0;
    mech.mechanism = CKM_RSA_PKCS;
    run_workers("RSA PKCS#1 v1.5 sign and verify", sign_verify_worker);
    run_workers("RSA PKCS#1 v1.5 verify recover", verify_recover_worker);
    XMEMCPY(plain, msg, sizeof(msg));
    plainLen = sizeof(msg);
    run_workers("RSA PKCS#1 v1.5 encrypt and decrypt", encrypt_decrypt_worker);
#ifndef WC_NO_RSA_OAEP
    mech.mechanism = CKM_RSA_PKCS_OAEP;
    mech.pParameter = &oaep;
    mech.ulParameterLen = sizeof(oaep);
    run_workers("RSA-OAEP encrypt and decrypt", encrypt_decrypt_worker);
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;
#endif
#ifdef WC_RSA_DIRECT
    mech.mechanism = CKM_RSA_X_509;
    run_workers("raw RSA sign and verify", sign_verify_worker);
    /* A full block, less than the modulus. */
    XMEMSET(plain, 0x5a, sizeof(plain));
    plain[0] = 0;
    plainLen = sizeof(plain);
    run_workers("raw RSA encrypt and decrypt", encrypt_decrypt_worker);
#endif
#ifdef WC_RSA_PSS
    mech.mechanism = CKM_RSA_PKCS_PSS;
    mech.pParameter = &pss;
    mech.ulParameterLen = sizeof(pss);
    run_workers("RSA-PSS sign and verify", sign_verify_worker);
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;
#endif

    destroy_keys(session);
}
#endif /* !NO_RSA */

#ifdef HAVE_ECC
#ifndef WOLFPKCS11_TPM
#define EC_P256_PRIV_LEN    32

static CK_BYTE ecPrivValue[EC_P256_PRIV_LEN];
static CK_ULONG ecPrivValueLen;

/* Half of the threads sign and verify. The others read the private key, copy it
 * and sign with the copy. */
static void* ec_read_worker(void* arg)
{
    Worker* w = (Worker*)arg;
    CK_BYTE value[EC_P256_PRIV_LEN];
    CK_ATTRIBUTE attr = { CKA_VALUE, value, sizeof(value) };
    CK_ATTRIBUTE copyTmpl = { CKA_TOKEN, &ckFalse, sizeof(ckFalse) };
    CK_MECHANISM ecMech = { CKM_ECDSA, NULL, 0 };
    CK_BYTE sig[EC_P256_PRIV_LEN * 2];
    CK_ULONG sigLen;
    CK_OBJECT_HANDLE copy;
    CK_RV rv;
    int i;

    if (((w - workers) & 1) == 0)
        return sign_verify_worker(arg);

    for (i = 0; i < rounds; i++) {
        attr.ulValueLen = sizeof(value);
        rv = funcList->C_GetAttributeValue(w->session, privKey, &attr, 1);
    #ifndef WOLFSSL_ECC_BLIND_K
        /* A blinded scalar reads differently after each signature. */
        if (rv == CKR_OK && (attr.ulValueLen != ecPrivValueLen ||
                XMEMCMP(value, ecPrivValue, ecPrivValueLen) != 0))
            rv = CKR_DATA_INVALID;
    #endif
        if (worker_check(w, "read private key", rv, CKR_OK) != 0)
            break;

        rv = funcList->C_CopyObject(w->session, privKey, &copyTmpl, 1, &copy);
        if (worker_check(w, "copy private key", rv, CKR_OK) != 0)
            break;
        sigLen = sizeof(sig);
        rv = funcList->C_SignInit(w->session, &ecMech, copy);
        if (rv == CKR_OK)
            rv = funcList->C_Sign(w->session, msg, sizeof(msg), sig, &sigLen);
        funcList->C_DestroyObject(w->session, copy);
        if (rv == CKR_OK)
            rv = funcList->C_VerifyInit(w->session, &ecMech, pubKey);
        if (rv == CKR_OK)
            rv = funcList->C_Verify(w->session, msg, sizeof(msg), sig, sigLen);
        if (worker_check(w, "sign with the copy", rv, CKR_OK) != 0)
            break;
    }

    return NULL;
}
#endif

static void test_ecdsa(CK_SESSION_HANDLE session)
{
    CK_RV rv;
#ifndef WOLFPKCS11_TPM
    CK_ATTRIBUTE attr = { CKA_VALUE, ecPrivValue, sizeof(ecPrivValue) };
#endif

    rv = gen_keys(session, CKM_EC_KEY_PAIR_GEN, CKA_EC_PARAMS, ecc_p256_params,
                  sizeof(ecc_p256_params), CKA_VERIFY, CKA_SIGN);
    CHECK_RV(rv, "generate EC keys", CKR_OK);
    if (rv != CKR_OK)
        return;

    mech.mechanism = CKM_ECDSA;
    run_workers("ECDSA sign and verify", sign_verify_worker);
#ifndef WOLFPKCS11_TPM
    rv = funcList->C_GetAttributeValue(session, privKey, &attr, 1);
    ecPrivValueLen = attr.ulValueLen;
    CHECK_RV(rv, "read EC private key", CKR_OK);
    if (rv == CKR_OK)
        run_workers("ECDSA sign, read and copy", ec_read_worker);
#endif

    destroy_keys(session);
}
#endif

#ifndef NO_RSA
static CK_OBJECT_HANDLE busyKey;
static CK_MECHANISM_TYPE busyType;
static int busyPause;
static int busyStop;

/* Sign with the busy key until told to stop. */
static void* busy_worker(void* arg)
{
    Worker* w = (Worker*)arg;
    CK_MECHANISM busyMech = { 0, NULL, 0 };
    CK_BYTE sig[MAX_OUT_LEN];
    CK_ULONG sigLen;
    CK_RV rv;

    busyMech.mechanism = busyType;
    while (!__atomic_load_n(&busyStop, __ATOMIC_ACQUIRE)) {
        sigLen = sizeof(sig);
        rv = funcList->C_SignInit(w->session, &busyMech, busyKey);
        if (rv == CKR_OK)
            rv = funcList->C_Sign(w->session, msg, sizeof(msg), sig, &sigLen);
        if (worker_check(w, "sign with the busy key", rv, CKR_OK) != 0)
            break;
        if (busyPause > 0)
            usleep(busyPause);
    }

    return NULL;
}

/* An operation that only finished once the busy threads stopped is late. */
static int late(Worker* w)
{
    if (!__atomic_load_n(&busyStop, __ATOMIC_ACQUIRE))
        return 0;
    return worker_check(w, "finish in time", CKR_FUNCTION_CANCELED, CKR_OK);
}

#ifdef HAVE_ECC
/* Sign a few times with another key, then stop the busy threads. */
static void* waiting_sign_worker(void* arg)
{
    Worker* w = (Worker*)arg;
    CK_BYTE sig[MAX_OUT_LEN];
    CK_ULONG sigLen;
    CK_RV rv;
    int i;

    for (i = 0; i < BUSY_SIGNS && !late(w); i++) {
        sigLen = sizeof(sig);
        rv = funcList->C_SignInit(w->session, &mech, privKey);
        if (rv == CKR_OK)
            rv = funcList->C_Sign(w->session, msg, sizeof(msg), sig, &sigLen);
        if (worker_check(w, "sign", rv, CKR_OK) != 0)
            break;
    }
    __atomic_store_n(&busyStop, 1, __ATOMIC_RELEASE);

    return NULL;
}
#endif

/* Decrypting and adding an object both take the token lock exclusively. */
static void* waiting_write_worker(void* arg)
{
    Worker* w = (Worker*)arg;
    CK_OBJECT_CLASS dataClass = CKO_DATA;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &dataClass, sizeof(dataClass) },
        { CKA_TOKEN, &ckFalse,   sizeof(ckFalse)   },
        { CKA_VALUE, msg,        sizeof(msg)       },
    };
    CK_BYTE enc[sizeof(rsa_2048_modulus)];
    CK_BYTE dec[sizeof(rsa_2048_modulus)];
    CK_ULONG encLen = sizeof(enc);
    CK_ULONG decLen;
    CK_OBJECT_HANDLE obj;
    CK_RV rv;
    int i;

    rv = funcList->C_EncryptInit(w->session, &mech, pubKey);
    if (rv == CKR_OK)
        rv = funcList->C_Encrypt(w->session, msg, sizeof(msg), enc, &encLen);
    (void)worker_check(w, "encrypt", rv, CKR_OK);
    for (i = 0; rv == CKR_OK && i < BUSY_WRITES && !late(w); i++) {
        decLen = sizeof(dec);
        rv = funcList->C_DecryptInit(w->session, &mech, privKey);
        if (rv == CKR_OK)
            rv = funcList->C_Decrypt(w->session, enc, encLen, dec, &decLen);
        if (worker_check(w, "decrypt", rv, CKR_OK) != 0)
            break;
        rv = funcList->C_CreateObject(w->session, tmpl,
                                      sizeof(tmpl) / sizeof(*tmpl), &obj);
        if (rv == CKR_OK)
            rv = funcList->C_DestroyObject(w->session, obj);
        if (worker_check(w, "create an object", rv, CKR_OK) != 0)
            break;
    }
    __atomic_store_n(&busyStop, 1, __ATOMIC_RELEASE);

    return NULL;
}

/* Threads signing with one token key, which is destroyed after, must not hold
 * up a thread that uses another. */
static void run_busy_key(CK_SESSION_HANDLE session, CK_SLOT_ID slot,
                         const char* name, void* (*waiting)(void*))
{
    Worker busy[BUSY_THREADS + 1];
    pthread_t threads[BUSY_THREADS + 1];
    CK_OBJECT_HANDLE busyPub = pubKey;
    CK_RV rv;
    int opened = 0;
    int started = 0;
    int failed = 0;
    int i;

    busyKey = privKey;
    rv = create_rsa_keys(session);
    for (i = 0; rv == CKR_OK && i <= BUSY_THREADS; i++) {
        busy[i].failed = NULL;
        rv = funcList->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                                     NULL, NULL, &busy[i].session);
        if (rv == CKR_OK)
            opened++;
    }
    CHECK_RV(rv, "set up the busy key test", CKR_OK);

    if (rv == CKR_OK) {
        mech.mechanism = CKM_RSA_PKCS;
        mech.pParameter = NULL;
        mech.ulParameterLen = 0;
        __atomic_store_n(&busyStop, 0, __ATOMIC_RELEASE);
        for (i = 0; i <= BUSY_THREADS; i++) {
            if (pthread_create(&threads[i], NULL,
                    i < BUSY_THREADS ? busy_worker : waiting, &busy[i]) != 0)
                break;
            started++;
        }
        for (i = 0; i < BUSY_MAX_SECS * 100 && started > BUSY_THREADS &&
                !__atomic_load_n(&busyStop, __ATOMIC_ACQUIRE); i++) {
            usleep(10000);
        }
        __atomic_store_n(&busyStop, 1, __ATOMIC_RELEASE);
        for (i = 0; i < started; i++) {
            pthread_join(threads[i], NULL);
            if (busy[i].failed != NULL) {
                fprintf(stderr, "%s: thread %d: %s: 0x%lx\n", name, i,
                        busy[i].failed, (unsigned long)busy[i].rv);
                failed++;
            }
        }
        CHECK_TRUE(started == BUSY_THREADS + 1 && failed == 0, name);
    }

    for (i = 0; i < opened; i++)
        funcList->C_CloseSession(busy[i].session);
    destroy_keys(session);
    funcList->C_DestroyObject(session, busyKey);
    funcList->C_DestroyObject(session, busyPub);
}

static void test_busy_token_key(CK_SESSION_HANDLE session, CK_SLOT_ID slot)
{
    CK_RV rv;

#ifdef HAVE_ECC
    rv = gen_keys(session, CKM_EC_KEY_PAIR_GEN, CKA_EC_PARAMS, ecc_p256_params,
                  sizeof(ecc_p256_params), CKA_VERIFY, CKA_SIGN);
    CHECK_RV(rv, "generate the busy EC key", CKR_OK);
    if (rv == CKR_OK) {
        busyType = CKM_ECDSA;
        busyPause = 0;
        run_busy_key(session, slot, "sign while another token key is busy",
                     waiting_sign_worker);
    }
#endif

    rv = create_rsa_keys(session);
    CHECK_RV(rv, "create the busy RSA key", CKR_OK);
    if (rv == CKR_OK) {
        busyType = CKM_RSA_PKCS;
        busyPause = BUSY_PAUSE_USEC;
        run_busy_key(session, slot,
                     "decrypt and add objects while a token key is busy",
                     waiting_write_worker);
    }
}
#endif /* !NO_RSA */

#ifdef WOLFPKCS11_MLDSA
static void test_mldsa(CK_SESSION_HANDLE session)
{
    CK_ML_DSA_PARAMETER_SET_TYPE paramSet = CKP_ML_DSA_65;
    CK_RV rv;

    rv = gen_keys(session, CKM_ML_DSA_KEY_PAIR_GEN, CKA_PARAMETER_SET,
                  &paramSet, sizeof(paramSet), CKA_VERIFY, CKA_SIGN);
    CHECK_RV(rv, "generate ML-DSA keys", CKR_OK);
    if (rv != CKR_OK)
        return;

    mech.mechanism = CKM_ML_DSA;
    run_workers("ML-DSA sign and verify", sign_verify_worker);

    destroy_keys(session);
}
#endif

#ifdef MLKEM_TEST
#define MLKEM_SECRET_LEN    32
#define MLKEM_SEED_LEN      64
#define MLKEM_768_PRIV_LEN  2400

static CK_FUNCTION_LIST_3_2* funcList32;
static CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
static CK_KEY_TYPE genericType = CKK_GENERIC_SECRET;

static CK_BYTE privValue[MLKEM_768_PRIV_LEN];
static int waiting;

/* C_EncapsulateKey and C_DecapsulateKey are only in the v3.2 list. */
static CK_RV get_v32_list(void)
{
    CK_INTERFACE* iface = NULL;
    CK_VERSION ver = { 3, 2 };
    CK_RV rv;
#ifndef HAVE_PKCS11_STATIC
    CK_C_GetInterface func;

    func = (CK_C_GetInterface)dlsym(dlib, "C_GetInterface");
    if (func == NULL)
        return CKR_FUNCTION_NOT_SUPPORTED;
    rv = func((CK_UTF8CHAR_PTR)"PKCS 11", &ver, &iface, 0);
#else
    rv = C_GetInterface((CK_UTF8CHAR_PTR)"PKCS 11", &ver, &iface, 0);
#endif
    if (rv == CKR_OK && iface == NULL)
        rv = CKR_FUNCTION_NOT_SUPPORTED;
    if (rv == CKR_OK)
        funcList32 = (CK_FUNCTION_LIST_3_2*)iface->pFunctionList;
    return rv;
}

/* Read a shared secret and destroy its object. */
static CK_RV take_secret(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE obj,
                         CK_BYTE* secret)
{
    CK_ATTRIBUTE attr = { CKA_VALUE, secret, MLKEM_SECRET_LEN };
    CK_RV rv;

    rv = funcList->C_GetAttributeValue(session, obj, &attr, 1);
    funcList->C_DestroyObject(session, obj);
    return rv;
}

/* Encapsulate, then decapsulate and compare the shared secrets. */
static void* mlkem_worker(void* arg)
{
    Worker* w = (Worker*)arg;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,       &secretClass, sizeof(secretClass) },
        { CKA_KEY_TYPE,    &genericType, sizeof(genericType) },
        { CKA_PRIVATE,     &ckFalse,     sizeof(ckFalse)     },
        { CKA_SENSITIVE,   &ckFalse,     sizeof(ckFalse)     },
        { CKA_EXTRACTABLE, &ckTrue,      sizeof(ckTrue)      },
    };
    CK_ULONG tmplCnt = sizeof(tmpl) / sizeof(*tmpl);
    CK_BYTE ct[MAX_OUT_LEN];
    CK_BYTE encSecret[MLKEM_SECRET_LEN];
    CK_BYTE decSecret[MLKEM_SECRET_LEN];
    CK_OBJECT_HANDLE obj;
    CK_ULONG ctLen;
    CK_RV rv;
    int i;

    for (i = 0; i < rounds; i++) {
        ctLen = sizeof(ct);
        rv = funcList32->C_EncapsulateKey(w->session, &mech, pubKey, tmpl,
                                          tmplCnt, ct, &ctLen, &obj);
        if (rv == CKR_OK)
            rv = take_secret(w->session, obj, encSecret);
        if (worker_check(w, "encapsulate", rv, CKR_OK) != 0)
            break;

        rv = funcList32->C_DecapsulateKey(w->session, &mech, privKey, tmpl,
                                          tmplCnt, ct, ctLen, &obj);
        if (rv == CKR_OK)
            rv = take_secret(w->session, obj, decSecret);
        if (rv == CKR_OK &&
                XMEMCMP(encSecret, decSecret, sizeof(encSecret)) != 0) {
            rv = CKR_ENCRYPTED_DATA_INVALID;
        }
        if (worker_check(w, "decapsulate", rv, CKR_OK) != 0)
            break;
    }

    return NULL;
}

/* Read the private key value at the same moment as the other threads. Half of
 * them read it from a copy they make. */
static void* mlkem_read_worker(void* arg)
{
    Worker* w = (Worker*)arg;
    CK_BYTE value[MLKEM_768_PRIV_LEN];
    CK_ATTRIBUTE attr = { CKA_VALUE, value, sizeof(value) };
    CK_ATTRIBUTE copyTmpl = { CKA_TOKEN, &ckFalse, sizeof(ckFalse) };
    CK_OBJECT_HANDLE key = privKey;
    int copy = (int)((w - workers) & 1);
    CK_RV rv = CKR_OK;

    __atomic_sub_fetch(&waiting, 1, __ATOMIC_ACQ_REL);
    while (__atomic_load_n(&waiting, __ATOMIC_ACQUIRE) > 0) { }

    if (copy)
        rv = funcList->C_CopyObject(w->session, privKey, &copyTmpl, 1, &key);
    if (worker_check(w, "copy private key", rv, CKR_OK) != 0)
        return NULL;
    rv = funcList->C_GetAttributeValue(w->session, key, &attr, 1);
    if (rv == CKR_OK && XMEMCMP(value, privValue, sizeof(value)) != 0)
        rv = CKR_DATA_INVALID;
    (void)worker_check(w, "read private key", rv, CKR_OK);
    if (copy)
        funcList->C_DestroyObject(w->session, key);

    return NULL;
}

static CK_RV create_mlkem_seed_key(CK_SESSION_HANDLE session, CK_BYTE* seed,
                                   CK_OBJECT_HANDLE* key)
{
    CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    CK_KEY_TYPE keyType = CKK_ML_KEM;
    CK_ML_KEM_PARAMETER_SET_TYPE paramSet = CKP_ML_KEM_768;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,         &privClass, sizeof(privClass) },
        { CKA_KEY_TYPE,      &keyType,   sizeof(keyType)   },
        { CKA_PARAMETER_SET, &paramSet,  sizeof(paramSet)  },
        { CKA_TOKEN,         &onToken,   sizeof(onToken)   },
        { CKA_SEED,          seed,       MLKEM_SEED_LEN    },
        { CKA_PRIVATE,       &ckFalse,   sizeof(ckFalse)   },
        { CKA_SENSITIVE,     &ckFalse,   sizeof(ckFalse)   },
        { CKA_EXTRACTABLE,   &ckTrue,    sizeof(ckTrue)    },
    };

    return funcList->C_CreateObject(session, tmpl,
                                    sizeof(tmpl) / sizeof(*tmpl), key);
}

/* The first read of a key made from a seed also calculates the public key's
 * hash, so use a new key each round. */
static void test_mlkem_first_read(CK_SESSION_HANDLE session)
{
    CK_BYTE seed[MLKEM_SEED_LEN];
    CK_ATTRIBUTE attr = { CKA_VALUE, privValue, sizeof(privValue) };
    pthread_t threads[NUM_THREADS];
    CK_OBJECT_HANDLE refKey;
    CK_RV rv = CKR_OK;
    int started = NUM_THREADS;
    int failed = 0;
    int r;
    int i;

    for (r = 0; r < rounds && rv == CKR_OK && failed == 0; r++) {
        XMEMSET(seed, r, sizeof(seed));
        rv = create_mlkem_seed_key(session, seed, &refKey);
        if (rv == CKR_OK) {
            rv = funcList->C_GetAttributeValue(session, refKey, &attr, 1);
            funcList->C_DestroyObject(session, refKey);
        }
        if (rv == CKR_OK)
            rv = create_mlkem_seed_key(session, seed, &privKey);
        if (rv != CKR_OK)
            break;

        __atomic_store_n(&waiting, NUM_THREADS, __ATOMIC_RELEASE);
        started = 0;
        for (i = 0; i < NUM_THREADS; i++) {
            workers[i].failed = NULL;
            if (pthread_create(&threads[i], NULL, mlkem_read_worker,
                               &workers[i]) != 0)
                break;
            started++;
        }
        /* Release the started threads if not all could be. */
        if (started != NUM_THREADS)
            __atomic_store_n(&waiting, 0, __ATOMIC_RELEASE);
        for (i = 0; i < started; i++) {
            pthread_join(threads[i], NULL);
            if (workers[i].failed != NULL) {
                fprintf(stderr, "round %d: thread %d: %s: 0x%lx\n", r, i,
                        workers[i].failed, (unsigned long)workers[i].rv);
                failed++;
            }
        }
        if (started != NUM_THREADS)
            failed++;
        funcList->C_DestroyObject(session, privKey);
    }

    CHECK_RV(rv, "create ML-KEM keys from seeds", CKR_OK);
    CHECK_TRUE(failed == 0, "first read of an ML-KEM private key");
}

static void test_mlkem(CK_SESSION_HANDLE session)
{
    CK_ML_KEM_PARAMETER_SET_TYPE paramSet = CKP_ML_KEM_768;
    CK_RV rv;

    rv = get_v32_list();
    CHECK_RV(rv, "get v3.2 function list", CKR_OK);
    if (rv != CKR_OK)
        return;

    rv = gen_keys(session, CKM_ML_KEM_KEY_PAIR_GEN, CKA_PARAMETER_SET,
                  &paramSet, sizeof(paramSet), CKA_ENCAPSULATE,
                  CKA_DECAPSULATE);
    CHECK_RV(rv, "generate ML-KEM keys", CKR_OK);
    if (rv != CKR_OK)
        return;

    mech.mechanism = CKM_ML_KEM;
    run_workers("ML-KEM encapsulate and decapsulate", mlkem_worker);
    destroy_keys(session);

    test_mlkem_first_read(session);
}
#endif /* MLKEM_TEST */

static void run_test(void)
{
    CK_SESSION_HANDLE session;
    CK_SESSION_INFO info;
    CK_RV rv;
    int i;

    rv = pkcs11_load();
    CHECK_RV(rv, "load module", CKR_OK);
    if (rv != CKR_OK)
        return;

    rv = pkcs11_open_session(&session);
    if (rv == CKR_OK)
        rv = funcList->C_GetSessionInfo(session, &info);
    for (i = 0; rv == CKR_OK && i < NUM_THREADS; i++) {
        rv = funcList->C_OpenSession(info.slotID,
                                     CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL,
                                     NULL, &workers[i].session);
    }
    CHECK_RV(rv, "open sessions", CKR_OK);
    for (i = 0; rv == CKR_OK && i < 2; i++) {
        onToken = (i == 0) ? CK_FALSE : CK_TRUE;
#ifndef NO_RSA
        test_rsa(session);
#endif
#ifdef HAVE_ECC
        test_ecdsa(session);
#endif
#ifdef WOLFPKCS11_MLDSA
        test_mldsa(session);
#endif
#ifdef MLKEM_TEST
        test_mlkem(session);
#endif
    }
#ifndef NO_RSA
    if (rv == CKR_OK)
        test_busy_token_key(session, info.slotID);
#endif

    funcList->C_Finalize(NULL);
    pkcs11_unload();
}

int main(int argc, char* argv[])
{
    if (argc > 1 && atoi(argv[1]) > 0)
        rounds = atoi(argv[1]);

#ifndef WOLFPKCS11_NO_ENV
    XSETENV("WOLFPKCS11_TOKEN_PATH", TEST_DIR, 1);
#endif

    printf("=== wolfPKCS11 concurrent key use test ===\n");
    run_test();
    return pkcs11_test_summary();
}

#else

int main(int argc, char* argv[])
{
    (void)argc;
    (void)argv;

    printf("No threading or no key type to test, "
           "skipping concurrent key use test\n");
    return 77;
}

#endif
