/* kdf_tls_derive_test.c
 *
 * Copyright (C) 2006-2025 wolfSSL Inc.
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
 * Tests for C_DeriveKey with the HKDF, DH, AES-CBC and TLS 1.2 mechanisms:
 * mechanism parameter validation and the attributes of the derived keys.
 */

#ifdef HAVE_CONFIG_H
    #include <wolfpkcs11/config.h>
#endif

#include <stdio.h>
#include <limits.h>

#ifndef WOLFSSL_USER_SETTINGS
    #include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/misc.h>
#include <wolfssl/wolfcrypt/kdf.h>

#ifndef WOLFPKCS11_USER_SETTINGS
    #include <wolfpkcs11/options.h>
#endif
#include <wolfpkcs11/pkcs11.h>

#ifndef HAVE_PKCS11_STATIC
#include <dlfcn.h>
#endif

#if defined(WOLFSSL_HAVE_PRF) && !defined(WOLFPKCS11_NO_STORE) && \
    !defined(_WIN32)
    #define TLS_PERSIST_TEST
    #include <unistd.h>
    #include <sys/wait.h>
#endif

#include "testdata.h"

#define TEST_DIR "./store/kdf_tls_derive_test"

/* CK_ULONG lengths above the 32-bit range can only be expressed on LP64. */
#if ULONG_MAX > 0xFFFFFFFFUL
    #define WIDE_CK_ULONG
    #define LEN_ABOVE_WORD32(n) ((CK_ULONG)0xFFFFFFFFUL + 1 + (CK_ULONG)(n))
#endif

#if defined(WOLFSSL_HAVE_PRF) && defined(WOLFPKCS11_NSS) && \
    defined(WIDE_CK_ULONG)
    #define NSS_EMS_WIDE_TEST
#endif

#ifdef WOLFSSL_HAVE_PRF
/* Longest PRF seed: wc_PRF_TLS takes at most MAX_PRF_LABSEED bytes of label
 * and seed. "master secret" and "key expansion" are both 13 bytes. */
#define TLS_PRF_MAX_SEED      (MAX_PRF_LABSEED - 13)
/* "extended master secret" is 22 bytes. */
#define TLS_EMS_MAX_HASH      (MAX_PRF_LABSEED - 22)
#endif

#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WIDE_CK_ULONG)
    #define AES_CBC_WIDE_TEST
#endif

#if defined(WOLFPKCS11_HKDF) || \
    defined(NSS_EMS_WIDE_TEST) || defined(WOLFSSL_HAVE_PRF) || \
    (!defined(NO_AES) && defined(HAVE_AES_CBC))
    #define SECRET_BASE_TESTS
#endif

#if defined(SECRET_BASE_TESTS) || !defined(NO_DH)
    #define DERIVE_TESTS
#endif

/* An NSS build keeps the historical permissive derive behavior: a key need
 * not have CKA_DERIVE and a derived key does not inherit protection. */
#if defined(WOLFPKCS11_NSS) || defined(WP11_NSS_PERMISSIVE_KEY_DEFAULTS)
    #define EXPECT_DERIVE_UNCHECKED
#endif
#if defined(WOLFPKCS11_NSS) || defined(WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT)
    #define EXPECT_NO_INHERIT
#endif

static int test_passed = 0;
static int test_failed = 0;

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

#define CHECK_RV(rv, exp, op) do {                                        \
    if ((rv) != (exp)) {                                                  \
        fprintf(stderr, "FAIL: %s: got 0x%lx, expected 0x%lx\n", op,      \
                (unsigned long)(rv), (unsigned long)(exp));               \
        test_failed++;                                                    \
        result = -1;                                                      \
        goto cleanup;                                                     \
    }                                                                     \
    else {                                                                \
        printf("PASS: %s\n", op);                                         \
        test_passed++;                                                    \
    }                                                                     \
} while (0)

#define CHECK_CKR(rv, op) CHECK_RV(rv, CKR_OK, op)

#ifdef DERIVE_TESTS
static CK_OBJECT_CLASS secretKeyClass = CKO_SECRET_KEY;
static CK_KEY_TYPE genericKeyType = CKK_GENERIC_SECRET;
static CK_BBOOL ckTrue = CK_TRUE;
static CK_BBOOL ckFalse = CK_FALSE;
#endif

#ifdef SECRET_BASE_TESTS

/* Not every SECRET_BASE_TESTS configuration uses the shared secret. */
#if defined(__GNUC__)
    #pragma GCC diagnostic push
    #pragma GCC diagnostic ignored "-Wunused-variable"
#endif
static byte baseSecret[32] = {
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
};
#if defined(__GNUC__)
    #pragma GCC diagnostic pop
#endif

/* Session secret key of the given type usable as a derive base. */
static CK_RV create_secret_base(CK_SESSION_HANDLE session, CK_KEY_TYPE type,
                                byte* value, CK_ULONG valueLen,
                                CK_OBJECT_HANDLE* obj)
{
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &type,           sizeof(type)           },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckFalse,        sizeof(ckFalse)        },
        { CKA_EXTRACTABLE, &ckTrue,         sizeof(ckTrue)         },
        { CKA_DERIVE,      &ckTrue,         sizeof(ckTrue)         },
        { CKA_VALUE,       value,           valueLen               },
    };
    CK_ULONG cnt = sizeof(tmpl) / sizeof(*tmpl);

    return funcList->C_CreateObject(session, tmpl, cnt, obj);
}
#endif /* SECRET_BASE_TESTS */

#ifdef DERIVE_TESTS
/* Derive a public, extractable generic secret of the given length. */
static CK_RV derive_generic(CK_SESSION_HANDLE session, CK_MECHANISM* mech,
                            CK_OBJECT_HANDLE base, CK_ULONG len,
                            CK_OBJECT_HANDLE* derived)
{
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckFalse,        sizeof(ckFalse)        },
        { CKA_EXTRACTABLE, &ckTrue,         sizeof(ckTrue)         },
        { CKA_VALUE_LEN,   &len,            sizeof(len)            },
    };
    CK_ULONG cnt = sizeof(tmpl) / sizeof(*tmpl);

    *derived = CK_INVALID_HANDLE;
    return funcList->C_DeriveKey(session, mech, base, tmpl, cnt, derived);
}

static void destroy_obj(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE* obj)
{
    if (*obj != CK_INVALID_HANDLE) {
        funcList->C_DestroyObject(session, *obj);
        *obj = CK_INVALID_HANDLE;
    }
}
#endif /* DERIVE_TESTS */

#if defined(WOLFPKCS11_HKDF) && defined(WIDE_CK_ULONG)
/* HKDF salt and info lengths must be representable without truncation. */
static int test_hkdf_lengths_fit_word32(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    /* HKDF-Extract keys HMAC with the salt; FIPS requires 14+ bytes. */
    byte salt[16] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                      0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    byte info[4] = { 0xf0, 0xf1, 0xf2, 0xf3 };
    CK_HKDF_PARAMS params;
    CK_MECHANISM mech = { CKM_HKDF_DERIVE, &params, sizeof(params) };
    int result = 0;

    ret = create_secret_base(session, CKK_GENERIC_SECRET, baseSecret,
                             sizeof(baseSecret), &base);
    CHECK_CKR(ret, "create HKDF base key");

    XMEMSET(&params, 0, sizeof(params));
    params.bExtract = CK_TRUE;
    params.bExpand = CK_TRUE;
    params.prfHashMechanism = CKM_SHA256;
    params.ulSaltType = CKF_HKDF_SALT_DATA;
    params.pSalt = salt;
    params.ulSaltLen = sizeof(salt);
    params.pInfo = info;
    params.ulInfoLen = sizeof(info);
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_CKR(ret, "HKDF derive with in-range lengths");
    destroy_obj(session, &derived);

    params.ulSaltLen = LEN_ABOVE_WORD32(sizeof(salt));
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "HKDF salt length beyond 32 bits rejected");
    params.ulSaltLen = sizeof(salt);

    params.bExtract = CK_FALSE;
    params.ulInfoLen = LEN_ABOVE_WORD32(sizeof(info));
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "HKDF info length beyond 32 bits rejected");

cleanup:
    destroy_obj(session, &derived);
    destroy_obj(session, &base);
    return result;
}
#endif

#ifdef NSS_EMS_WIDE_TEST
/* The extended master secret session hash length must not be truncated. */
static int test_session_hash_length_fits_word32(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    byte sessionHash[32];
    CK_VERSION version = { 3, 3 };
    CK_NSS_TLS_EXTENDED_MASTER_KEY_DERIVE_PARAMS params;
    CK_MECHANISM mech = { CKM_NSS_TLS_EXTENDED_MASTER_KEY_DERIVE, &params,
                          sizeof(params) };
    int result = 0;

    XMEMSET(sessionHash, 0xAA, sizeof(sessionHash));
    ret = create_secret_base(session, CKK_GENERIC_SECRET, baseSecret,
                             sizeof(baseSecret), &base);
    CHECK_CKR(ret, "create TLS base key");

    XMEMSET(&params, 0, sizeof(params));
    params.prfHashMechanism = CKM_SHA256;
    params.pSessionHash = sessionHash;
    params.ulSessionHashLen = sizeof(sessionHash);
    params.pVersion = &version;
    ret = derive_generic(session, &mech, base, 48, &derived);
    CHECK_CKR(ret, "extended master secret derive");
    destroy_obj(session, &derived);

    params.ulSessionHashLen = LEN_ABOVE_WORD32(sizeof(sessionHash));
    ret = derive_generic(session, &mech, base, 48, &derived);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "session hash length beyond 32 bits rejected");

cleanup:
    destroy_obj(session, &derived);
    destroy_obj(session, &base);
    return result;
}
#endif

#ifndef NO_DH
/* DH peer public value lengths are bounded by the largest supported prime. */
static int test_dh_public_length_bound(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    CK_KEY_TYPE dhType = CKK_DH;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    CK_MECHANISM mech;
    byte padded[8192 / 8 + 1];
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,       &privClass,     sizeof(privClass)      },
        { CKA_KEY_TYPE,    &dhType,        sizeof(dhType)         },
        { CKA_PRIVATE,     &ckFalse,       sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckFalse,       sizeof(ckFalse)        },
        { CKA_EXTRACTABLE, &ckTrue,        sizeof(ckTrue)         },
        { CKA_DERIVE,      &ckTrue,        sizeof(ckTrue)         },
        { CKA_PRIME,       dh_ffdhe2048_p, sizeof(dh_ffdhe2048_p) },
        { CKA_BASE,        dh_ffdhe2048_g, sizeof(dh_ffdhe2048_g) },
        { CKA_VALUE,       dh_2048_priv,   sizeof(dh_2048_priv)   },
    };
    int result = 0;

    ret = funcList->C_CreateObject(session, tmpl,
                                   sizeof(tmpl) / sizeof(*tmpl), &base);
    CHECK_CKR(ret, "create DH base key");

    mech.mechanism = CKM_DH_PKCS_DERIVE;
    mech.pParameter = dh_2048_peer;
    mech.ulParameterLen = sizeof(dh_2048_peer);
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_CKR(ret, "DH derive with peer public value");
    destroy_obj(session, &derived);

    XMEMSET(padded, 0, sizeof(padded));
    XMEMCPY(padded + sizeof(padded) - sizeof(dh_2048_peer), dh_2048_peer,
            sizeof(dh_2048_peer));
    mech.pParameter = padded;
    mech.ulParameterLen = sizeof(padded);
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "DH public value longer than any prime rejected");

#ifdef WIDE_CK_ULONG
    mech.pParameter = dh_2048_peer;
    mech.ulParameterLen = LEN_ABOVE_WORD32(sizeof(dh_2048_peer));
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "DH public value length beyond 32 bits rejected");
#endif

cleanup:
    destroy_obj(session, &derived);
    destroy_obj(session, &base);
    return result;
}
#endif

#ifdef AES_CBC_WIDE_TEST
/* The AES-CBC encrypt-data length must be representable in 32 bits. */
static int test_aes_cbc_data_length_fits_word32(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    byte key[sizeof(aes_cbc_key)];
    byte plain[sizeof(aes_cbc_plain)];
    CK_AES_CBC_ENCRYPT_DATA_PARAMS params;
    CK_MECHANISM mech = { CKM_AES_CBC_ENCRYPT_DATA, &params, sizeof(params) };
    int result = 0;

    XMEMCPY(key, aes_cbc_key, sizeof(key));
    XMEMCPY(plain, aes_cbc_plain, sizeof(plain));
    ret = create_secret_base(session, CKK_AES, key, sizeof(key), &base);
    CHECK_CKR(ret, "create AES base key");

    XMEMSET(&params, 0, sizeof(params));
    XMEMCPY(params.iv, aes_cbc_iv, sizeof(params.iv));
    params.pData = plain;
    params.length = sizeof(plain);
    ret = derive_generic(session, &mech, base, sizeof(plain), &derived);
    CHECK_CKR(ret, "AES-CBC encrypt-data derive");
    destroy_obj(session, &derived);

    params.length = LEN_ABOVE_WORD32(sizeof(plain));
    ret = derive_generic(session, &mech, base, sizeof(plain), &derived);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "AES-CBC data length beyond 32 bits rejected");

cleanup:
    destroy_obj(session, &derived);
    destroy_obj(session, &base);
    return result;
}
#endif

#ifdef WOLFSSL_HAVE_PRF
static byte clientRandom[32] = {
    0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70,
    0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
    0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0x80
};
static byte serverRandom[32] = {
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50,
    0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
    0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60
};

static void tls_key_mat_init(CK_TLS12_KEY_MAT_PARAMS* params,
                             CK_SSL3_KEY_MAT_OUT* out, CK_ULONG macBits,
                             CK_ULONG keyBits, CK_ULONG ivBits)
{
    XMEMSET(out, 0, sizeof(*out));
    out->hClientMacSecret = CK_INVALID_HANDLE;
    out->hServerMacSecret = CK_INVALID_HANDLE;
    out->hClientKey = CK_INVALID_HANDLE;
    out->hServerKey = CK_INVALID_HANDLE;
    XMEMSET(params, 0, sizeof(*params));
    params->ulMacSizeInBits = macBits;
    params->ulKeySizeInBits = keyBits;
    params->ulIVSizeInBits = ivBits;
    params->bIsExport = CK_FALSE;
    params->RandomInfo.pClientRandom = clientRandom;
    params->RandomInfo.ulClientRandomLen = sizeof(clientRandom);
    params->RandomInfo.pServerRandom = serverRandom;
    params->RandomInfo.ulServerRandomLen = sizeof(serverRandom);
    params->pReturnedKeyMaterial = out;
    params->prfHashMechanism = CKM_SHA256;
}

static void tls_master_params_init(CK_TLS12_MASTER_KEY_DERIVE_PARAMS* params,
                                   CK_VERSION* version)
{
    XMEMSET(params, 0, sizeof(*params));
    params->RandomInfo.pClientRandom = clientRandom;
    params->RandomInfo.ulClientRandomLen = sizeof(clientRandom);
    params->RandomInfo.pServerRandom = serverRandom;
    params->RandomInfo.ulServerRandomLen = sizeof(serverRandom);
    params->pVersion = version;
    params->prfHashMechanism = CKM_SHA256;
}

static CK_RV tls_key_mat_derive(CK_SESSION_HANDLE session,
                                CK_OBJECT_HANDLE base,
                                CK_TLS12_KEY_MAT_PARAMS* params,
                                CK_ATTRIBUTE* tmpl, CK_ULONG cnt)
{
    CK_MECHANISM mech;
    CK_ATTRIBUTE defTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckFalse,        sizeof(ckFalse)        },
        { CKA_EXTRACTABLE, &ckTrue,         sizeof(ckTrue)         },
    };

    if (tmpl == NULL) {
        tmpl = defTmpl;
        cnt = sizeof(defTmpl) / sizeof(*defTmpl);
    }
    mech.mechanism = CKM_TLS12_KEY_AND_MAC_DERIVE;
    mech.pParameter = params;
    mech.ulParameterLen = sizeof(*params);

    return funcList->C_DeriveKey(session, &mech, base, tmpl, cnt, NULL);
}

static void destroy_key_mat(CK_SESSION_HANDLE session,
                            CK_SSL3_KEY_MAT_OUT* out)
{
    destroy_obj(session, &out->hClientMacSecret);
    destroy_obj(session, &out->hServerMacSecret);
    destroy_obj(session, &out->hClientKey);
    destroy_obj(session, &out->hServerKey);
}

/* Every TLS key material size must be a whole number of bytes. */
static int test_tls_key_sizes_byte_aligned(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_TLS12_KEY_MAT_PARAMS params;
    CK_SSL3_KEY_MAT_OUT out;
    byte ivClient[16];
    byte ivServer[16];
    byte master[48];
    int result = 0;

    XMEMSET(master, 0x5c, sizeof(master));
    tls_key_mat_init(&params, &out, 256, 128, 128);
    ret = create_secret_base(session, CKK_GENERIC_SECRET, master,
                             sizeof(master), &base);
    CHECK_CKR(ret, "create TLS master secret");

    out.pIVClient = ivClient;
    out.pIVServer = ivServer;
    ret = tls_key_mat_derive(session, base, &params, NULL, 0);
    CHECK_CKR(ret, "TLS key and MAC derive");
    destroy_key_mat(session, &out);

    tls_key_mat_init(&params, &out, 4, 4, 0);
    ret = tls_key_mat_derive(session, base, &params, NULL, 0);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "TLS MAC and key sizes not whole bytes rejected");

    tls_key_mat_init(&params, &out, 256, 128, 4);
    out.pIVClient = ivClient;
    out.pIVServer = ivServer;
    ret = tls_key_mat_derive(session, base, &params, NULL, 0);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "TLS IV size not whole bytes rejected");

cleanup:
    destroy_key_mat(session, &out);
    destroy_obj(session, &base);
    return result;
}

#ifndef NO_AES
static CK_RV read_key_value(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE obj,
                            byte* value, CK_ULONG* len, CK_KEY_TYPE* type)
{
    CK_ATTRIBUTE get[] = {
        { CKA_VALUE,    value, *len          },
        { CKA_KEY_TYPE, type,  sizeof(*type) },
    };
    CK_RV ret;

    ret = funcList->C_GetAttributeValue(session, obj, get, 2);
    *len = get[0].ulValueLen;
    return ret;
}

/* The MAC keys are generic secrets of the MAC size whatever key type and
 * length the template gives the cipher keys. */
static int test_tls_key_mat_cipher_template(CK_SESSION_HANDLE session)
{
    static const CK_ULONG macBits[] = { 160, 256 };
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_TLS12_KEY_MAT_PARAMS params;
    CK_SSL3_KEY_MAT_OUT out;
    CK_SSL3_KEY_MAT_OUT ref;
    CK_KEY_TYPE aesType = CKK_AES;
    CK_KEY_TYPE type;
    CK_ULONG keyLen = 16;
    CK_ATTRIBUTE aesTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &aesType,        sizeof(aesType)        },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckFalse,        sizeof(ckFalse)        },
        { CKA_EXTRACTABLE, &ckTrue,         sizeof(ckTrue)         },
        { CKA_VALUE_LEN,   &keyLen,         sizeof(keyLen)         },
    };
    byte master[48];
    byte refMac[32];
    byte mac[32];
    byte key[32];
    CK_ULONG refLen;
    CK_ULONG len;
    size_t i;
    int result = 0;

    XMEMSET(&out, 0, sizeof(out));
    XMEMSET(&ref, 0, sizeof(ref));
    XMEMSET(master, 0x3c, sizeof(master));
    ret = create_secret_base(session, CKK_GENERIC_SECRET, master,
                             sizeof(master), &base);
    CHECK_CKR(ret, "create TLS master secret");

    for (i = 0; i < sizeof(macBits) / sizeof(*macBits); i++) {
        tls_key_mat_init(&params, &ref, macBits[i], 128, 0);
        ret = tls_key_mat_derive(session, base, &params, NULL, 0);
        CHECK_CKR(ret, "TLS key and MAC derive with generic template");
        refLen = sizeof(refMac);
        ret = read_key_value(session, ref.hClientMacSecret, refMac, &refLen,
                             &type);
        CHECK_CKR(ret, "read reference MAC key");
        destroy_key_mat(session, &ref);

        tls_key_mat_init(&params, &out, macBits[i], 128, 0);
        ret = tls_key_mat_derive(session, base, &params, aesTmpl,
                                 sizeof(aesTmpl) / sizeof(*aesTmpl));
        CHECK_CKR(ret, "TLS key and MAC derive with AES template");
        len = sizeof(mac);
        ret = read_key_value(session, out.hClientMacSecret, mac, &len, &type);
        CHECK_CKR(ret, "read MAC key");
        CHECK_RV(type, CKK_GENERIC_SECRET, "MAC key is a generic secret");
        CHECK_RV(len, macBits[i] / 8, "MAC key has the MAC size");
        CHECK_RV(XMEMCMP(mac, refMac, len), 0, "MAC key value unchanged");
        len = sizeof(key);
        ret = read_key_value(session, out.hClientKey, key, &len, &type);
        CHECK_CKR(ret, "read cipher key");
        CHECK_RV(type, CKK_AES, "cipher key takes the template key type");
        CHECK_RV(len, keyLen, "cipher key takes the template length");

        destroy_key_mat(session, &out);
    }

    tls_key_mat_init(&params, &out, 256, 256, 0);
    ret = tls_key_mat_derive(session, base, &params, aesTmpl,
                             sizeof(aesTmpl) / sizeof(*aesTmpl));
    CHECK_RV(ret, CKR_TEMPLATE_INCONSISTENT,
             "template length short of cipher keys");
    keyLen = 32;
    tls_key_mat_init(&params, &out, 256, 128, 0);
    ret = tls_key_mat_derive(session, base, &params, aesTmpl,
                             sizeof(aesTmpl) / sizeof(*aesTmpl));
    CHECK_RV(ret, CKR_TEMPLATE_INCONSISTENT,
             "template length longer than cipher keys");

cleanup:
    destroy_key_mat(session, &out);
    destroy_key_mat(session, &ref);
    destroy_obj(session, &base);
    return result;
}
#endif

/* Key material sizes are capped, and the IVs, returned in the clear, must not
 * read out the key block from its start (Fenrir 17781). */
static int test_tls_key_mat_size_bounds(CK_SESSION_HANDLE session)
{
    static const struct {
        CK_ULONG macBits;
        CK_ULONG keyBits;
        CK_ULONG ivBits;
        CK_RV exp;
        const char* desc;
    } cases[] = {
        /* Whole key block of a SHA-256 MAC, AES-128 derive as the IVs. */
        { 0, 0, 2 * (256 + 128), CKR_MECHANISM_PARAM_INVALID,
          "TLS IVs without MAC or key rejected" },
        { 256, 0, 128, CKR_MECHANISM_PARAM_INVALID,
          "TLS IVs without a cipher key rejected" },
        { 0, 120, 96, CKR_MECHANISM_PARAM_INVALID,
          "TLS IVs after a short cipher key rejected" },
        { 256, 128, 136, CKR_MECHANISM_PARAM_INVALID,
          "TLS IVs longer than a cipher block rejected" },
        { 392, 128, 0, CKR_MECHANISM_PARAM_INVALID,
          "TLS MAC secret over 48 bytes rejected" },
        { 256, 264, 0, CKR_MECHANISM_PARAM_INVALID,
          "TLS cipher key over 32 bytes rejected" },
        { 384, 256, 128, CKR_OK, "TLS largest sizes accepted" },
        { 0, 128, 32, CKR_OK, "TLS AES-128-GCM sizes accepted" },
        { 0, 256, 96, CKR_OK, "TLS ChaCha20-Poly1305 sizes accepted" },
        { 256, 128, 128, CKR_OK, "TLS IVs of a cipher block accepted" },
        { 256, 0, 0, CKR_OK, "TLS MAC only sizes accepted" },
    };
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_TLS12_KEY_MAT_PARAMS params;
    CK_SSL3_KEY_MAT_OUT out;
    /* Room for every IV asked for, so a regression can't overflow. */
    byte ivClient[2 * (256 + 128) / 8];
    byte ivServer[2 * (256 + 128) / 8];
    byte zero[sizeof(ivClient)];
    byte master[48];
    size_t i;
    int result = 0;

    XMEMSET(master, 0x5c, sizeof(master));
    XMEMSET(zero, 0, sizeof(zero));
    tls_key_mat_init(&params, &out, 0, 0, 0);
    ret = create_secret_base(session, CKK_GENERIC_SECRET, master,
                             sizeof(master), &base);
    CHECK_CKR(ret, "create TLS master secret");

    for (i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
        tls_key_mat_init(&params, &out, cases[i].macBits, cases[i].keyBits,
                         cases[i].ivBits);
        XMEMSET(ivClient, 0, sizeof(ivClient));
        XMEMSET(ivServer, 0, sizeof(ivServer));
        out.pIVClient = ivClient;
        out.pIVServer = ivServer;
        ret = tls_key_mat_derive(session, base, &params, NULL, 0);
        CHECK_RV(ret, cases[i].exp, cases[i].desc);
        if (ret != CKR_OK) {
            if (XMEMCMP(ivClient, zero, sizeof(zero)) != 0 ||
                    XMEMCMP(ivServer, zero, sizeof(zero)) != 0)
                ret = CKR_GENERAL_ERROR;
            else
                ret = CKR_OK;
            CHECK_CKR(ret, "rejected TLS derive returns no IVs");
        }
        destroy_key_mat(session, &out);
    }

cleanup:
    destroy_key_mat(session, &out);
    destroy_obj(session, &base);
    return result;
}
#endif

#if !defined(NO_AES) && defined(HAVE_AES_CBC)
/* AES-CBC encrypt-data derives the CBC encryption of the data. */
static int test_aes_cbc_encrypt_data_value(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    byte key[sizeof(aes_cbc_key)];
    byte plain[sizeof(aes_cbc_plain)];
    byte value[sizeof(aes_cbc_cipher)];
    CK_ATTRIBUTE valueAttr = { CKA_VALUE, value, sizeof(value) };
    CK_AES_CBC_ENCRYPT_DATA_PARAMS params;
    CK_MECHANISM mech = { CKM_AES_CBC_ENCRYPT_DATA, &params, sizeof(params) };
    int result = 0;

    XMEMCPY(key, aes_cbc_key, sizeof(key));
    XMEMCPY(plain, aes_cbc_plain, sizeof(plain));
    ret = create_secret_base(session, CKK_AES, key, sizeof(key), &base);
    CHECK_CKR(ret, "create AES base key");

    XMEMSET(&params, 0, sizeof(params));
    XMEMCPY(params.iv, aes_cbc_iv, sizeof(params.iv));
    params.pData = plain;
    params.length = sizeof(plain);
    ret = derive_generic(session, &mech, base, sizeof(plain), &derived);
    CHECK_CKR(ret, "AES-CBC encrypt-data derive");

    ret = funcList->C_GetAttributeValue(session, derived, &valueAttr, 1);
    CHECK_CKR(ret, "read derived key value");
    if (valueAttr.ulValueLen != sizeof(aes_cbc_cipher) ||
            XMEMCMP(value, aes_cbc_cipher, sizeof(aes_cbc_cipher)) != 0)
        ret = CKR_GENERAL_ERROR;
    CHECK_CKR(ret, "derived key is the CBC encryption of the data");

cleanup:
    destroy_obj(session, &derived);
    destroy_obj(session, &base);
    return result;
}
#endif

#ifdef WOLFSSL_HAVE_PRF
#if !defined(WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT) && !defined(WOLFPKCS11_NSS)
/* Key expansion refuses keys less protected than the master secret. */
static int test_tls_key_mat_weaker_template(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_TLS12_KEY_MAT_PARAMS params;
    CK_SSL3_KEY_MAT_OUT out;
    byte master[48];
    CK_BBOOL sensitive = CK_FALSE;
    CK_BBOOL extractable = CK_TRUE;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
        { CKA_DERIVE,      &ckTrue,         sizeof(ckTrue)         },
        { CKA_VALUE,       master,          sizeof(master)         },
    };
    CK_ATTRIBUTE dupTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
        { CKA_EXTRACTABLE, &ckTrue,         sizeof(ckTrue)         },
    };
    CK_ATTRIBUTE get[] = {
        { CKA_SENSITIVE,   &sensitive,      sizeof(sensitive)      },
        { CKA_EXTRACTABLE, &extractable,    sizeof(extractable)    },
    };
    int result = 0;

    XMEMSET(master, 0x5c, sizeof(master));
    tls_key_mat_init(&params, &out, 256, 128, 0);
    ret = funcList->C_CreateObject(session, tmpl,
                                   sizeof(tmpl) / sizeof(*tmpl), &base);
    CHECK_CKR(ret, "create protected TLS master secret");

    out.hClientMacSecret = base;
    out.hServerKey = base;
    ret = tls_key_mat_derive(session, base, &params, NULL, 0);
    CHECK_RV(ret, CKR_TEMPLATE_INCONSISTENT,
             "TLS key and MAC derive into a weaker template refused");
    if (out.hClientMacSecret != CK_INVALID_HANDLE ||
            out.hServerKey != CK_INVALID_HANDLE)
        ret = CKR_GENERAL_ERROR;
    else
        ret = CKR_OK;
    CHECK_CKR(ret, "no keys from the refused template");

    ret = tls_key_mat_derive(session, base, &params, dupTmpl,
                             sizeof(dupTmpl) / sizeof(*dupTmpl));
    CHECK_RV(ret, CKR_TEMPLATE_INCONSISTENT,
             "TLS key and MAC derive with a repeated weaker attribute refused");
    if (out.hClientMacSecret != CK_INVALID_HANDLE ||
            out.hServerMacSecret != CK_INVALID_HANDLE ||
            out.hClientKey != CK_INVALID_HANDLE ||
            out.hServerKey != CK_INVALID_HANDLE)
        ret = CKR_GENERAL_ERROR;
    else
        ret = CKR_OK;
    CHECK_CKR(ret, "no keys from the repeated weaker attribute");

    ret = tls_key_mat_derive(session, base, &params, tmpl, 2);
    CHECK_CKR(ret, "TLS key and MAC derive with protection left out");
    ret = funcList->C_GetAttributeValue(session, out.hClientKey, get, 2);
    CHECK_CKR(ret, "read client key protection");
    if (sensitive != CK_TRUE || extractable != CK_FALSE)
        ret = CKR_GENERAL_ERROR;
    CHECK_CKR(ret, "client key takes the master secret's protection");

cleanup:
    destroy_key_mat(session, &out);
    destroy_obj(session, &base);
    return result;
}

/* Derive with the sizes given and check a refused derive returns nothing. */
static CK_RV tls_key_mat_derive_sizes(CK_SESSION_HANDLE session,
                                      CK_OBJECT_HANDLE base,
                                      CK_TLS12_KEY_MAT_PARAMS* params,
                                      CK_SSL3_KEY_MAT_OUT* out,
                                      CK_ULONG keyBits, CK_ULONG ivBits,
                                      CK_ATTRIBUTE* tmpl, CK_ULONG cnt)
{
    static byte ivClient[16];
    static byte ivServer[16];
    static const byte zero[16] = { 0 };
    CK_RV ret;

    params->ulMacSizeInBits = 0;
    params->ulKeySizeInBits = keyBits;
    params->ulIVSizeInBits = ivBits;
    XMEMSET(ivClient, 0, sizeof(ivClient));
    XMEMSET(ivServer, 0, sizeof(ivServer));
    out->pIVClient = ivClient;
    out->pIVServer = ivServer;
    ret = tls_key_mat_derive(session, base, params, tmpl, cnt);
    if (ret != CKR_OK && (out->hClientKey != CK_INVALID_HANDLE ||
            XMEMCMP(ivClient, zero, sizeof(zero)) != 0 ||
            XMEMCMP(ivServer, zero, sizeof(zero)) != 0)) {
        ret = CKR_GENERAL_ERROR;
    }
    return ret;
}

/* A protected master secret is tied to the sizes of its first key and MAC
 * derive, as other sizes would return its keys' bytes as IVs. With AES-128
 * sizes the IVs are the AES-256-GCM server key (Fenrir 17781). */
static int test_tls_key_mat_sizes_locked(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE copy = CK_INVALID_HANDLE;
    CK_TLS12_KEY_MAT_PARAMS params;
    CK_SSL3_KEY_MAT_OUT out;
    byte master[48];
    byte otherRandom[32];
    CK_ATTRIBUTE baseTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
        { CKA_DERIVE,      &ckTrue,         sizeof(ckTrue)         },
        { CKA_VALUE,       master,          sizeof(master)         },
    };
    CK_ATTRIBUTE keyTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
    };
    CK_ULONG keyCnt = sizeof(keyTmpl) / sizeof(*keyTmpl);
    int result = 0;

    XMEMSET(master, 0x5c, sizeof(master));
    XMEMSET(otherRandom, 0x2a, sizeof(otherRandom));
    tls_key_mat_init(&params, &out, 0, 0, 0);
    ret = funcList->C_CreateObject(session, baseTmpl,
                                   sizeof(baseTmpl) / sizeof(*baseTmpl),
                                   &base);
    CHECK_CKR(ret, "create protected TLS master secret");

    ret = tls_key_mat_derive_sizes(session, base, &params, &out, 256, 32,
                                   keyTmpl, keyCnt);
    CHECK_CKR(ret, "TLS derive with AES-256-GCM sizes");
    destroy_key_mat(session, &out);

    ret = tls_key_mat_derive_sizes(session, base, &params, &out, 128, 128,
                                   keyTmpl, keyCnt);
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "TLS derive with other sizes refused");

#ifdef WOLFSSL_SHA384
    params.prfHashMechanism = CKM_SHA384;
    ret = tls_key_mat_derive_sizes(session, base, &params, &out, 256, 32,
                                   keyTmpl, keyCnt);
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "TLS derive with another PRF hash refused");
#endif
    /* The same PRF hash named by its HMAC mechanism. */
    params.prfHashMechanism = CKM_SHA256_HMAC;
    ret = tls_key_mat_derive_sizes(session, base, &params, &out, 256, 32,
                                   keyTmpl, keyCnt);
    CHECK_CKR(ret, "TLS derive with the PRF hash as an HMAC mechanism");
    destroy_key_mat(session, &out);
    params.prfHashMechanism = CKM_SHA256;

    /* Resuming a session derives the same sizes from new randoms. */
    params.RandomInfo.pClientRandom = otherRandom;
    ret = tls_key_mat_derive_sizes(session, base, &params, &out, 256, 32,
                                   keyTmpl, keyCnt);
    CHECK_CKR(ret, "TLS derive with the same sizes and new randoms");
    destroy_key_mat(session, &out);

    ret = funcList->C_CopyObject(session, base, NULL, 0, &copy);
    CHECK_CKR(ret, "copy protected TLS master secret");
    ret = tls_key_mat_derive_sizes(session, copy, &params, &out, 128, 128,
                                   keyTmpl, keyCnt);
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "TLS derive from a copy with other sizes refused");
    ret = tls_key_mat_derive_sizes(session, copy, &params, &out, 256, 32,
                                   keyTmpl, keyCnt);
    CHECK_CKR(ret, "TLS derive from a copy with the same sizes");

cleanup:
    destroy_key_mat(session, &out);
    destroy_obj(session, &copy);
    destroy_obj(session, &base);
    return result;
}

/* A master secret tied to TLS key material sizes is kept to the TLS
 * mechanisms, so no other mechanism can stand in for a derive with other
 * sizes. */
static int test_tls_key_mat_locked_mechanisms(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE other = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    CK_TLS12_KEY_MAT_PARAMS params;
    CK_SSL3_KEY_MAT_OUT out;
    CK_TLS_MAC_PARAMS macParams;
    CK_MECHANISM tlsMac = { CKM_TLS_MAC, &macParams, sizeof(macParams) };
#ifndef NO_SHA256
    CK_MECHANISM hmac = { CKM_SHA256_HMAC, NULL, 0 };
#endif
#ifdef WOLFPKCS11_CONCATENATE
    CK_KEY_DERIVATION_STRING_DATA strData;
    CK_MECHANISM concatData = { CKM_CONCATENATE_BASE_AND_DATA, &strData,
                                sizeof(strData) };
    CK_MECHANISM concatKey = { CKM_CONCATENATE_BASE_AND_KEY, &base,
                               sizeof(base) };
#endif
#ifdef WOLFPKCS11_HKDF
    CK_HKDF_PARAMS hkdfParams;
    CK_MECHANISM hkdf = { CKM_HKDF_DERIVE, &hkdfParams, sizeof(hkdfParams) };
    CK_ULONG hkdfLen = 32;
#endif
    byte master[48];
    byte data[32];
    byte mac[12];
    CK_ULONG macLen = sizeof(mac);
    CK_ATTRIBUTE baseTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
        { CKA_DERIVE,      &ckTrue,         sizeof(ckTrue)         },
        { CKA_SIGN,        &ckTrue,         sizeof(ckTrue)         },
        { CKA_VERIFY,      &ckTrue,         sizeof(ckTrue)         },
        { CKA_VALUE,       master,          sizeof(master)         },
    };
    CK_ATTRIBUTE keyTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
    };
    CK_ULONG keyCnt = sizeof(keyTmpl) / sizeof(*keyTmpl);
#ifdef WOLFPKCS11_HKDF
    CK_ATTRIBUTE hkdfTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
        { CKA_VALUE_LEN,   &hkdfLen,        sizeof(hkdfLen)        },
    };
#endif
    int result = 0;

    XMEMSET(master, 0x5c, sizeof(master));
    XMEMSET(data, 0x3c, sizeof(data));
    tls_key_mat_init(&params, &out, 0, 0, 0);
    ret = funcList->C_CreateObject(session, baseTmpl,
                                   sizeof(baseTmpl) / sizeof(*baseTmpl),
                                   &base);
    CHECK_CKR(ret, "create protected TLS master secret");
    ret = create_secret_base(session, CKK_GENERIC_SECRET, data, sizeof(data),
                             &other);
    CHECK_CKR(ret, "create other secret");
    ret = tls_key_mat_derive_sizes(session, base, &params, &out, 256, 32,
                                   keyTmpl, keyCnt);
    CHECK_CKR(ret, "TLS derive ties the master secret to its sizes");
    destroy_key_mat(session, &out);

    macParams.prfHashMechanism = CKM_SHA256;
    macParams.ulMacLength = sizeof(mac);
    macParams.ulServerOrClient = 2;
    ret = funcList->C_SignInit(session, &tlsMac, base);
    CHECK_CKR(ret, "TLS MAC sign with a tied master secret");
    ret = funcList->C_Sign(session, data, sizeof(data), mac, &macLen);
    CHECK_CKR(ret, "TLS MAC with a tied master secret");

#ifndef NO_SHA256
    ret = funcList->C_SignInit(session, &hmac, base);
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "HMAC sign with a tied master secret refused");
    ret = funcList->C_VerifyInit(session, &hmac, base);
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "HMAC verify with a tied master secret refused");
#endif

#ifdef WOLFPKCS11_CONCATENATE
    strData.pData = NULL;
    strData.ulLen = 0;
    ret = funcList->C_DeriveKey(session, &concatData, base, keyTmpl, keyCnt,
                                &derived);
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "concatenating a tied master secret with data refused");
    ret = funcList->C_DeriveKey(session, &concatKey, other, keyTmpl, keyCnt,
                                &derived);
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "concatenating a key with a tied master secret refused");
#endif

#ifdef WOLFPKCS11_HKDF
    XMEMSET(&hkdfParams, 0, sizeof(hkdfParams));
    hkdfParams.bExtract = CK_TRUE;
    hkdfParams.bExpand = CK_TRUE;
    hkdfParams.prfHashMechanism = CKM_SHA256;
    hkdfParams.ulSaltType = CKF_HKDF_SALT_NULL;
    ret = funcList->C_DeriveKey(session, &hkdf, base, hkdfTmpl,
                                sizeof(hkdfTmpl) / sizeof(*hkdfTmpl),
                                &derived);
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "HKDF from a tied master secret refused");
    hkdfParams.ulSaltType = CKF_HKDF_SALT_KEY;
    hkdfParams.hSaltKey = base;
    ret = funcList->C_DeriveKey(session, &hkdf, other, hkdfTmpl,
                                sizeof(hkdfTmpl) / sizeof(*hkdfTmpl),
                                &derived);
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "HKDF salted with a tied master secret refused");
#endif

cleanup:
    destroy_key_mat(session, &out);
    destroy_obj(session, &derived);
    destroy_obj(session, &other);
    destroy_obj(session, &base);
    return result;
}

#ifndef NO_AES
/* A derive that fails before returning keys or IVs leaves the master secret
 * free to be tied to other sizes. */
static int test_tls_key_mat_failed_derive_unpinned(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_TLS12_KEY_MAT_PARAMS params;
    CK_SSL3_KEY_MAT_OUT out;
    CK_KEY_TYPE aesKeyType = CKK_AES;
    byte master[48];
    CK_ATTRIBUTE baseTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
        { CKA_DERIVE,      &ckTrue,         sizeof(ckTrue)         },
        { CKA_VALUE,       master,          sizeof(master)         },
    };
    CK_ATTRIBUTE keyTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
    };
    CK_ATTRIBUTE aesTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &aesKeyType,     sizeof(aesKeyType)     },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
    };
    CK_ULONG keyCnt = sizeof(keyTmpl) / sizeof(*keyTmpl);
    int result = 0;

    XMEMSET(master, 0x5c, sizeof(master));
    tls_key_mat_init(&params, &out, 0, 0, 0);
    ret = funcList->C_CreateObject(session, baseTmpl,
                                   sizeof(baseTmpl) / sizeof(*baseTmpl),
                                   &base);
    CHECK_CKR(ret, "create protected TLS master secret");

    /* The 32 byte MAC secrets make AES-256 keys, then the 20 byte client key
     * fails, after the PRF ran and before any key was added. */
    tls_key_mat_init(&params, &out, 256, 160, 0);
    ret = tls_key_mat_derive(session, base, &params, aesTmpl,
                             sizeof(aesTmpl) / sizeof(*aesTmpl));
    if (ret == CKR_OK || ret == CKR_KEY_FUNCTION_NOT_PERMITTED ||
            out.hClientMacSecret != CK_INVALID_HANDLE ||
            out.hServerMacSecret != CK_INVALID_HANDLE)
        ret = CKR_GENERAL_ERROR;
    else
        ret = CKR_OK;
    CHECK_CKR(ret, "TLS derive into a bad AES key size fails");
    destroy_key_mat(session, &out);

    ret = tls_key_mat_derive_sizes(session, base, &params, &out, 256, 32,
                                   keyTmpl, keyCnt);
    CHECK_CKR(ret, "TLS derive with other sizes after a failed derive");
    destroy_key_mat(session, &out);

    tls_key_mat_init(&params, &out, 256, 160, 0);
    ret = tls_key_mat_derive(session, base, &params, keyTmpl, keyCnt);
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "TLS derive with the failed sizes refused once tied");

cleanup:
    destroy_key_mat(session, &out);
    destroy_obj(session, &base);
    return result;
}
#endif

/* A derive that fails after adding some of its keys keeps the tie, as another
 * session could use those keys until they were removed. */
#define TLS_FILL_MAX    64
static int test_tls_key_mat_partial_derive_tied(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_SESSION_HANDLE fillSession = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE fill[TLS_FILL_MAX];
    CK_ULONG fillCnt = 0;
    CK_TLS12_KEY_MAT_PARAMS params;
    CK_SSL3_KEY_MAT_OUT out;
    byte master[48];
    byte fillValue[16];
    CK_ATTRIBUTE baseTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
        { CKA_DERIVE,      &ckTrue,         sizeof(ckTrue)         },
        { CKA_VALUE,       master,          sizeof(master)         },
    };
    CK_ATTRIBUTE keyTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
    };
    CK_ULONG keyCnt = sizeof(keyTmpl) / sizeof(*keyTmpl);
    CK_ULONG i;
    int result = 0;

    (void)session;
    for (i = 0; i < TLS_FILL_MAX; i++)
        fill[i] = CK_INVALID_HANDLE;
    XMEMSET(master, 0x5c, sizeof(master));
    XMEMSET(fillValue, 0x11, sizeof(fillValue));
    tls_key_mat_init(&params, &out, 0, 0, 0);
    /* A session of its own, so its object table holds only these. */
    ret = funcList->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                                  NULL, NULL, &fillSession);
    CHECK_CKR(ret, "open session to fill");
    ret = funcList->C_CreateObject(fillSession, baseTmpl,
                                   sizeof(baseTmpl) / sizeof(*baseTmpl),
                                   &base);
    CHECK_CKR(ret, "create protected TLS master secret");

    /* Fill the object table and free two places, so a derive of four keys
     * adds two and fails on the third. */
    while (fillCnt < TLS_FILL_MAX) {
        ret = create_secret_base(fillSession, CKK_GENERIC_SECRET, fillValue,
                                 sizeof(fillValue), &fill[fillCnt]);
        if (ret != CKR_OK)
            break;
        fillCnt++;
    }
    if (ret != CKR_DEVICE_MEMORY || fillCnt < 2) {
        printf("SKIP: session object table not full after %d objects\n",
               TLS_FILL_MAX);
        ret = CKR_OK;
        goto cleanup;
    }
    destroy_obj(fillSession, &fill[--fillCnt]);
    destroy_obj(fillSession, &fill[--fillCnt]);

    ret = tls_key_mat_derive_sizes(fillSession, base, &params, &out, 256, 32,
                                   keyTmpl, keyCnt);
    CHECK_RV(ret, CKR_DEVICE_MEMORY,
             "TLS derive with room for two of its keys fails");
    while (fillCnt > 0)
        destroy_obj(fillSession, &fill[--fillCnt]);

    ret = tls_key_mat_derive_sizes(fillSession, base, &params, &out, 128, 128,
                                   keyTmpl, keyCnt);
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "TLS derive with other sizes after keys were added refused");
    ret = tls_key_mat_derive_sizes(fillSession, base, &params, &out, 256, 32,
                                   keyTmpl, keyCnt);
    CHECK_CKR(ret, "TLS derive with the sizes of the partial derive");

cleanup:
    if (fillSession != CK_INVALID_HANDLE) {
        destroy_key_mat(fillSession, &out);
        while (fillCnt > 0)
            destroy_obj(fillSession, &fill[--fillCnt]);
        destroy_obj(fillSession, &base);
        funcList->C_CloseSession(fillSession);
    }
    return result;
}

/* A protected master secret made by a TLS master derive is kept to the TLS
 * mechanisms from the start, as its sizes are only known at its first key and
 * MAC derive. Until then it can't be copied, as the copy could be tied to
 * other sizes. */
static int test_tls_master_tied_from_creation(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE preMasterKey = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE master = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE copy = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    CK_VERSION version = { 3, 3 };
    CK_TLS12_MASTER_KEY_DERIVE_PARAMS masterParams;
    CK_MECHANISM masterMech = { CKM_TLS12_MASTER_KEY_DERIVE, &masterParams,
                                sizeof(masterParams) };
    CK_TLS12_KEY_MAT_PARAMS params;
    CK_SSL3_KEY_MAT_OUT out;
    CK_TLS_MAC_PARAMS macParams;
    CK_MECHANISM tlsMac = { CKM_TLS_MAC, &macParams, sizeof(macParams) };
#ifndef NO_SHA256
    CK_MECHANISM hmac = { CKM_SHA256_HMAC, NULL, 0 };
#endif
#ifdef WOLFPKCS11_CONCATENATE
    CK_KEY_DERIVATION_STRING_DATA strData;
    CK_MECHANISM concatData = { CKM_CONCATENATE_BASE_AND_DATA, &strData,
                                sizeof(strData) };
#endif
    byte preMaster[48];
    byte data[32];
    byte mac[12];
    CK_ULONG macLen = sizeof(mac);
    CK_ATTRIBUTE preMasterTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
        { CKA_DERIVE,      &ckTrue,         sizeof(ckTrue)         },
        { CKA_VALUE,       preMaster,       sizeof(preMaster)      },
    };
    CK_ATTRIBUTE masterTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
        { CKA_DERIVE,      &ckTrue,         sizeof(ckTrue)         },
        { CKA_SIGN,        &ckTrue,         sizeof(ckTrue)         },
    };
    CK_ATTRIBUTE keyTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
    };
    CK_ULONG keyCnt = sizeof(keyTmpl) / sizeof(*keyTmpl);
    int result = 0;

    XMEMSET(preMaster, 0x33, sizeof(preMaster));
    preMaster[0] = 3;
    preMaster[1] = 3;
    XMEMSET(data, 0x3c, sizeof(data));
    tls_key_mat_init(&params, &out, 0, 0, 0);
    ret = funcList->C_CreateObject(session, preMasterTmpl,
                                   sizeof(preMasterTmpl) /
                                   sizeof(*preMasterTmpl), &preMasterKey);
    CHECK_CKR(ret, "create protected TLS pre-master secret");

    tls_master_params_init(&masterParams, &version);
    ret = funcList->C_DeriveKey(session, &masterMech, preMasterKey,
                                masterTmpl,
                                sizeof(masterTmpl) / sizeof(*masterTmpl),
                                &master);
    CHECK_CKR(ret, "TLS 1.2 master secret derive");

#ifndef NO_SHA256
    ret = funcList->C_SignInit(session, &hmac, master);
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "HMAC sign with a new TLS master secret refused");
#endif
#ifdef WOLFPKCS11_CONCATENATE
    strData.pData = NULL;
    strData.ulLen = 0;
    ret = funcList->C_DeriveKey(session, &concatData, master, keyTmpl, keyCnt,
                                &derived);
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "concatenating a new TLS master secret refused");
#endif
    ret = funcList->C_CopyObject(session, master, NULL, 0, &copy);
    CHECK_RV(ret, CKR_ACTION_PROHIBITED,
             "copy of a TLS master secret before its key derive refused");

    macParams.prfHashMechanism = CKM_SHA256;
    macParams.ulMacLength = sizeof(mac);
    macParams.ulServerOrClient = 1;
    ret = funcList->C_SignInit(session, &tlsMac, master);
    CHECK_CKR(ret, "TLS MAC sign with a new TLS master secret");
    ret = funcList->C_Sign(session, data, sizeof(data), mac, &macLen);
    CHECK_CKR(ret, "TLS MAC with a new TLS master secret");

    ret = tls_key_mat_derive_sizes(session, master, &params, &out, 256, 32,
                                   keyTmpl, keyCnt);
    CHECK_CKR(ret, "TLS key and MAC derive from the new master secret");
    destroy_key_mat(session, &out);

    ret = funcList->C_CopyObject(session, master, NULL, 0, &copy);
    CHECK_CKR(ret, "copy of a TLS master secret after its key derive");
    ret = tls_key_mat_derive_sizes(session, copy, &params, &out, 128, 128,
                                   keyTmpl, keyCnt);
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "TLS derive from the copy with other sizes refused");

cleanup:
    destroy_key_mat(session, &out);
    destroy_obj(session, &derived);
    destroy_obj(session, &copy);
    destroy_obj(session, &master);
    destroy_obj(session, &preMasterKey);
    return result;
}

#ifndef NO_SHA256
/* Tying a secret to TLS ends the HMAC operations already using it, as its key
 * would compute the key block, in this session and others. */
static int test_tls_key_mat_ends_running_ops(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_SESSION_HANDLE other = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE otherBase = CK_INVALID_HANDLE;
    CK_TLS12_KEY_MAT_PARAMS params;
    CK_SSL3_KEY_MAT_OUT out;
    CK_MECHANISM hmac = { CKM_SHA256_HMAC, NULL, 0 };
    CK_TLS_MAC_PARAMS macParams;
    CK_MECHANISM tlsMac = { CKM_TLS_MAC, &macParams, sizeof(macParams) };
    byte master[48];
    byte data[32];
    byte mac[32];
    CK_ULONG macLen = sizeof(mac);
    CK_ATTRIBUTE baseTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
        { CKA_DERIVE,      &ckTrue,         sizeof(ckTrue)         },
        { CKA_SIGN,        &ckTrue,         sizeof(ckTrue)         },
        { CKA_VALUE,       master,          sizeof(master)         },
    };
    CK_ULONG baseCnt = sizeof(baseTmpl) / sizeof(*baseTmpl);
    CK_ATTRIBUTE keyTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
    };
    CK_ULONG keyCnt = sizeof(keyTmpl) / sizeof(*keyTmpl);
    int result = 0;

    XMEMSET(master, 0x5c, sizeof(master));
    XMEMSET(data, 0x3c, sizeof(data));
    tls_key_mat_init(&params, &out, 0, 0, 0);
    ret = funcList->C_CreateObject(session, baseTmpl, baseCnt, &base);
    CHECK_CKR(ret, "create protected TLS master secret");
    ret = funcList->C_CreateObject(session, baseTmpl, baseCnt, &otherBase);
    CHECK_CKR(ret, "create second protected TLS master secret");
    ret = funcList->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                                  NULL, NULL, &other);
    CHECK_CKR(ret, "open another session");

    ret = funcList->C_SignInit(session, &hmac, base);
    CHECK_CKR(ret, "HMAC sign before the secret is tied");
    ret = funcList->C_SignUpdate(session, data, sizeof(data));
    CHECK_CKR(ret, "HMAC update before the secret is tied");
    ret = tls_key_mat_derive_sizes(session, base, &params, &out, 256, 32,
                                   keyTmpl, keyCnt);
    CHECK_CKR(ret, "TLS derive ties the master secret");
    destroy_key_mat(session, &out);
    ret = funcList->C_SignUpdate(session, data, sizeof(data));
    CHECK_RV(ret, CKR_OPERATION_NOT_INITIALIZED,
             "HMAC operation ended by the tie");
    ret = funcList->C_SignFinal(session, mac, &macLen);
    CHECK_RV(ret, CKR_OPERATION_NOT_INITIALIZED,
             "HMAC operation stays ended");
    ret = funcList->C_SignInit(session, &hmac, base);
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "HMAC sign with the tied secret refused");

    /* Ended when the tie is set, so the other session can start another
     * operation without first calling the ended one. */
    ret = funcList->C_SignInit(other, &hmac, otherBase);
    CHECK_CKR(ret, "HMAC sign in another session before the tie");
    ret = funcList->C_SignUpdate(other, data, sizeof(data));
    CHECK_CKR(ret, "HMAC update in another session before the tie");
    ret = tls_key_mat_derive_sizes(session, otherBase, &params, &out, 256, 32,
                                   keyTmpl, keyCnt);
    CHECK_CKR(ret, "TLS derive ties the second master secret");
    destroy_key_mat(session, &out);
    macParams.prfHashMechanism = CKM_SHA256;
    macParams.ulMacLength = 12;
    macParams.ulServerOrClient = 1;
    ret = funcList->C_SignInit(other, &tlsMac, otherBase);
    CHECK_CKR(ret, "TLS MAC sign in the other session after the tie");
    macLen = 12;
    ret = funcList->C_Sign(other, data, sizeof(data), mac, &macLen);
    CHECK_CKR(ret, "TLS MAC in the other session after the tie");

cleanup:
    if (other != CK_INVALID_HANDLE)
        funcList->C_CloseSession(other);
    destroy_key_mat(session, &out);
    destroy_obj(session, &otherBase);
    destroy_obj(session, &base);
    return result;
}
#endif
#endif

/* TLS key expansion requires both client and server random data. */
static int test_tls_randoms_required(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_TLS12_KEY_MAT_PARAMS params;
    CK_SSL3_KEY_MAT_OUT out;
    byte master[48];
    int result = 0;

    XMEMSET(master, 0x5c, sizeof(master));
    tls_key_mat_init(&params, &out, 256, 128, 0);
    ret = create_secret_base(session, CKK_GENERIC_SECRET, master,
                             sizeof(master), &base);
    CHECK_CKR(ret, "create TLS master secret");

    params.RandomInfo.pClientRandom = NULL;
    ret = tls_key_mat_derive(session, base, &params, NULL, 0);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "TLS key and MAC derive without client random rejected");

    tls_key_mat_init(&params, &out, 256, 128, 0);
    params.RandomInfo.pServerRandom = NULL;
    ret = tls_key_mat_derive(session, base, &params, NULL, 0);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "TLS key and MAC derive without server random rejected");

cleanup:
    destroy_key_mat(session, &out);
    destroy_obj(session, &base);
    return result;
}
#endif

#if defined(WOLFSSL_HAVE_PRF) && defined(WOLFPKCS11_NSS)
/* The extended master secret is bound to a session hash the PRF can take,
 * with a PRF hash it supports. */
static int test_session_hash_required(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    CK_VERSION version = { 3, 3 };
    CK_NSS_TLS_EXTENDED_MASTER_KEY_DERIVE_PARAMS params;
    CK_MECHANISM mech = { CKM_NSS_TLS_EXTENDED_MASTER_KEY_DERIVE, &params,
                          sizeof(params) };
    byte longHash[TLS_EMS_MAX_HASH];
    int result = 0;

    XMEMSET(longHash, 0xAA, sizeof(longHash));
    ret = create_secret_base(session, CKK_GENERIC_SECRET, baseSecret,
                             sizeof(baseSecret), &base);
    CHECK_CKR(ret, "create TLS base key");

    XMEMSET(&params, 0, sizeof(params));
    params.prfHashMechanism = CKM_SHA256;
    params.pSessionHash = NULL;
    params.ulSessionHashLen = 0;
    params.pVersion = &version;
    ret = derive_generic(session, &mech, base, 48, &derived);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "extended master secret without session hash rejected");

    params.ulSessionHashLen = 32;
    ret = derive_generic(session, &mech, base, 48, &derived);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "extended master secret with NULL session hash rejected");

    params.pSessionHash = longHash;
    params.ulSessionHashLen = TLS_EMS_MAX_HASH;
    ret = derive_generic(session, &mech, base, 48, &derived);
    CHECK_CKR(ret, "extended master secret with longest session hash");
    destroy_obj(session, &derived);

    params.ulSessionHashLen++;
    ret = derive_generic(session, &mech, base, 48, &derived);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "extended master secret session hash longer than PRF takes "
             "rejected");

    params.ulSessionHashLen = 32;
    params.prfHashMechanism = CKM_SHA1;
    ret = derive_generic(session, &mech, base, 48, &derived);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "extended master secret with unsupported PRF hash rejected");

cleanup:
    destroy_obj(session, &derived);
    destroy_obj(session, &base);
    return result;
}
#endif

#ifdef WOLFSSL_HAVE_PRF
/* An unsupported protocol version or PRF hash is a mechanism parameter
 * error. */
static int test_tls_master_version_param(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    CK_VERSION version = { 3, 3 };
    CK_TLS12_MASTER_KEY_DERIVE_PARAMS params;
    CK_MECHANISM mech = { CKM_TLS12_MASTER_KEY_DERIVE, &params,
                          sizeof(params) };
    byte preMaster[48];
    int result = 0;

    XMEMSET(preMaster, 0x33, sizeof(preMaster));
    preMaster[0] = 3;
    preMaster[1] = 3;
    ret = create_secret_base(session, CKK_GENERIC_SECRET, preMaster,
                             sizeof(preMaster), &base);
    CHECK_CKR(ret, "create TLS pre-master secret");

    tls_master_params_init(&params, &version);
    ret = derive_generic(session, &mech, base, 48, &derived);
    CHECK_CKR(ret, "TLS 1.2 master secret derive");
    destroy_obj(session, &derived);

    version.minor = 1;
    ret = derive_generic(session, &mech, base, 48, &derived);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "TLS master secret derive with other version rejected");

    version.minor = 3;
    params.prfHashMechanism = CKM_SHA1;
    ret = derive_generic(session, &mech, base, 48, &derived);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "TLS master secret derive with unsupported PRF hash rejected");

cleanup:
    destroy_obj(session, &derived);
    destroy_obj(session, &base);
    return result;
}
#endif

#ifdef WOLFSSL_HAVE_PRF
/* The PRF seed built from the randoms is bounded before it is allocated. On
 * LP64 a server random length of (CK_ULONG)-16 once wrapped the overflow
 * check and the seed length to 16 bytes, which the 32 byte client random
 * overran. */
static int test_tls_random_lengths_bounded(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    CK_VERSION version = { 3, 3 };
    CK_TLS12_MASTER_KEY_DERIVE_PARAMS params;
    CK_MECHANISM mech = { CKM_TLS12_MASTER_KEY_DERIVE, &params,
                          sizeof(params) };
    CK_TLS12_KEY_MAT_PARAMS matParams;
    CK_SSL3_KEY_MAT_OUT out;
    byte longRandom[TLS_PRF_MAX_SEED];
    byte secret[48];
    int result = 0;

    XMEMSET(&out, 0, sizeof(out));
    XMEMSET(longRandom, 0x62, sizeof(longRandom));
    XMEMSET(secret, 0x33, sizeof(secret));
    secret[0] = 3;
    secret[1] = 3;
    ret = create_secret_base(session, CKK_GENERIC_SECRET, secret,
                             sizeof(secret), &base);
    CHECK_CKR(ret, "create TLS secret");

    tls_master_params_init(&params, &version);
    ret = derive_generic(session, &mech, base, 48, &derived);
    CHECK_CKR(ret, "TLS 1.2 master secret derive");
    destroy_obj(session, &derived);

    params.RandomInfo.ulServerRandomLen = (CK_ULONG)0 - 16;
    ret = derive_generic(session, &mech, base, 48, &derived);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "master secret server random length (CK_ULONG)-16 rejected");

    tls_master_params_init(&params, &version);
    params.RandomInfo.ulClientRandomLen = (CK_ULONG)0 - 16;
    ret = derive_generic(session, &mech, base, 48, &derived);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "master secret client random length (CK_ULONG)-16 rejected");

    /* Randoms that each fit the PRF but together don't. */
    tls_master_params_init(&params, &version);
    params.RandomInfo.pClientRandom = longRandom;
    params.RandomInfo.ulClientRandomLen =
        TLS_PRF_MAX_SEED - sizeof(serverRandom);
    ret = derive_generic(session, &mech, base, 48, &derived);
    CHECK_CKR(ret, "master secret derive with longest seed");
    destroy_obj(session, &derived);

    params.RandomInfo.ulClientRandomLen++;
    ret = derive_generic(session, &mech, base, 48, &derived);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "master secret seed longer than the PRF takes rejected");

    /* The key and MAC derive puts the server random first in the seed. */
    tls_key_mat_init(&matParams, &out, 256, 128, 0);
    ret = tls_key_mat_derive(session, base, &matParams, NULL, 0);
    CHECK_CKR(ret, "TLS key and MAC derive");
    destroy_key_mat(session, &out);

    tls_key_mat_init(&matParams, &out, 256, 128, 0);
    matParams.RandomInfo.ulServerRandomLen = (CK_ULONG)0 - 16;
    ret = tls_key_mat_derive(session, base, &matParams, NULL, 0);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "key and MAC server random length (CK_ULONG)-16 rejected");

cleanup:
    destroy_key_mat(session, &out);
    destroy_obj(session, &derived);
    destroy_obj(session, &base);
    return result;
}
#endif

#if defined(WOLFPKCS11_HKDF) || !defined(NO_DH) || \
    (!defined(NO_AES) && defined(HAVE_AES_CBC))
/* A derived key has the requested CKA_VALUE_LEN or the derive fails. */
static int test_derived_length_matches_template(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    CK_MECHANISM mech;
#ifdef WOLFPKCS11_HKDF
    CK_HKDF_PARAMS hkdfParams;
#endif
#if !defined(NO_AES) && defined(HAVE_AES_CBC)
    byte key[sizeof(aes_cbc_key)];
    byte plain[sizeof(aes_cbc_plain)];
    CK_AES_CBC_ENCRYPT_DATA_PARAMS cbcParams;
#endif
#ifndef NO_DH
    CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    CK_KEY_TYPE dhType = CKK_DH;
    byte peer[2 * sizeof(dh_ffdhe2048_p)];
    byte value[sizeof(dh_ffdhe2048_p)];
    byte expect[sizeof(dh_ffdhe2048_p)];
    CK_ATTRIBUTE valueAttr = { CKA_VALUE, value, sizeof(value) };
    CK_ATTRIBUTE dhTmpl[] = {
        { CKA_CLASS,       &privClass,     sizeof(privClass)      },
        { CKA_KEY_TYPE,    &dhType,        sizeof(dhType)         },
        { CKA_PRIVATE,     &ckFalse,       sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckFalse,       sizeof(ckFalse)        },
        { CKA_EXTRACTABLE, &ckTrue,        sizeof(ckTrue)         },
        { CKA_DERIVE,      &ckTrue,        sizeof(ckTrue)         },
        { CKA_PRIME,       dh_ffdhe2048_p, sizeof(dh_ffdhe2048_p) },
        { CKA_BASE,        dh_ffdhe2048_g, sizeof(dh_ffdhe2048_g) },
        { CKA_VALUE,       dh_2048_priv,   sizeof(dh_2048_priv)   },
    };
#endif
    int result = 0;

#ifdef WOLFPKCS11_HKDF
    ret = create_secret_base(session, CKK_GENERIC_SECRET, baseSecret,
                             sizeof(baseSecret), &base);
    CHECK_CKR(ret, "create HKDF base key");
    XMEMSET(&hkdfParams, 0, sizeof(hkdfParams));
    hkdfParams.bExtract = CK_TRUE;
    hkdfParams.bExpand = CK_FALSE;
    hkdfParams.prfHashMechanism = CKM_SHA256;
    hkdfParams.ulSaltType = CKF_HKDF_SALT_NULL;
    mech.mechanism = CKM_HKDF_DERIVE;
    mech.pParameter = &hkdfParams;
    mech.ulParameterLen = sizeof(hkdfParams);
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_CKR(ret, "HKDF extract with digest-sized length");
    destroy_obj(session, &derived);
    ret = derive_generic(session, &mech, base, 48, &derived);
    CHECK_RV(ret, CKR_ATTRIBUTE_VALUE_INVALID,
             "HKDF extract longer than the digest rejected");
    destroy_obj(session, &base);
#endif

#if !defined(NO_AES) && defined(HAVE_AES_CBC)
    XMEMCPY(key, aes_cbc_key, sizeof(key));
    XMEMCPY(plain, aes_cbc_plain, sizeof(plain));
    ret = create_secret_base(session, CKK_AES, key, sizeof(key), &base);
    CHECK_CKR(ret, "create AES base key");
    XMEMSET(&cbcParams, 0, sizeof(cbcParams));
    XMEMCPY(cbcParams.iv, aes_cbc_iv, sizeof(cbcParams.iv));
    cbcParams.pData = plain;
    cbcParams.length = sizeof(plain);
    mech.mechanism = CKM_AES_CBC_ENCRYPT_DATA;
    mech.pParameter = &cbcParams;
    mech.ulParameterLen = sizeof(cbcParams);
    ret = derive_generic(session, &mech, base, 2 * sizeof(plain), &derived);
    CHECK_RV(ret, CKR_ATTRIBUTE_VALUE_INVALID,
             "AES-CBC encrypt-data longer than the data rejected");
    destroy_obj(session, &base);
#endif

#ifndef NO_DH
    ret = funcList->C_CreateObject(session, dhTmpl,
                                   sizeof(dhTmpl) / sizeof(*dhTmpl), &base);
    CHECK_CKR(ret, "create DH base key");
    /* This peer value gives a shared secret with a leading zero byte. */
    XMEMSET(peer, 0, sizeof(peer));
    peer[sizeof(peer) - 2] = 0x01;
    peer[sizeof(peer) - 1] = 0x5f;
    mech.mechanism = CKM_DH_PKCS_DERIVE;
    mech.pParameter = peer + sizeof(dh_ffdhe2048_p);
    mech.ulParameterLen = sizeof(dh_ffdhe2048_p);
    ret = derive_generic(session, &mech, base, sizeof(dh_ffdhe2048_p),
                         &derived);
    CHECK_CKR(ret, "DH derive of a prime-sized secret");
    ret = funcList->C_GetAttributeValue(session, derived, &valueAttr, 1);
    CHECK_CKR(ret, "read DH derived value");
    if (valueAttr.ulValueLen != sizeof(dh_ffdhe2048_p) || value[0] != 0)
        ret = CKR_GENERAL_ERROR;
    CHECK_CKR(ret, "DH derived value keeps its leading zero byte");
    destroy_obj(session, &derived);

    /* The same peer value encoded without its leading zero bytes. */
    XMEMCPY(expect, value, sizeof(expect));
    mech.pParameter = peer + sizeof(peer) - 2;
    mech.ulParameterLen = 2;
    ret = derive_generic(session, &mech, base, sizeof(dh_ffdhe2048_p),
                         &derived);
    CHECK_CKR(ret, "DH derive of a prime-sized secret from a short peer value");
    valueAttr.ulValueLen = sizeof(value);
    ret = funcList->C_GetAttributeValue(session, derived, &valueAttr, 1);
    CHECK_CKR(ret, "read DH derived value from a short peer value");
    if (valueAttr.ulValueLen != sizeof(expect) ||
            XMEMCMP(value, expect, sizeof(expect)) != 0) {
        ret = CKR_GENERAL_ERROR;
    }
    CHECK_CKR(ret, "DH derived value matches the zero padded peer derive");
    destroy_obj(session, &derived);

    mech.pParameter = peer;
    mech.ulParameterLen = sizeof(peer);
    ret = derive_generic(session, &mech, base, sizeof(peer), &derived);
    CHECK_RV(ret, CKR_ATTRIBUTE_VALUE_INVALID,
             "DH derive longer than the prime rejected");
#endif

cleanup:
    destroy_obj(session, &derived);
    destroy_obj(session, &base);
    return result;
}
#endif

#if defined(WOLFPKCS11_HKDF) || \
    (defined(WOLFSSL_HAVE_PRF) && !defined(EXPECT_NO_INHERIT))
static CK_RV read_bool(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE obj,
                       CK_ATTRIBUTE_TYPE type, CK_BBOOL* value)
{
    CK_ATTRIBUTE tmpl[] = { { type, value, sizeof(*value) } };

    *value = 0xAA;
    return funcList->C_GetAttributeValue(session, obj, tmpl, 1);
}
#endif

#ifdef WOLFSSL_HAVE_PRF
static CK_RV read_states(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE obj,
                         CK_BBOOL* alwaysSensitive, CK_BBOOL* neverExtractable)
{
    CK_ATTRIBUTE tmpl[] = {
        { CKA_ALWAYS_SENSITIVE,  alwaysSensitive,  sizeof(CK_BBOOL) },
        { CKA_NEVER_EXTRACTABLE, neverExtractable, sizeof(CK_BBOOL) },
    };

    return funcList->C_GetAttributeValue(session, obj, tmpl,
                                         sizeof(tmpl) / sizeof(*tmpl));
}

/* All four TLS keys must report exactly the expected historical flags. */
static CK_RV check_key_mat_states(CK_SESSION_HANDLE session,
                                  CK_SSL3_KEY_MAT_OUT* out, CK_BBOOL expected)
{
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE keys[4];
    CK_BBOOL alwaysSensitive;
    CK_BBOOL neverExtractable;
    int i;

    keys[0] = out->hClientMacSecret;
    keys[1] = out->hServerMacSecret;
    keys[2] = out->hClientKey;
    keys[3] = out->hServerKey;
    for (i = 0; i < 4 && ret == CKR_OK; i++) {
        alwaysSensitive = !expected;
        neverExtractable = !expected;
        ret = read_states(session, keys[i], &alwaysSensitive,
                          &neverExtractable);
        if (ret == CKR_OK && (alwaysSensitive != expected ||
                              neverExtractable != expected)) {
            fprintf(stderr, "TLS key %d: ALWAYS_SENSITIVE=%d "
                    "NEVER_EXTRACTABLE=%d, expected %d\n", i,
                    (int)alwaysSensitive, (int)neverExtractable,
                    (int)expected);
            ret = CKR_GENERAL_ERROR;
        }
    }
    return ret;
}

/* TLS key material keys carry the derive historical protection flags. */
static int test_tls_key_states_follow_base(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_TLS12_KEY_MAT_PARAMS params;
    CK_SSL3_KEY_MAT_OUT out;
    CK_MECHANISM genMech = { CKM_GENERIC_SECRET_KEY_GEN, NULL, 0 };
    CK_ULONG masterLen = 48;
    byte master[48];
    CK_ATTRIBUTE genTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
        { CKA_DERIVE,      &ckTrue,         sizeof(ckTrue)         },
        { CKA_VALUE_LEN,   &masterLen,      sizeof(masterLen)      },
    };
    CK_ATTRIBUTE keyTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
    };
    CK_ATTRIBUTE importTmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
        { CKA_DERIVE,      &ckTrue,         sizeof(ckTrue)         },
        { CKA_VALUE,       master,          sizeof(master)         },
    };
    int result = 0;

    tls_key_mat_init(&params, &out, 256, 128, 0);
    ret = funcList->C_GenerateKey(session, &genMech, genTmpl,
                                  sizeof(genTmpl) / sizeof(*genTmpl), &base);
    CHECK_CKR(ret, "generate TLS master secret");
    ret = tls_key_mat_derive(session, base, &params, keyTmpl,
                             sizeof(keyTmpl) / sizeof(*keyTmpl));
    CHECK_CKR(ret, "TLS key and MAC derive from generated secret");
    ret = check_key_mat_states(session, &out, CK_TRUE);
    CHECK_CKR(ret, "TLS keys from generated secret keep history");
    destroy_key_mat(session, &out);
    destroy_obj(session, &base);

    XMEMSET(master, 0x5c, sizeof(master));
    ret = funcList->C_CreateObject(session, importTmpl,
                                   sizeof(importTmpl) / sizeof(*importTmpl),
                                   &base);
    CHECK_CKR(ret, "import TLS master secret");
    tls_key_mat_init(&params, &out, 256, 128, 0);
    ret = tls_key_mat_derive(session, base, &params, keyTmpl,
                             sizeof(keyTmpl) / sizeof(*keyTmpl));
    CHECK_CKR(ret, "TLS key and MAC derive from imported secret");
    ret = check_key_mat_states(session, &out, CK_FALSE);
    CHECK_CKR(ret, "TLS keys from imported secret have no history");

cleanup:
    destroy_key_mat(session, &out);
    destroy_obj(session, &base);
    return result;
}

#ifndef EXPECT_NO_INHERIT
/* A TLS master secret and its key material keep CKA_WRAP_WITH_TRUSTED from
 * the pre-master secret, and a template clearing it is refused. */
static int test_tls_keys_keep_wrap_with_trusted(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE preMasterKey = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE master = CK_INVALID_HANDLE;
    CK_VERSION version = { 3, 3 };
    CK_TLS12_MASTER_KEY_DERIVE_PARAMS masterParams;
    CK_MECHANISM masterMech = { CKM_TLS12_MASTER_KEY_DERIVE, &masterParams,
                                sizeof(masterParams) };
    CK_TLS12_KEY_MAT_PARAMS params;
    CK_SSL3_KEY_MAT_OUT out;
    CK_OBJECT_HANDLE keys[4];
    CK_BBOOL state;
    byte preMaster[48];
    int i;
    CK_ATTRIBUTE preMasterTmpl[] = {
        { CKA_CLASS,             &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,          &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,           &ckFalse,        sizeof(ckFalse)        },
        { CKA_DERIVE,            &ckTrue,         sizeof(ckTrue)         },
        { CKA_WRAP_WITH_TRUSTED, &ckTrue,         sizeof(ckTrue)         },
        { CKA_VALUE,             preMaster,       sizeof(preMaster)      },
    };
    CK_ATTRIBUTE masterTmpl[] = {
        { CKA_CLASS,             &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,          &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,           &ckFalse,        sizeof(ckFalse)        },
        { CKA_DERIVE,            &ckTrue,         sizeof(ckTrue)         },
        { CKA_WRAP_WITH_TRUSTED, &ckFalse,        sizeof(ckFalse)        },
    };
    CK_ULONG masterCnt = sizeof(masterTmpl) / sizeof(*masterTmpl);
    CK_ATTRIBUTE keyTmpl[] = {
        { CKA_CLASS,             &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,          &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,           &ckFalse,        sizeof(ckFalse)        },
        { CKA_WRAP_WITH_TRUSTED, &ckFalse,        sizeof(ckFalse)        },
    };
    CK_ULONG keyCnt = sizeof(keyTmpl) / sizeof(*keyTmpl);
    int result = 0;

    tls_key_mat_init(&params, &out, 256, 128, 0);
    XMEMSET(preMaster, 0x3a, sizeof(preMaster));
    tls_master_params_init(&masterParams, &version);

    ret = funcList->C_CreateObject(session, preMasterTmpl,
                                   sizeof(preMasterTmpl) /
                                   sizeof(*preMasterTmpl), &preMasterKey);
    CHECK_CKR(ret, "create wrap-with-trusted pre-master secret");
    ret = funcList->C_DeriveKey(session, &masterMech, preMasterKey,
                                masterTmpl, masterCnt, &master);
    CHECK_RV(ret, CKR_TEMPLATE_INCONSISTENT,
             "master secret clearing CKA_WRAP_WITH_TRUSTED refused");
    ret = funcList->C_DeriveKey(session, &masterMech, preMasterKey,
                                masterTmpl, masterCnt - 1, &master);
    CHECK_CKR(ret, "TLS master derive from wrap-with-trusted secret");
    ret = read_bool(session, master, CKA_WRAP_WITH_TRUSTED, &state);
    CHECK_CKR(ret, "read CKA_WRAP_WITH_TRUSTED of master secret");
    CHECK_RV(state, CK_TRUE, "master secret keeps CKA_WRAP_WITH_TRUSTED");

    ret = tls_key_mat_derive(session, master, &params, keyTmpl, keyCnt);
    CHECK_RV(ret, CKR_TEMPLATE_INCONSISTENT,
             "TLS keys clearing CKA_WRAP_WITH_TRUSTED refused");
    ret = tls_key_mat_derive(session, master, &params, keyTmpl, keyCnt - 1);
    CHECK_CKR(ret, "TLS key and MAC derive from wrap-with-trusted master");
    keys[0] = out.hClientMacSecret;
    keys[1] = out.hServerMacSecret;
    keys[2] = out.hClientKey;
    keys[3] = out.hServerKey;
    for (i = 0; i < 4; i++) {
        ret = read_bool(session, keys[i], CKA_WRAP_WITH_TRUSTED, &state);
        CHECK_CKR(ret, "read CKA_WRAP_WITH_TRUSTED of TLS key");
        CHECK_RV(state, CK_TRUE, "TLS key keeps CKA_WRAP_WITH_TRUSTED");
    }

cleanup:
    destroy_key_mat(session, &out);
    destroy_obj(session, &master);
    destroy_obj(session, &preMasterKey);
    return result;
}
#endif
#endif

#ifdef WOLFPKCS11_HKDF
/* An HKDF salt key handle must refer to a symmetric secret key. */
static int test_hkdf_salt_key_is_secret(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE salt = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    CK_OBJECT_CLASS dataClass = CKO_DATA;
    byte saltValue[16];
    byte dataValue[64];
    CK_ATTRIBUTE dataTmpl[] = {
        { CKA_CLASS,   &dataClass, sizeof(dataClass) },
        { CKA_PRIVATE, &ckFalse,   sizeof(ckFalse)   },
        { CKA_VALUE,   dataValue,  sizeof(dataValue) },
    };
    CK_HKDF_PARAMS params;
    CK_MECHANISM mech = { CKM_HKDF_DERIVE, &params, sizeof(params) };
    int result = 0;

    XMEMSET(saltValue, 0x5a, sizeof(saltValue));
    XMEMSET(dataValue, 0xa5, sizeof(dataValue));
    ret = create_secret_base(session, CKK_GENERIC_SECRET, baseSecret,
                             sizeof(baseSecret), &base);
    CHECK_CKR(ret, "create HKDF base key");
    ret = create_secret_base(session, CKK_GENERIC_SECRET, saltValue,
                             sizeof(saltValue), &salt);
    CHECK_CKR(ret, "create HKDF salt key");

    XMEMSET(&params, 0, sizeof(params));
    params.bExtract = CK_TRUE;
    params.bExpand = CK_TRUE;
    params.prfHashMechanism = CKM_SHA256;
    params.ulSaltType = CKF_HKDF_SALT_KEY;
    params.hSaltKey = salt;
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_CKR(ret, "HKDF derive with secret salt key");
    destroy_obj(session, &derived);
    destroy_obj(session, &salt);

    ret = funcList->C_CreateObject(session, dataTmpl,
                                   sizeof(dataTmpl) / sizeof(*dataTmpl),
                                   &salt);
    CHECK_CKR(ret, "create data object");
    params.hSaltKey = salt;
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_RV(ret, CKR_MECHANISM_PARAM_INVALID,
             "HKDF salt key that is a data object rejected");

cleanup:
    destroy_obj(session, &derived);
    destroy_obj(session, &salt);
    destroy_obj(session, &base);
    return result;
}

/* At least the FIPS minimum HMAC key length, as the salt is the HMAC key. */
#define HKDF_SALT_LEN 16

/* Session generic secret for use as an HKDF salt key. */
static CK_RV create_salt_key(CK_SESSION_HANDLE session, byte* value,
                             CK_BBOOL derive, CK_BBOOL sensitive,
                             CK_BBOOL extractable, CK_BBOOL wrapTrusted,
                             CK_OBJECT_HANDLE* obj)
{
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,             &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,          &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,           &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,         &sensitive,      sizeof(sensitive)      },
        { CKA_EXTRACTABLE,       &extractable,    sizeof(extractable)    },
        { CKA_DERIVE,            &derive,         sizeof(derive)         },
        { CKA_WRAP_WITH_TRUSTED, &wrapTrusted,    sizeof(wrapTrusted)    },
        { CKA_VALUE,             value,           HKDF_SALT_LEN          },
    };
    CK_ULONG cnt = sizeof(tmpl) / sizeof(*tmpl);

    return funcList->C_CreateObject(session, tmpl, cnt, obj);
}

/* HKDF extract and expand with the salt in a key object. */
static void hkdf_salt_key_params(CK_HKDF_PARAMS* params, CK_OBJECT_HANDLE salt)
{
    XMEMSET(params, 0, sizeof(*params));
    params->bExtract = CK_TRUE;
    params->bExpand = CK_TRUE;
    params->prfHashMechanism = CKM_SHA256;
    params->ulSaltType = CKF_HKDF_SALT_KEY;
    params->hSaltKey = salt;
}

static CK_RV read_value(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE obj,
                        byte* value, CK_ULONG* len)
{
    CK_ATTRIBUTE tmpl[] = { { CKA_VALUE, value, *len } };
    CK_RV ret;

    ret = funcList->C_GetAttributeValue(session, obj, tmpl, 1);
    if (ret == CKR_OK)
        *len = tmpl[0].ulValueLen;
    return ret;
}

/* The salt is the HMAC key of HKDF-Extract, so it is a derive input and needs
 * CKA_DERIVE. It is ignored, and so not checked, when there is no extract. */
static int test_hkdf_salt_key_needs_derive(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE salt = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    byte saltValue[HKDF_SALT_LEN];
    CK_HKDF_PARAMS params;
    CK_MECHANISM mech = { CKM_HKDF_DERIVE, &params, sizeof(params) };
    int result = 0;

    XMEMSET(saltValue, 0x5a, sizeof(saltValue));
    ret = create_secret_base(session, CKK_GENERIC_SECRET, baseSecret,
                             sizeof(baseSecret), &base);
    CHECK_CKR(ret, "create HKDF base key");
    ret = create_salt_key(session, saltValue, CK_FALSE, CK_FALSE, CK_TRUE,
                          CK_FALSE, &salt);
    CHECK_CKR(ret, "create HKDF salt key without CKA_DERIVE");

    hkdf_salt_key_params(&params, salt);
    ret = derive_generic(session, &mech, base, 32, &derived);
#ifndef EXPECT_DERIVE_UNCHECKED
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "HKDF salt key without CKA_DERIVE rejected");
#else
    CHECK_CKR(ret, "NSS: HKDF salt key without CKA_DERIVE accepted");
    destroy_obj(session, &derived);
#endif

    mech.mechanism = CKM_HKDF_DATA;
    ret = derive_generic(session, &mech, base, 32, &derived);
#ifndef EXPECT_DERIVE_UNCHECKED
    CHECK_RV(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
             "HKDF data salt key without CKA_DERIVE rejected");
#else
    CHECK_CKR(ret, "NSS: HKDF data salt key without CKA_DERIVE accepted");
    destroy_obj(session, &derived);
#endif
    mech.mechanism = CKM_HKDF_DERIVE;

    params.bExtract = CK_FALSE;
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_CKR(ret, "HKDF expand only ignores the salt key");

cleanup:
    destroy_obj(session, &derived);
    destroy_obj(session, &salt);
    destroy_obj(session, &base);
    return result;
}

/* A salt key without protection gives the same key as the salt bytes. */
static int test_hkdf_unprotected_salt_key(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE salt = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    byte saltValue[HKDF_SALT_LEN];
    byte keyOut[32];
    byte dataOut[32];
    CK_ULONG keyOutLen = sizeof(keyOut);
    CK_ULONG dataOutLen = sizeof(dataOut);
    CK_BBOOL state;
    CK_HKDF_PARAMS params;
    CK_MECHANISM mech = { CKM_HKDF_DERIVE, &params, sizeof(params) };
    int result = 0;

    XMEMSET(saltValue, 0x3c, sizeof(saltValue));
    ret = create_secret_base(session, CKK_GENERIC_SECRET, baseSecret,
                             sizeof(baseSecret), &base);
    CHECK_CKR(ret, "create HKDF base key");
    ret = create_salt_key(session, saltValue, CK_TRUE, CK_FALSE, CK_TRUE,
                          CK_FALSE, &salt);
    CHECK_CKR(ret, "create unprotected HKDF salt key");

    hkdf_salt_key_params(&params, salt);
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_CKR(ret, "HKDF with unprotected salt key and open template");
    ret = read_bool(session, derived, CKA_SENSITIVE, &state);
    CHECK_CKR(ret, "read CKA_SENSITIVE of key from unprotected salt");
    CHECK_RV(state, CK_FALSE, "key from unprotected salt not sensitive");
    ret = read_bool(session, derived, CKA_EXTRACTABLE, &state);
    CHECK_CKR(ret, "read CKA_EXTRACTABLE of key from unprotected salt");
    CHECK_RV(state, CK_TRUE, "key from unprotected salt extractable");
    ret = read_bool(session, derived, CKA_WRAP_WITH_TRUSTED, &state);
    CHECK_CKR(ret, "read CKA_WRAP_WITH_TRUSTED of key from unprotected salt");
    CHECK_RV(state, CK_FALSE, "key from unprotected salt wraps with any key");
    ret = read_value(session, derived, keyOut, &keyOutLen);
    CHECK_CKR(ret, "read key derived with salt key");
    destroy_obj(session, &derived);

    params.ulSaltType = CKF_HKDF_SALT_DATA;
    params.pSalt = saltValue;
    params.ulSaltLen = sizeof(saltValue);
    params.hSaltKey = CK_INVALID_HANDLE;
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_CKR(ret, "HKDF with the same salt as data");
    ret = read_value(session, derived, dataOut, &dataOutLen);
    CHECK_CKR(ret, "read key derived with salt data");
    CHECK_RV(keyOutLen == dataOutLen &&
             XMEMCMP(keyOut, dataOut, keyOutLen) == 0, 1,
             "salt key and salt data derive the same key");

cleanup:
    destroy_obj(session, &derived);
    destroy_obj(session, &salt);
    destroy_obj(session, &base);
    return result;
}

#ifndef EXPECT_NO_INHERIT
/* Token-generated secret with CKA_ALWAYS_SENSITIVE and
 * CKA_NEVER_EXTRACTABLE set. */
static CK_RV generate_protected_key(CK_SESSION_HANDLE session,
                                    CK_OBJECT_HANDLE* obj)
{
    CK_MECHANISM mech = { CKM_HKDF_KEY_GEN, NULL, 0 };
    CK_KEY_TYPE hkdfKeyType = CKK_HKDF;
    CK_ULONG len = 32;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,    &hkdfKeyType,    sizeof(hkdfKeyType)    },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)        },
        { CKA_SENSITIVE,   &ckTrue,         sizeof(ckTrue)         },
        { CKA_EXTRACTABLE, &ckFalse,        sizeof(ckFalse)        },
        { CKA_DERIVE,      &ckTrue,         sizeof(ckTrue)         },
        { CKA_VALUE_LEN,   &len,            sizeof(len)            },
    };
    CK_ULONG cnt = sizeof(tmpl) / sizeof(*tmpl);

    return funcList->C_GenerateKey(session, &mech, tmpl, cnt, obj);
}

/* Derive a 32 byte generic secret. A NULL protection attribute is left out
 * of the template so the token chooses it. */
static CK_RV derive_protected(CK_SESSION_HANDLE session, CK_MECHANISM* mech,
                              CK_OBJECT_HANDLE base, CK_BBOOL* sensitive,
                              CK_BBOOL* extractable, CK_OBJECT_HANDLE* derived)
{
    CK_ULONG len = 32;
    CK_ATTRIBUTE tmpl[6] = {
        { CKA_CLASS,     &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,  &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,   &ckFalse,        sizeof(ckFalse)        },
        { CKA_VALUE_LEN, &len,            sizeof(len)            },
    };
    CK_ULONG cnt = 4;

    if (sensitive != NULL) {
        tmpl[cnt].type = CKA_SENSITIVE;
        tmpl[cnt].pValue = sensitive;
        tmpl[cnt].ulValueLen = sizeof(*sensitive);
        cnt++;
    }
    if (extractable != NULL) {
        tmpl[cnt].type = CKA_EXTRACTABLE;
        tmpl[cnt].pValue = extractable;
        tmpl[cnt].ulValueLen = sizeof(*extractable);
        cnt++;
    }
    *derived = CK_INVALID_HANDLE;
    return funcList->C_DeriveKey(session, mech, base, tmpl, cnt, derived);
}

/* The derived key depends on the salt key's value, so it takes the salt key's
 * protection even when the base key has none. */
static int test_hkdf_salt_key_protection(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE salt = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    byte saltValue[HKDF_SALT_LEN];
    byte value[64];
    CK_ULONG valueLen = sizeof(value);
    CK_BBOOL state;
    CK_HKDF_PARAMS params;
    CK_MECHANISM mech = { CKM_HKDF_DERIVE, &params, sizeof(params) };
    CK_ULONG keyLen = 32;
    CK_ATTRIBUTE clearTmpl[] = {
        { CKA_CLASS,             &secretKeyClass, sizeof(secretKeyClass) },
        { CKA_KEY_TYPE,          &genericKeyType, sizeof(genericKeyType) },
        { CKA_PRIVATE,           &ckFalse,        sizeof(ckFalse)        },
        { CKA_VALUE_LEN,         &keyLen,         sizeof(keyLen)         },
        { CKA_WRAP_WITH_TRUSTED, &ckFalse,        sizeof(ckFalse)        },
    };
    int result = 0;

    XMEMSET(saltValue, 0xc3, sizeof(saltValue));
    ret = create_secret_base(session, CKK_GENERIC_SECRET, baseSecret,
                             sizeof(baseSecret), &base);
    CHECK_CKR(ret, "create unprotected HKDF base key");

    /* Sensitive salt key. */
    ret = create_salt_key(session, saltValue, CK_TRUE, CK_TRUE, CK_TRUE,
                          CK_FALSE, &salt);
    CHECK_CKR(ret, "create sensitive HKDF salt key");
    hkdf_salt_key_params(&params, salt);
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_RV(ret, CKR_TEMPLATE_INCONSISTENT,
             "non-sensitive key from sensitive salt key refused");
    CHECK_RV(derived, CK_INVALID_HANDLE,
             "no key from refused sensitive salt derive");
    mech.mechanism = CKM_HKDF_DATA;
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_RV(ret, CKR_TEMPLATE_INCONSISTENT,
             "HKDF data: non-sensitive key from sensitive salt key refused");
    mech.mechanism = CKM_HKDF_DERIVE;
    ret = derive_protected(session, &mech, base, NULL, &ckTrue, &derived);
    CHECK_CKR(ret, "HKDF with sensitive salt key");
    ret = read_bool(session, derived, CKA_SENSITIVE, &state);
    CHECK_CKR(ret, "read CKA_SENSITIVE of key from sensitive salt");
    CHECK_RV(state, CK_TRUE, "key from sensitive salt key is sensitive");
    ret = read_value(session, derived, value, &valueLen);
    CHECK_RV(ret, CKR_ATTRIBUTE_SENSITIVE,
             "value of key from sensitive salt key not readable");
    destroy_obj(session, &derived);
    destroy_obj(session, &salt);

    /* Non-extractable salt key. */
    ret = create_salt_key(session, saltValue, CK_TRUE, CK_FALSE, CK_FALSE,
                          CK_FALSE, &salt);
    CHECK_CKR(ret, "create non-extractable HKDF salt key");
    hkdf_salt_key_params(&params, salt);
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_RV(ret, CKR_TEMPLATE_INCONSISTENT,
             "extractable key from non-extractable salt key refused");
    CHECK_RV(derived, CK_INVALID_HANDLE,
             "no key from refused non-extractable salt derive");
    ret = derive_protected(session, &mech, base, &ckFalse, NULL, &derived);
    CHECK_CKR(ret, "HKDF with non-extractable salt key");
    ret = read_bool(session, derived, CKA_EXTRACTABLE, &state);
    CHECK_CKR(ret, "read CKA_EXTRACTABLE of key from non-extractable salt");
    CHECK_RV(state, CK_FALSE,
             "key from non-extractable salt key not extractable");
    destroy_obj(session, &derived);
    destroy_obj(session, &salt);

    /* Salt key that may only be wrapped with a trusted key. */
    ret = create_salt_key(session, saltValue, CK_TRUE, CK_FALSE, CK_TRUE,
                          CK_TRUE, &salt);
    CHECK_CKR(ret, "create wrap-with-trusted HKDF salt key");
    hkdf_salt_key_params(&params, salt);
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_CKR(ret, "HKDF with wrap-with-trusted salt key");
    ret = read_bool(session, derived, CKA_WRAP_WITH_TRUSTED, &state);
    CHECK_CKR(ret, "read CKA_WRAP_WITH_TRUSTED of key from salt");
    CHECK_RV(state, CK_TRUE,
             "key from wrap-with-trusted salt key needs trusted wrap");
    destroy_obj(session, &derived);
    ret = funcList->C_DeriveKey(session, &mech, base, clearTmpl,
                                sizeof(clearTmpl) / sizeof(*clearTmpl),
                                &derived);
    CHECK_RV(ret, CKR_TEMPLATE_INCONSISTENT,
             "key clearing wrap-with-trusted of salt key refused");
    CHECK_RV(derived, CK_INVALID_HANDLE,
             "no key from refused wrap-with-trusted salt derive");

cleanup:
    destroy_obj(session, &derived);
    destroy_obj(session, &salt);
    destroy_obj(session, &base);
    return result;
}

/* CKA_ALWAYS_SENSITIVE and CKA_NEVER_EXTRACTABLE of the derived key need the
 * salt key to have them as well as the base key. */
static int test_hkdf_salt_key_states(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE salt = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    byte saltValue[HKDF_SALT_LEN];
    CK_BBOOL state;
    CK_HKDF_PARAMS params;
    CK_MECHANISM mech = { CKM_HKDF_DERIVE, &params, sizeof(params) };
    int result = 0;

    XMEMSET(saltValue, 0x99, sizeof(saltValue));
    ret = generate_protected_key(session, &base);
    CHECK_CKR(ret, "generate HKDF base key");

    ret = generate_protected_key(session, &salt);
    CHECK_CKR(ret, "generate HKDF salt key");
    hkdf_salt_key_params(&params, salt);
    ret = derive_protected(session, &mech, base, &ckTrue, &ckFalse, &derived);
    CHECK_CKR(ret, "HKDF with generated salt key");
    ret = read_bool(session, derived, CKA_ALWAYS_SENSITIVE, &state);
    CHECK_CKR(ret, "read CKA_ALWAYS_SENSITIVE with generated salt");
    CHECK_RV(state, CK_TRUE, "generated salt keeps CKA_ALWAYS_SENSITIVE");
    ret = read_bool(session, derived, CKA_NEVER_EXTRACTABLE, &state);
    CHECK_CKR(ret, "read CKA_NEVER_EXTRACTABLE with generated salt");
    CHECK_RV(state, CK_TRUE, "generated salt keeps CKA_NEVER_EXTRACTABLE");
    destroy_obj(session, &derived);
    destroy_obj(session, &salt);

    /* An imported key was once outside the token. */
    ret = create_salt_key(session, saltValue, CK_TRUE, CK_TRUE, CK_FALSE,
                          CK_FALSE, &salt);
    CHECK_CKR(ret, "import sensitive non-extractable HKDF salt key");
    hkdf_salt_key_params(&params, salt);
    ret = derive_protected(session, &mech, base, &ckTrue, &ckFalse, &derived);
    CHECK_CKR(ret, "HKDF with imported salt key");
    ret = read_bool(session, derived, CKA_ALWAYS_SENSITIVE, &state);
    CHECK_CKR(ret, "read CKA_ALWAYS_SENSITIVE with imported salt");
    CHECK_RV(state, CK_FALSE, "imported salt clears CKA_ALWAYS_SENSITIVE");
    ret = read_bool(session, derived, CKA_NEVER_EXTRACTABLE, &state);
    CHECK_CKR(ret, "read CKA_NEVER_EXTRACTABLE with imported salt");
    CHECK_RV(state, CK_FALSE, "imported salt clears CKA_NEVER_EXTRACTABLE");

cleanup:
    destroy_obj(session, &derived);
    destroy_obj(session, &salt);
    destroy_obj(session, &base);
    return result;
}

/* A data object base is readable and has no protection of its own, so only
 * the salt key protects the derived key. */
static int test_hkdf_data_base_protection(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE salt = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    CK_OBJECT_CLASS dataClass = CKO_DATA;
    byte saltValue[HKDF_SALT_LEN];
    CK_ATTRIBUTE dataTmpl[] = {
        { CKA_CLASS,   &dataClass, sizeof(dataClass)  },
        { CKA_PRIVATE, &ckFalse,   sizeof(ckFalse)    },
        { CKA_DERIVE,  &ckTrue,    sizeof(ckTrue)     },
        { CKA_VALUE,   baseSecret, sizeof(baseSecret) },
    };
    CK_BBOOL state;
    CK_HKDF_PARAMS params;
    CK_MECHANISM mech = { CKM_HKDF_DATA, &params, sizeof(params) };
    int result = 0;

    XMEMSET(saltValue, 0x6b, sizeof(saltValue));
    ret = funcList->C_CreateObject(session, dataTmpl,
                                   sizeof(dataTmpl) / sizeof(*dataTmpl),
                                   &base);
    CHECK_CKR(ret, "create HKDF base data object");

    /* Salt as data: nothing protects the derived key. */
    hkdf_salt_key_params(&params, CK_INVALID_HANDLE);
    params.ulSaltType = CKF_HKDF_SALT_DATA;
    params.pSalt = saltValue;
    params.ulSaltLen = sizeof(saltValue);
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_CKR(ret, "HKDF from data object with salt data and open template");
    ret = read_bool(session, derived, CKA_SENSITIVE, &state);
    CHECK_CKR(ret, "read CKA_SENSITIVE of key from data object");
    CHECK_RV(state, CK_FALSE, "key from data object not sensitive");
    ret = read_bool(session, derived, CKA_EXTRACTABLE, &state);
    CHECK_CKR(ret, "read CKA_EXTRACTABLE of key from data object");
    CHECK_RV(state, CK_TRUE, "key from data object extractable");
    destroy_obj(session, &derived);

    /* Readable salt key. */
    ret = create_salt_key(session, saltValue, CK_TRUE, CK_FALSE, CK_TRUE,
                          CK_FALSE, &salt);
    CHECK_CKR(ret, "create readable HKDF salt key");
    hkdf_salt_key_params(&params, salt);
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_CKR(ret, "HKDF from data object and readable salt key");
    ret = read_bool(session, derived, CKA_EXTRACTABLE, &state);
    CHECK_CKR(ret, "read CKA_EXTRACTABLE of key from data and readable salt");
    CHECK_RV(state, CK_TRUE, "key from data and readable salt extractable");
    destroy_obj(session, &derived);
    destroy_obj(session, &salt);

    /* Non-extractable salt key. */
    ret = create_salt_key(session, saltValue, CK_TRUE, CK_FALSE, CK_FALSE,
                          CK_FALSE, &salt);
    CHECK_CKR(ret, "create non-extractable HKDF salt key");
    hkdf_salt_key_params(&params, salt);
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_RV(ret, CKR_TEMPLATE_INCONSISTENT,
             "extractable key from data and non-extractable salt refused");
    ret = derive_protected(session, &mech, base, &ckFalse, NULL, &derived);
    CHECK_CKR(ret, "HKDF from data object and non-extractable salt key");
    ret = read_bool(session, derived, CKA_EXTRACTABLE, &state);
    CHECK_CKR(ret, "read CKA_EXTRACTABLE of key from non-extractable salt");
    CHECK_RV(state, CK_FALSE,
             "key from data and non-extractable salt not extractable");
    destroy_obj(session, &derived);
    destroy_obj(session, &salt);

    /* Sensitive salt key. */
    ret = create_salt_key(session, saltValue, CK_TRUE, CK_TRUE, CK_TRUE,
                          CK_FALSE, &salt);
    CHECK_CKR(ret, "create sensitive HKDF salt key");
    hkdf_salt_key_params(&params, salt);
    ret = derive_generic(session, &mech, base, 32, &derived);
    CHECK_RV(ret, CKR_TEMPLATE_INCONSISTENT,
             "non-sensitive key from data and sensitive salt refused");

cleanup:
    destroy_obj(session, &derived);
    destroy_obj(session, &salt);
    destroy_obj(session, &base);
    return result;
}
#endif /* !EXPECT_NO_INHERIT */
#endif /* WOLFPKCS11_HKDF */

static CK_RV pkcs11_init(void)
{
    CK_RV ret;
    CK_C_INITIALIZE_ARGS args;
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
        dlclose(dlib);
        dlib = NULL;
        return -1;
    }
    ret = func(&funcList);
    if (ret != CKR_OK) {
        dlclose(dlib);
        dlib = NULL;
        return ret;
    }
#else
    ret = C_GetFunctionList(&funcList);
    if (ret != CKR_OK)
        return ret;
#endif

    XMEMSET(&args, 0, sizeof(args));
    args.flags = CKF_OS_LOCKING_OK;
    ret = funcList->C_Initialize(&args);
    if (ret != CKR_OK)
        return ret;

    ret = funcList->C_GetSlotList(CK_TRUE, slotList, &slotCount);
    if (ret != CKR_OK)
        return ret;
    if (slotCount == 0)
        return CKR_GENERAL_ERROR;
    slot = slotList[0];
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

static CK_RV pkcs11_setup_token(void)
{
    CK_RV ret;
    unsigned char label[32];
    CK_SESSION_HANDLE soSession;
    int sessFlags = CKF_SERIAL_SESSION | CKF_RW_SESSION;

    XMEMSET(label, ' ', sizeof(label));
    XMEMCPY(label, tokenName, XSTRLEN(tokenName));
    ret = funcList->C_InitToken(slot, soPin, soPinLen, label);
    if (ret != CKR_OK)
        return ret;

    ret = funcList->C_OpenSession(slot, sessFlags, NULL, NULL, &soSession);
    if (ret != CKR_OK)
        return ret;
    ret = funcList->C_Login(soSession, CKU_SO, soPin, soPinLen);
    if (ret == CKR_OK)
        ret = funcList->C_InitPIN(soSession, userPin, userPinLen);
    funcList->C_Logout(soSession);
    funcList->C_CloseSession(soSession);
    return ret;
}

static int kdf_tls_derive_test(void)
{
    CK_RV ret;
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    int sessFlags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
    int result = 0;

    printf("\n=== Testing C_DeriveKey with KDF and TLS mechanisms ===\n");

    ret = pkcs11_init();
    CHECK_CKR(ret, "C_Initialize");

    ret = pkcs11_setup_token();
    CHECK_CKR(ret, "token setup");

    ret = funcList->C_OpenSession(slot, sessFlags, NULL, NULL, &session);
    CHECK_CKR(ret, "C_OpenSession");
    ret = funcList->C_Login(session, CKU_USER, userPin, userPinLen);
    CHECK_CKR(ret, "C_Login");

#if defined(WOLFPKCS11_HKDF) && defined(WIDE_CK_ULONG)
    if (test_hkdf_lengths_fit_word32(session) != 0)
        result = -1;
#endif

#ifdef WOLFPKCS11_HKDF
    if (test_hkdf_salt_key_is_secret(session) != 0)
        result = -1;
    if (test_hkdf_salt_key_needs_derive(session) != 0)
        result = -1;
    if (test_hkdf_unprotected_salt_key(session) != 0)
        result = -1;
#ifndef EXPECT_NO_INHERIT
    if (test_hkdf_salt_key_protection(session) != 0)
        result = -1;
    if (test_hkdf_salt_key_states(session) != 0)
        result = -1;
    if (test_hkdf_data_base_protection(session) != 0)
        result = -1;
#endif
#endif
#ifdef NSS_EMS_WIDE_TEST
    if (test_session_hash_length_fits_word32(session) != 0)
        result = -1;
#endif

#ifndef NO_DH
    if (test_dh_public_length_bound(session) != 0)
        result = -1;
#endif

#ifdef AES_CBC_WIDE_TEST
    if (test_aes_cbc_data_length_fits_word32(session) != 0)
        result = -1;
#endif

#ifdef WOLFSSL_HAVE_PRF
    if (test_tls_key_sizes_byte_aligned(session) != 0)
        result = -1;
    if (test_tls_key_mat_size_bounds(session) != 0)
        result = -1;
#ifndef NO_AES
    if (test_tls_key_mat_cipher_template(session) != 0)
        result = -1;
#endif
#endif

#if !defined(NO_AES) && defined(HAVE_AES_CBC)
    if (test_aes_cbc_encrypt_data_value(session) != 0)
        result = -1;
#endif

#ifdef WOLFSSL_HAVE_PRF
    if (test_tls_randoms_required(session) != 0)
        result = -1;
#if !defined(WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT) && !defined(WOLFPKCS11_NSS)
    if (test_tls_key_mat_weaker_template(session) != 0)
        result = -1;
    if (test_tls_key_mat_sizes_locked(session) != 0)
        result = -1;
    if (test_tls_key_mat_locked_mechanisms(session) != 0)
        result = -1;
#ifndef NO_AES
    if (test_tls_key_mat_failed_derive_unpinned(session) != 0)
        result = -1;
#endif
    if (test_tls_key_mat_partial_derive_tied(session) != 0)
        result = -1;
    if (test_tls_master_tied_from_creation(session) != 0)
        result = -1;
#ifndef NO_SHA256
    if (test_tls_key_mat_ends_running_ops(session) != 0)
        result = -1;
#endif
#endif
#endif
#ifdef WOLFSSL_HAVE_PRF
    if (test_tls_master_version_param(session) != 0)
        result = -1;
#endif
#ifdef WOLFSSL_HAVE_PRF
    if (test_tls_random_lengths_bounded(session) != 0)
        result = -1;
#endif
#ifdef WOLFSSL_HAVE_PRF
    if (test_tls_key_states_follow_base(session) != 0)
        result = -1;
#ifndef EXPECT_NO_INHERIT
    if (test_tls_keys_keep_wrap_with_trusted(session) != 0)
        result = -1;
#endif
#endif
#if defined(WOLFSSL_HAVE_PRF) && defined(WOLFPKCS11_NSS)
    if (test_session_hash_required(session) != 0)
        result = -1;
#endif

#if defined(WOLFPKCS11_HKDF) || !defined(NO_DH) || \
    (!defined(NO_AES) && defined(HAVE_AES_CBC))
    if (test_derived_length_matches_template(session) != 0)
        result = -1;
#endif

cleanup:
    if (session != CK_INVALID_HANDLE) {
        funcList->C_Logout(session);
        funcList->C_CloseSession(session);
    }
    pkcs11_final();
    return result;
}

#ifdef TLS_PERSIST_TEST
static const char persistLabel[] = "tls-key-mat-persist";

static CK_RV open_user_session(CK_SESSION_HANDLE* session)
{
    CK_RV ret;

    ret = pkcs11_init();
    if (ret == CKR_OK) {
        ret = funcList->C_OpenSession(slot,
                CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, session);
    }
    if (ret == CKR_OK)
        ret = funcList->C_Login(*session, CKU_USER, userPin, userPinLen);
    return ret;
}

/* Derive TLS key material into token keys whose template disallows signing. */
static CK_RV derive_token_key_mat(CK_SESSION_HANDLE session)
{
    CK_RV ret;
    CK_OBJECT_HANDLE base = CK_INVALID_HANDLE;
    CK_TLS12_KEY_MAT_PARAMS params;
    CK_SSL3_KEY_MAT_OUT out;
    byte master[48];
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,       &secretKeyClass, sizeof(secretKeyClass)    },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType)    },
        { CKA_TOKEN,       &ckTrue,         sizeof(ckTrue)            },
        { CKA_PRIVATE,     &ckFalse,        sizeof(ckFalse)           },
        { CKA_SENSITIVE,   &ckFalse,        sizeof(ckFalse)           },
        { CKA_EXTRACTABLE, &ckTrue,         sizeof(ckTrue)            },
        { CKA_SIGN,        &ckFalse,        sizeof(ckFalse)           },
        { CKA_ENCRYPT,     &ckTrue,         sizeof(ckTrue)            },
        { CKA_LABEL,       (void*)persistLabel, sizeof(persistLabel) - 1 },
    };

    XMEMSET(master, 0x5c, sizeof(master));
    ret = create_secret_base(session, CKK_GENERIC_SECRET, master,
                             sizeof(master), &base);
    if (ret == CKR_OK) {
        tls_key_mat_init(&params, &out, 256, 128, 0);
        ret = tls_key_mat_derive(session, base, &params, tmpl,
                                 sizeof(tmpl) / sizeof(*tmpl));
    }
    return ret;
}

/* The MAC key usage attributes are part of the stored token object even when
 * the process ends without C_Finalize. */
static int test_token_mac_key_usage_persist(void)
{
    CK_RV ret;
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE objs[8];
    CK_ULONG found = 0;
    CK_ULONG i;
    CK_ULONG macKeys = 0;
    CK_BBOOL sign;
    CK_BBOOL encrypt;
    CK_ATTRIBUTE findTmpl[] = {
        { CKA_TOKEN, &ckTrue,             sizeof(ckTrue)           },
        { CKA_LABEL, (void*)persistLabel, sizeof(persistLabel) - 1 },
    };
    CK_ATTRIBUTE usageTmpl[] = {
        { CKA_SIGN,    &sign,    sizeof(CK_BBOOL) },
        { CKA_ENCRYPT, &encrypt, sizeof(CK_BBOOL) },
    };
    pid_t pid;
    int status = 0;
    int result = 0;

    printf("\n=== Testing TLS MAC key token persistence ===\n");

    pid = fork();
    if (pid == 0) {
        /* Exit without C_Finalize so only stores made by the derive count. */
        ret = open_user_session(&session);
        if (ret == CKR_OK)
            ret = derive_token_key_mat(session);
        _exit(ret == CKR_OK ? 0 : 1);
    }
    if (pid < 0)
        ret = CKR_GENERAL_ERROR;
    else if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
             WEXITSTATUS(status) != 0)
        ret = CKR_GENERAL_ERROR;
    else
        ret = CKR_OK;
    CHECK_CKR(ret, "derive token key material in child process");

    ret = open_user_session(&session);
    CHECK_CKR(ret, "reopen token");

    ret = funcList->C_FindObjectsInit(session, findTmpl,
                                      sizeof(findTmpl) / sizeof(*findTmpl));
    CHECK_CKR(ret, "C_FindObjectsInit");
    ret = funcList->C_FindObjects(session, objs,
                                  sizeof(objs) / sizeof(*objs), &found);
    if (funcList->C_FindObjectsFinal(session) != CKR_OK && ret == CKR_OK)
        ret = CKR_GENERAL_ERROR;
    if (ret == CKR_OK && found != 4)
        ret = CKR_GENERAL_ERROR;
    CHECK_CKR(ret, "find derived token keys");

    for (i = 0; i < found && ret == CKR_OK; i++) {
        ret = funcList->C_GetAttributeValue(session, objs[i], usageTmpl,
                                  sizeof(usageTmpl) / sizeof(*usageTmpl));
        if (ret == CKR_OK && sign == CK_TRUE && encrypt == CK_FALSE)
            macKeys++;
    }
    CHECK_CKR(ret, "read derived key usage");
    if (macKeys != 2) {
        fprintf(stderr, "FAIL: reloaded MAC keys with MAC usage: %lu, "
                "expected 2\n", (unsigned long)macKeys);
        test_failed++;
        result = -1;
        goto cleanup;
    }
    printf("PASS: reloaded MAC keys keep MAC usage\n");
    test_passed++;

cleanup:
    if (session != CK_INVALID_HANDLE) {
        funcList->C_Logout(session);
        funcList->C_CloseSession(session);
    }
    pkcs11_final();
    return result;
}
#endif /* TLS_PERSIST_TEST */

static void print_results(void)
{
    printf("\n=== Test Results ===\n");
    printf("Tests passed: %d\n", test_passed);
    printf("Tests failed: %d\n", test_failed);
    if (test_failed == 0)
        printf("ALL TESTS PASSED!\n");
    else
        printf("SOME TESTS FAILED!\n");
}

int main(int argc, char* argv[])
{
#ifndef WOLFPKCS11_NO_ENV
    XSETENV("WOLFPKCS11_TOKEN_PATH", TEST_DIR, 1);
#endif
    (void)argc;
    (void)argv;

    if (kdf_tls_derive_test() != 0 && test_failed == 0)
        test_failed++;
#ifdef TLS_PERSIST_TEST
    if (test_token_mac_key_usage_persist() != 0 && test_failed == 0)
        test_failed++;
#endif

    print_results();
#ifndef DERIVE_TESTS
    if (test_failed == 0)
        return 77;
#endif
    return (test_failed == 0) ? 0 : 1;
}
