/* context_login_test.c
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
 * Per-use authentication of CKA_ALWAYS_AUTHENTICATE private keys with
 * C_Login(CKU_CONTEXT_SPECIFIC).
 */

#ifdef HAVE_CONFIG_H
    #include <wolfpkcs11/config.h>
#endif

#include <stdio.h>
#include <string.h>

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

#define TEST_DIR "./store/context_login_test"

#ifdef HAVE_ECC
static const char* soPin = "password123456";
static const char* userPin = "wolfpkcs11-test";
static const char* badPin = "wolfpkcs11-wrong";
static CK_BBOOL ckTrue = CK_TRUE;
static CK_BBOOL ckFalse = CK_FALSE;
static byte p256Oid[] = {
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
};
static byte keyId[] = { 0x63, 0x74, 0x78 };

static CK_RV login(CK_SESSION_HANDLE session, CK_USER_TYPE type,
                   const char* pin)
{
    return funcList->C_Login(session, type, (CK_UTF8CHAR_PTR)pin,
                             (CK_ULONG)XSTRLEN(pin));
}

static CK_RV lib_open(CK_SLOT_ID* slot, CK_SESSION_HANDLE* session)
{
    CK_RV rv;
    CK_C_INITIALIZE_ARGS args;
    CK_SLOT_ID slots[16];
    CK_ULONG cnt = sizeof(slots) / sizeof(*slots);

    XMEMSET(&args, 0, sizeof(args));
    args.flags = CKF_OS_LOCKING_OK;
    rv = funcList->C_Initialize(&args);
    if (rv == CKR_OK)
        rv = funcList->C_GetSlotList(CK_TRUE, slots, &cnt);
    if (rv == CKR_OK) {
        *slot = slots[0];
        rv = funcList->C_OpenSession(*slot,
            CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, session);
    }
    return rv;
}

static CK_RV token_setup(CK_SLOT_ID* slot, CK_SESSION_HANDLE* session)
{
    CK_RV rv;
    unsigned char label[32];

    rv = lib_open(slot, session);
    if (rv == CKR_OK)
        rv = funcList->C_CloseSession(*session);
    if (rv == CKR_OK) {
        XMEMSET(label, ' ', sizeof(label));
        rv = funcList->C_InitToken(*slot, (CK_UTF8CHAR_PTR)soPin,
                                   (CK_ULONG)XSTRLEN(soPin), label);
    }
    if (rv == CKR_OK) {
        rv = funcList->C_OpenSession(*slot,
            CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, session);
    }
    if (rv == CKR_OK)
        rv = login(*session, CKU_SO, soPin);
    if (rv == CKR_OK) {
        rv = funcList->C_InitPIN(*session, (CK_UTF8CHAR_PTR)userPin,
                                 (CK_ULONG)XSTRLEN(userPin));
        funcList->C_Logout(*session);
    }
    if (rv == CKR_OK)
        rv = login(*session, CKU_USER, userPin);
    return rv;
}

static CK_RV gen_ec(CK_SESSION_HANDLE session, CK_BBOOL token, CK_BBOOL priv,
                    CK_BBOOL auth, CK_OBJECT_HANDLE* pubKey,
                    CK_OBJECT_HANDLE* privKey)
{
    CK_MECHANISM mech = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_EC_PARAMS, p256Oid, sizeof(p256Oid) },
        { CKA_VERIFY,    &ckTrue, sizeof(ckTrue)  },
        { CKA_TOKEN,     &ckFalse, sizeof(ckFalse) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_SIGN,                &ckTrue, sizeof(ckTrue) },
        { CKA_DERIVE,              &ckTrue, sizeof(ckTrue) },
        { CKA_TOKEN,               &token,  sizeof(token)  },
        { CKA_PRIVATE,             &priv,   sizeof(priv)   },
        { CKA_ID,                  keyId,   sizeof(keyId)  },
        { CKA_ALWAYS_AUTHENTICATE, &auth,   sizeof(auth)   },
    };

    *pubKey = CK_INVALID_HANDLE;
    *privKey = CK_INVALID_HANDLE;
    return funcList->C_GenerateKeyPair(session, &mech, pubTmpl,
        sizeof(pubTmpl) / sizeof(*pubTmpl), privTmpl,
        sizeof(privTmpl) / sizeof(*privTmpl), pubKey, privKey);
}

static CK_RV sign_init(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key)
{
    CK_MECHANISM mech = { CKM_ECDSA, NULL, 0 };

    return funcList->C_SignInit(session, &mech, key);
}

static CK_RV sign(CK_SESSION_HANDLE session, byte* sig, CK_ULONG* sigLen)
{
    byte hash[32];

    XMEMSET(hash, 0x5a, sizeof(hash));
    *sigLen = 64;
    return funcList->C_Sign(session, hash, sizeof(hash), sig, sigLen);
}

static int always_auth(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key)
{
    CK_BBOOL val = 0xff;
    CK_ATTRIBUTE attr = { CKA_ALWAYS_AUTHENTICATE, &val, sizeof(val) };

    if (funcList->C_GetAttributeValue(session, key, &attr, 1) != CKR_OK)
        return -1;
    return val;
}

static void test_attribute(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE pub,
                           CK_OBJECT_HANDLE key)
{
    CK_RV rv;
    CK_OBJECT_HANDLE otherPub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE other = CK_INVALID_HANDLE;
    CK_ATTRIBUTE on = { CKA_ALWAYS_AUTHENTICATE, &ckTrue, sizeof(ckTrue) };
    CK_ATTRIBUTE off = { CKA_ALWAYS_AUTHENTICATE, &ckFalse, sizeof(ckFalse) };
    CK_ATTRIBUTE notPrivate = { CKA_PRIVATE, &ckFalse, sizeof(ckFalse) };
    CK_ATTRIBUTE copyable = { CKA_LABEL, keyId, sizeof(keyId) };
    CK_ATTRIBUTE repeated[] = {
        { CKA_ALWAYS_AUTHENTICATE, &ckFalse, sizeof(ckFalse) },
        { CKA_CHECK_VALUE,         keyId,    sizeof(keyId)   },
        { CKA_ALWAYS_AUTHENTICATE, &ckTrue,  sizeof(ckTrue)  },
    };

    printf("--- attribute rules ---\n");
    CHECK_TRUE(always_auth(session, key) == CK_TRUE, "attribute reads true");
    rv = funcList->C_SetAttributeValue(session, key, &off, 1);
    CHECK_RV(rv, "turn the attribute off", CKR_ATTRIBUTE_READ_ONLY);
    CHECK_TRUE(always_auth(session, key) == CK_TRUE, "attribute stays true");
    rv = funcList->C_SetAttributeValue(session, key, &on, 1);
    CHECK_RV(rv, "set the attribute to its value", CKR_OK);
    rv = funcList->C_SetAttributeValue(session, pub, &on, 1);
    CHECK_RV(rv, "turn the attribute on for a public key",
             CKR_ATTRIBUTE_VALUE_INVALID);

    rv = funcList->C_CopyObject(session, key, &off, 1, &other);
    CHECK_RV(rv, "copy with the attribute off", CKR_ATTRIBUTE_READ_ONLY);
    rv = funcList->C_CopyObject(session, key, &notPrivate, 1, &other);
    CHECK_RV(rv, "copy with CKA_PRIVATE off", CKR_TEMPLATE_INCONSISTENT);
    rv = funcList->C_CopyObject(session, key, &copyable, 1, &other);
    CHECK_RV(rv, "copy the key", CKR_OK);
    if (rv == CKR_OK) {
        CHECK_TRUE(always_auth(session, other) == CK_TRUE,
                   "copy keeps the attribute");
        rv = funcList->C_SetAttributeValue(session, other, repeated, 3);
        CHECK_RV(rv, "turn a token key's attribute off and on",
                 CKR_ATTRIBUTE_READ_ONLY);
        CHECK_TRUE(always_auth(session, other) == CK_TRUE,
                   "refused update keeps a token key's attribute");
        funcList->C_DestroyObject(session, other);
    }

    rv = gen_ec(session, CK_FALSE, CK_FALSE, CK_TRUE, &otherPub, &other);
    CHECK_RV(rv, "generate a CKA_PRIVATE false key with the attribute",
             CKR_TEMPLATE_INCONSISTENT);

    rv = gen_ec(session, CK_FALSE, CK_TRUE, CK_FALSE, &otherPub, &other);
    CHECK_RV(rv, "generate a key without the attribute", CKR_OK);
    if (rv == CKR_OK) {
        rv = funcList->C_SetAttributeValue(session, other, repeated, 3);
        CHECK_RV(rv, "conflicting values", CKR_TEMPLATE_INCONSISTENT);
        CHECK_TRUE(always_auth(session, other) == CK_FALSE,
                   "conflicting values change nothing");
        rv = funcList->C_SetAttributeValue(session, other, &on, 1);
        CHECK_RV(rv, "turn the attribute on", CKR_OK);
        CHECK_TRUE(always_auth(session, other) == CK_TRUE,
                   "attribute turned on");
        rv = funcList->C_SetAttributeValue(session, other, repeated, 3);
        CHECK_RV(rv, "turn a session key's attribute off and on",
                 CKR_ATTRIBUTE_READ_ONLY);
        CHECK_TRUE(always_auth(session, other) == CK_TRUE,
                   "refused update keeps a session key's attribute");
        funcList->C_DestroyObject(session, other);
        funcList->C_DestroyObject(session, otherPub);
    }
}

static void test_sign(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE pub,
                      CK_OBJECT_HANDLE key)
{
    CK_RV rv;
    CK_MECHANISM mech = { CKM_ECDSA, NULL, 0 };
    CK_OBJECT_HANDLE plainPub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE plain = CK_INVALID_HANDLE;
    byte hash[32];
    byte sig[64];
    CK_ULONG sigLen;

    printf("--- sign ---\n");
    XMEMSET(hash, 0x5a, sizeof(hash));
    rv = login(session, CKU_CONTEXT_SPECIFIC, userPin);
    CHECK_RV(rv, "context login without an operation",
             CKR_OPERATION_NOT_INITIALIZED);

    rv = sign_init(session, key);
    CHECK_RV(rv, "sign init", CKR_OK);
    rv = sign(session, sig, &sigLen);
    CHECK_RV(rv, "sign without context login", CKR_USER_NOT_LOGGED_IN);
    rv = login(session, CKU_CONTEXT_SPECIFIC, userPin);
    CHECK_RV(rv, "refused sign ended the operation",
             CKR_OPERATION_NOT_INITIALIZED);

    rv = sign_init(session, key);
    CHECK_RV(rv, "sign init", CKR_OK);
    rv = login(session, CKU_CONTEXT_SPECIFIC, userPin);
    CHECK_RV(rv, "context login", CKR_OK);
    rv = sign(session, sig, &sigLen);
    CHECK_RV(rv, "sign after context login", CKR_OK);
    rv = funcList->C_VerifyInit(session, &mech, pub);
    if (rv == CKR_OK)
        rv = funcList->C_Verify(session, hash, sizeof(hash), sig, sigLen);
    CHECK_RV(rv, "verify the signature", CKR_OK);

    rv = sign_init(session, key);
    CHECK_RV(rv, "sign init again", CKR_OK);
    rv = sign(session, sig, &sigLen);
    CHECK_RV(rv, "a login covers one operation", CKR_USER_NOT_LOGGED_IN);

    rv = sign_init(session, key);
    CHECK_RV(rv, "sign init", CKR_OK);
    rv = login(session, CKU_CONTEXT_SPECIFIC, badPin);
    CHECK_RV(rv, "context login with a wrong PIN", CKR_PIN_INCORRECT);
    rv = login(session, CKU_CONTEXT_SPECIFIC, userPin);
    CHECK_RV(rv, "context login after a wrong PIN", CKR_OK);
    rv = login(session, CKU_CONTEXT_SPECIFIC, badPin);
    CHECK_RV(rv, "wrong PIN after a context login", CKR_PIN_INCORRECT);
    rv = sign(session, sig, &sigLen);
    CHECK_RV(rv, "sign after a wrong PIN", CKR_USER_NOT_LOGGED_IN);

    rv = gen_ec(session, CK_FALSE, CK_TRUE, CK_FALSE, &plainPub, &plain);
    CHECK_RV(rv, "generate a key without the attribute", CKR_OK);
    rv = sign_init(session, plain);
    CHECK_RV(rv, "sign init with it", CKR_OK);
    rv = login(session, CKU_CONTEXT_SPECIFIC, userPin);
    CHECK_RV(rv, "context login for a key that needs none",
             CKR_OPERATION_NOT_INITIALIZED);
    rv = sign(session, sig, &sigLen);
    CHECK_RV(rv, "its operation is not affected", CKR_OK);
    funcList->C_DestroyObject(session, plain);
    funcList->C_DestroyObject(session, plainPub);
}

#ifndef NO_SHA256
static void test_sign_multi_part(CK_SESSION_HANDLE session,
                                 CK_OBJECT_HANDLE key)
{
    CK_RV rv;
    CK_MECHANISM mech = { CKM_ECDSA_SHA256, NULL, 0 };
    byte sig[64];
    CK_ULONG sigLen = sizeof(sig);

    printf("--- multi-part sign ---\n");
    rv = funcList->C_SignInit(session, &mech, key);
    CHECK_RV(rv, "sign init", CKR_OK);
    rv = funcList->C_SignUpdate(session, keyId, sizeof(keyId));
    CHECK_RV(rv, "update without context login", CKR_USER_NOT_LOGGED_IN);
    rv = funcList->C_SignInit(session, &mech, key);
    CHECK_RV(rv, "sign init", CKR_OK);
    rv = funcList->C_SignFinal(session, sig, &sigLen);
    CHECK_RV(rv, "final without context login", CKR_USER_NOT_LOGGED_IN);

    rv = funcList->C_SignInit(session, &mech, key);
    CHECK_RV(rv, "sign init", CKR_OK);
    rv = login(session, CKU_CONTEXT_SPECIFIC, userPin);
    CHECK_RV(rv, "context login", CKR_OK);
    rv = funcList->C_SignUpdate(session, keyId, sizeof(keyId));
    CHECK_RV(rv, "first update", CKR_OK);
    rv = funcList->C_SignUpdate(session, keyId, sizeof(keyId));
    CHECK_RV(rv, "second update", CKR_OK);
    sigLen = sizeof(sig);
    rv = funcList->C_SignFinal(session, sig, &sigLen);
    CHECK_RV(rv, "final", CKR_OK);
}
#endif

static void test_derive(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE pub,
                        CK_OBJECT_HANDLE key)
{
    CK_RV rv;
    CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
    CK_KEY_TYPE genericType = CKK_GENERIC_SECRET;
    CK_ULONG len = 32;
    CK_OBJECT_HANDLE secret = CK_INVALID_HANDLE;
    CK_ECDH1_DERIVE_PARAMS params;
    CK_MECHANISM mech = { CKM_ECDH1_DERIVE, &params, sizeof(params) };
    byte point[80];
    CK_ATTRIBUTE get = { CKA_EC_POINT, point, sizeof(point) };
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,     &secretClass, sizeof(secretClass) },
        { CKA_KEY_TYPE,  &genericType, sizeof(genericType) },
        { CKA_VALUE_LEN, &len,         sizeof(len)         },
    };

    printf("--- derive ---\n");
    rv = funcList->C_GetAttributeValue(session, pub, &get, 1);
    CHECK_RV(rv, "get the public point", CKR_OK);
    XMEMSET(&params, 0, sizeof(params));
    params.kdf = CKD_NULL;
    params.pPublicData = point;
    params.ulPublicDataLen = get.ulValueLen;
    rv = funcList->C_DeriveKey(session, &mech, key, tmpl,
                               sizeof(tmpl) / sizeof(*tmpl), &secret);
    CHECK_RV(rv, "derive with the key", CKR_USER_NOT_LOGGED_IN);
}

#ifndef NO_RSA
static void test_rsa(CK_SESSION_HANDLE session)
{
    CK_RV rv;
    CK_OBJECT_CLASS pubClass = CKO_PUBLIC_KEY;
    CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
    CK_KEY_TYPE rsaType = CKK_RSA;
    CK_KEY_TYPE genericType = CKK_GENERIC_SECRET;
    CK_MECHANISM mech = { CKM_RSA_PKCS, NULL, 0 };
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE secret = CK_INVALID_HANDLE;
    byte plain[16];
    byte enc[256];
    byte dec[256];
    CK_ULONG encLen = sizeof(enc);
    CK_ULONG decLen = sizeof(dec);
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_CLASS,           &pubClass,        sizeof(pubClass)         },
        { CKA_KEY_TYPE,        &rsaType,         sizeof(rsaType)          },
        { CKA_ENCRYPT,         &ckTrue,          sizeof(ckTrue)           },
        { CKA_MODULUS,         rsa_2048_modulus, sizeof(rsa_2048_modulus) },
        { CKA_PUBLIC_EXPONENT, rsa_2048_pub_exp, sizeof(rsa_2048_pub_exp) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_CLASS,            &privClass,        sizeof(privClass)         },
        { CKA_KEY_TYPE,         &rsaType,          sizeof(rsaType)           },
        { CKA_DECRYPT,          &ckTrue,           sizeof(ckTrue)            },
        { CKA_UNWRAP,           &ckTrue,           sizeof(ckTrue)            },
        { CKA_PRIVATE,          &ckTrue,           sizeof(ckTrue)            },
        { CKA_ALWAYS_AUTHENTICATE, &ckTrue,        sizeof(ckTrue)            },
        { CKA_MODULUS,          rsa_2048_modulus,  sizeof(rsa_2048_modulus)  },
        { CKA_PRIVATE_EXPONENT, rsa_2048_priv_exp, sizeof(rsa_2048_priv_exp) },
        { CKA_PRIME_1,          rsa_2048_p,        sizeof(rsa_2048_p)        },
        { CKA_PRIME_2,          rsa_2048_q,        sizeof(rsa_2048_q)        },
        { CKA_EXPONENT_1,       rsa_2048_dP,       sizeof(rsa_2048_dP)       },
        { CKA_EXPONENT_2,       rsa_2048_dQ,       sizeof(rsa_2048_dQ)       },
        { CKA_COEFFICIENT,      rsa_2048_u,        sizeof(rsa_2048_u)        },
        { CKA_PUBLIC_EXPONENT,  rsa_2048_pub_exp,  sizeof(rsa_2048_pub_exp)  },
    };
    CK_ATTRIBUTE unwrapTmpl[] = {
        { CKA_CLASS,    &secretClass, sizeof(secretClass) },
        { CKA_KEY_TYPE, &genericType, sizeof(genericType) },
    };

    printf("--- decrypt and unwrap ---\n");
    XMEMSET(plain, 0x33, sizeof(plain));
    rv = funcList->C_CreateObject(session, pubTmpl,
                                  sizeof(pubTmpl) / sizeof(*pubTmpl), &pub);
    CHECK_RV(rv, "create RSA public key", CKR_OK);
    rv = funcList->C_CreateObject(session, privTmpl,
                                  sizeof(privTmpl) / sizeof(*privTmpl), &priv);
    CHECK_RV(rv, "create RSA private key with the attribute", CKR_OK);
    rv = funcList->C_EncryptInit(session, &mech, pub);
    if (rv == CKR_OK) {
        rv = funcList->C_Encrypt(session, plain, sizeof(plain), enc, &encLen);
    }
    CHECK_RV(rv, "RSA encrypt", CKR_OK);

    rv = funcList->C_DecryptInit(session, &mech, priv);
    CHECK_RV(rv, "decrypt init", CKR_OK);
    rv = funcList->C_Decrypt(session, enc, encLen, dec, &decLen);
    CHECK_RV(rv, "decrypt without context login", CKR_USER_NOT_LOGGED_IN);

    rv = funcList->C_DecryptInit(session, &mech, priv);
    CHECK_RV(rv, "decrypt init", CKR_OK);
    rv = login(session, CKU_CONTEXT_SPECIFIC, userPin);
    CHECK_RV(rv, "context login", CKR_OK);
    decLen = sizeof(dec);
    rv = funcList->C_Decrypt(session, enc, encLen, dec, &decLen);
    CHECK_RV(rv, "decrypt after context login", CKR_OK);
    CHECK_TRUE(decLen == sizeof(plain) &&
               XMEMCMP(dec, plain, sizeof(plain)) == 0, "decrypted data");

    rv = funcList->C_UnwrapKey(session, &mech, priv, enc, encLen, unwrapTmpl,
        sizeof(unwrapTmpl) / sizeof(*unwrapTmpl), &secret);
    CHECK_RV(rv, "unwrap with the key", CKR_USER_NOT_LOGGED_IN);

    funcList->C_DestroyObject(session, priv);
    funcList->C_DestroyObject(session, pub);
}
#endif

#ifdef DEBUG_WOLFPKCS11
#ifdef __cplusplus
extern "C" {
#endif
extern void WP11_Slot_SetPinCheckHook(void (*hook)(void));
#ifdef __cplusplus
}
#endif

static CK_SESSION_HANDLE closeSession = CK_INVALID_HANDLE;

static void close_session_hook(void)
{
    WP11_Slot_SetPinCheckHook(NULL);
    funcList->C_CloseSession(closeSession);
}

static void test_close_during_login(CK_SLOT_ID slot, CK_OBJECT_HANDLE key)
{
    CK_RV rv = CKR_OK;
    CK_SESSION_HANDLE sessions[4];
    int cnt = 0;
    int i;

    printf("--- session closed during the login ---\n");
    /* The last session opened is freed when it is closed. */
    while (rv == CKR_OK && cnt < 4) {
        rv = funcList->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                                     NULL, NULL, &sessions[cnt]);
        if (rv == CKR_OK)
            cnt++;
    }
    CHECK_RV(rv, "open sessions", CKR_OK);
    if (rv == CKR_OK) {
        rv = sign_init(sessions[3], key);
        CHECK_RV(rv, "sign init", CKR_OK);
        closeSession = sessions[3];
        WP11_Slot_SetPinCheckHook(close_session_hook);
        rv = login(sessions[3], CKU_CONTEXT_SPECIFIC, userPin);
        CHECK_RV(rv, "context login of a closed session",
                 CKR_OPERATION_NOT_INITIALIZED);
        WP11_Slot_SetPinCheckHook(NULL);
        cnt = 3;
    }
    for (i = 0; i < cnt; i++)
        funcList->C_CloseSession(sessions[i]);
}
#endif

#ifndef WOLFPKCS11_NO_STORE
static void test_logout(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key)
{
    CK_RV rv;
    byte sig[64];
    CK_ULONG sigLen;

    printf("--- logout ---\n");
    rv = sign_init(session, key);
    CHECK_RV(rv, "sign init", CKR_OK);
    rv = login(session, CKU_CONTEXT_SPECIFIC, userPin);
    CHECK_RV(rv, "context login", CKR_OK);
    rv = funcList->C_Logout(session);
    CHECK_RV(rv, "logout", CKR_OK);
    rv = login(session, CKU_CONTEXT_SPECIFIC, userPin);
    CHECK_RV(rv, "context login after a logout",
             CKR_OPERATION_NOT_INITIALIZED);
    rv = login(session, CKU_USER, userPin);
    CHECK_RV(rv, "user login", CKR_OK);
    rv = sign(session, sig, &sigLen);
    CHECK_RV(rv, "sign after a logout", CKR_OPERATION_NOT_INITIALIZED);
}
#endif

#ifndef WOLFPKCS11_NO_TIME
static void test_lockout(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key)
{
    CK_RV rv;
    CK_SESSION_INFO info;
    byte sig[64];
    CK_ULONG sigLen;

    printf("--- lockout ---\n");
    rv = sign_init(session, key);
    CHECK_RV(rv, "sign init", CKR_OK);
    rv = login(session, CKU_CONTEXT_SPECIFIC, userPin);
    CHECK_RV(rv, "context login clears earlier failures", CKR_OK);
    rv = login(session, CKU_CONTEXT_SPECIFIC, badPin);
    CHECK_RV(rv, "first wrong PIN", CKR_PIN_INCORRECT);
    rv = login(session, CKU_CONTEXT_SPECIFIC, badPin);
    CHECK_RV(rv, "second wrong PIN", CKR_PIN_INCORRECT);
    rv = login(session, CKU_CONTEXT_SPECIFIC, badPin);
    CHECK_RV(rv, "third wrong PIN locks the PIN", CKR_PIN_LOCKED);

    XMEMSET(&info, 0, sizeof(info));
    rv = funcList->C_GetSessionInfo(session, &info);
    CHECK_RV(rv, "get session info", CKR_OK);
    CHECK_TRUE(info.state == CKS_RW_PUBLIC_SESSION,
               "lockout logs the user out");
    rv = sign(session, sig, &sigLen);
#ifndef WOLFPKCS11_NO_STORE
    CHECK_RV(rv, "lockout ends the operation", CKR_OPERATION_NOT_INITIALIZED);
#else
    /* Without a store a logout leaves token keys in their operations. */
    CHECK_RV(rv, "sign after the lockout", CKR_USER_NOT_LOGGED_IN);
#endif
    rv = login(session, CKU_USER, userPin);
    CHECK_RV(rv, "user login while locked", CKR_PIN_LOCKED);
}
#endif

#ifndef WOLFPKCS11_NO_STORE
static void test_reload(CK_SLOT_ID* slot, CK_SESSION_HANDLE* session,
                        CK_OBJECT_HANDLE* key)
{
    CK_RV rv;
    CK_OBJECT_CLASS privClass = CKO_PRIVATE_KEY;
    CK_ULONG cnt = 0;
    byte sig[64];
    CK_ULONG sigLen;
    CK_ATTRIBUTE find[] = {
        { CKA_CLASS, &privClass, sizeof(privClass) },
        { CKA_ID,    keyId,      sizeof(keyId)     },
    };

    printf("--- token key after a reload ---\n");
    funcList->C_Finalize(NULL);
    *session = CK_INVALID_HANDLE;
    *key = CK_INVALID_HANDLE;
    rv = lib_open(slot, session);
    if (rv == CKR_OK)
        rv = login(*session, CKU_USER, userPin);
    CHECK_RV(rv, "reload and login", CKR_OK);
    rv = funcList->C_FindObjectsInit(*session, find, 2);
    if (rv == CKR_OK) {
        rv = funcList->C_FindObjects(*session, key, 1, &cnt);
        funcList->C_FindObjectsFinal(*session);
    }
    CHECK_TRUE(rv == CKR_OK && cnt == 1, "find the token key");
    CHECK_TRUE(always_auth(*session, *key) == CK_TRUE,
               "stored key keeps the attribute");
    rv = sign_init(*session, *key);
    CHECK_RV(rv, "sign init", CKR_OK);
    rv = sign(*session, sig, &sigLen);
    CHECK_RV(rv, "sign without context login", CKR_USER_NOT_LOGGED_IN);
}
#endif

static void run_test(void)
{
    CK_RV rv;
    CK_SLOT_ID slot = 0;
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;

    rv = pkcs11_load();
    CHECK_RV(rv, "load library", CKR_OK);
    if (rv != CKR_OK)
        return;

    rv = token_setup(&slot, &session);
    CHECK_RV(rv, "set up token", CKR_OK);
    if (rv == CKR_OK) {
        rv = gen_ec(session, CK_TRUE, CK_TRUE, CK_TRUE, &pub, &key);
        CHECK_RV(rv, "generate a key with the attribute", CKR_OK);
    }
    if (rv == CKR_OK) {
        test_attribute(session, pub, key);
        test_sign(session, pub, key);
#ifndef NO_SHA256
        test_sign_multi_part(session, key);
#endif
        test_derive(session, pub, key);
#ifndef NO_RSA
        test_rsa(session);
#endif
#ifdef DEBUG_WOLFPKCS11
        test_close_during_login(slot, key);
#endif
#ifndef WOLFPKCS11_NO_STORE
        test_logout(session, key);
        test_reload(&slot, &session, &key);
#endif
#ifndef WOLFPKCS11_NO_TIME
        test_lockout(session, key);
#endif
    }
    funcList->C_Finalize(NULL);
    pkcs11_unload();
}
#endif /* HAVE_ECC */

int main(int argc, char* argv[])
{
    (void)argc;
    (void)argv;

#ifndef WOLFPKCS11_NO_ENV
    XSETENV("WOLFPKCS11_TOKEN_PATH", TEST_DIR, 1);
#endif

    printf("=== wolfPKCS11 context-specific login test ===\n");
#ifdef HAVE_ECC
    run_test();
#else
    printf("EC not compiled in, skipped\n");
#endif
    return pkcs11_test_summary();
}
