/* pkcs11v3test.c - unit tests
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
 */

#ifdef HAVE_CONFIG_H
    #include <wolfpkcs11/config.h>
#endif

#ifndef WOLFSSL_USER_SETTINGS
    #include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/misc.h>

#ifndef WOLFPKCS11_USER_SETTINGS
    #include <wolfpkcs11/options.h>
#endif
#include <wolfpkcs11/pkcs11.h>
#ifdef WOLFPKCS11_MLKEM
    #include <wolfssl/wolfcrypt/wc_mlkem.h>
#endif

#ifndef HAVE_PKCS11_STATIC
#include <dlfcn.h>
#endif

#include <limits.h>

#include "unit.h"
#include "testdata.h"
#include <wolfpkcs11/internal.h>


#define TEST_FLAG_INIT                 0x01
#define TEST_FLAG_TOKEN                0x02
#define TEST_FLAG_SESSION              0x04

#define PKCS11TEST_CASE(func, flags)                                       \
    TEST_CASE(func, flags, pkcs11_open_session, pkcs11_close_session,      \
              sizeof(CK_SESSION_HANDLE))
#define PKCS11TEST_FUNC_NO_INIT_DECL(func)                                 \
    PKCS11TEST_CASE(func, 0)
#define PKCS11TEST_FUNC_NO_TOKEN_DECL(func)                                \
    PKCS11TEST_CASE(func, TEST_FLAG_INIT)
#define PKCS11TEST_FUNC_TOKEN_DECL(func)                                   \
    PKCS11TEST_CASE(func, TEST_FLAG_INIT | TEST_FLAG_TOKEN)
#define PKCS11TEST_FUNC_SESS_DECL(func)                                    \
    PKCS11TEST_CASE(func, TEST_FLAG_INIT | TEST_FLAG_TOKEN | TEST_FLAG_SESSION)


#ifdef WOLFPKCS11_PKCS11_V3_0

#ifndef HAVE_PKCS11_STATIC
static void* dlib;
#endif
static CK_FUNCTION_LIST* funcList;

#ifdef DEBUG_WOLFPKCS11
#ifndef HAVE_PKCS11_STATIC
void (*wolfPKCS11_Debugging_On_fp)(void) = NULL;
void (*wolfPKCS11_Debugging_Off_fp)(void) = NULL;
#endif
#endif
static int slot = 0;
static const char* tokenName = "wolfpkcs11";

/* FIPS requires pin to be at least 14 characters, since it is used for
 * the HMAC key */
static byte* soPin = (byte*)"password123456";
static int soPinLen = 14;
static byte* userPin = (byte*)"wolfpkcs11-test";
static int userPinLen;

#ifdef WOLFPKCS11_PKCS11_V3_2
#if defined(WOLFPKCS11_MLDSA) || defined(WOLFPKCS11_MLKEM) || \
    defined(WOLFPKCS11_LMS) || defined(WOLFPKCS11_XMSS)

static CK_BBOOL ckTrue = CK_TRUE;
static CK_OBJECT_CLASS privKeyClass = CKO_PRIVATE_KEY;
static CK_OBJECT_CLASS pubKeyClass = CKO_PUBLIC_KEY;

#endif /* MLDSA || MLKEM || LMS || XMSS */
#ifdef WOLFPKCS11_MLDSA

static CK_KEY_TYPE mldsaKeyType = CKK_ML_DSA;

static CK_RV gen_mldsa_keys(CK_SESSION_HANDLE session,
                            CK_ML_DSA_PARAMETER_SET_TYPE paramSet,
                            CK_OBJECT_HANDLE* pubKey, CK_OBJECT_HANDLE* privKey,
                            unsigned char* privId, int privIdLen,
                            unsigned char* pubId, int pubIdLen, int onToken)
{
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech;
    CK_BBOOL token = (CK_BBOOL)onToken;
    CK_ATTRIBUTE pubKeyTmpl[] = {
        { CKA_PARAMETER_SET,  &paramSet,   sizeof(paramSet) },
        { CKA_VERIFY,         &ckTrue,     sizeof(ckTrue)   },
        { CKA_TOKEN,          &token,      sizeof(token)    },
        { CKA_ID,             pubId,       pubIdLen         },
    };
    CK_ULONG pubTmplCnt = sizeof(pubKeyTmpl) / sizeof(*pubKeyTmpl);
    /* PKCS11 V3.2: no CKA_PARAMETER_SET in private key template for
     * key generation, since it is already set in the public key one. */
    CK_ATTRIBUTE privKeyTmpl[] = {
        { CKA_SIGN,           &ckTrue,     sizeof(ckTrue)   },
        { CKA_TOKEN,          &token,      sizeof(token)    },
        { CKA_ID,             privId,      privIdLen        },
    };
    CK_ULONG privTmplCnt = sizeof(privKeyTmpl) / sizeof(*privKeyTmpl);

    if (pubId == NULL)
        pubTmplCnt--;
    if (privId == NULL)
        privTmplCnt--;

    mech.mechanism = CKM_ML_DSA_KEY_PAIR_GEN;
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;

    ret = funcList->C_GenerateKeyPair(session, &mech, pubKeyTmpl, pubTmplCnt,
                                      privKeyTmpl, privTmplCnt, &pub, &priv);
    CHECK_CKR(ret, "ML-DSA Key Generation");
    if (ret == CKR_OK && pubKey != NULL)
        *pubKey = pub;
    if (ret == CKR_OK && privKey != NULL)
        *privKey = priv;

    if (ret == CKR_OK) {
        byte bad = 0;

        mech.pParameter = &bad;
        ret = funcList->C_GenerateKeyPair(session, &mech, pubKeyTmpl, pubTmplCnt,
                                          privKeyTmpl, privTmplCnt, &pub, &priv);
        CHECK_CKR_FAIL(ret, CKR_MECHANISM_PARAM_INVALID,
                       "ML-DSA Key Generation bad parameter");
        mech.pParameter = NULL;
    }
    if (ret == CKR_OK) {
        mech.ulParameterLen = 1;
        ret = funcList->C_GenerateKeyPair(session, &mech, pubKeyTmpl, pubTmplCnt,
                                          privKeyTmpl, privTmplCnt, &pub, &priv);
        CHECK_CKR_FAIL(ret, CKR_MECHANISM_PARAM_INVALID,
                       "ML-DSA Key Generation bad parameter length");
    }

    return ret;
}

static CK_RV find_mldsa_key(CK_SESSION_HANDLE session, CK_OBJECT_CLASS objClass,
                            CK_OBJECT_HANDLE* key, unsigned char* id, int idLen)
{
    CK_RV ret = CKR_OK;
    CK_ULONG count = 0;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &objClass,      sizeof(objClass)      },
        { CKA_KEY_TYPE, &mldsaKeyType,  sizeof(mldsaKeyType)  },
        { CKA_ID,       id,             idLen                 },
    };

    ret = funcList->C_FindObjectsInit(session, tmpl, sizeof(tmpl)/sizeof(*tmpl));
    CHECK_CKR(ret, "ML-DSA Find Objects Init");
    if (ret == CKR_OK) {
        ret = funcList->C_FindObjects(session, key, 1, &count);
        CHECK_CKR(ret, "ML-DSA Find Objects");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_FindObjectsFinal(session);
        CHECK_CKR(ret, "ML-DSA Find Objects Final");
    }
    if (ret == CKR_OK) {
        CHECK_COND(count == 1, ret, "ML-DSA Find Objects count");
    }

    return ret;
}

static CK_RV find_mldsa_priv_key(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE* key,
                                 unsigned char* id, int idLen)
{
    return find_mldsa_key(session, privKeyClass, key, id, idLen);
}

static CK_RV find_mldsa_pub_key(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE* key,
                                unsigned char* id, int idLen)
{
    return find_mldsa_key(session, pubKeyClass, key, id, idLen);
}

/* Seed that generates mldsa_44_priv and mldsa_44_pub below. */
static unsigned char mldsa_44_seed[] = {
    0x5d, 0x1b, 0x26, 0x10, 0xcb, 0x97, 0x99, 0x1a, 0xea, 0x78, 0xd2, 0x34,
    0x72, 0xbd, 0x9e, 0x30, 0xf7, 0xef, 0xcc, 0x40, 0x1c, 0xb6, 0x14, 0xbf,
    0x85, 0x72, 0xdc, 0x2d, 0x7d, 0x0e, 0x90, 0xc2
};
static unsigned char mldsa_44_priv[] = {
    0x89, 0x38, 0xa0, 0x20, 0xc3, 0x92, 0xb3, 0x91, 0x75, 0x2c, 0xfa, 0x27,
    0xcc, 0x37, 0x08, 0x32, 0x5d, 0xcc, 0xd9, 0x06, 0xf1, 0xda, 0xa8, 0xc9,
    0xbe, 0x57, 0x89, 0xb5, 0xda, 0x48, 0xae, 0x20, 0xcb, 0xe4, 0xb6, 0x5f,
    0x0e, 0xfe, 0x28, 0x24, 0xc6, 0xcf, 0x8b, 0xe5, 0x1d, 0xeb, 0x6d, 0x5a,
    0x2e, 0x21, 0xe2, 0xd9, 0x9c, 0x1b, 0x0c, 0x07, 0x3f, 0x21, 0xb9, 0x96,
    0xb8, 0xce, 0x74, 0xfe, 0x18, 0x5f, 0xa9, 0x45, 0x2d, 0xdf, 0x6b, 0x07,
    0xfb, 0x0d, 0x92, 0x91, 0x86, 0xf7, 0x8b, 0x05, 0xfb, 0x18, 0x64, 0x86,
    0xc7, 0xb2, 0x65, 0xeb, 0x4c, 0x91, 0x98, 0x11, 0x6e, 0x5d, 0x9c, 0x48,
    0xe8, 0x68, 0xf2, 0xb4, 0x09, 0x8a, 0xd6, 0xcd, 0x86, 0x1b, 0xe5, 0xd2,
    0x52, 0xb7, 0x63, 0x81, 0x21, 0x0a, 0x10, 0x7f, 0xaf, 0x3a, 0x26, 0x2b,
    0xc0, 0x68, 0x0f, 0xbf, 0x59, 0xbc, 0x8a, 0x00, 0x52, 0x04, 0x04, 0x02,
    0x40, 0x64, 0x03, 0xb6, 0x61, 0xc0, 0x90, 0x40, 0x8c, 0x22, 0x6c, 0x81,
    0x16, 0x2c, 0x89, 0x12, 0x01, 0xda, 0x24, 0x32, 0x00, 0xc4, 0x2c, 0x89,
    0x38, 0x20, 0x9c, 0x98, 0x31, 0xa0, 0xb6, 0x09, 0x19, 0x36, 0x82, 0xe2,
    0x20, 0x44, 0xe4, 0x28, 0x0e, 0x24, 0x40, 0x42, 0xca, 0x26, 0x40, 0x9b,
    0xb0, 0x2c, 0x64, 0xa0, 0x25, 0x93, 0x20, 0x01, 0xc8, 0xa2, 0x09, 0xc1,
    0xa0, 0x80, 0x59, 0x44, 0x46, 0xe1, 0x14, 0x20, 0x81, 0x48, 0x25, 0xe4,
    0xb0, 0x81, 0x99, 0x00, 0x42, 0x00, 0x86, 0x6c, 0x23, 0xb9, 0x70, 0xa0,
    0x14, 0x02, 0x98, 0x10, 0x20, 0x52, 0x26, 0x04, 0x81, 0x44, 0x69, 0x4a,
    0x46, 0x05, 0x0b, 0xb4, 0x49, 0x19, 0x97, 0x21, 0x21, 0x93, 0x28, 0x20,
    0x35, 0x52, 0x04, 0x24, 0x69, 0x09, 0x41, 0x70, 0x9c, 0x00, 0x45, 0x9a,
    0x02, 0x06, 0x9b, 0x44, 0x4e, 0x0c, 0x04, 0x24, 0xc8, 0xb6, 0x45, 0x59,
    0x48, 0x2e, 0x14, 0x91, 0x91, 0x93, 0x44, 0x52, 0x4b, 0x26, 0x71, 0xc4,
    0x36, 0x20, 0xe1, 0x28, 0x68, 0x5c, 0x46, 0x4c, 0x11, 0x05, 0x8e, 0x22,
    0x19, 0x2e, 0x63, 0x40, 0x2d, 0x02, 0xb7, 0x48, 0x5a, 0xc0, 0x8d, 0xc1,
    0xa0, 0x61, 0x9a, 0xc6, 0x80, 0x03, 0x86, 0x30, 0x11, 0xa6, 0x31, 0x5a,
    0xc4, 0x00, 0x0a, 0x47, 0x21, 0x44, 0xb0, 0x21, 0x40, 0x28, 0x22, 0xd9,
    0x46, 0x50, 0x80, 0x48, 0x91, 0x53, 0x30, 0x31, 0xe4, 0x92, 0x4c, 0x88,
    0x80, 0x24, 0xc4, 0x38, 0x09, 0x14, 0x06, 0x92, 0x41, 0x20, 0x8d, 0x62,
    0xc4, 0x24, 0x0c, 0xa1, 0x89, 0x92, 0xb4, 0x00, 0x23, 0x96, 0x29, 0x82,
    0x02, 0x11, 0xc2, 0x38, 0x12, 0x43, 0xb0, 0x70, 0x12, 0x31, 0x8c, 0x11,
    0x09, 0x02, 0x03, 0x04, 0x8e, 0x0c, 0x44, 0x70, 0x1c, 0x92, 0x41, 0x99,
    0x18, 0x4c, 0x19, 0x80, 0x05, 0x94, 0x16, 0x32, 0x20, 0x82, 0x21, 0x64,
    0x18, 0x10, 0x24, 0x49, 0x08, 0xd0, 0x00, 0x6a, 0x10, 0x35, 0x30, 0x14,
    0x06, 0x65, 0x11, 0x33, 0x25, 0x01, 0xa3, 0x85, 0xcc, 0x24, 0x88, 0x88,
    0x36, 0x26, 0x5b, 0xc4, 0x08, 0x50, 0x04, 0x30, 0x82, 0x84, 0x80, 0x62,
    0x08, 0x25, 0x10, 0x30, 0x00, 0x21, 0x09, 0x72, 0x20, 0x84, 0x8c, 0x1c,
    0x84, 0x2c, 0xa2, 0x84, 0x8c, 0x20, 0x14, 0x45, 0x1b, 0xa3, 0x40, 0x02,
    0x36, 0x6e, 0x00, 0xc2, 0x48, 0x14, 0x39, 0x01, 0x94, 0x36, 0x6d, 0xc3,
    0x34, 0x45, 0x5c, 0xa0, 0x91, 0xc2, 0xc2, 0x91, 0x4a, 0x34, 0x06, 0xa0,
    0x46, 0x6a, 0x14, 0x40, 0x44, 0xe2, 0xa2, 0x84, 0x9c, 0xa0, 0x81, 0x01,
    0x97, 0x4d, 0x04, 0x03, 0x4d, 0x1b, 0x40, 0x30, 0x23, 0x32, 0x68, 0x23,
    0x13, 0x44, 0x18, 0x32, 0x09, 0x0a, 0xc6, 0x69, 0xc2, 0xb0, 0x24, 0x99,
    0x14, 0x52, 0x0c, 0x13, 0x8e, 0x89, 0x10, 0x30, 0xd9, 0xb6, 0x28, 0xc3,
    0x12, 0x02, 0x4a, 0x44, 0x8a, 0x92, 0x90, 0x91, 0x89, 0x20, 0x4d, 0x59,
    0x30, 0x8d, 0x1c, 0x48, 0x48, 0xca, 0x24, 0x86, 0x53, 0x18, 0x80, 0x54,
    0x82, 0x21, 0x13, 0x11, 0x29, 0x10, 0x34, 0x48, 0x10, 0x05, 0x52, 0x02,
    0xa2, 0x44, 0xc3, 0x10, 0x44, 0x93, 0x04, 0x06, 0x89, 0x42, 0x41, 0x20,
    0x26, 0x30, 0x61, 0x08, 0x2c, 0x40, 0xb0, 0x41, 0x09, 0x49, 0x80, 0x51,
    0x14, 0x8d, 0x1c, 0x09, 0x2e, 0xd3, 0x22, 0x29, 0xc4, 0xa8, 0x29, 0x4a,
    0x12, 0x2d, 0xa2, 0x04, 0x06, 0x8b, 0xb2, 0x24, 0x1a, 0xb1, 0x6d, 0xc4,
    0xc4, 0x00, 0x9c, 0x82, 0x21, 0x90, 0x04, 0x2d, 0x23, 0xc9, 0x4c, 0x08,
    0xc1, 0x6d, 0x8b, 0xc6, 0x20, 0x63, 0x08, 0x06, 0x5b, 0x88, 0x90, 0x52,
    0x10, 0x61, 0x43, 0x08, 0x0d, 0x02, 0x22, 0x72, 0x62, 0xc2, 0x09, 0x22,
    0xa6, 0x25, 0x08, 0x30, 0x52, 0x24, 0xb4, 0x2c, 0x99, 0x22, 0x26, 0x03,
    0x91, 0x4c, 0x24, 0x04, 0x8d, 0x10, 0x42, 0x52, 0x41, 0x14, 0x0a, 0x02,
    0x46, 0x0d, 0xcc, 0x30, 0x8d, 0x0a, 0x44, 0x80, 0x14, 0xc4, 0x48, 0x14,
    0xb0, 0x64, 0xd3, 0xa8, 0x10, 0xd1, 0x86, 0x6c, 0x9c, 0xc6, 0x4d, 0x0a,
    0x34, 0x6a, 0x94, 0x18, 0x02, 0x41, 0x30, 0x06, 0x53, 0x04, 0x6a, 0xc3,
    0x46, 0x2c, 0x8a, 0x36, 0x85, 0x5a, 0x22, 0x52, 0x40, 0x48, 0x32, 0xd2,
    0x92, 0x21, 0xd1, 0x28, 0x41, 0x00, 0xa0, 0x45, 0x11, 0x46, 0x24, 0x01,
    0x13, 0x45, 0x12, 0x40, 0x44, 0x94, 0x44, 0x8a, 0x18, 0x21, 0x02, 0x08,
    0x91, 0x91, 0x4b, 0xb2, 0x69, 0x41, 0x96, 0x49, 0xc2, 0x84, 0x65, 0x49,
    0x88, 0x40, 0x8b, 0x22, 0x42, 0x0c, 0x08, 0x80, 0x01, 0xa5, 0x24, 0x92,
    0x34, 0x6d, 0x10, 0x31, 0x6e, 0xe2, 0x26, 0x21, 0x12, 0x01, 0x0e, 0x60,
    0x30, 0x92, 0x90, 0x28, 0x00, 0x49, 0x92, 0x91, 0x51, 0xc8, 0x69, 0x1b,
    0xa5, 0x49, 0xc3, 0x30, 0x42, 0x11, 0xc0, 0x6d, 0xa4, 0x24, 0x66, 0x1c,
    0xa9, 0x71, 0xda, 0x22, 0x28, 0x0a, 0x12, 0x51, 0x61, 0xc2, 0x2d, 0x01,
    0xa3, 0x48, 0x23, 0xa6, 0x25, 0x22, 0x32, 0x88, 0x98, 0x82, 0x90, 0x88,
    0x24, 0x90, 0xd2, 0x16, 0x4e, 0x83, 0xa4, 0x08, 0x59, 0xc8, 0x10, 0x0b,
    0x11, 0x72, 0xd9, 0x00, 0x28, 0xa2, 0x20, 0x64, 0x90, 0xc6, 0x4c, 0x03,
    0x29, 0x89, 0xcb, 0x40, 0x6d, 0x52, 0x88, 0x6d, 0x50, 0x98, 0x6c, 0xa3,
    0xc0, 0x44, 0x08, 0xb1, 0x44, 0x9b, 0xc0, 0x29, 0x1c, 0xc7, 0x10, 0x59,
    0x26, 0x26, 0x14, 0xc8, 0x45, 0xc0, 0x36, 0x6c, 0x01, 0x00, 0x8c, 0x80,
    0x02, 0x24, 0x92, 0x24, 0x8d, 0x1a, 0x80, 0x25, 0x4e, 0xcc, 0x07, 0xd6,
    0x69, 0x1a, 0xa5, 0x12, 0x74, 0x91, 0x8a, 0x43, 0xa8, 0x21, 0xb9, 0xa2,
    0x18, 0xa4, 0xec, 0x54, 0xde, 0xe2, 0xb5, 0x51, 0x7f, 0xbe, 0x43, 0xb1,
    0x45, 0x24, 0xbb, 0xc1, 0xd5, 0x3f, 0xe0, 0xa5, 0x16, 0xec, 0x4b, 0xf5,
    0x8e, 0xbe, 0x85, 0xd0, 0xfb, 0xc3, 0xcf, 0x80, 0x20, 0xe2, 0xe5, 0x91,
    0x85, 0xab, 0xeb, 0xd3, 0x99, 0x38, 0x40, 0x6e, 0xed, 0xd0, 0x93, 0xe6,
    0x12, 0x20, 0xd1, 0x0d, 0x4b, 0x5d, 0x08, 0x27, 0x80, 0x11, 0xc3, 0x8b,
    0x20, 0x24, 0x97, 0x90, 0xb1, 0x3e, 0x0c, 0xa5, 0xe6, 0x1d, 0xc3, 0x9b,
    0xd0, 0xe6, 0x82, 0x3c, 0x14, 0xd3, 0x64, 0xaa, 0x4f, 0xdc, 0xca, 0x44,
    0x35, 0xa0, 0xd5, 0x46, 0xec, 0xa7, 0x7e, 0x25, 0xd9, 0xe9, 0x2f, 0x30,
    0x87, 0x36, 0x42, 0x4b, 0x66, 0x90, 0x70, 0xbe, 0x81, 0x0a, 0x36, 0xc1,
    0x2c, 0x7a, 0xff, 0x61, 0x7a, 0x88, 0xec, 0x98, 0x2a, 0x77, 0xfd, 0x91,
    0x36, 0xe8, 0x11, 0x3b, 0x44, 0x79, 0xf6, 0x80, 0xa7, 0x59, 0x35, 0x21,
    0x77, 0x4b, 0x71, 0xd8, 0x1a, 0xce, 0x86, 0x7d, 0x39, 0x02, 0x0d, 0x95,
    0x8f, 0xe9, 0x21, 0x3f, 0x2b, 0x95, 0x4f, 0xe1, 0x0f, 0xf1, 0x69, 0x09,
    0x35, 0x90, 0xc7, 0x94, 0xb4, 0x02, 0x74, 0xab, 0xb4, 0x97, 0x54, 0xe5,
    0x23, 0x0f, 0x34, 0x5c, 0x48, 0xc9, 0xcb, 0x1f, 0x38, 0xfd, 0xb5, 0xb3,
    0x39, 0x01, 0xc2, 0x52, 0x7b, 0x79, 0xba, 0xef, 0x2c, 0xfb, 0xf2, 0x2e,
    0x4d, 0xb8, 0xa0, 0xa6, 0xef, 0xdc, 0x3f, 0xc3, 0xb4, 0x07, 0x3f, 0x89,
    0x3d, 0xf2, 0x16, 0x4d, 0xcd, 0x28, 0x78, 0x67, 0x1a, 0xaa, 0x02, 0xc1,
    0x55, 0x1c, 0xc9, 0xd3, 0x42, 0xba, 0xa4, 0x42, 0x0a, 0x69, 0x51, 0x3c,
    0xcf, 0xf6, 0xf0, 0x3c, 0x22, 0x12, 0x21, 0x35, 0xc2, 0x4d, 0x55, 0x43,
    0xee, 0xab, 0xe6, 0xb0, 0x96, 0x71, 0x01, 0xe8, 0x5c, 0x7c, 0x7d, 0x1c,
    0x87, 0xd7, 0x70, 0xc3, 0x66, 0x3b, 0xc9, 0xf2, 0x4f, 0x84, 0x97, 0xc6,
    0x9a, 0x41, 0x8f, 0x00, 0xcf, 0xca, 0x9f, 0xca, 0x6d, 0x91, 0xe7, 0x70,
    0xa9, 0x89, 0x8a, 0xe0, 0xf8, 0xf3, 0x0d, 0x87, 0x53, 0x63, 0x27, 0x7d,
    0x56, 0x46, 0x91, 0x7c, 0x99, 0x62, 0x12, 0x33, 0x5a, 0x92, 0xc4, 0xdb,
    0x08, 0xc7, 0x0e, 0x87, 0x63, 0xe8, 0xab, 0xfb, 0xc4, 0x3a, 0x09, 0x5b,
    0xb2, 0x34, 0x56, 0x56, 0x5f, 0x67, 0x49, 0xd6, 0x68, 0x1c, 0x21, 0xb0,
    0x3f, 0x2b, 0xf4, 0x2e, 0xed, 0x71, 0x7d, 0x38, 0x99, 0x86, 0xa5, 0xf2,
    0xf1, 0x76, 0x13, 0xf3, 0xa2, 0x91, 0xa1, 0x4a, 0xb4, 0x69, 0xa4, 0x8b,
    0xd9, 0x0d, 0xca, 0xf8, 0x01, 0x81, 0xe9, 0xca, 0x75, 0x4e, 0x39, 0x45,
    0xb2, 0x3a, 0x41, 0x3f, 0x45, 0x27, 0x9b, 0xef, 0xa4, 0x07, 0x5c, 0xdf,
    0xe5, 0x2c, 0xef, 0x24, 0x72, 0x5d, 0x83, 0xe6, 0xa8, 0x64, 0x60, 0x4a,
    0x9e, 0x34, 0x1c, 0x49, 0x34, 0xa1, 0x07, 0x27, 0xc5, 0xd0, 0xb5, 0xfb,
    0xc8, 0x9a, 0x6d, 0x10, 0x7f, 0xa3, 0xea, 0x90, 0xd1, 0x94, 0x26, 0x10,
    0x39, 0x88, 0x19, 0x9d, 0xc1, 0xc8, 0x99, 0xca, 0x2d, 0xe3, 0xa2, 0xb7,
    0x6b, 0x2d, 0x33, 0x85, 0x2e, 0xdd, 0x8b, 0x30, 0x84, 0x60, 0x9c, 0xed,
    0x0e, 0x7e, 0x12, 0xe1, 0x55, 0xbf, 0x50, 0x80, 0xd5, 0x3a, 0xea, 0xbf,
    0x6f, 0x9c, 0x60, 0x03, 0xd3, 0xa0, 0xb3, 0xe2, 0xab, 0xce, 0x61, 0xa6,
    0xce, 0x39, 0x37, 0x0c, 0x9a, 0x6c, 0xd7, 0xb0, 0xbb, 0x63, 0xb7, 0xf8,
    0x7d, 0x5e, 0x73, 0xa2, 0x7c, 0xb5, 0x44, 0x76, 0xa7, 0x2a, 0x04, 0x25,
    0xdc, 0x26, 0x07, 0x18, 0x56, 0xbe, 0x0f, 0xe6, 0x7b, 0xf0, 0x20, 0xe9,
    0x13, 0xb2, 0x9b, 0xa7, 0x87, 0x84, 0x45, 0x78, 0x7c, 0xf6, 0x78, 0x2e,
    0xa2, 0xec, 0xef, 0x50, 0x9b, 0x8d, 0x07, 0xff, 0x41, 0xda, 0x15, 0xb1,
    0xc4, 0x8b, 0x57, 0xfd, 0x25, 0x72, 0x56, 0xa3, 0xd9, 0xc6, 0xa8, 0x0a,
    0x09, 0x7f, 0xfc, 0x49, 0x49, 0xd7, 0x83, 0x0e, 0x6f, 0x49, 0xf6, 0x1e,
    0x17, 0x4c, 0xa2, 0x7b, 0x7d, 0x46, 0xae, 0xfd, 0xbf, 0xe9, 0xc7, 0x6e,
    0xbb, 0xa4, 0x60, 0xa3, 0xd7, 0x6e, 0xea, 0x4f, 0x2d, 0x8c, 0x95, 0x16,
    0xb5, 0xa4, 0xbd, 0x05, 0xe8, 0x89, 0x13, 0x32, 0xcf, 0xc9, 0xa6, 0xb5,
    0xaa, 0x9b, 0xf4, 0xde, 0x57, 0x38, 0xdd, 0xea, 0xf1, 0x98, 0x46, 0x44,
    0x3b, 0xd9, 0xdf, 0x1a, 0xc4, 0x35, 0x8e, 0xe3, 0x2a, 0xee, 0xdb, 0x45,
    0x97, 0x91, 0xe5, 0x96, 0xa1, 0x38, 0x89, 0x48, 0xa0, 0x26, 0xaa, 0xff,
    0x76, 0x2a, 0x17, 0x9b, 0xf3, 0xb6, 0xc2, 0xae, 0x10, 0xac, 0xbe, 0xc5,
    0x78, 0x3e, 0xd8, 0x1e, 0xfc, 0x77, 0x9a, 0x4b, 0xce, 0xf6, 0xac, 0xb5,
    0xb1, 0x29, 0x43, 0xc4, 0x19, 0x6c, 0x77, 0x49, 0x92, 0x97, 0xc3, 0xf4,
    0xbf, 0x76, 0x18, 0x0c, 0x4c, 0x3d, 0xee, 0xf9, 0xbb, 0x15, 0xde, 0x1b,
    0x74, 0xe9, 0x19, 0x18, 0x8a, 0xb7, 0x4a, 0x73, 0x97, 0xc3, 0xa5, 0x7d,
    0x7e, 0xfe, 0xed, 0xf8, 0x15, 0xfa, 0xb1, 0x31, 0x75, 0xb5, 0x97, 0x80,
    0x72, 0x80, 0x69, 0xf9, 0x6e, 0x3d, 0xab, 0x26, 0x65, 0x03, 0x29, 0xeb,
    0xf0, 0xdd, 0x2b, 0xa0, 0x14, 0x59, 0x6c, 0x67, 0x5b, 0x15, 0x7e, 0xfa,
    0x0d, 0x79, 0xc6, 0x0e, 0xbd, 0xa3, 0x22, 0x71, 0xc5, 0x3c, 0x14, 0x14,
    0xb0, 0xfd, 0x28, 0x1c, 0xe9, 0x53, 0x04, 0x89, 0x05, 0xb4, 0x06, 0x64,
    0x82, 0x7e, 0xef, 0xbb, 0x40, 0xf0, 0x40, 0xdb, 0x55, 0x4d, 0x32, 0x13,
    0x46, 0x5d, 0x95, 0xaf, 0xe5, 0x1d, 0xf2, 0x48, 0xa5, 0xcb, 0x9f, 0x15,
    0xb2, 0x67, 0x5a, 0x89, 0x39, 0xa0, 0x6f, 0x9c, 0xf0, 0x42, 0x31, 0xa5,
    0xc8, 0xbb, 0xd3, 0x68, 0x67, 0x29, 0x82, 0xd0, 0x5d, 0x1e, 0x5e, 0xd0,
    0xc9, 0x46, 0x64, 0x43, 0x50, 0x7e, 0x26, 0xef, 0x85, 0xc5, 0xf6, 0x46,
    0xbf, 0x10, 0xea, 0xb3, 0x50, 0x5e, 0x1a, 0x09, 0x72, 0x17, 0x9c, 0x18,
    0x91, 0xfa, 0x01, 0xb0, 0x0a, 0x88, 0x8e, 0xad, 0x56, 0x3b, 0x60, 0xbd,
    0xff, 0xa0, 0x6f, 0x06, 0xf8, 0x74, 0x7f, 0x66, 0x9c, 0x39, 0xb9, 0x09,
    0x16, 0xf4, 0x34, 0x35, 0x51, 0xa5, 0xe3, 0x41, 0x0c, 0xd7, 0xea, 0x7d,
    0x81, 0x64, 0xb9, 0xc0, 0xf5, 0x38, 0xd4, 0x51, 0x22, 0x05, 0x9a, 0x9c,
    0x0c, 0x95, 0xb9, 0xc9, 0x52, 0x1e, 0x3f, 0xe1, 0x20, 0xad, 0xe8, 0x77,
    0x62, 0x06, 0x8a, 0xa0, 0xc4, 0x75, 0xdf, 0x66, 0xb1, 0xfd, 0x06, 0x33,
    0xe0, 0x25, 0x46, 0x79, 0xaf, 0x5a, 0x2a, 0x16, 0xef, 0xb5, 0x4f, 0xbb,
    0xc8, 0x36, 0x47, 0xb9, 0xb9, 0x53, 0x28, 0x3a, 0x2f, 0x11, 0x7b, 0x82,
    0x02, 0xf0, 0xbf, 0x49, 0x62, 0x58, 0xe9, 0x7b, 0xd5, 0xed, 0xf9, 0xec,
    0x0e, 0x00, 0x6e, 0x2f, 0x68, 0x25, 0x99, 0x55, 0x59, 0x36, 0x78, 0x6d,
    0x55, 0x3e, 0x37, 0xec, 0xdf, 0x64, 0xb5, 0xf7, 0xc2, 0x3f, 0xd7, 0x52,
    0x85, 0x9d, 0xa1, 0x74, 0xdc, 0x5a, 0xf1, 0xcf, 0x01, 0x7f, 0xe7, 0xad,
    0x8b, 0x9a, 0xc8, 0x98, 0xb2, 0xf8, 0xeb, 0x90, 0x01, 0x64, 0x76, 0x39,
    0xfe, 0x44, 0x35, 0x45, 0xa2, 0xdf, 0x21, 0x22, 0xfb, 0x45, 0xcd, 0x3b,
    0xa6, 0xcb, 0x77, 0x0e, 0xfe, 0x8f, 0xbd, 0xcc, 0xcd, 0xe4, 0x9d, 0xc1,
    0xec, 0x08, 0xd7, 0x79, 0x79, 0xb8, 0xcb, 0xfb, 0xac, 0xeb, 0xd9, 0xfc,
    0x14, 0x96, 0xc0, 0x13, 0xf1, 0x95, 0x7d, 0xcd, 0x17, 0xa0, 0xaf, 0x3c,
    0xf0, 0xf8, 0xb5, 0xdf, 0x25, 0x9b, 0x51, 0x0f, 0x75, 0x7d, 0xbd, 0x62,
    0xb0, 0xdc, 0x29, 0x9d, 0x29, 0x11, 0x0e, 0xeb, 0x29, 0xad, 0x57, 0xf9,
    0x7e, 0x4e, 0x33, 0x12, 0x85, 0xdb, 0x62, 0x1c, 0xd7, 0x12, 0xa9, 0xb9,
    0x4b, 0x91, 0x00, 0x83, 0xba, 0x67, 0x1c, 0x3b, 0x88, 0xf9, 0x87, 0x3c,
    0xb5, 0x71, 0xb1, 0x01, 0xb7, 0xe6, 0x01, 0xc0, 0x71, 0x9d, 0xe4, 0xbc,
    0xbe, 0xbd, 0x1f, 0x35, 0xf8, 0xae, 0x7e, 0xe2, 0xd3, 0x87, 0x57, 0x0c,
    0x85, 0x28, 0xb3, 0x77, 0x31, 0xe3, 0x60, 0xa5, 0xe2, 0x1b, 0x16, 0xa7,
    0xaa, 0x0c, 0x46, 0xd4, 0xdc, 0x3d, 0xfb, 0x31, 0xd6, 0xee, 0x9f, 0x04,
    0x59, 0x85, 0x29, 0x87, 0x3c, 0xb6, 0x8c, 0x88, 0xf5, 0x09, 0xef, 0x9c,
    0xc1, 0x75, 0x52, 0x83, 0x39, 0xfd, 0x17, 0xaf, 0x26, 0x2d, 0x38, 0x5b,
    0x79, 0x37, 0x8e, 0x28, 0x4e, 0x95, 0x84, 0xfe, 0x5b, 0x88, 0xf2, 0x13,
    0x50, 0x2e, 0x87, 0xc2, 0xa1, 0xba, 0x34, 0x31, 0xd2, 0x16, 0x5d, 0xe3,
    0xaa, 0xa4, 0xaa, 0x48, 0xc6, 0x75, 0x73, 0xc9, 0x82, 0x50, 0x1f, 0x80,
    0x98, 0x0a, 0xe0, 0xfc, 0x29, 0xb8, 0x33, 0x57, 0x7f, 0x4c, 0xf9, 0x4e,
    0x4f, 0xe2, 0xa4, 0xdd, 0xf6, 0xf4, 0x7f, 0x57, 0x0c, 0x0a, 0x70, 0x0a,
    0x3c, 0xac, 0xfe, 0xe8, 0x2c, 0x8d, 0xa4, 0x56, 0x9f, 0x0c, 0x27, 0x5a,
    0x61, 0x1a, 0xc2, 0x24, 0x6c, 0x21, 0x70, 0xe8, 0x07, 0x82, 0xf4, 0x8b,
    0x6d, 0xf0, 0xa4, 0x5d, 0x88, 0x11, 0x0d, 0x56, 0x9d, 0xfe, 0x6f, 0x60,
    0x6b, 0x9b, 0xb4, 0xa1, 0xa0, 0xc5, 0x08, 0x7f, 0xd8, 0x2f, 0xb8, 0xb4,
    0xb5, 0x2b, 0x7a, 0xd3, 0x97, 0xde, 0xd0, 0xb0, 0x40, 0x89, 0x4e, 0x1f,
    0x36, 0x46, 0x36, 0xc5, 0x8c, 0x23, 0x52, 0xa5, 0xbd, 0x4a, 0xa5, 0x27,
    0xf0, 0x7f, 0x9e, 0x76, 0x9d, 0x3d, 0xcb, 0x32, 0xe8, 0x01, 0xec, 0xe6,
    0x63, 0x02, 0xa2, 0xa7, 0x1c, 0xb2, 0x4f, 0xe3, 0x62, 0xb6, 0x38, 0x5f,
    0x51, 0x61, 0x3c, 0xb2, 0xd0, 0xd7, 0xaf, 0x2e, 0x5e, 0xd2, 0xaf, 0x2b,
    0xf7, 0xb9, 0x6f, 0xfc, 0xe8, 0x68, 0x77, 0x3c, 0x65, 0xef, 0x2c, 0xe8,
    0xb8, 0x94, 0xdd, 0x9d, 0x04, 0x90, 0x7c, 0xd8, 0x68, 0xf8, 0xe0, 0x13,
    0x2c, 0x30, 0xdb, 0xa2, 0xea, 0x98, 0xf5, 0x63, 0x43, 0x52, 0x7d, 0x4f,
    0x44, 0x92, 0x2a, 0xcc, 0x7c, 0x02, 0xa9, 0x98, 0x63, 0x1c, 0x56, 0x4a,
    0x29, 0x40, 0xb9, 0x16, 0x9f, 0x37, 0xd8, 0x56, 0x36, 0x8e, 0xeb, 0xd6,
    0x39, 0x9c, 0x7e, 0x5e, 0xef, 0xe5, 0x8a, 0x88, 0xcb, 0xa1, 0x34, 0x3d,
    0x4b, 0x9c, 0x5e, 0x5f, 0x68, 0x03, 0xb0, 0x78, 0x8f, 0xe7, 0x18, 0x55,
    0xab, 0x90, 0x42, 0xe6, 0x3f, 0xe6, 0x48, 0xe7, 0xa2, 0xbc, 0xec, 0x2e,
    0x71, 0x4c, 0x50, 0x78, 0x26, 0xe7, 0xa4, 0xb8, 0x73, 0x6b, 0x26, 0x75,
    0x43, 0x0a, 0x0f, 0x1b, 0xec, 0x74, 0xfe, 0x10, 0x16, 0xcd, 0xcb, 0xe3,
    0xbb, 0xa8, 0x6f, 0x95, 0x80, 0xab, 0x6a, 0xb4, 0x68, 0x89, 0xcf, 0x3c,
    0x8e, 0xcc, 0xae, 0x36, 0x73, 0x15, 0x3c, 0x80, 0xc1, 0x08, 0xe2, 0xb1,
    0x15, 0xe7, 0xaf, 0xb0, 0x5e, 0x0a, 0x71, 0x23, 0x36, 0x02, 0xeb, 0x1a,
    0x07, 0x69, 0x8f, 0xdc, 0xe9, 0x12, 0xb4, 0xde, 0x3c, 0x7c, 0xf4, 0x43,
    0xaf, 0xfb, 0xb2, 0xc7, 0x15, 0xfa, 0x9a, 0xfd, 0xb9, 0x68, 0xe1, 0x70,
    0xe2, 0x00, 0xfd, 0x4f, 0xf8, 0x35, 0x5d, 0xf6, 0x01, 0x0b, 0x1f, 0x93,
    0x80, 0x0d, 0x4f, 0x32, 0xcd, 0x29, 0xba, 0xe4, 0x9a, 0xfa, 0xd6, 0x98,
    0x4b, 0x63, 0x59, 0x46, 0xbb, 0x75, 0x9a, 0x0c, 0x85, 0xeb, 0x3d, 0xb1,
    0xbd, 0xc6, 0x69, 0x14, 0xe0, 0xd3, 0x8e, 0x43, 0x41, 0xc0, 0x86, 0x1f,
    0x62, 0xbc, 0x41, 0xb3, 0x43, 0xdc, 0xf2, 0x63, 0x94, 0xa4, 0x67, 0x7f,
    0xf9, 0x68, 0x6c, 0x89, 0x56, 0xdd, 0x76, 0x36, 0x23, 0x6f, 0x5e, 0x2c,
    0xf5, 0x25, 0xba, 0x84, 0x43, 0xd6, 0xd5, 0x81, 0x4b, 0x95, 0x7e, 0xff,
    0x82, 0xf9, 0xb8, 0x3f, 0x54, 0x50, 0x95, 0xb8, 0xb8, 0xfa, 0x60, 0x0f,
    0xbc, 0x8a, 0xe2, 0x4b, 0x77, 0x3b, 0x08, 0x3d, 0x0c, 0x12, 0xf6, 0x27,
    0xc5, 0xa2, 0x16, 0x08, 0xf2, 0x4d, 0xe9, 0xfd, 0x8b, 0x91, 0x17, 0x4c,
    0xb0, 0xca, 0x09, 0xb9, 0x8d, 0x6a, 0x62, 0x69, 0x9e, 0x4a, 0x4f, 0xf3,
    0x1c, 0xa8, 0x73, 0xbe, 0xe8, 0xe3, 0x10, 0x6d, 0x6e, 0x7f, 0xbb, 0xeb,
    0xa6, 0xf0, 0x90, 0x08, 0x8e, 0xb4, 0xab, 0xd0, 0xfd, 0x1f, 0xc8, 0x34,
    0x5e, 0x90, 0x3f, 0x19, 0x3a, 0x5a, 0x5a, 0xf5, 0x99, 0x19, 0xdb, 0x0e,
    0xd3, 0x3a, 0xd5, 0xb7
};
static unsigned char mldsa_44_pub[] = {
    0x89, 0x38, 0xa0, 0x20, 0xc3, 0x92, 0xb3, 0x91, 0x75, 0x2c, 0xfa, 0x27,
    0xcc, 0x37, 0x08, 0x32, 0x5d, 0xcc, 0xd9, 0x06, 0xf1, 0xda, 0xa8, 0xc9,
    0xbe, 0x57, 0x89, 0xb5, 0xda, 0x48, 0xae, 0x20, 0xe4, 0x4f, 0x38, 0x8a,
    0xb0, 0xe9, 0xc5, 0x1b, 0x9f, 0x78, 0xfd, 0x8e, 0x62, 0xa5, 0xad, 0x1c,
    0x6e, 0x5c, 0xeb, 0x50, 0xf2, 0xfb, 0x66, 0xfd, 0xa4, 0x70, 0x2c, 0x42,
    0x2f, 0x1b, 0x94, 0x9d, 0x36, 0x31, 0xcc, 0xe8, 0x25, 0x5e, 0xe9, 0x42,
    0xa3, 0x98, 0xe2, 0x80, 0x42, 0xff, 0xe9, 0xfb, 0x8d, 0x3a, 0xe5, 0x4f,
    0x01, 0x7a, 0x34, 0xd5, 0xdf, 0xbd, 0x10, 0xf7, 0x6e, 0x63, 0xbe, 0xc2,
    0xd1, 0x53, 0xba, 0x77, 0x2f, 0x5c, 0x92, 0xca, 0x50, 0xf2, 0x1f, 0x46,
    0xc6, 0x5d, 0x3b, 0x42, 0x4f, 0xfb, 0x48, 0x4d, 0xec, 0x17, 0x12, 0x06,
    0x13, 0xa3, 0x54, 0xe5, 0x73, 0xb9, 0x18, 0x09, 0x87, 0xa3, 0xe3, 0x73,
    0xcc, 0xb3, 0x38, 0x63, 0x6a, 0x0d, 0x2f, 0x10, 0x6d, 0x59, 0xdd, 0x48,
    0x2a, 0x63, 0x2e, 0x18, 0x6d, 0xca, 0xd9, 0x57, 0xcd, 0x85, 0xd2, 0xa5,
    0xcc, 0x41, 0x5e, 0xcd, 0x65, 0x9d, 0xe4, 0x5e, 0x03, 0xaf, 0x95, 0xc6,
    0x0e, 0x4f, 0x97, 0xa8, 0x5b, 0xde, 0xc9, 0x7b, 0x2c, 0xa7, 0x2d, 0xba,
    0x52, 0x22, 0x17, 0x03, 0x75, 0xfc, 0xb7, 0xa2, 0xe1, 0xa4, 0x8b, 0xb9,
    0x3f, 0xe3, 0xcc, 0x13, 0xe9, 0x2c, 0xd2, 0xd1, 0x6e, 0xc9, 0x05, 0x82,
    0x6c, 0xf9, 0x54, 0xb7, 0xc5, 0x88, 0x51, 0xd2, 0x99, 0x05, 0x82, 0x03,
    0xee, 0xbb, 0xaa, 0x6a, 0x81, 0xea, 0x3a, 0x05, 0x28, 0x29, 0x5a, 0x4e,
    0x8e, 0x0a, 0xcc, 0x26, 0x70, 0xb0, 0x23, 0x8e, 0x5a, 0xf4, 0x13, 0x42,
    0xa0, 0xdd, 0xfd, 0x4d, 0xe4, 0x71, 0xc9, 0x5a, 0x6d, 0xef, 0x45, 0x87,
    0xbb, 0xa8, 0xd7, 0x47, 0x32, 0x3d, 0x0f, 0xea, 0x94, 0x73, 0x7f, 0x89,
    0x1c, 0x1e, 0x16, 0x5f, 0xc0, 0xf3, 0x75, 0x83, 0x28, 0x92, 0x90, 0x13,
    0xf8, 0xcd, 0x6c, 0x5c, 0x80, 0xbd, 0xfe, 0x94, 0xc0, 0x44, 0x5a, 0x08,
    0xd2, 0x68, 0x1b, 0xc6, 0xf1, 0x7b, 0xfa, 0x63, 0xfd, 0x30, 0xf6, 0xd3,
    0x99, 0x99, 0x0c, 0xc3, 0xe8, 0x1f, 0x43, 0xee, 0x5f, 0xc0, 0x1d, 0x67,
    0xc8, 0x31, 0x50, 0xce, 0xfc, 0xcb, 0x8f, 0x30, 0x0b, 0xee, 0x25, 0x95,
    0x0f, 0x50, 0x5d, 0x43, 0xdd, 0x80, 0x06, 0x66, 0xfa, 0xf1, 0xb3, 0x96,
    0xaa, 0x8b, 0x23, 0xf3, 0xc2, 0x5d, 0xf9, 0x9d, 0x4d, 0xe1, 0xc5, 0x19,
    0x14, 0x17, 0x9b, 0xb4, 0x9a, 0x0b, 0x5a, 0x62, 0x12, 0xf9, 0x63, 0xc0,
    0xcc, 0xed, 0xe1, 0x4a, 0xc9, 0x09, 0x17, 0x15, 0xdc, 0x88, 0x02, 0x4b,
    0xc7, 0x2c, 0xa4, 0x46, 0xb8, 0xdb, 0xcf, 0xdc, 0x14, 0xf4, 0xe7, 0x25,
    0x2a, 0x83, 0x59, 0xd7, 0x55, 0x70, 0x8a, 0x0b, 0xd0, 0xe9, 0x3a, 0x70,
    0x5e, 0x5a, 0x50, 0x09, 0x4e, 0xd9, 0xbf, 0x43, 0x7b, 0x05, 0x03, 0x0c,
    0x46, 0xc6, 0x9c, 0x14, 0x40, 0xc7, 0xb7, 0xb7, 0x53, 0x82, 0x3f, 0x8d,
    0x88, 0xa5, 0x78, 0xc2, 0x1f, 0x22, 0x15, 0xbb, 0x5b, 0x01, 0x1f, 0x87,
    0xd5, 0x68, 0xa5, 0xac, 0x0d, 0x7e, 0xaf, 0xfd, 0xb8, 0x3d, 0xbe, 0xe6,
    0x5d, 0x88, 0x23, 0xf6, 0x08, 0xbb, 0xbb, 0x42, 0x53, 0x5a, 0x58, 0xbb,
    0xc6, 0x31, 0xe4, 0x45, 0x5d, 0xd2, 0x73, 0x20, 0xef, 0x76, 0x1f, 0x2e,
    0xf6, 0x71, 0x64, 0x5d, 0xf8, 0xd5, 0x81, 0x07, 0x68, 0xae, 0x58, 0x90,
    0xa3, 0x3b, 0x10, 0x1c, 0x42, 0x76, 0x0b, 0x98, 0x26, 0xf0, 0xba, 0xa0,
    0xa5, 0x76, 0x6c, 0x53, 0x44, 0x5e, 0xaf, 0x3b, 0x04, 0x9e, 0x4f, 0xcf,
    0xe9, 0xb6, 0x1b, 0x4f, 0x1d, 0x19, 0x25, 0x94, 0x3a, 0x3d, 0x33, 0xa4,
    0x48, 0x50, 0xdc, 0x24, 0x21, 0x1e, 0xc2, 0x6e, 0x4f, 0xda, 0x43, 0x43,
    0x6b, 0xcc, 0x07, 0xc6, 0x02, 0xf1, 0xa3, 0x93, 0x88, 0x1c, 0x60, 0x42,
    0xf5, 0x4b, 0x3a, 0xaf, 0x0a, 0xb5, 0x18, 0x84, 0xb5, 0x2e, 0x46, 0xd6,
    0x36, 0x02, 0xd2, 0x03, 0xf4, 0xfa, 0x8f, 0x8e, 0x2f, 0x42, 0x38, 0x88,
    0x85, 0x28, 0x30, 0x9c, 0xfa, 0x18, 0xd9, 0x1c, 0xb1, 0xba, 0x68, 0x70,
    0x9f, 0x4c, 0x96, 0x99, 0x94, 0x87, 0xf4, 0x16, 0x47, 0x7d, 0xdd, 0xa1,
    0x6c, 0xee, 0xef, 0xc3, 0x1c, 0x5b, 0xae, 0x90, 0x5e, 0x4b, 0xd8, 0xc4,
    0x4c, 0xfc, 0x64, 0x43, 0x3a, 0x68, 0xb1, 0x95, 0x8f, 0x9f, 0x96, 0x93,
    0x31, 0x36, 0xf9, 0xcd, 0x68, 0xc3, 0x84, 0x51, 0x40, 0x01, 0xf7, 0x01,
    0x9c, 0x9b, 0x88, 0xc2, 0xf6, 0x96, 0xaa, 0xab, 0x31, 0x9f, 0x1f, 0x66,
    0x00, 0x81, 0xf7, 0xce, 0x24, 0xa1, 0xd4, 0x2d, 0x06, 0xd7, 0x4e, 0x27,
    0xdf, 0x46, 0xc0, 0x29, 0x35, 0x5f, 0x0e, 0x55, 0x68, 0xfe, 0x1c, 0x1a,
    0x45, 0xcb, 0x52, 0xf1, 0x36, 0x24, 0xbe, 0x96, 0xa6, 0xc3, 0xbd, 0x63,
    0x99, 0x01, 0xad, 0xce, 0x4a, 0x3f, 0x16, 0xd6, 0x8c, 0x4f, 0x49, 0x16,
    0x4e, 0x07, 0xe7, 0xe4, 0x97, 0xcb, 0x06, 0xdf, 0x02, 0x58, 0x14, 0x7b,
    0x68, 0x3b, 0xf2, 0x06, 0x13, 0x2f, 0xe9, 0x76, 0xb8, 0x31, 0x01, 0x49,
    0x6c, 0xf3, 0x47, 0x3a, 0xb0, 0xda, 0xb4, 0x77, 0xcb, 0x58, 0x81, 0x60,
    0x63, 0x66, 0x71, 0x41, 0x6f, 0x2d, 0xa9, 0x16, 0x42, 0x89, 0x4f, 0xc0,
    0x9b, 0x52, 0x3a, 0xd9, 0x3f, 0x65, 0x8a, 0x03, 0xca, 0x23, 0x4d, 0xfc,
    0xdb, 0x5d, 0xea, 0xd9, 0xe0, 0x66, 0xf2, 0x3b, 0xdd, 0x69, 0x2d, 0x3f,
    0xbb, 0x14, 0xcb, 0x11, 0xda, 0x16, 0xc7, 0xb8, 0x86, 0x29, 0xd3, 0xf1,
    0x54, 0xb4, 0xa1, 0xdc, 0xab, 0x06, 0x0f, 0xc3, 0x72, 0xc3, 0x98, 0x65,
    0x8a, 0x28, 0xc0, 0xfc, 0x4b, 0xeb, 0x1c, 0x76, 0x38, 0x55, 0x1e, 0x80,
    0xa3, 0xba, 0x44, 0xf6, 0x28, 0xd9, 0x84, 0x98, 0x5d, 0x64, 0x6d, 0xbd,
    0x2d, 0x99, 0x16, 0x3e, 0xa7, 0xd1, 0x30, 0xea, 0x2d, 0xe7, 0xfd, 0x3b,
    0x39, 0x2f, 0xfc, 0x8d, 0x8d, 0x0c, 0x11, 0xae, 0x7e, 0x82, 0xff, 0x5d,
    0x29, 0xba, 0x3a, 0x92, 0x3a, 0xd2, 0x15, 0xfa, 0x1b, 0x4f, 0xb3, 0x24,
    0x09, 0xef, 0x84, 0x0b, 0x44, 0xe1, 0x90, 0xd6, 0x65, 0x2a, 0x6e, 0x48,
    0xc9, 0x11, 0x39, 0x09, 0xa2, 0x60, 0xa7, 0xb6, 0x72, 0x48, 0x15, 0x91,
    0x63, 0x32, 0x61, 0x57, 0xd5, 0x04, 0xa4, 0x3c, 0x86, 0x25, 0xa9, 0x1d,
    0xf7, 0xfa, 0x13, 0x78, 0x84, 0x9e, 0xf4, 0xfe, 0xce, 0xaf, 0x10, 0x86,
    0x9f, 0x39, 0xba, 0x8b, 0x87, 0x36, 0x43, 0x6d, 0xa3, 0x0a, 0xe7, 0xda,
    0xc5, 0x50, 0xf4, 0xd5, 0x0d, 0xc1, 0x00, 0xe8, 0x6b, 0x38, 0x7a, 0x98,
    0xb5, 0xc3, 0xc1, 0xcc, 0x78, 0x33, 0x93, 0xa5, 0x88, 0x05, 0x59, 0xdc,
    0xb6, 0xf3, 0xbc, 0x91, 0x13, 0xd7, 0x17, 0xd2, 0x98, 0x0e, 0x6b, 0x49,
    0x5d, 0x2a, 0x0c, 0xe2, 0x84, 0xdc, 0x65, 0x72, 0xa4, 0x4b, 0x95, 0x6e,
    0x11, 0x9d, 0x17, 0xb2, 0x61, 0xd7, 0xa3, 0x27, 0xa8, 0x3a, 0xa4, 0xe6,
    0x7b, 0x7c, 0x9a, 0x05, 0x76, 0xe7, 0xd7, 0x3b, 0x54, 0xf4, 0x3a, 0x1a,
    0x6b, 0x17, 0xe5, 0xa7, 0x01, 0x99, 0xa6, 0x2a, 0x60, 0x60, 0x8a, 0x85,
    0xbd, 0x50, 0xa0, 0x17, 0x45, 0x93, 0x20, 0xf0, 0x63, 0xd0, 0xe4, 0x74,
    0x7f, 0x8d, 0xd4, 0x49, 0x55, 0x2e, 0x3e, 0xab, 0x6c, 0xb2, 0x6c, 0xff,
    0xb7, 0x6e, 0xb0, 0x43, 0xca, 0x5f, 0x0b, 0x1d, 0x28, 0x57, 0x92, 0xfe,
    0x5e, 0xd9, 0x26, 0x09, 0x5f, 0x66, 0xdd, 0x3f, 0x08, 0xd2, 0xfe, 0x12,
    0x5b, 0xf7, 0x3c, 0x90, 0x11, 0x3d, 0x95, 0x2c, 0x36, 0x0d, 0x8c, 0x70,
    0x2b, 0x8b, 0x00, 0x6b, 0x21, 0x48, 0x83, 0xf9, 0x39, 0xa8, 0x75, 0x34,
    0xc4, 0x80, 0x8e, 0xc1, 0xb0, 0x6c, 0xa1, 0x90, 0xb4, 0x52, 0x11, 0xae,
    0xb1, 0xe3, 0x2f, 0xf2, 0x08, 0x46, 0x44, 0x98, 0x1c, 0xeb, 0x74, 0x33,
    0xd5, 0x7b, 0x57, 0xe0, 0x75, 0x3e, 0xa8, 0xb6, 0x29, 0x68, 0x83, 0x6c,
    0xd1, 0xe4, 0x11, 0xdf, 0x89, 0xc6, 0x20, 0xae, 0xd1, 0xec, 0x7f, 0x0d,
    0x68, 0xbb, 0xfe, 0x45, 0xda, 0x99, 0x99, 0x46, 0xe8, 0xc2, 0x48, 0xbe,
    0x73, 0xc9, 0xec, 0x40, 0xfb, 0xe4, 0x5e, 0xa9, 0x77, 0x72, 0xa0, 0x2b,
    0x54, 0xf2, 0x5a, 0x5c, 0x4e, 0x43, 0x89, 0x55, 0xa9, 0x01, 0x26, 0x84,
    0xfb, 0xeb, 0x43, 0xb3, 0xd3, 0x60, 0x1b, 0x38, 0x09, 0xcc, 0xd6, 0x4f,
    0xd3, 0xca, 0xd4, 0x1d, 0xf2, 0xa2, 0xfd, 0x75, 0x16, 0xbf, 0x62, 0x84,
    0x63, 0xa0, 0xc2, 0x64, 0x6e, 0x80, 0x57, 0x68, 0x96, 0x95, 0x8c, 0x6c,
    0xc5, 0xd0, 0xf0, 0x33, 0x6d, 0x18, 0x79, 0xf7, 0x23, 0x0e, 0x34, 0x60,
    0xdf, 0x2c, 0x69, 0x60, 0xfc, 0x28, 0xb5, 0xbc, 0xc2, 0x93, 0xac, 0xbc,
    0x14, 0xe3, 0x96, 0x07, 0x5b, 0x2f, 0x6a, 0xf2, 0x94, 0x63, 0x70, 0xd7,
    0xf6, 0x54, 0x94, 0xbb, 0x72, 0xde, 0xa8, 0x27, 0xff, 0xa7, 0x67, 0xd7,
    0x20, 0xde, 0x0f, 0x22, 0xb0, 0x74, 0x4c, 0x9c, 0xbd, 0x86, 0x58, 0xe6,
    0x78, 0x1c, 0xe4, 0x47, 0x74, 0x97, 0x8e, 0xd7, 0x66, 0x34, 0xdc, 0x4a,
    0x0f, 0x80, 0x4f, 0xd7, 0x77, 0xe4, 0x7c, 0xfa, 0xbd, 0xac, 0x35, 0xdd,
    0x35, 0xbb, 0x7f, 0x74, 0xc4, 0xc1, 0xdc, 0x5f, 0x09, 0xe8, 0x31, 0xb5,
    0x55, 0x92, 0xe5, 0x59, 0x18, 0xfe, 0x9c, 0xfe, 0xf5, 0x25, 0x71, 0x71,
    0x84, 0x0f, 0x7a, 0x35, 0xf8, 0x56, 0xb1, 0xcf, 0x9a, 0x04, 0x05, 0x5b,
    0xa4, 0x74, 0xae, 0x66, 0x13, 0x07, 0xfd, 0xf2, 0xa6, 0xc8, 0xdc, 0xb1,
    0xdf, 0x1d, 0xd6, 0xa2
 };

 /* Import ML-DSA private key using the already expanded form. */
static CK_RV import_mldsa_priv_key(CK_SESSION_HANDLE session,
                                   CK_OBJECT_HANDLE* obj)
{
    CK_RV ret;
    CK_ML_DSA_PARAMETER_SET_TYPE paramSet = CKP_ML_DSA_44;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,         &privKeyClass,  sizeof(privKeyClass)  },
        { CKA_KEY_TYPE,      &mldsaKeyType,  sizeof(mldsaKeyType)  },
        { CKA_SIGN,          &ckTrue,        sizeof(ckTrue)        },
        { CKA_PARAMETER_SET, &paramSet,      sizeof(paramSet)      },
        { CKA_VALUE,         mldsa_44_priv,  sizeof(mldsa_44_priv) },
    };
    int cnt = sizeof(tmpl)/sizeof(*tmpl);

    ret = funcList->C_CreateObject(session, tmpl, cnt, obj);
    CHECK_CKR(ret, "ML-DSA Priv Key CreateObject from expanded key");

    return ret;
}

/* Import ML-DSA private key using only the seed. The expanded private
 * key is derived internally from the seed. */
static CK_RV import_mldsa_priv_key_from_seed(CK_SESSION_HANDLE session,
                                              CK_OBJECT_HANDLE* obj)
{
    CK_RV ret;
    CK_ML_DSA_PARAMETER_SET_TYPE paramSet = CKP_ML_DSA_44;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,         &privKeyClass,  sizeof(privKeyClass)  },
        { CKA_KEY_TYPE,      &mldsaKeyType,  sizeof(mldsaKeyType)  },
        { CKA_SIGN,          &ckTrue,        sizeof(ckTrue)        },
        { CKA_PARAMETER_SET, &paramSet,      sizeof(paramSet)      },
        { CKA_SEED,          mldsa_44_seed,  sizeof(mldsa_44_seed) },
    };
    int cnt = sizeof(tmpl)/sizeof(*tmpl);

    ret = funcList->C_CreateObject(session, tmpl, cnt, obj);
    CHECK_CKR(ret, "ML-DSA Priv Key CreateObject from seed");

    return ret;
}

/* Import ML-DSA private key providing both the seed and the expanded private
 * key. The implementation must verify that both are consistent. */
static CK_RV import_mldsa_priv_key_and_seed(CK_SESSION_HANDLE session,
                                             CK_OBJECT_HANDLE* obj)
{
    CK_RV ret;
    CK_ML_DSA_PARAMETER_SET_TYPE paramSet = CKP_ML_DSA_44;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,         &privKeyClass,  sizeof(privKeyClass)  },
        { CKA_KEY_TYPE,      &mldsaKeyType,  sizeof(mldsaKeyType)  },
        { CKA_SIGN,          &ckTrue,        sizeof(ckTrue)        },
        { CKA_PARAMETER_SET, &paramSet,      sizeof(paramSet)      },
        { CKA_SEED,          mldsa_44_seed,  sizeof(mldsa_44_seed) },
        { CKA_VALUE,         mldsa_44_priv,  sizeof(mldsa_44_priv) },
    };
    int cnt = sizeof(tmpl)/sizeof(*tmpl);

    ret = funcList->C_CreateObject(session, tmpl, cnt, obj);
    CHECK_CKR(ret, "ML-DSA Priv Key CreateObject from seed and expanded key");

    return ret;
}

static CK_RV import_mldsa_pub_key(CK_SESSION_HANDLE session,
                                  CK_OBJECT_HANDLE* obj)
{
    CK_RV ret;
    CK_ML_DSA_PARAMETER_SET_TYPE paramSet = CKP_ML_DSA_44;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,         &pubKeyClass,   sizeof(pubKeyClass)  },
        { CKA_KEY_TYPE,      &mldsaKeyType,  sizeof(mldsaKeyType) },
        { CKA_VERIFY,        &ckTrue,        sizeof(ckTrue)       },
        { CKA_PARAMETER_SET, &paramSet,      sizeof(paramSet)     },
        { CKA_VALUE,         mldsa_44_pub,   sizeof(mldsa_44_pub) },
    };
    int cnt = sizeof(tmpl)/sizeof(*tmpl);

    ret = funcList->C_CreateObject(session, tmpl, cnt, obj);
    CHECK_CKR(ret, "ML-DSA Pub Key CreateObject");

    return ret;
}

static CK_RV mldsa_sign_verify(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE privKey,
                               CK_OBJECT_HANDLE pubKey, CK_MECHANISM* mech,
                               byte* data, CK_ULONG dataSz)
{
    CK_RV ret = CKR_OK;
    byte sig[8192];
    byte sigBad[8192];
    CK_ULONG sigSz = sizeof(sig);
    CK_ULONG sigBadSz;

    ret = funcList->C_SignInit(session, mech, privKey);
    CHECK_CKR(ret, "ML-DSA Sign Init");
    if (ret == CKR_OK) {
        sigSz = 0;
        ret = funcList->C_Sign(session, data, dataSz, NULL, &sigSz);
        CHECK_CKR(ret, "ML-DSA Sign out size no out");
    }
    if (ret == CKR_OK) {
        CHECK_COND(sigSz == WC_MLDSA_44_SIG_SIZE,
                   ret, "ML-DSA Sign out size");
    }
    if (ret == CKR_OK) {
        CK_ULONG smallSz = 1;
        ret = funcList->C_Sign(session, data, dataSz, sig, &smallSz);
        CHECK_CKR_FAIL(ret, CKR_BUFFER_TOO_SMALL,
                       "ML-DSA Sign out size too small");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_Sign(session, data, dataSz, sig, &sigSz);
        CHECK_CKR(ret, "ML-DSA Sign");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_VerifyInit(session, mech, pubKey);
        CHECK_CKR(ret, "ML-DSA Verify Init");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_Verify(session, data, dataSz, sig, sigSz);
        CHECK_CKR(ret, "ML-DSA Verify");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_VerifyInit(session, mech, pubKey);
        CHECK_CKR(ret, "ML-DSA Verify Init");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_Verify(session, data, dataSz - 1, sig, sigSz);
        if (mech->mechanism == CKM_HASH_ML_DSA) {
            /* Invalid hash digest size is not allowed, so operation fails */
            CHECK_CKR_FAIL(ret, CKR_DATA_LEN_RANGE, "ML-DSA Verify bad data");
        } else {
            /* Invalid data size results in invalid signature*/
            CHECK_CKR_FAIL(ret, CKR_SIGNATURE_INVALID, "ML-DSA Verify bad data");
        }
    }
    if (ret == CKR_OK) {
        XMEMCPY(sigBad, sig, sigSz);
        sigBad[0] ^= 0x01;
        sigBadSz = sigSz;
        ret = funcList->C_VerifyInit(session, mech, pubKey);
        CHECK_CKR(ret, "ML-DSA Verify Init");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_Verify(session, data, dataSz, sigBad, sigBadSz);
        CHECK_CKR_FAIL(ret, CKR_SIGNATURE_INVALID, "ML-DSA Verify bad sig");
    }

    return ret;
}

static CK_RV mldsa_test(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE privKey,
                        CK_OBJECT_HANDLE pubKey)
{
    CK_RV ret = CKR_OK;
    byte data[64];
    CK_MECHANISM mech;
    CK_SIGN_ADDITIONAL_CONTEXT signCtx;
    byte ctx[] = "mldsa-ctx";
#ifndef NO_SHA256
    byte preHash[WC_SHA256_DIGEST_SIZE];
    CK_HASH_SIGN_ADDITIONAL_CONTEXT hashCtx;

    XMEMSET(preHash, 0x3C, sizeof(preHash));
    XMEMSET(&hashCtx, 0, sizeof(hashCtx));
#endif

    XMEMSET(data, 0x5A, sizeof(data));
    XMEMSET(&signCtx, 0, sizeof(signCtx));
    signCtx.hedgeVariant = CKH_HEDGE_REQUIRED;
    signCtx.pContext = ctx;
    signCtx.ulContextLen = sizeof(ctx) - 1;

    mech.mechanism = CKM_ML_DSA;
    mech.pParameter = &signCtx;
    mech.ulParameterLen = sizeof(signCtx);
    ret = mldsa_sign_verify(session, privKey, pubKey, &mech, data,
                            sizeof(data));
    if (ret == CKR_OK) {
        signCtx.pContext = NULL;
        signCtx.ulContextLen = 0;
        ret = mldsa_sign_verify(session, privKey, pubKey, &mech, data,
                                sizeof(data));
    }

#ifndef NO_SHA256
    if (ret == CKR_OK) {
        hashCtx.hedgeVariant = CKH_HEDGE_REQUIRED;
        hashCtx.pContext = ctx;
        hashCtx.ulContextLen = sizeof(ctx) - 1;
        hashCtx.hash = CKM_SHA256;

        mech.mechanism = CKM_HASH_ML_DSA;
        mech.pParameter = &hashCtx;
        mech.ulParameterLen = sizeof(hashCtx);
        ret = mldsa_sign_verify(session, privKey, pubKey, &mech, preHash,
                                sizeof(preHash));
    }
    if (ret == CKR_OK) {
        hashCtx.pContext = NULL;
        hashCtx.ulContextLen = 0;
        ret = mldsa_sign_verify(session, privKey, pubKey, &mech, preHash,
                                sizeof(preHash));
    }
#endif

    return ret;
}

static CK_RV test_mldsa_gen_keys(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;

    ret = gen_mldsa_keys(session, CKP_ML_DSA_44, &pub, &priv, NULL, 0, NULL, 0,
                         0);
    if (ret == CKR_OK)
        ret = mldsa_test(session, priv, pub);

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

static CK_RV test_mldsa_unsupported_param_set(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_ML_DSA_PARAMETER_SET_TYPE paramSet = 0x99;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { CKM_ML_DSA_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_PARAMETER_SET, &paramSet, sizeof(paramSet) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_SIGN, &ckTrue, sizeof(ckTrue) },
    };

    ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1, privTmpl, 1,
                                      &pub, &priv);
    CHECK_CKR_FAIL(ret, CKR_PARAMETER_SET_NOT_SUPPORTED,
                   "ML-DSA keygen with an unknown parameter set");
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    return ret;
}

static CK_RV test_mldsa_gen_keys_no_param_set(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { CKM_ML_DSA_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_VERIFY, &ckTrue, sizeof(ckTrue) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_SIGN, &ckTrue, sizeof(ckTrue) },
    };

    ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1, privTmpl, 1,
                                      &pub, &priv);
    CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCOMPLETE,
                   "ML-DSA keygen without a parameter set");
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    return ret;
}

static CK_RV test_mldsa_gen_keys_pub_seed(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_ML_DSA_PARAMETER_SET_TYPE paramSet = CKP_ML_DSA_44;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { CKM_ML_DSA_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_PARAMETER_SET, &paramSet,     sizeof(paramSet)      },
        { CKA_SEED,          mldsa_44_seed, sizeof(mldsa_44_seed) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_SIGN, &ckTrue, sizeof(ckTrue) },
    };

    ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 2, privTmpl, 1,
                                      &pub, &priv);
    CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                   "ML-DSA keygen with a seed in the public template");
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    return ret;
}

static CK_RV test_mldsa_gen_keys_priv_seed(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_ML_DSA_PARAMETER_SET_TYPE paramSet = CKP_ML_DSA_44;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { CKM_ML_DSA_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_PARAMETER_SET, &paramSet, sizeof(paramSet) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_SIGN, &ckTrue,       sizeof(ckTrue)        },
        { CKA_SEED, mldsa_44_seed, sizeof(mldsa_44_seed) },
    };

    ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1, privTmpl, 2,
                                      &pub, &priv);
    CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                   "ML-DSA keygen with a seed in the private template");
    if (ret == CKR_OK) {
        CHECK_COND(pub == CK_INVALID_HANDLE && priv == CK_INVALID_HANDLE, ret,
                   "ML-DSA keygen with a private seed returns no handles");
    }
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    return ret;
}

static CK_RV test_mldsa_gen_keys_value(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_ML_DSA_PARAMETER_SET_TYPE paramSet = CKP_ML_DSA_44;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { CKM_ML_DSA_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_PARAMETER_SET, &paramSet,    sizeof(paramSet)     },
        { CKA_VALUE,         mldsa_44_pub, sizeof(mldsa_44_pub) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_SIGN,  &ckTrue,       sizeof(ckTrue)        },
        { CKA_VALUE, mldsa_44_priv, sizeof(mldsa_44_priv) },
    };

    ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 2, privTmpl, 1,
                                      &pub, &priv);
    CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                   "ML-DSA keygen with a value in the public template");
    if (ret == CKR_OK) {
        ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1, privTmpl,
                                          2, &pub, &priv);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-DSA keygen with a value in the private template");
    }
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    return ret;
}

static CK_RV test_mldsa_gen_keys_priv_param_set(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_ML_DSA_PARAMETER_SET_TYPE paramSet = CKP_ML_DSA_44;
    CK_ML_DSA_PARAMETER_SET_TYPE privParamSet = CKP_ML_DSA_65;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { CKM_ML_DSA_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_PARAMETER_SET, &paramSet, sizeof(paramSet) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_SIGN,          &ckTrue,       sizeof(ckTrue)       },
        { CKA_PARAMETER_SET, &privParamSet, sizeof(privParamSet) },
    };

    ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1, privTmpl, 2,
                                      &pub, &priv);
    CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                   "ML-DSA keygen with a different private parameter set");
    if (ret == CKR_OK) {
        privParamSet = paramSet;
        privTmpl[1].ulValueLen = sizeof(privParamSet) - 1;
        ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1, privTmpl,
                                          2, &pub, &priv);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
                       "ML-DSA keygen with a short private parameter set");
    }
    if (ret == CKR_OK) {
        privTmpl[1].ulValueLen = sizeof(privParamSet);
        ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1, privTmpl,
                                          2, &pub, &priv);
        CHECK_CKR(ret, "ML-DSA keygen with a matching private parameter set");
    }
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    return ret;
}

static CK_RV test_mldsa_gen_keys_id(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    unsigned char* privId = (unsigned char*)"mldsa-priv-id";
    int privIdLen = (int)XSTRLEN((const char*)privId);

    ret = gen_mldsa_keys(session, CKP_ML_DSA_44, &pub, NULL, privId, privIdLen,
                         NULL, 0, 0);
    if (ret == CKR_OK)
        ret = find_mldsa_priv_key(session, &priv, privId, privIdLen);
    if (ret == CKR_OK)
        ret = mldsa_test(session, priv, pub);

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

static CK_RV test_mldsa_gen_keys_token(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    unsigned char* privId = (unsigned char*)"mldsa-priv-token";
    unsigned char* pubId = (unsigned char*)"mldsa-pub-token";
    int privIdLen = (int)XSTRLEN((const char*)privId);
    int pubIdLen = (int)XSTRLEN((const char*)pubId);

    return gen_mldsa_keys(session, CKP_ML_DSA_44, NULL, NULL, privId, privIdLen,
                          pubId, pubIdLen, 1);
}

static CK_RV test_mldsa_token_keys(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    unsigned char* privId = (unsigned char*)"mldsa-priv-token";
    unsigned char* pubId = (unsigned char*)"mldsa-pub-token";
    int privIdLen = (int)XSTRLEN((const char*)privId);
    int pubIdLen = (int)XSTRLEN((const char*)pubId);

    ret = find_mldsa_priv_key(session, &priv, privId, privIdLen);
    if (ret == CKR_OK)
        ret = find_mldsa_pub_key(session, &pub, pubId, pubIdLen);
    if (ret == CKR_OK)
        ret = mldsa_test(session, priv, pub);

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

static CK_RV test_mldsa_sig_fail(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech;
    CK_HASH_SIGN_ADDITIONAL_CONTEXT hashCtx;
    byte ctx[] = "mldsa-fail";
    byte dummy = 0;

    ret = gen_mldsa_keys(session, CKP_ML_DSA_44, &pub, &priv, NULL, 0, NULL, 0,
                         0);
    if (ret != CKR_OK)
        return ret;

    mech.mechanism = CKM_ML_DSA;
    mech.pParameter = &dummy;
    mech.ulParameterLen = sizeof(dummy);
    ret = funcList->C_SignInit(session, &mech, priv);
    CHECK_CKR_FAIL(ret, CKR_MECHANISM_PARAM_INVALID,
                   "ML-DSA Sign Init bad parameter length");

    if (ret == CKR_OK) {
        XMEMSET(&hashCtx, 0, sizeof(hashCtx));
        hashCtx.hedgeVariant = CKH_HEDGE_PREFERRED;
        hashCtx.pContext = ctx;
        hashCtx.ulContextLen = sizeof(ctx) - 1;
        hashCtx.hash = 0;
        mech.mechanism = CKM_HASH_ML_DSA;
        mech.pParameter = &hashCtx;
        mech.ulParameterLen = sizeof(hashCtx);
        ret = funcList->C_SignInit(session, &mech, priv);
        CHECK_CKR_FAIL(ret, CKR_MECHANISM_PARAM_INVALID,
                       "HASH-ML-DSA Sign Init bad hash");
    }
    if (ret == CKR_OK) {
        mech.mechanism = CKM_HASH_ML_DSA;
        mech.pParameter = NULL;
        mech.ulParameterLen = 0;
        ret = funcList->C_SignInit(session, &mech, priv);
        CHECK_CKR_FAIL(ret, CKR_MECHANISM_PARAM_INVALID,
                       "HASH-ML-DSA Sign Init no parameter");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_VerifyInit(session, &mech, pub);
        CHECK_CKR_FAIL(ret, CKR_MECHANISM_PARAM_INVALID,
                       "HASH-ML-DSA Verify Init no parameter");
    }

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

#ifndef NO_SHA256
/* A pre-hash of the wrong length, or weaker than the parameter set where
 * wolfCrypt refuses that. */
static CK_RV test_mldsa_prehash_codes(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech;
    CK_HASH_SIGN_ADDITIONAL_CONTEXT hashCtx;
    byte preHash[WC_SHA256_DIGEST_SIZE];
    byte* sig = NULL;
    CK_ULONG sigSz = 0;
    int weakRefused = 0;

    XMEMSET(preHash, 0x3C, sizeof(preHash));
    XMEMSET(&hashCtx, 0, sizeof(hashCtx));
    hashCtx.hedgeVariant = CKH_HEDGE_PREFERRED;
    hashCtx.hash = CKM_SHA256;
    mech.mechanism = CKM_HASH_ML_DSA;
    mech.pParameter = &hashCtx;
    mech.ulParameterLen = sizeof(hashCtx);

    ret = gen_mldsa_keys(session, CKP_ML_DSA_65, &pub, &priv, NULL, 0, NULL, 0,
                         0);
    if (ret == CKR_OK) {
        ret = funcList->C_SignInit(session, &mech, priv);
        CHECK_CKR(ret, "HASH-ML-DSA Sign Init");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_Sign(session, preHash, sizeof(preHash), NULL,
                               &sigSz);
        CHECK_CKR(ret, "HASH-ML-DSA signature length");
    }
    if (ret == CKR_OK) {
        sig = (byte*)XMALLOC(sigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (sig == NULL)
            ret = CKR_HOST_MEMORY;
        CHECK_CKR(ret, "HASH-ML-DSA signature buffer");
    }
    if (ret == CKR_OK) {
        XMEMSET(sig, 0, sigSz);
        ret = funcList->C_Sign(session, preHash, sizeof(preHash) - 1, sig,
                               &sigSz);
        CHECK_CKR_FAIL(ret, CKR_DATA_LEN_RANGE,
                       "HASH-ML-DSA Sign short digest");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_SignInit(session, &mech, priv);
        CHECK_CKR(ret, "HASH-ML-DSA Sign Init weak pre-hash");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_Sign(session, preHash, sizeof(preHash), sig, &sigSz);
        /* wolfSSL before 5.9.6 accepts a weak pre-hash. */
        if (ret != CKR_OK || LIBWOLFSSL_VERSION_HEX >= 0x05009006) {
            weakRefused = 1;
            CHECK_CKR_FAIL(ret, CKR_MECHANISM_PARAM_INVALID,
                           "HASH-ML-DSA Sign weak pre-hash");
        }
    }
    if (ret == CKR_OK && weakRefused) {
        ret = funcList->C_VerifyInit(session, &mech, pub);
        CHECK_CKR(ret, "HASH-ML-DSA Verify Init weak pre-hash");
        if (ret == CKR_OK) {
            ret = funcList->C_Verify(session, preHash, sizeof(preHash), sig,
                                     sigSz);
            CHECK_CKR_FAIL(ret, CKR_MECHANISM_PARAM_INVALID,
                           "HASH-ML-DSA Verify weak pre-hash");
        }
    }

    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}
#endif

static CK_RV test_mldsa_create_invalid(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_ML_DSA_PARAMETER_SET_TYPE paramSet = CKP_ML_DSA_44;
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_CLASS,         &pubKeyClass,   sizeof(pubKeyClass)  },
        { CKA_KEY_TYPE,      &mldsaKeyType,  sizeof(mldsaKeyType) },
        { CKA_VERIFY,        &ckTrue,        sizeof(ckTrue)       },
        { CKA_VALUE,         mldsa_44_pub,   sizeof(mldsa_44_pub) },
        { CKA_PARAMETER_SET, &paramSet,      sizeof(paramSet)     },
        { CKA_SEED,          mldsa_44_seed,  sizeof(mldsa_44_seed) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_CLASS,         &privKeyClass,  sizeof(privKeyClass) },
        { CKA_KEY_TYPE,      &mldsaKeyType,  sizeof(mldsaKeyType) },
        { CKA_SIGN,          &ckTrue,        sizeof(ckTrue)       },
        { CKA_SEED,          mldsa_44_seed,  sizeof(mldsa_44_seed) },
        { CKA_PARAMETER_SET, &paramSet,      sizeof(paramSet)     },
    };
    CK_ATTRIBUTE privValTmpl[] = {
        { CKA_CLASS,         &privKeyClass,  sizeof(privKeyClass)  },
        { CKA_KEY_TYPE,      &mldsaKeyType,  sizeof(mldsaKeyType)  },
        { CKA_SIGN,          &ckTrue,        sizeof(ckTrue)        },
        { CKA_PARAMETER_SET, &paramSet,      sizeof(paramSet)      },
        { CKA_VALUE,         mldsa_44_priv,  sizeof(mldsa_44_priv) },
        { CKA_SEED,          mldsa_44_seed,  sizeof(mldsa_44_seed) },
    };
    int pubCnt = sizeof(pubTmpl)/sizeof(*pubTmpl);
    int privCnt = sizeof(privTmpl)/sizeof(*privTmpl);
    int privValCnt = sizeof(privValTmpl)/sizeof(*privValTmpl);

    pubTmpl[3].ulValueLen = sizeof(mldsa_44_pub) - 1;
    ret = funcList->C_CreateObject(session, pubTmpl, pubCnt - 1, &obj);
    CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
                   "ML-DSA Pub Key CreateObject short value");
    if (ret == CKR_OK) {
        pubTmpl[3].ulValueLen = sizeof(mldsa_44_pub);
        ret = funcList->C_CreateObject(session, pubTmpl, pubCnt - 2, &obj);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCOMPLETE,
                       "ML-DSA Pub Key CreateObject no parameter set");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_CreateObject(session, pubTmpl, pubCnt, &obj);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-DSA Pub Key CreateObject with seed");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_CreateObject(session, privTmpl, privCnt - 1, &obj);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCOMPLETE,
                       "ML-DSA Priv Key CreateObject no parameter set");
    }
    if (ret == CKR_OK) {
        privTmpl[3].ulValueLen = sizeof(mldsa_44_seed) - 1;
        ret = funcList->C_CreateObject(session, privTmpl, privCnt, &obj);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
                       "ML-DSA Priv Key CreateObject short seed");
        privTmpl[3].ulValueLen = sizeof(mldsa_44_seed);
    }
    if (ret == CKR_OK) {
        mldsa_44_priv[0] ^= 0x01;
        ret = funcList->C_CreateObject(session, privValTmpl, privValCnt, &obj);
        mldsa_44_priv[0] ^= 0x01;
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
                       "ML-DSA Priv Key CreateObject mismatch seed and value");
    }
    if (ret == CKR_OK) {
        privValTmpl[4].ulValueLen = sizeof(mldsa_44_priv) - 1;
        ret = funcList->C_CreateObject(session, privValTmpl, privValCnt - 1,
                                       &obj);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
                       "ML-DSA Priv Key CreateObject short value");
    }
    if (ret == CKR_OK) {
        privTmpl[3].type = CKA_LABEL;
        ret = funcList->C_CreateObject(session, privTmpl, privCnt, &obj);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCOMPLETE,
                       "ML-DSA Priv Key CreateObject no seed or value");
    }

    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);

    return ret;
}

static CK_RV test_mldsa_fixed_keys_expanded(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;

    ret = import_mldsa_priv_key(session, &priv);
    if (ret == CKR_OK)
        ret = import_mldsa_pub_key(session, &pub);
    if (ret == CKR_OK)
        ret = mldsa_test(session, priv, pub);

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

static CK_RV test_mldsa_fixed_keys_seed(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;

    ret = import_mldsa_priv_key_from_seed(session, &priv);
    if (ret == CKR_OK)
        ret = import_mldsa_pub_key(session, &pub);
    if (ret == CKR_OK)
        ret = mldsa_test(session, priv, pub);

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

static CK_RV test_mldsa_fixed_keys_both(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;

    ret = import_mldsa_priv_key_and_seed(session, &priv);
    if (ret == CKR_OK)
        ret = import_mldsa_pub_key(session, &pub);
    if (ret == CKR_OK)
        ret = mldsa_test(session, priv, pub);

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

static CK_RV test_copy_object_mldsa_key(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE copiedPub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE copiedPriv = CK_INVALID_HANDLE;
    static byte modifiedLabel[] = "mldsa-copied-key";
    CK_ATTRIBUTE copyTmpl[] = {
        { CKA_LABEL, modifiedLabel, sizeof(modifiedLabel) - 1 },
    };
    CK_ULONG copyTmplCnt = sizeof(copyTmpl) / sizeof(*copyTmpl);

    /* Generate ML-DSA key pair */
    ret = gen_mldsa_keys(session, CKP_ML_DSA_44, &pub, &priv, NULL, 0, NULL, 0,
                         0);

    /* Copy private key */
    if (ret == CKR_OK) {
        ret = funcList->C_CopyObject(session, priv, copyTmpl, copyTmplCnt,
                                     &copiedPriv);
        CHECK_CKR(ret, "Copy ML-DSA private key");
    }

    /* Copy public key */
    if (ret == CKR_OK) {
        ret = funcList->C_CopyObject(session, pub, copyTmpl, copyTmplCnt,
                                     &copiedPub);
        CHECK_CKR(ret, "Copy ML-DSA public key");
    }

    /* Verify copied keys work: sign with copied private, verify with both
     * original and copied public key */
    if (ret == CKR_OK)
        ret = mldsa_test(session, copiedPriv, pub);
    if (ret == CKR_OK)
        ret = mldsa_test(session, copiedPriv, copiedPub);

    /* Verify copied label */
    if (ret == CKR_OK) {
        byte label[64];
        CK_ATTRIBUTE getTmpl[] = {
            { CKA_LABEL, label, sizeof(label) },
        };
        ret = funcList->C_GetAttributeValue(session, copiedPriv, getTmpl, 1);
        CHECK_CKR(ret, "Get copied ML-DSA private key label");
        if (ret == CKR_OK) {
            CHECK_COND(getTmpl[0].ulValueLen == sizeof(modifiedLabel) - 1 &&
                       XMEMCMP(label, modifiedLabel,
                               sizeof(modifiedLabel) - 1) == 0,
                       ret, "Copied ML-DSA private key label matches");
        }
    }
    if (ret == CKR_OK) {
        byte label[64];
        CK_ATTRIBUTE getTmpl[] = {
            { CKA_LABEL, label, sizeof(label) },
        };
        ret = funcList->C_GetAttributeValue(session, copiedPub, getTmpl, 1);
        CHECK_CKR(ret, "Get copied ML-DSA public key label");
        if (ret == CKR_OK) {
            CHECK_COND(getTmpl[0].ulValueLen == sizeof(modifiedLabel) - 1 &&
                       XMEMCMP(label, modifiedLabel,
                               sizeof(modifiedLabel) - 1) == 0,
                       ret, "Copied ML-DSA public key label matches");
        }
    }

    if (copiedPriv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, copiedPriv);
    if (copiedPub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, copiedPub);
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

static CK_RV mldsa_priv_value_read(CK_SESSION_HANDLE session,
                                   CK_OBJECT_HANDLE priv, CK_RV expRv,
                                   const char* msg)
{
    CK_RV ret;
    static byte value[sizeof(mldsa_44_priv)];
    CK_ATTRIBUTE getTmpl[] = {
        { CKA_VALUE, value, sizeof(value) },
    };

    ret = funcList->C_GetAttributeValue(session, priv, getTmpl, 1);
    if (expRv != CKR_OK) {
        CHECK_CKR_FAIL(ret, expRv, msg);
        if (ret == CKR_OK) {
            CHECK_COND(getTmpl[0].ulValueLen == CK_UNAVAILABLE_INFORMATION,
                       ret, msg);
        }
    }
    else {
        CHECK_CKR(ret, msg);
        if (ret == CKR_OK) {
            CHECK_COND(getTmpl[0].ulValueLen == sizeof(mldsa_44_priv) &&
                       XMEMCMP(value, mldsa_44_priv,
                               sizeof(mldsa_44_priv)) == 0, ret, msg);
        }
    }

    return ret;
}

static CK_RV mldsa_priv_value_import(CK_SESSION_HANDLE session,
                                     CK_BBOOL sensitive, CK_BBOOL extractable,
                                     CK_RV expRv, const char* msg)
{
    CK_RV ret;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_ML_DSA_PARAMETER_SET_TYPE paramSet = CKP_ML_DSA_44;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,         &privKeyClass,  sizeof(privKeyClass)  },
        { CKA_KEY_TYPE,      &mldsaKeyType,  sizeof(mldsaKeyType)  },
        { CKA_SIGN,          &ckTrue,        sizeof(ckTrue)        },
        { CKA_PARAMETER_SET, &paramSet,      sizeof(paramSet)      },
        { CKA_SENSITIVE,     &sensitive,     sizeof(sensitive)     },
        { CKA_EXTRACTABLE,   &extractable,   sizeof(extractable)   },
        { CKA_VALUE,         mldsa_44_priv,  sizeof(mldsa_44_priv) },
    };

    ret = funcList->C_CreateObject(session, tmpl, sizeof(tmpl)/sizeof(*tmpl),
                                   &priv);
    CHECK_CKR(ret, "ML-DSA private key import");
    if (ret == CKR_OK)
        ret = mldsa_priv_value_read(session, priv, expRv, msg);

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);

    return ret;
}

static CK_RV test_mldsa_priv_value_sensitive(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_ML_DSA_PARAMETER_SET_TYPE paramSet = CKP_ML_DSA_44;
    CK_BBOOL ckFalse = CK_FALSE;
    CK_MECHANISM mech = { CKM_ML_DSA_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_PARAMETER_SET, &paramSet, sizeof(paramSet) },
        { CKA_VERIFY,        &ckTrue,   sizeof(ckTrue)   },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_SIGN,          &ckTrue,   sizeof(ckTrue)   },
        { CKA_SENSITIVE,     &ckTrue,   sizeof(ckTrue)   },
        { CKA_EXTRACTABLE,   &ckFalse,  sizeof(ckFalse)  },
    };

    ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl,
                                      sizeof(pubTmpl) / sizeof(*pubTmpl),
                                      privTmpl,
                                      sizeof(privTmpl) / sizeof(*privTmpl),
                                      &pub, &priv);
    CHECK_CKR(ret, "ML-DSA sensitive key generation");
    if (ret == CKR_OK) {
        ret = mldsa_priv_value_read(session, priv, CKR_ATTRIBUTE_SENSITIVE,
                                    "ML-DSA generated private value");
    }
    if (ret == CKR_OK) {
        ret = mldsa_priv_value_import(session, CK_TRUE, CK_TRUE,
                                      CKR_ATTRIBUTE_SENSITIVE,
                                      "ML-DSA sensitive private value");
    }
    if (ret == CKR_OK) {
        ret = mldsa_priv_value_import(session, CK_FALSE, CK_FALSE,
                                      CKR_ATTRIBUTE_SENSITIVE,
                                      "ML-DSA non-extractable private value");
    }
    if (ret == CKR_OK) {
        ret = mldsa_priv_value_import(session, CK_FALSE, CK_TRUE, CKR_OK,
                                      "ML-DSA exportable private value");
    }

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}
#endif /* WOLFPKCS11_MLDSA */

#ifdef WOLFPKCS11_MLKEM

static CK_KEY_TYPE mlkemKeyType = CKK_ML_KEM;
static unsigned char mlkem_512_seed[WC_ML_KEM_MAKEKEY_RAND_SZ] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f
};
static unsigned char mlkem_512_seed_alt[WC_ML_KEM_MAKEKEY_RAND_SZ] = {
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
    0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7,
    0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,
    0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
    0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf
};

static CK_RV mlkem_keypair_from_seed(CK_ML_KEM_PARAMETER_SET_TYPE paramSet,
                                     unsigned char* seed, CK_ULONG seedLen,
                                     unsigned char** privKeyData,
                                     CK_ULONG* privKeyLen,
                                     unsigned char** pubKeyData,
                                     CK_ULONG* pubKeyLen)
{
    CK_RV rv = CKR_OK;
    int ret = 0;
    int keyInited = 0;
    int level = 0;
    MlKemKey key;
    word32 privLen = 0;
    word32 pubLen = 0;
    unsigned char* privData = NULL;
    unsigned char* pubData = NULL;

    if (seed == NULL || privKeyData == NULL || privKeyLen == NULL ||
        pubKeyData == NULL || pubKeyLen == NULL) {
        return CKR_ARGUMENTS_BAD;
    }

    switch (paramSet) {
        case CKP_ML_KEM_512:
            level = WC_ML_KEM_512;
            break;
        case CKP_ML_KEM_768:
            level = WC_ML_KEM_768;
            break;
        case CKP_ML_KEM_1024:
            level = WC_ML_KEM_1024;
            break;
        default:
            return CKR_ARGUMENTS_BAD;
    }

    *privKeyData = NULL;
    *pubKeyData = NULL;
    *privKeyLen = 0;
    *pubKeyLen = 0;

    ret = wc_MlKemKey_Init(&key, level, NULL, INVALID_DEVID);
    if (ret == 0) {
        keyInited = 1;
        ret = wc_MlKemKey_MakeKeyWithRandom(&key, seed, (int)seedLen);
    }
    if (ret == 0)
        ret = wc_MlKemKey_PrivateKeySize(&key, &privLen);
    if (ret == 0)
        ret = wc_MlKemKey_PublicKeySize(&key, &pubLen);
    if (ret == 0) {
        privData = (unsigned char*)malloc(privLen);
        pubData = (unsigned char*)malloc(pubLen);
        if (privData == NULL || pubData == NULL)
            rv = CKR_HOST_MEMORY;
    }
    if (ret == 0 && rv == CKR_OK) {
        PRIVATE_KEY_UNLOCK();
        ret = wc_MlKemKey_EncodePrivateKey(&key, privData, privLen);
        PRIVATE_KEY_LOCK();
    }
    if (ret == 0 && rv == CKR_OK)
        ret = wc_MlKemKey_EncodePublicKey(&key, pubData, pubLen);

    if (ret != 0 && rv == CKR_OK)
        rv = CKR_FUNCTION_FAILED;

    if (keyInited)
        wc_MlKemKey_Free(&key);

    if (rv != CKR_OK) {
        if (privData != NULL)
            free(privData);
        if (pubData != NULL)
            free(pubData);
    }
    else {
        *privKeyData = privData;
        *pubKeyData = pubData;
        *privKeyLen = privLen;
        *pubKeyLen = pubLen;
    }

    return rv;
}

static CK_RV gen_mlkem_keys(CK_SESSION_HANDLE session,
                            CK_ML_KEM_PARAMETER_SET_TYPE paramSet,
                            CK_OBJECT_HANDLE* pubKey, CK_OBJECT_HANDLE* privKey,
                            unsigned char* privId, int privIdLen,
                            unsigned char* pubId, int pubIdLen, int onToken)
{
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech;
    CK_BBOOL token = (CK_BBOOL)onToken;
    CK_ATTRIBUTE pubKeyTmpl[] = {
        { CKA_PARAMETER_SET, &paramSet,  sizeof(paramSet) },
        { CKA_ENCAPSULATE,   &ckTrue,    sizeof(ckTrue)   },
        { CKA_TOKEN,         &token,     sizeof(token)    },
        { CKA_ID,            pubId,      pubIdLen         },
    };
    CK_ULONG pubTmplCnt = sizeof(pubKeyTmpl) / sizeof(*pubKeyTmpl);
    CK_ATTRIBUTE privKeyTmpl[] = {
        { CKA_DECAPSULATE,   &ckTrue,    sizeof(ckTrue)   },
        { CKA_TOKEN,         &token,     sizeof(token)    },
        { CKA_ID,            privId,     privIdLen        },
    };
    CK_ULONG privTmplCnt = sizeof(privKeyTmpl) / sizeof(*privKeyTmpl);

    if (pubId == NULL)
        pubTmplCnt--;
    if (privId == NULL)
        privTmplCnt--;

    mech.mechanism = CKM_ML_KEM_KEY_PAIR_GEN;
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;

    ret = funcList->C_GenerateKeyPair(session, &mech, pubKeyTmpl, pubTmplCnt,
                                      privKeyTmpl, privTmplCnt, &pub, &priv);
    CHECK_CKR(ret, "ML-KEM Key Generation");
    if (ret == CKR_OK && pubKey != NULL)
        *pubKey = pub;
    if (ret == CKR_OK && privKey != NULL)
        *privKey = priv;

    return ret;
}

static CK_RV find_mlkem_key(CK_SESSION_HANDLE session, CK_OBJECT_CLASS objClass,
                            CK_OBJECT_HANDLE* key, unsigned char* id, int idLen)
{
    CK_RV ret = CKR_OK;
    CK_ULONG count = 0;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &objClass,     sizeof(objClass)     },
        { CKA_KEY_TYPE, &mlkemKeyType, sizeof(mlkemKeyType) },
        { CKA_ID,       id,            idLen                },
    };

    ret = funcList->C_FindObjectsInit(session, tmpl, sizeof(tmpl)/sizeof(*tmpl));
    CHECK_CKR(ret, "ML-KEM Find Objects Init");
    if (ret == CKR_OK) {
        ret = funcList->C_FindObjects(session, key, 1, &count);
        CHECK_CKR(ret, "ML-KEM Find Objects");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_FindObjectsFinal(session);
        CHECK_CKR(ret, "ML-KEM Find Objects Final");
    }
    if (ret == CKR_OK) {
        CHECK_COND(count == 1, ret, "ML-KEM Find Objects count");
    }

    return ret;
}

static CK_RV find_mlkem_priv_key(CK_SESSION_HANDLE session,
                                 CK_OBJECT_HANDLE* key,
                                 unsigned char* id, int idLen)
{
    return find_mlkem_key(session, privKeyClass, key, id, idLen);
}

static CK_RV find_mlkem_pub_key(CK_SESSION_HANDLE session,
                                CK_OBJECT_HANDLE* key,
                                unsigned char* id, int idLen)
{
    return find_mlkem_key(session, pubKeyClass, key, id, idLen);
}

static CK_RV import_mlkem_priv_key(CK_SESSION_HANDLE session,
                                   CK_ML_KEM_PARAMETER_SET_TYPE paramSet,
                                   unsigned char* privKeyData,
                                   CK_ULONG privKeyLen, CK_OBJECT_HANDLE* obj)
{
    CK_RV ret;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,         &privKeyClass, sizeof(privKeyClass) },
        { CKA_KEY_TYPE,      &mlkemKeyType, sizeof(mlkemKeyType) },
        { CKA_DECAPSULATE,   &ckTrue,       sizeof(ckTrue)       },
        { CKA_PARAMETER_SET, &paramSet,     sizeof(paramSet)     },
        { CKA_VALUE,         privKeyData,   privKeyLen           },
    };
    int cnt = sizeof(tmpl)/sizeof(*tmpl);

    ret = funcList->C_CreateObject(session, tmpl, cnt, obj);
    CHECK_CKR(ret, "ML-KEM Priv Key CreateObject");

    return ret;
}

static CK_RV import_mlkem_priv_key_from_seed(CK_SESSION_HANDLE session,
                                             CK_ML_KEM_PARAMETER_SET_TYPE paramSet,
                                             unsigned char* seed,
                                             CK_ULONG seedLen,
                                             CK_OBJECT_HANDLE* obj)
{
    CK_RV ret;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,         &privKeyClass, sizeof(privKeyClass) },
        { CKA_KEY_TYPE,      &mlkemKeyType, sizeof(mlkemKeyType) },
        { CKA_DECAPSULATE,   &ckTrue,       sizeof(ckTrue)       },
        { CKA_PARAMETER_SET, &paramSet,     sizeof(paramSet)     },
        { CKA_SEED,          seed,          seedLen              },
    };
    int cnt = sizeof(tmpl)/sizeof(*tmpl);

    ret = funcList->C_CreateObject(session, tmpl, cnt, obj);
    CHECK_CKR(ret, "ML-KEM Priv Key CreateObject from seed");

    return ret;
}

static CK_RV import_mlkem_priv_key_and_seed(CK_SESSION_HANDLE session,
                                            CK_ML_KEM_PARAMETER_SET_TYPE paramSet,
                                            unsigned char* seed,
                                            CK_ULONG seedLen,
                                            unsigned char* privKeyData,
                                            CK_ULONG privKeyLen,
                                            CK_OBJECT_HANDLE* obj)
{
    CK_RV ret;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,         &privKeyClass, sizeof(privKeyClass) },
        { CKA_KEY_TYPE,      &mlkemKeyType, sizeof(mlkemKeyType) },
        { CKA_DECAPSULATE,   &ckTrue,       sizeof(ckTrue)       },
        { CKA_PARAMETER_SET, &paramSet,     sizeof(paramSet)     },
        { CKA_SEED,          seed,          seedLen              },
        { CKA_VALUE,         privKeyData,   privKeyLen           },
    };
    int cnt = sizeof(tmpl)/sizeof(*tmpl);

    ret = funcList->C_CreateObject(session, tmpl, cnt, obj);
    CHECK_CKR(ret, "ML-KEM Priv Key CreateObject from seed and key");

    return ret;
}

static CK_RV import_mlkem_pub_key(CK_SESSION_HANDLE session,
                                  CK_ML_KEM_PARAMETER_SET_TYPE paramSet,
                                  unsigned char* pubKeyData, CK_ULONG pubKeyLen,
                                  CK_OBJECT_HANDLE* obj)
{
    CK_RV ret;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,         &pubKeyClass,  sizeof(pubKeyClass)  },
        { CKA_KEY_TYPE,      &mlkemKeyType, sizeof(mlkemKeyType) },
        { CKA_ENCAPSULATE,   &ckTrue,       sizeof(ckTrue)       },
        { CKA_PARAMETER_SET, &paramSet,     sizeof(paramSet)     },
        { CKA_VALUE,         pubKeyData,    pubKeyLen            },
    };
    int cnt = sizeof(tmpl)/sizeof(*tmpl);

    ret = funcList->C_CreateObject(session, tmpl, cnt, obj);
    CHECK_CKR(ret, "ML-KEM Pub Key CreateObject");

    return ret;
}

/* Perform encapsulate/decapsulate and verify that shared secrets match. */
static CK_RV mlkem_encap_decap(CK_SESSION_HANDLE session,
                               CK_OBJECT_HANDLE pubKey,
                               CK_OBJECT_HANDLE privKey)
{
    CK_RV ret = CKR_OK;
    CK_FUNCTION_LIST_3_2* funcListExt = (CK_FUNCTION_LIST_3_2*)funcList;
    CK_MECHANISM mech;
    CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
    CK_KEY_TYPE genericKeyType = CKK_GENERIC_SECRET;
    CK_BBOOL extractable = CK_TRUE;
    CK_BBOOL sensitive = CK_FALSE;
    CK_ATTRIBUTE secretTmpl[] = {
        { CKA_CLASS,       &secretClass,    sizeof(secretClass)    },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_SENSITIVE,   &sensitive,      sizeof(sensitive)      },
        { CKA_EXTRACTABLE, &extractable,    sizeof(extractable)    },
    };
    CK_ULONG secretTmplCnt = sizeof(secretTmpl) / sizeof(*secretTmpl);
    CK_OBJECT_HANDLE encapKey = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE decapKey = CK_INVALID_HANDLE;
    CK_BYTE* ciphertext = NULL;
    CK_ULONG ctLen = 0;
    CK_BYTE ss1[64];
    CK_BYTE ss2[64];
    CK_ULONG ss1Len = sizeof(ss1);
    CK_ULONG ss2Len = sizeof(ss2);
    CK_ATTRIBUTE getValueTmpl[] = { { CKA_VALUE, NULL, 0 } };

    mech.mechanism = CKM_ML_KEM;
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;

    /* First call with ctLen=0 to discover ciphertext size. */
    ret = funcListExt->C_EncapsulateKey(session, &mech, pubKey, secretTmpl,
                                        secretTmplCnt, NULL, &ctLen, &encapKey);
    CHECK_CKR(ret, "ML-KEM Encapsulate size query");

    if (ret == CKR_OK) {
        ciphertext = (CK_BYTE*)malloc(ctLen);
        if (ciphertext == NULL)
            ret = CKR_HOST_MEMORY;
    }

    /* Encapsulate: generates ciphertext and encapsulated shared secret. */
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pubKey, secretTmpl,
                                            secretTmplCnt, ciphertext, &ctLen,
                                            &encapKey);
        CHECK_CKR(ret, "ML-KEM Encapsulate");
    }

    /* Decapsulate: recover shared secret from ciphertext. */
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, privKey, secretTmpl,
                                            secretTmplCnt, ciphertext, ctLen,
                                            &decapKey);
        CHECK_CKR(ret, "ML-KEM Decapsulate");
    }

    /* Compare shared secrets — they must be identical. */
    if (ret == CKR_OK) {
        getValueTmpl[0].pValue = ss1;
        getValueTmpl[0].ulValueLen = ss1Len;
        ret = funcList->C_GetAttributeValue(session, encapKey, getValueTmpl, 1);
        CHECK_CKR(ret, "ML-KEM Get encap shared secret");
        if (ret == CKR_OK)
            ss1Len = getValueTmpl[0].ulValueLen;
    }
    if (ret == CKR_OK) {
        getValueTmpl[0].pValue = ss2;
        getValueTmpl[0].ulValueLen = ss2Len;
        ret = funcList->C_GetAttributeValue(session, decapKey, getValueTmpl, 1);
        CHECK_CKR(ret, "ML-KEM Get decap shared secret");
        if (ret == CKR_OK)
            ss2Len = getValueTmpl[0].ulValueLen;
    }
    if (ret == CKR_OK) {
        CHECK_COND(ss1Len == ss2Len && XMEMCMP(ss1, ss2, ss1Len) == 0,
                   ret, "ML-KEM Shared secrets match");
    }

    if (ciphertext != NULL)
        free(ciphertext);
    if (encapKey != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, encapKey);
    if (decapKey != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, decapKey);

    return ret;
}

static CK_RV test_mlkem_gen_keys(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;

    ret = gen_mlkem_keys(session, CKP_ML_KEM_512, &pub, &priv, NULL, 0,
                         NULL, 0, 0);
    if (ret == CKR_OK)
        ret = mlkem_encap_decap(session, pub, priv);

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

static CK_RV test_mlkem_unsupported_param_set(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_ML_KEM_PARAMETER_SET_TYPE paramSet = 0x99;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_PARAMETER_SET, &paramSet, sizeof(paramSet) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_DECAPSULATE, &ckTrue, sizeof(ckTrue) },
    };

    ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1, privTmpl, 1,
                                      &pub, &priv);
    CHECK_CKR_FAIL(ret, CKR_PARAMETER_SET_NOT_SUPPORTED,
                   "ML-KEM keygen with an unknown parameter set");
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    return ret;
}

static CK_RV test_mlkem_gen_keys_no_param_set(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_ENCAPSULATE, &ckTrue, sizeof(ckTrue) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_DECAPSULATE, &ckTrue, sizeof(ckTrue) },
    };

    ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1, privTmpl, 1,
                                      &pub, &priv);
    CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCOMPLETE,
                   "ML-KEM keygen without a parameter set");
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    return ret;
}

static CK_RV test_mlkem_gen_keys_pub_seed(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_ML_KEM_PARAMETER_SET_TYPE paramSet = CKP_ML_KEM_512;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_PARAMETER_SET, &paramSet,      sizeof(paramSet)       },
        { CKA_SEED,          mlkem_512_seed, sizeof(mlkem_512_seed) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_DECAPSULATE, &ckTrue, sizeof(ckTrue) },
    };

    ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 2, privTmpl, 1,
                                      &pub, &priv);
    CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                   "ML-KEM keygen with a seed in the public template");
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    return ret;
}

static CK_RV test_mlkem_gen_keys_priv_seed(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_ML_KEM_PARAMETER_SET_TYPE paramSet = CKP_ML_KEM_512;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_PARAMETER_SET, &paramSet, sizeof(paramSet) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_DECAPSULATE, &ckTrue,        sizeof(ckTrue)         },
        { CKA_SEED,        mlkem_512_seed, sizeof(mlkem_512_seed) },
    };

    ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1, privTmpl, 2,
                                      &pub, &priv);
    CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                   "ML-KEM keygen with a seed in the private template");
    if (ret == CKR_OK) {
        CHECK_COND(pub == CK_INVALID_HANDLE && priv == CK_INVALID_HANDLE, ret,
                   "ML-KEM keygen with a private seed returns no handles");
    }
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    return ret;
}

static CK_RV test_mlkem_gen_keys_value(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_ML_KEM_PARAMETER_SET_TYPE paramSet = CKP_ML_KEM_512;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_PARAMETER_SET, &paramSet,      sizeof(paramSet)       },
        { CKA_VALUE,         mlkem_512_seed, sizeof(mlkem_512_seed) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_DECAPSULATE, &ckTrue,        sizeof(ckTrue)         },
        { CKA_VALUE,       mlkem_512_seed, sizeof(mlkem_512_seed) },
    };

    ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 2, privTmpl, 1,
                                      &pub, &priv);
    CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                   "ML-KEM keygen with a value in the public template");
    if (ret == CKR_OK) {
        ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1, privTmpl,
                                          2, &pub, &priv);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-KEM keygen with a value in the private template");
    }
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    return ret;
}

static CK_RV test_mlkem_gen_keys_priv_param_set(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_ML_KEM_PARAMETER_SET_TYPE paramSet = CKP_ML_KEM_512;
    CK_ML_KEM_PARAMETER_SET_TYPE privParamSet = CKP_ML_KEM_768;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_PARAMETER_SET, &paramSet, sizeof(paramSet) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_DECAPSULATE,   &ckTrue,       sizeof(ckTrue)       },
        { CKA_PARAMETER_SET, &privParamSet, sizeof(privParamSet) },
    };

    ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1, privTmpl, 2,
                                      &pub, &priv);
    CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                   "ML-KEM keygen with a different private parameter set");
    if (ret == CKR_OK) {
        privParamSet = paramSet;
        privTmpl[1].ulValueLen = sizeof(privParamSet) - 1;
        ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1, privTmpl,
                                          2, &pub, &priv);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
                       "ML-KEM keygen with a short private parameter set");
    }
    if (ret == CKR_OK) {
        privTmpl[1].pValue = NULL;
        privTmpl[1].ulValueLen = sizeof(privParamSet);
        ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1, privTmpl,
                                          2, &pub, &priv);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
                       "ML-KEM keygen with a NULL private parameter set");
    }
    if (ret == CKR_OK) {
        privTmpl[1].pValue = &privParamSet;
        ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1, privTmpl,
                                          2, &pub, &priv);
        CHECK_CKR(ret, "ML-KEM keygen with a matching private parameter set");
    }
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    return ret;
}

/* A copy of a locked ML-KEM key can not gain encapsulate or decapsulate. */
static CK_RV test_mlkem_copy_locked_key(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_ML_KEM_PARAMETER_SET_TYPE paramSet = CKP_ML_KEM_512;
    CK_MECHANISM mech = { CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0 };
    CK_OBJECT_HANDLE key[2] = { CK_INVALID_HANDLE, CK_INVALID_HANDLE };
    CK_OBJECT_HANDLE copy;
    CK_BBOOL ckFalse = CK_FALSE;
    CK_BBOOL modifiable;
    CK_ATTRIBUTE pubKeyTmpl[] = {
        { CKA_PARAMETER_SET, &paramSet,   sizeof(paramSet)   },
        { CKA_ENCAPSULATE,   &ckFalse,    sizeof(ckFalse)    },
        { CKA_MODIFIABLE,    &modifiable, sizeof(modifiable) },
    };
    CK_ATTRIBUTE privKeyTmpl[] = {
        { CKA_DECAPSULATE, &ckFalse,    sizeof(ckFalse)    },
        { CKA_MODIFIABLE,  &modifiable, sizeof(modifiable) },
    };
    CK_ATTRIBUTE useTmpl[] = {
        { CKA_ENCAPSULATE, &ckTrue, sizeof(ckTrue) },
        { CKA_DECAPSULATE, &ckTrue, sizeof(ckTrue) },
    };
    int i;
    int j;

    ret = CKR_OK;
    for (i = 0; ret == CKR_OK && i < 2; i++) {
        modifiable = (i == 0) ? CK_TRUE : CK_FALSE;
        ret = funcList->C_GenerateKeyPair(session, &mech, pubKeyTmpl,
                                sizeof(pubKeyTmpl) / sizeof(*pubKeyTmpl),
                                privKeyTmpl,
                                sizeof(privKeyTmpl) / sizeof(*privKeyTmpl),
                                &key[0], &key[1]);
        CHECK_CKR(ret, "Generate ML-KEM key with no use");
        for (j = 0; ret == CKR_OK && j < 2; j++) {
            ret = funcList->C_CopyObject(session, key[j], &useTmpl[j], 1,
                                         &copy);
            if (ret == CKR_OK)
                funcList->C_DestroyObject(session, copy);
            if (i == 0) {
                CHECK_CKR(ret, "Copy modifiable ML-KEM key gaining a use");
            }
            else {
                CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_READ_ONLY,
                               "Copy locked ML-KEM key gaining a use");
            }
        }
        for (j = 0; j < 2; j++) {
            funcList->C_DestroyObject(session, key[j]);
            key[j] = CK_INVALID_HANDLE;
        }
    }

    return ret;
}

static CK_RV test_mlkem_gen_keys_768(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;

    ret = gen_mlkem_keys(session, CKP_ML_KEM_768, &pub, &priv, NULL, 0,
                         NULL, 0, 0);
    if (ret == CKR_OK)
        ret = mlkem_encap_decap(session, pub, priv);

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

static CK_RV test_mlkem_gen_keys_1024(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;

    ret = gen_mlkem_keys(session, CKP_ML_KEM_1024, &pub, &priv, NULL, 0,
                         NULL, 0, 0);
    if (ret == CKR_OK)
        ret = mlkem_encap_decap(session, pub, priv);

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

static CK_RV test_mlkem_gen_keys_id(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    unsigned char* privId = (unsigned char*)"mlkem-priv-id";
    int privIdLen = (int)XSTRLEN((const char*)privId);

    ret = gen_mlkem_keys(session, CKP_ML_KEM_512, &pub, NULL, privId, privIdLen,
                         NULL, 0, 0);
    if (ret == CKR_OK)
        ret = find_mlkem_priv_key(session, &priv, privId, privIdLen);
    if (ret == CKR_OK)
        ret = mlkem_encap_decap(session, pub, priv);

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

static CK_RV test_mlkem_gen_keys_token(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    unsigned char* privId = (unsigned char*)"mlkem-priv-token";
    unsigned char* pubId  = (unsigned char*)"mlkem-pub-token";
    int privIdLen = (int)XSTRLEN((const char*)privId);
    int pubIdLen  = (int)XSTRLEN((const char*)pubId);

    return gen_mlkem_keys(session, CKP_ML_KEM_512, NULL, NULL, privId, privIdLen,
                          pubId, pubIdLen, 1);
}

static CK_RV test_mlkem_token_keys(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub  = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    unsigned char* privId = (unsigned char*)"mlkem-priv-token";
    unsigned char* pubId  = (unsigned char*)"mlkem-pub-token";
    int privIdLen = (int)XSTRLEN((const char*)privId);
    int pubIdLen  = (int)XSTRLEN((const char*)pubId);

    ret = find_mlkem_priv_key(session, &priv, privId, privIdLen);
    if (ret == CKR_OK)
        ret = find_mlkem_pub_key(session, &pub, pubId, pubIdLen);
    if (ret == CKR_OK)
        ret = mlkem_encap_decap(session, pub, priv);

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

/* Generate a key pair, export the raw key material, destroy, re-import, and
 * verify that encapsulate/decapsulate still works — exercises the import path. */
static CK_RV test_mlkem_fixed_keys(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub   = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv  = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE pub2  = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv2 = CK_INVALID_HANDLE;
    CK_BYTE* privKeyData = NULL;
    CK_BYTE* pubKeyData  = NULL;
    CK_ULONG privKeyLen  = 0;
    CK_ULONG pubKeyLen   = 0;
    CK_ATTRIBUTE getPriv[] = { { CKA_VALUE, NULL, 0 } };
    CK_ATTRIBUTE getPub[]  = { { CKA_VALUE, NULL, 0 } };
    CK_ML_KEM_PARAMETER_SET_TYPE paramSet = CKP_ML_KEM_512;
    CK_MECHANISM mech;
    CK_BBOOL ckFalse = CK_FALSE;
    /* This test reads CKA_VALUE from the generated private key, so it
     * explicitly requests an extractable, non-sensitive session key. */
    CK_ATTRIBUTE pubKeyTmpl[] = {
        { CKA_PARAMETER_SET, &paramSet, sizeof(paramSet) },
        { CKA_ENCAPSULATE,   &ckTrue,   sizeof(ckTrue)   },
    };
    CK_ATTRIBUTE privKeyTmpl[] = {
        { CKA_DECAPSULATE,   &ckTrue,   sizeof(ckTrue)   },
        { CKA_SENSITIVE,     &ckFalse,  sizeof(ckFalse)  },
        { CKA_EXTRACTABLE,   &ckTrue,   sizeof(ckTrue)   },
    };

    mech.mechanism = CKM_ML_KEM_KEY_PAIR_GEN;
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;

    ret = funcList->C_GenerateKeyPair(session, &mech,
                                      pubKeyTmpl,
                                      sizeof(pubKeyTmpl)/sizeof(*pubKeyTmpl),
                                      privKeyTmpl,
                                      sizeof(privKeyTmpl)/sizeof(*privKeyTmpl),
                                      &pub, &priv);
    CHECK_CKR(ret, "ML-KEM Key Generation");

    /* Query sizes. */
    if (ret == CKR_OK) {
        ret = funcList->C_GetAttributeValue(session, priv, getPriv, 1);
        CHECK_CKR(ret, "ML-KEM get priv key size");
        if (ret == CKR_OK)
            privKeyLen = getPriv[0].ulValueLen;
    }
    if (ret == CKR_OK) {
        ret = funcList->C_GetAttributeValue(session, pub, getPub, 1);
        CHECK_CKR(ret, "ML-KEM get pub key size");
        if (ret == CKR_OK)
            pubKeyLen = getPub[0].ulValueLen;
    }

    /* Allocate and fetch key data. */
    if (ret == CKR_OK) {
        privKeyData = (CK_BYTE*)malloc(privKeyLen);
        pubKeyData  = (CK_BYTE*)malloc(pubKeyLen);
        if (privKeyData == NULL || pubKeyData == NULL)
            ret = CKR_HOST_MEMORY;
    }
    if (ret == CKR_OK) {
        getPriv[0].pValue = privKeyData;
        ret = funcList->C_GetAttributeValue(session, priv, getPriv, 1);
        CHECK_CKR(ret, "ML-KEM get priv key data");
    }
    if (ret == CKR_OK) {
        getPub[0].pValue = pubKeyData;
        ret = funcList->C_GetAttributeValue(session, pub, getPub, 1);
        CHECK_CKR(ret, "ML-KEM get pub key data");
    }

    /* Destroy originals so the import is the only active copy. */
    if (priv != CK_INVALID_HANDLE) {
        funcList->C_DestroyObject(session, priv);
        priv = CK_INVALID_HANDLE;
    }
    if (pub != CK_INVALID_HANDLE) {
        funcList->C_DestroyObject(session, pub);
        pub = CK_INVALID_HANDLE;
    }

    /* Re-import and verify. */
    if (ret == CKR_OK)
        ret = import_mlkem_priv_key(session, CKP_ML_KEM_512, privKeyData,
                                    privKeyLen, &priv2);
    if (ret == CKR_OK)
        ret = import_mlkem_pub_key(session, CKP_ML_KEM_512, pubKeyData,
                                   pubKeyLen, &pub2);
    if (ret == CKR_OK)
        ret = mlkem_encap_decap(session, pub2, priv2);

    if (priv2 != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv2);
    if (pub2 != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub2);
    if (privKeyData != NULL)
        free(privKeyData);
    if (pubKeyData != NULL)
        free(pubKeyData);

    return ret;
}

static CK_RV test_mlkem_fixed_keys_seed(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_BYTE* privKeyData = NULL;
    CK_BYTE* pubKeyData = NULL;
    CK_ULONG privKeyLen = 0;
    CK_ULONG pubKeyLen = 0;
    CK_ML_KEM_PARAMETER_SET_TYPE paramSet = CKP_ML_KEM_512;

    ret = mlkem_keypair_from_seed(paramSet, mlkem_512_seed, sizeof(mlkem_512_seed),
                                  &privKeyData, &privKeyLen, &pubKeyData,
                                  &pubKeyLen);
    CHECK_CKR(ret, "ML-KEM keypair from seed");
    if (ret == CKR_OK)
        ret = import_mlkem_priv_key_from_seed(session, paramSet, mlkem_512_seed,
                                              sizeof(mlkem_512_seed), &priv);
    if (ret == CKR_OK)
        ret = import_mlkem_pub_key(session, paramSet, pubKeyData, pubKeyLen,
                                   &pub);
    if (ret == CKR_OK)
        ret = mlkem_encap_decap(session, pub, priv);

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    if (privKeyData != NULL)
        free(privKeyData);
    if (pubKeyData != NULL)
        free(pubKeyData);

    return ret;
}

static CK_RV test_mlkem_fixed_keys_seed_both(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_BYTE* privKeyData = NULL;
    CK_BYTE* pubKeyData = NULL;
    CK_ULONG privKeyLen = 0;
    CK_ULONG pubKeyLen = 0;
    CK_ML_KEM_PARAMETER_SET_TYPE paramSet = CKP_ML_KEM_512;

    ret = mlkem_keypair_from_seed(paramSet, mlkem_512_seed, sizeof(mlkem_512_seed),
                                  &privKeyData, &privKeyLen, &pubKeyData,
                                  &pubKeyLen);
    CHECK_CKR(ret, "ML-KEM keypair from seed");
    if (ret == CKR_OK) {
        ret = import_mlkem_priv_key_and_seed(session, paramSet, mlkem_512_seed,
                                             sizeof(mlkem_512_seed), privKeyData,
                                             privKeyLen, &priv);
    }
    if (ret == CKR_OK)
        ret = import_mlkem_pub_key(session, paramSet, pubKeyData, pubKeyLen,
                                   &pub);
    if (ret == CKR_OK)
        ret = mlkem_encap_decap(session, pub, priv);

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    if (privKeyData != NULL)
        free(privKeyData);
    if (pubKeyData != NULL)
        free(pubKeyData);

    return ret;
}

static CK_RV test_mlkem_seed_invalid(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_ML_KEM_PARAMETER_SET_TYPE paramSet = CKP_ML_KEM_512;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_BYTE* privKeyDataAlt = NULL;
    CK_BYTE* pubKeyDataAlt = NULL;
    CK_ULONG privKeyLenAlt = 0;
    CK_ULONG pubKeyLenAlt = 0;

    ret = mlkem_keypair_from_seed(paramSet, mlkem_512_seed_alt,
                                  sizeof(mlkem_512_seed_alt),
                                  &privKeyDataAlt, &privKeyLenAlt,
                                  &pubKeyDataAlt, &pubKeyLenAlt);
    CHECK_CKR(ret, "ML-KEM keypair from alternate seed");

    /* CKA_SEED is private-key only. */
    if (ret == CKR_OK) {
        CK_ATTRIBUTE tmpl[] = {
            { CKA_CLASS,         &pubKeyClass,  sizeof(pubKeyClass)  },
            { CKA_KEY_TYPE,      &mlkemKeyType, sizeof(mlkemKeyType) },
            { CKA_ENCAPSULATE,   &ckTrue,       sizeof(ckTrue)       },
            { CKA_PARAMETER_SET, &paramSet,     sizeof(paramSet)     },
            { CKA_VALUE,         pubKeyDataAlt, pubKeyLenAlt         },
            { CKA_SEED,          mlkem_512_seed_alt,
                                 sizeof(mlkem_512_seed_alt)          },
        };
        int cnt = sizeof(tmpl)/sizeof(*tmpl);
        ret = funcList->C_CreateObject(session, tmpl, cnt, &obj);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-KEM Pub Key CreateObject from seed must fail");
    }

    /* Invalid seed length must fail. */
    if (ret == CKR_OK) {
        CK_ATTRIBUTE tmpl[] = {
            { CKA_CLASS,         &privKeyClass, sizeof(privKeyClass) },
            { CKA_KEY_TYPE,      &mlkemKeyType, sizeof(mlkemKeyType) },
            { CKA_DECAPSULATE,   &ckTrue,       sizeof(ckTrue)       },
            { CKA_PARAMETER_SET, &paramSet,     sizeof(paramSet)     },
            { CKA_SEED,          mlkem_512_seed, sizeof(mlkem_512_seed) - 1 },
        };
        int cnt = sizeof(tmpl)/sizeof(*tmpl);
        ret = funcList->C_CreateObject(session, tmpl, cnt, &obj);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
                       "ML-KEM Priv Key CreateObject bad seed length");
    }

    /* Mismatched seed and expanded key must fail. */
    if (ret == CKR_OK) {
        CK_ATTRIBUTE tmpl[] = {
            { CKA_CLASS,         &privKeyClass, sizeof(privKeyClass)  },
            { CKA_KEY_TYPE,      &mlkemKeyType, sizeof(mlkemKeyType)  },
            { CKA_DECAPSULATE,   &ckTrue,       sizeof(ckTrue)        },
            { CKA_PARAMETER_SET, &paramSet,     sizeof(paramSet)      },
            { CKA_SEED,          mlkem_512_seed, sizeof(mlkem_512_seed) },
            { CKA_VALUE,         privKeyDataAlt, privKeyLenAlt        },
        };
        int cnt = sizeof(tmpl)/sizeof(*tmpl);
        ret = funcList->C_CreateObject(session, tmpl, cnt, &obj);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
                       "ML-KEM Priv Key CreateObject mismatch seed and key");
    }

    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    if (privKeyDataAlt != NULL)
        free(privKeyDataAlt);
    if (pubKeyDataAlt != NULL)
        free(pubKeyDataAlt);

    return ret;
}

static CK_RV test_mlkem_create_invalid(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_ML_KEM_PARAMETER_SET_TYPE paramSet = CKP_ML_KEM_512;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_BYTE* privKeyData = NULL;
    CK_BYTE* pubKeyData = NULL;
    CK_ULONG privKeyLen = 0;
    CK_ULONG pubKeyLen = 0;

    ret = mlkem_keypair_from_seed(paramSet, mlkem_512_seed,
                                  sizeof(mlkem_512_seed), &privKeyData,
                                  &privKeyLen, &pubKeyData, &pubKeyLen);
    CHECK_CKR(ret, "ML-KEM keypair from seed");
    if (ret == CKR_OK) {
        CK_ATTRIBUTE tmpl[] = {
            { CKA_CLASS,         &pubKeyClass,  sizeof(pubKeyClass)  },
            { CKA_KEY_TYPE,      &mlkemKeyType, sizeof(mlkemKeyType) },
            { CKA_ENCAPSULATE,   &ckTrue,       sizeof(ckTrue)       },
            { CKA_VALUE,         pubKeyData,    pubKeyLen - 1        },
            { CKA_PARAMETER_SET, &paramSet,     sizeof(paramSet)     },
        };
        int cnt = sizeof(tmpl)/sizeof(*tmpl);

        ret = funcList->C_CreateObject(session, tmpl, cnt, &obj);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
                       "ML-KEM Pub Key CreateObject short value");
        if (ret == CKR_OK) {
            tmpl[3].ulValueLen = pubKeyLen;
            ret = funcList->C_CreateObject(session, tmpl, cnt - 1, &obj);
            CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCOMPLETE,
                           "ML-KEM Pub Key CreateObject no parameter set");
        }
    }
    if (ret == CKR_OK) {
        CK_ATTRIBUTE tmpl[] = {
            { CKA_CLASS,         &privKeyClass, sizeof(privKeyClass) },
            { CKA_KEY_TYPE,      &mlkemKeyType, sizeof(mlkemKeyType) },
            { CKA_DECAPSULATE,   &ckTrue,       sizeof(ckTrue)       },
            { CKA_SEED,          mlkem_512_seed, sizeof(mlkem_512_seed) },
        };
        int cnt = sizeof(tmpl)/sizeof(*tmpl);

        ret = funcList->C_CreateObject(session, tmpl, cnt, &obj);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCOMPLETE,
                       "ML-KEM Priv Key CreateObject no parameter set");
    }
    if (ret == CKR_OK) {
        CK_ATTRIBUTE tmpl[] = {
            { CKA_CLASS,         &privKeyClass, sizeof(privKeyClass) },
            { CKA_KEY_TYPE,      &mlkemKeyType, sizeof(mlkemKeyType) },
            { CKA_DECAPSULATE,   &ckTrue,       sizeof(ckTrue)       },
            { CKA_VALUE,         privKeyData,   privKeyLen - 1       },
            { CKA_PARAMETER_SET, &paramSet,     sizeof(paramSet)     },
        };
        int cnt = sizeof(tmpl)/sizeof(*tmpl);

        ret = funcList->C_CreateObject(session, tmpl, cnt, &obj);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
                       "ML-KEM Priv Key CreateObject short value");
    #if LIBWOLFSSL_VERSION_HEX >= 0x05009000
        if (ret == CKR_OK) {
            /* Corrupt H(ek), which precedes the 32-byte z at the end. */
            tmpl[3].ulValueLen = privKeyLen;
            privKeyData[privKeyLen - 2 * WC_ML_KEM_SYM_SZ] ^= 0x01;
            ret = funcList->C_CreateObject(session, tmpl, cnt, &obj);
            CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
                           "ML-KEM Priv Key CreateObject bad public key hash");
        }
    #endif
        if (ret == CKR_OK) {
            tmpl[3].type = CKA_LABEL;
            ret = funcList->C_CreateObject(session, tmpl, cnt, &obj);
            CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCOMPLETE,
                           "ML-KEM Priv Key CreateObject no seed or value");
        }
    }

    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    if (privKeyData != NULL)
        free(privKeyData);
    if (pubKeyData != NULL)
        free(pubKeyData);

    return ret;
}

/* Verify that decapsulating ciphertext with the wrong private key produces a
 * different shared secret (ML-KEM uses implicit rejection, so the call
 * succeeds but yields a pseudo-random value). */
static CK_RV test_mlkem_encap_decap_fail(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_FUNCTION_LIST_3_2* funcListExt = (CK_FUNCTION_LIST_3_2*)funcList;
    CK_OBJECT_HANDLE pubA  = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE privA = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE pubB  = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE privB = CK_INVALID_HANDLE;
    CK_MECHANISM mech;
    CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
    CK_KEY_TYPE genericKeyType = CKK_GENERIC_SECRET;
    CK_BBOOL extractable = CK_TRUE;
    CK_BBOOL sensitive = CK_FALSE;
    CK_ATTRIBUTE secretTmpl[] = {
        { CKA_CLASS,       &secretClass,    sizeof(secretClass)    },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_SENSITIVE,   &sensitive,      sizeof(sensitive)      },
        { CKA_EXTRACTABLE, &extractable,    sizeof(extractable)    },
    };
    CK_ULONG secretTmplCnt = sizeof(secretTmpl) / sizeof(*secretTmpl);
    CK_OBJECT_HANDLE encapKey = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE decapKey = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE badKey = CK_INVALID_HANDLE;
    CK_BYTE* ciphertext = NULL;
    CK_ULONG ctLen = 0;
    CK_BYTE ss1[64];
    CK_BYTE ss2[64];
    CK_ULONG ss1Len = sizeof(ss1);
    CK_ULONG ss2Len = sizeof(ss2);
    CK_ATTRIBUTE getValueTmpl[] = { { CKA_VALUE, NULL, 0 } };

    /* Generate two independent key pairs. */
    ret = gen_mlkem_keys(session, CKP_ML_KEM_512, &pubA, &privA, NULL, 0,
                         NULL, 0, 0);
    if (ret == CKR_OK)
        ret = gen_mlkem_keys(session, CKP_ML_KEM_512, &pubB, &privB, NULL, 0,
                             NULL, 0, 0);

    mech.mechanism = CKM_ML_KEM;
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;

    /* Discover ciphertext size. */
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pubA, secretTmpl,
                                            secretTmplCnt, NULL, &ctLen,
                                            &encapKey);
        CHECK_CKR(ret, "ML-KEM Encapsulate size query");
    }
    /* One spare byte for the long ciphertext case. */
    if (ret == CKR_OK) {
        ciphertext = (CK_BYTE*)malloc(ctLen + 1);
        if (ciphertext == NULL)
            ret = CKR_HOST_MEMORY;
    }

    /* Encapsulate with pubA. */
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pubA, secretTmpl,
                                            secretTmplCnt, ciphertext, &ctLen,
                                            &encapKey);
        CHECK_CKR(ret, "ML-KEM Encapsulate (fail test)");
    }

    /* Decapsulate with wrong key (privB instead of privA). ML-KEM implicit
     * rejection means this succeeds but yields a different shared secret. */
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, privB, secretTmpl,
                                            secretTmplCnt, ciphertext, ctLen,
                                            &decapKey);
        CHECK_CKR(ret, "ML-KEM Decapsulate wrong key");
    }

    /* Retrieve both shared secrets. */
    if (ret == CKR_OK) {
        getValueTmpl[0].pValue = ss1;
        getValueTmpl[0].ulValueLen = ss1Len;
        ret = funcList->C_GetAttributeValue(session, encapKey, getValueTmpl, 1);
        CHECK_CKR(ret, "ML-KEM Get encap shared secret (fail test)");
        if (ret == CKR_OK)
            ss1Len = getValueTmpl[0].ulValueLen;
    }
    if (ret == CKR_OK) {
        getValueTmpl[0].pValue = ss2;
        getValueTmpl[0].ulValueLen = ss2Len;
        ret = funcList->C_GetAttributeValue(session, decapKey, getValueTmpl, 1);
        CHECK_CKR(ret, "ML-KEM Get decap shared secret (fail test)");
        if (ret == CKR_OK)
            ss2Len = getValueTmpl[0].ulValueLen;
    }
    /* Shared secrets must differ when wrong key was used. */
    if (ret == CKR_OK) {
        CHECK_COND(ss1Len == ss2Len && XMEMCMP(ss1, ss2, ss1Len) != 0,
                   ret, "ML-KEM Shared secrets must differ for wrong key");
    }
    /* A ciphertext one byte short or long is refused and creates no key. */
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, privA, secretTmpl,
                                            secretTmplCnt, ciphertext,
                                            ctLen - 1, &badKey);
        CHECK_CKR_FAIL(ret, CKR_WRAPPED_KEY_LEN_RANGE,
                       "ML-KEM Decapsulate short ciphertext");
    }
    if (ret == CKR_OK) {
        CHECK_COND(badKey == CK_INVALID_HANDLE, ret,
                   "No key for a short ciphertext");
    }
    if (ret == CKR_OK) {
        ciphertext[ctLen] = 0;
        ret = funcListExt->C_DecapsulateKey(session, &mech, privA, secretTmpl,
                                            secretTmplCnt, ciphertext,
                                            ctLen + 1, &badKey);
        CHECK_CKR_FAIL(ret, CKR_WRAPPED_KEY_LEN_RANGE,
                       "ML-KEM Decapsulate long ciphertext");
    }
    if (ret == CKR_OK) {
        CHECK_COND(badKey == CK_INVALID_HANDLE, ret,
                   "No key for a long ciphertext");
    }

    if (ciphertext != NULL)
        free(ciphertext);
    if (encapKey != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, encapKey);
    if (decapKey != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, decapKey);
    if (badKey != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, badKey);
    if (privA != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, privA);
    if (pubA != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pubA);
    if (privB != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, privB);
    if (pubB != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pubB);

    return ret;
}

static CK_RV test_mlkem_bad_mech_params(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_FUNCTION_LIST_3_2* funcListExt = (CK_FUNCTION_LIST_3_2*)funcList;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE secret = CK_INVALID_HANDLE;
    CK_MECHANISM mech;
    CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
    CK_KEY_TYPE genericKeyType = CKK_GENERIC_SECRET;
    CK_BBOOL extractable = CK_TRUE;
    CK_ATTRIBUTE secretTmpl[] = {
        { CKA_CLASS,       &secretClass,    sizeof(secretClass)    },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_EXTRACTABLE, &extractable,    sizeof(extractable)    },
    };
    CK_ULONG secretTmplCnt = sizeof(secretTmpl) / sizeof(*secretTmpl);
    CK_ULONG ctLen = 0;
    CK_BYTE dummyCt[1] = { 0 };
    CK_BYTE badParam = 0;

    ret = gen_mlkem_keys(session, CKP_ML_KEM_512, &pub, &priv, NULL, 0,
                         NULL, 0, 0);

    mech.mechanism = CKM_ML_KEM;
    mech.pParameter = &badParam;
    mech.ulParameterLen = sizeof(badParam);

    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, secretTmpl,
                                            secretTmplCnt, NULL, &ctLen,
                                            &secret);
        CHECK_CKR_FAIL(ret, CKR_MECHANISM_PARAM_INVALID,
                       "ML-KEM Encapsulate bad mechanism parameter");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, priv, secretTmpl,
                                            secretTmplCnt, dummyCt,
                                            sizeof(dummyCt), &secret);
        CHECK_CKR_FAIL(ret, CKR_MECHANISM_PARAM_INVALID,
                       "ML-KEM Decapsulate bad mechanism parameter");
    }

    mech.pParameter = NULL;
    mech.ulParameterLen = 1;

    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, secretTmpl,
                                            secretTmplCnt, NULL, &ctLen,
                                            &secret);
        CHECK_CKR_FAIL(ret, CKR_MECHANISM_PARAM_INVALID,
                       "ML-KEM Encapsulate bad mechanism parameter length");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, priv, secretTmpl,
                                            secretTmplCnt, dummyCt,
                                            sizeof(dummyCt), &secret);
        CHECK_CKR_FAIL(ret, CKR_MECHANISM_PARAM_INVALID,
                       "ML-KEM Decapsulate bad mechanism parameter length");
    }

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    if (secret != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, secret);

    return ret;
}

/* The shared secret object must be a secret key of a secret key type. */
static CK_RV test_mlkem_secret_template_type(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_FUNCTION_LIST_3_2* funcListExt = (CK_FUNCTION_LIST_3_2*)funcList;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE secret = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { CKM_ML_KEM, NULL, 0 };
    CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
    CK_OBJECT_CLASS dataClass = CKO_DATA;
    CK_KEY_TYPE genericKeyType = CKK_GENERIC_SECRET;
    CK_ATTRIBUTE goodTmpl[] = {
        { CKA_CLASS,    &secretClass,    sizeof(secretClass)    },
        { CKA_KEY_TYPE, &genericKeyType, sizeof(genericKeyType) },
    };
    CK_ATTRIBUTE wrongTypeTmpl[] = {
        { CKA_CLASS,    &secretClass,  sizeof(secretClass)  },
        { CKA_KEY_TYPE, &mlkemKeyType, sizeof(mlkemKeyType) },
    };
    CK_ATTRIBUTE noClassTmpl[] = {
        { CKA_KEY_TYPE, &mlkemKeyType, sizeof(mlkemKeyType) },
    };
    CK_ATTRIBUTE dataTmpl[] = {
        { CKA_CLASS, &dataClass, sizeof(dataClass) },
    };
    CK_BYTE* ciphertext = NULL;
    CK_ULONG ctLen = 0;

    ret = gen_mlkem_keys(session, CKP_ML_KEM_512, &pub, &priv, NULL, 0,
                         NULL, 0, 0);
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, dataTmpl,
                                            1, NULL, &ctLen, &secret);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-KEM Encapsulate size query to a data object");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, goodTmpl,
                                            2, NULL, &ctLen, &secret);
        CHECK_CKR(ret, "ML-KEM Encapsulate size query");
    }
    if (ret == CKR_OK) {
        ciphertext = (CK_BYTE*)malloc(ctLen);
        if (ciphertext == NULL)
            ret = CKR_HOST_MEMORY;
    }
    if (ret == CKR_OK) {
        XMEMSET(ciphertext, 0xa5, ctLen);
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, wrongTypeTmpl,
                                            2, ciphertext, &ctLen, &secret);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-KEM Encapsulate to a non-secret key type");
    }
    if (ret == CKR_OK) {
        CHECK_COND(ciphertext[0] == 0xa5 && ciphertext[ctLen - 1] == 0xa5,
                   ret, "No ciphertext for a refused template");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, noClassTmpl,
                                            1, ciphertext, &ctLen, &secret);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-KEM Encapsulate to a non-secret type, no class");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, dataTmpl,
                                            1, ciphertext, &ctLen, &secret);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-KEM Encapsulate to a data object");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, goodTmpl,
                                            2, ciphertext, &ctLen, &secret);
        CHECK_CKR(ret, "ML-KEM Encapsulate to a generic secret");
    }
    if (secret != CK_INVALID_HANDLE) {
        funcList->C_DestroyObject(session, secret);
        secret = CK_INVALID_HANDLE;
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, priv, wrongTypeTmpl,
                                            2, ciphertext, ctLen, &secret);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-KEM Decapsulate to a non-secret key type");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, priv, dataTmpl,
                                            1, ciphertext, ctLen, &secret);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-KEM Decapsulate to a data object");
    }

    if (ciphertext != NULL)
        free(ciphertext);
    if (secret != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, secret);
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

/* The shared secret is computed, so a template may not supply CKA_VALUE, even
 * one equal to the real secret. */
static CK_RV test_mlkem_secret_template_value(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_FUNCTION_LIST_3_2* funcListExt = (CK_FUNCTION_LIST_3_2*)funcList;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE secret = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { CKM_ML_KEM, NULL, 0 };
    CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
    CK_KEY_TYPE genericKeyType = CKK_GENERIC_SECRET;
    CK_BBOOL ckFalse = CK_FALSE;
    CK_BYTE value[32];
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,       &secretClass,    sizeof(secretClass)    },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_SENSITIVE,   &ckFalse,        sizeof(ckFalse)        },
        { CKA_EXTRACTABLE, &ckTrue,         sizeof(ckTrue)         },
        { CKA_VALUE,       value,           sizeof(value)          },
    };
    CK_ULONG tmplCnt = sizeof(tmpl) / sizeof(*tmpl);
    CK_ATTRIBUTE getValue = { CKA_VALUE, value, sizeof(value) };
    CK_BYTE* ciphertext = NULL;
    CK_ULONG ctLen = 0;

    XMEMSET(value, 0x5a, sizeof(value));
    ret = gen_mlkem_keys(session, CKP_ML_KEM_512, &pub, &priv, NULL, 0,
                         NULL, 0, 0);
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, tmpl,
                                            tmplCnt, NULL, &ctLen, &secret);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-KEM Encapsulate size query with a value");
    }
    /* A count too large to walk is refused before the template is read. */
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, tmpl,
                                            (CK_ULONG)INT_MAX + 1, NULL,
                                            &ctLen, &secret);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD,
                       "ML-KEM Encapsulate oversized attribute count");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, tmpl,
                                            tmplCnt - 1, NULL, &ctLen,
                                            &secret);
        CHECK_CKR(ret, "ML-KEM Encapsulate size query");
    }
    if (ret == CKR_OK) {
        ciphertext = (CK_BYTE*)malloc(ctLen);
        if (ciphertext == NULL)
            ret = CKR_HOST_MEMORY;
    }
    if (ret == CKR_OK) {
        XMEMSET(ciphertext, 0xa5, ctLen);
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, tmpl,
                                            tmplCnt, ciphertext, &ctLen,
                                            &secret);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-KEM Encapsulate with a value");
    }
    if (ret == CKR_OK) {
        CHECK_COND(secret == CK_INVALID_HANDLE && ciphertext[0] == 0xa5 &&
                   ciphertext[ctLen - 1] == 0xa5, ret,
                   "No key or ciphertext for a template with a value");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, tmpl,
                                            tmplCnt - 1, ciphertext, &ctLen,
                                            &secret);
        CHECK_CKR(ret, "ML-KEM Encapsulate");
    }
    /* Put the real shared secret in the template. */
    if (ret == CKR_OK) {
        ret = funcList->C_GetAttributeValue(session, secret, &getValue, 1);
        CHECK_CKR(ret, "ML-KEM read shared secret");
    }
    if (ret == CKR_OK) {
        CHECK_COND(getValue.ulValueLen == sizeof(value), ret,
                   "ML-KEM shared secret length");
    }
    if (secret != CK_INVALID_HANDLE) {
        funcList->C_DestroyObject(session, secret);
        secret = CK_INVALID_HANDLE;
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, priv, tmpl,
                                            tmplCnt, ciphertext, ctLen,
                                            &secret);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-KEM Decapsulate with the matching value");
    }
    if (ret == CKR_OK) {
        value[0] ^= 1;
        ret = funcListExt->C_DecapsulateKey(session, &mech, priv, tmpl,
                                            tmplCnt, ciphertext, ctLen,
                                            &secret);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-KEM Decapsulate with a different value");
    }
    if (ret == CKR_OK) {
        CHECK_COND(secret == CK_INVALID_HANDLE, ret,
                   "No key for a decapsulate template with a value");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, priv, tmpl,
                                            (CK_ULONG)INT_MAX + 1,
                                            ciphertext, ctLen, &secret);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD,
                       "ML-KEM Decapsulate oversized attribute count");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, priv, tmpl,
                                            tmplCnt - 1, ciphertext, ctLen,
                                            &secret);
        CHECK_CKR(ret, "ML-KEM Decapsulate");
    }

    if (ciphertext != NULL)
        free(ciphertext);
    if (secret != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, secret);
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

/* Returns 1 when every byte of buf still holds the 0xa5 fill. */
static int mlkem_buf_untouched(const CK_BYTE* buf, CK_ULONG len)
{
    CK_ULONG i;

    for (i = 0; i < len; i++) {
        if (buf[i] != 0xa5)
            return 0;
    }
    return 1;
}

static CK_RV test_mlkem_secret_value_len(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_FUNCTION_LIST_3_2* funcListExt = (CK_FUNCTION_LIST_3_2*)funcList;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE secret = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE decapKey = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE badKey = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { CKM_ML_KEM, NULL, 0 };
    CK_MECHANISM badMech = { CKM_SHA256, NULL, 0 };
    CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
    CK_KEY_TYPE genericKeyType = CKK_GENERIC_SECRET;
    CK_ULONG valueLen = 16;
    CK_ULONG longLen[2] = { 32, 0 };
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,     &secretClass,    sizeof(secretClass)    },
        { CKA_KEY_TYPE,  &genericKeyType, sizeof(genericKeyType) },
        { CKA_VALUE_LEN, &valueLen,       sizeof(valueLen)       },
    };
    CK_ULONG tmplCnt = sizeof(tmpl) / sizeof(*tmpl);
    CK_ULONG readLen = 0;
    CK_ATTRIBUTE getLen = { CKA_VALUE_LEN, &readLen, sizeof(readLen) };
    CK_BYTE* ciphertext = NULL;
    CK_ULONG ctLen = 0;
    CK_ULONG bufLen = 0;

    ret = gen_mlkem_keys(session, CKP_ML_KEM_768, &pub, &priv, NULL, 0,
                         NULL, 0, 0);
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, tmpl,
                                            tmplCnt, NULL, &ctLen, &secret);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-KEM Encapsulate size query with CKA_VALUE_LEN 16");
    }
    if (ret == CKR_OK) {
        valueLen = 48;
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, tmpl,
                                            tmplCnt, NULL, &ctLen, &secret);
        valueLen = 32;
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-KEM Encapsulate size query with CKA_VALUE_LEN 48");
    }
    if (ret == CKR_OK) {
        tmpl[2].pValue = NULL;
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, tmpl,
                                            tmplCnt, NULL, &ctLen, &secret);
        tmpl[2].pValue = &valueLen;
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
                       "ML-KEM Encapsulate size query with NULL CKA_VALUE_LEN");
    }
    if (ret == CKR_OK) {
        tmpl[2].pValue = longLen;
        tmpl[2].ulValueLen = sizeof(longLen);
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, tmpl,
                                            tmplCnt, NULL, &ctLen, &secret);
        tmpl[2].pValue = &valueLen;
        tmpl[2].ulValueLen = sizeof(valueLen);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
                       "ML-KEM Encapsulate size query with long CKA_VALUE_LEN");
    }
    if (ret == CKR_OK) {
        CHECK_COND(ctLen == 0, ret,
                   "Refused size queries leave the ciphertext length alone");
    }
    if (ret == CKR_OK) {
        valueLen = 32;
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, tmpl,
                                            tmplCnt, NULL, &ctLen, &secret);
        CHECK_CKR(ret, "ML-KEM Encapsulate size query with CKA_VALUE_LEN 32");
    }
    if (ret == CKR_OK) {
        bufLen = ctLen;
        ciphertext = (CK_BYTE*)malloc(bufLen);
        if (ciphertext == NULL)
            ret = CKR_HOST_MEMORY;
    }
    if (ret == CKR_OK) {
        XMEMSET(ciphertext, 0xa5, bufLen);
        valueLen = 16;
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, tmpl,
                                            tmplCnt, ciphertext, &ctLen,
                                            &secret);
        valueLen = 32;
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-KEM Encapsulate with CKA_VALUE_LEN 16");
    }
    if (ret == CKR_OK) {
        CHECK_COND(secret == CK_INVALID_HANDLE &&
                   mlkem_buf_untouched(ciphertext, bufLen), ret,
                   "No key or ciphertext for CKA_VALUE_LEN 16");
    }
    if (ret == CKR_OK) {
        ctLen = bufLen;
        tmpl[2].ulValueLen = sizeof(CK_ULONG) - 1;
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, tmpl,
                                            tmplCnt, ciphertext, &ctLen,
                                            &secret);
        tmpl[2].ulValueLen = sizeof(CK_ULONG);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
                       "ML-KEM Encapsulate with a short CKA_VALUE_LEN");
    }
    if (ret == CKR_OK) {
        CHECK_COND(secret == CK_INVALID_HANDLE &&
                   mlkem_buf_untouched(ciphertext, bufLen), ret,
                   "No key or ciphertext for a short CKA_VALUE_LEN");
    }
    if (ret == CKR_OK) {
        ctLen = bufLen;
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, tmpl,
                                            tmplCnt, ciphertext, &ctLen,
                                            &secret);
        CHECK_CKR(ret, "ML-KEM Encapsulate with CKA_VALUE_LEN 32");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_GetAttributeValue(session, secret, &getLen, 1);
        CHECK_CKR(ret, "ML-KEM read CKA_VALUE_LEN");
    }
    if (ret == CKR_OK)
        CHECK_COND(readLen == 32, ret, "ML-KEM secret is 32 bytes");
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, priv, tmpl,
                                            tmplCnt, ciphertext, ctLen,
                                            &decapKey);
        CHECK_CKR(ret, "ML-KEM Decapsulate with CKA_VALUE_LEN 32");
    }
    if (ret == CKR_OK) {
        readLen = 0;
        ret = funcList->C_GetAttributeValue(session, decapKey, &getLen, 1);
        CHECK_CKR(ret, "ML-KEM read decapsulated CKA_VALUE_LEN");
    }
    if (ret == CKR_OK)
        CHECK_COND(readLen == 32, ret, "ML-KEM decap secret is 32 bytes");
    if (ret == CKR_OK) {
        valueLen = 16;
        ret = funcListExt->C_DecapsulateKey(session, &mech, priv, tmpl,
                                            tmplCnt, ciphertext, ctLen,
                                            &badKey);
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
                       "ML-KEM Decapsulate with CKA_VALUE_LEN 16");
    }
    if (ret == CKR_OK) {
        CHECK_COND(badKey == CK_INVALID_HANDLE, ret,
                   "No key for CKA_VALUE_LEN 16");
    }
    if (ret == CKR_OK) {
        ctLen = bufLen;
        ret = funcListExt->C_EncapsulateKey(session, &badMech, pub, tmpl,
                                            tmplCnt, ciphertext, &ctLen,
                                            &badKey);
        CHECK_CKR_FAIL(ret, CKR_MECHANISM_INVALID,
                       "Encapsulate, wrong mechanism, CKA_VALUE_LEN 16");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &badMech, priv, tmpl,
                                            tmplCnt, ciphertext, bufLen,
                                            &badKey);
        CHECK_CKR_FAIL(ret, CKR_MECHANISM_INVALID,
                       "Decapsulate, wrong mechanism, CKA_VALUE_LEN 16");
    }

    if (ciphertext != NULL)
        free(ciphertext);
    if (badKey != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, badKey);
    if (decapKey != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, decapKey);
    if (secret != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, secret);
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

static CK_RV test_mlkem_key_validation(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_FUNCTION_LIST_3_2* funcListExt = (CK_FUNCTION_LIST_3_2*)funcList;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE secret = CK_INVALID_HANDLE;
    CK_MECHANISM mech;
    CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
    CK_KEY_TYPE genericKeyType = CKK_GENERIC_SECRET;
    CK_BBOOL extractable = CK_TRUE;
    CK_ATTRIBUTE secretTmpl[] = {
        { CKA_CLASS,       &secretClass,    sizeof(secretClass)    },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_EXTRACTABLE, &extractable,    sizeof(extractable)    },
    };
    CK_ULONG secretTmplCnt = sizeof(secretTmpl) / sizeof(*secretTmpl);
    CK_ULONG ctLen = 0;
    CK_BYTE dummyCt[1] = { 0 };
#ifdef HAVE_ECC
    CK_OBJECT_HANDLE ecPub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE ecPriv = CK_INVALID_HANDLE;
    CK_MECHANISM ecGen = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE ecPubTmpl[] = {
        { CKA_EC_PARAMS, ecc_p256_params, sizeof(ecc_p256_params) },
    };
    CK_ATTRIBUTE ecPrivTmpl[] = {
        { CKA_SIGN, &ckTrue, sizeof(ckTrue) },
    };
    CK_MECHANISM badMech = { CKM_SHA256, NULL, 0 };
#endif

    ret = gen_mlkem_keys(session, CKP_ML_KEM_512, &pub, &priv, NULL, 0,
                         NULL, 0, 0);

    mech.mechanism = CKM_ML_KEM;
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;

    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, priv, secretTmpl,
                                            secretTmplCnt, NULL, &ctLen,
                                            &secret);
        CHECK_CKR_FAIL(ret, CKR_KEY_HANDLE_INVALID,
                       "ML-KEM Encapsulate wrong key class");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, pub, secretTmpl,
                                            secretTmplCnt, dummyCt,
                                            sizeof(dummyCt), &secret);
        CHECK_CKR_FAIL(ret, CKR_UNWRAPPING_KEY_HANDLE_INVALID,
                       "ML-KEM Decapsulate wrong key class");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, 0x0DEADBEE,
                                            secretTmpl, secretTmplCnt, NULL,
                                            &ctLen, &secret);
        CHECK_CKR_FAIL(ret, CKR_KEY_HANDLE_INVALID,
                       "ML-KEM Encapsulate unresolved key handle");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, 0x0DEADBEE,
                                            secretTmpl, secretTmplCnt, dummyCt,
                                            sizeof(dummyCt), &secret);
        CHECK_CKR_FAIL(ret, CKR_UNWRAPPING_KEY_HANDLE_INVALID,
                       "ML-KEM Decapsulate unresolved key handle");
    }

#ifdef HAVE_ECC
    if (ret == CKR_OK) {
        ret = funcList->C_GenerateKeyPair(session, &ecGen, ecPubTmpl, 1,
                                          ecPrivTmpl, 1, &ecPub, &ecPriv);
        CHECK_CKR(ret, "Generate EC key pair");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, ecPub,
                                            secretTmpl, secretTmplCnt, NULL,
                                            &ctLen, &secret);
        CHECK_CKR_FAIL(ret, CKR_KEY_TYPE_INCONSISTENT,
                       "ML-KEM Encapsulate wrong key type");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, ecPriv,
                                            secretTmpl, secretTmplCnt, dummyCt,
                                            sizeof(dummyCt), &secret);
        CHECK_CKR_FAIL(ret, CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
                       "ML-KEM Decapsulate wrong key type");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &badMech, ecPub,
                                            secretTmpl, secretTmplCnt, NULL,
                                            &ctLen, &secret);
        CHECK_CKR_FAIL(ret, CKR_MECHANISM_INVALID,
                       "Encapsulate wrong mechanism and key type");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &badMech, ecPriv,
                                            secretTmpl, secretTmplCnt, dummyCt,
                                            sizeof(dummyCt), &secret);
        CHECK_CKR_FAIL(ret, CKR_MECHANISM_INVALID,
                       "Decapsulate wrong mechanism and key type");
    }
#endif

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    if (secret != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, secret);
#ifdef HAVE_ECC
    if (ecPriv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, ecPriv);
    if (ecPub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, ecPub);
#endif

    return ret;
}

static CK_RV test_mlkem_initial_states(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_FUNCTION_LIST_3_2* funcListExt = (CK_FUNCTION_LIST_3_2*)funcList;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE encapKey = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE decapKey = CK_INVALID_HANDLE;
    CK_MECHANISM mech;
    CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
    CK_KEY_TYPE genericKeyType = CKK_GENERIC_SECRET;
    CK_BBOOL sensitive = CK_TRUE;
    CK_BBOOL extractable = CK_FALSE;
    CK_ATTRIBUTE secretTmpl[] = {
        { CKA_CLASS,       &secretClass,    sizeof(secretClass)    },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_SENSITIVE,   &sensitive,      sizeof(sensitive)      },
        { CKA_EXTRACTABLE, &extractable,    sizeof(extractable)    },
    };
    CK_ULONG secretTmplCnt = sizeof(secretTmpl) / sizeof(*secretTmpl);
    CK_BYTE* ciphertext = NULL;
    CK_ULONG ctLen = 0;
    CK_BBOOL encapSensitive = CK_FALSE;
    CK_BBOOL encapExtractable = CK_TRUE;
    CK_BBOOL encapAlwaysSensitive = CK_TRUE;
    CK_BBOOL encapNeverExtractable = CK_TRUE;
    CK_BBOOL decapSensitive = CK_FALSE;
    CK_BBOOL decapExtractable = CK_TRUE;
    CK_BBOOL decapAlwaysSensitive = CK_TRUE;
    CK_BBOOL decapNeverExtractable = CK_TRUE;
    CK_ATTRIBUTE encapAttr[] = {
        { CKA_SENSITIVE,         &encapSensitive,         sizeof(encapSensitive) },
        { CKA_EXTRACTABLE,       &encapExtractable,       sizeof(encapExtractable) },
        { CKA_ALWAYS_SENSITIVE,  &encapAlwaysSensitive,   sizeof(encapAlwaysSensitive) },
        { CKA_NEVER_EXTRACTABLE, &encapNeverExtractable,  sizeof(encapNeverExtractable) },
    };
    CK_ATTRIBUTE decapAttr[] = {
        { CKA_SENSITIVE,         &decapSensitive,         sizeof(decapSensitive) },
        { CKA_EXTRACTABLE,       &decapExtractable,       sizeof(decapExtractable) },
        { CKA_ALWAYS_SENSITIVE,  &decapAlwaysSensitive,   sizeof(decapAlwaysSensitive) },
        { CKA_NEVER_EXTRACTABLE, &decapNeverExtractable,  sizeof(decapNeverExtractable) },
    };

    ret = gen_mlkem_keys(session, CKP_ML_KEM_512, &pub, &priv, NULL, 0,
                         NULL, 0, 0);

    mech.mechanism = CKM_ML_KEM;
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;

    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, secretTmpl,
                                            secretTmplCnt, NULL, &ctLen,
                                            &encapKey);
        CHECK_CKR(ret, "ML-KEM Encapsulate size query (states)");
    }
    if (ret == CKR_OK) {
        ciphertext = (CK_BYTE*)malloc(ctLen);
        if (ciphertext == NULL)
            ret = CKR_HOST_MEMORY;
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, secretTmpl,
                                            secretTmplCnt, ciphertext, &ctLen,
                                            &encapKey);
        CHECK_CKR(ret, "ML-KEM Encapsulate (states)");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, priv, secretTmpl,
                                            secretTmplCnt, ciphertext, ctLen,
                                            &decapKey);
        CHECK_CKR(ret, "ML-KEM Decapsulate (states)");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_GetAttributeValue(session, encapKey, encapAttr,
                                            sizeof(encapAttr) / sizeof(*encapAttr));
        CHECK_CKR(ret, "ML-KEM Get initial states (encap)");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_GetAttributeValue(session, decapKey, decapAttr,
                                            sizeof(decapAttr) / sizeof(*decapAttr));
        CHECK_CKR(ret, "ML-KEM Get initial states (decap)");
    }
    if (ret == CKR_OK) {
        CHECK_COND(encapSensitive == CK_TRUE &&
                   encapExtractable == CK_FALSE &&
                   encapAlwaysSensitive == CK_FALSE &&
                   encapNeverExtractable == CK_FALSE, ret,
                   "ML-KEM Encap key initial states");
    }
    if (ret == CKR_OK) {
        CHECK_COND(decapSensitive == CK_TRUE &&
                   decapExtractable == CK_FALSE &&
                   decapAlwaysSensitive == CK_FALSE &&
                   decapNeverExtractable == CK_FALSE, ret,
                   "ML-KEM Decap key initial states");
    }

    if (ciphertext != NULL)
        free(ciphertext);
    if (decapKey != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, decapKey);
    if (encapKey != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, encapKey);
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

/* CKA_ENCAPSULATE=CK_FALSE on the public key must reject C_EncapsulateKey;
 * CKA_DECAPSULATE=CK_FALSE on the private key must reject C_DecapsulateKey.
 * Both return CKR_KEY_FUNCTION_NOT_PERMITTED per PKCS#11 v3.2 sec. 6.5. */
static CK_RV test_mlkem_encap_decap_not_permitted(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_FUNCTION_LIST_3_2* funcListExt = (CK_FUNCTION_LIST_3_2*)funcList;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE secret = CK_INVALID_HANDLE;
    CK_MECHANISM mech;
    CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
    CK_KEY_TYPE genericKeyType = CKK_GENERIC_SECRET;
    CK_BBOOL extractable = CK_TRUE;
    CK_BBOOL encapFlag = CK_FALSE;
    CK_BBOOL decapFlag = CK_FALSE;
    CK_ULONG valueLen = 16;
    CK_ATTRIBUTE secretTmpl[] = {
        { CKA_CLASS,       &secretClass,    sizeof(secretClass)    },
        { CKA_KEY_TYPE,    &genericKeyType, sizeof(genericKeyType) },
        { CKA_EXTRACTABLE, &extractable,    sizeof(extractable)    },
        { CKA_VALUE_LEN,   &valueLen,       sizeof(valueLen)       },
    };
    CK_ULONG secretTmplCnt = sizeof(secretTmpl) / sizeof(*secretTmpl);
    CK_ATTRIBUTE encapAttr[] = {
        { CKA_ENCAPSULATE, &encapFlag, sizeof(encapFlag) },
    };
    CK_ATTRIBUTE decapAttr[] = {
        { CKA_DECAPSULATE, &decapFlag, sizeof(decapFlag) },
    };
    CK_ULONG ctLen = 0;
    CK_BYTE dummyCt[1] = { 0 };
    CK_BYTE badParam = 0;

    ret = gen_mlkem_keys(session, CKP_ML_KEM_512, &pub, &priv, NULL, 0,
                         NULL, 0, 0);

    /* Flip CKA_ENCAPSULATE / CKA_DECAPSULATE off on the generated keys. */
    if (ret == CKR_OK) {
        ret = funcList->C_SetAttributeValue(session, pub, encapAttr, 1);
        CHECK_CKR(ret, "Set CKA_ENCAPSULATE=FALSE on ML-KEM pub");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_SetAttributeValue(session, priv, decapAttr, 1);
        CHECK_CKR(ret, "Set CKA_DECAPSULATE=FALSE on ML-KEM priv");
    }

    mech.mechanism = CKM_ML_KEM;
    mech.pParameter = &badParam;
    mech.ulParameterLen = sizeof(badParam);

    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, secretTmpl,
                                            secretTmplCnt, NULL, &ctLen,
                                            &secret);
        CHECK_CKR_FAIL(ret, CKR_MECHANISM_PARAM_INVALID,
                       "Encapsulate bad parameter with CKA_ENCAPSULATE=FALSE");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, priv, secretTmpl,
                                            secretTmplCnt, dummyCt,
                                            sizeof(dummyCt), &secret);
        CHECK_CKR_FAIL(ret, CKR_MECHANISM_PARAM_INVALID,
                       "Decapsulate bad parameter with CKA_DECAPSULATE=FALSE");
    }

    mech.pParameter = NULL;
    mech.ulParameterLen = 0;

    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &mech, pub, secretTmpl,
                                            secretTmplCnt, NULL, &ctLen,
                                            &secret);
        CHECK_CKR_FAIL(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
                       "Encapsulate rejected when CKA_ENCAPSULATE=FALSE");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &mech, priv, secretTmpl,
                                            secretTmplCnt, dummyCt,
                                            sizeof(dummyCt), &secret);
        CHECK_CKR_FAIL(ret, CKR_KEY_FUNCTION_NOT_PERMITTED,
                       "Decapsulate rejected when CKA_DECAPSULATE=FALSE");
    }

    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    if (secret != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, secret);

    return ret;
}

static CK_RV test_copy_object_mlkem_key(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE copiedPub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE copiedPriv = CK_INVALID_HANDLE;
    static byte modifiedLabel[] = "mlkem-copied-key";
    CK_ATTRIBUTE copyTmpl[] = {
        { CKA_LABEL, modifiedLabel, sizeof(modifiedLabel) - 1 },
    };
    CK_ULONG copyTmplCnt = sizeof(copyTmpl) / sizeof(*copyTmpl);

    /* Generate ML-KEM key pair */
    ret = gen_mlkem_keys(session, CKP_ML_KEM_512, &pub, &priv, NULL, 0,
                         NULL, 0, 0);

    /* Copy private key */
    if (ret == CKR_OK) {
        ret = funcList->C_CopyObject(session, priv, copyTmpl, copyTmplCnt,
                                     &copiedPriv);
        CHECK_CKR(ret, "Copy ML-KEM private key");
    }

    /* Copy public key */
    if (ret == CKR_OK) {
        ret = funcList->C_CopyObject(session, pub, copyTmpl, copyTmplCnt,
                                     &copiedPub);
        CHECK_CKR(ret, "Copy ML-KEM public key");
    }

    /* Verify copied keys work: encap with copied public, decap with both
     * original and copied private key */
    if (ret == CKR_OK)
        ret = mlkem_encap_decap(session, copiedPub, priv);
    if (ret == CKR_OK)
        ret = mlkem_encap_decap(session, copiedPub, copiedPriv);

    /* Verify copied label */
    if (ret == CKR_OK) {
        byte label[64];
        CK_ATTRIBUTE getTmpl[] = {
            { CKA_LABEL, label, sizeof(label) },
        };
        ret = funcList->C_GetAttributeValue(session, copiedPriv, getTmpl, 1);
        CHECK_CKR(ret, "Get copied ML-KEM private key label");
        if (ret == CKR_OK) {
            CHECK_COND(getTmpl[0].ulValueLen == sizeof(modifiedLabel) - 1 &&
                       XMEMCMP(label, modifiedLabel,
                               sizeof(modifiedLabel) - 1) == 0,
                       ret, "Copied ML-KEM private key label matches");
        }
    }
    if (ret == CKR_OK) {
        byte label[64];
        CK_ATTRIBUTE getTmpl[] = {
            { CKA_LABEL, label, sizeof(label) },
        };
        ret = funcList->C_GetAttributeValue(session, copiedPub, getTmpl, 1);
        CHECK_CKR(ret, "Get copied ML-KEM public key label");
        if (ret == CKR_OK) {
            CHECK_COND(getTmpl[0].ulValueLen == sizeof(modifiedLabel) - 1 &&
                       XMEMCMP(label, modifiedLabel,
                               sizeof(modifiedLabel) - 1) == 0,
                       ret, "Copied ML-KEM public key label matches");
        }
    }

    if (copiedPriv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, copiedPriv);
    if (copiedPub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, copiedPub);
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

#if defined(WOLFPKCS11_CONCATENATE) && defined(HAVE_ECC) && \
    defined(WOLFPKCS11_HKDF) && !defined(NO_HMAC)
static CK_OBJECT_CLASS hybridSecretClass = CKO_SECRET_KEY;
static CK_KEY_TYPE hybridGenericType = CKK_GENERIC_SECRET;
static CK_BBOOL hybridFalse = CK_FALSE;

static CK_RV hybrid_ec_pair(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE* priv,
                            CK_BYTE* point, CK_ULONG* pointLen)
{
    CK_RV ret;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_EC_PARAMS, ecc_p256_params, sizeof(ecc_p256_params) },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { CKA_DERIVE, &ckTrue, sizeof(ckTrue) },
    };
    CK_ATTRIBUTE pointTmpl = { CKA_EC_POINT, point, *pointLen };

    ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1, privTmpl, 1,
                                      &pub, priv);
    CHECK_CKR(ret, "Generate EC key pair");
    if (ret == CKR_OK) {
        ret = funcList->C_GetAttributeValue(session, pub, &pointTmpl, 1);
        CHECK_CKR(ret, "Get EC point");
    }
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    /* ECDH takes the raw point, so drop the DER OCTET STRING header. */
    if (ret == CKR_OK) {
        CHECK_COND(pointTmpl.ulValueLen > 2 && point[0] == 0x04 &&
                   point[1] == pointTmpl.ulValueLen - 2, ret,
                   "EC point is a DER OCTET STRING");
    }
    if (ret == CKR_OK) {
        *pointLen = pointTmpl.ulValueLen - 2;
        XMEMMOVE(point, point + 2, *pointLen);
    }

    return ret;
}

static CK_RV hybrid_concat(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE base,
                           CK_OBJECT_HANDLE other, CK_OBJECT_HANDLE* key)
{
    CK_RV ret;
    CK_MECHANISM mech = { CKM_CONCATENATE_BASE_AND_KEY, &other,
                          sizeof(other) };
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &hybridSecretClass, sizeof(hybridSecretClass) },
        { CKA_KEY_TYPE, &hybridGenericType, sizeof(hybridGenericType) },
        { CKA_DERIVE,   &ckTrue,            sizeof(ckTrue)            },
    };

    ret = funcList->C_DeriveKey(session, &mech, base, tmpl,
                                sizeof(tmpl) / sizeof(*tmpl), key);
    CHECK_CKR(ret, "Concatenate base and key");

    return ret;
}

static CK_RV hybrid_party_mac(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE psk,
                              CK_OBJECT_HANDLE ecPriv, CK_BYTE* peerPoint,
                              CK_ULONG peerPointLen, CK_OBJECT_HANDLE kemSecret,
                              CK_BYTE* mac, CK_ULONG* macLen)
{
    CK_RV ret;
    CK_OBJECT_HANDLE zEcdh = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE pskEcdh = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE ikm = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE okm = CK_INVALID_HANDLE;
    CK_ULONG ecdhLen = 32;
    CK_ULONG okmLen = 32;
    CK_ULONG ikmLen = 0;
    CK_BYTE value[96];
    CK_BYTE salt[16] = { 0x73, 0x61, 0x6c, 0x74 };
    CK_BYTE info[8] = { 0x69, 0x6e, 0x66, 0x6f };
    CK_BYTE msg[16] = { 0x6d, 0x73, 0x67 };
    CK_ECDH1_DERIVE_PARAMS ecdh;
    CK_MECHANISM ecdhMech = { CKM_ECDH1_DERIVE, &ecdh, sizeof(ecdh) };
    CK_HKDF_PARAMS hkdf;
    CK_MECHANISM hkdfMech = { CKM_HKDF_DERIVE, &hkdf, sizeof(hkdf) };
    CK_MECHANISM macMech = { CKM_SHA256_HMAC, NULL, 0 };
    CK_ATTRIBUTE ecdhTmpl[] = {
        { CKA_CLASS,       &hybridSecretClass, sizeof(hybridSecretClass) },
        { CKA_KEY_TYPE,    &hybridGenericType, sizeof(hybridGenericType) },
        { CKA_VALUE_LEN,   &ecdhLen,           sizeof(ecdhLen)           },
        { CKA_DERIVE,      &ckTrue,            sizeof(ckTrue)            },
        { CKA_SENSITIVE,   &ckTrue,            sizeof(ckTrue)            },
        { CKA_EXTRACTABLE, &hybridFalse,       sizeof(hybridFalse)       },
    };
    CK_ATTRIBUTE okmTmpl[] = {
        { CKA_CLASS,     &hybridSecretClass, sizeof(hybridSecretClass) },
        { CKA_KEY_TYPE,  &hybridGenericType, sizeof(hybridGenericType) },
        { CKA_VALUE_LEN, &okmLen,            sizeof(okmLen)            },
        { CKA_SIGN,      &ckTrue,            sizeof(ckTrue)            },
    };
    CK_ATTRIBUTE lenTmpl = { CKA_VALUE_LEN, &ikmLen, sizeof(ikmLen) };
    CK_ATTRIBUTE valueTmpl = { CKA_VALUE, value, sizeof(value) };

    XMEMSET(&ecdh, 0, sizeof(ecdh));
    ecdh.kdf = CKD_NULL;
    ecdh.pPublicData = peerPoint;
    ecdh.ulPublicDataLen = peerPointLen;
    XMEMSET(&hkdf, 0, sizeof(hkdf));
    hkdf.bExtract = CK_TRUE;
    hkdf.bExpand = CK_TRUE;
    hkdf.prfHashMechanism = CKM_SHA256_HMAC;
    hkdf.ulSaltType = CKF_HKDF_SALT_DATA;
    hkdf.pSalt = salt;
    hkdf.ulSaltLen = sizeof(salt);
    hkdf.pInfo = info;
    hkdf.ulInfoLen = sizeof(info);

    ret = funcList->C_DeriveKey(session, &ecdhMech, ecPriv, ecdhTmpl,
                                sizeof(ecdhTmpl) / sizeof(*ecdhTmpl), &zEcdh);
    CHECK_CKR(ret, "ECDH derive");
    if (ret == CKR_OK)
        ret = hybrid_concat(session, psk, zEcdh, &pskEcdh);
    if (zEcdh != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, zEcdh);
    if (ret == CKR_OK)
        ret = hybrid_concat(session, pskEcdh, kemSecret, &ikm);
    if (pskEcdh != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pskEcdh);
    if (ret == CKR_OK) {
        ret = funcList->C_GetAttributeValue(session, ikm, &lenTmpl, 1);
        CHECK_CKR(ret, "Get hybrid IKM length");
    }
    CHECK_COND(ret != CKR_OK || ikmLen == 96, ret, "Hybrid IKM is 96 bytes");
    if (ret == CKR_OK) {
        ret = funcList->C_GetAttributeValue(session, ikm, &valueTmpl, 1);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_SENSITIVE,
                       "Hybrid IKM value is not readable");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_DeriveKey(session, &hkdfMech, ikm, okmTmpl,
                                    sizeof(okmTmpl) / sizeof(*okmTmpl), &okm);
        CHECK_CKR(ret, "HKDF from hybrid IKM");
    }
    if (ikm != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, ikm);
    if (ret == CKR_OK) {
        ret = funcList->C_SignInit(session, &macMech, okm);
        CHECK_CKR(ret, "HMAC sign init with OKM");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_Sign(session, msg, sizeof(msg), mac, macLen);
        CHECK_CKR(ret, "HMAC sign with OKM");
    }

    if (okm != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, okm);

    return ret;
}

static CK_RV test_concatenate_hybrid_agreement(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_FUNCTION_LIST_3_2* funcListExt = (CK_FUNCTION_LIST_3_2*)funcList;
    CK_OBJECT_HANDLE psk = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE ecPrivA = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE ecPrivB = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE kemPub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE kemPriv = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE ssA = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE ssB = CK_INVALID_HANDLE;
    CK_BYTE pointA[80];
    CK_BYTE pointB[80];
    CK_ULONG pointALen = sizeof(pointA);
    CK_ULONG pointBLen = sizeof(pointB);
    CK_BYTE ct[WC_ML_KEM_512_CIPHER_TEXT_SIZE];
    CK_ULONG ctLen = sizeof(ct);
    CK_BYTE pskValue[32];
    CK_BYTE macA[32];
    CK_BYTE macB[32];
    CK_ULONG macALen = sizeof(macA);
    CK_ULONG macBLen = sizeof(macB);
    CK_MECHANISM kemMech = { CKM_ML_KEM, NULL, 0 };
    CK_ATTRIBUTE pskTmpl[] = {
        { CKA_CLASS,       &hybridSecretClass, sizeof(hybridSecretClass) },
        { CKA_KEY_TYPE,    &hybridGenericType, sizeof(hybridGenericType) },
        { CKA_VALUE,       pskValue,           sizeof(pskValue)          },
        { CKA_DERIVE,      &ckTrue,            sizeof(ckTrue)            },
        { CKA_SENSITIVE,   &ckTrue,            sizeof(ckTrue)            },
        { CKA_EXTRACTABLE, &hybridFalse,       sizeof(hybridFalse)       },
    };
    CK_ATTRIBUTE ssTmpl[] = {
        { CKA_CLASS,       &hybridSecretClass, sizeof(hybridSecretClass) },
        { CKA_KEY_TYPE,    &hybridGenericType, sizeof(hybridGenericType) },
        { CKA_DERIVE,      &ckTrue,            sizeof(ckTrue)            },
        { CKA_SENSITIVE,   &ckTrue,            sizeof(ckTrue)            },
        { CKA_EXTRACTABLE, &hybridFalse,       sizeof(hybridFalse)       },
    };
    CK_ULONG ssCnt = sizeof(ssTmpl) / sizeof(*ssTmpl);

    XMEMSET(pskValue, 0x5a, sizeof(pskValue));
    ret = funcList->C_CreateObject(session, pskTmpl,
                                   sizeof(pskTmpl) / sizeof(*pskTmpl), &psk);
    CHECK_CKR(ret, "Create PSK");
    if (ret == CKR_OK)
        ret = hybrid_ec_pair(session, &ecPrivA, pointA, &pointALen);
    if (ret == CKR_OK)
        ret = hybrid_ec_pair(session, &ecPrivB, pointB, &pointBLen);
    if (ret == CKR_OK) {
        ret = gen_mlkem_keys(session, CKP_ML_KEM_512, &kemPub, &kemPriv, NULL,
                             0, NULL, 0, 0);
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, &kemMech, kemPub, ssTmpl,
                                            ssCnt, ct, &ctLen, &ssA);
        CHECK_CKR(ret, "ML-KEM encapsulate");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, &kemMech, kemPriv, ssTmpl,
                                            ssCnt, ct, ctLen, &ssB);
        CHECK_CKR(ret, "ML-KEM decapsulate");
    }
    if (kemPriv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, kemPriv);
    if (kemPub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, kemPub);
    if (ret == CKR_OK) {
        ret = hybrid_party_mac(session, psk, ecPrivA, pointB, pointBLen, ssA,
                               macA, &macALen);
    }
    if (ret == CKR_OK) {
        ret = hybrid_party_mac(session, psk, ecPrivB, pointA, pointALen, ssB,
                               macB, &macBLen);
    }
    CHECK_COND(ret != CKR_OK || (macALen == macBLen &&
               XMEMCMP(macA, macB, macALen) == 0), ret,
               "Both parties derive the same key");

    if (ssB != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, ssB);
    if (ssA != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, ssA);
    if (ecPrivB != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, ecPrivB);
    if (ecPrivA != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, ecPrivA);
    if (psk != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, psk);

    return ret;
}
#endif
#endif /* WOLFPKCS11_MLKEM */
#endif /* WOLFPKCS11_PKCS11_V3_2 */

static CK_RV test_get_interface_list(void* args)
{
    CK_RV ret = CKR_OK;
    CK_ULONG count = 0;
    CK_INTERFACE* interfaces = NULL;
#ifndef HAVE_PKCS11_STATIC
    void* func;
#endif

#ifdef WOLFPKCS11_PKCS11_V3_2
    static const CK_ULONG interfaceCount = 3;
#else
    static const CK_ULONG interfaceCount = 2;
#endif

    (void)args;

#ifndef HAVE_PKCS11_STATIC
    func = (void*)(CK_C_GetInterfaceList)dlsym(dlib, "C_GetInterfaceList");
    if (func == NULL) {
        fprintf(stderr, "Failed to get interface list function\n");
        ret = -1;
    }

    if (ret == CKR_OK) {
        ret = ((CK_C_GetInterfaceList)func)(NULL, NULL);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD, "Get Interface List");
    }
    if (ret == CKR_OK) {
        ret = ((CK_C_GetInterfaceList)func)(NULL, &count);
        CHECK_CKR(ret, "Get Interface List");
        if (count != interfaceCount) {
            fprintf(stderr, "Expected %ld interfaces, got %ld\n",
                    interfaceCount, count);
            ret = -1;
        }
    }
#else
    if (ret == CKR_OK) {
        ret = C_GetInterfaceList(NULL, NULL);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD, "Get Interface List");
    }
    if (ret == CKR_OK) {
        ret = C_GetInterfaceList(NULL, &count);
        CHECK_CKR(ret, "Get Interface List");
        if (count != interfaceCount) {
            fprintf(stderr, "Expected %ld interfaces, got %ld\n",
                    interfaceCount, count);
            ret = -1;
        }
    }
#endif

    if (ret == CKR_OK) {
        interfaces = (CK_INTERFACE*)malloc(interfaceCount *
                                                          sizeof(CK_INTERFACE));
        if (interfaces == NULL) {
            fprintf(stderr, "Failed to allocate memory for interfaces\n");
            ret = -1;
        }
    }

#ifndef HAVE_PKCS11_STATIC
    if (ret == CKR_OK) {
        count = 1;
        ret = ((CK_C_GetInterfaceList)func)(interfaces, &count);
        CHECK_CKR_FAIL(ret, CKR_BUFFER_TOO_SMALL, "Get Interface List");
    }
    if (ret == CKR_OK) {
        count = interfaceCount;
        ret = ((CK_C_GetInterfaceList)func)(interfaces, &count);
        CHECK_CKR(ret, "Get Interface List");
    }
#else
    if (ret == CKR_OK) {
        count = 1;
        ret = C_GetInterfaceList(interfaces, &count);
        CHECK_CKR_FAIL(ret, CKR_BUFFER_TOO_SMALL, "Get Interface List");
    }
    if (ret == CKR_OK) {
        count = interfaceCount;
        ret = C_GetInterfaceList(interfaces, &count);
        CHECK_CKR(ret, "Get Interface List");
    }
#endif

    if (interfaces != NULL) {
        free(interfaces);
    }
    return ret;
}

static CK_RV test_get_interface(void* args)
{
    CK_RV ret = CKR_OK;
    CK_INTERFACE* interface = NULL;
    CK_VERSION version;
    CK_FLAGS flags = 0;
    CK_UTF8CHAR_PTR interfaceName = NULL;
#ifndef HAVE_PKCS11_STATIC
    void* func;
#endif

    (void)args;

#ifndef HAVE_PKCS11_STATIC
    func = (void*)(CK_C_GetInterface)dlsym(dlib, "C_GetInterface");
    if (func == NULL) {
        fprintf(stderr, "Failed to get interface function\n");
        ret = -1;
    }
    if (ret == CKR_OK) {
        ret = ((CK_C_GetInterface)func)(interfaceName, NULL, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD, "Get Interface");
    }
    if (ret == CKR_OK) {
        ret = ((CK_C_GetInterface)func)(interfaceName, NULL, &interface, 0);
        CHECK_CKR(ret, "Get Interface");
    }
    if (ret == CKR_OK) {
        version.major = 2;
        version.minor = 20;
        ret = ((CK_C_GetInterface)func)(NULL, &version, &interface, 0);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD,
                       "Get default Interface with unsupported version");
    }
    if (ret == CKR_OK) {
        ret = ((CK_C_GetInterface)func)(NULL, NULL, &interface, 1);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD,
                       "Get default Interface with unsupported flags");
    }
    if (ret == CKR_OK) {
        interfaceName = (CK_UTF8CHAR_PTR)"FAIL";
        ret = ((CK_C_GetInterface)func)(interfaceName, NULL, &interface, flags);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD, "Get Interface");
    }
    if (ret == CKR_OK) {
        interfaceName = (CK_UTF8CHAR_PTR)"PKCS 11";
        ret = ((CK_C_GetInterface)func)(interfaceName, NULL, &interface, flags);
        CHECK_CKR(ret, "Get Interface");
    }
    if (ret == CKR_OK) {
        version.major = 2;
        version.minor = 40;
        ret = ((CK_C_GetInterface)func)(interfaceName, &version, &interface,
                                        flags);
        CHECK_CKR(ret, "Get Interface");
    }
    if (ret == CKR_OK) {
        version.major = 2;
        version.minor = 20;
        ret = ((CK_C_GetInterface)func)(interfaceName, &version, &interface,
                                        flags);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD, "Get Interface");
    }
    if (ret == CKR_OK) {
        version.major = 3;
        version.minor = 0;
        ret = ((CK_C_GetInterface)func)(interfaceName, &version, &interface,
                                        flags);
        CHECK_CKR(ret, "Get Interface");
    }
#ifdef WOLFPKCS11_PKCS11_V3_2
    if (ret == CKR_OK) {
        version.major = 3;
        version.minor = 2;
        ret = ((CK_C_GetInterface)func)(interfaceName, &version, &interface,
                                        flags);
        CHECK_CKR(ret, "Get Interface");
    }
#endif /* WOLFPKCS11_PKCS11_V3_2 */
#else
    if (ret == CKR_OK) {
        ret = C_GetInterface(interfaceName, NULL, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD, "Get Interface");
    }
    if (ret == CKR_OK) {
        ret = C_GetInterface(interfaceName, NULL, &interface, 0);
        CHECK_CKR(ret, "Get Interface");
    }
    if (ret == CKR_OK) {
        version.major = 2;
        version.minor = 20;
        ret = C_GetInterface(NULL, &version, &interface, 0);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD,
                       "Get default Interface with unsupported version");
    }
    if (ret == CKR_OK) {
        ret = C_GetInterface(NULL, NULL, &interface, 1);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD,
                       "Get default Interface with unsupported flags");
    }
    if (ret == CKR_OK) {
        interfaceName = (CK_UTF8CHAR_PTR)"FAIL";
        ret = C_GetInterface(interfaceName, NULL, &interface, flags);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD, "Get Interface");
    }
    if (ret == CKR_OK) {
        interfaceName = (CK_UTF8CHAR_PTR)"PKCS 11";
        ret = C_GetInterface(interfaceName, NULL, &interface, flags);
        CHECK_CKR(ret, "Get Interface");
    }
    if (ret == CKR_OK) {
        version.major = 2;
        version.minor = 40;
        ret = C_GetInterface(interfaceName, &version, &interface, flags);
        CHECK_CKR(ret, "Get Interface");
    }
    if (ret == CKR_OK) {
        version.major = 2;
        version.minor = 20;
        ret = C_GetInterface(interfaceName, &version, &interface, flags);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD, "Get Interface");
    }
    if (ret == CKR_OK) {
        version.major = 3;
        version.minor = 0;
        ret = C_GetInterface(interfaceName, &version, &interface, flags);
        CHECK_CKR(ret, "Get Interface");
    }
#ifdef WOLFPKCS11_PKCS11_V3_2
    if (ret == CKR_OK) {
        version.major = 3;
        version.minor = 2;
        ret = C_GetInterface(interfaceName, &version, &interface, flags);
        CHECK_CKR(ret, "Get Interface");
    }
#endif /* WOLFPKCS11_PKCS11_V3_2 */
#endif /* HAVE_PKCS11_STATIC */

    funcList = (CK_FUNCTION_LIST*)interface->pFunctionList;
    if (funcList == NULL) {
        fprintf(stderr, "Failed to get function list\n");
        ret = -1;
    }
    return ret;
}

static CK_RV test_get_info(void* args)
{
    CK_RV ret = CKR_OK;
    CK_INFO info;
    CK_VERSION version;
    CK_INTERFACE* interface = NULL;
#ifndef HAVE_PKCS11_STATIC
    void* func;
#endif

    (void)args;

#ifndef HAVE_PKCS11_STATIC
    func = (void*)(CK_C_GetInterface)dlsym(dlib, "C_GetInterface");
    if (func == NULL) {
        fprintf(stderr, "Failed to get interface function\n");
        ret = -1;
    }
#endif
    /* Load V2.40 interface */
    if (ret == CKR_OK) {
        version.major = 2;
        version.minor = 40;
#ifndef HAVE_PKCS11_STATIC
        ret = ((CK_C_GetInterface)func)((CK_UTF8CHAR_PTR)"PKCS 11", &version,
                                        &interface, (CK_FLAGS)0);
#else
        ret = C_GetInterface((CK_UTF8CHAR_PTR)"PKCS 11", &version, &interface,
                             (CK_FLAGS)0);
#endif
        CHECK_CKR(ret, "Get Interface");
    }

    /* Check Get Info */
    if (ret == CKR_OK) {
        funcList = (CK_FUNCTION_LIST*)interface->pFunctionList;
        ret = funcList->C_GetInfo(NULL);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD, "Get Info no pointer");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_GetInfo(&info);
        CHECK_CKR(ret, "Get Info");
    }
    if (ret == CKR_OK) {
        if (info.cryptokiVersion.major != 2 ||
            info.cryptokiVersion.minor != 40) {
            fprintf(stderr, "Expected version 2.40, got %d.%d\n",
                    info.cryptokiVersion.major, info.cryptokiVersion.minor);
            ret = -1;
        }
    }

    /* Load V3.0 interface */
    if (ret == CKR_OK) {
        version.major = 3;
        version.minor = 0;
#ifndef HAVE_PKCS11_STATIC
        ret = ((CK_C_GetInterface)func)((CK_UTF8CHAR_PTR)"PKCS 11", &version,
                                        &interface, (CK_FLAGS)0);
#else
        ret = C_GetInterface((CK_UTF8CHAR_PTR)"PKCS 11", &version, &interface,
                             (CK_FLAGS)0);
#endif
        CHECK_CKR(ret, "Get Interface");
    }

    /* Check Get Info */
    if (ret == CKR_OK) {
        funcList = (CK_FUNCTION_LIST*)interface->pFunctionList;
        ret = funcList->C_GetInfo(NULL);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD, "Get Info no pointer");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_GetInfo(&info);
        CHECK_CKR(ret, "Get Info");
    }
    if (ret == CKR_OK) {
        if (info.cryptokiVersion.major != 3 ||
            info.cryptokiVersion.minor != 0) {
            fprintf(stderr, "Expected version 3.0, got %d.%d\n",
                    info.cryptokiVersion.major, info.cryptokiVersion.minor);
            ret = -1;
        }
    }

#ifdef WOLFPKCS11_PKCS11_V3_2
    /* Load V3.2 interface */
    if (ret == CKR_OK) {
        version.major = 3;
        version.minor = 2;
#ifndef HAVE_PKCS11_STATIC
        ret = ((CK_C_GetInterface)func)((CK_UTF8CHAR_PTR)"PKCS 11", &version,
                                        &interface, (CK_FLAGS)0);
#else
        ret = C_GetInterface((CK_UTF8CHAR_PTR)"PKCS 11", &version, &interface,
                             (CK_FLAGS)0);
#endif
        CHECK_CKR(ret, "Get Interface");
    }

    if (ret == CKR_OK) {
        funcList = (CK_FUNCTION_LIST*)interface->pFunctionList;
        ret = funcList->C_GetInfo(NULL);
        CHECK_CKR_FAIL(ret, CKR_ARGUMENTS_BAD, "Get Info no pointer");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_GetInfo(&info);
        CHECK_CKR(ret, "Get Info");
    }
    if (ret == CKR_OK) {
        if (info.cryptokiVersion.major != 3 ||
            info.cryptokiVersion.minor != 2) {
            fprintf(stderr, "Expected version 3.2, got %d.%d\n",
                    info.cryptokiVersion.major, info.cryptokiVersion.minor);
            ret = -1;
        }
    }
#endif

    return ret;
}

static CK_RV test_function_not_supported(void* args)
{
    CK_RV ret = CKR_OK;
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
#ifdef WOLFPKCS11_PKCS11_V3_2
    CK_FUNCTION_LIST_3_2* funcListExt = (CK_FUNCTION_LIST_3_2*)funcList;
#else
    CK_FUNCTION_LIST_3_0* funcListExt = (CK_FUNCTION_LIST_3_0*)funcList;
#endif

    if (ret == CKR_OK) {
        ret = funcListExt->C_SessionCancel(session, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "SessionCancel");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_MessageEncryptInit(session, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "MessageEncryptInit");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncryptMessage(session, NULL, 0, NULL, 0, NULL, 0,
                                            NULL, NULL);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "EncryptMessage");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncryptMessageBegin(session, NULL, 0, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "EncryptMessageBegin");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncryptMessageNext(session, NULL, 0, NULL, 0, NULL,
                                                0, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "EncryptMessageNext");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_MessageEncryptFinal(session);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "MessageEncryptFinal");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_MessageDecryptInit(session, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "MessageDecryptInit");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecryptMessage(session, NULL, 0, NULL, 0, NULL, 0,
                                            NULL, NULL);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "DecryptMessage");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecryptMessageBegin(session, NULL, 0, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "DecryptMessageBegin");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecryptMessageNext(session, NULL, 0, NULL, 0, NULL,
                                                0, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "DecryptMessageNext");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_MessageDecryptFinal(session);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "MessageDecryptFinal");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_MessageSignInit(session, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "MessageSignInit");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_SignMessage(session, NULL, 0, NULL, 0, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "SignMessage");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_SignMessageBegin(session, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "SignMessageBegin");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_SignMessageNext(session, NULL, 0, NULL, 0,
                                             NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "SignMessageNext");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_MessageSignFinal(session);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "MessageSignFinal");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_MessageVerifyInit(session, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "MessageVerifyInit");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_VerifyMessage(session, NULL, 0, NULL, 0,
                                           NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "VerifyMessage");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_VerifyMessageBegin(session, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "VerifyMessageBegin");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_VerifyMessageNext(session, NULL, 0, NULL, 0,
                                               NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "VerifyMessageNext");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_MessageVerifyFinal(session);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "MessageVerifyFinal");
    }

#ifdef WOLFPKCS11_PKCS11_V3_2
#ifndef WOLFPKCS11_MLKEM
    if (ret == CKR_OK) {
        ret = funcListExt->C_EncapsulateKey(session, NULL, 0, NULL, 0, NULL,
                                            NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "EncapsulateKey");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_DecapsulateKey(session, NULL, 0, NULL, 0, NULL,
                                            0, NULL);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "DecapsulateKey");
    }
#endif /* !WOLFPKCS11_MLKEM */
    if (ret == CKR_OK) {
        ret = funcListExt->C_VerifySignatureInit(session, NULL, 0, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "VerifySignatureInit");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_VerifySignature(session, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "VerifySignature");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_VerifySignatureUpdate(session, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED,
                       "VerifySignatureUpdate");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_VerifySignatureFinal(session);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "VerifySignatureFinal");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_GetSessionValidationFlags(session, 0, NULL);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED,
                       "GetSessionValidationFlags");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_AsyncComplete(session, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "AsyncComplete");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_AsyncGetID(session, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "AsyncGetID");
    }
    if (ret == CKR_OK) {
        ret = funcListExt->C_AsyncJoin(session, NULL, 0, NULL, 0);
        CHECK_CKR_FAIL(ret, CKR_FUNCTION_NOT_SUPPORTED, "AsyncJoin");
    }
#endif

    return ret;
}

static CK_RV pkcs11_lib_init(void)
{
    CK_RV ret;
    CK_C_INITIALIZE_ARGS args;

    XMEMSET(&args, 0x00, sizeof(args));
    args.flags = CKF_OS_LOCKING_OK;
    ret = funcList->C_Initialize(NULL);
    CHECK_CKR(ret, "Initialize");

    return ret;
}

static CK_RV pkcs11_init_token(void)
{
    CK_RV ret;
    unsigned char label[32];

    XMEMSET(label, ' ', sizeof(label));
    XMEMCPY(label, tokenName, XSTRLEN(tokenName));

    ret = funcList->C_InitToken(slot, soPin, soPinLen, label);
    CHECK_CKR(ret, "Init Token");

    return ret;
}

static void pkcs11_final(int closeDl)
{
    if (funcList != NULL) {
        funcList->C_Finalize(NULL);
    }
    if (closeDl) {
    #ifndef HAVE_PKCS11_STATIC
        dlclose(dlib);
    #endif
    }
}

static CK_RV pkcs11_set_user_pin(int slotId)
{
    CK_RV ret;
    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    int flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;

    ret = funcList->C_OpenSession(slotId, flags, NULL, NULL, &session);
    CHECK_CKR(ret, "Set User PIN - Open Session");
    if (ret == CKR_OK) {
        ret = funcList->C_Login(session, CKU_SO, soPin, soPinLen);
        CHECK_CKR(ret, "Set User PIN - Login");
        if (ret == CKR_OK) {
            ret = funcList->C_InitPIN(session, userPin, userPinLen);
            CHECK_CKR(ret, "Set User PIN - Init PIN");
        }
        funcList->C_CloseSession(session);
    }

    if (ret != CKR_OK)
        fprintf(stderr, "FAILED: Setting user PIN\n");
    return ret;
}

static CK_RV pkcs11_open_session(int flags, void* args)
{
    CK_SESSION_HANDLE* session = (CK_SESSION_HANDLE*)args;
    CK_RV ret = CKR_OK;
    int sessFlags = CKF_SERIAL_SESSION | CKF_RW_SESSION;

    if (flags & TEST_FLAG_SESSION) {
        ret = funcList->C_OpenSession(slot, sessFlags, NULL, NULL, session);
        CHECK_CKR(ret, "Open Session");
        if (ret == CKR_OK && userPinLen != 0) {
            ret = funcList->C_Login(*session, CKU_USER, userPin, userPinLen);
            CHECK_CKR(ret, "Login");
        }
    }

    return ret;
}

static void pkcs11_close_session(int flags, void* args)
{
    CK_SESSION_HANDLE* session = (CK_SESSION_HANDLE*)args;

    if (flags & TEST_FLAG_SESSION) {
        if (userPinLen != 0)
            funcList->C_Logout(*session);
        funcList->C_CloseSession(*session);
    }
}

#if defined(WOLFPKCS11_LMS) || defined(WOLFPKCS11_XMSS)
/* ---- Stateful hash-based signature verify (LMS/HSS, XMSS/XMSS^MT) ----
 * Known-answer verification tests. The public keys, signatures and message
 * are defined in hbs_kat.h (shared with hbs_persistence_test.c); this
 * verify-only feature imports the raw public key and checks the signature. */
#include "hbs_kat.h"

/* Verify good, tampered and wrong-length signatures with a raw HBS public key,
 * then check that C_CopyObject and a repeated C_VerifyInit are refused. */
static CK_RV hbs_verify_kat(CK_SESSION_HANDLE session, CK_KEY_TYPE keyType,
    CK_MECHANISM_TYPE mechType, const CK_BYTE* pub, CK_ULONG pubLen,
    const CK_BYTE* sig, CK_ULONG sigLen)
{
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_MECHANISM mech;
    CK_BYTE* badSig;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &pubKeyClass,  sizeof(pubKeyClass) },
        { CKA_KEY_TYPE, &keyType,      sizeof(keyType)     },
        { CKA_VERIFY,   &ckTrue,       sizeof(ckTrue)      },
        { CKA_VALUE,    (CK_BYTE*)pub, pubLen              },
    };

    badSig = (CK_BYTE*)XMALLOC(sigLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (badSig == NULL)
        return CKR_HOST_MEMORY;

    mech.mechanism = mechType;
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;

    ret = funcList->C_CreateObject(session, tmpl,
        sizeof(tmpl) / sizeof(*tmpl), &obj);
    CHECK_CKR(ret, "HBS public key import");
    if (ret == CKR_OK) {
        ret = funcList->C_VerifyInit(session, &mech, obj);
        CHECK_CKR(ret, "HBS C_VerifyInit");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_Verify(session, hbs_kat_msg, HBS_KAT_MSG_LEN,
            (CK_BYTE*)sig, sigLen);
        CHECK_CKR(ret, "HBS C_Verify (valid signature)");
    }
    if (ret == CKR_OK) {
        XMEMCPY(badSig, sig, sigLen);
        badSig[sigLen / 2] ^= 0x01;
        ret = funcList->C_VerifyInit(session, &mech, obj);
        CHECK_CKR(ret, "HBS C_VerifyInit (tampered)");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_Verify(session, hbs_kat_msg, HBS_KAT_MSG_LEN,
            badSig, sigLen);
        CHECK_CKR_FAIL(ret, CKR_SIGNATURE_INVALID,
            "HBS tampered-signature verify");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_VerifyInit(session, &mech, obj);
        CHECK_CKR(ret, "HBS C_VerifyInit (wrong length)");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_Verify(session, hbs_kat_msg, HBS_KAT_MSG_LEN,
            (CK_BYTE*)sig, sigLen - 1);
        CHECK_CKR_FAIL(ret, CKR_SIGNATURE_LEN_RANGE,
            "HBS wrong-length-signature verify");
    }
    if (ret == CKR_OK) {
        /* Copy of a stateful HBS key is not supported; C_CopyObject must
         * fail and create no object. */
        CK_OBJECT_HANDLE copy = CK_INVALID_HANDLE;
        CK_ATTRIBUTE copyTmpl[] = {
            { CKA_LABEL, (CK_BYTE*)"hbs-copy", 8 },
        };
        CK_RV copyRet = funcList->C_CopyObject(session, obj, copyTmpl, 1,
            &copy);
        CHECK_COND(copyRet != CKR_OK, ret, "HBS C_CopyObject rejected");
        if (copy != CK_INVALID_HANDLE)
            funcList->C_DestroyObject(session, copy);
    }
    if (ret == CKR_OK) {
        /* A second C_VerifyInit with no intervening C_Verify must return
         * CKR_OPERATION_ACTIVE rather than silently resetting the operation. */
        ret = funcList->C_VerifyInit(session, &mech, obj);
        CHECK_CKR(ret, "HBS C_VerifyInit (active-guard first)");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_VerifyInit(session, &mech, obj);
        CHECK_CKR_FAIL(ret, CKR_OPERATION_ACTIVE,
            "HBS second C_VerifyInit rejected");
    }
    if (ret == CKR_OK) {
        /* The first operation is still active; drain it so teardown is clean. */
        ret = funcList->C_Verify(session, hbs_kat_msg, HBS_KAT_MSG_LEN,
            (CK_BYTE*)sig, sigLen);
        CHECK_CKR(ret, "HBS C_Verify (drain active op)");
    }

    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    XFREE(badSig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}

/* A stateful-HBS private-key import attempt must be rejected. */
static CK_RV hbs_priv_import_rejected(CK_SESSION_HANDLE session,
    CK_KEY_TYPE keyType, const CK_BYTE* pub, CK_ULONG pubLen)
{
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &privKeyClass, sizeof(privKeyClass) },
        { CKA_KEY_TYPE, &keyType,      sizeof(keyType)      },
        { CKA_VALUE,    (CK_BYTE*)pub, pubLen               },
    };

    ret = funcList->C_CreateObject(session, tmpl,
        sizeof(tmpl) / sizeof(*tmpl), &obj);
    CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
        "HBS private-key import rejected");
    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    return ret;
}

/* Keygen must be rejected in a verify-only build (mechanism not implemented). */
static CK_RV hbs_keygen_rejected(CK_SESSION_HANDLE session,
    CK_MECHANISM_TYPE kgMech)
{
    CK_RV ret;
    CK_MECHANISM mech;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE, priv = CK_INVALID_HANDLE;
    CK_ATTRIBUTE pubTmpl[] = { { CKA_VERIFY, &ckTrue, sizeof(ckTrue) } };
    CK_ATTRIBUTE privTmpl[] = { { CKA_SIGN, &ckTrue, sizeof(ckTrue) } };

    mech.mechanism = kgMech;
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;
    ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl, 1,
        privTmpl, 1, &pub, &priv);
#ifdef WOLFPKCS11_LMS_PRIVATE
    if (kgMech == CKM_HSS_KEY_PAIR_GEN) {
        /* The template has no CKA_TOKEN, which HSS keygen requires. */
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
            "HSS keygen with incomplete template rejected");
    }
    else
#endif
#ifdef WOLFPKCS11_XMSS_PRIVATE
    if (kgMech == CKM_XMSS_KEY_PAIR_GEN) {
        /* The template has no CKA_TOKEN, which XMSS keygen requires. */
        CHECK_CKR_FAIL(ret, CKR_TEMPLATE_INCONSISTENT,
            "XMSS keygen with incomplete template rejected");
    }
    else
#endif
    {
        CHECK_CKR_FAIL(ret, CKR_MECHANISM_INVALID,
            "HBS keygen rejected (no sign support for this scheme)");
    }
    /* Should not have produced objects, but clean up if a regression did. */
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    return ret;
}

/* An imported public key gets the same usage defaults in every build. */
static CK_RV hbs_pub_defaults(CK_SESSION_HANDLE session, CK_KEY_TYPE keyType,
    const CK_BYTE* pub, CK_ULONG pubLen)
{
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_BBOOL flags[5] = { CK_TRUE, CK_FALSE, CK_TRUE, CK_TRUE, CK_TRUE };
    CK_ATTRIBUTE get[] = {
        { CKA_ENCRYPT,        &flags[0], sizeof(CK_BBOOL) },
        { CKA_VERIFY,         &flags[1], sizeof(CK_BBOOL) },
        { CKA_VERIFY_RECOVER, &flags[2], sizeof(CK_BBOOL) },
        { CKA_WRAP,           &flags[3], sizeof(CK_BBOOL) },
        { CKA_DERIVE,         &flags[4], sizeof(CK_BBOOL) },
    };
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &pubKeyClass,  sizeof(pubKeyClass) },
        { CKA_KEY_TYPE, &keyType,      sizeof(keyType)     },
        { CKA_VALUE,    (CK_BYTE*)pub, pubLen              },
    };

    ret = funcList->C_CreateObject(session, tmpl,
        sizeof(tmpl) / sizeof(*tmpl), &obj);
    CHECK_CKR(ret, "HBS public key import without usage attributes");
    if (ret == CKR_OK) {
        ret = funcList->C_GetAttributeValue(session, obj, get,
            sizeof(get) / sizeof(*get));
        CHECK_CKR(ret, "HBS public key usage attributes");
    }
    if (ret == CKR_OK && (flags[0] != CK_FALSE || flags[1] != CK_TRUE ||
            flags[2] != CK_FALSE || flags[3] != CK_FALSE ||
            flags[4] != CK_FALSE)) {
        ret = CKR_GENERAL_ERROR;
        CHECK_CKR(ret, "HBS public key usage defaults");
    }
    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    return ret;
}

/* Import a raw public key and read CKA_VALUE back; it must round-trip byte
 * for byte (verify-only export path). */
static CK_RV hbs_getattr_value(CK_SESSION_HANDLE session, CK_KEY_TYPE keyType,
    const CK_BYTE* pub, CK_ULONG pubLen)
{
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_BYTE* out;
    CK_ATTRIBUTE valTmpl[] = { { CKA_VALUE, NULL, 0 } };
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &pubKeyClass,  sizeof(pubKeyClass) },
        { CKA_KEY_TYPE, &keyType,      sizeof(keyType)     },
        { CKA_VERIFY,   &ckTrue,       sizeof(ckTrue)      },
        { CKA_VALUE,    (CK_BYTE*)pub, pubLen              },
    };

    /* Size the read buffer to the key so every parameter set round-trips,
     * including SHA-512 sets whose public key exceeds a small fixed buffer. */
    out = (CK_BYTE*)malloc(pubLen);
    if (out == NULL)
        return CKR_HOST_MEMORY;

    ret = funcList->C_CreateObject(session, tmpl,
        sizeof(tmpl) / sizeof(*tmpl), &obj);
    CHECK_CKR(ret, "HBS getattr key import");
    /* Query length only first. */
    if (ret == CKR_OK) {
        ret = funcList->C_GetAttributeValue(session, obj, valTmpl, 1);
        CHECK_CKR(ret, "HBS CKA_VALUE length query");
    }
    if (ret == CKR_OK && valTmpl[0].ulValueLen != pubLen) {
        ret = CKR_GENERAL_ERROR;
        CHECK_CKR(ret, "HBS CKA_VALUE length mismatch");
    }
    if (ret == CKR_OK) {
        valTmpl[0].pValue = out;
        valTmpl[0].ulValueLen = pubLen;
        ret = funcList->C_GetAttributeValue(session, obj, valTmpl, 1);
        CHECK_CKR(ret, "HBS CKA_VALUE read");
    }
    if (ret == CKR_OK &&
            (valTmpl[0].ulValueLen != pubLen ||
             XMEMCMP(out, pub, pubLen) != 0)) {
        ret = CKR_GENERAL_ERROR;
        CHECK_CKR(ret, "HBS CKA_VALUE round-trip");
    }

    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    free(out);
    return ret;
}

/* GetMechanismInfo for an HBS verify mechanism must advertise CKF_VERIFY and
 * must not claim CKF_SIGN (verify-only build). */
static CK_RV hbs_mech_info(CK_MECHANISM_TYPE mechType)
{
    CK_RV ret;
    CK_MECHANISM_INFO info;

    XMEMSET(&info, 0, sizeof(info));
    ret = funcList->C_GetMechanismInfo(slot, mechType, &info);
    CHECK_CKR(ret, "HBS C_GetMechanismInfo");
    if (ret == CKR_OK && (info.flags & CKF_VERIFY) == 0) {
        ret = CKR_GENERAL_ERROR;
        CHECK_CKR(ret, "HBS mech info missing CKF_VERIFY");
    }
#ifdef WOLFPKCS11_LMS_PRIVATE
    if (mechType == CKM_HSS) {
        /* Sign-capable build: CKM_HSS advertises signing too. */
        if (ret == CKR_OK && (info.flags & CKF_SIGN) == 0) {
            ret = CKR_GENERAL_ERROR;
            CHECK_CKR(ret, "HSS mech info missing CKF_SIGN (sign build)");
        }
    }
    else
#endif
#ifdef WOLFPKCS11_XMSS_PRIVATE
    if (mechType == CKM_XMSS || mechType == CKM_XMSSMT) {
        if (ret == CKR_OK && (info.flags & CKF_SIGN) == 0) {
            ret = CKR_GENERAL_ERROR;
            CHECK_CKR(ret, "XMSS mech info missing CKF_SIGN (sign build)");
        }
    }
    else
#endif
    if (ret == CKR_OK && (info.flags & CKF_SIGN) != 0) {
        ret = CKR_GENERAL_ERROR;
        CHECK_CKR(ret, "HBS mech info unexpectedly claims CKF_SIGN");
    }
    return ret;
}

/* A public key created without CKA_VALUE is an incomplete template and must be
 * rejected rather than yielding an unusable object. */
static CK_RV hbs_empty_template_rejected(CK_SESSION_HANDLE session,
    CK_KEY_TYPE keyType)
{
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &pubKeyClass, sizeof(pubKeyClass) },
        { CKA_KEY_TYPE, &keyType,     sizeof(keyType)     },
        { CKA_VERIFY,   &ckTrue,      sizeof(ckTrue)      },
    };

    ret = funcList->C_CreateObject(session, tmpl,
        sizeof(tmpl) / sizeof(*tmpl), &obj);
    /* Also in a sign-capable build, where only keygen fills in empty keys. */
    CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
        "HBS empty-template public key rejected");
    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    return ret;
}

/* A truncated (wrong-length) raw public key must be rejected as a bad
 * attribute value, not surfaced as an internal failure. */
static CK_RV hbs_bad_pubkey_len(CK_SESSION_HANDLE session, CK_KEY_TYPE keyType,
    const CK_BYTE* pub, CK_ULONG pubLen)
{
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &pubKeyClass,  sizeof(pubKeyClass) },
        { CKA_KEY_TYPE, &keyType,      sizeof(keyType)     },
        { CKA_VERIFY,   &ckTrue,       sizeof(ckTrue)      },
        { CKA_VALUE,    (CK_BYTE*)pub, pubLen - 1          },
    };

    ret = funcList->C_CreateObject(session, tmpl,
        sizeof(tmpl) / sizeof(*tmpl), &obj);
    CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
        "HBS truncated public key rejected");
    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    return ret;
}
#endif /* WOLFPKCS11_LMS || WOLFPKCS11_XMSS */


#ifdef WOLFPKCS11_LMS

static CK_RV test_hss_verify_kat(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    return hbs_verify_kat(session, CKK_HSS, CKM_HSS,
        hss_kat_pub, sizeof(hss_kat_pub), hss_kat_sig, sizeof(hss_kat_sig));
}

static CK_RV test_hss_priv_import_rejected(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    return hbs_priv_import_rejected(session, CKK_HSS,
        hss_kat_pub, sizeof(hss_kat_pub));
}

static CK_RV test_hss_verify_only_no_keygen(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    return hbs_keygen_rejected(session, CKM_HSS_KEY_PAIR_GEN);
}

static CK_RV test_hss_pub_defaults(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    return hbs_pub_defaults(session, CKK_HSS, hss_kat_pub, sizeof(hss_kat_pub));
}

static CK_RV test_hss_getattr_value(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    return hbs_getattr_value(session, CKK_HSS,
        hss_kat_pub, sizeof(hss_kat_pub));
}

/* Read the LMS parameter attributes derived from the imported public key.
 * hss_kat_pub is a single-level (L1) tree with LMS type H5 and LMOTS W4. */
static CK_RV test_hss_getattr_params(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_ULONG levels = 0;
    CK_LMS_TYPE lmsType = 0;
    CK_LMOTS_TYPE lmotsType = 0;
    CK_KEY_TYPE hssKeyType = CKK_HSS;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &pubKeyClass,      sizeof(pubKeyClass)      },
        { CKA_KEY_TYPE, &hssKeyType,       sizeof(hssKeyType)       },
        { CKA_VERIFY,   &ckTrue,           sizeof(ckTrue)           },
        { CKA_VALUE,    (CK_BYTE*)hss_kat_pub, sizeof(hss_kat_pub)  },
    };
    CK_ATTRIBUTE q[] = {
        { CKA_HSS_LEVELS,     &levels,    sizeof(levels)    },
        { CKA_HSS_LMS_TYPE,   &lmsType,   sizeof(lmsType)   },
        { CKA_HSS_LMOTS_TYPE, &lmotsType, sizeof(lmotsType) },
    };

    ret = funcList->C_CreateObject(session, tmpl,
        sizeof(tmpl) / sizeof(*tmpl), &obj);
    CHECK_CKR(ret, "HSS params key import");
    if (ret == CKR_OK) {
        ret = funcList->C_GetAttributeValue(session, obj, q,
            sizeof(q) / sizeof(*q));
        CHECK_CKR(ret, "HSS params C_GetAttributeValue");
    }
    if (ret == CKR_OK && levels != 1) {
        ret = CKR_GENERAL_ERROR;
        CHECK_CKR(ret, "HSS CKA_HSS_LEVELS value");
    }
    if (ret == CKR_OK && lmsType != CKL_LMS_SHA256_M32_H5) {
        ret = CKR_GENERAL_ERROR;
        CHECK_CKR(ret, "HSS CKA_HSS_LMS_TYPE value");
    }
    if (ret == CKR_OK && lmotsType != CKL_LMOTS_SHA256_N32_W4) {
        ret = CKR_GENERAL_ERROR;
        CHECK_CKR(ret, "HSS CKA_HSS_LMOTS_TYPE value");
    }

    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    return ret;
}

/* Read the array-form HSS attributes and the keys-remaining state. hss_kat_pub
 * is a single-level (L1) tree, so each array has one entry equal to the scalar
 * top-level type; CKA_HSS_KEYS_REMAINING is a private-key/state property and is
 * unavailable on a verify-only public key. */
static CK_RV test_hss_getattr_array_params(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_ULONG lmsTypes[8];
    CK_ULONG lmotsTypes[8];
    CK_ULONG keysRemaining = 0;
    CK_KEY_TYPE hssKeyType = CKK_HSS;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &pubKeyClass,          sizeof(pubKeyClass) },
        { CKA_KEY_TYPE, &hssKeyType,           sizeof(hssKeyType)  },
        { CKA_VERIFY,   &ckTrue,               sizeof(ckTrue)      },
        { CKA_VALUE,    (CK_BYTE*)hss_kat_pub, sizeof(hss_kat_pub) },
    };
    CK_ATTRIBUTE qArrays[] = {
        { CKA_HSS_LMS_TYPES,   lmsTypes,   sizeof(lmsTypes)   },
        { CKA_HSS_LMOTS_TYPES, lmotsTypes, sizeof(lmotsTypes) },
    };
    CK_ATTRIBUTE qRemaining[] = {
        { CKA_HSS_KEYS_REMAINING, &keysRemaining, sizeof(keysRemaining) },
    };

    ret = funcList->C_CreateObject(session, tmpl,
        sizeof(tmpl) / sizeof(*tmpl), &obj);
    CHECK_CKR(ret, "HSS array-params key import");
    if (ret == CKR_OK) {
        ret = funcList->C_GetAttributeValue(session, obj, qArrays,
            sizeof(qArrays) / sizeof(*qArrays));
        CHECK_CKR(ret, "HSS array C_GetAttributeValue");
    }
    /* L1 tree: one CK_ULONG entry each, equal to the top-level H5 / W4 types. */
    if (ret == CKR_OK && (qArrays[0].ulValueLen != sizeof(CK_ULONG) ||
            lmsTypes[0] != CKL_LMS_SHA256_M32_H5)) {
        ret = CKR_GENERAL_ERROR;
        CHECK_CKR(ret, "HSS CKA_HSS_LMS_TYPES value");
    }
    if (ret == CKR_OK && (qArrays[1].ulValueLen != sizeof(CK_ULONG) ||
            lmotsTypes[0] != CKL_LMOTS_SHA256_N32_W4)) {
        ret = CKR_GENERAL_ERROR;
        CHECK_CKR(ret, "HSS CKA_HSS_LMOTS_TYPES value");
    }
    if (ret == CKR_OK) {
        /* Unavailable attribute: reported through ulValueLen, so the call's
         * return code is not asserted here. */
        (void)funcList->C_GetAttributeValue(session, obj, qRemaining, 1);
        if (qRemaining[0].ulValueLen != CK_UNAVAILABLE_INFORMATION) {
            ret = CKR_GENERAL_ERROR;
            CHECK_CKR(ret, "HSS CKA_HSS_KEYS_REMAINING unavailable");
        }
    }

    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    return ret;
}

/* CKA_HSS_LMS_TYPES / CKA_HSS_LMOTS_TYPES are read-only key-derived arrays and
 * CKA_HSS_KEYS_REMAINING is a private-key/state property. Setting a mismatched
 * or wrong-length array, or setting keys-remaining at all, must be rejected as
 * an invalid attribute value rather than silently accepted; setting the array
 * that matches the key (as read back) is accepted. Mirrors
 * test_xmss_paramset_setattr_rejected for the XMSS counterpart. */
static CK_RV test_hss_setattr_rejected(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_KEY_TYPE keyType = CKK_HSS;
    CK_ULONG keysRemaining = 10;
    CK_ULONG goodLms = CKL_LMS_SHA256_M32_H5;
    CK_ULONG badLms = CKL_LMS_SHA256_M32_H10;
    CK_ULONG twoLms[2];
    CK_ATTRIBUTE importTmpl[] = {
        { CKA_CLASS,    &pubKeyClass,          sizeof(pubKeyClass) },
        { CKA_KEY_TYPE, &keyType,              sizeof(keyType)     },
        { CKA_VERIFY,   &ckTrue,               sizeof(ckTrue)      },
        { CKA_VALUE,    (CK_BYTE*)hss_kat_pub, sizeof(hss_kat_pub) },
    };
    CK_ATTRIBUTE setKeysRemaining[] = {
        { CKA_HSS_KEYS_REMAINING, &keysRemaining, sizeof(keysRemaining) },
    };
    CK_ATTRIBUTE setBadArray[] = {
        { CKA_HSS_LMS_TYPES, &badLms, sizeof(badLms) },
    };
    CK_ATTRIBUTE setWrongLenArray[] = {
        { CKA_HSS_LMS_TYPES, twoLms, sizeof(twoLms) },
    };
    CK_ATTRIBUTE setGoodArray[] = {
        { CKA_HSS_LMS_TYPES, &goodLms, sizeof(goodLms) },
    };

    twoLms[0] = CKL_LMS_SHA256_M32_H5;
    twoLms[1] = CKL_LMS_SHA256_M32_H5;

    ret = funcList->C_CreateObject(session, importTmpl,
        sizeof(importTmpl) / sizeof(*importTmpl), &obj);
    CHECK_CKR(ret, "HSS import for set-attr test");

    /* Keys-remaining is a private-key/state property, not settable here. */
    if (ret == CKR_OK) {
        ret = funcList->C_SetAttributeValue(session, obj, setKeysRemaining, 1);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
            "HSS set CKA_HSS_KEYS_REMAINING rejected");
    }
    /* A per-level type that does not match the key is rejected. */
    if (ret == CKR_OK) {
        ret = funcList->C_SetAttributeValue(session, obj, setBadArray, 1);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
            "HSS set mismatched CKA_HSS_LMS_TYPES rejected");
    }
    /* An array whose length does not match the level count is rejected. */
    if (ret == CKR_OK) {
        ret = funcList->C_SetAttributeValue(session, obj, setWrongLenArray, 1);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
            "HSS set wrong-length CKA_HSS_LMS_TYPES rejected");
    }
    /* The array that matches the key (as read back) is accepted. */
    if (ret == CKR_OK) {
        ret = funcList->C_SetAttributeValue(session, obj, setGoodArray, 1);
        CHECK_CKR(ret, "HSS set matching CKA_HSS_LMS_TYPES accepted");
    }

    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    return ret;
}

static CK_RV test_hss_mech_info(void* args)
{
    (void)args;
    return hbs_mech_info(CKM_HSS);
}

static CK_RV test_hss_empty_template_rejected(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    return hbs_empty_template_rejected(session, CKK_HSS);
}

static CK_RV test_hss_bad_pubkey_len(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    return hbs_bad_pubkey_len(session, CKK_HSS,
        hss_kat_pub, sizeof(hss_kat_pub));
}

/* A structurally invalid public key of the correct length (here an unknown
 * top-level LMS type) must be rejected as a bad attribute value, not surface as
 * a function failure. Complements test_hss_bad_pubkey_len (wrong length). */
static CK_RV test_hss_bad_pubkey_value(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_KEY_TYPE keyType = CKK_HSS;
    CK_BYTE badPub[sizeof(hss_kat_pub)];
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &pubKeyClass, sizeof(pubKeyClass) },
        { CKA_KEY_TYPE, &keyType,     sizeof(keyType)     },
        { CKA_VERIFY,   &ckTrue,      sizeof(ckTrue)      },
        { CKA_VALUE,    badPub,       sizeof(badPub)      },
    };

    /* Corrupt the top-level LMS type (bytes 4..7) to an unknown value. */
    XMEMCPY(badPub, hss_kat_pub, sizeof(badPub));
    badPub[4] = 0xFF;
    badPub[5] = 0xFF;
    badPub[6] = 0xFF;
    badPub[7] = 0xFF;

    ret = funcList->C_CreateObject(session, tmpl,
        sizeof(tmpl) / sizeof(*tmpl), &obj);
    CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
        "HSS structurally invalid public key rejected");
    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    return ret;
}

/* Supplying the correct CKA_HSS_* parameter attributes on import must succeed;
 * supplying a wrong one must be rejected. hss_kat_pub is L1/H5/W4. */
static CK_RV test_hss_paramset_validate(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_KEY_TYPE keyType = CKK_HSS;
    CK_ULONG levels = 1;
    CK_LMS_TYPE lmsType = CKL_LMS_SHA256_M32_H5;
    CK_LMOTS_TYPE lmotsType = CKL_LMOTS_SHA256_N32_W4;
    CK_LMS_TYPE badLmsType = CKL_LMS_SHA256_M32_H10;
    CK_ATTRIBUTE good[] = {
        { CKA_CLASS,           &pubKeyClass,      sizeof(pubKeyClass)     },
        { CKA_KEY_TYPE,        &keyType,          sizeof(keyType)         },
        { CKA_VERIFY,          &ckTrue,           sizeof(ckTrue)          },
        { CKA_HSS_LEVELS,      &levels,           sizeof(levels)          },
        { CKA_HSS_LMS_TYPE,    &lmsType,          sizeof(lmsType)         },
        { CKA_HSS_LMOTS_TYPE,  &lmotsType,        sizeof(lmotsType)       },
        { CKA_VALUE,           (CK_BYTE*)hss_kat_pub, sizeof(hss_kat_pub) },
    };
    CK_ATTRIBUTE bad[] = {
        { CKA_CLASS,           &pubKeyClass,      sizeof(pubKeyClass)     },
        { CKA_KEY_TYPE,        &keyType,          sizeof(keyType)         },
        { CKA_VERIFY,          &ckTrue,           sizeof(ckTrue)          },
        { CKA_HSS_LMS_TYPE,    &badLmsType,       sizeof(badLmsType)      },
        { CKA_VALUE,           (CK_BYTE*)hss_kat_pub, sizeof(hss_kat_pub) },
    };

    ret = funcList->C_CreateObject(session, good,
        sizeof(good) / sizeof(*good), &obj);
    CHECK_CKR(ret, "HSS import with matching CKA_HSS_* params");
    if (obj != CK_INVALID_HANDLE) {
        funcList->C_DestroyObject(session, obj);
        obj = CK_INVALID_HANDLE;
    }
    if (ret == CKR_OK) {
        ret = funcList->C_CreateObject(session, bad,
            sizeof(bad) / sizeof(*bad), &obj);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
            "HSS import with mismatching CKA_HSS_LMS_TYPE rejected");
        if (obj != CK_INVALID_HANDLE)
            funcList->C_DestroyObject(session, obj);
    }
    return ret;
}

/* CKA_PARAMETER_SET carries the XMSS/XMSS^MT OID and does not apply to HSS
 * (CKK_HSS) keys, which use the CKA_HSS_* attributes instead. Supplying it on
 * an HSS object -- both on import and via C_SetAttributeValue -- must be
 * rejected rather than silently accepted as a no-op. */
static CK_RV test_hss_paramset_rejected(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_KEY_TYPE keyType = CKK_HSS;
    CK_ULONG paramSet = 1;
    CK_ATTRIBUTE setTmpl[] = {
        { CKA_PARAMETER_SET, &paramSet, sizeof(paramSet) },
    };
    CK_ATTRIBUTE badImport[] = {
        { CKA_CLASS,         &pubKeyClass,          sizeof(pubKeyClass) },
        { CKA_KEY_TYPE,      &keyType,              sizeof(keyType)     },
        { CKA_VERIFY,        &ckTrue,               sizeof(ckTrue)      },
        { CKA_PARAMETER_SET, &paramSet,             sizeof(paramSet)    },
        { CKA_VALUE,         (CK_BYTE*)hss_kat_pub, sizeof(hss_kat_pub) },
    };
    CK_ATTRIBUTE goodImport[] = {
        { CKA_CLASS,         &pubKeyClass,          sizeof(pubKeyClass) },
        { CKA_KEY_TYPE,      &keyType,              sizeof(keyType)     },
        { CKA_VERIFY,        &ckTrue,               sizeof(ckTrue)      },
        { CKA_VALUE,         (CK_BYTE*)hss_kat_pub, sizeof(hss_kat_pub) },
    };

    /* CKA_PARAMETER_SET in the import template must be rejected. */
    ret = funcList->C_CreateObject(session, badImport,
        sizeof(badImport) / sizeof(*badImport), &obj);
    CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
        "HSS import with CKA_PARAMETER_SET rejected");
    if (obj != CK_INVALID_HANDLE) {
        funcList->C_DestroyObject(session, obj);
        obj = CK_INVALID_HANDLE;
    }

    /* Setting CKA_PARAMETER_SET on a valid HSS object must be rejected too. */
    if (ret == CKR_OK) {
        ret = funcList->C_CreateObject(session, goodImport,
            sizeof(goodImport) / sizeof(*goodImport), &obj);
        CHECK_CKR(ret, "HSS import for CKA_PARAMETER_SET set-attr test");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_SetAttributeValue(session, obj, setTmpl, 1);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
            "HSS C_SetAttributeValue CKA_PARAMETER_SET rejected");
    }

    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    return ret;
}

/* A re-import via C_SetAttributeValue is rejected because key material is
 * read-only after creation, and the existing key stays usable. */
static CK_RV test_hss_reimport_atomic(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_MECHANISM mech;
    CK_KEY_TYPE keyType = CKK_HSS;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &pubKeyClass,          sizeof(pubKeyClass) },
        { CKA_KEY_TYPE, &keyType,              sizeof(keyType)     },
        { CKA_VERIFY,   &ckTrue,               sizeof(ckTrue)      },
        { CKA_VALUE,    (CK_BYTE*)hss_kat_pub, sizeof(hss_kat_pub) },
    };
    /* A truncated public key is an invalid re-import value. */
    CK_ATTRIBUTE badVal[] = {
        { CKA_VALUE, (CK_BYTE*)hss_kat_pub, sizeof(hss_kat_pub) - 1 },
    };

    mech.mechanism = CKM_HSS;
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;

    ret = funcList->C_CreateObject(session, tmpl,
        sizeof(tmpl) / sizeof(*tmpl), &obj);
    CHECK_CKR(ret, "HSS key import for re-import test");
    if (ret == CKR_OK) {
        ret = funcList->C_SetAttributeValue(session, obj, badVal, 1);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_READ_ONLY,
            "HSS re-import of invalid CKA_VALUE rejected");
    }
    if (ret == CKR_OK) {
        /* The failed re-import must leave the original key usable. */
        ret = funcList->C_VerifyInit(session, &mech, obj);
        CHECK_CKR(ret, "HSS C_VerifyInit after failed re-import");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_Verify(session, hbs_kat_msg, HBS_KAT_MSG_LEN,
            (CK_BYTE*)hss_kat_sig, sizeof(hss_kat_sig));
        CHECK_CKR(ret, "HSS verify after failed re-import");
    }

    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    return ret;
}

#ifdef WOLFPKCS11_XMSS
/* CKM_HSS must reject a key whose type is not CKK_HSS. Pair it with an XMSS
 * public key so C_VerifyInit's HSS mechanism/key-type guard is exercised
 * directly (the cross-scheme counterpart of test_xmss_wrong_mech_keytype). */
static CK_RV test_hss_wrong_mech_keytype(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_MECHANISM mech;
    CK_KEY_TYPE xmssKeyType = CKK_XMSS;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &pubKeyClass,           sizeof(pubKeyClass)  },
        { CKA_KEY_TYPE, &xmssKeyType,           sizeof(xmssKeyType)  },
        { CKA_VERIFY,   &ckTrue,                sizeof(ckTrue)       },
        { CKA_VALUE,    (CK_BYTE*)xmss_kat_pub, sizeof(xmss_kat_pub) },
    };

    mech.mechanism = CKM_HSS;
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;

    ret = funcList->C_CreateObject(session, tmpl,
        sizeof(tmpl) / sizeof(*tmpl), &obj);
    CHECK_CKR(ret, "XMSS key import for HSS wrong-mech test");
    if (ret == CKR_OK) {
        ret = funcList->C_VerifyInit(session, &mech, obj);
        CHECK_CKR_FAIL(ret, CKR_KEY_TYPE_INCONSISTENT,
            "CKM_HSS mechanism rejects XMSS key");
    }

    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    return ret;
}
#endif /* WOLFPKCS11_XMSS */
#endif /* WOLFPKCS11_LMS */


#ifdef WOLFPKCS11_XMSS

static CK_RV test_xmss_verify_kat(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    return hbs_verify_kat(session, CKK_XMSS, CKM_XMSS,
        xmss_kat_pub, sizeof(xmss_kat_pub), xmss_kat_sig, sizeof(xmss_kat_sig));
}

static CK_RV test_xmssmt_verify_kat(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    return hbs_verify_kat(session, CKK_XMSSMT, CKM_XMSSMT,
        xmssmt_kat_pub, sizeof(xmssmt_kat_pub),
        xmssmt_kat_sig, sizeof(xmssmt_kat_sig));
}

static CK_RV test_xmss_priv_import_rejected(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    return hbs_priv_import_rejected(session, CKK_XMSS,
        xmss_kat_pub, sizeof(xmss_kat_pub));
}

static CK_RV test_xmss_verify_only_no_keygen(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    return hbs_keygen_rejected(session, CKM_XMSS_KEY_PAIR_GEN);
}

static CK_RV test_xmss_pub_defaults(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    return hbs_pub_defaults(session, CKK_XMSS, xmss_kat_pub,
        sizeof(xmss_kat_pub));
}

static CK_RV test_xmss_getattr_value(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    return hbs_getattr_value(session, CKK_XMSS,
        xmss_kat_pub, sizeof(xmss_kat_pub));
}

static CK_RV test_xmssmt_getattr_value(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    return hbs_getattr_value(session, CKK_XMSSMT,
        xmssmt_kat_pub, sizeof(xmssmt_kat_pub));
}

static CK_RV test_xmss_mech_info(void* args)
{
    (void)args;
    return hbs_mech_info(CKM_XMSS);
}

/* The keygen mechanisms exist only in a sign-capable build. */
static CK_RV test_xmss_kg_mech_info(void* args)
{
    CK_RV ret = CKR_OK;
    CK_RV rv;
    CK_MECHANISM_INFO info;
    CK_MECHANISM_TYPE mechs[] = { CKM_XMSS_KEY_PAIR_GEN,
                                  CKM_XMSSMT_KEY_PAIR_GEN };
    int i;

    (void)args;
    for (i = 0; ret == CKR_OK && i < 2; i++) {
        XMEMSET(&info, 0, sizeof(info));
        rv = funcList->C_GetMechanismInfo(slot, mechs[i], &info);
#ifdef WOLFPKCS11_XMSS_PRIVATE
        CHECK_CKR(rv, "XMSS keygen mechanism info");
        if (rv == CKR_OK && info.flags != CKF_GENERATE_KEY_PAIR) {
            rv = CKR_GENERAL_ERROR;
            CHECK_CKR(rv, "XMSS keygen mechanism flags");
        }
#else
        CHECK_CKR_FAIL(rv, CKR_MECHANISM_INVALID,
            "XMSS keygen mechanism in a verify-only build");
#endif
        ret = rv;
    }
    return ret;
}

static CK_RV test_xmssmt_mech_info(void* args)
{
    (void)args;
    return hbs_mech_info(CKM_XMSSMT);
}

static CK_RV test_xmss_empty_template_rejected(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    return hbs_empty_template_rejected(session, CKK_XMSS);
}

static CK_RV test_xmss_bad_pubkey_len(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    return hbs_bad_pubkey_len(session, CKK_XMSS,
        xmss_kat_pub, sizeof(xmss_kat_pub));
}

/* A public key of the right length with an unknown parameter-set OID. */
static CK_RV test_xmss_bad_pubkey_value(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_KEY_TYPE keyType = CKK_XMSS;
    CK_BYTE badPub[sizeof(xmss_kat_pub)];
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &pubKeyClass, sizeof(pubKeyClass) },
        { CKA_KEY_TYPE, &keyType,     sizeof(keyType)     },
        { CKA_VERIFY,   &ckTrue,      sizeof(ckTrue)      },
        { CKA_VALUE,    badPub,       sizeof(badPub)      },
    };

    XMEMCPY(badPub, xmss_kat_pub, sizeof(badPub));
    badPub[0] = 0xFF;
    badPub[1] = 0xFF;
    badPub[2] = 0xFF;
    badPub[3] = 0xFF;

    ret = funcList->C_CreateObject(session, tmpl,
        sizeof(tmpl) / sizeof(*tmpl), &obj);
    CHECK_CKR_FAIL(ret, CKR_PARAMETER_SET_NOT_SUPPORTED,
        "XMSS public key with an unknown OID rejected");
    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    return ret;
}

/* A key created as CKK_XMSS must be rejected by the XMSS^MT mechanism:
 * C_VerifyInit enforces the mechanism/key-type pairing. See
 * test_hss_wrong_mech_keytype for the HSS counterpart. */
static CK_RV test_xmss_wrong_mech_keytype(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_MECHANISM mech;
    CK_KEY_TYPE xmssKeyType = CKK_XMSS;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &pubKeyClass,          sizeof(pubKeyClass)     },
        { CKA_KEY_TYPE, &xmssKeyType,          sizeof(xmssKeyType)     },
        { CKA_VERIFY,   &ckTrue,               sizeof(ckTrue)          },
        { CKA_VALUE,    (CK_BYTE*)xmss_kat_pub, sizeof(xmss_kat_pub)   },
    };

    mech.mechanism = CKM_XMSSMT;
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;

    ret = funcList->C_CreateObject(session, tmpl,
        sizeof(tmpl) / sizeof(*tmpl), &obj);
    CHECK_CKR(ret, "XMSS key import for wrong-mech test");
    if (ret == CKR_OK) {
        ret = funcList->C_VerifyInit(session, &mech, obj);
        CHECK_CKR_FAIL(ret, CKR_KEY_TYPE_INCONSISTENT,
            "XMSSMT mechanism rejects XMSS key");
    }

    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    return ret;
}

/* CKA_PARAMETER_SET (the XMSS OID) on import must match the public key: the
 * matching OID succeeds and round-trips on read-back; a wrong OID is rejected.
 * xmss_kat_pub carries OID 0x00000001 in its leading bytes. */
static CK_RV test_xmss_paramset(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_KEY_TYPE keyType = CKK_XMSS;
    CK_ULONG oid = 1;
    CK_ULONG badOid = 2;
    CK_ULONG readOid = 0;
    CK_ATTRIBUTE q[] = { { CKA_PARAMETER_SET, &readOid, sizeof(readOid) } };
    CK_ATTRIBUTE good[] = {
        { CKA_CLASS,         &pubKeyClass,          sizeof(pubKeyClass)   },
        { CKA_KEY_TYPE,      &keyType,              sizeof(keyType)       },
        { CKA_VERIFY,        &ckTrue,               sizeof(ckTrue)        },
        { CKA_PARAMETER_SET, &oid,                  sizeof(oid)           },
        { CKA_VALUE,         (CK_BYTE*)xmss_kat_pub, sizeof(xmss_kat_pub) },
    };
    CK_ATTRIBUTE bad[] = {
        { CKA_CLASS,         &pubKeyClass,          sizeof(pubKeyClass)   },
        { CKA_KEY_TYPE,      &keyType,              sizeof(keyType)       },
        { CKA_VERIFY,        &ckTrue,               sizeof(ckTrue)        },
        { CKA_PARAMETER_SET, &badOid,               sizeof(badOid)        },
        { CKA_VALUE,         (CK_BYTE*)xmss_kat_pub, sizeof(xmss_kat_pub) },
    };

    ret = funcList->C_CreateObject(session, good,
        sizeof(good) / sizeof(*good), &obj);
    CHECK_CKR(ret, "XMSS import with matching CKA_PARAMETER_SET");
    if (ret == CKR_OK) {
        ret = funcList->C_GetAttributeValue(session, obj, q, 1);
        CHECK_CKR(ret, "XMSS CKA_PARAMETER_SET read-back");
    }
    if (ret == CKR_OK && (q[0].ulValueLen != sizeof(readOid) || readOid != 1)) {
        ret = CKR_GENERAL_ERROR;
        CHECK_CKR(ret, "XMSS CKA_PARAMETER_SET value");
    }
    if (obj != CK_INVALID_HANDLE) {
        funcList->C_DestroyObject(session, obj);
        obj = CK_INVALID_HANDLE;
    }
    if (ret == CKR_OK) {
        ret = funcList->C_CreateObject(session, bad,
            sizeof(bad) / sizeof(*bad), &obj);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_VALUE_INVALID,
            "XMSS import with mismatching CKA_PARAMETER_SET rejected");
        if (obj != CK_INVALID_HANDLE)
            funcList->C_DestroyObject(session, obj);
    }
    return ret;
}

/* CKA_PARAMETER_SET on an existing XMSS object is derived from the key, not an
 * independently settable value. A C_SetAttributeValue supplying a wrong OID
 * (with or without CKA_VALUE) must be rejected rather than silently accepted,
 * and the key-derived value must be left unchanged. The import path validates
 * the OID against the key, so a lone CKA_PARAMETER_SET (no CKA_VALUE) is
 * rejected too. xmss_kat_pub carries OID 1. */
static CK_RV test_xmss_paramset_setattr_rejected(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;
    CK_RV ret;
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_KEY_TYPE keyType = CKK_XMSS;
    CK_ULONG badOid = 2;
    CK_ULONG readOid = 0;
    CK_ATTRIBUTE q[] = { { CKA_PARAMETER_SET, &readOid, sizeof(readOid) } };
    CK_ATTRIBUTE importTmpl[] = {
        { CKA_CLASS,    &pubKeyClass,          sizeof(pubKeyClass)  },
        { CKA_KEY_TYPE, &keyType,              sizeof(keyType)      },
        { CKA_VERIFY,   &ckTrue,               sizeof(ckTrue)       },
        { CKA_VALUE,    (CK_BYTE*)xmss_kat_pub, sizeof(xmss_kat_pub) },
    };
    CK_ATTRIBUTE setBadOnly[] = {
        { CKA_PARAMETER_SET, &badOid, sizeof(badOid) },
    };
    CK_ATTRIBUTE setBadWithVal[] = {
        { CKA_PARAMETER_SET, &badOid,               sizeof(badOid)       },
        { CKA_VALUE,         (CK_BYTE*)xmss_kat_pub, sizeof(xmss_kat_pub) },
    };

    ret = funcList->C_CreateObject(session, importTmpl,
        sizeof(importTmpl) / sizeof(*importTmpl), &obj);
    CHECK_CKR(ret, "XMSS import for set-attr test");

    /* A wrong OID via C_SetAttributeValue must be rejected, not a no-op. */
    if (ret == CKR_OK) {
        ret = funcList->C_SetAttributeValue(session, obj, setBadOnly, 1);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_READ_ONLY,
            "XMSS set wrong CKA_PARAMETER_SET rejected");
    }
    if (ret == CKR_OK) {
        ret = funcList->C_SetAttributeValue(session, obj, setBadWithVal, 2);
        CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_READ_ONLY,
            "XMSS set wrong CKA_PARAMETER_SET + value rejected");
    }
    /* The key-derived OID must be unchanged by the rejected sets. */
    if (ret == CKR_OK) {
        ret = funcList->C_GetAttributeValue(session, obj, q, 1);
        CHECK_CKR(ret, "XMSS CKA_PARAMETER_SET read-back after rejected set");
    }
    if (ret == CKR_OK && (q[0].ulValueLen != sizeof(readOid) || readOid != 1)) {
        ret = CKR_GENERAL_ERROR;
        CHECK_CKR(ret, "XMSS CKA_PARAMETER_SET unchanged after rejected set");
    }

    if (obj != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, obj);
    return ret;
}
#endif /* WOLFPKCS11_XMSS */


#if defined(WOLFPKCS11_PKCS11_V3_2) && !defined(WOLFPKCS11_NO_STORE) && \
    (defined(WOLFPKCS11_MLDSA) || defined(WOLFPKCS11_MLKEM))
static CK_RV pqc_attrs_logged_out(CK_SESSION_HANDLE session,
                                  CK_MECHANISM_TYPE genMech, CK_ULONG paramSet,
                                  CK_ATTRIBUTE_TYPE useAttr,
                                  CK_MECHANISM_TYPE useMech)
{
    CK_RV ret;
    CK_RV loginRet;
    CK_BBOOL ckFalse = CK_FALSE;
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { genMech, NULL, 0 };
    CK_MECHANISM opMech = { useMech, NULL, 0 };
    CK_ULONG gotSet = 0;
    CK_BYTE value[64];
    CK_ATTRIBUTE setAttr = { CKA_PARAMETER_SET, &gotSet, sizeof(gotSet) };
    CK_ATTRIBUTE valueAttr = { CKA_VALUE, value, sizeof(value) };
    CK_ATTRIBUTE seedAttr = { CKA_SEED, NULL, 0 };
    CK_ATTRIBUTE pubTmpl[] = {
        { CKA_PARAMETER_SET, &paramSet, sizeof(paramSet) },
        { CKA_TOKEN,         &ckTrue,   sizeof(ckTrue)   },
    };
    CK_ATTRIBUTE privTmpl[] = {
        { useAttr,         &ckTrue,  sizeof(ckTrue)  },
        { CKA_PRIVATE,     &ckFalse, sizeof(ckFalse) },
        { CKA_SENSITIVE,   &ckFalse, sizeof(ckFalse) },
        { CKA_EXTRACTABLE, &ckTrue,  sizeof(ckTrue)  },
        { CKA_TOKEN,       &ckTrue,  sizeof(ckTrue)  },
    };

    if (userPinLen == 0)
        return CKR_SKIPPED;

    ret = funcList->C_GenerateKeyPair(session, &mech, pubTmpl,
                                      sizeof(pubTmpl) / sizeof(*pubTmpl),
                                      privTmpl,
                                      sizeof(privTmpl) / sizeof(*privTmpl),
                                      &pub, &priv);
    CHECK_CKR(ret, "Generate public token key pair");
    if (ret == CKR_OK) {
        ret = funcList->C_Logout(session);
        CHECK_CKR(ret, "Logout");
        if (ret == CKR_OK) {
            ret = funcList->C_GetAttributeValue(session, priv, &valueAttr, 1);
            CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_SENSITIVE,
                           "Private key value after logout");
            if (ret == CKR_OK) {
                ret = funcList->C_GetAttributeValue(session, priv, &setAttr,
                                                    1);
                CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_SENSITIVE,
                               "Private key parameter set after logout");
            }
            if (ret == CKR_OK) {
                ret = funcList->C_GetAttributeValue(session, priv, &seedAttr,
                                                    1);
                CHECK_CKR_FAIL(ret, CKR_ATTRIBUTE_SENSITIVE,
                               "Private key seed after logout");
            }
            if (ret == CKR_OK) {
                setAttr.ulValueLen = sizeof(gotSet);
                ret = funcList->C_GetAttributeValue(session, pub, &setAttr, 1);
                CHECK_CKR(ret, "Public key parameter set after logout");
                CHECK_COND(ret != CKR_OK || gotSet == paramSet, ret,
                           "Public key parameter set value after logout");
            }
            if (ret == CKR_OK && useAttr == CKA_SIGN) {
                ret = funcList->C_SignInit(session, &opMech, priv);
                CHECK_CKR_FAIL(ret, CKR_USER_NOT_LOGGED_IN,
                               "Sign with private key after logout");
            }
#ifdef WOLFPKCS11_MLKEM
            if (ret == CKR_OK && useAttr == CKA_DECAPSULATE) {
                CK_FUNCTION_LIST_3_2* funcListExt =
                    (CK_FUNCTION_LIST_3_2*)funcList;
                CK_OBJECT_HANDLE secret = CK_INVALID_HANDLE;
                CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
                CK_KEY_TYPE genericType = CKK_GENERIC_SECRET;
                CK_BYTE ct[WC_ML_KEM_512_CIPHER_TEXT_SIZE];
                CK_ATTRIBUTE secretTmpl[] = {
                    { CKA_CLASS,    &secretClass, sizeof(secretClass) },
                    { CKA_KEY_TYPE, &genericType, sizeof(genericType) },
                };

                XMEMSET(ct, 0, sizeof(ct));
                ret = funcListExt->C_DecapsulateKey(session, &opMech, priv,
                          secretTmpl, sizeof(secretTmpl) / sizeof(*secretTmpl),
                          ct, sizeof(ct), &secret);
                CHECK_CKR_FAIL(ret, CKR_USER_NOT_LOGGED_IN,
                               "Decapsulate with private key after logout");
            }
#endif
            loginRet = funcList->C_Login(session, CKU_USER, userPin,
                                         userPinLen);
            CHECK_CKR(loginRet, "Login again");
            if (ret == CKR_OK)
                ret = loginRet;
        }
    }
    if (priv != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, priv);
    if (pub != CK_INVALID_HANDLE)
        funcList->C_DestroyObject(session, pub);

    return ret;
}

#ifdef WOLFPKCS11_MLDSA
static CK_RV test_mldsa_attrs_logged_out(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;

    return pqc_attrs_logged_out(session, CKM_ML_DSA_KEY_PAIR_GEN,
                                CKP_ML_DSA_44, CKA_SIGN, CKM_ML_DSA);
}
#endif

#ifdef WOLFPKCS11_MLKEM
static CK_RV test_mlkem_attrs_logged_out(void* args)
{
    CK_SESSION_HANDLE session = *(CK_SESSION_HANDLE*)args;

    return pqc_attrs_logged_out(session, CKM_ML_KEM_KEY_PAIR_GEN,
                                CKP_ML_KEM_512, CKA_DECAPSULATE,
                                CKM_ML_KEM);
}
#endif
#endif

static TEST_FUNC testFunc[] = {
    PKCS11TEST_FUNC_NO_INIT_DECL(test_get_interface_list),
    PKCS11TEST_FUNC_NO_INIT_DECL(test_get_interface),
    PKCS11TEST_FUNC_TOKEN_DECL(test_get_info),
    PKCS11TEST_FUNC_SESS_DECL(test_function_not_supported),
#ifdef WOLFPKCS11_PKCS11_V3_2
#ifdef WOLFPKCS11_MLDSA
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_gen_keys),
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_unsupported_param_set),
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_gen_keys_no_param_set),
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_gen_keys_pub_seed),
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_gen_keys_priv_seed),
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_gen_keys_value),
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_gen_keys_priv_param_set),
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_gen_keys_id),
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_gen_keys_token),
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_token_keys),
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_sig_fail),
#ifndef NO_SHA256
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_prehash_codes),
#endif
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_create_invalid),
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_fixed_keys_expanded),
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_fixed_keys_seed),
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_fixed_keys_both),
    PKCS11TEST_FUNC_SESS_DECL(test_copy_object_mldsa_key),
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_priv_value_sensitive),
#ifndef WOLFPKCS11_NO_STORE
    PKCS11TEST_FUNC_SESS_DECL(test_mldsa_attrs_logged_out),
#endif
#endif
#ifdef WOLFPKCS11_MLKEM
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_gen_keys),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_unsupported_param_set),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_gen_keys_no_param_set),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_gen_keys_pub_seed),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_gen_keys_priv_seed),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_gen_keys_value),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_gen_keys_priv_param_set),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_gen_keys_768),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_gen_keys_1024),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_copy_locked_key),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_gen_keys_id),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_gen_keys_token),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_token_keys),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_fixed_keys),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_fixed_keys_seed),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_fixed_keys_seed_both),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_seed_invalid),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_create_invalid),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_encap_decap_fail),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_bad_mech_params),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_secret_template_type),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_secret_template_value),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_secret_value_len),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_key_validation),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_initial_states),
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_encap_decap_not_permitted),
    PKCS11TEST_FUNC_SESS_DECL(test_copy_object_mlkem_key),
#if defined(WOLFPKCS11_CONCATENATE) && defined(HAVE_ECC) && \
    defined(WOLFPKCS11_HKDF) && !defined(NO_HMAC)
    PKCS11TEST_FUNC_SESS_DECL(test_concatenate_hybrid_agreement),
#endif
#ifndef WOLFPKCS11_NO_STORE
    PKCS11TEST_FUNC_SESS_DECL(test_mlkem_attrs_logged_out),
#endif
#endif
#ifdef WOLFPKCS11_LMS
    PKCS11TEST_FUNC_SESS_DECL(test_hss_verify_kat),
    PKCS11TEST_FUNC_SESS_DECL(test_hss_priv_import_rejected),
    PKCS11TEST_FUNC_SESS_DECL(test_hss_verify_only_no_keygen),
    PKCS11TEST_FUNC_SESS_DECL(test_hss_getattr_value),
    PKCS11TEST_FUNC_SESS_DECL(test_hss_pub_defaults),
    PKCS11TEST_FUNC_SESS_DECL(test_hss_getattr_params),
    PKCS11TEST_FUNC_SESS_DECL(test_hss_getattr_array_params),
    PKCS11TEST_FUNC_SESS_DECL(test_hss_setattr_rejected),
    PKCS11TEST_FUNC_SESS_DECL(test_hss_mech_info),
    PKCS11TEST_FUNC_SESS_DECL(test_hss_empty_template_rejected),
    PKCS11TEST_FUNC_SESS_DECL(test_hss_bad_pubkey_len),
    PKCS11TEST_FUNC_SESS_DECL(test_hss_bad_pubkey_value),
    PKCS11TEST_FUNC_SESS_DECL(test_hss_paramset_validate),
    PKCS11TEST_FUNC_SESS_DECL(test_hss_paramset_rejected),
    PKCS11TEST_FUNC_SESS_DECL(test_hss_reimport_atomic),
#endif
#ifdef WOLFPKCS11_XMSS
    PKCS11TEST_FUNC_SESS_DECL(test_xmss_verify_kat),
    PKCS11TEST_FUNC_SESS_DECL(test_xmssmt_verify_kat),
    PKCS11TEST_FUNC_SESS_DECL(test_xmss_priv_import_rejected),
    PKCS11TEST_FUNC_SESS_DECL(test_xmss_verify_only_no_keygen),
    PKCS11TEST_FUNC_SESS_DECL(test_xmss_getattr_value),
    PKCS11TEST_FUNC_SESS_DECL(test_xmss_pub_defaults),
    PKCS11TEST_FUNC_SESS_DECL(test_xmssmt_getattr_value),
    PKCS11TEST_FUNC_SESS_DECL(test_xmss_mech_info),
    PKCS11TEST_FUNC_SESS_DECL(test_xmssmt_mech_info),
    PKCS11TEST_FUNC_SESS_DECL(test_xmss_kg_mech_info),
    PKCS11TEST_FUNC_SESS_DECL(test_xmss_empty_template_rejected),
    PKCS11TEST_FUNC_SESS_DECL(test_xmss_bad_pubkey_len),
    PKCS11TEST_FUNC_SESS_DECL(test_xmss_bad_pubkey_value),
    PKCS11TEST_FUNC_SESS_DECL(test_xmss_wrong_mech_keytype),
    PKCS11TEST_FUNC_SESS_DECL(test_xmss_paramset),
    PKCS11TEST_FUNC_SESS_DECL(test_xmss_paramset_setattr_rejected),
#endif
#if defined(WOLFPKCS11_LMS) && defined(WOLFPKCS11_XMSS)
    PKCS11TEST_FUNC_SESS_DECL(test_hss_wrong_mech_keytype),
#endif
#endif
};
static int testFuncCnt = sizeof(testFunc) / sizeof(*testFunc);

static CK_RV pkcs11_test(int slotId, int setPin, int onlySet, int closeDl)
{
    CK_RV ret;
    int i;
    int attempted = 0, passed = 0, skipped = 0;
    int inited = 0;

    /* Set it global. */
    slot = slotId;

    /* Do tests before library initialization. */
    ret = run_tests(testFunc, testFuncCnt, onlySet, 0);

    /* Initialize library. */
    if (ret == CKR_OK)
        ret = pkcs11_lib_init();

    /* Do tests after library initialization but without SO PIN. */
    if (ret == CKR_OK) {
        inited = 1;
        ret = run_tests(testFunc, testFuncCnt, onlySet, TEST_FLAG_INIT);
    }

    if (ret == CKR_OK)
        ret = pkcs11_init_token();

    /* Do tests after library initialization but without session. */
    if (ret == CKR_OK) {
        ret = run_tests(testFunc, testFuncCnt, onlySet, TEST_FLAG_INIT |
                                                               TEST_FLAG_TOKEN);
    }

    /* Set user PIN. */
    if (ret == CKR_OK) {
        if (setPin)
            ret = pkcs11_set_user_pin(slotId);
    }
    /* Do tests with session. */
    if (ret == CKR_OK) {
        ret = run_tests(testFunc, testFuncCnt, onlySet, TEST_FLAG_INIT |
                                           TEST_FLAG_TOKEN | TEST_FLAG_SESSION);
    }

    /* Check for pass and fail. */
    for (i = 0; i < testFuncCnt; i++) {
        if (testFunc[i].attempted) {
            attempted++;
            if (testFunc[i].ret == CKR_SKIPPED) {
                skipped++;
            }
            else if (testFunc[i].ret != CKR_OK) {
#ifdef DEBUG_WOLFPKCS11
                if (ret == CKR_OK)
                    fprintf(stderr, "\nFAILED tests:\n");
                fprintf(stderr, "%d: %s\n", i + 1, testFunc[i].name);
#endif
                ret = testFunc[i].ret;
            }
            else
                passed++;
        }
    }
    fprintf(stderr, "Result: attempted: %d, passed: %d", attempted, passed);
    if (skipped != 0) {
        fprintf(stderr, ", skipped %d", skipped);
    }
    fprintf(stderr, "\n");
    if (ret == CKR_OK)
        fprintf(stderr, "Success\n");
    else
        fprintf(stderr, "Failures\n");

    if (inited)
        pkcs11_final(closeDl);

    return ret;
}


static CK_RV pkcs11_init(const char* library)
{
    CK_RV ret = CKR_OK;

    (void) library;

#ifndef HAVE_PKCS11_STATIC
    dlib = dlopen(library, RTLD_NOW | RTLD_LOCAL);
    if (dlib == NULL) {
        fprintf(stderr, "dlopen error: %s\n", dlerror());
        ret = -1;
    }

#ifdef DEBUG_WOLFPKCS11
    wolfPKCS11_Debugging_On_fp = (void (*)(void))dlsym(dlib,
                                                    "wolfPKCS11_Debugging_On");
    wolfPKCS11_Debugging_Off_fp = (void (*)(void))dlsym(dlib,
                                                "wolfPKCS11_Debugging_Off");
    /* These functions are optional, so don't fail if they're not found */
#endif

#endif

    return ret;
}

#endif /* WOLFPKCS11_PKCS11_V3_0 */

/* Display the usage options of the benchmark program. */
static void Usage(void)
{
    printf("pkcs11v3test\n");
    printf("-?                 Help, print this usage\n");
    printf("-lib <file>        PKCS#11 library to test\n");
    printf("-slot <num>        Slot number to use\n");
    printf("-token <string>    Name of token\n");
    printf("-soPin <string>    Security Officer PIN\n");
    printf("-userPin <string>  User PIN\n");
    printf("-no-close          Do not close the PKCS#11 library before exit\n");
    printf("-list              List all tests that can be run\n");
    UnitUsage();
    printf("<num>              Test case number to try\n");
}

#ifndef NO_MAIN_DRIVER
int main(int argc, char* argv[])
#else
int pkcs11v3test_test(int argc, char* argv[])
#endif
{
#ifdef WOLFPKCS11_PKCS11_V3_0
    int ret;
    CK_RV rv;
    int slotId = WOLFPKCS11_DLL_SLOT;
    const char* libName = WOLFPKCS11_DLL_FILENAME;
    int setPin = 1;
    int testCase;
    int onlySet = 0;
    int closeDl = 1;
    int i;

#ifndef WOLFPKCS11_NO_ENV
    XSETENV("WOLFPKCS11_TOKEN_PATH", "./store/pkcs11v3test", 1);
#endif

    argc--;
    argv++;
    while (argc > 0) {
        if (string_matches(*argv, "-?")) {
            Usage();
            return 0;
        }
        UNIT_PARSE_ARGS(argc, argv)
        else if (string_matches(*argv, "-lib")) {
            argc--;
            argv++;
            if (argc == 0) {
                fprintf(stderr, "Library name not supplied\n");
                return 1;
            }
            libName = *argv;
        }
        else if (string_matches(*argv, "-case")) {
            argc--;
            argv++;
            if (argc == 0) {
                fprintf(stderr, "Test case number not supplied\n");
                return 1;
            }
            testCase = atoi(*argv);
            if (testCase <= 0 || testCase > testFuncCnt) {
                fprintf(stderr, "Test case out of range: %s\n", *argv);
                return 1;
            }
            testFunc[testCase - 1].run = 1;
            onlySet = 1;
        }
        else if (string_matches(*argv, "-token")) {
            argc--;
            argv++;
            if (argc == 0) {
                fprintf(stderr, "Token name not supplied\n");
                return 1;
            }
            tokenName = *argv;
        }
        else if (string_matches(*argv, "-soPin")) {
            argc--;
            argv++;
            if (argc == 0) {
                fprintf(stderr, "SO PIN not supplied\n");
                return 1;
            }
            soPin = (byte*)*argv;
            soPinLen = (int)XSTRLEN((const char*)soPin);
        }
        else if (string_matches(*argv, "-userPin")) {
            argc--;
            argv++;
            if (argc == 0) {
                fprintf(stderr, "User PIN not supplied\n");
                return 1;
            }
            userPin = (byte*)*argv;
        }
        else if (string_matches(*argv, "-no-close")) {
            closeDl = 0;
        }
        else if (string_matches(*argv, "-list")) {
            for (i = 0; i < testFuncCnt; i++)
                fprintf(stderr, "%d: %s\n", i + 1, testFunc[i].name);
            return 0;
        }
        else if (isdigit((unsigned char)argv[0][0])) {
            testCase = atoi(*argv);
            if (testCase <= 0 || testCase > testFuncCnt) {
                fprintf(stderr, "Test case out of range: %s\n", *argv);
                return 1;
            }
            testFunc[testCase - 1].run = 1;
            onlySet = 1;
        }
        else {
            for (i = 0; i < testFuncCnt; i++) {
                if (string_matches(*argv, testFunc[i].name)) {
                    testFunc[i].run = 1;
                    onlySet = 1;
                    break;
                }
            }
            if (i == testFuncCnt) {
                fprintf(stderr, "Test case name doesn't match: %s\n", *argv);
                return 1;
            }
        }

        argc--;
        argv++;
    }

    userPinLen = (int)XSTRLEN((const char*)userPin);

    rv = pkcs11_init(libName);
    if (rv == CKR_OK) {
        rv = pkcs11_test(slotId, setPin, onlySet, closeDl);
    }

    if (rv == CKR_OK)
        ret = 0;
    else
        ret = 1;
    return ret;
#else
    (void)argc;
    (void)argv;
    fprintf(stdout, "%s: PKCS#11 v3.0 not compiled in!\n", argv[0]);
    return 0;
#endif /* WOLFPKCS11_PKCS11_V3_0 */
}
