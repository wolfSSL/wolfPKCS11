/* crypto.c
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
#else
#include "user_settings.h"
#endif
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/random.h>

#include <wolfpkcs11/pkcs11.h>
#include <wolfpkcs11/internal.h>
#ifdef WOLFPKCS11_MLKEM
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#endif

#include <limits.h>

#define ATTR_TYPE_ULONG        0
#define ATTR_TYPE_BOOL         1
#define ATTR_TYPE_DATA         2
#define ATTR_TYPE_DATE         3

/* Maximum number of random bytes generated per call to
 * WP11_Slot_GenerateRandom(). A CK_ULONG request larger than this is split
 * into several calls so that (a) the full buffer is filled rather than the
 * length being silently truncated when cast to the int the lower layer takes,
 * and (b) the RNG lock is not held for the duration of one huge request.
 * wc_RNG_GenerateBlock() rejects any single request larger than
 * RNG_MAX_BLOCK_LEN, so the chunk must not exceed it. */
#define WOLFPKCS11_RNG_MAX_GEN  ((CK_ULONG)RNG_MAX_BLOCK_LEN)

#define PRF_KEY_SIZE            48

/* Largest MAC secret and cipher key a TLS 1.2 key and MAC derive accepts: the
 * 48 byte HMAC-SHA384 secret and the 32 byte AES-256 or ChaCha20 key. */
#define TLS12_KEY_MAT_MAX_MAC_BITS      384
#define TLS12_KEY_MAT_MAX_KEY_BITS      256
/* Largest IV a TLS 1.2 cipher suite takes from the key block (AES block). */
#define TLS12_KEY_MAT_MAX_IV_BITS       128
/* Smallest key of a TLS 1.2 cipher suite that takes an IV from the key
 * block. */
#define TLS12_KEY_MAT_MIN_IV_KEY_BITS   128

/* Derive mechanisms that build their output into a secret key object. */
#if defined(HAVE_ECC) || !defined(NO_DH) || defined(WOLFPKCS11_HKDF) || \
    (!defined(NO_AES) && defined(HAVE_AES_CBC)) || \
    defined(WOLFSSL_HAVE_PRF) || defined(WOLFPKCS11_CONCATENATE)
    #define WP11_DERIVE_SECRET_KEY
#endif

/* Shortest protected key a derive may create. */
#define WP11_DERIVE_MIN_KEY_SZ  16

/* Check that a CK_ULONG value fits in word32 with room for overhead such as
 * authentication tags, key wrap blocks, or padding. On LP64 platforms CK_ULONG
 * is 64-bit but wolfCrypt functions use word32/int for lengths. */
#define CK_ULONG_MAX_OVERHEAD  ((CK_ULONG)64)
#define CK_ULONG_FITS_WORD32(v) \
    ((v) <= (CK_ULONG)0xFFFFFFFF - CK_ULONG_MAX_OVERHEAD)
/* For lengths passed straight to a word32 parameter with no overhead added. */
#define CK_ULONG_IS_WORD32(v)  ((CK_ULONG)(word32)(v) == (v))
/* A caller buffer length as a word32 capacity that saturates, not wraps. */
#define CK_ULONG_CAP_WORD32(v) \
    (CK_ULONG_FITS_WORD32(v) ? (word32)(v) : \
                               (word32)(0xFFFFFFFF - CK_ULONG_MAX_OVERHEAD))
/* RFC 5649 wrapped length: the input rounded up to a multiple of 8, plus the
 * 8-byte AIV. Aligned inputs are not over-padded. */
#define KWP_WRAP_SZ(n) \
    ((((n) + KEYWRAP_BLOCK_SIZE - 1) & ~(word32)(KEYWRAP_BLOCK_SIZE - 1)) + \
     KEYWRAP_BLOCK_SIZE)

#define CHECK_KEYTYPE(kt) \
   (kt == CKK_RSA || kt == CKK_EC || kt == CKK_DH || \
    kt == CKK_AES || kt == CKK_HKDF || kt == CKK_GENERIC_SECRET || \
    kt == CKK_ML_DSA || kt == CKK_ML_KEM || kt == CKK_HSS || \
    kt == CKK_XMSS || kt == CKK_XMSSMT) ? \
    CKR_OK : CKR_ATTRIBUTE_VALUE_INVALID

#define CHECK_KEYCLASS(kc) \
    (kc == CKO_PRIVATE_KEY || kc == CKO_PUBLIC_KEY || kc == CKO_SECRET_KEY)? CKR_OK : CKR_ATTRIBUTE_VALUE_INVALID

#ifdef HAVE_ECC
    #define CHECK_WRAPPABLE_EC(kc, kt) (kc == CKO_PRIVATE_KEY && kt == CKK_EC)
#else
    #define CHECK_WRAPPABLE_EC(kc, kt) 0
#endif

#define CHECK_WRAPPABLE(kc, kt) \
    ( \
            (kc == CKO_PRIVATE_KEY && kt == CKK_RSA) || \
            CHECK_WRAPPABLE_EC(kc, kt) || \
            (kc == CKO_SECRET_KEY && kt == CKK_AES) || \
            (kc == CKO_SECRET_KEY && kt == CKK_GENERIC_SECRET) || \
            (kc == CKO_SECRET_KEY && kt == CKK_HKDF) \
    ) \
    ? CKR_OK: CKR_KEY_NOT_WRAPPABLE

#ifndef NO_RSA
/* RSA key data attributes. */
static CK_ATTRIBUTE_TYPE rsaKeyParams[] = {
    CKA_MODULUS,
    CKA_PRIVATE_EXPONENT,
    CKA_PRIME_1,
    CKA_PRIME_2,
    CKA_EXPONENT_1,
    CKA_EXPONENT_2,
    CKA_COEFFICIENT,
    CKA_PUBLIC_EXPONENT,
    CKA_MODULUS_BITS,
};
/* Count of RSA key data attributes. */
#define RSA_KEY_PARAMS_CNT    (sizeof(rsaKeyParams)/sizeof(*rsaKeyParams))
#endif

#ifdef HAVE_ECC
/* EC key data attributes. */
static CK_ATTRIBUTE_TYPE ecKeyParams[] = {
    CKA_EC_PARAMS,
    CKA_VALUE,
    CKA_EC_POINT
};
/* Count of EC key data attributes. */
#define EC_KEY_PARAMS_CNT     (sizeof(ecKeyParams)/sizeof(*ecKeyParams))
#endif

#ifdef WOLFPKCS11_MLDSA
/* ML-DSA key data attributes. */
static CK_ATTRIBUTE_TYPE mldsaKeyParams[] = {
    CKA_PARAMETER_SET,
    CKA_SEED,
    CKA_VALUE
};
/* Count of ML-DSA key data attributes. */
#define MLDSA_KEY_PARAMS_CNT   (sizeof(mldsaKeyParams)/sizeof(*mldsaKeyParams))
#endif

#ifndef NO_DH
/* DH key data attributes. */
static CK_ATTRIBUTE_TYPE dhKeyParams[] = {
    CKA_PRIME,
    CKA_BASE,
    CKA_VALUE,
};
/* Count of DH key data attributes. */
#define DH_KEY_PARAMS_CNT     (sizeof(dhKeyParams)/sizeof(*dhKeyParams))
#endif

#ifdef WOLFPKCS11_MLKEM
/* ML-KEM key data attributes. */
static CK_ATTRIBUTE_TYPE mlKemKeyParams[] = {
    CKA_PARAMETER_SET,
    CKA_SEED,
    CKA_VALUE
};
/* Count of ML-KEM key data attributes. */
#define MLKEM_KEY_PARAMS_CNT  (sizeof(mlKemKeyParams)/sizeof(*mlKemKeyParams))
#endif

#ifdef WOLFPKCS11_LMS
/* HSS public-key attributes (PKCS#11 v3.3 HSS profile). data[0..2] are the
 * optional CK_ULONG parameters CKA_HSS_LEVELS, CKA_HSS_LMS_TYPE and
 * CKA_HSS_LMOTS_TYPE (validated against the key when supplied; otherwise
 * self-derived from it); data[3] = raw RFC 8554 public key. */
static CK_ATTRIBUTE_TYPE hssKeyParams[] = {
    CKA_HSS_LEVELS,
    CKA_HSS_LMS_TYPE,
    CKA_HSS_LMOTS_TYPE,
    CKA_VALUE
};
#define HSS_KEY_PARAMS_CNT     (sizeof(hssKeyParams)/sizeof(*hssKeyParams))
#endif

#ifdef WOLFPKCS11_XMSS
/* XMSS/XMSS^MT key data attributes. data[0] = optional CKA_PARAMETER_SET
 * (the OID as a CK_ULONG; when supplied it is validated against the OID in the
 * public key and a mismatch is rejected), data[1] = raw XMSS public key. */
static CK_ATTRIBUTE_TYPE xmssKeyParams[] = {
    CKA_PARAMETER_SET,
    CKA_VALUE
};
#define XMSS_KEY_PARAMS_CNT    (sizeof(xmssKeyParams)/sizeof(*xmssKeyParams))
#endif

/* Secret key data attributes. */
static CK_ATTRIBUTE_TYPE secretKeyParams[] = {
    CKA_VALUE_LEN,
    CKA_VALUE,
};

/* Count of secret key data attributes. */
#define SECRET_KEY_PARAMS_CNT (sizeof(secretKeyParams)/sizeof(*secretKeyParams))

/* Generic data attributes */
static CK_ATTRIBUTE_TYPE genericDataParams[] = {
    CKA_VALUE,
    CKA_APPLICATION,
    CKA_OBJECT_ID
};

/* Count of generic data attributes */
#define DATA_PARAMS_CNT (sizeof(genericDataParams)/sizeof(*genericDataParams))

/* Certificate data attributes */
static CK_ATTRIBUTE_TYPE certParams[] = {
    CKA_CERTIFICATE_TYPE,
    CKA_VALUE,
};
#define CERT_PARAMS_CNT     (sizeof(certParams)/sizeof(*certParams))

#ifdef WOLFPKCS11_NSS
static CK_ATTRIBUTE_TYPE trustParams[] = {
    CKA_CERT_SHA1_HASH,
    CKA_CERT_MD5_HASH,
    CKA_TRUST_SERVER_AUTH,
    CKA_TRUST_CLIENT_AUTH,
    CKA_TRUST_EMAIL_PROTECTION,
    CKA_TRUST_CODE_SIGNING,
    CKA_TRUST_STEP_UP_APPROVED,
};
#define TRUST_PARAMS_CNT    (sizeof(trustParams)/sizeof(*trustParams))
#endif

/* The SetAttributeValue stack arrays data[]/len[] must hold the largest
 * attribute set of any enabled key or object type (see the cnt assignments in
 * SetAttributeValue). Default the optional counts to zero so the maximum below
 * is well defined in every build: a token with RSA disabled but LMS enabled
 * still needs room for the four HSS slots, for example. */
#ifndef RSA_KEY_PARAMS_CNT
#define RSA_KEY_PARAMS_CNT     0
#endif
#ifndef EC_KEY_PARAMS_CNT
#define EC_KEY_PARAMS_CNT      0
#endif
#ifndef MLDSA_KEY_PARAMS_CNT
#define MLDSA_KEY_PARAMS_CNT   0
#endif
#ifndef DH_KEY_PARAMS_CNT
#define DH_KEY_PARAMS_CNT      0
#endif
#ifndef MLKEM_KEY_PARAMS_CNT
#define MLKEM_KEY_PARAMS_CNT   0
#endif
#ifndef HSS_KEY_PARAMS_CNT
#define HSS_KEY_PARAMS_CNT     0
#endif
#ifndef XMSS_KEY_PARAMS_CNT
#define XMSS_KEY_PARAMS_CNT    0
#endif
#ifndef TRUST_PARAMS_CNT
#define TRUST_PARAMS_CNT       0
#endif

/* Compile-time maximum of two attribute counts. */
#define WP11_PARAMS_MAX(a, b)  ((a) > (b) ? (a) : (b))

/* Identify maximum count for stack array. */
#define OBJ_MAX_PARAMS                                                    \
    WP11_PARAMS_MAX(RSA_KEY_PARAMS_CNT,                                   \
    WP11_PARAMS_MAX(EC_KEY_PARAMS_CNT,                                    \
    WP11_PARAMS_MAX(MLDSA_KEY_PARAMS_CNT,                                 \
    WP11_PARAMS_MAX(DH_KEY_PARAMS_CNT,                                    \
    WP11_PARAMS_MAX(MLKEM_KEY_PARAMS_CNT,                                 \
    WP11_PARAMS_MAX(HSS_KEY_PARAMS_CNT,                                   \
    WP11_PARAMS_MAX(XMSS_KEY_PARAMS_CNT,                                  \
    WP11_PARAMS_MAX(SECRET_KEY_PARAMS_CNT,                                \
    WP11_PARAMS_MAX(DATA_PARAMS_CNT,                                      \
    WP11_PARAMS_MAX(CERT_PARAMS_CNT, TRUST_PARAMS_CNT))))))))))

typedef struct AttributeType {
    CK_ATTRIBUTE_TYPE attr;            /* Crypto-Ki attribute                 */
    byte type;                         /* Data type associated with attribute */
} AttributeType;

/* List of recognized attributes and their data type. */
static AttributeType attrType[] = {
    { CKA_CLASS,                       ATTR_TYPE_ULONG },
    { CKA_TOKEN,                       ATTR_TYPE_BOOL  },
    { CKA_PRIVATE,                     ATTR_TYPE_BOOL  },
    { CKA_LABEL,                       ATTR_TYPE_DATA  },
    { CKA_UNIQUE_ID,                   ATTR_TYPE_DATA  },
    { CKA_APPLICATION,                 ATTR_TYPE_DATA  },
    { CKA_VALUE,                       ATTR_TYPE_DATA  },
    { CKA_OBJECT_ID,                   ATTR_TYPE_DATA  },
    { CKA_OWNER,                       ATTR_TYPE_DATA  },
    { CKA_TRUSTED,                     ATTR_TYPE_BOOL  },
    { CKA_KEY_TYPE,                    ATTR_TYPE_ULONG },
    { CKA_SUBJECT,                     ATTR_TYPE_DATA  },
    { CKA_ID,                          ATTR_TYPE_DATA  },
    { CKA_SENSITIVE,                   ATTR_TYPE_BOOL  },
    { CKA_ENCRYPT,                     ATTR_TYPE_BOOL  },
    { CKA_DECRYPT,                     ATTR_TYPE_BOOL  },
    { CKA_WRAP,                        ATTR_TYPE_BOOL  },
    { CKA_UNWRAP,                      ATTR_TYPE_BOOL  },
    { CKA_SIGN,                        ATTR_TYPE_BOOL  },
    { CKA_SIGN_RECOVER,                ATTR_TYPE_BOOL  },
    { CKA_VERIFY,                      ATTR_TYPE_BOOL  },
    { CKA_VERIFY_RECOVER,              ATTR_TYPE_BOOL  },
    { CKA_DERIVE,                      ATTR_TYPE_BOOL  },
    { CKA_START_DATE,                  ATTR_TYPE_DATE  },
    { CKA_END_DATE,                    ATTR_TYPE_DATE  },
    { CKA_MODULUS,                     ATTR_TYPE_DATA  },
    { CKA_MODULUS_BITS,                ATTR_TYPE_ULONG },
    { CKA_PUBLIC_EXPONENT,             ATTR_TYPE_DATA  },
    { CKA_PRIVATE_EXPONENT,            ATTR_TYPE_DATA  },
    { CKA_PRIME_1,                     ATTR_TYPE_DATA  },
    { CKA_PRIME_2,                     ATTR_TYPE_DATA  },
    { CKA_EXPONENT_1,                  ATTR_TYPE_DATA  },
    { CKA_EXPONENT_2,                  ATTR_TYPE_DATA  },
    { CKA_COEFFICIENT,                 ATTR_TYPE_DATA  },
    { CKA_PUBLIC_KEY_INFO,             ATTR_TYPE_DATA  },
    { CKA_PRIME,                       ATTR_TYPE_DATA  },
    { CKA_BASE,                        ATTR_TYPE_DATA  },
    { CKA_PRIME_BITS,                  ATTR_TYPE_ULONG },
    { CKA_VALUE_BITS,                  ATTR_TYPE_ULONG },
    { CKA_VALUE_LEN,                   ATTR_TYPE_ULONG },
    { CKA_EXTRACTABLE,                 ATTR_TYPE_BOOL  },
    { CKA_LOCAL,                       ATTR_TYPE_BOOL  },
    { CKA_NEVER_EXTRACTABLE,           ATTR_TYPE_BOOL  },
    { CKA_ALWAYS_SENSITIVE,            ATTR_TYPE_BOOL  },
    { CKA_KEY_GEN_MECHANISM,           ATTR_TYPE_ULONG },
    { CKA_MODIFIABLE,                  ATTR_TYPE_BOOL  },
    { CKA_COPYABLE,                    ATTR_TYPE_BOOL  },
    { CKA_DESTROYABLE,                 ATTR_TYPE_BOOL  },
    { CKA_EC_PARAMS,                   ATTR_TYPE_DATA  },
    { CKA_EC_POINT,                    ATTR_TYPE_DATA  },
    { CKA_ALWAYS_AUTHENTICATE,         ATTR_TYPE_BOOL  },
    { CKA_WRAP_WITH_TRUSTED,           ATTR_TYPE_BOOL  },
    { CKA_HW_FEATURE_TYPE,             ATTR_TYPE_ULONG },
    { CKA_RESET_ON_INIT,               ATTR_TYPE_BOOL  },
    { CKA_HAS_RESET,                   ATTR_TYPE_BOOL  },
    { CKA_WRAP_TEMPLATE,               ATTR_TYPE_DATA  },
    { CKA_UNWRAP_TEMPLATE,             ATTR_TYPE_DATA  },
    { CKA_DERIVE_TEMPLATE,             ATTR_TYPE_DATA  },
    { CKA_ALLOWED_MECHANISMS,          ATTR_TYPE_DATA  },
    { CKA_CERTIFICATE_TYPE,            ATTR_TYPE_ULONG },
    { CKA_CERTIFICATE_CATEGORY,        ATTR_TYPE_ULONG },
    { CKA_ID,                          ATTR_TYPE_DATA  },
    { CKA_ISSUER,                      ATTR_TYPE_DATA  },
    { CKA_SERIAL_NUMBER,               ATTR_TYPE_DATA  },
    { CKA_PUBLIC_KEY_INFO,             ATTR_TYPE_DATA  },
    { CKA_URL,                         ATTR_TYPE_DATA  },
    { CKA_HASH_OF_SUBJECT_PUBLIC_KEY,  ATTR_TYPE_DATA  },
    { CKA_HASH_OF_ISSUER_PUBLIC_KEY,   ATTR_TYPE_DATA  },
    { CKA_NAME_HASH_ALGORITHM,         ATTR_TYPE_ULONG },
    { CKA_CHECK_VALUE,                 ATTR_TYPE_DATA  },
    { CKA_PARAMETER_SET,               ATTR_TYPE_ULONG },
    { CKA_SEED,                        ATTR_TYPE_DATA  },
    { CKA_ENCAPSULATE,                 ATTR_TYPE_BOOL  },
    { CKA_DECAPSULATE,                 ATTR_TYPE_BOOL  },
    { CKA_HSS_LEVELS,                  ATTR_TYPE_ULONG },
    { CKA_HSS_LMS_TYPE,                ATTR_TYPE_ULONG },
    { CKA_HSS_LMOTS_TYPE,              ATTR_TYPE_ULONG },
    { CKA_HSS_LMS_TYPES,               ATTR_TYPE_DATA  },
    { CKA_HSS_LMOTS_TYPES,             ATTR_TYPE_DATA  },
    { CKA_KEYS_REMAINING,              ATTR_TYPE_ULONG },
#ifdef WOLFPKCS11_NSS
    { CKA_CERT_SHA1_HASH,              ATTR_TYPE_DATA  },
    { CKA_CERT_MD5_HASH,               ATTR_TYPE_DATA  },
    { CKA_NSS_EMAIL,                   ATTR_TYPE_DATA  },
    { CKA_TRUST_SERVER_AUTH,           ATTR_TYPE_ULONG },
    { CKA_TRUST_CLIENT_AUTH,           ATTR_TYPE_ULONG },
    { CKA_TRUST_EMAIL_PROTECTION,      ATTR_TYPE_ULONG },
    { CKA_TRUST_CODE_SIGNING,          ATTR_TYPE_ULONG },
    { CKA_TRUST_STEP_UP_APPROVED,      ATTR_TYPE_BOOL  },
    { CKA_NSS_DB,                      ATTR_TYPE_DATA  },
#endif
#ifdef WOLFSSL_STM32U5_DHUK
    { CKA_WOLFSSL_DHUK_IV,             ATTR_TYPE_DATA },
#endif
    { CKA_WOLFSSL_DEVID,               ATTR_TYPE_ULONG },
};
/* Count of elements in attribute type list. */
#define ATTR_TYPE_SIZE     (sizeof(attrType) / sizeof(*attrType))

static int IsKnownAttrType(CK_ATTRIBUTE_TYPE type)
{
    int j;
    for (j = 0; j < (int)ATTR_TYPE_SIZE; j++) {
        if (attrType[j].attr == type)
            return 1;
    }
    return 0;
}

/**
 * Find the attribute type in the template.
 *
 * @param  pTemplate  [in]   Template of attributed for an object.
 * @param  ulCount    [in]   Number of attribute triplets in template.
 * @param  type       [in]   Attribute type to find.
 * @param  attribute  [out]  Attribute with the type.
 *                           NULL when type not found.
 */
static void FindAttributeType(CK_ATTRIBUTE* pTemplate, CK_ULONG ulCount,
                              CK_ATTRIBUTE_TYPE type, CK_ATTRIBUTE** attribute)
{
    int i;

    *attribute = NULL;
    for (i = 0; i < (int)ulCount; i++) {
        if (pTemplate[i].type == type) {
            *attribute = &pTemplate[i];
            break;
        }
    }
}

static CK_RV FindValidAttributeType(CK_ATTRIBUTE* pTemplate, CK_ULONG ulCount,
                        CK_ATTRIBUTE_TYPE type, CK_ATTRIBUTE** attr, size_t sz)
{
    FindAttributeType(pTemplate, ulCount, type, attr);
    if (*attr == NULL) {
        return CKR_TEMPLATE_INCOMPLETE;
    }

    if ((*attr)->pValue == NULL || (*attr)->ulValueLen != sz) {
        return CKR_ATTRIBUTE_VALUE_INVALID;
    }

    return CKR_OK;
}

/* Encoded template entry: index, type, ULONG flag, value length, value. */
#define TMPL_HDR_SZ        14

static const CK_ATTRIBUTE_TYPE tmplTypes[] = {
    CKA_WRAP_TEMPLATE, CKA_UNWRAP_TEMPLATE, CKA_DERIVE_TEMPLATE
};
#define TMPL_TYPES_CNT     (sizeof(tmplTypes) / sizeof(*tmplTypes))

static CK_RV CheckAttributes(CK_ATTRIBUTE* pTemplate, CK_ULONG ulCount,
                             int set);

static int TemplateIndex(CK_ATTRIBUTE_TYPE type)
{
    int i;

    for (i = 0; i < (int)TMPL_TYPES_CNT; i++) {
        if (tmplTypes[i] == type)
            return i;
    }
    return -1;
}

static int IsUlongAttrType(CK_ATTRIBUTE_TYPE type)
{
    int j;

    for (j = 0; j < (int)ATTR_TYPE_SIZE; j++) {
        if (attrType[j].attr == type)
            return attrType[j].type == ATTR_TYPE_ULONG;
    }
    return 0;
}

/* Whether objects of the class carry the attribute-array template. */
static int ClassHasTemplate(CK_OBJECT_CLASS objClass, CK_ATTRIBUTE_TYPE type)
{
    if (objClass == CKO_SECRET_KEY)
        return 1;
    if (objClass == CKO_PUBLIC_KEY)
        return type == CKA_WRAP_TEMPLATE;
    if (objClass == CKO_PRIVATE_KEY)
        return type != CKA_WRAP_TEMPLATE;
    return 0;
}

static CK_RV CheckTemplateAttr(CK_ATTRIBUTE* attr)
{
    CK_ATTRIBUTE* inner = (CK_ATTRIBUTE*)attr->pValue;
    CK_ULONG cnt;
    CK_ULONG i;
    CK_ULONG j;

    if (attr->ulValueLen % sizeof(CK_ATTRIBUTE) != 0)
        return CKR_ATTRIBUTE_VALUE_INVALID;
    cnt = attr->ulValueLen / sizeof(CK_ATTRIBUTE);
    if (cnt > WP11_MAX_TEMPLATE_ATTRS || (cnt > 0 && inner == NULL))
        return CKR_ATTRIBUTE_VALUE_INVALID;
    for (i = 0; i < cnt; i++) {
        if (TemplateIndex(inner[i].type) >= 0)
            return CKR_ATTRIBUTE_VALUE_INVALID;
        for (j = 0; j < i; j++) {
            if (inner[j].type == inner[i].type)
                return CKR_ATTRIBUTE_VALUE_INVALID;
        }
        /* Templates are readable and stored unencrypted. */
        if (inner[i].type == CKA_VALUE ||
                inner[i].type == CKA_PRIVATE_EXPONENT ||
                inner[i].type == CKA_PRIME_1 ||
                inner[i].type == CKA_PRIME_2 ||
                inner[i].type == CKA_EXPONENT_1 ||
                inner[i].type == CKA_EXPONENT_2 ||
                inner[i].type == CKA_COEFFICIENT ||
                inner[i].type == CKA_SEED)
            return CKR_ATTRIBUTE_VALUE_INVALID;
        /* C_UnwrapKey takes these from the wrapped key and refuses a template
         * that gives them, so a key whose unwrap template held one could
         * unwrap no RSA or EC key. An empty CKA_EC_POINT is allowed there. */
        if (attr->type == CKA_UNWRAP_TEMPLATE &&
                (inner[i].type == CKA_MODULUS ||
                 inner[i].type == CKA_PUBLIC_EXPONENT ||
                 (inner[i].type == CKA_EC_POINT && inner[i].ulValueLen != 0)))
            return CKR_ATTRIBUTE_VALUE_INVALID;
        if (attr->type != CKA_WRAP_TEMPLATE &&
                (inner[i].type == CKA_UNIQUE_ID ||
                 inner[i].type == CKA_LOCAL ||
                 inner[i].type == CKA_KEY_GEN_MECHANISM ||
                 inner[i].type == CKA_ALWAYS_SENSITIVE ||
                 inner[i].type == CKA_NEVER_EXTRACTABLE ||
                 ((inner[i].type == CKA_ALWAYS_AUTHENTICATE ||
                   inner[i].type == CKA_TRUSTED) &&
                  inner[i].pValue != NULL &&
                  inner[i].ulValueLen == sizeof(CK_BBOOL) &&
                  *(CK_BBOOL*)inner[i].pValue == CK_TRUE)))
            return CKR_ATTRIBUTE_VALUE_INVALID;
    }
    return CheckAttributes(inner, cnt, 1);
}

static void EncodeBe(byte* out, CK_ULONG val, int sz)
{
    int i;

    for (i = sz - 1; i >= 0; i--) {
        out[i] = (byte)val;
        val >>= 8;
    }
}

static word32 DecodeBe32(const byte* in)
{
    return ((word32)in[0] << 24) | ((word32)in[1] << 16) |
           ((word32)in[2] << 8) | (word32)in[3];
}

/* Decodes eight big-endian bytes; 0 when the value does not fit. */
static int DecodeBeUlong(const byte* in, CK_ULONG* val)
{
    int i;

    *val = 0;
    for (i = 0; i < 8; i++) {
        if (i < 8 - (int)sizeof(CK_ULONG) && in[i] != 0)
            return 0;
        *val = (*val << 8) | in[i];
    }
    return 1;
}

/**
 * Encode the attribute-array templates of a creation template.
 *
 * @param  pTemplate  [in]   Template the object is created with.
 * @param  ulCount    [in]   Number of attributes in template.
 * @param  out        [out]  Allocated encoding, NULL when there is none.
 *                           NULL to only check the template.
 * @param  outSz      [out]  Length of encoding.
 * @return  CKR_TEMPLATE_INCONSISTENT when a template attribute repeats.
 *          CKR_ATTRIBUTE_VALUE_INVALID when the encoding is too large.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_OK on success.
 */
static CK_RV EncodeTemplates(CK_ATTRIBUTE* pTemplate, CK_ULONG ulCount,
                             byte** out, int* outSz)
{
    CK_ATTRIBUTE* attr;
    CK_ATTRIBUTE* inner;
    CK_ULONG cnt;
    CK_ULONG i;
    CK_ULONG sz = 0;
    CK_ULONG vLen;
    CK_ULONG left;
    int t;
    int pass;
    int isUlong;
    int seen;
    byte* p = NULL;

    if (out != NULL) {
        *out = NULL;
        *outSz = 0;
    }
    for (t = 0; t < (int)TMPL_TYPES_CNT; t++) {
        seen = 0;
        for (i = 0; i < ulCount; i++) {
            if (pTemplate[i].type == tmplTypes[t] && seen++ > 0)
                return CKR_TEMPLATE_INCONSISTENT;
        }
    }
    for (pass = 0; pass < 2; pass++) {
        for (t = 0; t < (int)TMPL_TYPES_CNT; t++) {
            FindAttributeType(pTemplate, ulCount, tmplTypes[t], &attr);
            if (attr == NULL)
                continue;
            inner = (CK_ATTRIBUTE*)attr->pValue;
            cnt = attr->ulValueLen / sizeof(CK_ATTRIBUTE);
            for (i = 0; i < cnt; i++) {
                isUlong = IsUlongAttrType(inner[i].type);
                vLen = isUlong ? 8 : inner[i].ulValueLen;
                if (pass == 0) {
                    sz += TMPL_HDR_SZ + vLen;
                    if (sz > WP11_MAX_TEMPLATE_SZ)
                        return CKR_ATTRIBUTE_VALUE_INVALID;
                    continue;
                }
                left = sz - (CK_ULONG)(p - *out);
                if (left < TMPL_HDR_SZ || vLen > left - TMPL_HDR_SZ) {
                    XFREE(*out, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                    *out = NULL;
                    return CKR_ATTRIBUTE_VALUE_INVALID;
                }
                p[0] = (byte)t;
                EncodeBe(p + 1, inner[i].type, 8);
                p[9] = (byte)isUlong;
                EncodeBe(p + 10, vLen, 4);
                if (isUlong)
                    EncodeBe(p + TMPL_HDR_SZ, *(CK_ULONG*)inner[i].pValue, 8);
                else if (vLen > 0)
                    XMEMCPY(p + TMPL_HDR_SZ, inner[i].pValue, vLen);
                p += TMPL_HDR_SZ + vLen;
            }
        }
        if (pass == 0) {
            if (sz == 0 || out == NULL)
                return CKR_OK;
            *out = (byte*)XMALLOC(sz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (*out == NULL)
                return CKR_DEVICE_MEMORY;
            p = *out;
        }
    }
    *outSz = (int)sz;

    return CKR_OK;
}

/**
 * Decode the next entry of an attribute-array template.
 *
 * @param  enc     [in]      Encoded templates.
 * @param  encSz   [in]      Length of encoded templates.
 * @param  pos     [in,out]  Offset of the entry; moved past it.
 * @param  idx     [out]     Index of the template the entry belongs to.
 * @param  attr    [out]     Attribute; value points into enc or at ulVal.
 * @param  ulVal   [out]     Storage for a CK_ULONG value.
 * @return  1 when an entry was decoded, 0 at the end, -1 when malformed.
 */
static int DecodeTemplateEntry(const byte* enc, int encSz, int* pos, int* idx,
                               CK_ATTRIBUTE* attr, CK_ULONG* ulVal)
{
    const byte* p;
    word32 vLen;
    int left = encSz - *pos;

    if (left == 0)
        return 0;
    p = enc + *pos;
    if (left < TMPL_HDR_SZ || p[0] >= (byte)TMPL_TYPES_CNT)
        return -1;
    vLen = DecodeBe32(p + 10);
    if (vLen > (word32)(left - TMPL_HDR_SZ))
        return -1;
    *idx = p[0];
    if (!DecodeBeUlong(p + 1, &attr->type) || TemplateIndex(attr->type) >= 0 ||
            p[9] != (byte)IsUlongAttrType(attr->type))
        return -1;
    if (p[9]) {
        if (vLen != 8 || !DecodeBeUlong(p + TMPL_HDR_SZ, ulVal))
            return -1;
        attr->pValue = ulVal;
        attr->ulValueLen = sizeof(CK_ULONG);
    }
    else {
        attr->pValue = (vLen > 0) ? (CK_VOID_PTR)(p + TMPL_HDR_SZ) : NULL;
        attr->ulValueLen = vLen;
    }
    *pos += TMPL_HDR_SZ + (int)vLen;

    return 1;
}

/**
 * Get an attribute-array template of an object (PKCS#11 v3.1 sec 5.7.5).
 *
 * @param  obj   [in]      Object object.
 * @param  attr  [in,out]  Attribute to fill in.
 * @return  CKR_ATTRIBUTE_TYPE_INVALID when the object has no such attribute.
 *          CKR_BUFFER_TOO_SMALL when the array or a value does not fit.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when the stored encoding is malformed.
 *          CKR_OK on success.
 */
static CK_RV GetTemplateAttr(WP11_Object* obj, CK_ATTRIBUTE* attr)
{
    CK_RV rv = CKR_OK;
    byte* enc = NULL;
    int encSz = 0;
    int pos = 0;
    int idx = 0;
    int r;
    int want = TemplateIndex(attr->type);
    CK_ULONG cnt = 0;
    CK_ULONG k = 0;
    CK_ULONG ulVal;
    CK_ATTRIBUTE ent;
    CK_ATTRIBUTE* out = (CK_ATTRIBUTE*)attr->pValue;

    if (!ClassHasTemplate(WP11_Object_GetClass(obj), attr->type))
        return CKR_ATTRIBUTE_TYPE_INVALID;
    if (WP11_Object_GetAttrTemplates(obj, &enc, &encSz) != 0)
        return CKR_DEVICE_MEMORY;

    while ((r = DecodeTemplateEntry(enc, encSz, &pos, &idx, &ent,
                                    &ulVal)) == 1) {
        if (idx == want)
            cnt++;
    }
    if (r < 0)
        rv = CKR_FUNCTION_FAILED;
    else if (out == NULL)
        attr->ulValueLen = cnt * sizeof(CK_ATTRIBUTE);
    else if (attr->ulValueLen < cnt * sizeof(CK_ATTRIBUTE)) {
        attr->ulValueLen = CK_UNAVAILABLE_INFORMATION;
        rv = CKR_BUFFER_TOO_SMALL;
    }
    else {
        pos = 0;
        while (DecodeTemplateEntry(enc, encSz, &pos, &idx, &ent,
                                   &ulVal) == 1) {
            if (idx != want)
                continue;
            out[k].type = ent.type;
            if (out[k].pValue == NULL)
                out[k].ulValueLen = ent.ulValueLen;
            else if (out[k].ulValueLen < ent.ulValueLen) {
                out[k].ulValueLen = CK_UNAVAILABLE_INFORMATION;
                rv = CKR_BUFFER_TOO_SMALL;
            }
            else {
                if (ent.ulValueLen > 0)
                    XMEMCPY(out[k].pValue, ent.pValue, ent.ulValueLen);
                out[k].ulValueLen = ent.ulValueLen;
            }
            k++;
        }
        attr->ulValueLen = cnt * sizeof(CK_ATTRIBUTE);
    }

    XFREE(enc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return rv;
}

/**
 * Check a key to be wrapped against the wrapping key's CKA_WRAP_TEMPLATE.
 *
 * @param  wrappingKey  [in]  Wrapping key object.
 * @param  key          [in]  Key to be wrapped.
 * @return  CKR_KEY_HANDLE_INVALID when an attribute does not match.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when the stored encoding is malformed.
 *          CKR_OK on success.
 */
static CK_RV CheckWrapTemplate(WP11_Object* wrappingKey, WP11_Object* key)
{
    CK_RV rv = CKR_OK;
    byte* enc = NULL;
    int encSz = 0;
    int pos = 0;
    int idx = 0;
    int r;
    CK_ULONG ulVal;
    CK_ATTRIBUTE ent;

    if (WP11_Object_GetAttrTemplates(wrappingKey, &enc, &encSz) != 0)
        return CKR_DEVICE_MEMORY;
    while (rv == CKR_OK && (r = DecodeTemplateEntry(enc, encSz, &pos, &idx,
                                                    &ent, &ulVal)) != 0) {
        if (r < 0)
            rv = CKR_FUNCTION_FAILED;
        else if (tmplTypes[idx] == CKA_WRAP_TEMPLATE &&
                 !WP11_Object_MatchAttr(key, ent.type, (byte*)ent.pValue,
                                        ent.ulValueLen))
            rv = CKR_KEY_HANDLE_INVALID;
    }

    XFREE(enc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return rv;
}

/**
 * Get CKA_VALUE_LEN from a key's unwrap or derive template.
 *
 * @param  key       [in]   Unwrapping or base key object.
 * @param  type      [in]   CKA_UNWRAP_TEMPLATE or CKA_DERIVE_TEMPLATE.
 * @param  valueLen  [out]  Length the template sets, or 0 when it sets none.
 * @return  CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when the stored encoding is malformed.
 *          CKR_OK on success.
 */
static CK_RV GetTemplateValueLen(WP11_Object* key, CK_ATTRIBUTE_TYPE type,
                                 CK_ULONG* valueLen)
{
    CK_RV rv = CKR_OK;
    byte* enc = NULL;
    int encSz = 0;
    int pos = 0;
    int idx = 0;
    int r;
    CK_ULONG ulVal;
    CK_ATTRIBUTE ent;

    *valueLen = 0;
    if (WP11_Object_GetAttrTemplates(key, &enc, &encSz) != 0)
        return CKR_DEVICE_MEMORY;
    while ((r = DecodeTemplateEntry(enc, encSz, &pos, &idx, &ent,
                                    &ulVal)) == 1) {
        if (tmplTypes[idx] == type && ent.type == CKA_VALUE_LEN)
            *valueLen = ulVal;
    }
    if (r < 0)
        rv = CKR_FUNCTION_FAILED;

    XFREE(enc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return rv;
}

#ifdef WOLFSSL_HAVE_PRF
/* Whether the MAC keys SetKeyExtract makes are no looser than an attribute. */
static int MacKeyAttrMatches(const CK_ATTRIBUTE* attr)
{
    switch (attr->type) {
        case CKA_KEY_TYPE:
            return *(CK_ULONG*)attr->pValue == CKK_GENERIC_SECRET;
        case CKA_DERIVE:
        case CKA_SIGN:
        case CKA_VERIFY:
            return attr->ulValueLen == sizeof(CK_BBOOL) &&
                   *(CK_BBOOL*)attr->pValue == CK_TRUE;
        default:
            return 1;
    }
}

/**
 * Check a TLS 1.2 base key's CKA_DERIVE_TEMPLATE against the MAC keys.
 *
 * @param  baseKey  [in]  Base key object.
 * @return  CKR_TEMPLATE_INCONSISTENT when the template sets a key type or
 *          denies a usage the MAC keys have.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when the stored encoding is malformed.
 *          CKR_OK on success.
 */
static CK_RV CheckMacKeyTemplate(WP11_Object* baseKey)
{
    CK_RV rv = CKR_OK;
    byte* enc = NULL;
    int encSz = 0;
    int pos = 0;
    int idx = 0;
    int r;
    CK_ULONG ulVal;
    CK_ATTRIBUTE ent;

    if (WP11_Object_GetAttrTemplates(baseKey, &enc, &encSz) != 0)
        return CKR_DEVICE_MEMORY;
    while (rv == CKR_OK && (r = DecodeTemplateEntry(enc, encSz, &pos, &idx,
                                                    &ent, &ulVal)) != 0) {
        if (r < 0)
            rv = CKR_FUNCTION_FAILED;
        else if (tmplTypes[idx] == CKA_DERIVE_TEMPLATE &&
                 !MacKeyAttrMatches(&ent))
            rv = CKR_TEMPLATE_INCONSISTENT;
    }

    XFREE(enc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return rv;
}
#endif

/* A creation template with a key's unwrap or derive template added. */
typedef struct MergedTemplate {
    CK_ATTRIBUTE* attrs;
    CK_ULONG cnt;
    CK_ULONG* ulVals;
    byte* enc[2];
    WP11_Object* key[2];
} MergedTemplate;

static void FreeMergedTemplate(MergedTemplate* m)
{
    /* attrs is the caller's template until a merge allocates ulVals. */
    if (m->ulVals != NULL) {
        XFREE(m->attrs, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(m->ulVals, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    XFREE(m->enc[0], NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(m->enc[1], NULL, DYNAMIC_TYPE_TMP_BUFFER);
}

/**
 * Add a key's template of the given type to a creation template.
 *
 * @param  m     [in,out]  Merged template; holds the caller's to start with.
 * @param  key   [in]      Key whose template is added.
 * @param  type  [in]      CKA_UNWRAP_TEMPLATE or CKA_DERIVE_TEMPLATE.
 * @param  slot  [in]      Index of m->enc to keep the encoding in.
 * @return  CKR_TEMPLATE_INCONSISTENT when an attribute conflicts.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when the stored encoding is malformed.
 *          CKR_OK on success.
 */
static CK_RV MergeKeyTemplate(MergedTemplate* m, WP11_Object* key,
                              CK_ATTRIBUTE_TYPE type, int slot)
{
    byte* enc = NULL;
    int encSz = 0;
    int pos = 0;
    int idx = 0;
    int r;
    int want = TemplateIndex(type);
    CK_ULONG add = 0;
    CK_ULONG ulVal;
    CK_ULONG n;
    CK_ULONG k;
    size_t total;
    int found;
    CK_ATTRIBUTE ent;
    CK_ATTRIBUTE* cur;
    CK_ATTRIBUTE* attrs;
    CK_ULONG* ulVals;

    if (WP11_Object_GetAttrTemplates(key, &enc, &encSz) != 0)
        return CKR_DEVICE_MEMORY;
    m->enc[slot] = enc;
    while ((r = DecodeTemplateEntry(enc, encSz, &pos, &idx, &ent,
                                    &ulVal)) == 1) {
        if (idx == want)
            add++;
    }
    if (r < 0)
        return CKR_FUNCTION_FAILED;
    if (add == 0)
        return CKR_OK;
    total = (size_t)m->cnt + add;
    if (total > ((size_t)-1) / sizeof(CK_ATTRIBUTE))
        return CKR_DEVICE_MEMORY;

    attrs = (CK_ATTRIBUTE*)XMALLOC(total * sizeof(CK_ATTRIBUTE), NULL,
                                   DYNAMIC_TYPE_TMP_BUFFER);
    ulVals = (CK_ULONG*)XMALLOC(total * sizeof(CK_ULONG), NULL,
                                DYNAMIC_TYPE_TMP_BUFFER);
    if (attrs == NULL || ulVals == NULL) {
        XFREE(attrs, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(ulVals, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return CKR_DEVICE_MEMORY;
    }
    for (n = 0; n < m->cnt; n++) {
        attrs[n] = m->attrs[n];
        if (m->ulVals != NULL && m->attrs[n].pValue == &m->ulVals[n]) {
            ulVals[n] = m->ulVals[n];
            attrs[n].pValue = &ulVals[n];
        }
    }
    if (m->ulVals != NULL) {
        XFREE(m->attrs, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(m->ulVals, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    m->attrs = attrs;
    m->ulVals = ulVals;

    pos = 0;
    while (DecodeTemplateEntry(enc, encSz, &pos, &idx, &ent, &ulVal) == 1) {
        if (idx != want)
            continue;
        found = 0;
        for (k = 0; k < n; k++) {
            cur = &m->attrs[k];
            if (cur->type != ent.type)
                continue;
            if (cur->ulValueLen != ent.ulValueLen ||
                    (ent.ulValueLen > 0 && (cur->pValue == NULL ||
                     XMEMCMP(cur->pValue, ent.pValue, ent.ulValueLen) != 0)))
                return CKR_TEMPLATE_INCONSISTENT;
            /* Use the checked copy so the caller cannot change the value. */
            if (ent.pValue == &ulVal) {
                ulVals[k] = ulVal;
                cur->pValue = &ulVals[k];
            }
            else
                cur->pValue = ent.pValue;
            found = 1;
        }
        if (found)
            continue;
        attrs[n] = ent;
        if (ent.pValue == &ulVal) {
            ulVals[n] = ulVal;
            attrs[n].pValue = &ulVals[n];
        }
        n++;
    }
    m->cnt = n;

    return CKR_OK;
}

/**
 * Build the creation template of an unwrapped or derived key.
 *
 * @param  hSession   [in]   Handle of session.
 * @param  hKey       [in]   Unwrapping or base key.
 * @param  hOther     [in]   Second base key, or CK_INVALID_HANDLE.
 * @param  type       [in]   CKA_UNWRAP_TEMPLATE or CKA_DERIVE_TEMPLATE.
 * @param  pTemplate  [in]   Caller's template.
 * @param  ulCount    [in]   Number of attributes in the caller's template.
 * @param  m          [out]  Merged template and the keys found.
 * @return  CKR_TEMPLATE_INCONSISTENT when an attribute conflicts.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when the stored encoding is malformed.
 *          CKR_OK on success, including when the keys cannot be found.
 */
static CK_RV BuildKeyTemplate(CK_SESSION_HANDLE hSession,
                              CK_OBJECT_HANDLE hKey, CK_OBJECT_HANDLE hOther,
                              CK_ATTRIBUTE_TYPE type,
                              CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                              MergedTemplate* m)
{
    CK_RV rv = CKR_OK;
    WP11_Session* session;

    XMEMSET(m, 0, sizeof(*m));
    m->attrs = pTemplate;
    m->cnt = ulCount;
    if (!WP11_Library_IsInitialized() || pTemplate == NULL ||
            ulCount > (CK_ULONG)INT_MAX ||
            WP11_Session_Get(hSession, &session) != 0)
        return CKR_OK;

    if (WP11_Object_Find(session, hKey, &m->key[0]) == 0)
        rv = MergeKeyTemplate(m, m->key[0], type, 0);
    if (rv == CKR_OK && hOther != CK_INVALID_HANDLE &&
            WP11_Object_Find(session, hOther, &m->key[1]) == 0)
        rv = MergeKeyTemplate(m, m->key[1], type, 1);

    return rv;
}

/* Sentinel for CheckPrivateLogin: callers that legitimately have no implicit
 * class (C_CreateObject, C_UnwrapKey - both require CKA_CLASS in template per
 * spec) pass this so the helper falls back to template inspection only. */
#define WP11_NO_IMPLICIT_CLASS ((CK_OBJECT_CLASS)~(CK_OBJECT_CLASS)0)

/* CKA_PRIVATE, else the template class or implicitClass, decides privacy. A
 * private object needs a user login (NSS: any) once a non-empty PIN is set. */
static CK_RV CheckPrivateLogin(WP11_Session* session,
                               CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                               CK_OBJECT_CLASS implicitClass)
{
    CK_ATTRIBUTE* attr = NULL;
    CK_BBOOL isPrivate = CK_FALSE;
    WP11_Slot* slot;

    if (session == NULL)
        return CKR_OK;

    if (pTemplate != NULL && ulCount > 0)
        FindAttributeType(pTemplate, ulCount, CKA_PRIVATE, &attr);

    if (attr != NULL && attr->pValue != NULL &&
            attr->ulValueLen == sizeof(CK_BBOOL)) {
        isPrivate = *(CK_BBOOL*)attr->pValue;
    }
    else {
#ifndef WOLFPKCS11_LEGACY_PRIVATE_FALSE_DEFAULT
        CK_OBJECT_CLASS objClass = implicitClass;
        CK_ATTRIBUTE* classAttr = NULL;
        if (pTemplate != NULL && ulCount > 0)
            FindAttributeType(pTemplate, ulCount, CKA_CLASS, &classAttr);
        if (classAttr != NULL && classAttr->pValue != NULL &&
                classAttr->ulValueLen == sizeof(CK_OBJECT_CLASS)) {
            objClass = *(CK_OBJECT_CLASS*)classAttr->pValue;
        }
        if (objClass == CKO_PRIVATE_KEY || objClass == CKO_SECRET_KEY)
            isPrivate = CK_TRUE;
#endif
    }

    if (!isPrivate)
        return CKR_OK;

    slot = WP11_Session_GetSlot(session);
    if (slot == NULL)
        return CKR_OK;
    if (!WP11_Slot_IsTokenUserPinInitialized(slot))
        return CKR_OK;
    if (WP11_Slot_Has_Empty_Pin(slot))
        return CKR_OK;
#ifdef WOLFPKCS11_NSS
    /* NSS operates as an internal crypto module and has separate private
     * object semantics. Preserve its existing any-login behavior; F-8650
     * applies to the standard PKCS#11 session model. */
    if (!WP11_Slot_IsLoggedIn(slot))
#else
    if (!WP11_Slot_IsUserLoggedIn(slot))
#endif
        return CKR_USER_NOT_LOGGED_IN;
    return CKR_OK;
}

/**
 * Check the value and length are valid for the data type of the attributes in
 * the template.
 * Boolean value is checked for CK_TRUE or CK_FALSE when setting attributes.
 *
 * @param  pTemplate  [in]  Template of attributes for object.
 * @param  ulCount    [in]  Number of attribute triplets in template.
 * @param  set        [in]  Whether attributes are being used to set or get
 *                          value.
 * @return  CKR_ATTRIBUTE_TYPE_INVALID if the attribute type is not supported.
 *          CKR_ATTRIBUTE_VALUE_INVALID if value or length is not valid for
 *          data type.
 *          CKR_OK on success.
 */
static CK_RV CheckAttributes(CK_ATTRIBUTE* pTemplate, CK_ULONG ulCount, int set)
{
    CK_ATTRIBUTE* attr;
    int i, j;

    for (i = 0; i < (int)ulCount; i++) {
        attr = &pTemplate[i];
        for (j = 0; j < (int)ATTR_TYPE_SIZE; j++) {
            if (attrType[j].attr == attr->type) {
                break;
            }
        }
        if (j == ATTR_TYPE_SIZE)
            return CKR_ATTRIBUTE_TYPE_INVALID;
        if (set && TemplateIndex(attr->type) >= 0) {
            if (CheckTemplateAttr(attr) != CKR_OK)
                return CKR_ATTRIBUTE_VALUE_INVALID;
            continue;
        }

        if (attrType[j].type == ATTR_TYPE_ULONG) {
            if (attr->pValue == NULL && set)
                return CKR_ATTRIBUTE_VALUE_INVALID;
            if ((attr->pValue != NULL) &&
                (attr->ulValueLen != sizeof(CK_ULONG)))
                return CKR_ATTRIBUTE_VALUE_INVALID;
        }
        else if (attrType[j].type == ATTR_TYPE_BOOL) {
            if (attr->pValue == NULL && set)
                return CKR_ATTRIBUTE_VALUE_INVALID;
            if ((attr->pValue != NULL) &&
                (attr->ulValueLen != sizeof(CK_BBOOL)))
                return CKR_ATTRIBUTE_VALUE_INVALID;
            if (set && *(CK_BBOOL*)attr->pValue != CK_TRUE &&
                                         *(CK_BBOOL*)attr->pValue != CK_FALSE) {
                return CKR_ATTRIBUTE_VALUE_INVALID;
            }
        }
        else if (attrType[j].type == ATTR_TYPE_DATE) {
            /* An empty date is valid and leaves the date unspecified. */
            if (set && attr->ulValueLen == 0)
                continue;
            if (attr->pValue == NULL && set)
                return CKR_ATTRIBUTE_VALUE_INVALID;
            if ((attr->pValue != NULL) &&
                (attr->ulValueLen != sizeof(CK_DATE)))
                return CKR_ATTRIBUTE_VALUE_INVALID;
        }
        else if (attrType[j].type == ATTR_TYPE_DATA) {
            if (set && attr->ulValueLen == CK_UNAVAILABLE_INFORMATION)
                return CKR_ATTRIBUTE_VALUE_INVALID;
            if (set && attr->pValue == NULL && attr->ulValueLen != 0)
                return CKR_ATTRIBUTE_VALUE_INVALID;
            /* Object setters take int lengths. */
            if (set && attr->ulValueLen > (CK_ULONG)INT_MAX)
                return CKR_ATTRIBUTE_VALUE_INVALID;
        }
    }

    return CKR_OK;
}

static CK_RV UndecodedKeyRv(WP11_Slot* slot)
{
    /* A key still undecoded while logged in failed to verify. */
    if (WP11_Slot_IsUserLoggedIn(slot))
        return CKR_FUNCTION_FAILED;
    return CKR_USER_NOT_LOGGED_IN;
}

static int IsVerifyRecoverInit(WP11_Session* session)
{
    return WP11_Session_IsOpInitialized(session,
                                        WP11_INIT_RSA_PKCS_VERIFY_RECOVER) ||
           WP11_Session_IsOpInitialized(session,
                                        WP11_INIT_RSA_X_509_VERIFY_RECOVER);
}

/* Verify-recover shares the verify category but has no Update or Final. */
static int IsVerifyOpInit(WP11_Session* session)
{
    return WP11_Session_IsOpCategoryInit(session, WP11_OP_VERIFY) &&
           !IsVerifyRecoverInit(session);
}

#ifdef DEBUG_WOLFPKCS11
static void (*wp11_keyDecodedHook)(void) = NULL;

/**
 * Test hook: called when CheckKeyDecoded finds the key value decoded.
 *
 * @param  hook  [in]  Function to call, or NULL to remove the hook.
 */
WP11_API void WP11_Test_SetKeyDecodedHook(void (*hook)(void))
{
    wp11_keyDecodedHook = hook;
}
#endif

static CK_RV CheckKeyDecoded(WP11_Object* obj)
{
#ifdef DEBUG_WOLFPKCS11
    void (*hook)(void) = wp11_keyDecodedHook;
#endif

    if (WP11_Object_KeyState(obj) != 0)
        return UndecodedKeyRv(WP11_Object_GetSlot(obj));
#ifdef DEBUG_WOLFPKCS11
    if (hook != NULL)
        hook();
#endif
    return CKR_OK;
}

/* A certificate's type shares the key type field, so only key objects may be
 * used as keys. A data object may seed a derivation. */
static int CheckKeyObject(WP11_Object* obj, CK_ATTRIBUTE_TYPE op)
{
    CK_OBJECT_CLASS objClass = WP11_Object_GetClass(obj);

    if (objClass != CKO_PUBLIC_KEY && objClass != CKO_PRIVATE_KEY &&
            objClass != CKO_SECRET_KEY &&
            (objClass != CKO_DATA || op != CKA_DERIVE)) {
        return (int)CKR_KEY_HANDLE_INVALID;
    }
    return CKR_OK;
}

static int CheckOpSupportedRv(WP11_Object* obj, CK_ATTRIBUTE_TYPE op,
                              CK_RV errRv)
{
    CK_BBOOL haveOp = 0;
    CK_ULONG dataLen = sizeof(haveOp);
    int ret = CheckKeyObject(obj, op);
    if (ret != CKR_OK)
        return ret;
    ret = WP11_Object_GetAttr(obj, op, &haveOp, &dataLen);
    if (ret != 0)
        return ret;
    if (!haveOp) {
        WOLFPKCS11_MSG("Operation not supported by object");
        return (int)errRv;
    }
    return (int)CheckKeyDecoded(obj);
}

static int CheckOpSupported(WP11_Object* obj, CK_ATTRIBUTE_TYPE op)
{
    /* Usage-attribute denial is CKR_KEY_FUNCTION_NOT_PERMITTED; a key-type
     * mismatch is handled separately by the per-mechanism checks. */
    return CheckOpSupportedRv(obj, op, CKR_KEY_FUNCTION_NOT_PERMITTED);
}

static CK_RV SetInitialStates(WP11_Object* key)
{
    CK_RV rv;
    CK_BBOOL trueVar = CK_TRUE;
    CK_BBOOL getVar;
    CK_ULONG getVarLen = sizeof(CK_BBOOL);

    rv = WP11_Object_GetAttr(key, CKA_SENSITIVE, &getVar, &getVarLen);
    if ((rv == CKR_OK) && (getVar == CK_TRUE)) {
        rv = WP11_Object_SetAttr(key, CKA_ALWAYS_SENSITIVE, &trueVar,
                                    sizeof(CK_BBOOL));
    }
    if (rv == CKR_OK) {
        rv = WP11_Object_GetAttr(key, CKA_EXTRACTABLE, &getVar, &getVarLen);
        if ((rv == CKR_OK) && (getVar == CK_FALSE)) {
            rv = WP11_Object_SetAttr(key, CKA_NEVER_EXTRACTABLE, &trueVar,
                                    sizeof(CK_BBOOL));
        }
    }
    return rv;
}

#ifdef WP11_DERIVE_SECRET_KEY
/* PKCS#11 derive rules: the historical flags also need the base key's. */
static CK_RV SetDerivedStates(WP11_Object* key, CK_BBOOL baseAlwaysSensitive,
                              CK_BBOOL baseNeverExtractable)
{
    CK_RV rv;
    CK_BBOOL getVar = CK_FALSE;
    CK_BBOOL state;
    CK_ULONG getVarLen = sizeof(CK_BBOOL);

    rv = WP11_Object_GetAttr(key, CKA_SENSITIVE, &getVar, &getVarLen);
    if (rv == CKR_OK) {
        state = (baseAlwaysSensitive == CK_TRUE && getVar == CK_TRUE) ?
                CK_TRUE : CK_FALSE;
        rv = WP11_Object_SetAttr(key, CKA_ALWAYS_SENSITIVE, &state,
                                 sizeof(CK_BBOOL));
    }
    if (rv == CKR_OK) {
        getVarLen = sizeof(CK_BBOOL);
        rv = WP11_Object_GetAttr(key, CKA_EXTRACTABLE, &getVar, &getVarLen);
    }
    if (rv == CKR_OK) {
        state = (baseNeverExtractable == CK_TRUE && getVar == CK_FALSE) ?
                CK_TRUE : CK_FALSE;
        rv = WP11_Object_SetAttr(key, CKA_NEVER_EXTRACTABLE, &state,
                                 sizeof(CK_BBOOL));
    }
    return rv;
}
#endif

static CK_RV TemplateHasAttribute(CK_ATTRIBUTE_TYPE type,
        CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount)
{
    for (CK_ULONG i = 0; i < ulCount; i++) {
        if (type == pTemplate[i].type)
            return CKR_OK;
    }

    return CKR_ATTRIBUTE_TYPE_INVALID;
}

static CK_RV SetIfNotFound(WP11_Object* obj, CK_ATTRIBUTE_TYPE type,
                           CK_BBOOL state, CK_ATTRIBUTE_PTR pTemplate,
                           CK_ULONG ulCount)
{
    CK_RV ret;

    /* False states are always default */
    if (state == CK_FALSE) {
        return CKR_OK;
    }

    if (TemplateHasAttribute(type, pTemplate, ulCount) == CKR_OK) {
        return CKR_OK;
    }

    ret = WP11_Object_SetAttr(obj, type, &state, sizeof(CK_BBOOL));
    return ret;
}

/* NSS uses wolfPKCS11 as its internal crypto module and relies on the
 * historical permissive behavior: it reads key material directly via
 * C_GetAttributeValue, derives from ephemeral keys without CKA_DERIVE, and
 * uses multi-purpose RSA keys. Selecting NSS support therefore enables all of
 * the "reverting" macros below, so the secure-default and enforcement
 * hardening (F-4063, F-4064, F-4533, F-5519, F-5520) applies only to non-NSS
 * builds. The hardening can still be toggled independently in non-NSS builds
 * via the individual WOLFPKCS11_LEGACY_* macros. */
#ifdef WOLFPKCS11_NSS
    #ifndef WP11_NSS_PERMISSIVE_KEY_DEFAULTS
        #define WP11_NSS_PERMISSIVE_KEY_DEFAULTS        /* F-4063, F-4064 */
    #endif
    #ifndef WOLFPKCS11_LEGACY_EXTRACTABLE_TRUE_DEFAULT
        #define WOLFPKCS11_LEGACY_EXTRACTABLE_TRUE_DEFAULT  /* F-5519 */
    #endif
    #ifndef WOLFPKCS11_LEGACY_RSA_USAGE_DEFAULT
        #define WOLFPKCS11_LEGACY_RSA_USAGE_DEFAULT     /* F-5520 */
    #endif
    #ifndef WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT
        #define WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT     /* F-4533 */
    #endif
#endif

/* A protected TLS 1.2 master secret is kept to the TLS mechanisms (see
 * WP11_Object_SetTls12Only()). Its keys don't take its protection with
 * WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT, so there is nothing to keep. */
#if defined(WOLFSSL_HAVE_PRF) && !defined(WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT)
    #define TLS12_ONLY(obj) ((obj) != NULL && WP11_Object_IsTls12Only(obj))
#else
    #define TLS12_ONLY(obj)     0
#endif

static CK_RV SetAttributeDefaults(WP11_Object* obj, CK_OBJECT_CLASS keyType,
                                  CK_ATTRIBUTE_PTR pTemplate,
                                  CK_ULONG ulCount)
{
    CK_RV ret = CKR_OK;
    CK_BBOOL trueVal = CK_TRUE;
    CK_BBOOL falseVal = CK_FALSE;
    CK_BBOOL encrypt = CK_TRUE;
    CK_BBOOL recover = CK_TRUE;
    /* PKCS#11 v2.40 sec 4.4.1: CKA_WRAP and CKA_UNWRAP default to CK_FALSE.
     * The pre-fix default (CK_TRUE) silently made every secret/RSA key a
     * wrapping key, violating least-privilege (Fenrir 2774). */
#ifdef WOLFPKCS11_LEGACY_WRAP_TRUE_DEFAULT
    CK_BBOOL wrap = CK_TRUE;
#else
    CK_BBOOL wrap = CK_FALSE;
#endif
    CK_BBOOL derive = (keyType == CKO_PUBLIC_KEY ? CK_FALSE : CK_TRUE);
    CK_BBOOL verify = CK_TRUE;
    CK_BBOOL sign = CK_FALSE;

    CK_KEY_TYPE type = WP11_Object_GetType(obj);

    switch (type) {
        /* If we implement DSA
        case CKK_DSA:
            encrypt = CK_FALSE;
            recover = CK_FALSE;
            wrap = CK_FALSE;
            sign = CK_TRUE;
            derive = CK_FALSE;
            break;
        */
        case CKK_RSA:
            derive = CK_FALSE;
            sign = CK_TRUE;
            break;
        case CKK_DH:
            verify = CK_FALSE;
            derive = CK_TRUE;
            encrypt = CK_FALSE;
            recover = CK_FALSE;
            wrap = CK_FALSE;
            break;
        case CKK_EC:
            derive = CK_FALSE;
            verify = CK_TRUE;
            encrypt = CK_FALSE;
            recover = CK_FALSE;
            wrap = CK_FALSE;
            sign = CK_TRUE;
            break;
        case CKK_ML_DSA:
        case CKK_HSS:
        case CKK_XMSS:
        case CKK_XMSSMT:
            derive = CK_FALSE;
            verify = CK_TRUE;
            encrypt = CK_FALSE;
            recover = CK_FALSE;
            wrap = CK_FALSE;
            sign = CK_TRUE;
            break;
        case CKK_ML_KEM:
            derive = CK_FALSE;
            verify = CK_FALSE;
            encrypt = CK_FALSE;
            recover = CK_FALSE;
            wrap = CK_FALSE;
            sign = CK_FALSE;
            break;
    }

    /* Defaults if not set */
    switch (keyType) {
        case CKO_PUBLIC_KEY:
#ifndef WOLFPKCS11_LEGACY_PRIVATE_FALSE_DEFAULT
            /* Spec default: public keys are CKA_PRIVATE=FALSE (this is also
             * what the historical implementation produced, but make it
             * explicit so the default is stable when the macro toggles
             * private/secret keys below). */
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_PRIVATE, falseVal, pTemplate,
                                    ulCount);
#endif
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_ENCRYPT, encrypt, pTemplate,
                                    ulCount);
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_VERIFY, verify, pTemplate,
                                    ulCount);
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_VERIFY_RECOVER, recover, pTemplate,
                                    ulCount);
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_WRAP, wrap, pTemplate, ulCount);
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_DERIVE, derive, pTemplate,
                                    ulCount);
#ifdef WOLFPKCS11_MLKEM
            if (ret == CKR_OK && type == CKK_ML_KEM)
                ret = SetIfNotFound(obj, CKA_ENCAPSULATE, trueVal, pTemplate,
                                    ulCount);
#endif
            break;
        case CKO_SECRET_KEY:
#ifndef WOLFPKCS11_LEGACY_PRIVATE_FALSE_DEFAULT
            /* PKCS#11 v2.40 sec 4.4.1: secret keys default to
             * CKA_PRIVATE=CK_TRUE (Fenrir 2370). */
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_PRIVATE, trueVal, pTemplate,
                                    ulCount);
#endif
            /* F-4063: default secret keys to CKA_SENSITIVE=CK_TRUE. */
#ifndef WP11_NSS_PERMISSIVE_KEY_DEFAULTS
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_SENSITIVE, trueVal, pTemplate,
                                    ulCount);
#endif
            /* F-5519: default secret keys to CKA_EXTRACTABLE=CK_FALSE so they
             * are not wrap-exportable unless the template opts in. */
#ifdef WOLFPKCS11_LEGACY_EXTRACTABLE_TRUE_DEFAULT
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_EXTRACTABLE, trueVal, pTemplate,
                                    ulCount);
#endif
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_ENCRYPT, trueVal, pTemplate,
                                    ulCount);
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_DECRYPT, trueVal, pTemplate,
                                    ulCount);
            /* CKA_SIGN / CKA_VERIFY default false */
            /* CKA_WRAP / CKA_UNWRAP defaults follow the macro-gated `wrap'
             * (CK_TRUE under the legacy macro, CK_FALSE per spec). */
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_WRAP, wrap, pTemplate, ulCount);
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_UNWRAP, wrap, pTemplate,
                                    ulCount);
            break;
        case CKO_PRIVATE_KEY:
#ifndef WOLFPKCS11_LEGACY_PRIVATE_FALSE_DEFAULT
            /* PKCS#11 v2.40 sec 4.4.1: private keys default to
             * CKA_PRIVATE=CK_TRUE (Fenrir 2370). */
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_PRIVATE, trueVal, pTemplate,
                                    ulCount);
#endif
            /* F-4063: default private keys to CKA_SENSITIVE=CK_TRUE and
             * CKA_EXTRACTABLE=CK_FALSE. */
#ifndef WP11_NSS_PERMISSIVE_KEY_DEFAULTS
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_SENSITIVE, trueVal, pTemplate,
                                    ulCount);
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_EXTRACTABLE, falseVal, pTemplate,
                                    ulCount);
#else
            /* NSS operates as the internal crypto module and needs both
             * non-sensitive and extractable private keys to read key material
             * directly via C_GetAttributeValue during TLS operations. */
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_EXTRACTABLE, trueVal, pTemplate,
                                    ulCount);
#endif
            /* F-5520: RSA private-key usage is opt-in. A minimal template
             * otherwise grants CKA_DECRYPT, CKA_SIGN and CKA_SIGN_RECOVER all
             * at once, so a key intended for one purpose is silently accepted
             * for several. Require each use to be requested explicitly. */
#ifndef WOLFPKCS11_LEGACY_RSA_USAGE_DEFAULT
            if (type == CKK_RSA) {
                encrypt = CK_FALSE;  /* CKA_DECRYPT */
                sign    = CK_FALSE;  /* CKA_SIGN */
                recover = CK_FALSE;  /* CKA_SIGN_RECOVER */
            }
#endif
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_DECRYPT, encrypt, pTemplate,
                                    ulCount);
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_SIGN, sign, pTemplate, ulCount);
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_SIGN_RECOVER, recover, pTemplate,
                                    ulCount);
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_UNWRAP, wrap, pTemplate, ulCount);
            if (ret == CKR_OK)
                ret = SetIfNotFound(obj, CKA_DERIVE, derive, pTemplate,
                                    ulCount);
#ifdef WOLFPKCS11_MLKEM
            if (ret == CKR_OK && type == CKK_ML_KEM)
                ret = SetIfNotFound(obj, CKA_DECAPSULATE, trueVal, pTemplate,
                                    ulCount);
#endif
            break;
    }

    /* Next two are forced attributes */
    if (ret == CKR_OK &&
        (keyType == CKO_PRIVATE_KEY || keyType == CKO_SECRET_KEY)) {
            ret = WP11_Object_SetAttr(obj, CKA_ALWAYS_SENSITIVE, &falseVal,
                                      sizeof(CK_BBOOL));
            if (ret == CKR_OK)
                ret = WP11_Object_SetAttr(obj, CKA_NEVER_EXTRACTABLE, &falseVal,
                                          sizeof(CK_BBOOL));
    }

    return ret;
}

/* Policy checks for one template attribute against the object's current
 * state. Run over the whole template before any change, and again just before
 * each write so a concurrent update is not undone using a stale result. */
static CK_RV CheckAttributeUpdate(WP11_Session* session, WP11_Object* obj,
                                  CK_ATTRIBUTE* attr, CK_OBJECT_CLASS objClass,
                                  CK_BBOOL newObject)
{
    CK_RV rv;
    CK_BBOOL getVar;
    CK_ULONG getVarLen;
    byte roCur[sizeof(CK_ULONG)];
    CK_ULONG roCurLen;
    int ret;

    /* Cannot change sensitive from true to false */
    if (attr->type == CKA_SENSITIVE) {
        getVarLen = sizeof(getVar);
        rv = WP11_Object_GetAttr(obj, CKA_SENSITIVE, &getVar, &getVarLen);
        if (rv != CKR_OK)
            return rv;

        if ((getVar == CK_TRUE) && (*(CK_BBOOL*)attr->pValue == CK_FALSE))
            return CKR_ATTRIBUTE_READ_ONLY;
    }
    /* Cannot change extractable from false to true */
    if (!newObject && attr->type == CKA_EXTRACTABLE) {
        getVarLen = sizeof(getVar);
        rv = WP11_Object_GetAttr(obj, CKA_EXTRACTABLE, &getVar,
                                 &getVarLen);
        if (rv != CKR_OK)
            return rv;

        if ((getVar == CK_FALSE) && (*(CK_BBOOL*)attr->pValue == CK_TRUE))
            return CKR_ATTRIBUTE_READ_ONLY;
    }
    /* Cannot change wrap with trusted from true to false */
    if (!newObject && attr->type == CKA_WRAP_WITH_TRUSTED) {
        getVarLen = sizeof(getVar);
        rv = WP11_Object_GetAttr(obj, CKA_WRAP_WITH_TRUSTED, &getVar,
                                 &getVarLen);
        if (rv != CKR_OK)
            return rv;

        if ((getVar == CK_TRUE) && (*(CK_BBOOL*)attr->pValue == CK_FALSE))
            return CKR_ATTRIBUTE_READ_ONLY;
    }
    /* PKCS#11 v2.40 sec 4.4.1: once CKA_COPYABLE/CKA_DESTROYABLE has been
     * set to CK_FALSE it cannot be set back to CK_TRUE. Read the stored
     * flag bit directly so the check is independent of the GetAttr view
     * (which the legacy macro may override). */
    if (!newObject && attr->type == CKA_COPYABLE) {
        if (attr->pValue == NULL ||
                attr->ulValueLen != sizeof(CK_BBOOL))
            return CKR_ATTRIBUTE_VALUE_INVALID;
        if (!WP11_Object_IsCopyable(obj) &&
                *(CK_BBOOL*)attr->pValue == CK_TRUE)
            return CKR_ATTRIBUTE_READ_ONLY;
    }
    if (!newObject && attr->type == CKA_DESTROYABLE) {
        if (attr->pValue == NULL ||
                attr->ulValueLen != sizeof(CK_BBOOL))
            return CKR_ATTRIBUTE_VALUE_INVALID;
        if (!WP11_Object_IsDestroyable(obj) &&
                *(CK_BBOOL*)attr->pValue == CK_TRUE)
            return CKR_ATTRIBUTE_READ_ONLY;
    }
    /* PKCS#11 v2.40 sec 4.5: only an SO session may set CKA_TRUSTED to
     * CK_TRUE. A regular-user session must not forge trust and bypass the
     * CKA_WRAP_WITH_TRUSTED export gate enforced by C_WrapKey. Not
     * qualified with !newObject so it also stops C_CreateObject /
     * C_GenerateKey from minting a trusted key. CheckAttributes above has
     * already validated CKA_TRUSTED as a well-formed CK_BBOOL. */
    if (attr->type == CKA_TRUSTED &&
            *(CK_BBOOL*)attr->pValue == CK_TRUE &&
            WP11_Session_GetState(session) != WP11_APP_STATE_RW_SO) {
        return CKR_ATTRIBUTE_READ_ONLY;
    }
    /* Context-specific login is not supported, so per-use authentication
     * could not be enforced. */
    if (attr->type == CKA_ALWAYS_AUTHENTICATE &&
            *(CK_BBOOL*)attr->pValue == CK_TRUE) {
        return CKR_ATTRIBUTE_VALUE_INVALID;
    }
    /* Certificate attributes; NSS trust objects carry them too. */
    if ((attr->type == CKA_ISSUER || attr->type == CKA_SERIAL_NUMBER) &&
            objClass != CKO_CERTIFICATE
#ifdef WOLFPKCS11_NSS
            && objClass != CKO_NSS_TRUST
#endif
            ) {
        return CKR_ATTRIBUTE_TYPE_INVALID;
    }
    if (attr->type == CKA_SUBJECT && objClass != CKO_CERTIFICATE &&
            objClass != CKO_PUBLIC_KEY && objClass != CKO_PRIVATE_KEY
#ifdef WOLFPKCS11_NSS
            && objClass != CKO_NSS_TRUST
#endif
            ) {
        return CKR_ATTRIBUTE_TYPE_INVALID;
    }
    if (TemplateIndex(attr->type) >= 0) {
        if (!ClassHasTemplate(objClass, attr->type))
            return CKR_ATTRIBUTE_TYPE_INVALID;
        if (!newObject)
            return CKR_ATTRIBUTE_READ_ONLY;
    }
    /* The type-specific storage was allocated for the creation class. */
    if (newObject && attr->type == CKA_CLASS &&
            *(CK_OBJECT_CLASS*)attr->pValue != objClass) {
        return CKR_TEMPLATE_INCONSISTENT;
    }
    /* Derived by the token; never accepted in a creation template. */
    if (newObject && (attr->type == CKA_ALWAYS_SENSITIVE ||
                      attr->type == CKA_NEVER_EXTRACTABLE)) {
        return CKR_ATTRIBUTE_READ_ONLY;
    }
    /* These class/identity and generated-state attributes are read-only
     * once the object exists; reject a change. Setting the current value
     * is a no-op. */
    if (!newObject && (attr->type == CKA_CLASS ||
                       attr->type == CKA_KEY_TYPE ||
                       attr->type == CKA_CERTIFICATE_TYPE ||
                       attr->type == CKA_LOCAL ||
                       attr->type == CKA_KEY_GEN_MECHANISM ||
                       attr->type == CKA_ALWAYS_SENSITIVE ||
                       attr->type == CKA_NEVER_EXTRACTABLE)) {
        roCurLen = sizeof(roCur);
        ret = WP11_Object_GetAttr(obj, attr->type, roCur, &roCurLen);
        /* Not an attribute of this object, e.g. CKA_KEY_TYPE on a
         * certificate. */
        if (ret == CKR_ATTRIBUTE_TYPE_INVALID)
            return CKR_ATTRIBUTE_TYPE_INVALID;
        if (ret == 0 &&
            (attr->pValue == NULL || attr->ulValueLen != roCurLen ||
             XMEMCMP(attr->pValue, roCur, roCurLen) != 0)) {
            return CKR_ATTRIBUTE_READ_ONLY;
        }
    }

    return CKR_OK;
}

/**
 * Check a CKA_CHECK_VALUE given for a secret key against the key's own (PKCS#11
 * 3.2 section 4.11). The key value must be set. A key type without a check
 * value ignores the attribute.
 *
 * @param  obj        [in]  Object to check. Only secret keys are checked.
 * @param  pTemplate  [in]  Template of attributes given for the object.
 * @param  ulCount    [in]  Number of attribute triplets in template.
 * @return  CKR_ATTRIBUTE_VALUE_INVALID when the check value does not match.
 *          CKR_USER_NOT_LOGGED_IN when the key needs a login to be read.
 *          CKR_FUNCTION_FAILED when the check value cannot be computed.
 *          CKR_OK on success.
 */
static CK_RV CheckSecretKeyCheckValue(WP11_Object* obj,
                                      CK_ATTRIBUTE_PTR pTemplate,
                                      CK_ULONG ulCount)
{
    int ret;
    int i;
    int computed = 0;
    byte checkValue[sizeof(CK_ULONG)];
    CK_ULONG len = sizeof(checkValue);

    if (WP11_Object_GetClass(obj) != CKO_SECRET_KEY)
        return CKR_OK;

    for (i = 0; i < (int)ulCount; i++) {
        if (pTemplate[i].type != CKA_CHECK_VALUE)
            continue;
        if (!computed) {
            ret = WP11_Object_GetAttr(obj, CKA_CHECK_VALUE, checkValue, &len);
            if (ret == NOT_AVAILABLE_E)
                return CKR_OK;
            if (ret == CKR_ATTRIBUTE_SENSITIVE)
                return UndecodedKeyRv(WP11_Object_GetSlot(obj));
            if (ret != 0)
                return CKR_FUNCTION_FAILED;
            computed = 1;
        }
        if (pTemplate[i].pValue == NULL || pTemplate[i].ulValueLen != len ||
                !WP11_ConstantCompare(checkValue, (byte*)pTemplate[i].pValue,
                                      (int)len)) {
            return CKR_ATTRIBUTE_VALUE_INVALID;
        }
    }

    return CKR_OK;
}

/**
 * Set the values of the attributes into the object.
 *
 * @param  session    [in]  Session object.
 * @param  obj        [in]  Object to set value against.
 * @param  pTemplate  [in]  Template of attributes set against object.
 * @param  ulCount    [in]  Number of attribute triplets in template.
 * @param  newObject  [in]  Whether the object is being created.
 * @param  applied    [out] Set to 1 once the object starts to change. May be
 *                          NULL.
 * @return  CKR_ARGUMENTS_BAD when pTemplate is NULL or ulCount is too large.
 *          CKR_SESSION_READ_ONLY when the session cannot modify objects.
 *          CKR_ATTRIBUTE_TYPE_INVALID if the attribute type is not supported.
 *          CKR_ATTRIBUTE_VALUE_INVALID if value or length is not valid for
 *          data type.
 *          CK_UNAVAILABLE_INFORMATION when an attribute type is not supported
 *          for modification.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when getting a value fails.
 *          CKR_OK on success.
 */
static CK_RV SetAttributeValue(WP11_Session* session, WP11_Object* obj,
                               CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                               CK_BBOOL newObject, int* applied)
{
    int ret = 0;
    CK_RV rv;
    CK_ATTRIBUTE* attr;
    int i, j;
    unsigned char* data[OBJ_MAX_PARAMS] = { 0, };
    CK_ULONG len[OBJ_MAX_PARAMS] = { 0, };
    int present[OBJ_MAX_PARAMS] = { 0, };
    CK_ATTRIBUTE_TYPE* attrs = NULL;
    int cnt;
    CK_BBOOL attrsFound = 0;
    int haveTmpl = 0;
    byte* enc = NULL;
    int encSz = 0;
    CK_KEY_TYPE type;
    CK_OBJECT_CLASS objClass;

    if (pTemplate == NULL || ulCount > (CK_ULONG)INT_MAX)
        return CKR_ARGUMENTS_BAD;
    /* Only require R/W session for token objects */
    if (!WP11_Session_IsRW(session) && WP11_Object_OnToken(obj))
        return CKR_SESSION_READ_ONLY;

    /* CKA_MODIFIABLE enforcement (Fenrir 1343) lives in C_SetAttributeValue,
     * not this shared helper - C_CopyObject also funnels through here with
     * newObject=FALSE after the new object has just inherited the source
     * object's modifiable flag via WP11_Object_Copy. What a copy may change is
     * checked by CheckCopyFlags. */

    rv = CheckAttributes(pTemplate, ulCount, 1);
    if (rv != CKR_OK)
        return rv;

    /* CKA_UNIQUE_ID is generated and owned by the token; a caller may never
     * supply or change it. Reject before any setter runs so a mixed template
     * fails without mutating another attribute. */
    for (i = 0; i < (int)ulCount; i++) {
        if (pTemplate[i].type == CKA_UNIQUE_ID)
            return CKR_ATTRIBUTE_READ_ONLY;
    }

    type = WP11_Object_GetType(obj);
    objClass = WP11_Object_GetClass(obj);
    if (objClass == CKO_CERTIFICATE) {
        attrs = certParams;
        cnt = CERT_PARAMS_CNT;
    }
#ifdef WOLFPKCS11_NSS
    else if (objClass == CKO_NSS_TRUST) {
        attrs = trustParams;
        cnt = TRUST_PARAMS_CNT;
    }
#endif
    else if (objClass == CKO_DATA) {
        attrs = genericDataParams;
        cnt = DATA_PARAMS_CNT;
    }
    else {
        /* Get the value and length of key specific attribute types. */
        switch (type) {
        #ifndef NO_RSA
            case CKK_RSA:
                attrs = rsaKeyParams;
                cnt = RSA_KEY_PARAMS_CNT;
                break;
        #endif
        #ifdef HAVE_ECC
            case CKK_EC:
                attrs = ecKeyParams;
                cnt = EC_KEY_PARAMS_CNT;
                break;
        #endif
        #ifdef WOLFPKCS11_MLDSA
            case CKK_ML_DSA:
                attrs = mldsaKeyParams;
                cnt = MLDSA_KEY_PARAMS_CNT;
                break;
        #endif
        #ifndef NO_DH
            case CKK_DH:
                attrs = dhKeyParams;
                cnt = DH_KEY_PARAMS_CNT;
                break;
        #endif
        #ifdef WOLFPKCS11_MLKEM
            case CKK_ML_KEM:
                attrs = mlKemKeyParams;
                cnt = MLKEM_KEY_PARAMS_CNT;
                break;
        #endif
        #ifdef WOLFPKCS11_LMS
            case CKK_HSS:
                attrs = hssKeyParams;
                cnt = HSS_KEY_PARAMS_CNT;
                break;
        #endif
        #ifdef WOLFPKCS11_XMSS
            case CKK_XMSS:
            case CKK_XMSSMT:
                attrs = xmssKeyParams;
                cnt = XMSS_KEY_PARAMS_CNT;
                break;
        #endif
        #ifdef WOLFPKCS11_HKDF
            case CKK_HKDF:
        #endif
        #ifndef NO_AES
            case CKK_AES:
        #endif
            case CKK_GENERIC_SECRET:
                attrs = secretKeyParams;
                cnt = SECRET_KEY_PARAMS_CNT;
                break;
            default:
                (void)len;
                return CKR_OBJECT_HANDLE_INVALID;
        }
    }

    /* Key components and a certificate's value are fixed once the object
     * exists (PKCS#11 v2.40 sec 4.6.3, 4.8). */
    if (!newObject && objClass != CKO_DATA
#ifdef WOLFPKCS11_NSS
            && objClass != CKO_NSS_TRUST
#endif
            ) {
        for (i = 0; i < cnt; i++) {
            if (objClass == CKO_CERTIFICATE && attrs[i] != CKA_VALUE)
                continue;
            for (j = 0; j < (int)ulCount; j++) {
                if (attrs[i] == pTemplate[j].type)
                    return CKR_ATTRIBUTE_READ_ONLY;
            }
        }
    }

    /* Validate the whole template before any setter runs so a rejected
     * update leaves the object unchanged. */
    for (i = 0; i < (int)ulCount; i++) {
        rv = CheckAttributeUpdate(session, obj, &pTemplate[i], objClass,
                                  newObject);
        if (rv != CKR_OK)
            return rv;
    }
    rv = EncodeTemplates(pTemplate, ulCount, NULL, NULL);
    if (rv != CKR_OK)
        return rv;
    /* A new key may get its value later, so AddObject checks that one. */
    if (!newObject) {
    #ifdef WOLFSSL_STM32U5_DHUK
        /* The device and IV can change the key, and so its check value. */
        CK_ATTRIBUTE* checkAttr = NULL;
        CK_ATTRIBUTE* devAttr = NULL;
        CK_ATTRIBUTE* ivAttr = NULL;

        FindAttributeType(pTemplate, ulCount, CKA_CHECK_VALUE, &checkAttr);
        FindAttributeType(pTemplate, ulCount, CKA_WOLFSSL_DEVID, &devAttr);
        FindAttributeType(pTemplate, ulCount, CKA_WOLFSSL_DHUK_IV, &ivAttr);
        if (objClass == CKO_SECRET_KEY && checkAttr != NULL &&
                (devAttr != NULL || ivAttr != NULL)) {
            return CKR_TEMPLATE_INCONSISTENT;
        }
    #endif
        rv = CheckSecretKeyCheckValue(obj, pTemplate, ulCount);
        if (rv != CKR_OK)
            return rv;
    }

    for (i = 0; i < cnt; i++) {
        for (j = 0; j < (int)ulCount; j++) {
            if (attrs[i] == pTemplate[j].type) {
                attrsFound = 1;
            #ifdef HAVE_ECC
                /* NSS sends an empty CKA_EC_POINT on a private key whose
                 * PKCS#8 has no public value. The point is optional there, so
                 * treat it as not given. */
                if (type == CKK_EC && objClass == CKO_PRIVATE_KEY &&
                        attrs[i] == CKA_EC_POINT &&
                        pTemplate[j].ulValueLen == 0) {
                    break;
                }
            #endif
                present[i] = 1;
                data[i] = (unsigned char*)pTemplate[j].pValue;
                if (data[i] == NULL) {
                    /* For CKO_DATA, values can be NULL */
                    if (objClass != CKO_DATA)
                        return CKR_ATTRIBUTE_VALUE_INVALID;
                }
                len[i] = pTemplate[j].ulValueLen;
                break;
            }
        }
    }

    if (applied != NULL)
        *applied = 1;
    if (newObject == CK_TRUE || attrsFound == 1) {
        if (objClass == CKO_CERTIFICATE) {
            ret = WP11_Object_SetCert(obj, data, len);
        }
#ifdef WOLFPKCS11_NSS
        else if (objClass == CKO_NSS_TRUST) {
            ret = WP11_Object_SetTrust(obj, data, len);
        }
#endif
        else if (objClass == CKO_DATA) {
            ret = WP11_Object_DataObject(obj, data, len, present);
        }
        else {
            /* Set the value and length of key specific attributes
            * Old key data is cleared.
            */
            switch (type) {
        #ifndef NO_RSA
                case CKK_RSA:
                    ret = WP11_Object_SetRsaKey(obj, data, len);
                    /* A modulus size or component the key cannot take. */
                    if (ret == BAD_FUNC_ARG)
                        return CKR_ATTRIBUTE_VALUE_INVALID;
                    break;
        #endif
        #ifdef HAVE_ECC
                case CKK_EC:
                    ret = WP11_Object_SetEcKey(obj, data, len);
                    /* Key material without CKA_EC_PARAMS, or a bad value. */
                    if (ret == BAD_FUNC_ARG && data[0] == NULL)
                        return CKR_TEMPLATE_INCOMPLETE;
                    if (ret == BAD_FUNC_ARG)
                        return CKR_ATTRIBUTE_VALUE_INVALID;
                    if (ret == ECC_CURVE_OID_E)
                        return CKR_CURVE_NOT_SUPPORTED;
                    break;
        #endif
        #ifdef WOLFPKCS11_MLDSA
                case CKK_ML_DSA:
                    if (objClass == CKO_PUBLIC_KEY && data[1] != NULL)
                        return CKR_TEMPLATE_INCONSISTENT;
                    ret = WP11_Object_SetMldsaKey(obj, data, len);
                    if (ret == NOT_COMPILED_IN)
                        return CKR_PARAMETER_SET_NOT_SUPPORTED;
                    if (ret == BAD_FUNC_ARG || ret == BUFFER_E ||
                            ret == PUBLIC_KEY_E)
                        return CKR_ATTRIBUTE_VALUE_INVALID;
                    break;
        #endif
        #ifndef NO_DH
                case CKK_DH:
                    ret = WP11_Object_SetDhKey(obj, data, len);
                    /* Parameters or a value larger than the key can hold. */
                    if (ret == BAD_FUNC_ARG)
                        return CKR_ATTRIBUTE_VALUE_INVALID;
                    break;
        #endif
        #ifdef WOLFPKCS11_MLKEM
                case CKK_ML_KEM:
                    if (objClass == CKO_PUBLIC_KEY && data[1] != NULL)
                        return CKR_TEMPLATE_INCONSISTENT;
                    ret = WP11_Object_SetMlKemKey(obj, data, len);
                    if (ret == NOT_COMPILED_IN)
                        return CKR_PARAMETER_SET_NOT_SUPPORTED;
                    if (ret == BAD_FUNC_ARG || ret == BUFFER_E ||
                            ret == PUBLIC_KEY_E)
                        return CKR_ATTRIBUTE_VALUE_INVALID;
                #if LIBWOLFSSL_VERSION_HEX >= 0x05009000
                    if (ret == MLKEM_PUB_HASH_E)
                        return CKR_ATTRIBUTE_VALUE_INVALID;
                #endif
                    break;
        #endif
        #ifdef WOLFPKCS11_LMS
                case CKK_HSS:
                    ret = WP11_Object_SetHssKey(obj, data, len);
                    /* Importing parses the caller-supplied public key, so any
                     * failure other than out-of-memory means the CKA_VALUE or a
                     * parameter attribute is bad (wrong length, unknown LMS/LMOTS
                     * type, unparsable header), not an internal fault. MEMORY_E
                     * falls through to CKR_DEVICE_MEMORY below. */
                    if (ret != 0 && ret != MEMORY_E) {
                        return CKR_ATTRIBUTE_VALUE_INVALID;
                    }
                    break;
        #endif
        #ifdef WOLFPKCS11_XMSS
                case CKK_XMSS:
                case CKK_XMSSMT:
                    ret = WP11_Object_SetXmssKey(obj, data, len);
                    /* wolfSSL does not know the OID in the key. */
                    if (ret == NOT_COMPILED_IN)
                        return CKR_PARAMETER_SET_NOT_SUPPORTED;
                    /* Any other failure but memory is a bad key value. */
                    if (ret != 0 && ret != MEMORY_E) {
                        return CKR_ATTRIBUTE_VALUE_INVALID;
                    }
                    break;
        #endif
        #ifndef NO_AES
                case CKK_AES:
        #endif
        #ifdef WOLFPKCS11_HKDF
                case CKK_HKDF:
        #endif
                case CKK_GENERIC_SECRET:
                    ret = WP11_Object_SetSecretKey(obj, data, len);
                    /* A length the key type cannot take. */
                    if (ret == BAD_FUNC_ARG || ret == BUFFER_E)
                        return CKR_ATTRIBUTE_VALUE_INVALID;
                    break;
                default:
                    break;
            }
        }
        if (ret == MEMORY_E || ret == MP_MEM)
            return CKR_DEVICE_MEMORY;
        if (ret != 0)
            return CKR_FUNCTION_FAILED;
    }

    /* Set remaining attributes - key specific attributes ignored. */
    for (i = 0; i < (int)ulCount; i++) {
        attr = &pTemplate[i];
        rv = CheckAttributeUpdate(session, obj, attr, objClass, newObject);
        if (rv != CKR_OK)
            return rv;
        if (TemplateIndex(attr->type) >= 0) {
            haveTmpl = 1;
            continue;
        }
        if (newObject) {
            ret = WP11_Object_SetAttr(obj, attr->type, (byte*)attr->pValue,
                                      attr->ulValueLen);
        }
        else {
            ret = WP11_Object_UpdateAttr(obj, attr->type, (byte*)attr->pValue,
                                         attr->ulValueLen);
        }
        if (ret == MEMORY_E)
            return CKR_DEVICE_MEMORY;
        else if (ret == NOT_AVAILABLE_E)
            return CKR_ATTRIBUTE_READ_ONLY;
        else if (ret == BAD_FUNC_ARG || ret == BUFFER_E)
            return CKR_ATTRIBUTE_VALUE_INVALID;
        else if (ret == BAD_STATE_E)
            return UndecodedKeyRv(WP11_Session_GetSlot(session));
        else if (ret != 0)
            return CKR_FUNCTION_FAILED;
    }

    if (haveTmpl) {
        rv = EncodeTemplates(pTemplate, ulCount, &enc, &encSz);
        if (rv == CKR_OK && WP11_Object_SetAttrTemplates(obj, enc, encSz) != 0)
            rv = CKR_DEVICE_MEMORY;
        XFREE(enc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (rv != CKR_OK)
            return rv;
    }

    return CKR_OK;
}

/**
 * New Object object.
 *
 * @param  session    [in]   Session object.
 * @param  keyType    [in]   Type of key object.
 * @param  keyClass   [in]   Class of key object.
 * @param  pTemplate  [in]   Array of attributes to create object with.
 * @param  ulCount    [in]   Count of elements in array.
 * @param  object     [out]  New Object object.
 * @return  CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when setting an attribute fails.
 *          CKR_OK on success.
 */
static CK_RV NewObject(WP11_Session* session, CK_KEY_TYPE keyType,
                       CK_OBJECT_CLASS keyClass, CK_ATTRIBUTE_PTR pTemplate,
                       CK_ULONG ulCount, WP11_Object** object)
{
    int ret;
    CK_RV rv;
    WP11_Object* obj = NULL;

    ret = WP11_Object_New(session, keyType, &obj);
    if (ret == MEMORY_E)
        return CKR_DEVICE_MEMORY;
    if (ret != 0)
        return CKR_FUNCTION_FAILED;

    ret = WP11_Object_SetClass(obj, keyClass);
    if (ret != 0) {
        WP11_Object_Free(obj);
        return CKR_FUNCTION_FAILED;
    }

    /* Now that object class is set, allocate type-specific data */
    ret = wp11_Object_AllocateTypeData(obj);
    if (ret == MEMORY_E) {
        WP11_Object_Free(obj);
        return CKR_DEVICE_MEMORY;
    }
    if (ret != 0) {
        WP11_Object_Free(obj);
        return CKR_FUNCTION_FAILED;
    }

    rv = SetAttributeValue(session, obj, pTemplate, ulCount, CK_TRUE, NULL);
    if (rv != CKR_OK) {
        WP11_Object_Free(obj);
        return rv;
    }

    switch(keyClass) {
        case CKO_PRIVATE_KEY:
        case CKO_SECRET_KEY:
        case CKO_PUBLIC_KEY:
            rv = SetAttributeDefaults(obj, keyClass, pTemplate, ulCount);
            break;
        default:
            /* For other types, such as potential CKO_DATA, not needed */
            rv = CKR_OK;
            break;
    }
    if (rv != CKR_OK) {
        WP11_Object_Free(obj);
        return rv;
    }

    *object = obj;

    return CKR_OK;
}

/**
 * Load a token object's token again when another process has stored it since,
 * so the call uses the current token.
 *
 * @param  session  [in]  Session object.
 * @param  hObject  [in]  Handle of the object used.
 * @return  CKR_TOKEN_WRITE_PROTECTED when the token is out of date and holds
 *          changes that are not stored.
 *          CKR_FUNCTION_FAILED when loading the token failed.
 *          CKR_OK otherwise.
 */
static CK_RV RefreshForObject(WP11_Session* session, CK_OBJECT_HANDLE hObject)
{
    WP11_Slot* slot = WP11_Session_GetSlot(session);

    if (!WP11_Object_HandleOnToken(hObject) || !WP11_Session_IsRW(session))
        return CKR_OK;
    return WP11_Slot_StaleRv(slot, WP11_Slot_Refresh(slot));
}

/**
 * Take back an object that a failing call added. Other sessions may already
 * use it, so it is discarded like a destroyed object. One that a store without
 * a batch fails to let go of stays on the token.
 *
 * @param  session  [in]      Session the call is made on.
 * @param  obj      [in]      Object the call added.
 * @param  handle   [in,out]  Handle of the object; set to CK_INVALID_HANDLE.
 */
static void RemoveAddedObject(WP11_Session* session, WP11_Object* obj,
                              CK_OBJECT_HANDLE* handle)
{
    int ret;
    int attempt;
    WP11_Slot* slot = WP11_Session_GetSlot(session);
    int onToken = WP11_Object_HandleOnToken(*handle);

    for (attempt = 0; attempt < 4; attempt++) {
        ret = WP11_Session_RemoveObjectByHandle(session, obj, *handle, 0);
        /* A reload of the token replaced the object under the same handle. */
        if (ret == WP11_OBJECT_ALREADY_REMOVED) {
            if (!onToken || WP11_Slot_FindTokenObject(slot, *handle, &obj) != 0)
                break;
            continue;
        }
        if (ret == WP11_OBJECT_STILL_STORED)
            break;
        WP11_Slot_DiscardObject(slot, obj);
        /* A refused pass removed it only in memory, so load and retry. */
        if (ret != BAD_STATE_E || WP11_Slot_Refresh(slot) != 0 ||
                WP11_Slot_FindTokenObject(slot, *handle, &obj) != 0) {
            break;
        }
    }
    *handle = CK_INVALID_HANDLE;
}

/**
 * Add an object to the session.
 *
 * @param  session    [in]   Session object.
 * @param  object     [in]   Object object.
 * @param  pTemplate  [in]   Array of attributes.
 * @param  ulCount    [in]   Count of elements in array.
 * @param  phKey      [out]  Handle to new key object.
 * @return  CKR_ATTRIBUTE_VALUE_INVALID when attribute value is not valid for
 *          data type.
 *          CKR_USER_NOT_LOGGED_IN when a private object needs a login, or a
 *          token key object needs the token key of a logged in user.
 *          CKR_DEVICE_MEMORY when the object table is full or memory
 *          allocation fails.
 *          CKR_FUNCTION_FAILED when setting an attribute fails.
 *          CKR_OK on success.
 */
static CK_RV AddObject(WP11_Session* session, WP11_Object* object,
                       CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                       CK_OBJECT_HANDLE_PTR phKey)
{
    int ret;
    CK_RV rv;
    CK_ATTRIBUTE* attr;
    int onToken = 0;

    FindAttributeType(pTemplate, ulCount, CKA_TOKEN, &attr);
    if (attr != NULL) {
        if (attr->pValue == NULL)
            return CKR_ATTRIBUTE_VALUE_INVALID;
        if (attr->ulValueLen != sizeof(CK_BBOOL))
            return CKR_ATTRIBUTE_VALUE_INVALID;
        onToken = *(CK_BBOOL*)attr->pValue;
    }

    rv = CheckSecretKeyCheckValue(object, pTemplate, ulCount);
    if (rv != CKR_OK)
        return rv;

    ret = WP11_Session_AddObject(session, onToken, object);
    if (ret == PIN_INVALID_E)
        return CKR_USER_NOT_LOGGED_IN;
    if (ret == OBJ_COUNT_E || ret == MEMORY_E)
        return CKR_DEVICE_MEMORY;
    if (ret == BAD_STATE_E)
        return WP11_Slot_StaleRv(WP11_Session_GetSlot(session), BAD_STATE_E);
    if (ret != 0)
        return CKR_FUNCTION_FAILED;

    *phKey = WP11_Object_GetHandle(object);

    return CKR_OK;
}

#ifndef NO_RSA
/**
 * Create an RSA private key object in the session or on the token associated with the session.
 *
 * @param  session    [in]   Handle of session.
 * @param  pTemplate  [in]   Template of attributes for object.
 * @param  ulCount    [in]   Number of attribute triplets in template.
 * @param  derBuf     [in]   DER-encoded private key
 * @param  derLen     [in]   Length of the DER-encoded key data
 * @param  phKey      [out]  pointer to hold the handle to the new key object
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pTemplate or phObject is NULL.
 *          CKR_SESSION_READ_ONLY when the session cannot create objects.
 *          CKR_TEMPLATE_INCOMPLETE when CKA_KEY_TYPE is missing.
 *          CKR_ATTRIBUTE_VALUE_INVALID when an attribute has invalid value or
 *          length.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when creating the object fails.
 *          CKR_WRAPPED_KEY_INVALID when DER-encoded key data isn't valid
 *          CKR_OK on success.
 */
static CK_RV AddRSAPrivateKeyObject(WP11_Session* session,
    CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount, byte* derBuf, CK_ULONG derLen,
    CK_OBJECT_HANDLE_PTR phKey)
{
    CK_RV rv;
    WP11_Object* privKeyObject = NULL;

    *phKey = CK_INVALID_HANDLE;

    rv = NewObject(session, CKK_RSA, CKO_PRIVATE_KEY,
                   pTemplate, ulCount,
                   &privKeyObject);
    if (rv != CKR_OK)
        return rv;

    if (WP11_Rsa_ParsePrivKey(derBuf, (word32)derLen, privKeyObject) != 0 ) {
        rv = CKR_WRAPPED_KEY_INVALID;
        goto err_out;
    }

    rv = AddObject(session, privKeyObject, pTemplate, ulCount, phKey);

    /* Some other libraries create a public key object along with private key.
     * We'll do that when WOLFPKCS11_KEYPAIR_GEN_COMMON_LABEL is defined.
     */
#ifdef WOLFPKCS11_KEYPAIR_GEN_COMMON_LABEL
    {
        const int TOKEN_IDX = 0;
        const int LABEL_IDX = 1;

        WP11_Object* pubKeyObject = NULL;
        CK_ATTRIBUTE* attr = NULL;
        CK_BBOOL trueVal = CK_TRUE;
        CK_BBOOL falseVal = CK_FALSE;

        CK_OBJECT_HANDLE hPub;

        CK_ATTRIBUTE pubt[] = {
                {CKA_TOKEN,    &falseVal, sizeof(CK_BBOOL)},
                {CKA_LABEL,    NULL, 0},
                {CKA_WRAP,    &falseVal, sizeof(falseVal)},
                {CKA_VERIFY,  &trueVal, sizeof(trueVal)},
                {CKA_ENCRYPT, &trueVal,  sizeof(trueVal)}
        };

        if (rv != CKR_OK)
            goto err_out;

        FindAttributeType(pTemplate, ulCount, CKA_TOKEN, &attr);
        if (attr != NULL)
            if (attr->pValue != NULL && attr->ulValueLen == sizeof(CK_BBOOL))
                pubt[TOKEN_IDX].pValue = attr->pValue;


        FindAttributeType(pTemplate, ulCount, CKA_LABEL, &attr);
        if (attr != NULL) {
            if (attr->pValue != NULL && attr->ulValueLen != 0) {
                pubt[LABEL_IDX].pValue = attr->pValue;
                pubt[LABEL_IDX].ulValueLen = attr->ulValueLen;
            }
        }

        rv = NewObject(session, CKK_RSA, CKO_PUBLIC_KEY,
                       pubt, sizeof(pubt) / sizeof(CK_ATTRIBUTE),
                       &pubKeyObject);

        if (rv != CKR_OK)
            goto err_out;

        if (WP11_Rsa_PrivKey2PubKey(privKeyObject, pubKeyObject, derBuf,
                                                         (word32)derLen) == 0) {
            rv = AddObject(session, pubKeyObject, pubt,
                sizeof(pubt) / sizeof(CK_ATTRIBUTE), &hPub);
            if (rv != CKR_OK) {
                WP11_Object_Free(pubKeyObject);
            }
        }
        else {
            rv = CKR_WRAPPED_KEY_INVALID;
            WP11_Object_Free(pubKeyObject);
        }
    }
#endif

err_out:
    if (rv != CKR_OK) {
        if (*phKey != CK_INVALID_HANDLE)
            RemoveAddedObject(session, privKeyObject, phKey);
        else if (privKeyObject != NULL)
            WP11_Object_Free(privKeyObject);
    }

    return rv;
}
#endif

#ifdef HAVE_ECC
/**
 * Create an EC private key object from an unwrapped PKCS#8 encoding.
 *
 * @param  session    [in]   Session object.
 * @param  pTemplate  [in]   Template of attributes for object.
 * @param  ulCount    [in]   Number of attribute triplets in template.
 * @param  derBuf     [in]   DER-encoded PKCS#8 or ECPrivateKey.
 * @param  derLen     [in]   Length of the DER-encoded key data.
 * @param  phKey      [out]  Handle of the new key object.
 * @return  CKR_TEMPLATE_INCONSISTENT when the template's CKA_EC_PARAMS names
 *          another curve.
 *          CKR_WRAPPED_KEY_INVALID when the key data isn't a valid EC key.
 *          Other errors as for NewObject() and AddObject().
 *          CKR_OK on success.
 */
static CK_RV AddECPrivateKeyObject(WP11_Session* session,
    CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount, byte* derBuf, CK_ULONG derLen,
    CK_OBJECT_HANDLE_PTR phKey)
{
    CK_RV rv;
    int ret;
    WP11_Object* privKeyObject = NULL;

    *phKey = CK_INVALID_HANDLE;

    rv = NewObject(session, CKK_EC, CKO_PRIVATE_KEY, pTemplate, ulCount,
                   &privKeyObject);
    if (rv != CKR_OK)
        return rv;

    ret = WP11_Ec_ParsePrivKey(derBuf, (word32)derLen, privKeyObject);
    if (ret == ECC_CURVE_OID_E)
        rv = CKR_TEMPLATE_INCONSISTENT;
    else if (ret == MP_MEM || ret == MEMORY_E)
        rv = CKR_DEVICE_MEMORY;
    else if (ret != 0)
        rv = CKR_WRAPPED_KEY_INVALID;

    if (rv == CKR_OK)
        rv = AddObject(session, privKeyObject, pTemplate, ulCount, phKey);

    if (rv != CKR_OK) {
        if (*phKey != CK_INVALID_HANDLE)
            RemoveAddedObject(session, privKeyObject, phKey);
        else
            WP11_Object_Free(privKeyObject);
    }

    return rv;
}
#endif /* HAVE_ECC */

/**
 * Create an object in the session or on the token associated with the session.
 *
 * @param  hSession      [in]   Handle of session.
 * @param  pTemplate     [in]   Template of attributes for object.
 * @param  ulCount       [in]   Number of attribute triplets in template.
 * @param  impliedClass  [in]   Class the API creates when the template has no
 *                              CKA_CLASS, or WP11_NO_IMPLICIT_CLASS. A caller
 *                              passing a class checks the template first with
 *                              CheckSecretKeyTemplate.
 * @param  object        [out]  New Object object.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pTemplate or phObject is NULL.
 *          CKR_SESSION_READ_ONLY when the session cannot create objects.
 *          CKR_TEMPLATE_INCOMPLETE when CKA_KEY_TYPE is missing.
 *          CKR_ATTRIBUTE_VALUE_INVALID when an attribute has invalid value or
 *          length, or the class is not one the token creates.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails or the
 *          object table is full.
 *          CKR_FUNCTION_FAILED when creating the object fails.
 *          CKR_OK on success.
 */
static CK_RV CreateObject(WP11_Session* session, CK_ATTRIBUTE_PTR pTemplate,
                          CK_ULONG ulCount, CK_OBJECT_CLASS impliedClass,
                          WP11_Object** object)
{
    CK_RV rv;
    CK_ULONG objType = -1;
    CK_OBJECT_CLASS objectClass = impliedClass;
    CK_ATTRIBUTE* attr;

    FindAttributeType(pTemplate, ulCount, CKA_CLASS, &attr);
    if (attr != NULL) {
        if (attr->pValue == NULL)
            return CKR_ATTRIBUTE_VALUE_INVALID;
        if (attr->ulValueLen != sizeof(CK_OBJECT_CLASS))
            return CKR_ATTRIBUTE_VALUE_INVALID;
        objectClass = *(CK_OBJECT_CLASS*)attr->pValue;
    }

    if (objectClass == CKO_CERTIFICATE) {
        FindAttributeType(pTemplate, ulCount, CKA_CERTIFICATE_TYPE, &attr);
        if (attr == NULL)
            return CKR_TEMPLATE_INCOMPLETE;
        if (attr->pValue == NULL)
            return CKR_ATTRIBUTE_VALUE_INVALID;
        if (attr->ulValueLen != sizeof(CK_ULONG))
            return CKR_ATTRIBUTE_VALUE_INVALID;
        objType = *(CK_ULONG*)attr->pValue;
        if (objType != CKC_X_509 && objType != CKC_X_509_ATTR_CERT &&
            objType != CKC_WTLS) {
            return CKR_ATTRIBUTE_VALUE_INVALID;
        }
    }
    else if (objectClass == CKO_DATA) {
        /* Every data object attribute is optional. */
    }
#ifdef WOLFPKCS11_NSS
    else if (objectClass == CKO_NSS_TRUST) {
        FindAttributeType(pTemplate, ulCount, CKA_ISSUER, &attr);
        if (attr == NULL)
            return CKR_TEMPLATE_INCOMPLETE;
        FindAttributeType(pTemplate, ulCount, CKA_SERIAL_NUMBER, &attr);
        if (attr == NULL)
            return CKR_TEMPLATE_INCOMPLETE;
        FindAttributeType(pTemplate, ulCount, CKA_CERT_SHA1_HASH, &attr);
        if (attr == NULL)
            return CKR_TEMPLATE_INCOMPLETE;
        FindAttributeType(pTemplate, ulCount, CKA_CERT_MD5_HASH, &attr);
        if (attr == NULL)
            return CKR_TEMPLATE_INCOMPLETE;
        objType = CKK_NSS_TRUST;
    }
#endif
    else if (objectClass == CKO_PUBLIC_KEY || objectClass == CKO_PRIVATE_KEY ||
             objectClass == CKO_SECRET_KEY) {
        FindAttributeType(pTemplate, ulCount, CKA_KEY_TYPE, &attr);
        if (attr == NULL)
            return CKR_TEMPLATE_INCOMPLETE;
        if (attr->pValue == NULL)
            return CKR_ATTRIBUTE_VALUE_INVALID;
        if (attr->ulValueLen != sizeof(CK_ULONG))
            return CKR_ATTRIBUTE_VALUE_INVALID;
        objType = *(CK_ULONG*)attr->pValue;

        /* Only accept key types whose feature is compiled in. CKA_KEY_TYPE for
         * a disabled type is rejected here with CKR_ATTRIBUTE_VALUE_INVALID
         * rather than reaching the SetAttributeValue key-type switch and
         * returning the less appropriate CKR_OBJECT_HANDLE_INVALID. The cases
         * mirror that switch. CKK_GENERIC_SECRET is always available. */
        switch (objType) {
            case CKK_GENERIC_SECRET:
        #ifndef NO_RSA
            case CKK_RSA:
        #endif
        #ifdef HAVE_ECC
            case CKK_EC:
        #endif
        #ifndef NO_DH
            case CKK_DH:
        #endif
        #ifndef NO_AES
            case CKK_AES:
        #endif
        #ifdef WOLFPKCS11_HKDF
            case CKK_HKDF:
        #endif
        #ifdef WOLFPKCS11_MLDSA
            case CKK_ML_DSA:
        #endif
        #ifdef WOLFPKCS11_MLKEM
            case CKK_ML_KEM:
        #endif
        #ifdef WOLFPKCS11_LMS
            case CKK_HSS:
        #endif
        #ifdef WOLFPKCS11_XMSS
            case CKK_XMSS:
            case CKK_XMSSMT:
        #endif
                break;
            default:
                return CKR_ATTRIBUTE_VALUE_INVALID;
        }

        /* Secret key types and the secret key class only go together. */
        if ((objectClass == CKO_SECRET_KEY) !=
                (WP11_KeyType_IsSecret(objType) != 0)) {
            return CKR_TEMPLATE_INCONSISTENT;
        }
    }
    else {
        return CKR_ATTRIBUTE_VALUE_INVALID;
    }

#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
    /* Only C_GenerateKeyPair fills in a stateful key object created empty. */
    if (objType == CKK_HSS || objType == CKK_XMSS || objType == CKK_XMSSMT) {
        CK_ATTRIBUTE_PTR value = NULL;

        if (objectClass == CKO_PRIVATE_KEY)
            return CKR_ATTRIBUTE_VALUE_INVALID;
        FindAttributeType(pTemplate, ulCount, CKA_VALUE, &value);
        if (value == NULL || value->pValue == NULL || value->ulValueLen == 0)
            return CKR_ATTRIBUTE_VALUE_INVALID;
    }
#endif

    rv = NewObject(session, objType, objectClass, pTemplate, ulCount, object);

    return rv;
}

/* Validate the template for a secret key an operation creates, before any
 * key material is computed for it. The operation computes the key value, so
 * the template may not supply a CKA_VALUE. */
static CK_RV CheckSecretKeyTemplate(CK_ATTRIBUTE_PTR pTemplate,
                                    CK_ULONG ulCount)
{
    CK_RV rv = CKR_OK;
    CK_ATTRIBUTE* attr;

    FindAttributeType(pTemplate, ulCount, CKA_CLASS, &attr);
    if (attr != NULL) {
        if (attr->pValue == NULL ||
                attr->ulValueLen != sizeof(CK_OBJECT_CLASS)) {
            rv = CKR_ATTRIBUTE_VALUE_INVALID;
        }
        else if (*(CK_OBJECT_CLASS*)attr->pValue != CKO_SECRET_KEY) {
            rv = CKR_TEMPLATE_INCONSISTENT;
        }
    }
    if (rv == CKR_OK) {
        FindAttributeType(pTemplate, ulCount, CKA_KEY_TYPE, &attr);
        if (attr == NULL)
            rv = CKR_TEMPLATE_INCOMPLETE;
        else if (attr->pValue == NULL ||
                attr->ulValueLen != sizeof(CK_KEY_TYPE)) {
            rv = CKR_ATTRIBUTE_VALUE_INVALID;
        }
        else if (!WP11_KeyType_IsSecret(*(CK_KEY_TYPE*)attr->pValue)) {
            rv = CKR_TEMPLATE_INCONSISTENT;
        }
    }
    if (rv == CKR_OK) {
        FindAttributeType(pTemplate, ulCount, CKA_VALUE, &attr);
        if (attr != NULL)
            rv = CKR_TEMPLATE_INCONSISTENT;
    }

    return rv;
}

/* Find an attribute that must be supplied with a non-empty value. */
static CK_RV RequireAttribute(CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                              CK_ATTRIBUTE_TYPE type)
{
    CK_ATTRIBUTE* attr;

    FindAttributeType(pTemplate, ulCount, type, &attr);
    if (attr == NULL)
        return CKR_TEMPLATE_INCOMPLETE;
    if (attr->pValue == NULL || attr->ulValueLen == 0)
        return CKR_ATTRIBUTE_VALUE_INVALID;
    return CKR_OK;
}

/* Attributes required at C_CreateObject, and a secret key class needs a secret
 * key type. Unwrap, derive and decapsulate also use CreateObject but supply the
 * key value afterwards. A malformed or unsupported class or key type is left
 * for CreateObject to report. */
static CK_RV CheckCreateRequiredAttributes(CK_ATTRIBUTE_PTR pTemplate,
                                           CK_ULONG ulCount)
{
    CK_RV rv = CKR_OK;
    CK_ATTRIBUTE* attr;
    CK_OBJECT_CLASS objectClass;
    CK_KEY_TYPE keyType;
    int secretType;

    FindAttributeType(pTemplate, ulCount, CKA_CLASS, &attr);
    if (attr == NULL || attr->pValue == NULL ||
            attr->ulValueLen != sizeof(CK_OBJECT_CLASS)) {
        return CKR_OK;
    }
    objectClass = *(CK_OBJECT_CLASS*)attr->pValue;

    if (objectClass == CKO_CERTIFICATE) {
        /* CKA_URL is not stored, so a certificate needs its value. */
        rv = RequireAttribute(pTemplate, ulCount, CKA_VALUE);
        return rv;
    }

    FindAttributeType(pTemplate, ulCount, CKA_KEY_TYPE, &attr);
    if (attr == NULL || attr->pValue == NULL ||
            attr->ulValueLen != sizeof(CK_KEY_TYPE)) {
        return CKR_OK;
    }
    keyType = *(CK_KEY_TYPE*)attr->pValue;

    switch (keyType) {
        case CKK_GENERIC_SECRET:
    #ifndef NO_AES
        case CKK_AES:
    #endif
    #ifdef WOLFPKCS11_HKDF
        case CKK_HKDF:
    #endif
            secretType = 1;
            break;
    #ifndef NO_RSA
        case CKK_RSA:
    #endif
    #ifdef HAVE_ECC
        case CKK_EC:
    #endif
    #ifndef NO_DH
        case CKK_DH:
    #endif
    #ifdef WOLFPKCS11_MLDSA
        case CKK_ML_DSA:
    #endif
    #ifdef WOLFPKCS11_MLKEM
        case CKK_ML_KEM:
    #endif
    #ifdef WOLFPKCS11_LMS
        case CKK_HSS:
    #endif
    #ifdef WOLFPKCS11_XMSS
        case CKK_XMSS:
        case CKK_XMSSMT:
    #endif
            secretType = 0;
            break;
        default:
            return CKR_OK;
    }

    if (objectClass == CKO_SECRET_KEY) {
        if (!secretType)
            return CKR_TEMPLATE_INCONSISTENT;
        rv = RequireAttribute(pTemplate, ulCount, CKA_VALUE);
    }
    else if (objectClass == CKO_PUBLIC_KEY || objectClass == CKO_PRIVATE_KEY) {
        switch (keyType) {
        #ifndef NO_RSA
            case CKK_RSA:
                FindAttributeType(pTemplate, ulCount, CKA_MODULUS, &attr);
                if (objectClass == CKO_PUBLIC_KEY) {
                    rv = RequireAttribute(pTemplate, ulCount, CKA_MODULUS);
                    if (rv == CKR_OK) {
                        rv = RequireAttribute(pTemplate, ulCount,
                                              CKA_PUBLIC_EXPONENT);
                    }
                }
                else if (attr == NULL) {
                    /* The modulus is computed from the primes. */
                    rv = RequireAttribute(pTemplate, ulCount, CKA_PRIME_1);
                    if (rv == CKR_OK) {
                        rv = RequireAttribute(pTemplate, ulCount,
                                              CKA_PRIME_2);
                    }
                }
                else {
                    rv = RequireAttribute(pTemplate, ulCount, CKA_MODULUS);
                }
                if (rv == CKR_OK && objectClass == CKO_PRIVATE_KEY) {
                    rv = RequireAttribute(pTemplate, ulCount,
                                          CKA_PRIVATE_EXPONENT);
                }
                break;
        #endif
        #ifdef HAVE_ECC
            case CKK_EC:
                rv = RequireAttribute(pTemplate, ulCount, CKA_EC_PARAMS);
                if (rv == CKR_OK) {
                    rv = RequireAttribute(pTemplate, ulCount,
                        (objectClass == CKO_PUBLIC_KEY) ?
                        CKA_EC_POINT : CKA_VALUE);
                }
                break;
        #endif
        #ifndef NO_DH
            case CKK_DH:
                rv = RequireAttribute(pTemplate, ulCount, CKA_PRIME);
                if (rv == CKR_OK)
                    rv = RequireAttribute(pTemplate, ulCount, CKA_BASE);
                if (rv == CKR_OK)
                    rv = RequireAttribute(pTemplate, ulCount, CKA_VALUE);
                break;
        #endif
        #if defined(WOLFPKCS11_MLDSA) || defined(WOLFPKCS11_MLKEM)
        #ifdef WOLFPKCS11_MLDSA
            case CKK_ML_DSA:
        #endif
        #ifdef WOLFPKCS11_MLKEM
            case CKK_ML_KEM:
        #endif
                rv = RequireAttribute(pTemplate, ulCount, CKA_PARAMETER_SET);
                if (rv != CKR_OK)
                    break;
                FindAttributeType(pTemplate, ulCount, CKA_SEED, &attr);
                if (objectClass == CKO_PUBLIC_KEY || attr == NULL)
                    rv = RequireAttribute(pTemplate, ulCount, CKA_VALUE);
                break;
        #endif
            default:
                break;
        }
    }

    return rv;
}

/**
 * Create an object in the session or on the token associated with the session.
 *
 * @param  hSession   [in]   Handle of session.
 * @param  pTemplate  [in]   Template of attributes for object.
 * @param  ulCount    [in]   Number of attribute triplets in template.
 * @param  phObject   [out]  Handle of object created.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pTemplate or phObject is NULL, or ulCount
 *          is too large.
 *          CKR_SESSION_READ_ONLY when the session cannot create objects.
 *          CKR_TEMPLATE_INCOMPLETE when CKA_KEY_TYPE or an attribute required
 *          for the object is missing.
 *          CKR_ATTRIBUTE_VALUE_INVALID when an attribute has invalid value or
 *          length.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when creating the object fails.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_CreateObject(CK_SESSION_HANDLE hSession,
                                 CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                                 CK_OBJECT_HANDLE_PTR phObject)
{
    CK_RV rv;
    WP11_Session* session;
    WP11_Object* object;
    CK_ATTRIBUTE* classAttr = NULL;

    WOLFPKCS11_ENTER("C_CreateObject");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulCount=%lu", (unsigned long)hSession, (unsigned long)ulCount);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_CreateObject", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_CreateObject", rv);
        return rv;
    }
    if (pTemplate == NULL || phObject == NULL || ulCount > (CK_ULONG)INT_MAX) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_CreateObject", rv);
        return rv;
    }
    /* Only require R/W session for token objects */
    if (!WP11_Session_IsRW(session)) {
        CK_ATTRIBUTE* tokenAttr = NULL;
        FindAttributeType(pTemplate, ulCount, CKA_TOKEN, &tokenAttr);
        if (tokenAttr != NULL) {
            if (tokenAttr->pValue == NULL ||
                tokenAttr->ulValueLen != sizeof(CK_BBOOL)) {
                rv = CKR_ATTRIBUTE_VALUE_INVALID;
                WOLFPKCS11_LEAVE("C_CreateObject", rv);
                return rv;
            }
            if (*(CK_BBOOL*)tokenAttr->pValue == CK_TRUE) {
                rv = CKR_SESSION_READ_ONLY;
                WOLFPKCS11_LEAVE("C_CreateObject", rv);
                return rv;
            }
        }
    }

    /* C_CreateObject requires CKA_CLASS; there is no API-implied object class
     * as there is for derive/unwrap. */
    FindAttributeType(pTemplate, ulCount, CKA_CLASS, &classAttr);
    if (classAttr == NULL) {
        rv = CKR_TEMPLATE_INCOMPLETE;
        WOLFPKCS11_LEAVE("C_CreateObject", rv);
        return rv;
    }

    WP11_Session_NoteLogin(session);
    rv = CheckPrivateLogin(session, pTemplate, ulCount,
                           WP11_NO_IMPLICIT_CLASS);
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_CreateObject", rv);
        return rv;
    }

    rv = CheckCreateRequiredAttributes(pTemplate, ulCount);
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_CreateObject", rv);
        return rv;
    }

    rv = CreateObject(session, pTemplate, ulCount, WP11_NO_IMPLICIT_CLASS,
                      &object);
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_CreateObject", rv);
        return rv;
    }
    rv = AddObject(session, object, pTemplate, ulCount, phObject);
    if (rv != CKR_OK)
        WP11_Object_Free(object);

    WOLFPKCS11_LEAVE("C_CreateObject", rv);
    return rv;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_CreateObject(CK_SESSION_HANDLE hSession, CK_ATTRIBUTE_PTR pTemplate,
                     CK_ULONG ulCount, CK_OBJECT_HANDLE_PTR phObject)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_CreateObject(hSession, pTemplate, ulCount, phObject);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/* Check what a C_CopyObject template changed, from the flags of the copy before
 * and after it was applied. PKCS#11 v3.1 sec 4.1.3 allows these changes but
 * lets a token refuse them. A copy of a private object stays private. A copy of
 * a CKA_MODIFIABLE=CK_FALSE key gains no new use, does not become trusted and
 * stays unmodifiable. */
static CK_RV CheckCopyFlags(word32 before, word32 after)
{
    word32 gained = after & ~before;
    word32 lost = before & ~after;

    if ((lost & WP11_FLAG_PRIVATE) != 0)
        return CKR_TEMPLATE_INCONSISTENT;
    if ((before & WP11_FLAG_NOT_MODIFIABLE) != 0 &&
            ((lost & WP11_FLAG_NOT_MODIFIABLE) != 0 ||
             (gained & (WP11_FLAG_KEY_USAGE | WP11_FLAG_TRUSTED)) != 0)) {
        return CKR_ATTRIBUTE_READ_ONLY;
    }

    return CKR_OK;
}

/**
 * Copy the object in the session or on the token associated with the session.
 *
 * @param  hSession      [in]   Handle of session.
 * @param  hObject       [in]   Handle of object to copy.
 * @param  pTemplate     [in]   Template of attributes to copy.
 * @param  ulCount       [in]   Number of attribute triplets in template.
 * @param  phNewObject   [out]  Handle of object created.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when phNewObject is NULL, pTemplate is NULL and
 *          ulCount is not 0, or ulCount is more than INT_MAX.
 *          CKR_SESSION_READ_ONLY when the session cannot create objects.
 *          CKR_OBJECT_HANDLE_INVALID when handle is not to a valid object.
 *          CKR_TEMPLATE_INCOMPLETE when CKA_KEY_TYPE is missing.
 *          CKR_ATTRIBUTE_VALUE_INVALID when an attribute has invalid value or
 *          length.
 *          CKR_ATTRIBUTE_READ_ONLY when the template changes an attribute that
 *          is read-only, or when the object has CKA_MODIFIABLE set to CK_FALSE
 *          and the template gives it a new use, sets CKA_TRUSTED to CK_TRUE or
 *          sets CKA_MODIFIABLE to CK_TRUE.
 *          CKR_TEMPLATE_INCONSISTENT when the template makes a private object
 *          public.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when creating the object fails.
 *          CK_UNAVAILABLE_INFORMATION when an attribute type is not supported.
 *          CKR_ACTION_PROHIBITED when the object may not be copied.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_CopyObject(CK_SESSION_HANDLE hSession,
                               CK_OBJECT_HANDLE hObject,
                               CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                               CK_OBJECT_HANDLE_PTR phNewObject)
{
    int ret;
    CK_RV rv;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    WP11_Object* newObj = NULL;
    CK_ATTRIBUTE* attr;
    CK_KEY_TYPE keyType;
    word32 flags;
    int onToken = 0;

    WOLFPKCS11_ENTER("C_CopyObject");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, hObject=%lu, ulCount=%lu",
                       (unsigned long)hSession, (unsigned long)hObject,
                       (unsigned long)ulCount);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_CopyObject", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_CopyObject", rv);
        return rv;
    }
    if (phNewObject == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_CopyObject", rv);
        return rv;
    }
    if ((pTemplate == NULL && ulCount > 0) || ulCount > (CK_ULONG)INT_MAX) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_CopyObject", rv);
        return rv;
    }
    /* Read the source as stored; the add checks a token target again. */
    (void)RefreshForObject(session, hObject);
    WP11_Session_NoteLogin(session);

    /* Need key type and whether object is to be on the token to create a new
     * object. Get the object type from original object and where to store
     * new object from template.
     */
    ret = WP11_Object_Find(session, hObject, &obj);
    if (ret != 0)
        return CKR_OBJECT_HANDLE_INVALID;

    /* Only require R/W session for token objects. The copy inherits the
     * source object's CKA_TOKEN unless the template overrides it. */
    if (!WP11_Session_IsRW(session)) {
        int willBeOnToken = WP11_Object_OnToken(obj);
        CK_ATTRIBUTE* tokenAttr = NULL;
        FindAttributeType(pTemplate, ulCount, CKA_TOKEN, &tokenAttr);
        if (tokenAttr != NULL && tokenAttr->pValue != NULL &&
            tokenAttr->ulValueLen == sizeof(CK_BBOOL)) {
            willBeOnToken = *(CK_BBOOL*)tokenAttr->pValue;
        }
        if (willBeOnToken) {
            rv = CKR_SESSION_READ_ONLY;
            WOLFPKCS11_LEAVE("C_CopyObject", rv);
            return rv;
        }
    }

    /* Reject copy of objects whose CKA_COPYABLE has been explicitly set to
     * CK_FALSE. Read the underlying flag bit directly so this gate is not
     * affected by WOLFPKCS11_LEGACY_COPYABLE_FALSE_DEFAULT (which only
     * changes the C_GetAttributeValue view). */
    if (!WP11_Object_IsCopyable(obj)) {
        rv = CKR_ACTION_PROHIBITED;
        WOLFPKCS11_LEAVE("C_CopyObject", rv);
        return rv;
    }
    rv = CheckKeyDecoded(obj);
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_CopyObject", rv);
        return rv;
    }

    /* Creating a private object requires an authenticated user session. The
     * copy template can set CKA_PRIVATE=CK_TRUE, so gate it like
     * C_CreateObject. The copy's default CKA_PRIVATE is inherited from the
     * source object, whose own login requirement was already enforced by
     * WP11_Object_Find above, so only an explicit template override is checked
     * here (WP11_NO_IMPLICIT_CLASS = template inspection only). */
    rv = CheckPrivateLogin(session, pTemplate, ulCount, WP11_NO_IMPLICIT_CLASS);
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_CopyObject", rv);
        return rv;
    }

    keyType = WP11_Object_GetType(obj);

    /* The copy inherits the source's CKA_TOKEN (PKCS#11 v2.40 4.6.2) unless
     * the template overrides it below. */
    onToken = WP11_Object_OnToken(obj);
    FindAttributeType(pTemplate, ulCount, CKA_TOKEN, &attr);
    if (attr != NULL) {
        if (attr->pValue == NULL)
            return CKR_ATTRIBUTE_VALUE_INVALID;
        if (attr->ulValueLen != sizeof(CK_BBOOL))
            return CKR_ATTRIBUTE_VALUE_INVALID;
        onToken = *(CK_BBOOL*)attr->pValue;
    }

    ret = WP11_Object_New(session, keyType, &newObj);
    if (ret == MEMORY_E)
        return CKR_DEVICE_MEMORY;
    if (ret != 0)
        return CKR_FUNCTION_FAILED;

    /* Set the object class from the original object */
    ret = WP11_Object_SetClass(newObj, WP11_Object_GetClass(obj));
    if (ret != 0) {
        WP11_Object_Free(newObj);
        return CKR_FUNCTION_FAILED;
    }

    /* Now that object class is set, allocate type-specific data */
    ret = wp11_Object_AllocateTypeData(newObj);
    if (ret == MEMORY_E) {
        WP11_Object_Free(newObj);
        return CKR_DEVICE_MEMORY;
    }
    if (ret != 0) {
        WP11_Object_Free(newObj);
        return CKR_FUNCTION_FAILED;
    }

    /* copy all the attributes from the original object to the new object */
    ret = WP11_Object_Copy(obj, newObj);
    if (ret != 0) {
        WP11_Object_Free(newObj);
        if (ret == MEMORY_E)
            return CKR_DEVICE_MEMORY;
        /* A TLS master secret not yet tied to its key material sizes. */
        if (ret == NOT_AVAILABLE_E)
            return CKR_ACTION_PROHIBITED;
        return CKR_FUNCTION_FAILED;
    }

    if (pTemplate != NULL) {
        /* Still the source's flags. */
        flags = WP11_Object_GetFlags(newObj);
        rv = SetAttributeValue(session, newObj, pTemplate, ulCount, CK_FALSE,
                               NULL);
        if (rv == CKR_OK)
            rv = CheckCopyFlags(flags, WP11_Object_GetFlags(newObj));
        if (rv != CKR_OK) {
            WP11_Object_Free(newObj);
            return rv;
        }
    }

    ret = WP11_Session_AddObject(session, onToken, newObj);
    if (ret != 0) {
        WP11_Object_Free(newObj);
        if (ret == PIN_INVALID_E)
            return CKR_USER_NOT_LOGGED_IN;
        if (ret == OBJ_COUNT_E || ret == MEMORY_E)
            return CKR_DEVICE_MEMORY;
        if (ret == BAD_STATE_E)
            return WP11_Slot_StaleRv(WP11_Session_GetSlot(session),
                                     BAD_STATE_E);
        return CKR_FUNCTION_FAILED;
    }

    *phNewObject = WP11_Object_GetHandle(newObj);

    return CKR_OK;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_CopyObject(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObject,
                   CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                   CK_OBJECT_HANDLE_PTR phNewObject)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_CopyObject(hSession, hObject, pTemplate, ulCount, phNewObject);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/* Internal result asking C_DestroyObject to try once more. */
#define DESTROY_RETRY  (CKR_VENDOR_DEFINED | 0x5752)

/**
 * Destroy object in session or on token.
 *
 * @param  hSession  [in]  Handle of session.
 * @param  hObject   [in]  Handle of object.
 * @param  attempt   [in]  0 on the first attempt, 1 on the retry.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_SESSION_READ_ONLY when the session cannot create objects.
 *          CKR_OBJECT_HANDLE_INVALID when handle is not to a valid object.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_DestroyObject(CK_SESSION_HANDLE hSession,
                                  CK_OBJECT_HANDLE hObject, int attempt)
{
    int ret;
    int onToken;
    CK_RV rv;
    WP11_Session* session;
    WP11_Object* obj = NULL;

    WOLFPKCS11_ENTER("C_DestroyObject");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, hObject=%lu", (unsigned long)hSession, (unsigned long)hObject);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_DestroyObject", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_DestroyObject", rv);
        return rv;
    }
    rv = RefreshForObject(session, hObject);
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_DestroyObject", rv);
        return rv;
    }

    ret = WP11_Object_Find(session, hObject, &obj);
    if (ret != 0) {
        rv = CKR_OBJECT_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_DestroyObject", rv);
        return rv;
    }
    /* Derive onToken from the handle, not the object: it stays valid even if a
     * concurrent destroy of the same handle frees the object out from under
     * us. */
    onToken = WP11_Object_HandleOnToken(hObject);

    /* Only require R/W session for token objects */
    if (!WP11_Session_IsRW(session) && onToken) {
        rv = CKR_SESSION_READ_ONLY;
        WOLFPKCS11_LEAVE("C_DestroyObject", rv);
        return rv;
    }
    /* Remove and reject-if-not-destroyable in one locked step. The
     * CKA_DESTROYABLE check is performed inside WP11_Session_RemoveObjectByHandle,
     * once the object is confirmed still linked (and therefore alive), so it
     * cannot race a concurrent free of the same handle. Passing hObject lets it
     * refuse a different object that reused obj's address after such a free. */
    ret = WP11_Session_RemoveObjectByHandle(session, obj, hObject,
                                            1 /* checkDestroyable */);
    /* A reload by another thread replaced the object. */
    if (ret == WP11_OBJECT_ALREADY_REMOVED && onToken && attempt == 0) {
        rv = DESTROY_RETRY;
        WOLFPKCS11_LEAVE("C_DestroyObject", rv);
        return rv;
    }
    if (ret == WP11_OBJECT_ALREADY_REMOVED && onToken &&
            WP11_Object_Find(session, hObject, &obj) == 0) {
        rv = CKR_FUNCTION_FAILED;
        WOLFPKCS11_LEAVE("C_DestroyObject", rv);
        return rv;
    }
    if (ret == WP11_OBJECT_ALREADY_REMOVED) {
        /* Another thread destroyed this object first (a concurrent
         * C_DestroyObject on the same shared token-object handle). That thread
         * owns the free; do not touch the object again. */
        rv = CKR_OBJECT_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_DestroyObject", rv);
        return rv;
    }
    if (ret == WP11_OBJECT_STILL_STORED) {
        /* A store failure that was undone; object left in place. */
        rv = CKR_FUNCTION_FAILED;
        WOLFPKCS11_LEAVE("C_DestroyObject", rv);
        return rv;
    }
    if (ret == WP11_OBJECT_NOT_DESTROYABLE) {
        /* CKA_DESTROYABLE is CK_FALSE; object left in place. */
        rv = CKR_ACTION_PROHIBITED;
        WOLFPKCS11_LEAVE("C_DestroyObject", rv);
        return rv;
    }
    if (ret == WP11_OBJECT_COPY_LEFT) {
        /* A store failure; object left in place. */
        rv = CKR_FUNCTION_FAILED;
        WOLFPKCS11_LEAVE("C_DestroyObject", rv);
        return rv;
    }
    /* Freed once no call that looked the object up can still be using it. */
    WP11_Slot_DiscardObject(WP11_Session_GetSlot(session), obj);
    /* Loading the token again puts back an object a refused pass removed. */
    if (ret == BAD_STATE_E &&
            WP11_Slot_Refresh(WP11_Session_GetSlot(session)) == 0 &&
            attempt == 0) {
        rv = DESTROY_RETRY;
        WOLFPKCS11_LEAVE("C_DestroyObject", rv);
        return rv;
    }

    /* The object was unlinked; a negative status means persisting the token
     * afterwards failed. Surface it rather than reporting success. */
    if (ret == BAD_STATE_E)
        rv = WP11_Slot_StaleRv(WP11_Session_GetSlot(session), BAD_STATE_E);
    else
        rv = (ret < 0) ? CKR_FUNCTION_FAILED : CKR_OK;
    WOLFPKCS11_LEAVE("C_DestroyObject", rv);
    return rv;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_DestroyObject(CK_SESSION_HANDLE hSession,
                      CK_OBJECT_HANDLE hObject)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_DestroyObject(hSession, hObject, 0);
    if (rv == DESTROY_RETRY)
        rv = wp11_C_DestroyObject(hSession, hObject, 1);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Get the size of an specific object.
 * Not supported.
 *
 * @param  hSession  [in]   Handle of session.
 * @param  hObject   [in]   Handle of object.
 * @param  pulSize   [out]  Size in bytes of object on the token.
 *                          CK_UNAVAILABLE_INFORMATION is returned to indicate
 *                          this operation is not supported.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pulSize is NULL.
 *          CKR_OBJECT_HANDLE_INVALID when handle is not to a valid object.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_GetObjectSize(CK_SESSION_HANDLE hSession,
                                  CK_OBJECT_HANDLE hObject,
                                  CK_ULONG_PTR pulSize)
{
    CK_RV rv;
    int ret;
    WP11_Session* session;
    WP11_Object* obj = NULL;

    WOLFPKCS11_ENTER("C_GetObjectSize");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, hObject=%lu", (unsigned long)hSession, (unsigned long)hObject);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_GetObjectSize", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_GetObjectSize", rv);
        return rv;
    }
    if (pulSize == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_GetObjectSize", rv);
        return rv;
    }

    ret = WP11_Object_Find(session, hObject, &obj);
    if (ret != 0) {
        rv = CKR_OBJECT_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_GetObjectSize", rv);
        return rv;
    }

    *pulSize = CK_UNAVAILABLE_INFORMATION;

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_GetObjectSize", rv);
    return rv;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_GetObjectSize(CK_SESSION_HANDLE hSession,
                      CK_OBJECT_HANDLE hObject, CK_ULONG_PTR pulSize)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_GetObjectSize(hSession, hObject, pulSize);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}


/**
 * Get the values of the attributes from the object.
 *
 * @param  hSession   [in]  Handle of session.
 * @param  pTemplate  [in]  Template of attributes for object.
 * @param  ulCount    [in]  Number of attribute triplets in template.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pTemplate is NULL or ulCount is too large.
 *          CKR_OBJECT_HANDLE_INVALID when handle is not to a valid object.
 *          CKR_ATTRIBUTE_TYPE_INVALID if the attribute type is not supported
 *          or not valid for the object.
 *          CKR_ATTRIBUTE_SENSITIVE if an attribute value cannot be revealed.
 *          CKR_BUFFER_TOO_SMALL if an attribute buffer is too short; its
 *          ulValueLen is set to CK_UNAVAILABLE_INFORMATION.
 *          CKR_FUNCTION_FAILED when getting a value fails.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_GetAttributeValue(CK_SESSION_HANDLE hSession,
                                      CK_OBJECT_HANDLE hObject,
                                      CK_ATTRIBUTE_PTR pTemplate,
                                      CK_ULONG ulCount)
{
    int ret;
    CK_RV rv;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    CK_ATTRIBUTE* attr;
    int i;

    WOLFPKCS11_ENTER("C_GetAttributeValue");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, hObject=%lu, ulCount=%lu",
                       (unsigned long)hSession, (unsigned long)hObject,
                       (unsigned long)ulCount);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_GetAttributeValue", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_GetAttributeValue", rv);
        return rv;
    }
    if (pTemplate == NULL || ulCount > (CK_ULONG)INT_MAX) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_GetAttributeValue", rv);
        return rv;
    }

    ret = WP11_Object_Find(session, hObject, &obj);
    if (ret != 0) {
        rv = CKR_OBJECT_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_GetAttributeValue", rv);
        return rv;
    }

    rv = CKR_OK;
    for (i = 0; i < (int)ulCount; i++) {
        attr = &pTemplate[i];

        if (!IsKnownAttrType(attr->type)) {
            attr->ulValueLen = (CK_ULONG)-1;
            if (rv == CKR_OK)
                rv = CKR_ATTRIBUTE_TYPE_INVALID;
            continue;
        }
        if (TemplateIndex(attr->type) >= 0) {
            ret = (int)GetTemplateAttr(obj, attr);
            if (ret == (int)CKR_ATTRIBUTE_TYPE_INVALID) {
                attr->ulValueLen = (CK_ULONG)-1;
                if (rv == CKR_OK)
                    rv = CKR_ATTRIBUTE_TYPE_INVALID;
            }
            else if (ret == (int)CKR_BUFFER_TOO_SMALL) {
                if (rv == CKR_OK)
                    rv = CKR_BUFFER_TOO_SMALL;
            }
            else if (ret != (int)CKR_OK) {
                WOLFPKCS11_LEAVE("C_GetAttributeValue", (CK_RV)ret);
                return (CK_RV)ret;
            }
            continue;
        }

        ret = WP11_Object_GetAttr(obj, attr->type, (byte*)attr->pValue,
                                                             &attr->ulValueLen);
        /* Attribute not valid for, or not available from, this object: mark
         * it unavailable and keep processing the rest of the template. */
        if (ret == BAD_FUNC_ARG || ret == NOT_AVAILABLE_E ||
                ret == CKR_ATTRIBUTE_TYPE_INVALID) {
            attr->ulValueLen = (CK_ULONG)-1;
            if (rv == CKR_OK)
                rv = CKR_ATTRIBUTE_TYPE_INVALID;
        }
        else if (ret == BUFFER_E) {
            attr->ulValueLen = CK_UNAVAILABLE_INFORMATION;
            if (rv == CKR_OK)
                rv = CKR_BUFFER_TOO_SMALL;
        }
        else if (ret == CKR_ATTRIBUTE_SENSITIVE) {
            attr->ulValueLen = (CK_ULONG)-1;
            if (rv == CKR_OK)
                rv = ret;
        }
        else if (ret != 0) {
            rv = CKR_FUNCTION_FAILED;
            WOLFPKCS11_LEAVE("C_GetAttributeValue", rv);
            return rv;
        }
    }

    WOLFPKCS11_LEAVE("C_GetAttributeValue", rv);
    return rv;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_GetAttributeValue(CK_SESSION_HANDLE hSession,
                          CK_OBJECT_HANDLE hObject,
                          CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_GetAttributeValue(hSession, hObject, pTemplate, ulCount);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/* PKCS#11 v2.40 sec 4.4: CKA_TOKEN, CKA_PRIVATE and CKA_MODIFIABLE can only be
 * changed by C_CopyObject. Restating the current value is allowed. Malformed
 * values are left for CheckAttributes to report. */
static CK_RV CheckCopyOnlyAttributes(WP11_Object* obj,
                                     CK_ATTRIBUTE_PTR pTemplate,
                                     CK_ULONG ulCount)
{
    CK_RV rv = CKR_OK;
    CK_ATTRIBUTE* attr;
    CK_ULONG i;
    CK_BBOOL cur;
    CK_ULONG curLen;

    for (i = 0; rv == CKR_OK && i < ulCount; i++) {
        attr = &pTemplate[i];
        if (attr->type != CKA_TOKEN && attr->type != CKA_PRIVATE &&
                attr->type != CKA_MODIFIABLE) {
            continue;
        }
        if (attr->pValue == NULL || attr->ulValueLen != sizeof(CK_BBOOL) ||
                (*(CK_BBOOL*)attr->pValue != CK_TRUE &&
                 *(CK_BBOOL*)attr->pValue != CK_FALSE)) {
            continue;
        }
        curLen = sizeof(cur);
        if (WP11_Object_GetAttr(obj, attr->type, &cur, &curLen) != 0 ||
                cur != *(CK_BBOOL*)attr->pValue) {
            rv = CKR_ATTRIBUTE_READ_ONLY;
        }
    }

    return rv;
}

/**
 * Set the values of the attributes into the object.
 *
 * @param  hSession   [in]  Handle of session.
 * @param  hObject    [in]  Handle of object to set value against.
 * @param  pTemplate  [in]  Template of attributes set against object.
 * @param  ulCount    [in]  Number of attribute triplets in template.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pTemplate is NULL or ulCount is too large.
 *          CKR_SESSION_READ_ONLY when the session cannot modify objects.
 *          CKR_OBJECT_HANDLE_INVALID when handle is not to a valid object.
 *          CKR_ATTRIBUTE_TYPE_INVALID if the attribute type is not supported.
 *          CKR_ATTRIBUTE_VALUE_INVALID if value or length is not valid for
 *          data type.
 *          CK_UNAVAILABLE_INFORMATION when an attribute type is not supported
 *          for modification.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when getting a value fails.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_SetAttributeValue(CK_SESSION_HANDLE hSession,
                                      CK_OBJECT_HANDLE hObject,
                                      CK_ATTRIBUTE_PTR pTemplate,
                                      CK_ULONG ulCount)
{
    CK_RV rv;
    int ret;
    WP11_Session* session;
    WP11_Slot* slot;
    WP11_Object* obj;
    int applied = 0;
    int attempt;

    WOLFPKCS11_ENTER("C_SetAttributeValue");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, hObject=%lu, ulCount=%lu",
                       (unsigned long)hSession, (unsigned long)hObject,
                       (unsigned long)ulCount);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_SetAttributeValue", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_SetAttributeValue", rv);
        return rv;
    }
    if (pTemplate == NULL || ulCount > (CK_ULONG)INT_MAX) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_SetAttributeValue", rv);
        return rv;
    }
    slot = WP11_Session_GetSlot(session);
    rv = RefreshForObject(session, hObject);
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_SetAttributeValue", rv);
        return rv;
    }

    for (attempt = 0; attempt < 2; attempt++) {
        ret = WP11_Object_Find(session, hObject, &obj);
        if (ret != 0) {
            rv = CKR_OBJECT_HANDLE_INVALID;
            break;
        }
        /* Only require R/W session for token objects */
        if (!WP11_Session_IsRW(session) && WP11_Object_OnToken(obj)) {
            rv = CKR_SESSION_READ_ONLY;
            break;
        }
        /* PKCS#11 v2.40 4.4.1; C_CopyObject has CheckCopyFlags instead. */
        if (!WP11_Object_IsModifiable(obj)) {
            rv = CKR_ACTION_PROHIBITED;
            break;
        }

        applied = 0;
        rv = CheckCopyOnlyAttributes(obj, pTemplate, ulCount);
        if (rv == CKR_OK) {
            rv = SetAttributeValue(session, obj, pTemplate, ulCount, CK_FALSE,
                                   &applied);
            /* Loading the token again undoes a template that failed part way,
             * unless another thread stored it first; else a full pass does. */
            if (rv != CKR_OK && applied && (!WP11_Object_OnToken(obj) ||
                    WP11_Slot_Revert(slot) != 0)) {
                WP11_Object_MarkDirty(obj);
            }
        }
        if (rv != CKR_OK)
            break;
        /* Token objects are only rewritten when they change, so write it. */
        ret = WP11_Object_Persist(obj);
        /* Loading the token again drops a change a refused pass left; the
         * first time the change is applied again. */
        if (attempt == 0 && (ret == WP11_OBJECT_ALREADY_REMOVED ||
                (ret == BAD_STATE_E && WP11_Slot_Refresh(slot) == 0))) {
            continue;
        }
        if (ret == WP11_OBJECT_ALREADY_REMOVED &&
                WP11_Object_Find(session, hObject, &obj) != 0) {
            rv = CKR_OBJECT_HANDLE_INVALID;
        }
        else if (ret == BAD_STATE_E) {
            if (attempt != 0)
                (void)WP11_Slot_Refresh(slot);
            rv = WP11_Slot_StaleRv(slot, BAD_STATE_E);
        }
        else if (ret != 0)
            rv = CKR_FUNCTION_FAILED;
        break;
    }
    WOLFPKCS11_LEAVE("C_SetAttributeValue", rv);
    return rv;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_SetAttributeValue(CK_SESSION_HANDLE hSession,
                          CK_OBJECT_HANDLE hObject,
                          CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_SetAttributeValue(hSession, hObject, pTemplate, ulCount);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Initialize the finding of an object associated with the session.
 * All matching objects are found by this call.
 *
 * @param  hSession   [in]  Handle of session.
 * @param  pTemplate  [in]  Template of attributes match against object.
 * @param  ulCount    [in]  Number of attribute triplets in template.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pTemplate is NULL and ulCount is not 0.
 *          CKR_OPERATION_ACTIVE when last find operation on session has not
 *          been finalized.
 *          CKR_ATTRIBUTE_VALUE_INVALID when attribute value is not valid for
 *          data type.
 *          CKR_OK on success.
 */
CK_RV C_FindObjectsInit(CK_SESSION_HANDLE hSession,
                        CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount)
{
    CK_RV rv;
    WP11_Session* session;
    CK_ATTRIBUTE* attr;
    int ret;
    int onToken = 1;

    WOLFPKCS11_ENTER("C_FindObjectsInit");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulCount=%lu", (unsigned long)hSession, (unsigned long)ulCount);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_FindObjectsInit", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_FindObjectsInit", rv);
        return rv;
    }
    if (pTemplate == NULL && ulCount != 0) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_FindObjectsInit", rv);
        return rv;
    }

    ret = WP11_Session_FindInit(session);
    if (ret != 0) {
        rv = ret == MEMORY_E ? CKR_HOST_MEMORY : CKR_OPERATION_ACTIVE;
        WOLFPKCS11_LEAVE("C_FindObjectsInit", rv);
        return rv;
    }

    FindAttributeType(pTemplate, ulCount, CKA_TOKEN, &attr);
    if (attr != NULL) {
        if (attr->pValue == NULL) {
            WP11_Session_FindFinal(session);
            rv = CKR_ATTRIBUTE_VALUE_INVALID;
            WOLFPKCS11_LEAVE("C_FindObjectsInit", rv);
            return rv;
        }
        if (attr->ulValueLen != sizeof(CK_BBOOL)) {
            WP11_Session_FindFinal(session);
            rv = CKR_ATTRIBUTE_VALUE_INVALID;
            WOLFPKCS11_LEAVE("C_FindObjectsInit", rv);
            return rv;
        }
        onToken = *(CK_BBOOL*)attr->pValue;
    }

    ret = WP11_Session_Find(session, onToken, pTemplate, ulCount);
    if (ret != 0) {
        WP11_Session_FindFinal(session);
        rv = ret == MEMORY_E ? CKR_HOST_MEMORY : CKR_FUNCTION_FAILED;
        WOLFPKCS11_LEAVE("C_FindObjectsInit", rv);
        return rv;
    }

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_FindObjectsInit", rv);
    return rv;
}

/**
 * Return next handles to found objects.
 * Object match the criteria set in the initialization call.
 *
 * @param  hSession          [in]   Handle of session.
 * @param  phObject          [in]   Array to hold object handles.
 * @param  ulMaxObjectCount  [in]   Number of entries in array.
 * @param  pulObjectCount    [out]  Number of handles set into array.
 *                                  0 when no more handles available.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when phObject or pulObjectCount is NULL.
 *          CKR_OK on success.
 */
CK_RV C_FindObjects(CK_SESSION_HANDLE hSession,
                    CK_OBJECT_HANDLE_PTR phObject,
                    CK_ULONG ulMaxObjectCount,
                    CK_ULONG_PTR pulObjectCount)
{
    CK_RV rv;
    CK_ULONG i;
    CK_OBJECT_HANDLE handle;
    WP11_Session* session;

    WOLFPKCS11_ENTER("C_FindObjects");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulMaxObjectCount=%lu", (unsigned long)hSession, (unsigned long)ulMaxObjectCount);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_FindObjects", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_FindObjects", rv);
        return rv;
    }
    if (phObject == NULL || pulObjectCount == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_FindObjects", rv);
        return rv;
    }

    if (!WP11_Session_IsFindActive(session)) {
        rv = CKR_OPERATION_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_FindObjects", rv);
        return rv;
    }

    for (i = 0; i < ulMaxObjectCount; i++) {
        if (WP11_Session_FindGet(session, &handle) == FIND_NO_MORE_E)
            break;
        phObject[i] = handle;
    }
    *pulObjectCount = i;

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_FindObjects", rv);
    return rv;
}

/**
 * Finalize the object finding operation.
 * Must be called before another find operation on the session is initialized.
 *
 * @param  hSession  [in]   Handle of session.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_OK on success.
 */
CK_RV C_FindObjectsFinal(CK_SESSION_HANDLE hSession)
{
    CK_RV rv;
    WP11_Session* session;

    WOLFPKCS11_ENTER("C_FindObjectsFinal");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu", (unsigned long)hSession);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_FindObjectsFinal", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_FindObjectsFinal", rv);
        return rv;
    }

    if (!WP11_Session_IsFindActive(session)) {
        rv = CKR_OPERATION_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_FindObjectsFinal", rv);
        return rv;
    }

    WP11_Session_FindFinal(session);

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_FindObjectsFinal", rv);
    return rv;
}


#ifdef WOLFPKCS11_PKCS11_V3_0
/**
 * Terminate the active operation of a kind, as requested by calling an Init
 * function with a NULL mechanism.
 *
 * @param  session     [in]  Session object.
 * @param  opCategory  [in]  Operation category (WP11_OP_*).
 * @param  recover     [in]  Whether the kind is verification with recovery.
 * @return  CKR_OK as releasing an operation cannot fail.
 */
static CK_RV CancelOperation(WP11_Session* session, int opCategory,
                             int recover)
{
    int recoverActive;

    recoverActive = IsVerifyRecoverInit(session);
    /* Not IsOpCategoryActive: an op whose key was destroyed still holds
     * state that must be released. */
    if (WP11_Session_IsOpCategoryInit(session, opCategory) &&
            recoverActive == recover) {
        WP11_Session_AbortOp(session);
    }
    return CKR_OK;
}
#endif

#if !defined(NO_AES) && defined(HAVE_AES_KEYWRAP)
/* RFC 3394 default IV, which some callers pass for CKM_AES_KEY_WRAP_PAD. */
static const byte kwDefaultIv[KEYWRAP_BLOCK_SIZE] = {
    0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6
};

/**
 * Get the IV of an AES key wrap mechanism.
 * CKM_AES_KEY_WRAP takes an 8-byte IV. CKM_AES_KEY_WRAP_PAD takes a 4-byte AIV
 * prefix, or the 8-byte RFC 3394 default IV, which means the default AIV.
 *
 * @param  pMechanism  [in]   CKM_AES_KEY_WRAP or CKM_AES_KEY_WRAP_PAD with
 *                            parameters.
 * @param  iv          [out]  IV, or NULL for the default.
 * @param  ivLen       [out]  Length of IV in bytes, 0 for the default.
 * @return  CKR_MECHANISM_PARAM_INVALID when the parameters are not valid.
 *          CKR_OK on success.
 */
static CK_RV KeyWrapIv(CK_MECHANISM_PTR pMechanism, byte** iv, word32* ivLen)
{
    CK_ULONG len = pMechanism->ulParameterLen;

    *iv = NULL;
    *ivLen = 0;
    if (pMechanism->pParameter == NULL)
        return (len == 0) ? CKR_OK : CKR_MECHANISM_PARAM_INVALID;
    if (pMechanism->mechanism == CKM_AES_KEY_WRAP_PAD &&
            len == KEYWRAP_BLOCK_SIZE &&
            XMEMCMP(pMechanism->pParameter, kwDefaultIv, len) == 0)
        return CKR_OK;
    if (len != ((pMechanism->mechanism == CKM_AES_KEY_WRAP_PAD) ?
            WP11_KWP_AIV_SZ : KEYWRAP_BLOCK_SIZE))
        return CKR_MECHANISM_PARAM_INVALID;
    *iv = (byte*)pMechanism->pParameter;
    *ivLen = (word32)len;
    return CKR_OK;
}
#endif

static CK_RV EncryptInit(CK_SESSION_HANDLE hSession,
                    CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey)
{
    CK_RV rv;
    int ret;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    CK_KEY_TYPE type;
    int init;

    WOLFPKCS11_ENTER("C_EncryptInit");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, hKey=%lu", (unsigned long)hSession, (unsigned long)hKey);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_EncryptInit", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_EncryptInit", rv);
        return rv;
    }
    if (pMechanism == NULL) {
#ifdef WOLFPKCS11_PKCS11_V3_0
        rv = CancelOperation(session, WP11_OP_ENCRYPT, 0);
#else
        rv = CKR_ARGUMENTS_BAD;
#endif
        WOLFPKCS11_LEAVE("C_EncryptInit", rv);
        return rv;
    }

    ret = WP11_Object_Find(session, hKey, &obj);
    if (ret != 0) {
        rv = CKR_KEY_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_EncryptInit", rv);
        return rv;
    }

    ret = CheckOpSupported(obj, CKA_ENCRYPT);
    if (ret != CKR_OK)
        return ret;

    if (WP11_Session_IsOpCategoryActive(session, WP11_OP_ENCRYPT)) {
        rv = CKR_OPERATION_ACTIVE;
        WOLFPKCS11_LEAVE("C_EncryptInit", rv);
        return rv;
    }

    type = WP11_Object_GetType(obj);
    switch (pMechanism->mechanism) {
#ifndef NO_RSA
        case CKM_RSA_X_509:
            if (type != CKK_RSA)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            init = WP11_INIT_RSA_X_509_ENC;
            break;

        case CKM_RSA_PKCS:
            if (type != CKK_RSA)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            init = WP11_INIT_RSA_PKCS_ENC;
            break;

    #ifndef WC_NO_RSA_OAEP
        case CKM_RSA_PKCS_OAEP: {
            CK_RSA_PKCS_OAEP_PARAMS* params;

            if (type != CKK_RSA)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != sizeof(CK_RSA_PKCS_OAEP_PARAMS))
                return CKR_MECHANISM_PARAM_INVALID;

            params = (CK_RSA_PKCS_OAEP_PARAMS*)pMechanism->pParameter;
            if (params->source != CKZ_DATA_SPECIFIED)
                return CKR_MECHANISM_PARAM_INVALID;
            if (params->ulSourceDataLen > (CK_ULONG)INT_MAX)
                return CKR_MECHANISM_PARAM_INVALID;

            ret = WP11_Session_SetOaepParams(session, params->hashAlg,
                params->mgf, (byte*)params->pSourceData,
                (int)params->ulSourceDataLen);
            if (ret != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init = WP11_INIT_RSA_PKCS_OAEP_ENC;
            break;
        }
    #endif
#endif

#ifndef NO_AES
    #ifdef HAVE_AES_CBC
        case CKM_AES_CBC:
            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != AES_IV_SIZE)
                return CKR_MECHANISM_PARAM_INVALID;
            ret = WP11_Session_SetCbcParams(session,
                (unsigned char*)pMechanism->pParameter, 1, obj);
            if (ret == MEMORY_E)
                return CKR_DEVICE_MEMORY;
            if (ret != 0)
                return CKR_FUNCTION_FAILED;
            init = WP11_INIT_AES_CBC_ENC;
            break;

        case CKM_AES_CBC_PAD:
            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != AES_IV_SIZE)
                return CKR_MECHANISM_PARAM_INVALID;
            ret = WP11_Session_SetCbcParams(session,
                (unsigned char*)pMechanism->pParameter, 1, obj);
            if (ret == MEMORY_E)
                return CKR_DEVICE_MEMORY;
            if (ret != 0)
                return CKR_FUNCTION_FAILED;
            init = WP11_INIT_AES_CBC_PAD_ENC;
            break;
    #endif

    #ifdef HAVE_AESCTR
        case CKM_AES_CTR: {
            CK_AES_CTR_PARAMS* params;

            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != sizeof(CK_AES_CTR_PARAMS))
                return CKR_MECHANISM_PARAM_INVALID;

            params = (CK_AES_CTR_PARAMS*)pMechanism->pParameter;
            ret = WP11_Session_SetCtrParams(session, params->ulCounterBits,
                                            params->cb, obj);
            if (ret == BAD_STATE_E)
                return CKR_FUNCTION_FAILED;
            if (ret != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init = WP11_INIT_AES_CTR_ENC;
            break;
        }
    #endif

    #ifdef HAVE_AES_KEYWRAP
        case CKM_AES_KEY_WRAP:
        case CKM_AES_KEY_WRAP_PAD: {
            byte* iv = NULL;
            word32 ivLen = 0;

            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            rv = KeyWrapIv(pMechanism, &iv, &ivLen);
            if (rv != CKR_OK)
                return rv;

            ret = WP11_Session_SetAesWrapParams(session, iv, ivLen, obj, 1);
            if (ret == BAD_STATE_E)
                return CKR_FUNCTION_FAILED;
            if (ret != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init = WP11_INIT_AES_KEYWRAP_ENC;
            break;
        }
    #endif

    #ifdef HAVE_AESGCM
        case CKM_AES_GCM: {
             CK_GCM_PARAMS* params;

            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != sizeof(CK_GCM_PARAMS))
                return CKR_MECHANISM_PARAM_INVALID;

            params = (CK_GCM_PARAMS*)pMechanism->pParameter;
            if (params->ulIvLen > (CK_ULONG)INT_MAX ||
                    params->ulAADLen > (CK_ULONG)INT_MAX ||
                    params->ulTagBits > 128) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            ret = WP11_Session_SetGcmParams(session, params->pIv,
                                             (int)params->ulIvLen, params->pAAD,
                                             (int)params->ulAADLen,
                                             (int)params->ulTagBits);
            if (ret != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init = WP11_INIT_AES_GCM_ENC;
            break;
        }
    #endif

    #ifdef HAVE_AESCCM
        case CKM_AES_CCM: {
             CK_CCM_PARAMS* params;

            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != sizeof(CK_CCM_PARAMS))
                return CKR_MECHANISM_PARAM_INVALID;

            params = (CK_CCM_PARAMS*)pMechanism->pParameter;
            if (params->ulDataLen > (CK_ULONG)INT_MAX ||
                    params->ulIvLen > (CK_ULONG)INT_MAX ||
                    params->ulAADLen > (CK_ULONG)INT_MAX ||
                    params->ulMacLen > (CK_ULONG)INT_MAX) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            ret = WP11_Session_SetCcmParams(session,
                                            (int)params->ulDataLen,
                                            params->pIv, (int)params->ulIvLen,
                                            params->pAAD, (int)params->ulAADLen,
                                            (int)params->ulMacLen);
            if (ret != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init = WP11_INIT_AES_CCM_ENC;
            break;
        }
    #endif

    #ifdef HAVE_AESECB
        case CKM_AES_ECB: {
            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter != NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != 0)
                return CKR_MECHANISM_PARAM_INVALID;

            WP11_Session_SetEcbParams(session);
            init = WP11_INIT_AES_ECB_ENC;
            break;
        }
    #endif

    #ifdef HAVE_AESCTS
        case CKM_AES_CTS:
            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != AES_IV_SIZE)
                return CKR_MECHANISM_PARAM_INVALID;
            ret = WP11_Session_SetCtsParams(session,
                (unsigned char*)pMechanism->pParameter, 1, obj);
            if (ret == MEMORY_E)
                return CKR_DEVICE_MEMORY;
            if (ret != 0)
                return CKR_FUNCTION_FAILED;
            init = WP11_INIT_AES_CTS_ENC;
            break;
    #endif
#endif
        default:
            (void)type;
            return CKR_MECHANISM_INVALID;
    }

    WP11_Session_SetMechanism(session, pMechanism->mechanism);
    WP11_Session_SetOpInitialized(session, init);
    if (WP11_Session_SetObject(session, obj) != 0) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }

    return CKR_OK;
}


/**
 * Initialize encryption operation.
 *
 * @param  hSession    [in]  Handle of session.
 * @param  pMechanism  [in]  Type of operation to perform with parameters.
 * @param  hKey        [in]  Handle to key object.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pMechanism is NULL; PKCS#11 v3.0 builds
 *          instead cancel the active operation and return CKR_OK.
 *          CKR_KEY_HANDLE_INVALID when key object handle is not valid.
 *          CKR_KEY_TYPE_INCONSISTENT when the key type is not valid for the
 *          mechanism (operation).
 *          CKR_MECHANISM_PARAM_INVALID when mechanism's parameters are not
 *          valid for the operation.
 *          CKR_MECHANISM_INVALID when the mechanism is not supported with this
 *          type of operation.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when initializing fails.
 *          CKR_OK on success.
 */
CK_RV C_EncryptInit(CK_SESSION_HANDLE hSession,
                    CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = EncryptInit(hSession, pMechanism, hKey);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Encrypt single-part data.
 *
 * @param  hSession             [in]      Handle of session.
 * @param  pData                [in]      Data to encrypt.
 * @param  ulDataLen            [in]      Length of data in bytes.
 * @param  pEncryptedData       [in]      Buffer to hold encrypted data.
 *                                        NULL indicates length required.
 * @param  pulEncryptedDataLen  [in,out]  On in, length of buffer in bytes.
 *                                        On out, length of encrypted data in
 *                                        bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pData or pulEncryptedDataLen is NULL.
 *          CKR_OPERATION_NOT_INITIALIZED when C_EncryptInit has not been
 *          successfully called.
 *          CKR_DATA_LEN_RANGE when the data length is not valid for the
 *          mechanism.
 *          CKR_DATA_INVALID when raw RSA input is not below the modulus.
 *          CKR_BUFFER_TOO_SMALL when the output length is too small for
 *          encrypted data.
 *          CKR_FUNCTION_FAILED when encrypting failed.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_Encrypt(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData,
                            CK_ULONG ulDataLen, CK_BYTE_PTR pEncryptedData,
                            CK_ULONG_PTR pulEncryptedDataLen)
{
    CK_RV rv;
    int ret = 0;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    word32 encDataLen;
    CK_MECHANISM_TYPE mechanism;
#if !defined(NO_RSA) && !defined(WC_NO_RSA_OAEP)
    int hashLen;
#endif

    WOLFPKCS11_ENTER("C_Encrypt");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulDataLen=%lu", (unsigned long)hSession, (unsigned long)ulDataLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_Encrypt", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_Encrypt", rv);
        return rv;
    }
    if (pData == NULL || pulEncryptedDataLen == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_Encrypt", rv);
        return rv;
    }

    /* Key the key for the encryption operation. */
    WP11_Session_GetObject(session, &obj);
    if (obj == NULL || !WP11_Session_IsOpCategoryInit(session, WP11_OP_ENCRYPT))
        return CKR_OPERATION_NOT_INITIALIZED;
    if (WP11_Session_IsOpUpdated(session)) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }

    mechanism = WP11_Session_GetMechanism(session);
    switch (mechanism) {
#ifndef NO_RSA
        case CKM_RSA_X_509:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_RSA_X_509_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            encDataLen = WP11_Rsa_KeyLen(obj);
            if (encDataLen == 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            if (ulDataLen == 0 || ulDataLen > (CK_ULONG)encDataLen) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }
            if (pEncryptedData == NULL) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)encDataLen > *pulEncryptedDataLen) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_Rsa_PublicEncrypt(pData, (int)ulDataLen, pEncryptedData,
                                                 &encDataLen, obj,
                                                 WP11_Session_GetSlot(session));
            if (ret == RSA_OUT_OF_RANGE_E) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_INVALID;
            }
            if (ret < 0)
                break;
            *pulEncryptedDataLen = encDataLen;
            break;
        case CKM_RSA_PKCS:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_RSA_PKCS_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            encDataLen = WP11_Rsa_KeyLen(obj);
            if (encDataLen == 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            if (ulDataLen == 0 || encDataLen < (word32)RSA_MIN_PAD_SZ ||
                    ulDataLen > (CK_ULONG)(encDataLen - RSA_MIN_PAD_SZ)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }
            if (pEncryptedData == NULL) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)encDataLen > *pulEncryptedDataLen) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_RsaPkcs15_PublicEncrypt(pData, (int)ulDataLen,
                                               pEncryptedData, &encDataLen, obj,
                                               WP11_Session_GetSlot(session));
            if (ret < 0)
                break;
            *pulEncryptedDataLen = encDataLen;
            break;
    #ifndef WC_NO_RSA_OAEP
        case CKM_RSA_PKCS_OAEP:
            if (!WP11_Session_IsOpInitialized(session,
                                                 WP11_INIT_RSA_PKCS_OAEP_ENC)) {
                return CKR_OPERATION_NOT_INITIALIZED;
            }
            if (!CK_ULONG_FITS_WORD32(ulDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            encDataLen = WP11_Rsa_KeyLen(obj);
            if (encDataLen == 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            hashLen = WP11_Session_GetOaepHashLen(session);
            if (hashLen < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            if (ulDataLen == 0 || encDataLen < (word32)(2 * hashLen + 2) ||
                    ulDataLen > (CK_ULONG)(encDataLen - 2 * hashLen - 2)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }
            if (pEncryptedData == NULL) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)encDataLen > *pulEncryptedDataLen) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_RsaOaep_PublicEncrypt(pData, (int)ulDataLen,
                                               pEncryptedData, &encDataLen, obj,
                                               session);
            if (ret < 0)
                break;
            *pulEncryptedDataLen = encDataLen;
            break;
    #endif
#endif
#ifndef NO_AES
    #ifdef HAVE_AES_CBC
        case CKM_AES_CBC:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CBC_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }
            if ((ulDataLen % AES_BLOCK_SIZE) != 0) {
                WP11_AesCbc_EncryptFinal(session);
                WP11_Session_SetOpInitialized(session, 0);
                return CKR_DATA_LEN_RANGE;
            }

            encDataLen = (word32)ulDataLen;
            if (pEncryptedData == NULL) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)encDataLen > *pulEncryptedDataLen) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesCbc_Encrypt(pData, (int)ulDataLen, pEncryptedData,
                                                          &encDataLen, session);
            if (ret < 0)
                break;
            *pulEncryptedDataLen = encDataLen;
            break;
        case CKM_AES_CBC_PAD:
            if (!WP11_Session_IsOpInitialized(session,
                                                   WP11_INIT_AES_CBC_PAD_ENC)) {
                return CKR_OPERATION_NOT_INITIALIZED;
            }
            if (!CK_ULONG_FITS_WORD32(ulDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }
            /* Ensure padded result fits in word32 */
            if (ulDataLen > (CK_ULONG)(0xFFFFFFFF - AES_BLOCK_SIZE)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            /* PKCS#7 padding always adds at least 1 byte */
            encDataLen = (word32)((ulDataLen / AES_BLOCK_SIZE) + 1) *
                        AES_BLOCK_SIZE;
            if (pEncryptedData == NULL) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)encDataLen > *pulEncryptedDataLen) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesCbcPad_Encrypt(pData, (int)ulDataLen, pEncryptedData,
                                                          &encDataLen, session);
            if (ret < 0)
                break;
            *pulEncryptedDataLen = encDataLen;
            break;
    #endif
    #ifdef HAVE_AESCTR
        case CKM_AES_CTR:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CTR_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulDataLen)) {
                WP11_AesCtr_Final(session);
                return CKR_DATA_LEN_RANGE;
            }

            if (pEncryptedData == NULL) {
                *pulEncryptedDataLen = ulDataLen;
                return CKR_OK;
            }
            if (ulDataLen > *pulEncryptedDataLen) {
                *pulEncryptedDataLen = ulDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            /* Output is the same length as the input, which fits the buffer. */
            encDataLen = (word32)ulDataLen;
            ret = WP11_AesCtr_Do(pData, (word32)ulDataLen, pEncryptedData,
                                 &encDataLen, session);
            if (ret == WP11_CTR_OVERFLOW_E)
                return CKR_DATA_LEN_RANGE;
            if (ret != 0)
                break;
            *pulEncryptedDataLen = encDataLen;
            break;
    #endif
    #ifdef HAVE_AESGCM
        case CKM_AES_GCM:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_GCM_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            encDataLen = (word32)ulDataLen +
                                            WP11_AesGcm_GetTagBits(session) / 8;
            if (pEncryptedData == NULL) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)encDataLen > *pulEncryptedDataLen) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesGcm_Encrypt(pData, (int)ulDataLen, pEncryptedData,
                                                     &encDataLen, obj, session);
            if (ret < 0)
                break;
            *pulEncryptedDataLen = encDataLen;
            break;
    #endif
    #ifdef HAVE_AESCCM
        case CKM_AES_CCM:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CCM_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            encDataLen = (word32)ulDataLen +
                                            WP11_AesCcm_GetMacLen(session);
            if (pEncryptedData == NULL) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)encDataLen > *pulEncryptedDataLen) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesCcm_Encrypt(pData, (int)ulDataLen, pEncryptedData,
                                      &encDataLen, obj, session);
            if (ret < 0)
                break;
            *pulEncryptedDataLen = encDataLen;
            break;
    #endif
    #ifdef HAVE_AESECB
        case CKM_AES_ECB:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_ECB_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }
            if ((ulDataLen % AES_BLOCK_SIZE) != 0) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            encDataLen = (word32)ulDataLen;
            if (pEncryptedData == NULL) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)encDataLen > *pulEncryptedDataLen) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesEcb_Encrypt(pData, (int)ulDataLen, pEncryptedData,
                                      &encDataLen, obj, session);
            if (ret < 0)
                break;
            *pulEncryptedDataLen = encDataLen;
            break;
    #endif
    #ifdef HAVE_AESCTS
        case CKM_AES_CTS:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CTS_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            if (pEncryptedData == NULL) {
                *pulEncryptedDataLen = ulDataLen;
                return CKR_OK;
            }
            if (ulDataLen > *pulEncryptedDataLen) {
                *pulEncryptedDataLen = ulDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            /* Output is the same length as the input, which fits the buffer. */
            encDataLen = (word32)ulDataLen;
            ret = WP11_AesCts_Encrypt(pData, (int)ulDataLen, pEncryptedData,
                                                          &encDataLen, session);
            if (ret < 0)
                break;
            *pulEncryptedDataLen = encDataLen;
            break;
    #endif
    #ifdef HAVE_AES_KEYWRAP
        case CKM_AES_KEY_WRAP:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_KEYWRAP_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            /* AES Key Wrap adds 8 bytes for the integrity check value */
            encDataLen = (word32)(ulDataLen + KEYWRAP_BLOCK_SIZE);
            if (pEncryptedData == NULL) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)encDataLen > *pulEncryptedDataLen) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesKeyWrap_Encrypt(pData, (word32)ulDataLen,
                                          pEncryptedData, &encDataLen, session);
            if (ret != 0)
                break;
            *pulEncryptedDataLen = encDataLen;
            break;
        case CKM_AES_KEY_WRAP_PAD:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_KEYWRAP_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulDataLen) || ulDataLen == 0) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            encDataLen = KWP_WRAP_SZ((word32)ulDataLen);
            if (pEncryptedData == NULL) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)encDataLen > *pulEncryptedDataLen) {
                *pulEncryptedDataLen = encDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesKeyWrapPad_Encrypt(pData, (word32)ulDataLen,
                                          pEncryptedData, &encDataLen, session);
            if (ret != 0)
                break;
            *pulEncryptedDataLen = encDataLen;
            break;
    #endif
#endif
        default:
            (void)ret;
            (void)encDataLen;
            (void)ulDataLen;
            (void)pEncryptedData;
            WP11_Session_AbortOp(session);
            return CKR_MECHANISM_INVALID;
    }

    if (ret != 0) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }
    WP11_Session_SetOpInitialized(session, 0);
    return CKR_OK;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_Encrypt(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData,
                CK_ULONG ulDataLen, CK_BYTE_PTR pEncryptedData,
                CK_ULONG_PTR pulEncryptedDataLen)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_Encrypt(hSession, pData, ulDataLen, pEncryptedData,
                        pulEncryptedDataLen);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Continue encrypting multi-part data.
 *
 * @param  hSession             [in]      Handle of session.
 * @param  pPart                [in]      Data to encrypt.
 * @param  ulPartLen            [in]      Length of data in bytes.
 * @param  pEncryptedPart       [in]      Buffer to hold encrypted data.
 *                                        NULL indicates length required.
 * @param  pulEncryptedPartLen  [in,out]  On in, length of buffer in bytes.
 *                                        On out, length of encrypted data in
 *                                        bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pPart or pulEncryptedPartLen is NULL.
 *          CKR_OPERATION_NOT_INITIALIZED when C_EncryptInit has not been
 *          successfully called.
 *          CKR_BUFFER_TOO_SMALL when the output length is too small for
 *          encrypted data.
 *          CKR_FUNCTION_FAILED when encrypting failed.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_EncryptUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart,
                                  CK_ULONG ulPartLen,
                                  CK_BYTE_PTR pEncryptedPart,
                                  CK_ULONG_PTR pulEncryptedPartLen)
{
    int ret;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    word32 encPartLen;
    CK_MECHANISM_TYPE mechanism;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_EncryptUpdate");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulPartLen=%lu", (unsigned long)hSession, (unsigned long)ulPartLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_EncryptUpdate", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_EncryptUpdate", rv);
        return rv;
    }
    if (pPart == NULL || pulEncryptedPartLen == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_EncryptUpdate", rv);
        return rv;
    }

    WP11_Session_GetObject(session, &obj);
    if (obj == NULL || !WP11_Session_IsOpCategoryInit(session, WP11_OP_ENCRYPT))
        return CKR_OPERATION_NOT_INITIALIZED;

    mechanism = WP11_Session_GetMechanism(session);
    switch (mechanism) {
#ifndef NO_AES
    #ifdef HAVE_AES_CBC
        case CKM_AES_CBC:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CBC_ENC)) {
                rv = CKR_OPERATION_NOT_INITIALIZED;
                WOLFPKCS11_LEAVE("C_EncryptUpdate", rv);
                return rv;
            }
            if (!CK_ULONG_FITS_WORD32(ulPartLen)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            encPartLen = (word32)ulPartLen + WP11_AesCbc_PartLen(session);
            encPartLen &= ~0xf;
            if (pEncryptedPart == NULL) {
                *pulEncryptedPartLen = encPartLen;
                rv = CKR_OK;
                WOLFPKCS11_LEAVE("C_EncryptUpdate", rv);
                return rv;
            }
            if ((CK_ULONG)encPartLen > *pulEncryptedPartLen) {
                *pulEncryptedPartLen = encPartLen;
                rv = CKR_BUFFER_TOO_SMALL;
                WOLFPKCS11_LEAVE("C_EncryptUpdate", rv);
                return rv;
            }

            ret = WP11_AesCbc_EncryptUpdate(pPart, (int)ulPartLen,
                                                    pEncryptedPart, &encPartLen,
                                                    session);
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                rv = CKR_FUNCTION_FAILED;
                WOLFPKCS11_LEAVE("C_EncryptUpdate", rv);
                return rv;
            }
            *pulEncryptedPartLen = encPartLen;
            break;
        case CKM_AES_CBC_PAD:
            if (!WP11_Session_IsOpInitialized(session,
                                                   WP11_INIT_AES_CBC_PAD_ENC)) {
                return CKR_OPERATION_NOT_INITIALIZED;
            }
            if (!CK_ULONG_FITS_WORD32(ulPartLen)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            encPartLen = (word32)ulPartLen + WP11_AesCbc_PartLen(session);
            encPartLen &= ~0xf;
            if (pEncryptedPart == NULL) {
                *pulEncryptedPartLen = encPartLen;
                return CKR_OK;
            }
            if ((CK_ULONG)encPartLen > *pulEncryptedPartLen) {
                *pulEncryptedPartLen = encPartLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesCbcPad_EncryptUpdate(pPart, (int)ulPartLen,
                                          pEncryptedPart, &encPartLen, session);
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulEncryptedPartLen = encPartLen;
            break;
    #endif
    #ifdef HAVE_AESECB
        case CKM_AES_ECB:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_ECB_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulPartLen)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            encPartLen = (word32)ulPartLen + WP11_AesEcb_PartLen(session);
            encPartLen &= ~0xf;
            if (pEncryptedPart == NULL) {
                *pulEncryptedPartLen = encPartLen;
                return CKR_OK;
            }
            if ((CK_ULONG)encPartLen > *pulEncryptedPartLen) {
                *pulEncryptedPartLen = encPartLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesEcb_Update(pPart, (word32)ulPartLen, pEncryptedPart,
                                     &encPartLen, 1, obj, session);
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulEncryptedPartLen = encPartLen;
            break;
    #endif
    #ifdef HAVE_AESCTR
        case CKM_AES_CTR:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CTR_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulPartLen)) {
                WP11_AesCtr_Final(session);
                return CKR_DATA_LEN_RANGE;
            }

            if (pEncryptedPart == NULL) {
                *pulEncryptedPartLen = ulPartLen;
                return CKR_OK;
            }
            if (ulPartLen > *pulEncryptedPartLen) {
                *pulEncryptedPartLen = ulPartLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            /* Output is the same length as the input, which fits the buffer. */
            encPartLen = (word32)ulPartLen;
            ret = WP11_AesCtr_Update(pPart, (int)ulPartLen, pEncryptedPart,
                                     &encPartLen, session);
            if (ret == WP11_CTR_OVERFLOW_E) {
                WP11_AesCtr_Final(session);
                return CKR_DATA_LEN_RANGE;
            }
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulEncryptedPartLen = encPartLen;
            break;
    #endif
    #ifdef HAVE_AESGCM
        case CKM_AES_GCM:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_GCM_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulPartLen) ||
                ulPartLen > (CK_ULONG)(INT_MAX -
                                       WP11_AesGcm_EncDataLen(session))) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            encPartLen = (word32)ulPartLen;
            if (pEncryptedPart == NULL) {
                *pulEncryptedPartLen = encPartLen;
                return CKR_OK;
            }
            if ((CK_ULONG)encPartLen > *pulEncryptedPartLen) {
                *pulEncryptedPartLen = encPartLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesGcm_EncryptUpdate(pPart, (int)ulPartLen,
                                               pEncryptedPart, &encPartLen, obj,
                                               session);
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulEncryptedPartLen = encPartLen;
            break;
    #endif
    #ifdef HAVE_AESCTS
        case CKM_AES_CTS:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CTS_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulPartLen)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            if (pEncryptedPart == NULL) {
                *pulEncryptedPartLen = ulPartLen + AES_BLOCK_SIZE * 2;
                return CKR_OK;
            }

            encPartLen = CK_ULONG_CAP_WORD32(*pulEncryptedPartLen);
            ret = WP11_AesCts_EncryptUpdate(pPart, (word32)ulPartLen,
                                          pEncryptedPart, &encPartLen, session);
            if (ret == BUFFER_E) {
                *pulEncryptedPartLen = ulPartLen + AES_BLOCK_SIZE * 2;
                return CKR_BUFFER_TOO_SMALL;
            }
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulEncryptedPartLen = encPartLen;
            break;
    #endif
#endif
        default:
            (void)encPartLen;
            (void)ret;
            (void)ulPartLen;
            (void)pEncryptedPart;
            WP11_Session_AbortOp(session);
            rv = CKR_MECHANISM_INVALID;
            WOLFPKCS11_LEAVE("C_EncryptUpdate", rv);
            return rv;
    }

    WP11_Session_SetOpUpdated(session);
    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_EncryptUpdate", rv);
    return rv;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_EncryptUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart,
                      CK_ULONG ulPartLen, CK_BYTE_PTR pEncryptedPart,
                      CK_ULONG_PTR pulEncryptedPartLen)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_EncryptUpdate(hSession, pPart, ulPartLen, pEncryptedPart,
                              pulEncryptedPartLen);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Finishes encrypting multi-part data.
 *
 * @param  hSession                 [in]      Handle of session.
 * @param  pLastEncryptedPart       [in]      Buffer to hold encrypted data.
 *                                            NULL indicates length required.
 * @param  pulLastEncryptedPartLen  [in,out]  On in, length of buffer in bytes.
 *                                            On out, length of encrypted data
 *                                            in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pPart or pulEncryptedPartLen is NULL.
 *          CKR_OPERATION_NOT_INITIALIZED when C_EncryptInit has not been
 *          successfully called.
 *          CKR_BUFFER_TOO_SMALL when the output length is too small for
 *          encrypted data.
 *          CKR_FUNCTION_FAILED when encrypting failed.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_EncryptFinal(CK_SESSION_HANDLE hSession,
                                 CK_BYTE_PTR pLastEncryptedPart,
                                 CK_ULONG_PTR pulLastEncryptedPartLen)
{
    int ret;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    word32 encPartLen;
    CK_MECHANISM_TYPE mechanism;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_EncryptFinal");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu", (unsigned long)hSession);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_EncryptFinal", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0)
        return CKR_SESSION_HANDLE_INVALID;
    if (pulLastEncryptedPartLen == NULL)
        return CKR_ARGUMENTS_BAD;

    WP11_Session_GetObject(session, &obj);
    if (obj == NULL || !WP11_Session_IsOpCategoryInit(session, WP11_OP_ENCRYPT))
        return CKR_OPERATION_NOT_INITIALIZED;

    mechanism = WP11_Session_GetMechanism(session);
    switch (mechanism) {
#ifndef NO_AES
    #ifdef HAVE_AES_CBC
        case CKM_AES_CBC:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CBC_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;

            encPartLen = WP11_AesCbc_PartLen(session);
            if (encPartLen != 0) {
                WP11_AesCbc_EncryptFinal(session);
                WP11_Session_SetOpInitialized(session, 0);
                return CKR_DATA_LEN_RANGE;
            }
            *pulLastEncryptedPartLen = 0;
            if (pLastEncryptedPart == NULL)
                return CKR_OK;

            ret = WP11_AesCbc_EncryptFinal(session);
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            break;
        case CKM_AES_CBC_PAD:
            if (!WP11_Session_IsOpInitialized(session,
                                                   WP11_INIT_AES_CBC_PAD_ENC)) {
                return CKR_OPERATION_NOT_INITIALIZED;
            }

            encPartLen = 16;
            if (pLastEncryptedPart == NULL) {
                *pulLastEncryptedPartLen = encPartLen;
                return CKR_OK;
            }
            if ((CK_ULONG)encPartLen > *pulLastEncryptedPartLen) {
                *pulLastEncryptedPartLen = encPartLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesCbcPad_EncryptFinal(pLastEncryptedPart, &encPartLen,
                                                                       session);
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulLastEncryptedPartLen = encPartLen;
            break;
    #endif
    #ifdef HAVE_AESECB
        case CKM_AES_ECB:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_ECB_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (WP11_AesEcb_PartLen(session) != 0) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            *pulLastEncryptedPartLen = 0;
            if (pLastEncryptedPart == NULL)
                return CKR_OK;
            break;
    #endif
    #ifdef HAVE_AESCTR
        case CKM_AES_CTR:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CTR_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;

            if (pLastEncryptedPart == NULL) {
                *pulLastEncryptedPartLen = 0;
                return CKR_OK;
            }

            ret = WP11_AesCtr_Final(session);
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulLastEncryptedPartLen = 0;
            break;
    #endif
    #ifdef HAVE_AESGCM
        case CKM_AES_GCM:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_GCM_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;

            encPartLen = WP11_AesGcm_GetTagBits(session) / 8;
            if (pLastEncryptedPart == NULL) {
                *pulLastEncryptedPartLen = encPartLen;
                return CKR_OK;
            }
            if ((CK_ULONG)encPartLen > *pulLastEncryptedPartLen) {
                *pulLastEncryptedPartLen = encPartLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesGcm_EncryptFinal(pLastEncryptedPart, &encPartLen,
                                                                  obj, session);
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulLastEncryptedPartLen = encPartLen;
            break;
    #endif
    #ifdef HAVE_AESCTS
        case CKM_AES_CTS:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CTS_ENC))
                return CKR_OPERATION_NOT_INITIALIZED;

            if (pLastEncryptedPart == NULL) {
                *pulLastEncryptedPartLen = AES_BLOCK_SIZE * 2;
                return CKR_OK;
            }

            /* The final output is at most two blocks; cap the capacity to
             * avoid truncating a large CK_ULONG. */
            encPartLen = (*pulLastEncryptedPartLen <
                          (CK_ULONG)(AES_BLOCK_SIZE * 2)) ?
                         (word32)*pulLastEncryptedPartLen :
                         (word32)(AES_BLOCK_SIZE * 2);
            ret = WP11_AesCts_EncryptFinal(pLastEncryptedPart, &encPartLen,
                                           session);
            if (ret == BUFFER_E) {
                *pulLastEncryptedPartLen = AES_BLOCK_SIZE * 2;
                return CKR_BUFFER_TOO_SMALL;
            }
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulLastEncryptedPartLen = encPartLen;
            break;
    #endif
#endif
        default:
            (void)encPartLen;
            (void)ret;
            (void)pLastEncryptedPart;
            WP11_Session_AbortOp(session);
            return CKR_MECHANISM_INVALID;
    }

    WP11_Session_SetOpInitialized(session, 0);
    return CKR_OK;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_EncryptFinal(CK_SESSION_HANDLE hSession,
                     CK_BYTE_PTR pLastEncryptedPart,
                     CK_ULONG_PTR pulLastEncryptedPartLen)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_EncryptFinal(hSession, pLastEncryptedPart,
                             pulLastEncryptedPartLen);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

static CK_RV DecryptInit(CK_SESSION_HANDLE hSession,
                    CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey)
{
    int ret;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    CK_KEY_TYPE type;
    int init;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_DecryptInit");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, hKey=%lu", (unsigned long)hSession, (unsigned long)hKey);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_DecryptInit", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0)
        return CKR_SESSION_HANDLE_INVALID;
    if (pMechanism == NULL) {
#ifdef WOLFPKCS11_PKCS11_V3_0
        return CancelOperation(session, WP11_OP_DECRYPT, 0);
#else
        return CKR_ARGUMENTS_BAD;
#endif
    }

    ret = WP11_Object_Find(session, hKey, &obj);
    if (ret != 0)
        return CKR_KEY_HANDLE_INVALID;

    ret = CheckOpSupported(obj, CKA_DECRYPT);
    if (ret != CKR_OK)
        return ret;

    if (WP11_Session_IsOpCategoryActive(session, WP11_OP_DECRYPT)) {
        rv = CKR_OPERATION_ACTIVE;
        WOLFPKCS11_LEAVE("C_DecryptInit", rv);
        return rv;
    }

    type = WP11_Object_GetType(obj);
    switch (pMechanism->mechanism) {
#ifndef NO_RSA
        case CKM_RSA_X_509:
            if (type != CKK_RSA)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            init = WP11_INIT_RSA_X_509_DEC;
            break;
        case CKM_RSA_PKCS:
            if (type != CKK_RSA)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            init = WP11_INIT_RSA_PKCS_DEC;
            break;
    #ifndef WC_NO_RSA_OAEP
        case CKM_RSA_PKCS_OAEP: {
            CK_RSA_PKCS_OAEP_PARAMS* params;

            if (type != CKK_RSA)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != sizeof(CK_RSA_PKCS_OAEP_PARAMS))
                return CKR_MECHANISM_PARAM_INVALID;

            params = (CK_RSA_PKCS_OAEP_PARAMS*)pMechanism->pParameter;
            if (params->source != CKZ_DATA_SPECIFIED)
                return CKR_MECHANISM_PARAM_INVALID;
            if (params->ulSourceDataLen > (CK_ULONG)INT_MAX)
                return CKR_MECHANISM_PARAM_INVALID;

            ret = WP11_Session_SetOaepParams(session, params->hashAlg,
                params->mgf, (byte*)params->pSourceData,
                (int)params->ulSourceDataLen);
            if (ret != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init = WP11_INIT_RSA_PKCS_OAEP_DEC;
            break;
        }
    #endif
#endif
#ifndef NO_AES
    #ifdef HAVE_AES_CBC
        case CKM_AES_CBC:
            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != AES_IV_SIZE)
                return CKR_MECHANISM_PARAM_INVALID;
            ret = WP11_Session_SetCbcParams(session,
                (unsigned char*)pMechanism->pParameter, 0, obj);
            if (ret == MEMORY_E)
                return CKR_DEVICE_MEMORY;
            if (ret != 0)
                return CKR_FUNCTION_FAILED;
            init = WP11_INIT_AES_CBC_DEC;
            break;
        case CKM_AES_CBC_PAD:
            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != AES_IV_SIZE)
                return CKR_MECHANISM_PARAM_INVALID;
            ret = WP11_Session_SetCbcParams(session,
                (unsigned char*)pMechanism->pParameter, 0, obj);
            if (ret == MEMORY_E)
                return CKR_DEVICE_MEMORY;
            if (ret != 0)
                return CKR_FUNCTION_FAILED;
            init = WP11_INIT_AES_CBC_PAD_DEC;
            break;
    #endif
    #ifdef HAVE_AESCTR
        case CKM_AES_CTR: {
            CK_AES_CTR_PARAMS* params;

            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != sizeof(CK_AES_CTR_PARAMS))
                return CKR_MECHANISM_PARAM_INVALID;

            params = (CK_AES_CTR_PARAMS*)pMechanism->pParameter;
            ret = WP11_Session_SetCtrParams(session, params->ulCounterBits,
                                            params->cb, obj);
            if (ret == BAD_STATE_E)
                return CKR_FUNCTION_FAILED;
            if (ret != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init = WP11_INIT_AES_CTR_DEC;
            break;
        }
    #endif
    #ifdef HAVE_AESGCM
        case CKM_AES_GCM: {
            CK_GCM_PARAMS* params;

            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != sizeof(CK_GCM_PARAMS))
                return CKR_MECHANISM_PARAM_INVALID;

            params = (CK_GCM_PARAMS*)pMechanism->pParameter;
            if (params->ulIvLen > (CK_ULONG)INT_MAX ||
                    params->ulAADLen > (CK_ULONG)INT_MAX ||
                    params->ulTagBits > 128) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            ret = WP11_Session_SetGcmParams(session, params->pIv,
                                             (int)params->ulIvLen, params->pAAD,
                                             (int)params->ulAADLen,
                                             (int)params->ulTagBits);
            if (ret != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init = WP11_INIT_AES_GCM_DEC;
            break;
        }
    #endif
    #ifdef HAVE_AESCCM
        case CKM_AES_CCM: {
            CK_CCM_PARAMS* params;

            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != sizeof(CK_CCM_PARAMS))
                return CKR_MECHANISM_PARAM_INVALID;

            params = (CK_CCM_PARAMS*)pMechanism->pParameter;
            if (params->ulDataLen > (CK_ULONG)INT_MAX ||
                    params->ulIvLen > (CK_ULONG)INT_MAX ||
                    params->ulAADLen > (CK_ULONG)INT_MAX ||
                    params->ulMacLen > (CK_ULONG)INT_MAX) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            ret = WP11_Session_SetCcmParams(session,
                                            (int)params->ulDataLen,
                                            params->pIv, (int)params->ulIvLen,
                                            params->pAAD, (int)params->ulAADLen,
                                            (int)params->ulMacLen);
            if (ret != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init = WP11_INIT_AES_CCM_DEC;
            break;
        }
    #endif
    #ifdef HAVE_AESECB
        case CKM_AES_ECB: {
            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter != NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != 0)
                return CKR_MECHANISM_PARAM_INVALID;

            WP11_Session_SetEcbParams(session);
            init = WP11_INIT_AES_ECB_DEC;
            break;
        }
    #endif

    #ifdef HAVE_AESCTS
        case CKM_AES_CTS:
            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != AES_IV_SIZE)
                return CKR_MECHANISM_PARAM_INVALID;
            ret = WP11_Session_SetCtsParams(session,
                (unsigned char*)pMechanism->pParameter, 0, obj);
            if (ret == MEMORY_E)
                return CKR_DEVICE_MEMORY;
            if (ret != 0)
                return CKR_FUNCTION_FAILED;
            init = WP11_INIT_AES_CTS_DEC;
            break;
    #endif

    #ifdef HAVE_AES_KEYWRAP
        case CKM_AES_KEY_WRAP:
        case CKM_AES_KEY_WRAP_PAD: {
            byte* iv = NULL;
            word32 ivLen = 0;

            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            rv = KeyWrapIv(pMechanism, &iv, &ivLen);
            if (rv != CKR_OK)
                return rv;

            ret = WP11_Session_SetAesWrapParams(session, iv, ivLen, obj, 0);
            if (ret == BAD_STATE_E)
                return CKR_FUNCTION_FAILED;
            if (ret != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init = WP11_INIT_AES_KEYWRAP_DEC;
            break;
        }
    #endif

#endif
        default:
            (void)type;
            return CKR_MECHANISM_INVALID;
    }

    WP11_Session_SetMechanism(session, pMechanism->mechanism);
    WP11_Session_SetOpInitialized(session, init);
    if (WP11_Session_SetObject(session, obj) != 0) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }

    return CKR_OK;
}

/**
 * Initialize decryption operation.
 *
 * @param  hSession    [in]  Handle of session.
 * @param  pMechanism  [in]  Type of operation to perform with parameters.
 * @param  hKey        [in]  Handle to key object.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pMechanism is NULL; PKCS#11 v3.0 builds
 *          instead cancel the active operation and return CKR_OK.
 *          CKR_KEY_HANDLE_INVALID when key object handle is not valid.
 *          CKR_KEY_TYPE_INCONSISTENT when the key type is not valid for the
 *          mechanism (operation).
 *          CKR_MECHANISM_PARAM_INVALID when mechanism's parameters are not
 *          valid for the operation.
 *          CKR_MECHANISM_INVALID when the mechanism is not supported with this
 *          type of operation.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when initializing fails.
 *          CKR_OK on success.
 */
CK_RV C_DecryptInit(CK_SESSION_HANDLE hSession,
                    CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = DecryptInit(hSession, pMechanism, hKey);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Decrypt single-part data.
 *
 * @param  hSession            [in]      Handle of session.
 * @param  pEncryptedData      [in]      Data to decrypt.
 * @param  ulEncryptedDataLen  [in]      Length of data in bytes.
 * @param  pData               [in]      Buffer to hold decrypted data.
 *                                       NULL indicates length required.
 * @param  pulDataLen          [in,out]  On in, length of buffer in bytes.
 *                                       On out, length of decrypted data in
 *                                       bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pEncryptedData or pulDataLen is NULL.
 *          CKR_OPERATION_NOT_INITIALIZED when C_DecryptInit has not been
 *          successfully called.
 *          CKR_ENCRYPTED_DATA_LEN_RANGE when the encrypted data length is not
 *          valid for the mechanism.
 *          CKR_ENCRYPTED_DATA_INVALID when the encrypted data is not valid.
 *          CKR_BUFFER_TOO_SMALL when the output length is too small for
 *          decrypted data.
 *          CKR_FUNCTION_FAILED when decrypting failed.
 *          CKR_MECHANISM_INVALID when wrong initialization function was used.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_Decrypt(CK_SESSION_HANDLE hSession,
                            CK_BYTE_PTR pEncryptedData,
                            CK_ULONG ulEncryptedDataLen, CK_BYTE_PTR pData,
                            CK_ULONG_PTR pulDataLen)
{
    int ret = 0;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    word32 decDataLen;
    CK_MECHANISM_TYPE mechanism;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_Decrypt");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulEncryptedDataLen=%lu", (unsigned long)hSession, (unsigned long)ulEncryptedDataLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_Decrypt", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0)
        return CKR_SESSION_HANDLE_INVALID;
    if (pEncryptedData == NULL || pulDataLen == NULL)
        return CKR_ARGUMENTS_BAD;

    WP11_Session_GetObject(session, &obj);
    if (obj == NULL || !WP11_Session_IsOpCategoryInit(session, WP11_OP_DECRYPT))
        return CKR_OPERATION_NOT_INITIALIZED;
    if (WP11_Session_IsOpUpdated(session)) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }

    mechanism = WP11_Session_GetMechanism(session);
    switch (mechanism) {
#ifndef NO_RSA
        case CKM_RSA_X_509:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_RSA_X_509_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulEncryptedDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            decDataLen = WP11_Rsa_KeyLen(obj);
            if (decDataLen == 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            if (ulEncryptedDataLen != (CK_ULONG)decDataLen) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }
            if (pData == NULL) {
                *pulDataLen = decDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)decDataLen > *pulDataLen) {
                *pulDataLen = decDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_Rsa_PrivateDecrypt(pEncryptedData,
                                                 (int)ulEncryptedDataLen, pData,
                                                 &decDataLen, obj,
                                                 WP11_Session_GetSlot(session));
            if (ret < 0)
                break;
            *pulDataLen = decDataLen;
            break;
        case CKM_RSA_PKCS:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_RSA_PKCS_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulEncryptedDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            decDataLen = WP11_Rsa_KeyLen(obj);
            if (decDataLen == 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            if (ulEncryptedDataLen != (CK_ULONG)decDataLen) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }
            if (pData == NULL) {
                *pulDataLen = decDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)decDataLen > *pulDataLen) {
                *pulDataLen = decDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_RsaPkcs15_PrivateDecrypt(pEncryptedData,
                                                 (int)ulEncryptedDataLen, pData,
                                                 &decDataLen, obj,
                                                 WP11_Session_GetSlot(session));
            if (ret < 0)
                break;
            *pulDataLen = decDataLen;
            break;
    #ifndef WC_NO_RSA_OAEP
        case CKM_RSA_PKCS_OAEP:
            if (!WP11_Session_IsOpInitialized(session,
                                                 WP11_INIT_RSA_PKCS_OAEP_DEC)) {
                return CKR_OPERATION_NOT_INITIALIZED;
            }
            if (!CK_ULONG_FITS_WORD32(ulEncryptedDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            decDataLen = WP11_Rsa_KeyLen(obj);
            if (decDataLen == 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            if (ulEncryptedDataLen != (CK_ULONG)decDataLen) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }
            if (pData == NULL) {
                *pulDataLen = decDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)decDataLen > *pulDataLen) {
                *pulDataLen = decDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_RsaOaep_PrivateDecrypt(pEncryptedData,
                                                 (int)ulEncryptedDataLen, pData,
                                                 &decDataLen, obj, session);
            if (ret < 0)
                break;
            *pulDataLen = decDataLen;
            break;
    #endif
#endif
#ifndef NO_AES
    #ifdef HAVE_AES_CBC
        case CKM_AES_CBC:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CBC_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulEncryptedDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }
            if ((ulEncryptedDataLen % AES_BLOCK_SIZE) != 0) {
                WP11_AesCbc_DecryptFinal(session);
                WP11_Session_SetOpInitialized(session, 0);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            decDataLen = (word32)ulEncryptedDataLen;
            if (pData == NULL) {
                *pulDataLen = decDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)decDataLen > *pulDataLen) {
                *pulDataLen = decDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesCbc_Decrypt(pEncryptedData, (int)ulEncryptedDataLen,
                                              pData, &decDataLen, session);
            if (ret < 0)
                break;
            *pulDataLen = decDataLen;
            break;
        case CKM_AES_CBC_PAD:
            if (!WP11_Session_IsOpInitialized(session,
                                                   WP11_INIT_AES_CBC_PAD_DEC)) {
                return CKR_OPERATION_NOT_INITIALIZED;
            }
            if (!CK_ULONG_FITS_WORD32(ulEncryptedDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            decDataLen = (word32)ulEncryptedDataLen;
            if (pData == NULL) {
                /* decDataLen could be zero on an empty/invalid query; guard
                 * the underflow even though the decrypt itself would also
                 * reject it. */
                *pulDataLen = (decDataLen > 0) ? decDataLen - 1 : 0;
                return CKR_OK;
            }
            /* Padded ciphertext is a non-zero multiple of the block size. */
            if (decDataLen < AES_BLOCK_SIZE ||
                (decDataLen % AES_BLOCK_SIZE) != 0) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            /* The actual plaintext size isn't known until padding is stripped,
             * so pass the caller's real buffer capacity (*pulDataLen) as the
             * output size. WP11_AesCbcPad_Decrypt validates each write against
             * this capacity and returns BUFFER_E (mapped to
             * CKR_BUFFER_TOO_SMALL below) rather than overflowing a buffer
             * that is too small for the recovered plaintext. */
            decDataLen = CK_ULONG_CAP_WORD32(*pulDataLen);
            ret = WP11_AesCbcPad_Decrypt(pEncryptedData,
                                                 (int)ulEncryptedDataLen, pData,
                                                 &decDataLen, session);
            if (ret == BUFFER_E) {
                /* Report required size; operation stays active for retry. */
                *pulDataLen = decDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }
            if (ret < 0)
                break;
            *pulDataLen = decDataLen;
            break;
    #endif
    #ifdef HAVE_AESCTR
        case CKM_AES_CTR:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CTR_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulEncryptedDataLen)) {
                WP11_AesCtr_Final(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            if (pData == NULL) {
                *pulDataLen = ulEncryptedDataLen;
                return CKR_OK;
            }
            if (ulEncryptedDataLen > *pulDataLen) {
                *pulDataLen = ulEncryptedDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            /* Output is the same length as the input, which fits the buffer. */
            decDataLen = (word32)ulEncryptedDataLen;
            ret = WP11_AesCtr_Do(pEncryptedData,
                    (word32)ulEncryptedDataLen, pData, &decDataLen, session);
            if (ret == WP11_CTR_OVERFLOW_E)
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            if (ret != 0)
                break;
            *pulDataLen = decDataLen;
            break;
    #endif
    #ifdef HAVE_AESGCM
        case CKM_AES_GCM:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_GCM_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulEncryptedDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            if (ulEncryptedDataLen < (CK_ULONG)WP11_AesGcm_GetTagBits(session) / 8) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }
            decDataLen = (word32)ulEncryptedDataLen -
                                            WP11_AesGcm_GetTagBits(session) / 8;
            if (pData == NULL) {
                *pulDataLen = decDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)decDataLen > *pulDataLen) {
                *pulDataLen = decDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesGcm_Decrypt(pEncryptedData, (int)ulEncryptedDataLen,
                                              pData, &decDataLen, obj, session);
            if (ret < 0)
                break;
            *pulDataLen = decDataLen;
            break;
    #endif
    #ifdef HAVE_AESCCM
        case CKM_AES_CCM:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CCM_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulEncryptedDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            if (ulEncryptedDataLen < (CK_ULONG)WP11_AesCcm_GetMacLen(session)) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }
            decDataLen = (word32)ulEncryptedDataLen -
                                            WP11_AesCcm_GetMacLen(session);
            if (pData == NULL) {
                *pulDataLen = decDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)decDataLen > *pulDataLen) {
                *pulDataLen = decDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesCcm_Decrypt(pEncryptedData, (int)ulEncryptedDataLen,
                                      pData, &decDataLen, obj, session);
            if (ret < 0)
                break;
            *pulDataLen = decDataLen;
            break;
    #endif
    #ifdef HAVE_AESECB
        case CKM_AES_ECB:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_ECB_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulEncryptedDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }
            if ((ulEncryptedDataLen % AES_BLOCK_SIZE) != 0) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            decDataLen = (word32)ulEncryptedDataLen;
            if (pData == NULL) {
                *pulDataLen = decDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)decDataLen > *pulDataLen) {
                *pulDataLen = decDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesEcb_Decrypt(pEncryptedData, (int)ulEncryptedDataLen,
                                      pData, &decDataLen, obj, session);
            if (ret < 0)
                break;
            *pulDataLen = decDataLen;
            break;
    #endif
    #ifdef HAVE_AESCTS
        case CKM_AES_CTS:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CTS_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulEncryptedDataLen)) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            if (pData == NULL) {
                *pulDataLen = ulEncryptedDataLen;
                return CKR_OK;
            }
            if (ulEncryptedDataLen > *pulDataLen) {
                *pulDataLen = ulEncryptedDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            /* Output is the same length as the input, which fits the buffer. */
            decDataLen = (word32)ulEncryptedDataLen;
            ret = WP11_AesCts_Decrypt(pEncryptedData, (int)ulEncryptedDataLen,
                                              pData, &decDataLen, session);
            if (ret == BUFFER_E) {
                *pulDataLen = ulEncryptedDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }
            if (ret < 0)
                break;
            *pulDataLen = decDataLen;
            break;
    #endif
    #ifdef HAVE_AES_KEYWRAP
        case CKM_AES_KEY_WRAP:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_KEYWRAP_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;

            /* AES Key Wrap ciphertext is at least three semiblocks: two data
             * semiblocks plus the 8-byte integrity check value. */
            if (!CK_ULONG_FITS_WORD32(ulEncryptedDataLen) ||
                ulEncryptedDataLen < 3 * KEYWRAP_BLOCK_SIZE ||
                (ulEncryptedDataLen % KEYWRAP_BLOCK_SIZE) != 0) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }
            decDataLen = (word32)(ulEncryptedDataLen - KEYWRAP_BLOCK_SIZE);
            if (pData == NULL) {
                *pulDataLen = decDataLen;
                return CKR_OK;
            }
            if ((CK_ULONG)decDataLen > *pulDataLen) {
                *pulDataLen = decDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesKeyWrap_Decrypt(pEncryptedData,
                    (word32)ulEncryptedDataLen, pData, &decDataLen, session);
            if (ret != 0)
                break;
            *pulDataLen = decDataLen;
            break;
        case CKM_AES_KEY_WRAP_PAD:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_KEYWRAP_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;

            /* RFC 5649 ciphertext is at least two semiblocks and a multiple of
             * 8. The recovered length is encoded in the AIV and is known only
             * after unwrapping; the upper bound is ciphertext - 8. */
            if (!CK_ULONG_FITS_WORD32(ulEncryptedDataLen) ||
                ulEncryptedDataLen < 2 * KEYWRAP_BLOCK_SIZE ||
                (ulEncryptedDataLen % KEYWRAP_BLOCK_SIZE) != 0) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }
            decDataLen = (word32)(ulEncryptedDataLen - KEYWRAP_BLOCK_SIZE);
            if (pData == NULL) {
                /* Exact length is known only after unwrapping; report the
                 * ciphertext - 8 upper bound for the length query. */
                *pulDataLen = decDataLen;
                return CKR_OK;
            }

            /* The recovered length is not known until the AIV is decoded, so
             * do not pre-reject against the upper bound. Unwrap into the caller
             * buffer; if it does not fit, the unwrap reports the exact required
             * size via decDataLen. */
            decDataLen = CK_ULONG_CAP_WORD32(*pulDataLen);
            ret = WP11_AesKeyWrapPad_Decrypt(pEncryptedData,
                    (word32)ulEncryptedDataLen, pData, &decDataLen, session);
            if (ret == BUFFER_E) {
                *pulDataLen = decDataLen;
                return CKR_BUFFER_TOO_SMALL;
            }
            if (ret != 0)
                break;
            *pulDataLen = decDataLen;
            break;
    #endif
#endif
        default:
            (void)decDataLen;
            (void)ret;
            (void)ulEncryptedDataLen;
            (void)pData;
            WP11_Session_AbortOp(session);
            return CKR_MECHANISM_INVALID;
    }

    if (ret != 0) {
        WP11_Session_AbortOp(session);
        return CKR_ENCRYPTED_DATA_INVALID;
    }
    WP11_Session_SetOpInitialized(session, 0);
    return CKR_OK;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_Decrypt(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pEncryptedData,
                CK_ULONG ulEncryptedDataLen, CK_BYTE_PTR pData,
                CK_ULONG_PTR pulDataLen)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_Decrypt(hSession, pEncryptedData, ulEncryptedDataLen, pData,
                        pulDataLen);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Continue decrypting multi-part data.
 *
 * @param  hSession            [in]      Handle of session.
 * @param  pEncryptedPart      [in]      Data to decrypt.
 * @param  ulEncryptedPartLen  [in]      Length of data in bytes.
 * @param  pPart               [in]      Buffer to hold decrypted data.
 *                                       NULL indicates length required.
 * @param  pulPartLen          [in,out]  On in, length of buffer in bytes.
 *                                       On out, length of decrypted data in
 *                                       bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pEncryptedData or pulDataLen is NULL.
 *          CKR_OPERATION_NOT_INITIALIZED when C_DecryptInit has not been
 *          successfully called.
 *          CKR_ENCRYPTED_DATA_LEN_RANGE when the encrypted data length is not
 *          valid for the mechanism.
 *          CKR_BUFFER_TOO_SMALL when the output length is too small for
 *          decrypted data.
 *          CKR_FUNCTION_FAILED when decrypting failed.
 *          CKR_MECHANISM_INVALID when wrong initialization function was used.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_DecryptUpdate(CK_SESSION_HANDLE hSession,
                                  CK_BYTE_PTR pEncryptedPart,
                                  CK_ULONG ulEncryptedPartLen,
                                  CK_BYTE_PTR pPart, CK_ULONG_PTR pulPartLen)
{
    int ret;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    word32 decPartLen;
    CK_MECHANISM_TYPE mechanism;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_DecryptUpdate");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulEncryptedPartLen=%lu", (unsigned long)hSession, (unsigned long)ulEncryptedPartLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_DecryptUpdate", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0)
        return CKR_SESSION_HANDLE_INVALID;
    if (pEncryptedPart == NULL || pulPartLen == NULL)
        return CKR_ARGUMENTS_BAD;

    WP11_Session_GetObject(session, &obj);
    if (obj == NULL || !WP11_Session_IsOpCategoryInit(session, WP11_OP_DECRYPT))
        return CKR_OPERATION_NOT_INITIALIZED;

    mechanism = WP11_Session_GetMechanism(session);
    switch (mechanism) {
#ifndef NO_AES
    #ifdef HAVE_AES_CBC
        case CKM_AES_CBC:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CBC_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulEncryptedPartLen)) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            decPartLen = (word32)ulEncryptedPartLen +
                                                   WP11_AesCbc_PartLen(session);
            decPartLen &= ~0xf;
            if (pPart == NULL) {
                *pulPartLen = decPartLen;
                return CKR_OK;
            }
            if ((CK_ULONG)decPartLen > *pulPartLen) {
                *pulPartLen = decPartLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesCbc_DecryptUpdate(pEncryptedPart,
                                                 (int)ulEncryptedPartLen, pPart,
                                                 &decPartLen, session);
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulPartLen = decPartLen;
            break;
        case CKM_AES_CBC_PAD:
            if (!WP11_Session_IsOpInitialized(session,
                                                   WP11_INIT_AES_CBC_PAD_DEC)) {
                return CKR_OPERATION_NOT_INITIALIZED;
            }
            if (!CK_ULONG_FITS_WORD32(ulEncryptedPartLen)) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            decPartLen = (word32)ulEncryptedPartLen +
                                                   WP11_AesCbc_PartLen(session);
            /* Keep last block for final. */
            if ((decPartLen & 0xf) != 0)
                decPartLen &= ~0xf;
            else if (decPartLen > 0)
                decPartLen -= 16;
            if (pPart == NULL) {
                *pulPartLen = decPartLen;
                return CKR_OK;
            }
            if ((CK_ULONG)decPartLen > *pulPartLen) {
                *pulPartLen = decPartLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesCbcPad_DecryptUpdate(pEncryptedPart,
                                                 (int)ulEncryptedPartLen, pPart,
                                                 &decPartLen, session);
            if (ret == BUFFER_E) {
                /* Report required size; operation stays active for retry. */
                *pulPartLen = decPartLen;
                return CKR_BUFFER_TOO_SMALL;
            }
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulPartLen = decPartLen;
            break;
    #endif
    #ifdef HAVE_AESECB
        case CKM_AES_ECB:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_ECB_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulEncryptedPartLen)) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            decPartLen = (word32)ulEncryptedPartLen +
                                                   WP11_AesEcb_PartLen(session);
            decPartLen &= ~0xf;
            if (pPart == NULL) {
                *pulPartLen = decPartLen;
                return CKR_OK;
            }
            if ((CK_ULONG)decPartLen > *pulPartLen) {
                *pulPartLen = decPartLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesEcb_Update(pEncryptedPart, (word32)ulEncryptedPartLen,
                                     pPart, &decPartLen, 0, obj, session);
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulPartLen = decPartLen;
            break;
    #endif
    #ifdef HAVE_AESCTR
        case CKM_AES_CTR:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CTR_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulEncryptedPartLen)) {
                WP11_AesCtr_Final(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            if (pPart == NULL) {
                *pulPartLen = ulEncryptedPartLen;
                return CKR_OK;
            }
            if (ulEncryptedPartLen > *pulPartLen) {
                *pulPartLen = ulEncryptedPartLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            /* Output is the same length as the input, which fits the buffer. */
            decPartLen = (word32)ulEncryptedPartLen;
            ret = WP11_AesCtr_Update(pEncryptedPart, (word32)ulEncryptedPartLen,
                                     pPart, &decPartLen, session);
            if (ret == WP11_CTR_OVERFLOW_E) {
                WP11_AesCtr_Final(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulPartLen = decPartLen;
            break;
    #endif
    #ifdef HAVE_AESGCM
        case CKM_AES_GCM:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_GCM_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulEncryptedPartLen) ||
                ulEncryptedPartLen > (CK_ULONG)(INT_MAX -
                                     WP11_AesGcm_EncDataLen(session))) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            *pulPartLen = 0;
            if (pPart == NULL)
                return CKR_OK;

            ret = WP11_AesGcm_DecryptUpdate(pEncryptedPart,
                                              (int)ulEncryptedPartLen, session);
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            break;
    #endif
    #ifdef HAVE_AESCTS
        case CKM_AES_CTS:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CTS_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulEncryptedPartLen)) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            if (pPart == NULL) {
                *pulPartLen = ulEncryptedPartLen + AES_BLOCK_SIZE * 2;
                return CKR_OK;
            }

            decPartLen = CK_ULONG_CAP_WORD32(*pulPartLen);
            ret = WP11_AesCts_DecryptUpdate(pEncryptedPart,
                    (word32)ulEncryptedPartLen, pPart, &decPartLen, session);
            if (ret == BUFFER_E) {
                *pulPartLen = ulEncryptedPartLen + AES_BLOCK_SIZE * 2;
                return CKR_BUFFER_TOO_SMALL;
            }
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulPartLen = decPartLen;
            break;
    #endif
#endif
        default:
            (void)decPartLen;
            (void)ret;
            (void)ulEncryptedPartLen;
            (void)pPart;
            WP11_Session_AbortOp(session);
            return CKR_MECHANISM_INVALID;
    }

    WP11_Session_SetOpUpdated(session);
    return CKR_OK;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_DecryptUpdate(CK_SESSION_HANDLE hSession,
                      CK_BYTE_PTR pEncryptedPart,
                      CK_ULONG ulEncryptedPartLen, CK_BYTE_PTR pPart,
                      CK_ULONG_PTR pulPartLen)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_DecryptUpdate(hSession, pEncryptedPart, ulEncryptedPartLen,
                              pPart, pulPartLen);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Finishes decrypting multi-part data.
 *
 * @param  hSession        [in]      Handle of session.
 * @param  plastPart       [in]      Buffer to hold decrypted data.
 *                                   NULL indicates length required.
 * @param  pulLastPartLen  [in,out]  On in, length of buffer in bytes.
 *                                   On out, length of decrypted data in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pulLastPartLen is NULL.
 *          CKR_OPERATION_NOT_INITIALIZED when C_DecryptInit has not been
 *          successfully called.
 *          CKR_ENCRYPTED_DATA_LEN_RANGE when the encrypted data is not a
 *          whole number of blocks.
 *          CKR_ENCRYPTED_DATA_INVALID when the AES-GCM tag does not verify.
 *          CKR_BUFFER_TOO_SMALL when the output length is too small for
 *          decrypted data.
 *          CKR_FUNCTION_FAILED when decrypting failed.
 *          CKR_MECHANISM_INVALID when wrong initialization function was used.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_DecryptFinal(CK_SESSION_HANDLE hSession,
                                 CK_BYTE_PTR pLastPart,
                                 CK_ULONG_PTR pulLastPartLen)
{
    int ret;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    word32 decPartLen;
    CK_MECHANISM_TYPE mechanism;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_DecryptFinal");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu", (unsigned long)hSession);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_DecryptFinal", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0)
        return CKR_SESSION_HANDLE_INVALID;
    if (pulLastPartLen == NULL)
        return CKR_ARGUMENTS_BAD;

    WP11_Session_GetObject(session, &obj);
    if (obj == NULL || !WP11_Session_IsOpCategoryInit(session, WP11_OP_DECRYPT))
        return CKR_OPERATION_NOT_INITIALIZED;

    mechanism = WP11_Session_GetMechanism(session);
    switch (mechanism) {
#ifndef NO_AES
    #ifdef HAVE_AES_CBC
        case CKM_AES_CBC:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CBC_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;

            decPartLen = WP11_AesCbc_PartLen(session);
            if (decPartLen != 0) {
                WP11_AesCbc_DecryptFinal(session);
                WP11_Session_SetOpInitialized(session, 0);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }
            *pulLastPartLen = 0;
            if (pLastPart == NULL)
                return CKR_OK;

            ret = WP11_AesCbc_DecryptFinal(session);
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            break;
        case CKM_AES_CBC_PAD:
            if (!WP11_Session_IsOpInitialized(session,
                                                   WP11_INIT_AES_CBC_PAD_DEC)) {
                return CKR_OPERATION_NOT_INITIALIZED;
            }

            decPartLen = WP11_AesCbc_PartLen(session);
            if (decPartLen != 16) {
                WP11_AesCbc_DecryptFinal(session);
                WP11_Session_SetOpInitialized(session, 0);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }
            if (pLastPart == NULL) {
                /* Size query: report the maximum possible unpadded size. */
                *pulLastPartLen = AES_BLOCK_SIZE - 1;
                return CKR_OK;
            }

            /* Pass the caller's buffer capacity so WP11_AesCbcPad_DecryptFinal
             * can enforce it. Cap to the block size, which already exceeds the
             * 0..15 byte unpadded output, to avoid truncating a large
             * CK_ULONG. */
            decPartLen = (*pulLastPartLen < (CK_ULONG)AES_BLOCK_SIZE) ?
                         (word32)*pulLastPartLen : (word32)AES_BLOCK_SIZE;
            ret = WP11_AesCbcPad_DecryptFinal(pLastPart, &decPartLen, session);
            if (ret == BUFFER_E) {
                /* Report required size; operation stays active for retry. */
                *pulLastPartLen = decPartLen;
                return CKR_BUFFER_TOO_SMALL;
            }
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulLastPartLen = decPartLen;
            break;
    #endif
    #ifdef HAVE_AESECB
        case CKM_AES_ECB:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_ECB_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (WP11_AesEcb_PartLen(session) != 0) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }

            *pulLastPartLen = 0;
            if (pLastPart == NULL)
                return CKR_OK;
            break;
    #endif
    #ifdef HAVE_AESCTR
        case CKM_AES_CTR:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CTR_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;

            if (pLastPart == NULL) {
                *pulLastPartLen = 0;
                return CKR_OK;
            }

            ret = WP11_AesCtr_Final(session);
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulLastPartLen = 0;
            break;
    #endif
    #ifdef HAVE_AESGCM
        case CKM_AES_GCM:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_GCM_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;

            if (WP11_AesGcm_EncDataLen(session) <
                                       WP11_AesGcm_GetTagBits(session) / 8) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            }
            decPartLen = WP11_AesGcm_EncDataLen(session) -
                                            WP11_AesGcm_GetTagBits(session) / 8;
            if (pLastPart == NULL) {
                *pulLastPartLen = decPartLen;
                return CKR_OK;
            }
            if ((CK_ULONG)decPartLen > *pulLastPartLen) {
                *pulLastPartLen = decPartLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_AesGcm_DecryptFinal(pLastPart, &decPartLen, obj,
                                                                       session);
            if (ret == AES_GCM_AUTH_E) {
                WP11_Session_AbortOp(session);
                return CKR_ENCRYPTED_DATA_INVALID;
            }
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulLastPartLen = decPartLen;
            break;
    #endif
    #ifdef HAVE_AESCTS
        case CKM_AES_CTS:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CTS_DEC))
                return CKR_OPERATION_NOT_INITIALIZED;

            if (pLastPart == NULL) {
                *pulLastPartLen = AES_BLOCK_SIZE * 2;
                return CKR_OK;
            }

            /* The final output is at most two blocks; cap the capacity to
             * avoid truncating a large CK_ULONG. */
            decPartLen = (*pulLastPartLen < (CK_ULONG)(AES_BLOCK_SIZE * 2)) ?
                         (word32)*pulLastPartLen :
                         (word32)(AES_BLOCK_SIZE * 2);
            ret = WP11_AesCts_DecryptFinal(pLastPart, &decPartLen, session);
            if (ret == BUFFER_E) {
                *pulLastPartLen = AES_BLOCK_SIZE * 2;
                return CKR_BUFFER_TOO_SMALL;
            }
            if (ret < 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            *pulLastPartLen = decPartLen;
            break;
    #endif
#endif
        default:
            (void)decPartLen;
            (void)ret;
            (void)pLastPart;
            WP11_Session_AbortOp(session);
            return CKR_MECHANISM_INVALID;
    }

    WP11_Session_SetOpInitialized(session, 0);
    return CKR_OK;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_DecryptFinal(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pLastPart,
                     CK_ULONG_PTR pulLastPartLen)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_DecryptFinal(hSession, pLastPart, pulLastPartLen);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Initialize digest operation.
 *
 * @param  hSession    [in]  Handle of session.
 * @param  pMechanism  [in]  Type of operation to perform with parameters.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pMechanism is NULL; PKCS#11 v3.0 builds
 *          instead cancel the active operation and return CKR_OK.
 *          CKR_MECHANISM_INVALID when the mechanism is not supported with this
 *          type of operation.
 *          CKR_OK on success.
 */
CK_RV C_DigestInit(CK_SESSION_HANDLE hSession,
                   CK_MECHANISM_PTR pMechanism)
{
    CK_RV rv;
    int ret;
    int init;
    WP11_Session* session;

    WOLFPKCS11_ENTER("C_DigestInit");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu", (unsigned long)hSession);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_DigestInit", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_DigestInit", rv);
        return rv;
    }
    if (pMechanism == NULL) {
#ifdef WOLFPKCS11_PKCS11_V3_0
        rv = CancelOperation(session, WP11_OP_DIGEST, 0);
#else
        rv = CKR_ARGUMENTS_BAD;
#endif
        WOLFPKCS11_LEAVE("C_DigestInit", rv);
        return rv;
    }

    if (pMechanism->pParameter != NULL ||
        pMechanism->ulParameterLen != 0) {
        rv = CKR_MECHANISM_PARAM_INVALID;
        WOLFPKCS11_LEAVE("C_DigestInit", rv);
        return rv;
    }
    if (WP11_Session_IsOpCategoryActive(session, WP11_OP_DIGEST)) {
        rv = CKR_OPERATION_ACTIVE;
        WOLFPKCS11_LEAVE("C_DigestInit", rv);
        return rv;
    }
    init = WP11_INIT_DIGEST;
    ret = WP11_Digest_Init(pMechanism->mechanism, session);

    if (ret == 0) {
        WP11_Session_SetMechanism(session, pMechanism->mechanism);
        WP11_Session_SetOpInitialized(session, init);
    }

    if (ret != 0 && ret != (int)CKR_MECHANISM_INVALID)
        rv = CKR_FUNCTION_FAILED;
    else
        rv = ret;
    WOLFPKCS11_LEAVE("C_DigestInit", rv);
    return rv;
}

/**
 * Digest single-part data.
 *
 * @param  hSession      [in]      Handle of session.
 * @param  pData         [in]      Data to be digested.
 * @param  ulDataLen     [in]      Length of data in bytes.
 * @param  pDigest       [out]     Buffer to hold digest output.
 *                                 NULL indicates length required.
 * @param  pulDigestLen  [in,out]  On in, length of the buffer.
 *                                 On out, length of the digest data in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pData or pulDigestLen is NULL.
 *          CKR_OPERATION_NOT_INITIALIZED when C_DigestInit has not been
 *          successfully called.
 *          CKR_OK on success.
 */
CK_RV C_Digest(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData,
                  CK_ULONG ulDataLen, CK_BYTE_PTR pDigest,
                  CK_ULONG_PTR pulDigestLen)
{
    word32 hashLen;
    int ret;
    WP11_Session* session;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_Digest");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulDataLen=%lu", (unsigned long)hSession, (unsigned long)ulDataLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_Digest", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0)
        return CKR_SESSION_HANDLE_INVALID;
    if (pData == NULL || pulDigestLen == NULL)
        return CKR_ARGUMENTS_BAD;
    if (!WP11_Session_IsOpInitialized(session, WP11_INIT_DIGEST))
        return CKR_OPERATION_NOT_INITIALIZED;
    if (WP11_Session_IsOpUpdated(session)) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }
    if (!CK_ULONG_IS_WORD32(ulDataLen)) {
        WP11_Session_AbortOp(session);
        return CKR_DATA_LEN_RANGE;
    }

    hashLen = CK_ULONG_CAP_WORD32(*pulDigestLen);
    ret = WP11_Digest_Single(pData, (word32)ulDataLen, pDigest, &hashLen,
                             session);
    *pulDigestLen = hashLen;

    if (ret != BUFFER_E && (pDigest != NULL || ret != 0))
        WP11_Session_SetOpInitialized(session, 0);
    if (ret == BUFFER_E)
        return CKR_BUFFER_TOO_SMALL;
    if (ret != 0)
        return CKR_FUNCTION_FAILED;
    return CKR_OK;
}

/**
 * Continue digesting multi-part data.
 *
 * @param  hSession      [in]      Handle of session.
 * @param  pPart         [in]      Data to be digested.
 * @param  ulPartLen     [in]      Length of data in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pPart is NULL.
 *          CKR_OPERATION_NOT_INITIALIZED when C_DigestInit has not been
 *          successfully called.
 *          CKR_OK on success.
 */
CK_RV C_DigestUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart,
                        CK_ULONG ulPartLen)
{
    int ret;
    WP11_Session* session;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_DigestUpdate");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulPartLen=%lu", (unsigned long)hSession, (unsigned long)ulPartLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_DigestUpdate", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0)
        return CKR_SESSION_HANDLE_INVALID;
    if (pPart == NULL)
        return CKR_ARGUMENTS_BAD;
    if (!WP11_Session_IsOpInitialized(session, WP11_INIT_DIGEST))
        return CKR_OPERATION_NOT_INITIALIZED;
    if (!CK_ULONG_IS_WORD32(ulPartLen)) {
        WP11_Session_AbortOp(session);
        return CKR_DATA_LEN_RANGE;
    }

    ret = WP11_Digest_Update(pPart, (word32)ulPartLen, session);

    if (ret < 0) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }
    WP11_Session_SetOpUpdated(session);
    return CKR_OK;
}

/**
 * Continues digesting multi-part data by digesting the value in the key.
 *
 * @param  hSession  [in]  Handle of session.
 * @param  hKey      [in]  Handle of a key object.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_KEY_HANDLE_INVALID when key object handle is not valid.
 *          CKR_OPERATION_NOT_INITIALIZED when C_DigestInit has not been
 *          successfully called.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_DigestKey(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hKey)
{
    int ret;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_DigestKey");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, hKey=%lu", (unsigned long)hSession, (unsigned long)hKey);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_DigestKey", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0)
        return CKR_SESSION_HANDLE_INVALID;
    if (!WP11_Session_IsOpInitialized(session, WP11_INIT_DIGEST))
        return CKR_OPERATION_NOT_INITIALIZED;

    ret = WP11_Object_Find(session, hKey, &obj);
    if (ret != 0) {
        WP11_Session_AbortOp(session);
        return CKR_KEY_HANDLE_INVALID;
    }

    ret = WP11_Digest_Key(obj, session);

    if (ret == BAD_STATE_E) {
        WP11_Session_AbortOp(session);
        return UndecodedKeyRv(WP11_Session_GetSlot(session));
    }
    if (ret < 0) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }
    if (ret > 0) {
        /* Positive return is a CK_RV (e.g. CKR_FUNCTION_NOT_SUPPORTED on
         * WOLFPKCS11_NO_STORE builds). Pass it through but still terminate
         * the digest operation so the session is not left active. */
        WP11_Session_AbortOp(session);
        return (CK_RV)ret;
    }
    WP11_Session_SetOpUpdated(session);
    return CKR_OK;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_DigestKey(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hKey)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_DigestKey(hSession, hKey);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Finished digesting multi-part data.
 *
 * @param  hSession      [in]      Handle of session.
 * @param  pDigest       [out]     Buffer to hold digest output.
 *                                 NULL indicates length required.
 * @param  pulDigestLen  [in,out]  On in, length of the buffer.
 *                                 On out, length of the digest data in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pulDigestLen is NULL.
 *          CKR_OPERATION_NOT_INITIALIZED when C_DigestInit has not been
 *          successfully called.
 *          CKR_OK on success.
 */
CK_RV C_DigestFinal(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pDigest,
                       CK_ULONG_PTR pulDigestLen)
{
    int ret;
    word32 hashLen;
    WP11_Session* session;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_DigestFinal");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu", (unsigned long)hSession);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_DigestFinal", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0)
        return CKR_SESSION_HANDLE_INVALID;
    if (pulDigestLen == NULL)
        return CKR_ARGUMENTS_BAD;
    if (!WP11_Session_IsOpInitialized(session, WP11_INIT_DIGEST))
        return CKR_OPERATION_NOT_INITIALIZED;
    hashLen = CK_ULONG_CAP_WORD32(*pulDigestLen);
    ret = WP11_Digest_Final(pDigest, &hashLen, session);
    *pulDigestLen = hashLen;

    if (ret != BUFFER_E && (pDigest != NULL || ret != 0))
        WP11_Session_SetOpInitialized(session, 0);
    if (ret == BUFFER_E)
        return CKR_BUFFER_TOO_SMALL;
    if (ret != 0)
        return CKR_FUNCTION_FAILED;
    return CKR_OK;
}

#ifdef WOLFSSL_HAVE_PRF
static int CKM_TLS_MAC_init(CK_KEY_TYPE type, CK_MECHANISM_PTR pMechanism,
        CK_OBJECT_HANDLE hKey, WP11_Session* session)
{
    CK_TLS_MAC_PARAMS* params;
    byte server = 0;
    int ret;

    if (type != CKK_GENERIC_SECRET)
        return CKR_KEY_TYPE_INCONSISTENT;
    if (pMechanism->pParameter == NULL ||
                        pMechanism->ulParameterLen != sizeof(*params)) {
        return CKR_MECHANISM_PARAM_INVALID;
    }
    params = (CK_TLS_MAC_PARAMS*)pMechanism->pParameter;
    if (!CK_ULONG_FITS_WORD32(params->ulMacLength))
        return CKR_MECHANISM_PARAM_INVALID;
    if (params->prfHashMechanism == CKM_TLS_PRF) {
        if (params->ulMacLength != 12)
            return CKR_MECHANISM_PARAM_INVALID;
    }
    else {
        if (params->ulMacLength < 12)
            return CKR_MECHANISM_PARAM_INVALID;
    }
    if (params->ulServerOrClient == 1)
        server = 1;
    else if (params->ulServerOrClient != 2)
        return CKR_MECHANISM_PARAM_INVALID;
    ret = WP11_TLS_MAC_init(params->prfHashMechanism,
            params->ulMacLength, server, hKey, session);
    if (ret != 0)
        return CKR_FUNCTION_FAILED;
    return CKR_OK;
}
#endif

static int GetInitValue(CK_MECHANISM_TYPE mechanism) {
    switch (mechanism) {
#ifndef NO_RSA
#ifndef NO_SHA
    case CKM_SHA1_RSA_PKCS:
        return WP11_INIT_SHA1;
#endif
#ifdef WOLFSSL_SHA224
    case CKM_SHA224_RSA_PKCS:
        return WP11_INIT_SHA224;
#endif
#ifndef NO_SHA256
    case CKM_SHA256_RSA_PKCS:
        return WP11_INIT_SHA256;
#endif
#ifdef WOLFSSL_SHA384
    case CKM_SHA384_RSA_PKCS:
        return WP11_INIT_SHA384;
#endif
#ifdef WOLFSSL_SHA512
    case CKM_SHA512_RSA_PKCS:
        return WP11_INIT_SHA512;
#endif
#ifdef WC_RSA_PSS
#ifndef NO_SHA
    case CKM_SHA1_RSA_PKCS_PSS:
        return WP11_INIT_SHA1;
#endif
#ifdef WOLFSSL_SHA224
    case CKM_SHA224_RSA_PKCS_PSS:
        return WP11_INIT_SHA224;
#endif
#ifndef NO_SHA256
    case CKM_SHA256_RSA_PKCS_PSS:
        return WP11_INIT_SHA256;
#endif
#ifdef WOLFSSL_SHA384
    case CKM_SHA384_RSA_PKCS_PSS:
        return WP11_INIT_SHA384;
#endif
#ifdef WOLFSSL_SHA512
    case CKM_SHA512_RSA_PKCS_PSS:
        return WP11_INIT_SHA512;
#endif
#endif
#endif

#ifndef NO_HMAC
#ifndef NO_MD5
    case CKM_MD5_HMAC:
        return WP11_INIT_MD5;
#endif
#ifndef NO_SHA
    case CKM_SHA1_HMAC:
        return WP11_INIT_SHA1;
#endif
#ifdef WOLFSSL_SHA224
    case CKM_SHA224_HMAC:
        return WP11_INIT_SHA224;
#endif
#ifndef NO_SHA256
    case CKM_SHA256_HMAC:
        return WP11_INIT_SHA256;
#endif
#ifdef WOLFSSL_SHA384
    case CKM_SHA384_HMAC:
        return WP11_INIT_SHA384;
#endif
#ifdef WOLFSSL_SHA512
    case CKM_SHA512_HMAC:
        return WP11_INIT_SHA512;
#endif
#ifdef WOLFSSL_SHA3
#ifndef WOLFSSL_NOSHA3_224
    case CKM_SHA3_224_HMAC:
        return WP11_INIT_SHA3_224;
#endif
#ifndef WOLFSSL_NOSHA3_256
    case CKM_SHA3_256_HMAC:
        return WP11_INIT_SHA3_256;
#endif
#ifndef WOLFSSL_NOSHA3_384
    case CKM_SHA3_384_HMAC:
        return WP11_INIT_SHA3_384;
#endif
#ifndef WOLFSSL_NOSHA3_512
    case CKM_SHA3_512_HMAC:
        return WP11_INIT_SHA3_512;
#endif
#endif
#endif
    default:
        return 0;
    }
}

#if !defined(NO_RSA) && defined(WC_RSA_PSS)
/* A hashed RSA-PSS mechanism requires its own digest as the PSS hash. The MGF1
 * hash may differ (RFC 8017) and is validated when the parameters are set. */
static CK_RV CheckPssMechParams(CK_MECHANISM_TYPE mechanism,
                                const CK_RSA_PKCS_PSS_PARAMS* params)
{
    CK_MECHANISM_TYPE hashAlg;

    switch (mechanism) {
        case CKM_SHA1_RSA_PKCS_PSS:
            hashAlg = CKM_SHA1;
            break;
        case CKM_SHA224_RSA_PKCS_PSS:
            hashAlg = CKM_SHA224;
            break;
        case CKM_SHA256_RSA_PKCS_PSS:
            hashAlg = CKM_SHA256;
            break;
        case CKM_SHA384_RSA_PKCS_PSS:
            hashAlg = CKM_SHA384;
            break;
        case CKM_SHA512_RSA_PKCS_PSS:
            hashAlg = CKM_SHA512;
            break;
        default:
            return CKR_OK;
    }
    if (params->hashAlg != hashAlg)
        return CKR_MECHANISM_PARAM_INVALID;
    return CKR_OK;
}
#endif

#ifndef NO_RSA
/* Replace a digest with its DigestInfo encoding for PKCS #1 v1.5. */
static int EncodeDigestInfo(enum wc_HashType hashType, byte* digest,
                            int* digestSz)
{
    int ret = -1;
    int oid = wc_HashGetOID(hashType);

    if (oid >= 0)
        ret = wc_EncodeSignature(digest, digest, (word32)*digestSz, oid);
    if (ret <= 0)
        return -1;
    *digestSz = ret;
    return 0;
}
#endif

#if !defined(NO_RSA) || defined(HAVE_ECC)
/**
 * Check whether the active operation is hash-and-sign.
 *
 * @param  session  [in]  Session object.
 * @param  verify   [in]  1 for a verify operation, 0 for a sign operation.
 * @return  1 when the operation is hash-and-sign.
 *          0 otherwise.
 */
static int IsHashSignOp(WP11_Session* session, int verify)
{
    int found = 0;

#ifndef NO_RSA
    found |= WP11_Session_IsOpInitialized(session, verify ?
                    WP11_INIT_RSA_PKCS_VERIFY : WP11_INIT_RSA_PKCS_SIGN);
#ifdef WC_RSA_PSS
    found |= WP11_Session_IsOpInitialized(session, verify ?
                    WP11_INIT_RSA_PKCS_PSS_VERIFY : WP11_INIT_RSA_PKCS_PSS_SIGN);
#endif
#endif
#ifdef HAVE_ECC
    found |= WP11_Session_IsOpInitialized(session, verify ?
                    WP11_INIT_ECDSA_VERIFY : WP11_INIT_ECDSA_SIGN);
#endif
    return found && WP11_Session_ToHashType(session) != WC_HASH_TYPE_NONE;
}

/**
 * Get the signature length of the active hash-and-sign operation.
 *
 * @param  session  [in]  Session object.
 * @param  obj      [in]  Key object of the operation.
 * @param  verify   [in]  1 for a verify operation, 0 for a sign operation.
 * @return  Signature length in bytes.
 */
static word32 HashSignLen(WP11_Session* session, WP11_Object* obj, int verify)
{
    int ecdsa = WP11_Session_IsOpInitialized(session, verify ?
                    WP11_INIT_ECDSA_VERIFY : WP11_INIT_ECDSA_SIGN);
    word32 sigLen = 0;

#ifndef NO_RSA
    if (!ecdsa)
        sigLen = WP11_Rsa_KeyLen(obj);
#endif
#ifdef HAVE_ECC
    if (ecdsa)
        sigLen = WP11_Ec_SigLen(obj);
#endif
    return sigLen;
}

/**
 * Finish a multi-part hash-and-sign operation.
 *
 * @param  session          [in]      Session object.
 * @param  obj              [in]      Private key object.
 * @param  pSignature       [in]      Buffer to hold signature.
 *                                    NULL indicates length required.
 * @param  pulSignatureLen  [in,out]  On in, length of buffer in bytes.
 *                                    On out, length of signature in bytes.
 * @return  CKR_BUFFER_TOO_SMALL when the output length is too small for
 *          signature data.
 *          CKR_FUNCTION_FAILED when signing fails.
 *          CKR_OK on success.
 */
static CK_RV HashSignFinal(WP11_Session* session, WP11_Object* obj,
                           CK_BYTE_PTR pSignature,
                           CK_ULONG_PTR pulSignatureLen)
{
    int ret;
    byte digest[MAX_DER_DIGEST_SZ];
    int digestSz = 0;
    word32 sigLen = HashSignLen(session, obj, 0);

    if (sigLen == 0) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }
    if (pSignature == NULL) {
        *pulSignatureLen = sigLen;
        return CKR_OK;
    }
    if ((CK_ULONG)sigLen > *pulSignatureLen) {
        *pulSignatureLen = sigLen;
        return CKR_BUFFER_TOO_SMALL;
    }

    ret = WP11_Session_SignHashFinal(session, digest, &digestSz);
#ifndef NO_RSA
    if (ret == 0 &&
            WP11_Session_IsOpInitialized(session, WP11_INIT_RSA_PKCS_SIGN)) {
        ret = EncodeDigestInfo(WP11_Session_ToHashType(session), digest,
                               &digestSz);
        if (ret == 0) {
            ret = WP11_RsaPkcs15_Sign(digest, (word32)digestSz, pSignature,
                                &sigLen, obj, WP11_Session_GetSlot(session));
        }
    }
#ifdef WC_RSA_PSS
    if (ret == 0 &&
            WP11_Session_IsOpInitialized(session, WP11_INIT_RSA_PKCS_PSS_SIGN)) {
        ret = WP11_RsaPKCSPSS_Sign(digest, (word32)digestSz, pSignature,
                                   &sigLen, obj, session);
    }
#endif
#endif
#ifdef HAVE_ECC
    if (ret == 0 &&
            WP11_Session_IsOpInitialized(session, WP11_INIT_ECDSA_SIGN)) {
        ret = WP11_Ec_Sign(digest, (word32)digestSz, pSignature, &sigLen, obj,
                           WP11_Session_GetSlot(session));
    }
#endif
    WP11_Session_SetOpInitialized(session, 0);
    if (ret != 0)
        return CKR_FUNCTION_FAILED;
    *pulSignatureLen = sigLen;

    return CKR_OK;
}

/**
 * Finish a multi-part hash-and-verify operation.
 *
 * @param  session         [in]  Session object.
 * @param  obj             [in]  Public key object.
 * @param  pSignature      [in]  Signature data.
 * @param  ulSignatureLen  [in]  Length of signature in bytes.
 * @return  CKR_SIGNATURE_LEN_RANGE when the signature has the wrong length.
 *          CKR_FUNCTION_FAILED when verification fails.
 *          CKR_SIGNATURE_INVALID when the signature does not verify the data.
 *          CKR_OK on success.
 */
static CK_RV HashVerifyFinal(WP11_Session* session, WP11_Object* obj,
                             CK_BYTE_PTR pSignature, CK_ULONG ulSignatureLen)
{
    int ret;
    int stat = 0;
    byte digest[MAX_DER_DIGEST_SZ];
    int digestSz = 0;

    if (ulSignatureLen != (CK_ULONG)HashSignLen(session, obj, 1)) {
        WP11_Session_AbortOp(session);
        return CKR_SIGNATURE_LEN_RANGE;
    }

    ret = WP11_Session_SignHashFinal(session, digest, &digestSz);
#ifndef NO_RSA
    if (ret == 0 &&
            WP11_Session_IsOpInitialized(session, WP11_INIT_RSA_PKCS_VERIFY)) {
        ret = EncodeDigestInfo(WP11_Session_ToHashType(session), digest,
                               &digestSz);
        if (ret == 0) {
            ret = WP11_RsaPkcs15_Verify(pSignature, (int)ulSignatureLen,
                                        digest, (word32)digestSz, &stat, obj);
        }
    }
#ifdef WC_RSA_PSS
    if (ret == 0 && WP11_Session_IsOpInitialized(session,
                                               WP11_INIT_RSA_PKCS_PSS_VERIFY)) {
        ret = WP11_RsaPKCSPSS_Verify(pSignature, (int)ulSignatureLen, digest,
                                     (word32)digestSz, &stat, obj, session);
    }
#endif
#endif
#ifdef HAVE_ECC
    if (ret == 0 &&
            WP11_Session_IsOpInitialized(session, WP11_INIT_ECDSA_VERIFY)) {
        ret = WP11_Ec_Verify(pSignature, (int)ulSignatureLen, digest,
                             (word32)digestSz, &stat, obj);
    }
#endif
    WP11_Session_SetOpInitialized(session, 0);
    if (ret < 0)
        return CKR_FUNCTION_FAILED;
    if (ret != 0 || !stat)
        return CKR_SIGNATURE_INVALID;

    return CKR_OK;
}
#endif

/**
 * Initialize signing operation.
 *
 * @param  hSession    [in]  Handle of session.
 * @param  pMechanism  [in]  Type of operation to perform with parameters.
 * @param  hKey        [in]  Handle to key object.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pMechanism is NULL; PKCS#11 v3.0 builds
 *          instead cancel the active operation and return CKR_OK.
 *          CKR_KEY_HANDLE_INVALID when key object handle is not valid.
 *          CKR_KEY_TYPE_INCONSISTENT when the key type is not valid for the
 *          mechanism (operation).
 *          CKR_MECHANISM_PARAM_INVALID when mechanism's parameters are not
 *          valid for the operation.
 *          CKR_MECHANISM_INVALID when the mechanism is not supported with this
 *          type of operation.
 *          CKR_FUNCTION_FAILED when initializing fails.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_SignInit(CK_SESSION_HANDLE hSession,
                             CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey)
{
    int ret;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    CK_KEY_TYPE type;
    int init = 0;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_SignInit");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, hKey=%lu", (unsigned long)hSession, (unsigned long)hKey);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_SignInit", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0)
        return CKR_SESSION_HANDLE_INVALID;
    if (pMechanism == NULL) {
#ifdef WOLFPKCS11_PKCS11_V3_0
        return CancelOperation(session, WP11_OP_SIGN, 0);
#else
        return CKR_ARGUMENTS_BAD;
#endif
    }

    ret = WP11_Object_Find(session, hKey, &obj);
#ifdef WOLFSSL_MAXQ10XX_CRYPTO
    if ((ret != 0) && (hKey == 0) && (pMechanism->mechanism == CKM_ECDSA)) {
        if (pMechanism->pParameter != NULL || pMechanism->ulParameterLen != 0) {
            return CKR_MECHANISM_PARAM_INVALID;
        }
        /* The pre-provisioned key is private, so require a user login. */
        if (!WP11_Slot_IsUserLoggedIn(WP11_Session_GetSlot(session))) {
            rv = CKR_USER_NOT_LOGGED_IN;
            WOLFPKCS11_LEAVE("C_SignInit", rv);
            return rv;
        }

        if (WP11_Session_IsOpCategoryActive(session, WP11_OP_SIGN)) {
            rv = CKR_OPERATION_ACTIVE;
            WOLFPKCS11_LEAVE("C_SignInit", rv);
            return rv;
        }
        /* The private key is pre-provisioned so no object to set. */
        init = WP11_INIT_ECDSA_SIGN;
        WP11_Session_SetMechanism(session, pMechanism->mechanism);
        WP11_Session_SetOpInitialized(session, init);

        return CKR_OK;
    }
    else
#endif
    if (ret != 0) {
        return CKR_KEY_HANDLE_INVALID;
    }

    ret = CheckOpSupported(obj, CKA_SIGN);
    if (ret != CKR_OK)
        return ret;
    if (pMechanism->mechanism != CKM_TLS_MAC && TLS12_ONLY(obj))
        return CKR_KEY_FUNCTION_NOT_PERMITTED;

    if (WP11_Session_IsOpCategoryActive(session, WP11_OP_SIGN)) {
        rv = CKR_OPERATION_ACTIVE;
        WOLFPKCS11_LEAVE("C_SignInit", rv);
        return rv;
    }

    type = WP11_Object_GetType(obj);
    init = GetInitValue(pMechanism->mechanism);
    switch (pMechanism->mechanism) {
#ifndef NO_RSA
    #ifdef WC_RSA_DIRECT
        case CKM_RSA_X_509:
            if (type != CKK_RSA)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            init = WP11_INIT_RSA_X_509_SIGN;
            break;
    #endif
    #ifndef NO_SHA
        case CKM_SHA1_RSA_PKCS:
    #endif
    #ifdef WOLFSSL_SHA224
        case CKM_SHA224_RSA_PKCS:
    #endif
    #ifndef NO_SHA256
        case CKM_SHA256_RSA_PKCS:
    #endif
    #ifdef WOLFSSL_SHA384
        case CKM_SHA384_RSA_PKCS:
    #endif
    #ifdef WOLFSSL_SHA512
        case CKM_SHA512_RSA_PKCS:
    #endif
        case CKM_RSA_PKCS:
            if (type != CKK_RSA)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            init |= WP11_INIT_RSA_PKCS_SIGN;
            break;
    #ifdef WC_RSA_PSS
        #ifndef NO_SHA
        case CKM_SHA1_RSA_PKCS_PSS:
        #endif
        #ifdef WOLFSSL_SHA224
        case CKM_SHA224_RSA_PKCS_PSS:
        #endif
        #ifndef NO_SHA256
        case CKM_SHA256_RSA_PKCS_PSS:
        #endif
        #ifdef WOLFSSL_SHA384
        case CKM_SHA384_RSA_PKCS_PSS:
        #endif
        #ifdef WOLFSSL_SHA512
        case CKM_SHA512_RSA_PKCS_PSS:
        #endif
        case CKM_RSA_PKCS_PSS: {
            CK_RSA_PKCS_PSS_PARAMS* params;

            if (type != CKK_RSA)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != sizeof(CK_RSA_PKCS_PSS_PARAMS))
                return CKR_MECHANISM_PARAM_INVALID;

            params = (CK_RSA_PKCS_PSS_PARAMS*)pMechanism->pParameter;
            rv = CheckPssMechParams(pMechanism->mechanism, params);
            if (rv != CKR_OK)
                return rv;
            ret = WP11_Session_SetPssParams(session, params->hashAlg,
                                                params->mgf, params->sLen);
            if (ret != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init |= WP11_INIT_RSA_PKCS_PSS_SIGN;
            break;
        }
    #endif
#endif
#ifdef HAVE_ECC
#ifndef NO_SHA
        case CKM_ECDSA_SHA1:
#endif
#ifdef WOLFSSL_SHA224
        case CKM_ECDSA_SHA224:
#endif
#ifndef NO_SHA256
        case CKM_ECDSA_SHA256:
#endif
#ifdef WOLFSSL_SHA384
        case CKM_ECDSA_SHA384:
#endif
#ifdef WOLFSSL_SHA512
        case CKM_ECDSA_SHA512:
#endif
        case CKM_ECDSA:
            if (type != CKK_EC)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            init = (int)(WP11_INIT_ECDSA_SIGN |
               ((pMechanism->mechanism - CKM_ECDSA) << WP11_INIT_DIGEST_SHIFT));
            break;
#endif
#ifdef WOLFPKCS11_MLDSA
        case CKM_ML_DSA:
            if (type != CKK_ML_DSA)
                return CKR_KEY_TYPE_INCONSISTENT;
            if ((pMechanism->pParameter != NULL) &&
                (pMechanism->ulParameterLen !=
                                            sizeof(CK_SIGN_ADDITIONAL_CONTEXT)))
                return CKR_MECHANISM_PARAM_INVALID;
            if ((pMechanism->pParameter == NULL) &&
                                              (pMechanism->ulParameterLen != 0))
                return CKR_MECHANISM_PARAM_INVALID;

            ret = WP11_Session_SetMldsaParams(session,
                                              pMechanism->pParameter,
                                              pMechanism->ulParameterLen);
            if (ret != 0)
                return CKR_MECHANISM_PARAM_INVALID;

            init |= WP11_INIT_MLDSA_SIGN;
            break;
        case CKM_HASH_ML_DSA:
            if (type != CKK_ML_DSA)
                return CKR_KEY_TYPE_INCONSISTENT;
            if ((pMechanism->pParameter == NULL) ||
                (pMechanism->ulParameterLen !=
                                       sizeof(CK_HASH_SIGN_ADDITIONAL_CONTEXT)))
                return CKR_MECHANISM_PARAM_INVALID;

            ret = WP11_Session_SetMldsaParams(session,
                                              pMechanism->pParameter,
                                              pMechanism->ulParameterLen);
            if (ret != 0)
                return CKR_MECHANISM_PARAM_INVALID;

            init |= WP11_INIT_MLDSA_SIGN;
            break;
#endif
#ifdef WOLFPKCS11_LMS_PRIVATE
        case CKM_HSS:
            if (type != CKK_HSS ||
                    WP11_Object_GetClass(obj) != CKO_PRIVATE_KEY) {
                return CKR_KEY_TYPE_INCONSISTENT;
            }
            if (pMechanism->pParameter != NULL ||
                    pMechanism->ulParameterLen != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init |= WP11_INIT_HSS_SIGN;
            break;
#endif
#ifdef WOLFPKCS11_XMSS_PRIVATE
        case CKM_XMSS:
        case CKM_XMSSMT:
            if (type != ((pMechanism->mechanism == CKM_XMSS) ? CKK_XMSS :
                    CKK_XMSSMT) ||
                    WP11_Object_GetClass(obj) != CKO_PRIVATE_KEY) {
                return CKR_KEY_TYPE_INCONSISTENT;
            }
            if (pMechanism->pParameter != NULL ||
                    pMechanism->ulParameterLen != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init |= WP11_INIT_XMSS_SIGN;
            break;
#endif
#ifndef NO_HMAC
    #ifndef NO_MD5
        case CKM_MD5_HMAC:
    #endif
    #ifndef NO_SHA
        case CKM_SHA1_HMAC:
    #endif
    #ifdef WOLFSSL_SHA224
        case CKM_SHA224_HMAC:
    #endif
    #ifndef NO_SHA256
        case CKM_SHA256_HMAC:
    #endif
    #ifdef WOLFSSL_SHA384
        case CKM_SHA384_HMAC:
    #endif
    #ifdef WOLFSSL_SHA512
        case CKM_SHA512_HMAC:
    #endif
    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        case CKM_SHA3_224_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        case CKM_SHA3_256_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        case CKM_SHA3_384_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        case CKM_SHA3_512_HMAC:
    #endif
    #endif
        {
            CK_ULONG digestSize = 0;
            if (type != CKK_GENERIC_SECRET &&
                    type != CKK_AES &&
                    type != CKK_HKDF)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                /* input can be the expected output length */
                if (pMechanism->ulParameterLen != sizeof(CK_ULONG)) {
                    return CKR_MECHANISM_PARAM_INVALID;
                }
                if (pMechanism->pParameter == NULL) {
                    return CKR_MECHANISM_PARAM_INVALID;
                }
                digestSize = *((CK_ULONG*) pMechanism->pParameter);
            }
            ret = WP11_Hmac_Init(pMechanism->mechanism, obj, session, digestSize);
            if (ret == BAD_FUNC_ARG)
                return CKR_MECHANISM_PARAM_INVALID;
            if (ret != 0)
                return CKR_FUNCTION_FAILED;
            init |= WP11_INIT_HMAC_SIGN;
            break;
        }
#endif
#ifndef NO_AES
#ifdef HAVE_AESCMAC
        case CKM_AES_CMAC_GENERAL:
            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL ||
                  pMechanism->ulParameterLen != sizeof(CK_MAC_GENERAL_PARAMS)) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            if (!CK_ULONG_FITS_WORD32(
                        *(CK_MAC_GENERAL_PARAMS*)pMechanism->pParameter)) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            ret = WP11_Aes_Cmac_Init(obj, session,
                     (word32)*((CK_MAC_GENERAL_PARAMS*)pMechanism->pParameter));
            if (ret == BAD_FUNC_ARG)
                return CKR_MECHANISM_PARAM_INVALID;
            if (ret != 0)
                return CKR_FUNCTION_FAILED;
            init = WP11_INIT_AES_CMAC_SIGN;
            break;
        case CKM_AES_CMAC:
            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            ret = WP11_Aes_Cmac_Init(obj, session, AES_BLOCK_SIZE);
            if (ret != 0)
                return CKR_FUNCTION_FAILED;
            init = WP11_INIT_AES_CMAC_SIGN;
            break;
#endif
#endif
#ifdef WOLFSSL_HAVE_PRF
        case CKM_TLS_MAC:
            ret = CKM_TLS_MAC_init(type, pMechanism, hKey, session);
            if (ret != CKR_OK)
                return ret;
            init = WP11_INIT_TLS_MAC_SIGN;
            break;
#ifdef WOLFPKCS11_NSS
        case CKM_NSS_TLS_PRF_GENERAL_SHA256:
            ret = WP11_TLS_MAC_init(CKM_SHA256_HMAC, 0, 0, hKey, session);
            if (ret != 0)
                return CKR_FUNCTION_FAILED;
            init = WP11_INIT_TLS_MAC_SIGN;
            break;
#endif
#endif
        default:
            (void)type;
            return CKR_MECHANISM_INVALID;
    }

    WP11_Session_SetMechanism(session, pMechanism->mechanism);
    WP11_Session_SetOpInitialized(session, init);
    if (WP11_Session_SetObject(session, obj) != 0) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }
    /* Tying the key to TLS since the check above ends the operations already
     * set on it, so check again now that this one is. */
    if (pMechanism->mechanism != CKM_TLS_MAC && TLS12_ONLY(obj)) {
        WP11_Session_AbortOp(session);
        return CKR_KEY_FUNCTION_NOT_PERMITTED;
    }

    return CKR_OK;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_SignInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                    CK_OBJECT_HANDLE hKey)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_SignInit(hSession, pMechanism, hKey);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
static word32 StatefulSigLen(CK_MECHANISM_TYPE mechanism, WP11_Object* obj)
{
#ifdef WOLFPKCS11_LMS_PRIVATE
    if (mechanism == CKM_HSS)
        return WP11_Hss_SigLen(obj);
#endif
#ifdef WOLFPKCS11_XMSS_PRIVATE
    if (mechanism == CKM_XMSS || mechanism == CKM_XMSSMT)
        return WP11_Xmss_SigLen(obj);
#endif
    (void)mechanism;
    (void)obj;
    return 0;
}

static int StatefulSign(CK_MECHANISM_TYPE mechanism, unsigned char* data,
                        word32 dataLen, unsigned char* sig, word32* sigLen,
                        WP11_Object* obj)
{
#ifdef WOLFPKCS11_LMS_PRIVATE
    if (mechanism == CKM_HSS)
        return WP11_Hss_Sign(data, dataLen, sig, sigLen, obj);
#endif
#ifdef WOLFPKCS11_XMSS_PRIVATE
    if (mechanism == CKM_XMSS || mechanism == CKM_XMSSMT)
        return WP11_Xmss_Sign(data, dataLen, sig, sigLen, obj);
#endif
    (void)mechanism;
    (void)data;
    (void)dataLen;
    (void)sig;
    (void)sigLen;
    (void)obj;
    return BAD_FUNC_ARG;
}
#endif

/**
 * Sign the single-part data.
 *
 * @param  hSession         [in]      Handle of session.
 * @param  pData            [in]      Data to sign.
 * @param  ulDataLen        [in]      Length of data in bytes.
 * @param  pSignature       [in]      Buffer to hold signature.
 *                                    NULL indicates length required.
 * @param  pulSignatureLen  [in,out]  On in, length of buffer in bytes.
 *                                    On out, length of signature in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pData or pulSignatureLen is NULL.
 *          CKR_OPERATION_NOT_INITIALIZED when C_SignInit has not been
 *          successfully called.
 *          CKR_DATA_LEN_RANGE when the data length is not valid for the
 *          mechanism.
 *          CKR_DATA_INVALID when raw RSA input is not below the modulus.
 *          CKR_BUFFER_TOO_SMALL when the output length is too small for
 *          signature data.
 *          CKR_FUNCTION_FAILED when signing fails.
 *          CKR_MECHANISM_INVALID when wrong initialization function was used.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_Sign(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData,
                         CK_ULONG ulDataLen, CK_BYTE_PTR pSignature,
                         CK_ULONG_PTR pulSignatureLen)
{
    int ret = 0;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    word32 sigLen;
    CK_MECHANISM_TYPE mechanism;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_Sign");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulDataLen=%lu", (unsigned long)hSession, (unsigned long)ulDataLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_Sign", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0)
        return CKR_SESSION_HANDLE_INVALID;
    if (pData == NULL || pulSignatureLen == NULL)
        return CKR_ARGUMENTS_BAD;

    WP11_Session_GetObject(session, &obj);
    if (obj == NULL || !WP11_Session_IsOpCategoryInit(session, WP11_OP_SIGN))
        return CKR_OPERATION_NOT_INITIALIZED;
    if (WP11_Session_IsOpUpdated(session)) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }
    if (!CK_ULONG_FITS_WORD32(ulDataLen)) {
        WP11_Session_AbortOp(session);
        return CKR_DATA_LEN_RANGE;
    }

    mechanism = WP11_Session_GetMechanism(session);
    switch (mechanism) {
#ifndef NO_RSA
    #ifdef WC_RSA_DIRECT
        case CKM_RSA_X_509:
            if (!WP11_Session_IsOpInitialized(session,
                                                    WP11_INIT_RSA_X_509_SIGN)) {
                return CKR_OPERATION_NOT_INITIALIZED;
            }

            sigLen = WP11_Rsa_KeyLen(obj);
            if (sigLen == 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            if (ulDataLen == 0 || ulDataLen > (CK_ULONG)sigLen) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }
            if (pSignature == NULL) {
                *pulSignatureLen = sigLen;
                return CKR_OK;
            }
            if ((CK_ULONG)sigLen > *pulSignatureLen) {
                *pulSignatureLen = sigLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_Rsa_Sign(pData, (int)ulDataLen, pSignature, &sigLen, obj,
                                                 WP11_Session_GetSlot(session));
            if (ret == RSA_OUT_OF_RANGE_E) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_INVALID;
            }
            *pulSignatureLen = sigLen;
            break;
    #endif
    #ifndef NO_SHA
        case CKM_SHA1_RSA_PKCS:
    #endif
    #ifdef WOLFSSL_SHA224
        case CKM_SHA224_RSA_PKCS:
    #endif
    #ifndef NO_SHA256
        case CKM_SHA256_RSA_PKCS:
    #endif
    #ifdef WOLFSSL_SHA384
        case CKM_SHA384_RSA_PKCS:
    #endif
    #ifdef WOLFSSL_SHA512
        case CKM_SHA512_RSA_PKCS:
    #endif
        case CKM_RSA_PKCS: {
            byte digest[MAX_DER_DIGEST_SZ];
            byte* data = pData;
            int dataSz = (int)ulDataLen;
            enum wc_HashType hash_type = WP11_Session_ToHashType(session);

            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_RSA_PKCS_SIGN))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!WP11_Session_IsHashOpInitialized(session, (int)mechanism))
                return CKR_OPERATION_NOT_INITIALIZED;

            sigLen = WP11_Rsa_KeyLen(obj);
            if (sigLen == 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            if (hash_type == WC_HASH_TYPE_NONE &&
                    (ulDataLen == 0 || sigLen < (word32)RSA_MIN_PAD_SZ ||
                     ulDataLen > (CK_ULONG)(sigLen - RSA_MIN_PAD_SZ))) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }
            if (pSignature == NULL) {
                *pulSignatureLen = sigLen;
                return CKR_OK;
            }
            if ((CK_ULONG)sigLen > *pulSignatureLen) {
                *pulSignatureLen = sigLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            if (hash_type != WC_HASH_TYPE_NONE) {
                if (wc_Hash(hash_type, pData, (word32)ulDataLen,
                            digest, sizeof(digest)) != 0 ||
                        (dataSz = wc_HashGetDigestSize(hash_type)) < 0 ||
                        EncodeDigestInfo(hash_type, digest, &dataSz) != 0) {
                    ret = -1;
                    break;
                }
                data = digest;
            }

            ret = WP11_RsaPkcs15_Sign(data, (word32)dataSz, pSignature,
                                                &sigLen, obj,
                                                WP11_Session_GetSlot(session));

            *pulSignatureLen = sigLen;
            break;
        }
    #ifdef WC_RSA_PSS
        #ifndef NO_SHA
        case CKM_SHA1_RSA_PKCS_PSS:
        #endif
        #ifdef WOLFSSL_SHA224
        case CKM_SHA224_RSA_PKCS_PSS:
        #endif
        #ifndef NO_SHA256
        case CKM_SHA256_RSA_PKCS_PSS:
        #endif
        #ifdef WOLFSSL_SHA384
        case CKM_SHA384_RSA_PKCS_PSS:
        #endif
        #ifdef WOLFSSL_SHA512
        case CKM_SHA512_RSA_PKCS_PSS:
        #endif
        case CKM_RSA_PKCS_PSS: {
            byte digest[WC_MAX_DIGEST_SIZE];
            byte* data = pData;
            int dataSz = (int)ulDataLen;
            enum wc_HashType hash_type = WP11_Session_ToHashType(session);

            if (!WP11_Session_IsOpInitialized(session,
                                                 WP11_INIT_RSA_PKCS_PSS_SIGN)) {
                return CKR_OPERATION_NOT_INITIALIZED;
            }
            if (!WP11_Session_IsHashOpInitialized(session, (int)mechanism))
                return CKR_OPERATION_NOT_INITIALIZED;

            sigLen = WP11_Rsa_KeyLen(obj);
            if (sigLen == 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            if (hash_type == WC_HASH_TYPE_NONE &&
                    ulDataLen !=
                    (CK_ULONG)WP11_Session_GetPssHashLen(session)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }
            if (pSignature == NULL) {
                *pulSignatureLen = sigLen;
                return CKR_OK;
            }
            if ((CK_ULONG)sigLen > *pulSignatureLen) {
                *pulSignatureLen = sigLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            if (hash_type != WC_HASH_TYPE_NONE) {
                if (wc_Hash(hash_type, pData, (word32)ulDataLen,
                        digest, sizeof(digest)) != 0 ||
                        (dataSz = wc_HashGetDigestSize(hash_type)) < 0) {
                    ret = -1;
                    break;
                }
                data = digest;
            }

            ret = WP11_RsaPKCSPSS_Sign(data, (word32)dataSz, pSignature,
                                                         &sigLen, obj, session);
            *pulSignatureLen = sigLen;
            break;
        }
    #endif
#endif
#ifdef HAVE_ECC
#ifndef NO_SHA
        case CKM_ECDSA_SHA1:
#endif
#ifdef WOLFSSL_SHA224
        case CKM_ECDSA_SHA224:
#endif
#ifndef NO_SHA256
        case CKM_ECDSA_SHA256:
#endif
#ifdef WOLFSSL_SHA384
        case CKM_ECDSA_SHA384:
#endif
#ifdef WOLFSSL_SHA512
        case CKM_ECDSA_SHA512:
#endif
        case CKM_ECDSA: {
            byte digest[WC_MAX_DIGEST_SIZE];
            byte* data = pData;
            int dataSz = (int)ulDataLen;
            enum wc_HashType hash_type = WP11_Session_ToHashType(session);

            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_ECDSA_SIGN))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!WP11_Session_IsHashOpInitialized(session, (int)mechanism))
                return CKR_OPERATION_NOT_INITIALIZED;

            sigLen = WP11_Ec_SigLen(obj);
            if (sigLen == 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            if (pSignature == NULL) {
                *pulSignatureLen = sigLen;
                return CKR_OK;
            }
            if ((CK_ULONG)sigLen > *pulSignatureLen) {
                *pulSignatureLen = sigLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            if (hash_type != WC_HASH_TYPE_NONE) {
                if (wc_Hash(hash_type, pData, (word32)ulDataLen, digest,
                        sizeof(digest)) != 0 ||
                        (dataSz = wc_HashGetDigestSize(hash_type)) < 0) {
                    ret = -1;
                    break;
                }
                data = digest;
            }

            ret = WP11_Ec_Sign(data, (word32)dataSz, pSignature, &sigLen, obj,
                                                 WP11_Session_GetSlot(session));
            *pulSignatureLen = sigLen;
            break;
        }
#endif
#ifdef WOLFPKCS11_MLDSA
        case CKM_ML_DSA:
        case CKM_HASH_ML_DSA:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_MLDSA_SIGN))
                return CKR_OPERATION_NOT_INITIALIZED;

            sigLen = WP11_Mldsa_SigLen(obj);
            if (sigLen == 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            if (pSignature == NULL) {
                *pulSignatureLen = sigLen;
                return CKR_OK;
            }
            if ((CK_ULONG)sigLen > *pulSignatureLen) {
                *pulSignatureLen = sigLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_Mldsa_Sign(pData, (int)ulDataLen, pSignature,
                                  &sigLen, obj, session);
            *pulSignatureLen = sigLen;
            break;
#endif
#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
    #ifdef WOLFPKCS11_LMS_PRIVATE
        case CKM_HSS:
    #endif
    #ifdef WOLFPKCS11_XMSS_PRIVATE
        case CKM_XMSS:
        case CKM_XMSSMT:
    #endif
            if (!WP11_Session_IsOpInitialized(session,
                    (mechanism == CKM_HSS) ? WP11_INIT_HSS_SIGN :
                    WP11_INIT_XMSS_SIGN)) {
                return CKR_OPERATION_NOT_INITIALIZED;
            }

            sigLen = StatefulSigLen(mechanism, obj);
            /* A key whose record or state did not load has no length. */
            if (sigLen == 0) {
                WP11_Session_AbortOp(session);
                rv = CheckKeyDecoded(obj);
                return (rv != CKR_OK) ? rv : CKR_DEVICE_ERROR;
            }
            if (pSignature == NULL) {
                /* Length query - operation remains active per PKCS#11. */
                *pulSignatureLen = sigLen;
                return CKR_OK;
            }
            if ((CK_ULONG)sigLen > *pulSignatureLen) {
                *pulSignatureLen = sigLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            if (ulDataLen > (CK_ULONG)INT_MAX) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }
            ret = StatefulSign(mechanism, pData, (word32)ulDataLen, pSignature,
                               &sigLen, obj);
            if (ret == KEY_EXHAUSTED_E) {
                WP11_Session_AbortOp(session);
                return CKR_KEY_EXHAUSTED;
            }
            if (ret == MEMORY_E) {
                WP11_Session_AbortOp(session);
                return CKR_DEVICE_MEMORY;
            }
            if (ret == NOT_AVAILABLE_E || ret == BAD_STATE_E) {
                /* Disabled until reloaded, unless a logout released the key. */
                WP11_Session_AbortOp(session);
                rv = CheckKeyDecoded(obj);
                return (rv != CKR_OK) ? rv : CKR_DEVICE_ERROR;
            }
            *pulSignatureLen = sigLen;
            break;
#endif
#ifndef NO_HMAC
    #ifndef NO_MD5
        case CKM_MD5_HMAC:
    #endif
    #ifndef NO_SHA
        case CKM_SHA1_HMAC:
    #endif
    #ifdef WOLFSSL_SHA224
        case CKM_SHA224_HMAC:
    #endif
    #ifndef NO_SHA256
        case CKM_SHA256_HMAC:
    #endif
    #ifdef WOLFSSL_SHA384
        case CKM_SHA384_HMAC:
    #endif
    #ifdef WOLFSSL_SHA512
        case CKM_SHA512_HMAC:
    #endif
    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        case CKM_SHA3_224_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        case CKM_SHA3_256_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        case CKM_SHA3_384_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        case CKM_SHA3_512_HMAC:
    #endif
    #endif
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_HMAC_SIGN))
                return CKR_OPERATION_NOT_INITIALIZED;

            if (!WP11_Session_IsHashOpInitialized(session, (int)mechanism))
                return CKR_OPERATION_NOT_INITIALIZED;

            sigLen = WP11_Hmac_SigLen(session);
            if (pSignature == NULL) {
                *pulSignatureLen = sigLen;
                return CKR_OK;
            }
            if ((CK_ULONG)sigLen > *pulSignatureLen) {
                *pulSignatureLen = sigLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_Hmac_Sign(pData, (int)ulDataLen, pSignature, &sigLen,
                                                                       session);
            *pulSignatureLen = sigLen;
            break;
#endif
#ifndef NO_AES
#ifdef HAVE_AESCMAC
        case CKM_AES_CMAC_GENERAL:
        case CKM_AES_CMAC:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CMAC_SIGN))
                return CKR_OPERATION_NOT_INITIALIZED;

            ret = WP11_Aes_Cmac_Check_Len(pSignature, pulSignatureLen, session);
            if (ret != CKR_OK || pSignature == NULL)
                return ret;

            sigLen = CK_ULONG_CAP_WORD32(*pulSignatureLen);
            ret = WP11_Aes_Cmac_Sign(pData, (word32)ulDataLen, pSignature,
                    &sigLen, session);
            *pulSignatureLen = sigLen;
            break;
#endif
#endif
#ifdef WOLFSSL_HAVE_PRF
        case CKM_TLS_MAC:
#ifdef WOLFPKCS11_NSS
        case CKM_NSS_TLS_PRF_GENERAL_SHA256:
#endif
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_TLS_MAC_SIGN))
                return CKR_OPERATION_NOT_INITIALIZED;

            if (pSignature == NULL) {
                *pulSignatureLen = (CK_ULONG)WP11_TLS_MAC_get_len(session);
                return CKR_OK;
            }
            if ((CK_ULONG)WP11_TLS_MAC_get_len(session) > *pulSignatureLen) {
                *pulSignatureLen = WP11_TLS_MAC_get_len(session);
                return CKR_BUFFER_TOO_SMALL;
            }

            sigLen = CK_ULONG_CAP_WORD32(*pulSignatureLen);
            ret = WP11_TLS_MAC_sign(pData, (word32)ulDataLen, pSignature,
                    &sigLen, session);
            *pulSignatureLen = sigLen;
            break;
#endif
        default:
            (void)sigLen;
            (void)ulDataLen;
            (void)pSignature;
            WP11_Session_AbortOp(session);
            return CKR_MECHANISM_INVALID;
    }
    if (ret < 0) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }
    WP11_Session_SetOpInitialized(session, 0);

    return CKR_OK;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_Sign(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData,
             CK_ULONG ulDataLen, CK_BYTE_PTR pSignature,
             CK_ULONG_PTR pulSignatureLen)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_Sign(hSession, pData, ulDataLen, pSignature, pulSignatureLen);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Continue signing the multi-part data.
 *
 * @param  hSession   [in]  Handle of session.
 * @param  pPart      [in]  Data to sign.
 * @param  ulPartLen  [in]  Length of data in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pData is NULL.
 *          CKR_OPERATION_NOT_INITIALIZED when C_SignInit has not been
 *          successfully called.
 *          CKR_FUNCTION_FAILED when signing fails.
 *          CKR_MECHANISM_INVALID when wrong initialization function was used.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_SignUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart,
                               CK_ULONG ulPartLen)
{
    int ret;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    CK_MECHANISM_TYPE mechanism;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_SignUpdate");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulPartLen=%lu", (unsigned long)hSession, (unsigned long)ulPartLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_SignUpdate", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0)
        return CKR_SESSION_HANDLE_INVALID;
    if (pPart == NULL)
        return CKR_ARGUMENTS_BAD;

    WP11_Session_GetObject(session, &obj);
    if (obj == NULL || !WP11_Session_IsOpCategoryInit(session, WP11_OP_SIGN))
        return CKR_OPERATION_NOT_INITIALIZED;
    if (!CK_ULONG_FITS_WORD32(ulPartLen)) {
        WP11_Session_AbortOp(session);
        return CKR_DATA_LEN_RANGE;
    }

    mechanism = WP11_Session_GetMechanism(session);
    switch (mechanism) {
#ifndef NO_HMAC
    #ifndef NO_MD5
        case CKM_MD5_HMAC:
    #endif
    #ifndef NO_SHA
        case CKM_SHA1_HMAC:
    #endif
    #ifdef WOLFSSL_SHA224
        case CKM_SHA224_HMAC:
    #endif
    #ifndef NO_SHA256
        case CKM_SHA256_HMAC:
    #endif
    #ifdef WOLFSSL_SHA384
        case CKM_SHA384_HMAC:
    #endif
    #ifdef WOLFSSL_SHA512
        case CKM_SHA512_HMAC:
    #endif
    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        case CKM_SHA3_224_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        case CKM_SHA3_256_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        case CKM_SHA3_384_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        case CKM_SHA3_512_HMAC:
    #endif
    #endif
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_HMAC_SIGN))
                return CKR_OPERATION_NOT_INITIALIZED;

            if (!WP11_Session_IsHashOpInitialized(session, (int)mechanism))
                return CKR_OPERATION_NOT_INITIALIZED;

            ret = WP11_Hmac_Update(pPart, (int)ulPartLen, session);
            break;
#endif
#ifndef NO_AES
#ifdef HAVE_AESCMAC
        case CKM_AES_CMAC_GENERAL:
        case CKM_AES_CMAC:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CMAC_SIGN))
                return CKR_OPERATION_NOT_INITIALIZED;

            ret = WP11_Aes_Cmac_Sign_Update(pPart, (word32)ulPartLen, session);
            break;
#endif
#endif
#ifdef WOLFSSL_HAVE_PRF
        case CKM_TLS_MAC:
#ifdef WOLFPKCS11_NSS
        case CKM_NSS_TLS_PRF_GENERAL_SHA256:
#endif
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_TLS_MAC_SIGN))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!CK_ULONG_FITS_WORD32(ulPartLen)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            ret = WP11_Session_UpdateData(session, pPart, (word32)ulPartLen);
            break;
#endif
#ifdef WOLFPKCS11_MLDSA
        case CKM_ML_DSA:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_MLDSA_SIGN))
                return CKR_OPERATION_NOT_INITIALIZED;

            ret = WP11_Session_UpdateData(session, pPart, (word32)ulPartLen);
            break;
#endif
        default:
#if !defined(NO_RSA) || defined(HAVE_ECC)
            if (IsHashSignOp(session, 0)) {
                ret = WP11_Session_SignHashUpdate(session, pPart,
                                                  (word32)ulPartLen);
                break;
            }
#endif
            (void)ulPartLen;
            WP11_Session_AbortOp(session);
            return CKR_MECHANISM_INVALID;
    }
    if (ret < 0) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }

    WP11_Session_SetOpUpdated(session);
    return CKR_OK;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_SignUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart,
                   CK_ULONG ulPartLen)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_SignUpdate(hSession, pPart, ulPartLen);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Finish signing the multi-part data.
 *
 * @param  hSession         [in]      Handle of session.
 * @param  pSignature       [in]      Buffer to hold signature.
 *                                    NULL indicates length required.
 * @param  pulSignatureLen  [in,out]  On in, length of buffer in bytes.
 *                                    On out, length of signature in
 *                                    bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pData or pulSignatureLen is NULL.
 *          CKR_OPERATION_NOT_INITIALIZED when C_SignInit has not been
 *          successfully called.
 *          CKR_BUFFER_TOO_SMALL when the output length is too small for
 *          signature data.
 *          CKR_FUNCTION_FAILED when signing fails.
 *          CKR_MECHANISM_INVALID when wrong initialization function was used.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_SignFinal(CK_SESSION_HANDLE hSession,
                              CK_BYTE_PTR pSignature,
                              CK_ULONG_PTR pulSignatureLen)
{
    int ret;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    CK_MECHANISM_TYPE mechanism;
    word32 sigLen;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_SignFinal");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu", (unsigned long)hSession);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_SignFinal", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0)
        return CKR_SESSION_HANDLE_INVALID;
    if (pulSignatureLen == NULL)
        return CKR_ARGUMENTS_BAD;

    WP11_Session_GetObject(session, &obj);
    if (obj == NULL || !WP11_Session_IsOpCategoryInit(session, WP11_OP_SIGN))
        return CKR_OPERATION_NOT_INITIALIZED;

    mechanism = WP11_Session_GetMechanism(session);
    switch (mechanism) {
#ifndef NO_HMAC
    #ifndef NO_MD5
        case CKM_MD5_HMAC:
    #endif
    #ifndef NO_SHA
        case CKM_SHA1_HMAC:
    #endif
    #ifdef WOLFSSL_SHA224
        case CKM_SHA224_HMAC:
    #endif
    #ifndef NO_SHA256
        case CKM_SHA256_HMAC:
    #endif
    #ifdef WOLFSSL_SHA384
        case CKM_SHA384_HMAC:
    #endif
    #ifdef WOLFSSL_SHA512
        case CKM_SHA512_HMAC:
    #endif
    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        case CKM_SHA3_224_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        case CKM_SHA3_256_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        case CKM_SHA3_384_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        case CKM_SHA3_512_HMAC:
    #endif
    #endif
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_HMAC_SIGN))
                return CKR_OPERATION_NOT_INITIALIZED;

            if (!WP11_Session_IsHashOpInitialized(session, (int)mechanism))
                return CKR_OPERATION_NOT_INITIALIZED;

            sigLen = WP11_Hmac_SigLen(session);
            if (pSignature == NULL) {
                *pulSignatureLen = sigLen;
                return CKR_OK;
            }
            if ((CK_ULONG)sigLen > *pulSignatureLen) {
                *pulSignatureLen = sigLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            ret = WP11_Hmac_SignFinal(pSignature, &sigLen, session);
            *pulSignatureLen = sigLen;
            break;
#endif
#ifndef NO_AES
#ifdef HAVE_AESCMAC
        case CKM_AES_CMAC_GENERAL:
        case CKM_AES_CMAC:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CMAC_SIGN))
                return CKR_OPERATION_NOT_INITIALIZED;

            ret = WP11_Aes_Cmac_Check_Len(pSignature, pulSignatureLen, session);
            if (ret != CKR_OK || pSignature == NULL)
                return ret;

            sigLen = CK_ULONG_CAP_WORD32(*pulSignatureLen);
            ret = WP11_Aes_Cmac_Sign_Final(pSignature, &sigLen, session);
            *pulSignatureLen = sigLen;
            break;
#endif
#endif
#ifdef WOLFSSL_HAVE_PRF
        case CKM_TLS_MAC:
#ifdef WOLFPKCS11_NSS
        case CKM_NSS_TLS_PRF_GENERAL_SHA256:
#endif
        {
            byte* data = NULL;
            word32 dataLen = 0;

            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_TLS_MAC_SIGN))
                return CKR_OPERATION_NOT_INITIALIZED;

            if (pSignature == NULL) {
                *pulSignatureLen = (CK_ULONG)WP11_TLS_MAC_get_len(session);
                return CKR_OK;
            }
            if ((CK_ULONG)WP11_TLS_MAC_get_len(session) > *pulSignatureLen) {
                *pulSignatureLen = WP11_TLS_MAC_get_len(session);
                return CKR_BUFFER_TOO_SMALL;
            }

            WP11_Session_GetData(session, &data, &dataLen);
            sigLen = CK_ULONG_CAP_WORD32(*pulSignatureLen);
            ret = WP11_TLS_MAC_sign(data, dataLen, pSignature, &sigLen,
                                    session);
            WP11_Session_FreeData(session);
            if (ret != 0)
                break;
            *pulSignatureLen = sigLen;
            break;
        }
#endif
#ifdef WOLFPKCS11_MLDSA
        case CKM_ML_DSA: {
            byte* data = NULL;
            word32 dataLen = 0;

            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_MLDSA_SIGN))
                return CKR_OPERATION_NOT_INITIALIZED;

            sigLen = WP11_Mldsa_SigLen(obj);
            if (sigLen == 0) {
                WP11_Session_AbortOp(session);
                return CKR_FUNCTION_FAILED;
            }
            if (pSignature == NULL) {
                *pulSignatureLen = sigLen;
                return CKR_OK;
            }
            if ((CK_ULONG)sigLen > *pulSignatureLen) {
                *pulSignatureLen = sigLen;
                return CKR_BUFFER_TOO_SMALL;
            }

            WP11_Session_GetData(session, &data, &dataLen);
            ret = WP11_Mldsa_Sign(data, dataLen, pSignature, &sigLen, obj,
                                  session);
            WP11_Session_FreeData(session);
            if (ret != 0)
                break;
            *pulSignatureLen = sigLen;
            break;
        }
#endif
        default:
#if !defined(NO_RSA) || defined(HAVE_ECC)
            if (IsHashSignOp(session, 0))
                return HashSignFinal(session, obj, pSignature, pulSignatureLen);
#endif
            (void)sigLen;
            (void)pSignature;
            WP11_Session_AbortOp(session);
            return CKR_MECHANISM_INVALID;
    }
    WP11_Session_SetOpInitialized(session, 0);
    if (ret < 0)
        return CKR_FUNCTION_FAILED;

    return CKR_OK;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_SignFinal(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pSignature,
                  CK_ULONG_PTR pulSignatureLen)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_SignFinal(hSession, pSignature, pulSignatureLen);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Initialize signing operation that recovers data from signature.
 * No mechanisms are supported.
 *
 * @param  hSession    [in]  Handle of session.
 * @param  pMechanism  [in]  Type of operation to perform with parameters.
 * @param  hKey        [in]  Handle to key object.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pMechanism is NULL.
 *          CKR_KEY_HANDLE_INVALID when key object handle is not valid.
 *          CKR_MECHANISM_INVALID when the mechanism is not supported with this
 *          type of operation.
 */
static CK_RV wp11_C_SignRecoverInit(CK_SESSION_HANDLE hSession,
                                    CK_MECHANISM_PTR pMechanism,
                                    CK_OBJECT_HANDLE hKey)
{
    int ret;
    WP11_Session* session;
    WP11_Object* obj;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_SignRecoverInit");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, hKey=%lu", (unsigned long)hSession, (unsigned long)hKey);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_SignRecoverInit", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_SignRecoverInit", rv);
        return rv;
    }
    if (pMechanism == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_SignRecoverInit", rv);
        return rv;
    }

    ret = WP11_Object_Find(session, hKey, &obj);
    if (ret != 0) {
        rv = CKR_KEY_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_SignRecoverInit", rv);
        return rv;
    }

    rv = CKR_MECHANISM_INVALID;
    WOLFPKCS11_LEAVE("C_SignRecoverInit", rv);
    return rv;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_SignRecoverInit(CK_SESSION_HANDLE hSession,
                        CK_MECHANISM_PTR pMechanism,
                        CK_OBJECT_HANDLE hKey)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_SignRecoverInit(hSession, pMechanism, hKey);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Sign the data such that the data can be recovered from the signature.
 *
 * @param  hSession         [in]      Handle of session.
 * @param  pData            [in]      Data to sign.
 * @param  ulDataLen        [in]      Length of data in bytes.
 * @param  pSignature       [in]      Buffer to hold signature.
 *                                    NULL indicates length required.
 * @param  pulSignatureLen  [in,out]  On in, length of buffer in bytes.
 *                                    On out, length of signature in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pData or pulSignatureLen is NULL, or
 *          ulDataLen is 0.
 *          CKR_OPERATION_NOT_INITIALIZED when C_SignRecoverInit has not been
 *          successfully called.
 */
CK_RV C_SignRecover(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData,
                    CK_ULONG ulDataLen, CK_BYTE_PTR pSignature,
                    CK_ULONG_PTR pulSignatureLen)
{
    WP11_Session* session;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_SignRecover");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulDataLen=%lu", (unsigned long)hSession, (unsigned long)ulDataLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_SignRecover", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_SignRecover", rv);
        return rv;
    }
    if (pData == NULL || ulDataLen == 0 || pulSignatureLen == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_SignRecover", rv);
        return rv;
    }

    (void)pSignature;

    rv = CKR_OPERATION_NOT_INITIALIZED;
    WOLFPKCS11_LEAVE("C_SignRecover", rv);
    return rv;
}

/**
 * Initialize verification operation.
 *
 * @param  hSession    [in]  Handle of session.
 * @param  pMechanism  [in]  Type of operation to perform with parameters.
 * @param  hKey        [in]  Handle to key object.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pMechanism is NULL; PKCS#11 v3.0 builds
 *          instead cancel the active operation and return CKR_OK.
 *          CKR_KEY_HANDLE_INVALID when key object handle is not valid.
 *          CKR_KEY_TYPE_INCONSISTENT when the key type is not valid for the
 *          mechanism (operation).
 *          CKR_MECHANISM_PARAM_INVALID when mechanism's parameters are not
 *          valid for the operation.
 *          CKR_MECHANISM_INVALID when the mechanism is not supported with this
 *          type of operation.
 *          CKR_FUNCTION_FAILED when initializing fails.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_VerifyInit(CK_SESSION_HANDLE hSession,
                               CK_MECHANISM_PTR pMechanism,
                               CK_OBJECT_HANDLE hKey)
{
    int ret;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    CK_KEY_TYPE type;
    int init = 0;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_VerifyInit");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, hKey=%lu", (unsigned long)hSession, (unsigned long)hKey);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_VerifyInit", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_VerifyInit", rv);
        return rv;
    }
    if (pMechanism == NULL) {
#ifdef WOLFPKCS11_PKCS11_V3_0
        rv = CancelOperation(session, WP11_OP_VERIFY, 0);
#else
        rv = CKR_ARGUMENTS_BAD;
#endif
        WOLFPKCS11_LEAVE("C_VerifyInit", rv);
        return rv;
    }

    ret = WP11_Object_Find(session, hKey, &obj);
    if (ret != 0) {
        rv = CKR_KEY_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_VerifyInit", rv);
        return rv;
    }

    ret = CheckOpSupported(obj, CKA_VERIFY);
    if (ret != CKR_OK)
        return ret;
    if (pMechanism->mechanism != CKM_TLS_MAC && TLS12_ONLY(obj))
        return CKR_KEY_FUNCTION_NOT_PERMITTED;

    if (WP11_Session_IsOpCategoryActive(session, WP11_OP_VERIFY)) {
        rv = CKR_OPERATION_ACTIVE;
        WOLFPKCS11_LEAVE("C_VerifyInit", rv);
        return rv;
    }

    type = WP11_Object_GetType(obj);
    init = GetInitValue(pMechanism->mechanism);
    switch (pMechanism->mechanism) {
#ifndef NO_RSA
    #ifdef WC_RSA_DIRECT
        case CKM_RSA_X_509:
            if (type != CKK_RSA)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            init = WP11_INIT_RSA_X_509_VERIFY;
            break;
    #endif
    #ifndef NO_SHA
        case CKM_SHA1_RSA_PKCS:
    #endif
    #ifdef WOLFSSL_SHA224
        case CKM_SHA224_RSA_PKCS:
    #endif
    #ifndef NO_SHA256
        case CKM_SHA256_RSA_PKCS:
    #endif
    #ifdef WOLFSSL_SHA384
        case CKM_SHA384_RSA_PKCS:
    #endif
    #ifdef WOLFSSL_SHA512
        case CKM_SHA512_RSA_PKCS:
    #endif
        case CKM_RSA_PKCS:
            if (type != CKK_RSA)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            init |= WP11_INIT_RSA_PKCS_VERIFY;
            break;
    #ifdef WC_RSA_PSS
        #ifndef NO_SHA
        case CKM_SHA1_RSA_PKCS_PSS:
        #endif
        #ifdef WOLFSSL_SHA224
        case CKM_SHA224_RSA_PKCS_PSS:
        #endif
        #ifndef NO_SHA256
        case CKM_SHA256_RSA_PKCS_PSS:
        #endif
        #ifdef WOLFSSL_SHA384
        case CKM_SHA384_RSA_PKCS_PSS:
        #endif
        #ifdef WOLFSSL_SHA512
        case CKM_SHA512_RSA_PKCS_PSS:
        #endif
        case CKM_RSA_PKCS_PSS: {
            CK_RSA_PKCS_PSS_PARAMS* params;

            if (type != CKK_RSA)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != sizeof(CK_RSA_PKCS_PSS_PARAMS))
                return CKR_MECHANISM_PARAM_INVALID;

            params = (CK_RSA_PKCS_PSS_PARAMS*)pMechanism->pParameter;
            rv = CheckPssMechParams(pMechanism->mechanism, params);
            if (rv != CKR_OK)
                return rv;
            ret = WP11_Session_SetPssParams(session, params->hashAlg,
                                                params->mgf, params->sLen);
            if (ret != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init |= WP11_INIT_RSA_PKCS_PSS_VERIFY;
            break;
        }
    #endif
#endif
#ifdef HAVE_ECC
#ifndef NO_SHA
        case CKM_ECDSA_SHA1:
#endif
#ifdef WOLFSSL_SHA224
        case CKM_ECDSA_SHA224:
#endif
#ifndef NO_SHA256
        case CKM_ECDSA_SHA256:
#endif
#ifdef WOLFSSL_SHA384
        case CKM_ECDSA_SHA384:
#endif
#ifdef WOLFSSL_SHA512
        case CKM_ECDSA_SHA512:
#endif
        case CKM_ECDSA:
            if (type != CKK_EC)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            init = (int)(WP11_INIT_ECDSA_VERIFY |
               ((pMechanism->mechanism - CKM_ECDSA) << WP11_INIT_DIGEST_SHIFT));
            break;
#endif
#ifdef WOLFPKCS11_MLDSA
        case CKM_ML_DSA:
            if (type != CKK_ML_DSA)
                return CKR_KEY_TYPE_INCONSISTENT;
            if ((pMechanism->pParameter != NULL) &&
                (pMechanism->ulParameterLen !=
                                            sizeof(CK_SIGN_ADDITIONAL_CONTEXT)))
                return CKR_MECHANISM_PARAM_INVALID;
            if ((pMechanism->pParameter == NULL) &&
                                              (pMechanism->ulParameterLen != 0))
                return CKR_MECHANISM_PARAM_INVALID;

            ret = WP11_Session_SetMldsaParams(session,
                                              pMechanism->pParameter,
                                              pMechanism->ulParameterLen);
            if (ret != 0)
                return CKR_MECHANISM_PARAM_INVALID;

            init |= WP11_INIT_MLDSA_VERIFY;
            break;
        case CKM_HASH_ML_DSA:
            if (type != CKK_ML_DSA)
                return CKR_KEY_TYPE_INCONSISTENT;
            if ((pMechanism->pParameter == NULL) ||
                (pMechanism->ulParameterLen !=
                                       sizeof(CK_HASH_SIGN_ADDITIONAL_CONTEXT)))
                return CKR_MECHANISM_PARAM_INVALID;

            ret = WP11_Session_SetMldsaParams(session,
                                              pMechanism->pParameter,
                                              pMechanism->ulParameterLen);
            if (ret != 0)
                return CKR_MECHANISM_PARAM_INVALID;

            init |= WP11_INIT_MLDSA_VERIFY;
            break;
#endif
#ifdef WOLFPKCS11_LMS
        case CKM_HSS:
            if (type != CKK_HSS)
                return CKR_KEY_TYPE_INCONSISTENT;
        #ifdef WOLFPKCS11_LMS_PRIVATE
            if (WP11_Object_GetClass(obj) != CKO_PUBLIC_KEY)
                return CKR_KEY_TYPE_INCONSISTENT;
        #endif
            if (pMechanism->pParameter != NULL ||
                    pMechanism->ulParameterLen != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init |= WP11_INIT_HSS_VERIFY;
            break;
#endif
#ifdef WOLFPKCS11_XMSS
        case CKM_XMSS:
            if (type != CKK_XMSS)
                return CKR_KEY_TYPE_INCONSISTENT;
        #ifdef WOLFPKCS11_XMSS_PRIVATE
            if (WP11_Object_GetClass(obj) != CKO_PUBLIC_KEY)
                return CKR_KEY_TYPE_INCONSISTENT;
        #endif
            if (pMechanism->pParameter != NULL ||
                    pMechanism->ulParameterLen != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init |= WP11_INIT_XMSS_VERIFY;
            break;
        case CKM_XMSSMT:
            if (type != CKK_XMSSMT)
                return CKR_KEY_TYPE_INCONSISTENT;
        #ifdef WOLFPKCS11_XMSS_PRIVATE
            if (WP11_Object_GetClass(obj) != CKO_PUBLIC_KEY)
                return CKR_KEY_TYPE_INCONSISTENT;
        #endif
            if (pMechanism->pParameter != NULL ||
                    pMechanism->ulParameterLen != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            init |= WP11_INIT_XMSS_VERIFY;
            break;
#endif
#ifndef NO_HMAC
    #ifndef NO_MD5
        case CKM_MD5_HMAC:
    #endif
    #ifndef NO_SHA
        case CKM_SHA1_HMAC:
    #endif
    #ifdef WOLFSSL_SHA224
        case CKM_SHA224_HMAC:
    #endif
    #ifndef NO_SHA256
        case CKM_SHA256_HMAC:
    #endif
    #ifdef WOLFSSL_SHA384
        case CKM_SHA384_HMAC:
    #endif
    #ifdef WOLFSSL_SHA512
        case CKM_SHA512_HMAC:
    #endif
    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        case CKM_SHA3_224_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        case CKM_SHA3_256_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        case CKM_SHA3_384_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        case CKM_SHA3_512_HMAC:
    #endif
    #endif
            if (type != CKK_GENERIC_SECRET &&
                    type != CKK_AES &&
                    type != CKK_HKDF)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            ret = WP11_Hmac_Init(pMechanism->mechanism, obj, session, 0);
            if (ret != 0)
                return CKR_FUNCTION_FAILED;
            init |= WP11_INIT_HMAC_VERIFY;
            break;
#endif
#ifndef NO_AES
#ifdef HAVE_AESCMAC
        case CKM_AES_CMAC_GENERAL:
            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL ||
                  pMechanism->ulParameterLen != sizeof(CK_MAC_GENERAL_PARAMS)) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            if (!CK_ULONG_FITS_WORD32(
                        *(CK_MAC_GENERAL_PARAMS*)pMechanism->pParameter)) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            ret = WP11_Aes_Cmac_Init(obj, session,
                     (word32)*((CK_MAC_GENERAL_PARAMS*)pMechanism->pParameter));
            if (ret == BAD_FUNC_ARG)
                return CKR_MECHANISM_PARAM_INVALID;
            if (ret != 0)
                return CKR_FUNCTION_FAILED;
            init = WP11_INIT_AES_CMAC_VERIFY;
            break;
        case CKM_AES_CMAC:
            if (type != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            ret = WP11_Aes_Cmac_Init(obj, session, AES_BLOCK_SIZE);
            if (ret != 0)
                return CKR_FUNCTION_FAILED;
            init = WP11_INIT_AES_CMAC_VERIFY;
            break;
#endif
#endif
#ifdef WOLFSSL_HAVE_PRF
        case CKM_TLS_MAC:
            ret = CKM_TLS_MAC_init(type, pMechanism, hKey, session);
            if (ret != CKR_OK)
                return ret;
            init = WP11_INIT_TLS_MAC_VERIFY;
            break;
#ifdef WOLFPKCS11_NSS
        case CKM_NSS_TLS_PRF_GENERAL_SHA256:
            ret = WP11_TLS_MAC_init(CKM_SHA256_HMAC, 0, 0, hKey, session);
            if (ret != 0)
                return CKR_FUNCTION_FAILED;
            init = WP11_INIT_TLS_MAC_VERIFY;
            break;
#endif
#endif
        default:
            (void)type;
            return CKR_MECHANISM_INVALID;
    }

    WP11_Session_SetMechanism(session, pMechanism->mechanism);
    WP11_Session_SetOpInitialized(session, init);
    if (WP11_Session_SetObject(session, obj) != 0) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }
    /* Tying the key to TLS since the check above ends the operations already
     * set on it, so check again now that this one is. */
    if (pMechanism->mechanism != CKM_TLS_MAC && TLS12_ONLY(obj)) {
        WP11_Session_AbortOp(session);
        return CKR_KEY_FUNCTION_NOT_PERMITTED;
    }

    return CKR_OK;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_VerifyInit(CK_SESSION_HANDLE hSession,
                   CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_VerifyInit(hSession, pMechanism, hKey);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

#if defined(WOLFPKCS11_MLDSA) || defined(WOLFPKCS11_LMS) || \
    defined(WOLFPKCS11_XMSS)
/* An expected length of 0 is unknown and leaves the check to the helper. */
static int SigLenMismatch(CK_ULONG sigLen, word32 expLen)
{
    return expLen != 0 && sigLen != (CK_ULONG)expLen;
}
#endif

/**
 * Verify the single-part data.
 *
 * @param  hSession        [in]  Handle of session.
 * @param  pData           [in]  Data to verify.
 * @param  ulDataLen       [in]  Length of data in bytes.
 * @param  pSignature      [in]  Signature data.
 * @param  ulSignatureLen  [in]  Length of signature in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pData or pSignature is NULL.
 *          CKR_OPERATION_NOT_INITIALIZED when C_VerifyInit has not been
 *          successfully called.
 *          CKR_DATA_LEN_RANGE when the data has the wrong length for raw RSA.
 *          CKR_SIGNATURE_LEN_RANGE when the signature has the wrong length.
 *          CKR_FUNCTION_FAILED when verification fails.
 *          CKR_MECHANISM_INVALID when wrong initialization function was used.
 *          CKR_SIGNATURE_INVALID when the signature does not verify the data.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_Verify(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData,
                           CK_ULONG ulDataLen, CK_BYTE_PTR pSignature,
                           CK_ULONG ulSignatureLen)
{
    int ret = 0;
    int stat = 0;
#ifndef NO_RSA
    word32 rsaLen = 0;
#endif
    WP11_Session* session = NULL;
    WP11_Object* obj = NULL;
    CK_MECHANISM_TYPE mechanism = 0;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_Verify");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulDataLen=%lu, ulSignatureLen=%lu", (unsigned long)hSession, (unsigned long)ulDataLen, (unsigned long)ulSignatureLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_Verify", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_Verify", rv);
        return rv;
    }
    if (pData == NULL || pSignature == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_Verify", rv);
        return rv;
    }

    WP11_Session_GetObject(session, &obj);
    if (obj == NULL || !IsVerifyOpInit(session))
        return CKR_OPERATION_NOT_INITIALIZED;
    if (WP11_Session_IsOpUpdated(session)) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }
    if (!CK_ULONG_FITS_WORD32(ulDataLen) ||
            !CK_ULONG_FITS_WORD32(ulSignatureLen)) {
        WP11_Session_AbortOp(session);
        if (!CK_ULONG_FITS_WORD32(ulDataLen))
            return CKR_DATA_LEN_RANGE;
        return CKR_SIGNATURE_LEN_RANGE;
    }

    mechanism = WP11_Session_GetMechanism(session);
    switch (mechanism) {
#ifndef NO_RSA
    #ifdef WC_RSA_DIRECT
        case CKM_RSA_X_509:
            if (!WP11_Session_IsOpInitialized(session,
                                                  WP11_INIT_RSA_X_509_VERIFY)) {
                return CKR_OPERATION_NOT_INITIALIZED;
            }
            rsaLen = WP11_Rsa_KeyLen(obj);
            if (ulSignatureLen != (CK_ULONG)rsaLen) {
                WP11_Session_AbortOp(session);
                return CKR_SIGNATURE_LEN_RANGE;
            }
            if (ulDataLen > (CK_ULONG)rsaLen) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            ret = WP11_Rsa_Verify(pSignature, (int)ulSignatureLen, pData,
                                                    (int)ulDataLen, &stat, obj);
            break;
    #endif
    #ifndef NO_SHA
        case CKM_SHA1_RSA_PKCS:
    #endif
    #ifndef NO_SHA256
        case CKM_SHA256_RSA_PKCS:
    #endif
    #ifdef WOLFSSL_SHA224
        case CKM_SHA224_RSA_PKCS:
    #endif
    #ifdef WOLFSSL_SHA384
        case CKM_SHA384_RSA_PKCS:
    #endif
    #ifdef WOLFSSL_SHA512
        case CKM_SHA512_RSA_PKCS:
    #endif
        case CKM_RSA_PKCS: {
            byte digest[MAX_DER_DIGEST_SZ];
            byte* data = pData;
            int dataSz = (int)ulDataLen;
            enum wc_HashType hash_type = WP11_Session_ToHashType(session);

            if (!WP11_Session_IsOpInitialized(session,
                                                   WP11_INIT_RSA_PKCS_VERIFY)) {
                return CKR_OPERATION_NOT_INITIALIZED;
            }
            if (!WP11_Session_IsHashOpInitialized(session, (int)mechanism))
                return CKR_OPERATION_NOT_INITIALIZED;
            rsaLen = WP11_Rsa_KeyLen(obj);
            if (ulSignatureLen != (CK_ULONG)rsaLen) {
                WP11_Session_AbortOp(session);
                return CKR_SIGNATURE_LEN_RANGE;
            }
            if (hash_type == WC_HASH_TYPE_NONE &&
                    (rsaLen < (word32)RSA_MIN_PAD_SZ ||
                     ulDataLen > (CK_ULONG)(rsaLen - RSA_MIN_PAD_SZ))) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            if (hash_type != WC_HASH_TYPE_NONE) {
                if (wc_Hash(hash_type, pData, (word32)ulDataLen, digest,
                        sizeof(digest)) != 0 ||
                        (dataSz = wc_HashGetDigestSize(hash_type)) < 0 ||
                        EncodeDigestInfo(hash_type, digest, &dataSz) != 0) {
                    ret = -1;
                    break;
                }
                data = digest;
            }

            ret = WP11_RsaPkcs15_Verify(pSignature, (int)ulSignatureLen, data,
                (word32)dataSz, &stat, obj);
            break;
        }
    #ifdef WC_RSA_PSS
        #ifndef NO_SHA
        case CKM_SHA1_RSA_PKCS_PSS:
        #endif
        #ifdef WOLFSSL_SHA224
        case CKM_SHA224_RSA_PKCS_PSS:
        #endif
        #ifndef NO_SHA256
        case CKM_SHA256_RSA_PKCS_PSS:
        #endif
        #ifdef WOLFSSL_SHA384
        case CKM_SHA384_RSA_PKCS_PSS:
        #endif
        #ifdef WOLFSSL_SHA512
        case CKM_SHA512_RSA_PKCS_PSS:
        #endif
        case CKM_RSA_PKCS_PSS: {
            byte digest[WC_MAX_DIGEST_SIZE];
            byte* data = pData;
            int dataSz = (int)ulDataLen;
            enum wc_HashType hash_type = WP11_Session_ToHashType(session);

            if (!WP11_Session_IsOpInitialized(session,
                                               WP11_INIT_RSA_PKCS_PSS_VERIFY)) {
                return CKR_OPERATION_NOT_INITIALIZED;
            }
            if (!WP11_Session_IsHashOpInitialized(session, (int)mechanism))
                return CKR_OPERATION_NOT_INITIALIZED;
            rsaLen = WP11_Rsa_KeyLen(obj);
            if (ulSignatureLen != (CK_ULONG)rsaLen) {
                WP11_Session_AbortOp(session);
                return CKR_SIGNATURE_LEN_RANGE;
            }
            if (hash_type == WC_HASH_TYPE_NONE &&
                    ulDataLen !=
                    (CK_ULONG)WP11_Session_GetPssHashLen(session)) {
                WP11_Session_AbortOp(session);
                return CKR_DATA_LEN_RANGE;
            }

            if (hash_type != WC_HASH_TYPE_NONE) {
                if (wc_Hash(hash_type, pData, (word32)ulDataLen, digest,
                        sizeof(digest)) != 0 ||
                        (dataSz = wc_HashGetDigestSize(hash_type)) < 0) {
                    ret = -1;
                    break;
                }
                data = digest;
            }

            ret = WP11_RsaPKCSPSS_Verify(pSignature, (int)ulSignatureLen, data,
                                           (word32)dataSz, &stat, obj, session);
            break;
        }
    #endif
#endif
#ifdef HAVE_ECC
#ifndef NO_SHA
        case CKM_ECDSA_SHA1:
#endif
#ifdef WOLFSSL_SHA224
        case CKM_ECDSA_SHA224:
#endif
#ifndef NO_SHA256
        case CKM_ECDSA_SHA256:
#endif
#ifdef WOLFSSL_SHA384
        case CKM_ECDSA_SHA384:
#endif
#ifdef WOLFSSL_SHA512
        case CKM_ECDSA_SHA512:
#endif
        case CKM_ECDSA: {
            byte digest[WC_MAX_DIGEST_SIZE];
            byte* data = pData;
            int dataSz = (int)ulDataLen;
            enum wc_HashType hash_type = WP11_Session_ToHashType(session);

            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_ECDSA_VERIFY))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!WP11_Session_IsHashOpInitialized(session, (int)mechanism))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (ulSignatureLen != (CK_ULONG)WP11_Ec_SigLen(obj)) {
                WP11_Session_AbortOp(session);
                return CKR_SIGNATURE_LEN_RANGE;
            }

            if (hash_type != WC_HASH_TYPE_NONE) {
                if (wc_Hash(hash_type, pData, (word32)ulDataLen, digest,
                        sizeof(digest)) != 0 ||
                        (dataSz = wc_HashGetDigestSize(hash_type)) < 0) {
                    ret = -1;
                    break;
                }
                data = digest;
            }

            ret = WP11_Ec_Verify(pSignature, (int)ulSignatureLen, data,
                                 (word32)dataSz, &stat, obj);
            break;
        }
#endif
#ifdef WOLFPKCS11_MLDSA
        case CKM_ML_DSA:
        case CKM_HASH_ML_DSA:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_MLDSA_VERIFY))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (SigLenMismatch(ulSignatureLen,
                               (word32)WP11_Mldsa_SigLen(obj))) {
                WP11_Session_AbortOp(session);
                return CKR_SIGNATURE_LEN_RANGE;
            }

            ret = WP11_Mldsa_Verify(pSignature, (int)ulSignatureLen, pData,
                                    (int)ulDataLen, &stat, obj, session);
            break;
#endif
#ifdef WOLFPKCS11_LMS
        case CKM_HSS:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_HSS_VERIFY))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (SigLenMismatch(ulSignatureLen, WP11_Hss_SigLen(obj))) {
                WP11_Session_AbortOp(session);
                return CKR_SIGNATURE_LEN_RANGE;
            }

            ret = WP11_Hss_Verify(pSignature, (word32)ulSignatureLen, pData,
                                  (word32)ulDataLen, &stat, obj);
            break;
#endif
#ifdef WOLFPKCS11_XMSS
        case CKM_XMSS:
        case CKM_XMSSMT:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_XMSS_VERIFY))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (SigLenMismatch(ulSignatureLen, WP11_Xmss_SigLen(obj))) {
                WP11_Session_AbortOp(session);
                return CKR_SIGNATURE_LEN_RANGE;
            }

            ret = WP11_Xmss_Verify(pSignature, (word32)ulSignatureLen, pData,
                                   (word32)ulDataLen, &stat, obj);
            break;
#endif
#ifndef NO_HMAC
    #ifndef NO_MD5
        case CKM_MD5_HMAC:
    #endif
    #ifndef NO_SHA
        case CKM_SHA1_HMAC:
    #endif
    #ifdef WOLFSSL_SHA224
        case CKM_SHA224_HMAC:
    #endif
    #ifndef NO_SHA256
        case CKM_SHA256_HMAC:
    #endif
    #ifdef WOLFSSL_SHA384
        case CKM_SHA384_HMAC:
    #endif
    #ifdef WOLFSSL_SHA512
        case CKM_SHA512_HMAC:
    #endif
    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        case CKM_SHA3_224_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        case CKM_SHA3_256_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        case CKM_SHA3_384_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        case CKM_SHA3_512_HMAC:
    #endif
    #endif
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_HMAC_VERIFY))
                return CKR_OPERATION_NOT_INITIALIZED;

            if (!WP11_Session_IsHashOpInitialized(session, (int)mechanism))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (ulSignatureLen != (CK_ULONG)WP11_Hmac_SigLen(session)) {
                WP11_Session_AbortOp(session);
                return CKR_SIGNATURE_LEN_RANGE;
            }

            ret = WP11_Hmac_Verify(pSignature, (int)ulSignatureLen, pData,
                                                (int)ulDataLen, &stat, session);
            break;
#endif
#ifndef NO_AES
#ifdef HAVE_AESCMAC
        case CKM_AES_CMAC_GENERAL:
        case CKM_AES_CMAC:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CMAC_VERIFY))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (ulSignatureLen != (CK_ULONG)WP11_Aes_Cmac_SigLen(session)) {
                WP11_Session_AbortOp(session);
                return CKR_SIGNATURE_LEN_RANGE;
            }

            ret = WP11_Aes_Cmac_Verify(pData, (word32)ulDataLen, pSignature,
                    (word32)ulSignatureLen, &stat, session);
            break;
#endif
#endif
#ifdef WOLFSSL_HAVE_PRF
        case CKM_TLS_MAC:
#ifdef WOLFPKCS11_NSS
        case CKM_NSS_TLS_PRF_GENERAL_SHA256:
#endif
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_TLS_MAC_VERIFY))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (WP11_TLS_MAC_get_len(session) != 0 &&
                ulSignatureLen != (CK_ULONG)WP11_TLS_MAC_get_len(session)) {
                WP11_Session_AbortOp(session);
                return CKR_SIGNATURE_LEN_RANGE;
            }

            ret = WP11_TLS_MAC_verify(pData, (word32)ulDataLen, pSignature,
                    (word32)ulSignatureLen, &stat, session);
            break;
#endif
        default:
            (void)ulDataLen;
            (void)ulSignatureLen;
            WP11_Session_AbortOp(session);
            return CKR_MECHANISM_INVALID;
    }
    if (ret < 0) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }
    WP11_Session_SetOpInitialized(session, 0);
    if (ret != 0 || !stat)
        return CKR_SIGNATURE_INVALID;

    return CKR_OK;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_Verify(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData,
               CK_ULONG ulDataLen, CK_BYTE_PTR pSignature,
               CK_ULONG ulSignatureLen)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_Verify(hSession, pData, ulDataLen, pSignature, ulSignatureLen);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Continue verifying the multi-part data.
 *
 * @param  hSession   [in]  Handle of session.
 * @param  pPart      [in]  Data to verify.
 * @param  ulPartLen  [in]  Length of data in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pPart is NULL.
 *          CKR_OPERATION_NOT_INITIALIZED when C_VerifyInit has not been
 *          successfully called.
 *          CKR_FUNCTION_FAILED when verification fails.
 *          CKR_MECHANISM_INVALID when wrong initialization function was used.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_VerifyUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart,
                                 CK_ULONG ulPartLen)
{
    int ret;
    WP11_Session* session;
    WP11_Object* obj = NULL;
    CK_MECHANISM_TYPE mechanism;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_VerifyUpdate");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulPartLen=%lu", (unsigned long)hSession, (unsigned long)ulPartLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_VerifyUpdate", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_VerifyUpdate", rv);
        return rv;
    }
    if (pPart == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_VerifyUpdate", rv);
        return rv;
    }

    WP11_Session_GetObject(session, &obj);
    if (obj == NULL || !IsVerifyOpInit(session))
        return CKR_OPERATION_NOT_INITIALIZED;
    if (!CK_ULONG_FITS_WORD32(ulPartLen)) {
        WP11_Session_AbortOp(session);
        return CKR_DATA_LEN_RANGE;
    }

    mechanism = WP11_Session_GetMechanism(session);
    switch (mechanism) {
#ifndef NO_HMAC
    #ifndef NO_MD5
        case CKM_MD5_HMAC:
    #endif
    #ifndef NO_SHA
        case CKM_SHA1_HMAC:
    #endif
    #ifdef WOLFSSL_SHA224
        case CKM_SHA224_HMAC:
    #endif
    #ifndef NO_SHA256
        case CKM_SHA256_HMAC:
    #endif
    #ifdef WOLFSSL_SHA384
        case CKM_SHA384_HMAC:
    #endif
    #ifdef WOLFSSL_SHA512
        case CKM_SHA512_HMAC:
    #endif
    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        case CKM_SHA3_224_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        case CKM_SHA3_256_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        case CKM_SHA3_384_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        case CKM_SHA3_512_HMAC:
    #endif
    #endif
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_HMAC_VERIFY))
                return CKR_OPERATION_NOT_INITIALIZED;

            if (!WP11_Session_IsHashOpInitialized(session, (int)mechanism))
                return CKR_OPERATION_NOT_INITIALIZED;

            ret = WP11_Hmac_Update(pPart, (int)ulPartLen, session);
            break;
#endif
#ifndef NO_AES
#ifdef HAVE_AESCMAC
        case CKM_AES_CMAC_GENERAL:
        case CKM_AES_CMAC:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CMAC_VERIFY))
                return CKR_OPERATION_NOT_INITIALIZED;

            ret = WP11_Aes_Cmac_Sign_Update(pPart, (word32)ulPartLen, session);
            break;
#endif
#endif
#ifdef WOLFSSL_HAVE_PRF
        case CKM_TLS_MAC:
#ifdef WOLFPKCS11_NSS
        case CKM_NSS_TLS_PRF_GENERAL_SHA256:
#endif
            if (!WP11_Session_IsOpInitialized(session,
                                              WP11_INIT_TLS_MAC_VERIFY)) {
                return CKR_OPERATION_NOT_INITIALIZED;
            }
            if (!CK_ULONG_FITS_WORD32(ulPartLen)) {
                WP11_Session_FreeData(session);
                return CKR_DATA_LEN_RANGE;
            }

            ret = WP11_Session_UpdateData(session, pPart, (word32)ulPartLen);
            if (ret < 0)
                WP11_Session_FreeData(session);
            break;
#endif
        default:
#if !defined(NO_RSA) || defined(HAVE_ECC)
            if (IsHashSignOp(session, 1)) {
                ret = WP11_Session_SignHashUpdate(session, pPart,
                                                  (word32)ulPartLen);
                break;
            }
#endif
            (void)ulPartLen;
            WP11_Session_AbortOp(session);
            return CKR_MECHANISM_INVALID;
    }
    if (ret < 0) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }

    WP11_Session_SetOpUpdated(session);
    return CKR_OK;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_VerifyUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart,
                     CK_ULONG ulPartLen)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_VerifyUpdate(hSession, pPart, ulPartLen);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Finishes verifying the multi-part data.
 *
 * @param  hSession        [in]  Handle of session.
 * @param  pSignature      [in]  Signature data.
 * @param  ulSignatureLen  [in]  Length of signature in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pSignature is NULL.
 *          CKR_OPERATION_NOT_INITIALIZED when C_VerifyInit has not been
 *          successfully called.
 *          CKR_SIGNATURE_LEN_RANGE when the signature has the wrong length.
 *          CKR_FUNCTION_FAILED when verification fails.
 *          CKR_MECHANISM_INVALID when wrong initialization function was used.
 *          CKR_SIGNATURE_INVALID when the signature does not verify the data.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_VerifyFinal(CK_SESSION_HANDLE hSession,
                                CK_BYTE_PTR pSignature, CK_ULONG ulSignatureLen)
{
    int ret = 0;
    int stat = 0;
    WP11_Session* session = NULL;
    WP11_Object* obj = NULL;
    CK_MECHANISM_TYPE mechanism = 0;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_VerifyFinal");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulSignatureLen=%lu", (unsigned long)hSession, (unsigned long)ulSignatureLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_VerifyFinal", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_VerifyFinal", rv);
        return rv;
    }
    if (pSignature == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_VerifyFinal", rv);
        return rv;
    }

    WP11_Session_GetObject(session, &obj);
    if (obj == NULL || !IsVerifyOpInit(session))
        return CKR_OPERATION_NOT_INITIALIZED;
    if (!CK_ULONG_FITS_WORD32(ulSignatureLen)) {
        WP11_Session_AbortOp(session);
        return CKR_SIGNATURE_LEN_RANGE;
    }

    mechanism = WP11_Session_GetMechanism(session);
    switch (mechanism) {
#ifndef NO_HMAC
    #ifndef NO_MD5
        case CKM_MD5_HMAC:
    #endif
    #ifndef NO_SHA
        case CKM_SHA1_HMAC:
    #endif
    #ifdef WOLFSSL_SHA224
        case CKM_SHA224_HMAC:
    #endif
    #ifndef NO_SHA256
        case CKM_SHA256_HMAC:
    #endif
    #ifdef WOLFSSL_SHA384
        case CKM_SHA384_HMAC:
    #endif
    #ifdef WOLFSSL_SHA512
        case CKM_SHA512_HMAC:
    #endif
    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        case CKM_SHA3_224_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        case CKM_SHA3_256_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        case CKM_SHA3_384_HMAC:
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        case CKM_SHA3_512_HMAC:
    #endif
    #endif
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_HMAC_VERIFY))
                return CKR_OPERATION_NOT_INITIALIZED;

            if (!WP11_Session_IsHashOpInitialized(session, (int)mechanism))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (ulSignatureLen != (CK_ULONG)WP11_Hmac_SigLen(session)) {
                WP11_Session_AbortOp(session);
                return CKR_SIGNATURE_LEN_RANGE;
            }

            ret = WP11_Hmac_VerifyFinal(pSignature, (int)ulSignatureLen, &stat,
                                                                       session);
            break;
#endif
#ifndef NO_AES
#ifdef HAVE_AESCMAC
        case CKM_AES_CMAC_GENERAL:
        case CKM_AES_CMAC:
            if (!WP11_Session_IsOpInitialized(session, WP11_INIT_AES_CMAC_VERIFY))
                return CKR_OPERATION_NOT_INITIALIZED;
            if (ulSignatureLen != (CK_ULONG)WP11_Aes_Cmac_SigLen(session)) {
                WP11_Session_AbortOp(session);
                return CKR_SIGNATURE_LEN_RANGE;
            }

            ret = WP11_Aes_Cmac_Verify_Final(pSignature, (word32)ulSignatureLen,
                    &stat, session);
            break;
#endif
#endif
#ifdef WOLFSSL_HAVE_PRF
        case CKM_TLS_MAC:
#ifdef WOLFPKCS11_NSS
        case CKM_NSS_TLS_PRF_GENERAL_SHA256:
#endif
        {
            byte* data = NULL;
            word32 dataLen = 0;

            if (!WP11_Session_IsOpInitialized(session,
                                              WP11_INIT_TLS_MAC_VERIFY)) {
                return CKR_OPERATION_NOT_INITIALIZED;
            }
            if (!CK_ULONG_FITS_WORD32(ulSignatureLen)) {
                WP11_Session_FreeData(session);
                return CKR_SIGNATURE_LEN_RANGE;
            }
            if (WP11_TLS_MAC_get_len(session) != 0 &&
                ulSignatureLen != (CK_ULONG)WP11_TLS_MAC_get_len(session)) {
                WP11_Session_AbortOp(session);
                return CKR_SIGNATURE_LEN_RANGE;
            }

            WP11_Session_GetData(session, &data, &dataLen);
            ret = WP11_TLS_MAC_verify(data, dataLen, pSignature,
                    (word32)ulSignatureLen, &stat, session);
            WP11_Session_FreeData(session);
            break;
        }
#endif
        default:
#if !defined(NO_RSA) || defined(HAVE_ECC)
            if (IsHashSignOp(session, 1)) {
                return HashVerifyFinal(session, obj, pSignature,
                                       ulSignatureLen);
            }
#endif
            (void)ulSignatureLen;
            WP11_Session_AbortOp(session);
            return CKR_MECHANISM_INVALID;
    }
    WP11_Session_SetOpInitialized(session, 0);
    if (ret < 0)
        return CKR_FUNCTION_FAILED;
    if (ret != 0 || !stat)
        return CKR_SIGNATURE_INVALID;

    return CKR_OK;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_VerifyFinal(CK_SESSION_HANDLE hSession,
                    CK_BYTE_PTR pSignature, CK_ULONG ulSignatureLen)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_VerifyFinal(hSession, pSignature, ulSignatureLen);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Initialize verification operation where data is recovered from the signature.
 *
 * @param  hSession    [in]  Handle of session.
 * @param  pMechanism  [in]  Type of operation to perform with parameters.
 * @param  hKey        [in]  Handle to key object.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pMechanism is NULL; PKCS#11 v3.0 builds
 *          instead cancel the active operation and return CKR_OK.
 *          CKR_KEY_HANDLE_INVALID when key object handle is not valid.
 *          CKR_MECHANISM_INVALID when the mechanism is not supported with this
 *          type of operation.
 */
static CK_RV wp11_C_VerifyRecoverInit(CK_SESSION_HANDLE hSession,
                                      CK_MECHANISM_PTR pMechanism,
                                      CK_OBJECT_HANDLE hKey)
{
    int ret;
    int init = 0;
    WP11_Session* session;
    WP11_Object* obj;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_VerifyRecoverInit");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, hKey=%lu", (unsigned long)hSession, (unsigned long)hKey);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_VerifyRecoverInit", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_VerifyRecoverInit", rv);
        return rv;
    }
    if (pMechanism == NULL) {
#ifdef WOLFPKCS11_PKCS11_V3_0
        rv = CancelOperation(session, WP11_OP_VERIFY, 1);
#else
        rv = CKR_ARGUMENTS_BAD;
#endif
        WOLFPKCS11_LEAVE("C_VerifyRecoverInit", rv);
        return rv;
    }
    if (hKey == 0) {
        rv = CKR_KEY_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_VerifyRecoverInit", rv);
        return rv;
    }

    switch(pMechanism->mechanism) {
        case CKM_RSA_PKCS:
            init = WP11_INIT_RSA_PKCS_VERIFY_RECOVER;
            break;
#if !defined(NO_RSA) && defined(WC_RSA_DIRECT)
        case CKM_RSA_X_509:
            init = WP11_INIT_RSA_X_509_VERIFY_RECOVER;
            break;
#endif
        default:
            return CKR_MECHANISM_INVALID;
    }

    if (pMechanism->pParameter != NULL || pMechanism->ulParameterLen != 0) {
        return CKR_MECHANISM_PARAM_INVALID;
    }

    ret = WP11_Object_Find(session, hKey, &obj);
    if (ret != 0) {
        rv = CKR_KEY_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_VerifyRecoverInit", rv);
        return rv;
    }

    if (WP11_Object_GetClass(obj) != CKO_PUBLIC_KEY) {
        return CKR_KEY_TYPE_INCONSISTENT;
    }

    if (WP11_Object_GetType(obj) != CKK_RSA) {
        return CKR_KEY_TYPE_INCONSISTENT;
    }

    ret = CheckOpSupported(obj, CKA_VERIFY_RECOVER);
    if (ret != CKR_OK)
        return ret;

    if (WP11_Session_IsOpCategoryActive(session, WP11_OP_VERIFY)) {
        rv = CKR_OPERATION_ACTIVE;
        WOLFPKCS11_LEAVE("C_VerifyRecoverInit", rv);
        return rv;
    }

    WP11_Session_SetMechanism(session, pMechanism->mechanism);
    WP11_Session_SetOpInitialized(session, init);
    if (WP11_Session_SetObject(session, obj) != 0) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }

    return CKR_OK;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_VerifyRecoverInit(CK_SESSION_HANDLE hSession,
                          CK_MECHANISM_PTR pMechanism,
                          CK_OBJECT_HANDLE hKey)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_VerifyRecoverInit(hSession, pMechanism, hKey);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Verify the signature where the data is recovered from the signature.
 *
 * @param  hSession        [in]      Handle of session.
 * @param  pSignature      [in]      Signature data.
 * @param  ulSignatureLen  [in]      Length of signature in bytes.
 * @param  pData           [in]      Buffer to hold data that was verified.
 * @param  ulDataLen       [in,out]  On in, length of buffer in bytes.
 *                                   On out, length of data in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pSignature or pulDataLen is NULL, or
 *          ulSignatureLen is 0.
 *          CKR_OPERATION_NOT_INITIALIZED when C_VerifyInit has not been
 *          successfully called.
 *          CKR_SIGNATURE_LEN_RANGE when the signature is not the modulus
 *          length.
 *          CKR_BUFFER_TOO_SMALL when pData is too small; *pulDataLen is set to
 *          the recovered data length and the operation stays active.
 *          CKR_SIGNATURE_INVALID when the signature does not verify.
 *          CKR_FUNCTION_FAILED when verification fails.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_VerifyRecover(CK_SESSION_HANDLE hSession,
                                  CK_BYTE_PTR pSignature,
                                  CK_ULONG ulSignatureLen, CK_BYTE_PTR pData,
                                  CK_ULONG_PTR pulDataLen)
{
    WP11_Session* session;
#if !defined(NO_RSA) && defined(WC_RSA_DIRECT)
    int ret;
    WP11_Object* obj = NULL;
    word32 decDataLen;
    CK_MECHANISM_TYPE mechanism;
#endif
    CK_RV rv;

    WOLFPKCS11_ENTER("C_VerifyRecover");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulSignatureLen=%lu", (unsigned long)hSession, (unsigned long)ulSignatureLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_VerifyRecover", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_VerifyRecover", rv);
        return rv;
    }
    if (pSignature == NULL || ulSignatureLen == 0 || pulDataLen == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_VerifyRecover", rv);
        return rv;
    }

#if defined(NO_RSA) || !defined(WC_RSA_DIRECT)
    (void) pData;
    return CKR_MECHANISM_INVALID;
#else

    mechanism = WP11_Session_GetMechanism(session);
    WP11_Session_GetObject(session, &obj);

    if (obj == NULL) {
        return CKR_OPERATION_NOT_INITIALIZED;
    }

    /* Validate the mechanism and that a verify-recover operation has been
     * initialized before treating the active object as an RSA key. The active
     * object pointer is also set by other *Init functions, so these checks must
     * happen before WP11_Rsa_KeyLen dereferences obj as an RSA key. */
    switch (mechanism) {
        case CKM_RSA_PKCS:
            if (!WP11_Session_IsOpInitialized(session,
                WP11_INIT_RSA_PKCS_VERIFY_RECOVER))
                return CKR_OPERATION_NOT_INITIALIZED;
            break;
        case CKM_RSA_X_509:
            if (!WP11_Session_IsOpInitialized(session,
                WP11_INIT_RSA_X_509_VERIFY_RECOVER))
                return CKR_OPERATION_NOT_INITIALIZED;
            break;
        default:
            return CKR_OPERATION_NOT_INITIALIZED;
    }
    if (WP11_Object_GetType(obj) != CKK_RSA)
        return CKR_KEY_TYPE_INCONSISTENT;

    decDataLen = WP11_Rsa_KeyLen(obj);
    if (decDataLen == 0) {
        WP11_Session_AbortOp(session);
        return CKR_FUNCTION_FAILED;
    }
    if (pData == NULL) {
        *pulDataLen = decDataLen;
        return CKR_OK;
    }
    if (ulSignatureLen != (CK_ULONG)decDataLen) {
        WP11_Session_AbortOp(session);
        return CKR_SIGNATURE_LEN_RANGE;
    }

    ret = WP11_Rsa_Verify_Recover(mechanism, pSignature, decDataLen, pData,
                                  pulDataLen, obj);
    if (ret == CKR_BUFFER_TOO_SMALL)
        return CKR_BUFFER_TOO_SMALL;

    WP11_Session_SetOpInitialized(session, 0);
    return ret;
#endif
}

/* Logout must not free an object this call may still be using. */
CK_RV C_VerifyRecover(CK_SESSION_HANDLE hSession,
                      CK_BYTE_PTR pSignature, CK_ULONG ulSignatureLen,
                      CK_BYTE_PTR pData, CK_ULONG_PTR pulDataLen)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_VerifyRecover(hSession, pSignature, ulSignatureLen, pData,
                              pulDataLen);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Continue digesting and encrypting multi-part data.
 *
 * @param  hSession             [in]      Handle of session.
 * @param  pPart                [in]      Data to digest and encrypt.
 * @param  ulPartLen            [in]      Length of data in bytes.
 * @param  pEncryptedPart       [out]     Buffer to hold encrypted data.
 *                                        NULL indicates length required.
 * @param  pulEncryptedPartLen  [in,out]  On in, length of buffer in bytes.
 *                                        On out, length of encrypted data in
 *                                        bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pPart or pulEncryptedPartLen is NULL or
 *          ulPartLen is 0.
 *          CKR_FUNCTION_NOT_SUPPORTED otherwise.
 */
CK_RV C_DigestEncryptUpdate(CK_SESSION_HANDLE hSession,
                            CK_BYTE_PTR pPart, CK_ULONG ulPartLen,
                            CK_BYTE_PTR pEncryptedPart,
                            CK_ULONG_PTR pulEncryptedPartLen)
{
    WP11_Session* session;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_DigestEncryptUpdate");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulPartLen=%lu", (unsigned long)hSession, (unsigned long)ulPartLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_DigestEncryptUpdate", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_DigestEncryptUpdate", rv);
        return rv;
    }
    if (pPart == NULL || ulPartLen == 0 || pulEncryptedPartLen == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_DigestEncryptUpdate", rv);
        return rv;
    }

    (void)pEncryptedPart;

    rv = CKR_FUNCTION_NOT_SUPPORTED;
    WOLFPKCS11_LEAVE("C_DigestEncryptUpdate", rv);
    return rv;
}

/**
 * Continue decrypting and digesting multi-part data.
 *
 * @param  hSession            [in]      Handle of session.
 * @param  pEncryptedPart      [in]      Data to decrypt and digest.
 * @param  ulEncryptedPartLen  [in]      Length of data in bytes.
 * @param  pPart               [out]     Buffer to hold decrypted data.
 *                                       NULL indicates length required.
 * @param  pulPartLen          [in,out]  On in, length of buffer in bytes.
 *                                       On out, length of decrypted data in
 *                                       bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pEncryptedPart or pulPartLen is NULL or
 *          ulEncryptedPartLen is 0.
 *          CKR_FUNCTION_NOT_SUPPORTED otherwise.
 */
CK_RV C_DecryptDigestUpdate(CK_SESSION_HANDLE hSession,
                            CK_BYTE_PTR pEncryptedPart,
                            CK_ULONG ulEncryptedPartLen,
                            CK_BYTE_PTR pPart, CK_ULONG_PTR pulPartLen)
{
    WP11_Session* session;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_DecryptDigestUpdate");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulEncryptedPartLen=%lu", (unsigned long)hSession, (unsigned long)ulEncryptedPartLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_DecryptDigestUpdate", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_DecryptDigestUpdate", rv);
        return rv;
    }
    if (pEncryptedPart == NULL || ulEncryptedPartLen == 0 ||
                                                           pulPartLen == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_DecryptDigestUpdate", rv);
        return rv;
    }

    (void)pPart;

    rv = CKR_FUNCTION_NOT_SUPPORTED;
    WOLFPKCS11_LEAVE("C_DecryptDigestUpdate", rv);
    return rv;
}

/**
 * Continue signing and encrypting multi-part data.
 *
 * @param  hSession             [in]      Handle of session.
 * @param  pPart                [in]      Data to sign and encrypt.
 * @param  ulPartLen            [in]      Length of data in bytes.
 * @param  pEncryptedPart       [out]     Buffer to hold encrypted data.
 *                                        NULL indicates length required.
 * @param  pulEncryptedPartLen  [in,out]  On in, length of buffer in bytes.
 *                                        On out, length of encrypted data in
 *                                        bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pPart or pulEncryptedPartLen is NULL or
 *          ulPartLen is 0.
 *          CKR_FUNCTION_NOT_SUPPORTED otherwise.
 */
CK_RV C_SignEncryptUpdate(CK_SESSION_HANDLE hSession,
                          CK_BYTE_PTR pPart, CK_ULONG ulPartLen,
                          CK_BYTE_PTR pEncryptedPart,
                          CK_ULONG_PTR pulEncryptedPartLen)
{
    WP11_Session* session;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_SignEncryptUpdate");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulPartLen=%lu", (unsigned long)hSession, (unsigned long)ulPartLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_SignEncryptUpdate", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_SignEncryptUpdate", rv);
        return rv;
    }
    if (pPart == NULL || ulPartLen == 0 || pulEncryptedPartLen == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_SignEncryptUpdate", rv);
        return rv;
    }

    (void)pEncryptedPart;

    rv = CKR_FUNCTION_NOT_SUPPORTED;
    WOLFPKCS11_LEAVE("C_SignEncryptUpdate", rv);
    return rv;
}

/**
 * Continue decrypting and verify multi-part data.
 *
 * @param  hSession            [in]      Handle of session.
 * @param  pEncryptedPart      [in]      Data to decrypt and verify.
 * @param  ulEncryptedPartLen  [in]      Length of data in bytes.
 * @param  pPart               [out]     Buffer to hold decrypted data.
 *                                       NULL indicates length required.
 * @param  pulPartLen          [in,out]  On in, length of buffer in bytes.
 *                                       On out, length of decrypted data in
 *                                       bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pEncryptedPart or pulPartLen is NULL or
 *          ulEncryptedPartLen is 0.
 *          CKR_FUNCTION_NOT_SUPPORTED otherwise.
 */
CK_RV C_DecryptVerifyUpdate(CK_SESSION_HANDLE hSession,
                            CK_BYTE_PTR pEncryptedPart,
                            CK_ULONG ulEncryptedPartLen,
                            CK_BYTE_PTR pPart, CK_ULONG_PTR pulPartLen)
{
    WP11_Session* session;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_DecryptVerifyUpdate");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulEncryptedPartLen=%lu", (unsigned long)hSession, (unsigned long)ulEncryptedPartLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_DecryptVerifyUpdate", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_DecryptVerifyUpdate", rv);
        return rv;
    }
    if (pEncryptedPart == NULL || ulEncryptedPartLen == 0 ||
                                                           pulPartLen == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_DecryptVerifyUpdate", rv);
        return rv;
    }

    (void)pPart;

    rv = CKR_FUNCTION_NOT_SUPPORTED;
    WOLFPKCS11_LEAVE("C_DecryptVerifyUpdate", rv);
    return rv;
}

/**
 * Generate a symmetric key into a new key object.
 *
 * @param  hSession    [in]   Handle of session.
 * @param  pMechanism  [in]   Type of operation to perform with parameters.
 * @param  pTemplate   [in]   Array of attributes to create key object with.
 * @param  ulCount     [in]   Count of array elements.
 * @param  phKey       [out]  Handle to new key object.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pMechanism, pTemplate or phKey is NULL, or
 *          ulCount is more than INT_MAX.
 *          CKR_MECHANISM_PARAM_INVALID when mechanism's parameters are not
 *          valid for the operation.
 *          CKR_ATTRIBUTE_VALUE_INVALID when attribute value is not valid for
 *          data type.
 *          CKR_TEMPLATE_INCONSISTENT when the template names a class or key
 *          type other than the generated key's, or gives a CKA_VALUE.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when setting an attribute fails.
 *          CKR_MECHANISM_INVALID when the mechanism is not supported with this
 *          type of operation.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_GenerateKey(CK_SESSION_HANDLE hSession,
                                CK_MECHANISM_PTR pMechanism,
                                CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                                CK_OBJECT_HANDLE_PTR phKey)
{
    CK_RV rv = CKR_OK;
    WP11_Session* session = NULL;
    WP11_Object* key = NULL;
    CK_KEY_TYPE keyType;

    WOLFPKCS11_ENTER("C_GenerateKey");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulCount=%lu", (unsigned long)hSession, (unsigned long)ulCount);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_GenerateKey", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_GenerateKey", rv);
        return rv;
    }
    /* The template is walked with an int index. */
    if (pMechanism == NULL || pTemplate == NULL || phKey == NULL ||
            ulCount > (CK_ULONG)INT_MAX) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_GenerateKey", rv);
        return rv;
    }
    /* Only require R/W session for token objects */
    if (!WP11_Session_IsRW(session)) {
        CK_ATTRIBUTE* tokenAttr = NULL;
        FindAttributeType(pTemplate, ulCount, CKA_TOKEN, &tokenAttr);
        if (tokenAttr != NULL) {
            if (tokenAttr->pValue == NULL ||
                tokenAttr->ulValueLen != sizeof(CK_BBOOL)) {
                rv = CKR_ATTRIBUTE_VALUE_INVALID;
                WOLFPKCS11_LEAVE("C_GenerateKey", rv);
                return rv;
            }
            if (*(CK_BBOOL*)tokenAttr->pValue == CK_TRUE) {
                rv = CKR_SESSION_READ_ONLY;
                WOLFPKCS11_LEAVE("C_GenerateKey", rv);
                return rv;
            }
        }
    }

    /* C_GenerateKey always produces a secret key, even when the template
     * omits CKA_CLASS - pass the implied class so the spec-default
     * CKA_PRIVATE=CK_TRUE still gates login. */
    WP11_Session_NoteLogin(session);
    rv = CheckPrivateLogin(session, pTemplate, ulCount, CKO_SECRET_KEY);
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_GenerateKey", rv);
        return rv;
    }

    switch (pMechanism->mechanism) {
#ifndef NO_AES
        case CKM_AES_KEY_GEN:
            keyType = CKK_AES;
            break;
#endif
#ifdef WOLFPKCS11_HKDF
        case CKM_HKDF_KEY_GEN:
            keyType = CKK_HKDF;
            break;
#endif
        case CKM_GENERIC_SECRET_KEY_GEN:
            keyType = CKK_GENERIC_SECRET;
            break;
#ifndef NO_HMAC
        case CKM_PKCS5_PBKD2:
            {
                CK_ATTRIBUTE *keyTypeAttr = NULL;
                keyType = CKK_GENERIC_SECRET;
                FindAttributeType(pTemplate, ulCount, CKA_KEY_TYPE, &keyTypeAttr);
                if (keyTypeAttr != NULL && keyTypeAttr->pValue != NULL &&
                    keyTypeAttr->ulValueLen == sizeof(CK_ULONG)) {
                    CK_KEY_TYPE templateKeyType = *(CK_KEY_TYPE*)keyTypeAttr->pValue;
                    if (templateKeyType == CKK_AES ||
                        templateKeyType == CKK_HKDF) {
                        keyType = templateKeyType;
                    }
                }
            }
            break;
#ifdef WOLFPKCS11_NSS
        case CKM_NSS_PKCS12_PBE_SHA224_HMAC_KEY_GEN:
        case CKM_NSS_PKCS12_PBE_SHA256_HMAC_KEY_GEN:
        case CKM_NSS_PKCS12_PBE_SHA384_HMAC_KEY_GEN:
        case CKM_NSS_PKCS12_PBE_SHA512_HMAC_KEY_GEN:
            keyType = CKK_GENERIC_SECRET;
            break;
#endif
#endif
        default:
            rv = CKR_MECHANISM_INVALID;
            break;
    }

    if (rv == CKR_OK) {
        int idx;

        /* C_GenerateKey always yields a secret key of the mechanism-implied
         * type. Reject a template that names a different class or key type,
         * or supplies a value, rather than letting it override the generated
         * object. Every occurrence is checked because a later duplicate would
         * otherwise be applied by SetAttributeValue. The count is bounded to
         * int as elsewhere so a caller-supplied length cannot drive an
         * over-read. */
        for (idx = 0; idx < (int)ulCount && rv == CKR_OK; idx++) {
            CK_ATTRIBUTE* attr = &pTemplate[idx];

            if (attr->type == CKA_CLASS) {
                if (attr->pValue == NULL ||
                        attr->ulValueLen != sizeof(CK_OBJECT_CLASS))
                    rv = CKR_ATTRIBUTE_VALUE_INVALID;
                else if (*(CK_OBJECT_CLASS*)attr->pValue != CKO_SECRET_KEY)
                    rv = CKR_TEMPLATE_INCONSISTENT;
            }
            else if (attr->type == CKA_KEY_TYPE) {
                if (attr->pValue == NULL ||
                        attr->ulValueLen != sizeof(CK_KEY_TYPE))
                    rv = CKR_ATTRIBUTE_VALUE_INVALID;
                else if (*(CK_KEY_TYPE*)attr->pValue != keyType)
                    rv = CKR_TEMPLATE_INCONSISTENT;
            }
            /* The mechanism makes the key value. */
            else if (attr->type == CKA_VALUE) {
                rv = CKR_TEMPLATE_INCONSISTENT;
            }
        }
    }

    if (rv == CKR_OK) {
        CK_ATTRIBUTE *lenAttr = NULL;

#ifndef NO_HMAC
        /* PKCS#5 PBKDF2 key generation */
        if (pMechanism->mechanism == CKM_PKCS5_PBKD2) {
            CK_BYTE* derivedKey;
            CK_ULONG derivedKeyLen;
            WP11_Object* pbkdf2Key;
            unsigned char* secretKeyData[2] = { NULL, NULL };
            CK_ULONG secretKeyLen[2] = { 0, 0 };
            int ret;
            int hashType;
            CK_ULONG pwLen;
            CK_PKCS5_PBKD2_PARAMS2* params;

            CK_ULONG size1 = sizeof(CK_PKCS5_PBKD2_PARAMS2);
            CK_ULONG size2 = sizeof(CK_PKCS5_PBKD2_PARAMS);
            CK_ULONG paramLen = pMechanism->ulParameterLen;

            if (pMechanism->pParameter == NULL) {
                return CKR_MECHANISM_PARAM_INVALID;
            }

            /* Avoid a clang-tidy warning that we are comparing the same thing
             * on platforms where these two structs are the same size.
             */
            if (size1 != size2) {
                if (paramLen != size1 && paramLen != size2) {
                    return CKR_MECHANISM_PARAM_INVALID;
                }
            }
            else if (paramLen != size1) {
                return CKR_MECHANISM_PARAM_INVALID;
            }

            params = (CK_PKCS5_PBKD2_PARAMS2*)pMechanism->pParameter;

            if (params->saltSource != CKZ_SALT_SPECIFIED ||
                params->pSaltSourceData == NULL ||
                params->ulSaltSourceDataLen == 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }

            if (params->iterations == 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }

            /* Assume older pointer type if password is too long */
            if (params->ulPasswordLen > CK_PKCS5_PBKD2_PARAMS_MAX_PWD_LEN) {
                pwLen = *((CK_PKCS5_PBKD2_PARAMS*)
                    pMechanism->pParameter)->ulPasswordLen;
            }
            else {
                pwLen = params->ulPasswordLen;
            }

            switch (params->prf) {
#ifndef NO_SHA
                case CKP_PKCS5_PBKD2_HMAC_SHA1:
                    hashType = WC_SHA;
                    break;
#endif
#ifdef WOLFSSL_SHA224
                case CKP_PKCS5_PBKD2_HMAC_SHA224:
                    hashType = WC_SHA224;
                    break;
#endif
#ifndef NO_SHA256
                case CKP_PKCS5_PBKD2_HMAC_SHA256:
                    hashType = WC_SHA256;
                    break;
#endif
#ifdef WOLFSSL_SHA384
                case CKP_PKCS5_PBKD2_HMAC_SHA384:
                    hashType = WC_SHA384;
                    break;
#endif
#ifdef WOLFSSL_SHA512
                case CKP_PKCS5_PBKD2_HMAC_SHA512:
                    hashType = WC_SHA512;
                    break;
#ifndef WOLFSSL_NOSHA512_224
                case CKP_PKCS5_PBKD2_HMAC_SHA512_224:
                    hashType = WC_SHA512_224;
                    break;
#endif
#ifndef WOLFSSL_NOSHA512_256
                case CKP_PKCS5_PBKD2_HMAC_SHA512_256:
                    hashType = WC_SHA512_256;
                    break;
#endif
#endif
                default:
                    return CKR_MECHANISM_PARAM_INVALID;
            }

            /* Get desired key length from template */
            FindAttributeType(pTemplate, ulCount, CKA_VALUE_LEN, &lenAttr);
            if (lenAttr == NULL)
                return CKR_TEMPLATE_INCOMPLETE;
            if (lenAttr->pValue == NULL)
                return CKR_ATTRIBUTE_VALUE_INVALID;
            if (lenAttr->ulValueLen != sizeof(CK_ULONG))
                return CKR_ATTRIBUTE_VALUE_INVALID;
            derivedKeyLen = *(CK_ULONG*)lenAttr->pValue;
            if (derivedKeyLen == 0)
                return CKR_ATTRIBUTE_VALUE_INVALID;
            /* WP11_PBKDF2 takes int lengths; reject caller-controlled CK_ULONG
             * values that would silently truncate to word32 or become negative
             * on cast to int (Fenrir F-4313 class). */
            if (!CK_ULONG_FITS_WORD32(pwLen) ||
                !CK_ULONG_FITS_WORD32(params->ulSaltSourceDataLen) ||
                !CK_ULONG_FITS_WORD32(params->iterations) ||
                !CK_ULONG_FITS_WORD32(derivedKeyLen) ||
                pwLen > (CK_ULONG)0x7FFFFFFF ||
                params->ulSaltSourceDataLen > (CK_ULONG)0x7FFFFFFF ||
                params->iterations > (CK_ULONG)0x7FFFFFFF ||
                derivedKeyLen > (CK_ULONG)0x7FFFFFFF) {
                return CKR_MECHANISM_PARAM_INVALID;
            }

            derivedKey = (CK_BYTE*)XMALLOC(derivedKeyLen, NULL,
                DYNAMIC_TYPE_TMP_BUFFER);
            if (derivedKey == NULL)
                return CKR_HOST_MEMORY;

            ret = WP11_PBKDF2(derivedKey,
                             params->pPassword, (int)pwLen,
                             (const byte*)params->pSaltSourceData,
                             (int)params->ulSaltSourceDataLen,
                             (int)params->iterations,
                             (int)derivedKeyLen,
                             hashType, session);

            if (ret != 0) {
                wc_ForceZero(derivedKey, derivedKeyLen);
                XFREE(derivedKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                return CKR_FUNCTION_FAILED;
            }

            rv = NewObject(session, keyType, CKO_SECRET_KEY, pTemplate, ulCount,
                &pbkdf2Key);
            if (rv == CKR_OK) {
                /* Set the derived key material */
                secretKeyData[0] = (unsigned char*)&derivedKeyLen;
                secretKeyLen[0] = sizeof(CK_ULONG);
                secretKeyData[1] = derivedKey;
                secretKeyLen[1] = derivedKeyLen;

                ret = WP11_Object_SetSecretKey(pbkdf2Key, secretKeyData, secretKeyLen);
                if (ret == 0) {
                    WP11_Object_SetKeyGeneration(pbkdf2Key, pMechanism->mechanism);
                    rv = SetInitialStates(pbkdf2Key);
                } else {
                    rv = CKR_FUNCTION_FAILED;
                }
                if (rv == CKR_OK) {
                    rv = AddObject(session, pbkdf2Key, pTemplate, ulCount, phKey);
                }
                if (rv != CKR_OK) {
                    WP11_Object_Free(pbkdf2Key);
                }
            }

            wc_ForceZero(derivedKey, derivedKeyLen);
            XFREE(derivedKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);

            return rv;
        }
#ifdef WOLFPKCS11_NSS
        /* NSS PKCS#12 PBE requires parameters, others don't */
        else if (pMechanism->mechanism == CKM_NSS_PKCS12_PBE_SHA224_HMAC_KEY_GEN ||
            pMechanism->mechanism == CKM_NSS_PKCS12_PBE_SHA256_HMAC_KEY_GEN ||
            pMechanism->mechanism == CKM_NSS_PKCS12_PBE_SHA384_HMAC_KEY_GEN ||
            pMechanism->mechanism == CKM_NSS_PKCS12_PBE_SHA512_HMAC_KEY_GEN) {
            CK_BYTE* derivedKey;
            CK_ULONG derivedKeyLen;
            WP11_Object* pbeKey;
            unsigned char* secretKeyData[2] = { NULL, NULL };
            CK_ULONG secretKeyLen[2] = { 0, 0 };
            int ret;
            int hashType;
            CK_BYTE_PTR password = NULL;
            CK_ULONG passwordLen = 0;
            CK_BYTE_PTR salt = NULL;
            CK_ULONG saltLen = 0;
            CK_ULONG iterationCount = 0;
            CK_PBE_PARAMS* params;

            /* Determine hash type and key length based on mechanism */
            switch (pMechanism->mechanism) {
                case CKM_NSS_PKCS12_PBE_SHA224_HMAC_KEY_GEN:
                    hashType = WC_SHA224;
                    derivedKeyLen = WC_SHA224_DIGEST_SIZE;
                    break;
                case CKM_NSS_PKCS12_PBE_SHA256_HMAC_KEY_GEN:
                    hashType = WC_SHA256;
                    derivedKeyLen = WC_SHA256_DIGEST_SIZE;
                    break;
                case CKM_NSS_PKCS12_PBE_SHA384_HMAC_KEY_GEN:
                    hashType = WC_SHA384;
                    derivedKeyLen = WC_SHA384_DIGEST_SIZE;
                    break;
                case CKM_NSS_PKCS12_PBE_SHA512_HMAC_KEY_GEN:
                    hashType = WC_SHA512;
                    derivedKeyLen = WC_SHA512_DIGEST_SIZE;
                    break;
                default:
                    return CKR_MECHANISM_INVALID;
            }

            if (pMechanism->pParameter == NULL ||
                pMechanism->ulParameterLen != sizeof(CK_PBE_PARAMS)) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            params = (CK_PBE_PARAMS*)pMechanism->pParameter;
            password = params->pPassword;
            passwordLen = params->ulPasswordLen;
            salt = params->pSalt;
            saltLen = params->ulSaltLen;
            iterationCount = params->ulIteration;

            if (salt == NULL || saltLen == 0 ||
                iterationCount == 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            /* wc_PKCS12_PBKDF takes int lengths; reject CK_ULONG values that
             * would either silently truncate to word32 or become negative on
             * cast to int. */
            if (!CK_ULONG_FITS_WORD32(passwordLen) ||
                !CK_ULONG_FITS_WORD32(saltLen) ||
                !CK_ULONG_FITS_WORD32(iterationCount) ||
                passwordLen > (CK_ULONG)0x7FFFFFFF ||
                saltLen > (CK_ULONG)0x7FFFFFFF ||
                iterationCount > (CK_ULONG)0x7FFFFFFF) {
                return CKR_MECHANISM_PARAM_INVALID;
            }

            derivedKey = (CK_BYTE*)XMALLOC(derivedKeyLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (derivedKey == NULL)
                return CKR_HOST_MEMORY;

            ret = WP11_PKCS12_PBKDF(derivedKey, password, (int)passwordLen,
                                  salt, (int)saltLen, (int)iterationCount,
                                  (int)derivedKeyLen, hashType);

            if (ret != 0) {
                wc_ForceZero(derivedKey, derivedKeyLen);
                XFREE(derivedKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                return CKR_FUNCTION_FAILED;
            }

            /* Create the key object */
            rv = NewObject(session, keyType, CKO_SECRET_KEY, pTemplate, ulCount, &pbeKey);
            if (rv == CKR_OK) {
                /* Set the derived key material */
                secretKeyData[0] = (unsigned char*)&derivedKeyLen;
                secretKeyLen[0] = sizeof(CK_ULONG);
                secretKeyData[1] = derivedKey;
                secretKeyLen[1] = derivedKeyLen;

                ret = WP11_Object_SetSecretKey(pbeKey, secretKeyData, secretKeyLen);
                if (ret == 0) {
                    WP11_Object_SetKeyGeneration(pbeKey, pMechanism->mechanism);
                    rv = SetInitialStates(pbeKey);
                } else {
                    rv = CKR_FUNCTION_FAILED;
                }
                if (rv == CKR_OK) {
                    rv = AddObject(session, pbeKey, pTemplate, ulCount, phKey);
                }
                if (rv != CKR_OK) {
                    WP11_Object_Free(pbeKey);
                }
            }

            wc_ForceZero(derivedKey, derivedKeyLen);
            XFREE(derivedKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);

            return rv;
        }
#endif
#endif

        /* Standard key generation for non-PBE mechanisms */
        if (pMechanism->pParameter != NULL ||
                                          pMechanism->ulParameterLen != 0) {
            return CKR_MECHANISM_PARAM_INVALID;
        }

        FindAttributeType(pTemplate, ulCount, CKA_VALUE_LEN,
            &lenAttr);
        if (lenAttr == NULL)
            return CKR_TEMPLATE_INCOMPLETE;
        if (lenAttr->pValue == NULL)
            return CKR_ATTRIBUTE_VALUE_INVALID;
        if (lenAttr->ulValueLen != sizeof(CK_ULONG))
            return CKR_ATTRIBUTE_VALUE_INVALID;
        if (*(CK_ULONG*)lenAttr->pValue == 0)
            return CKR_ATTRIBUTE_VALUE_INVALID;


        rv = NewObject(session, keyType, CKO_SECRET_KEY, pTemplate, ulCount,
                       &key);
        if (rv == CKR_OK) {
            int ret = WP11_GenerateRandomKey(key,
                                             WP11_Session_GetSlot(session),
                                             pMechanism->mechanism);
            if (ret != 0) {
                rv = CKR_FUNCTION_FAILED;
            }
        }
        if (rv == CKR_OK)
            rv = SetInitialStates(key);
        if (rv == CKR_OK) {
            rv = AddObject(session, key, pTemplate, ulCount, phKey);
        }
        if (rv != CKR_OK && key != NULL) {
            WP11_Object_Free(key);
        }
    }

    return rv;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_GenerateKey(CK_SESSION_HANDLE hSession,
                    CK_MECHANISM_PTR pMechanism,
                    CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                    CK_OBJECT_HANDLE_PTR phKey)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_GenerateKey(hSession, pMechanism, pTemplate, ulCount, phKey);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}


/* Whether a template attribute gives a value of the key that comes from the
 * key material: CKA_VALUE of any key, an EC key's CKA_EC_POINT, or an RSA
 * key's CKA_MODULUS, CKA_PRIVATE_EXPONENT, CKA_PRIME_1, CKA_PRIME_2,
 * CKA_EXPONENT_1, CKA_EXPONENT_2 or CKA_COEFFICIENT. Key pair generation
 * computes these and C_UnwrapKey takes them from the wrapped key, so PKCS#11
 * does not allow them in either template. PKCS#11 gives an EC private key no
 * CKA_EC_POINT, but NSS sends an empty one on some private keys and
 * SetAttributeValue ignores it, so an empty one is allowed on a private key.
 * An RSA key's CKA_PUBLIC_EXPONENT is left to the caller: key pair generation
 * takes it from the template, an unwrap does not. */
static int IsKeyValueAttr(const CK_ATTRIBUTE* attr, CK_OBJECT_CLASS keyClass,
                          CK_KEY_TYPE keyType)
{
    switch (attr->type) {
        case CKA_VALUE:
            return 1;
        case CKA_EC_POINT:
            return keyType == CKK_EC && (keyClass == CKO_PUBLIC_KEY ||
                                         attr->ulValueLen != 0);
        case CKA_MODULUS:
        case CKA_PRIVATE_EXPONENT:
        case CKA_PRIME_1:
        case CKA_PRIME_2:
        case CKA_EXPONENT_1:
        case CKA_EXPONENT_2:
        case CKA_COEFFICIENT:
            return keyType == CKK_RSA;
        default:
            return 0;
    }
}

/* Reject a key-pair template whose CKA_CLASS or CKA_KEY_TYPE, in any position,
 * disagrees with the class and type the mechanism implies.
 *
 * Also reject a template that gives a value the mechanism computes (see
 * IsKeyValueAttr), which PKCS#11 does not allow for key generation. The
 * generated key replaces such a value, and a private part given on the public
 * template is left in the public key object. No key pair mechanism takes a
 * CKA_VALUE. */
static CK_RV CheckGenPairAttrs(CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                               CK_OBJECT_CLASS expectClass,
                               CK_KEY_TYPE expectType)
{
    int i;

    /* The caller bounds the count to INT_MAX, so the int index walks the
     * whole template. */
    for (i = 0; i < (int)ulCount; i++) {
        CK_ATTRIBUTE* attr = &pTemplate[i];

        switch (attr->type) {
            case CKA_CLASS:
                if (attr->pValue == NULL ||
                        attr->ulValueLen != sizeof(CK_OBJECT_CLASS))
                    return CKR_ATTRIBUTE_VALUE_INVALID;
                if (*(CK_OBJECT_CLASS*)attr->pValue != expectClass)
                    return CKR_TEMPLATE_INCONSISTENT;
                break;
            case CKA_KEY_TYPE:
                if (attr->pValue == NULL ||
                        attr->ulValueLen != sizeof(CK_KEY_TYPE))
                    return CKR_ATTRIBUTE_VALUE_INVALID;
                if (*(CK_KEY_TYPE*)attr->pValue != expectType)
                    return CKR_TEMPLATE_INCONSISTENT;
                break;
            default:
                if (IsKeyValueAttr(attr, expectClass, expectType))
                    return CKR_TEMPLATE_INCONSISTENT;
                break;
        }
    }

    return CKR_OK;
}

#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
/* True when the template holds the boolean attribute with the given value. */
static int StatefulTemplateHasBool(CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                                   CK_ATTRIBUTE_TYPE type, CK_BBOOL value)
{
    CK_ATTRIBUTE_PTR attr = NULL;

    FindAttributeType(pTemplate, ulCount, type, &attr);
    return attr != NULL && attr->pValue != NULL &&
           attr->ulValueLen == sizeof(CK_BBOOL) &&
           *(CK_BBOOL*)attr->pValue == value;
}

/* The private key must be a token object, so its state is stored, and
 * PKCS#11 makes it sensitive, not extractable and not copyable. */
static CK_RV StatefulKeyPairGenCheckPriv(CK_ATTRIBUTE_PTR pPrivateKeyTemplate,
                                    CK_ULONG ulPrivateKeyAttributeCount)
{
    CK_ATTRIBUTE* valueAttr = NULL;

    FindAttributeType(pPrivateKeyTemplate, ulPrivateKeyAttributeCount,
        CKA_VALUE, &valueAttr);
    if (valueAttr != NULL ||
            !StatefulTemplateHasBool(pPrivateKeyTemplate,
                ulPrivateKeyAttributeCount, CKA_TOKEN, CK_TRUE) ||
            StatefulTemplateHasBool(pPrivateKeyTemplate,
                ulPrivateKeyAttributeCount, CKA_COPYABLE, CK_TRUE) ||
            StatefulTemplateHasBool(pPrivateKeyTemplate,
                ulPrivateKeyAttributeCount, CKA_SENSITIVE, CK_FALSE) ||
            StatefulTemplateHasBool(pPrivateKeyTemplate,
                ulPrivateKeyAttributeCount, CKA_EXTRACTABLE, CK_TRUE)) {
        return CKR_TEMPLATE_INCONSISTENT;
    }
    return CKR_OK;
}

/* Builds whose private keys default to not sensitive or extractable still
 * get a protected stateful key. */
static CK_RV StatefulProtectPriv(WP11_Object* priv)
{
    CK_BBOOL trueVal = CK_TRUE;
    CK_BBOOL falseVal = CK_FALSE;

    if (WP11_Object_SetAttr(priv, CKA_SENSITIVE, &trueVal,
            sizeof(trueVal)) != 0 ||
            WP11_Object_SetAttr(priv, CKA_EXTRACTABLE, &falseVal,
            sizeof(falseVal)) != 0) {
        return CKR_FUNCTION_FAILED;
    }
    return CKR_OK;
}
#endif /* WOLFPKCS11_STATEFUL_SIG_PRIVATE */

#ifdef WOLFPKCS11_LMS_PRIVATE
/* Read a CKA_HSS_LMS_TYPES or CKA_HSS_LMOTS_TYPES list from the private key
 * template. wolfSSL uses one type for every level, so all entries must match.
 *
 * @return  CKR_TEMPLATE_INCOMPLETE when the attribute is absent.
 * @return  CKR_ATTRIBUTE_VALUE_INVALID when the list does not have one entry
 *          per level or its entries differ.
 * @return  CKR_OK on success.
 */
static CK_RV HssFindGenTypes(CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                             CK_ATTRIBUTE_TYPE type, CK_ULONG levels,
                             CK_ULONG* value)
{
    CK_ATTRIBUTE_PTR attr = NULL;
    CK_ULONG entry;
    CK_ULONG i;

    FindAttributeType(pTemplate, ulCount, type, &attr);
    if (attr == NULL)
        return CKR_TEMPLATE_INCOMPLETE;
    if (attr->pValue == NULL || attr->ulValueLen != levels * sizeof(CK_ULONG))
        return CKR_ATTRIBUTE_VALUE_INVALID;
    XMEMCPY(value, attr->pValue, sizeof(CK_ULONG));
    for (i = 1; i < levels; i++) {
        XMEMCPY(&entry, (byte*)attr->pValue + i * sizeof(CK_ULONG),
                sizeof(entry));
        if (entry != *value)
            return CKR_ATTRIBUTE_VALUE_INVALID;
    }
    return CKR_OK;
}

/* Collect CKA_HSS_LEVELS and the per-level type lists from the private key
 * template; the public key takes its HSS attributes from the generated key.
 *
 * @return  CKR_TEMPLATE_INCOMPLETE when an attribute is absent.
 * @return  CKR_TEMPLATE_INCONSISTENT when an HSS attribute is on the wrong
 *          template.
 * @return  CKR_ATTRIBUTE_VALUE_INVALID when one has no value or a bad length,
 *          the levels are out of range, or the per-level types differ.
 * @return  CKR_OK on success.
 */
static CK_RV HssKeyPairGenParams(CK_ATTRIBUTE_PTR pPublicKeyTemplate,
                                 CK_ULONG ulPublicKeyAttributeCount,
                                 CK_ATTRIBUTE_PTR pPrivateKeyTemplate,
                                 CK_ULONG ulPrivateKeyAttributeCount,
                                 CK_ULONG* levels, CK_LMS_TYPE* lmsType,
                                 CK_LMOTS_TYPE* lmotsType)
{
    static const CK_ATTRIBUTE_TYPE hssTypes[] = {
        CKA_HSS_LMS_TYPE, CKA_HSS_LMOTS_TYPE,
        CKA_HSS_LEVELS, CKA_HSS_LMS_TYPES, CKA_HSS_LMOTS_TYPES
    };
    CK_ATTRIBUTE_PTR attr = NULL;
    CK_RV rv = CKR_OK;
    size_t i;

    for (i = 0; i < sizeof(hssTypes) / sizeof(*hssTypes); i++) {
        FindAttributeType(pPublicKeyTemplate, ulPublicKeyAttributeCount,
                          hssTypes[i], &attr);
        if (attr != NULL)
            return CKR_TEMPLATE_INCONSISTENT;
    }
    for (i = 0; i < 2; i++) {
        FindAttributeType(pPrivateKeyTemplate, ulPrivateKeyAttributeCount,
                          hssTypes[i], &attr);
        if (attr != NULL)
            return CKR_TEMPLATE_INCONSISTENT;
    }

    FindAttributeType(pPrivateKeyTemplate, ulPrivateKeyAttributeCount,
                      CKA_HSS_LEVELS, &attr);
    if (attr == NULL)
        return CKR_TEMPLATE_INCOMPLETE;
    if (attr->pValue == NULL || attr->ulValueLen != sizeof(CK_ULONG))
        return CKR_ATTRIBUTE_VALUE_INVALID;
    *levels = *(CK_ULONG*)attr->pValue;
    if (*levels < 1 || *levels > (CK_ULONG)LMS_MAX_LEVELS)
        return CKR_ATTRIBUTE_VALUE_INVALID;

    rv = HssFindGenTypes(pPrivateKeyTemplate, ulPrivateKeyAttributeCount,
                         CKA_HSS_LMS_TYPES, *levels, lmsType);
    if (rv == CKR_OK) {
        rv = HssFindGenTypes(pPrivateKeyTemplate, ulPrivateKeyAttributeCount,
                             CKA_HSS_LMOTS_TYPES, *levels, lmotsType);
    }
    return rv;
}

/* Copy of the private key template without the HSS parameters, which the new
 * key cannot check before it is generated. */
static CK_RV HssStripGenParams(CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                               CK_ATTRIBUTE_PTR* out, CK_ULONG* outCount)
{
    CK_ULONG i;
    CK_ULONG n = 0;

    *out = (CK_ATTRIBUTE_PTR)XMALLOC((ulCount + 1) * sizeof(CK_ATTRIBUTE),
                                     NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (*out == NULL)
        return CKR_HOST_MEMORY;
    for (i = 0; i < ulCount; i++) {
        if (pTemplate[i].type != CKA_HSS_LEVELS &&
                pTemplate[i].type != CKA_HSS_LMS_TYPES &&
                pTemplate[i].type != CKA_HSS_LMOTS_TYPES) {
            (*out)[n++] = pTemplate[i];
        }
    }
    *outCount = n;
    return CKR_OK;
}
#endif /* WOLFPKCS11_LMS_PRIVATE */

#ifdef WOLFPKCS11_XMSS_PRIVATE
/* CKA_PARAMETER_SET may be on either keygen template, but must agree when on
 * both. */
static CK_RV XmssFindGenAttr(CK_ATTRIBUTE_PTR pPublicKeyTemplate,
                             CK_ULONG ulPublicKeyAttributeCount,
                             CK_ATTRIBUTE_PTR pPrivateKeyTemplate,
                             CK_ULONG ulPrivateKeyAttributeCount,
                             CK_ATTRIBUTE_TYPE type, CK_ULONG* value)
{
    CK_ATTRIBUTE_PTR pubAttr = NULL;
    CK_ATTRIBUTE_PTR privAttr = NULL;

    FindAttributeType(pPublicKeyTemplate, ulPublicKeyAttributeCount, type,
                      &pubAttr);
    FindAttributeType(pPrivateKeyTemplate, ulPrivateKeyAttributeCount, type,
                      &privAttr);
    if (pubAttr == NULL && privAttr == NULL)
        return CKR_TEMPLATE_INCOMPLETE;
    if ((pubAttr != NULL && (pubAttr->pValue == NULL ||
            pubAttr->ulValueLen != sizeof(CK_ULONG))) ||
        (privAttr != NULL && (privAttr->pValue == NULL ||
            privAttr->ulValueLen != sizeof(CK_ULONG)))) {
        return CKR_ATTRIBUTE_VALUE_INVALID;
    }
    if (pubAttr != NULL && privAttr != NULL &&
            *(CK_ULONG*)pubAttr->pValue != *(CK_ULONG*)privAttr->pValue) {
        return CKR_TEMPLATE_INCONSISTENT;
    }
    *value = *(CK_ULONG*)(pubAttr != NULL ? pubAttr : privAttr)->pValue;
    return CKR_OK;
}
#endif /* WOLFPKCS11_XMSS_PRIVATE */

#if defined(WOLFPKCS11_MLDSA) || defined(WOLFPKCS11_MLKEM)
static CK_RV MlKeyPairGenCheck(CK_ATTRIBUTE_PTR pPublicKeyTemplate,
                               CK_ULONG ulPublicKeyAttributeCount,
                               CK_ATTRIBUTE_PTR pPrivateKeyTemplate,
                               CK_ULONG ulPrivateKeyAttributeCount,
                               CK_ATTRIBUTE_PTR* paramSet)
{
    CK_ATTRIBUTE_PTR pubAttr = NULL;
    CK_ATTRIBUTE_PTR privAttr = NULL;

    FindAttributeType(pPrivateKeyTemplate, ulPrivateKeyAttributeCount,
                      CKA_SEED, &privAttr);
    if (privAttr != NULL)
        return CKR_TEMPLATE_INCONSISTENT;
    FindAttributeType(pPrivateKeyTemplate, ulPrivateKeyAttributeCount,
                      CKA_VALUE, &privAttr);
    FindAttributeType(pPublicKeyTemplate, ulPublicKeyAttributeCount,
                      CKA_VALUE, &pubAttr);
    if (pubAttr != NULL || privAttr != NULL)
        return CKR_TEMPLATE_INCONSISTENT;

    FindAttributeType(pPublicKeyTemplate, ulPublicKeyAttributeCount,
                      CKA_PARAMETER_SET, &pubAttr);
    if (pubAttr == NULL)
        return CKR_TEMPLATE_INCOMPLETE;
    FindAttributeType(pPrivateKeyTemplate, ulPrivateKeyAttributeCount,
                      CKA_PARAMETER_SET, &privAttr);
    if (pubAttr->pValue == NULL || pubAttr->ulValueLen != sizeof(CK_ULONG) ||
        (privAttr != NULL && (privAttr->pValue == NULL ||
            privAttr->ulValueLen != sizeof(CK_ULONG)))) {
        return CKR_ATTRIBUTE_VALUE_INVALID;
    }
    if (privAttr != NULL &&
            *(CK_ULONG*)privAttr->pValue != *(CK_ULONG*)pubAttr->pValue) {
        return CKR_TEMPLATE_INCONSISTENT;
    }

    *paramSet = pubAttr;
    return CKR_OK;
}
#endif

/**
 * Generate a public/private key pair into new key objects.
 *
 * @param  hSession                    [in]   Handle of session.
 * @param  pMechanism                  [in]   Type of operation to perform with
 *                                            parameters.
 * @param  pPublicKeyTemplate          [in]   Array of attributes to create
 *                                            public key object with.
 * @param  ulPublicKeyAttributeCount   [in]   Count of public key attributes in
 *                                            the array.
 * @param  pPrivateKeyTemplate         [in]   Array of attributes to create
 *                                            private key object with.
 * @param  ulPrivateKeyAttributeCount  [in]   Count of private key attributes in
 *                                            the array.
 * @param  phPublicKey                 [out]  Handle to new public key object.
 * @param  phPrivateKey                [out]  Handle to new private key object.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pMechanism, pPublicKeyTemplate,
 *          pPrivateKeyTemplate, phPublicKey or phPrivateKey is NULL, or
 *          ulPublicKeyAttributeCount or ulPrivateKeyAttributeCount is more
 *          than INT_MAX.
 *          CKR_MECHANISM_PARAM_INVALID when mechanism's parameters are not
 *          valid for the operation.
 *          CKR_ATTRIBUTE_VALUE_INVALID when attribute value is not valid for
 *          data type.
 *          CKR_TEMPLATE_INCONSISTENT when a template names a class or key
 *          type other than the generated key's, or gives a value the
 *          mechanism computes: CKA_VALUE, an EC key's CKA_EC_POINT (other
 *          than an empty one on the private key), or an RSA key's
 *          CKA_MODULUS, CKA_PRIVATE_EXPONENT, CKA_PRIME_1, CKA_PRIME_2,
 *          CKA_EXPONENT_1, CKA_EXPONENT_2 or CKA_COEFFICIENT.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when setting an attribute fails.
 *          CKR_MECHANISM_INVALID when the mechanism is not supported with this
 *          type of operation.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_GenerateKeyPair(CK_SESSION_HANDLE hSession,
                                    CK_MECHANISM_PTR pMechanism,
                                    CK_ATTRIBUTE_PTR pPublicKeyTemplate,
                                    CK_ULONG ulPublicKeyAttributeCount,
                                    CK_ATTRIBUTE_PTR pPrivateKeyTemplate,
                                    CK_ULONG ulPrivateKeyAttributeCount,
                                    CK_OBJECT_HANDLE_PTR phPublicKey,
                                    CK_OBJECT_HANDLE_PTR phPrivateKey)
{
    int ret;
    CK_RV rv = CKR_OK;
    WP11_Session* session = NULL;
    WP11_Object* pub = NULL;
    WP11_Object* priv = NULL;
    CK_ATTRIBUTE* reqAttr = NULL;
    CK_KEY_TYPE pairType = 0;
    int knownMech = 1;

    WOLFPKCS11_ENTER("C_GenerateKeyPair");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulPublicKeyAttributeCount=%lu, ulPrivateKeyAttributeCount=%lu", (unsigned long)hSession, (unsigned long)ulPublicKeyAttributeCount, (unsigned long)ulPrivateKeyAttributeCount);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_GenerateKeyPair", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_GenerateKeyPair", rv);
        return rv;
    }
    /* The templates are walked with an int index. */
    if (pMechanism == NULL || pPublicKeyTemplate == NULL ||
                           pPrivateKeyTemplate == NULL || phPublicKey == NULL ||
                           phPrivateKey == NULL ||
                           ulPublicKeyAttributeCount > (CK_ULONG)INT_MAX ||
                           ulPrivateKeyAttributeCount > (CK_ULONG)INT_MAX) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_GenerateKeyPair", rv);
        return rv;
    }
    /* Only require R/W session for token objects. Each template must be
     * inspected independently — a public template with CKA_TOKEN=FALSE must
     * not mask a private template requesting CKA_TOKEN=TRUE. */
    if (!WP11_Session_IsRW(session)) {
        CK_ATTRIBUTE_PTR tpls[2] = { pPublicKeyTemplate, pPrivateKeyTemplate };
        CK_ULONG counts[2] = { ulPublicKeyAttributeCount,
                                ulPrivateKeyAttributeCount };
        int i;
        for (i = 0; i < 2; i++) {
            CK_ATTRIBUTE* tokenAttr = NULL;
            FindAttributeType(tpls[i], counts[i], CKA_TOKEN, &tokenAttr);
            if (tokenAttr == NULL)
                continue;
            if (tokenAttr->pValue == NULL ||
                tokenAttr->ulValueLen != sizeof(CK_BBOOL)) {
                rv = CKR_ATTRIBUTE_VALUE_INVALID;
                WOLFPKCS11_LEAVE("C_GenerateKeyPair", rv);
                return rv;
            }
            if (*(CK_BBOOL*)tokenAttr->pValue == CK_TRUE) {
                rv = CKR_SESSION_READ_ONLY;
                WOLFPKCS11_LEAVE("C_GenerateKeyPair", rv);
                return rv;
            }
        }
    }

    /* Each template's API-implied class lets the helper detect the
     * spec-default CKA_PRIVATE=CK_TRUE for the private arm even when
     * the template omits CKA_CLASS. An explicit CKA_PRIVATE=TRUE in the
     * public template is still flagged because the helper consults the
     * template attribute first. */
    WP11_Session_NoteLogin(session);
    rv = CheckPrivateLogin(session, pPublicKeyTemplate,
                           ulPublicKeyAttributeCount, CKO_PUBLIC_KEY);
    if (rv == CKR_OK) {
        rv = CheckPrivateLogin(session, pPrivateKeyTemplate,
                               ulPrivateKeyAttributeCount, CKO_PRIVATE_KEY);
    }
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_GenerateKeyPair", rv);
        return rv;
    }

    /* Reject a template whose class or key type contradicts the mechanism
     * before any object is constructed. */
    switch (pMechanism->mechanism) {
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
        case CKM_RSA_PKCS_KEY_PAIR_GEN:
            pairType = CKK_RSA;
            break;
#endif
#ifdef HAVE_ECC
        case CKM_EC_KEY_PAIR_GEN:
            pairType = CKK_EC;
            break;
#endif
#ifdef WOLFPKCS11_MLDSA
        case CKM_ML_DSA_KEY_PAIR_GEN:
            pairType = CKK_ML_DSA;
            break;
#endif
#ifdef WOLFPKCS11_MLKEM
        case CKM_ML_KEM_KEY_PAIR_GEN:
            pairType = CKK_ML_KEM;
            break;
#endif
#ifndef NO_DH
        case CKM_DH_PKCS_KEY_PAIR_GEN:
            pairType = CKK_DH;
            break;
#endif
#ifdef WOLFPKCS11_LMS_PRIVATE
        case CKM_HSS_KEY_PAIR_GEN:
            pairType = CKK_HSS;
            break;
#endif
#ifdef WOLFPKCS11_XMSS_PRIVATE
        case CKM_XMSS_KEY_PAIR_GEN:
            pairType = CKK_XMSS;
            break;
        case CKM_XMSSMT_KEY_PAIR_GEN:
            pairType = CKK_XMSSMT;
            break;
#endif
        default:
            knownMech = 0;
            break;
    }
    if (knownMech) {
        rv = CheckGenPairAttrs(pPublicKeyTemplate, ulPublicKeyAttributeCount,
                               CKO_PUBLIC_KEY, pairType);
        if (rv == CKR_OK) {
            rv = CheckGenPairAttrs(pPrivateKeyTemplate,
                                   ulPrivateKeyAttributeCount, CKO_PRIVATE_KEY,
                                   pairType);
        }
        if (rv != CKR_OK) {
            WOLFPKCS11_LEAVE("C_GenerateKeyPair", rv);
            return rv;
        }
    }

    switch (pMechanism->mechanism) {
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
        case CKM_RSA_PKCS_KEY_PAIR_GEN:
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }

            /* CKA_MODULUS_BITS is required to size the RSA key. */
            FindAttributeType(pPublicKeyTemplate, ulPublicKeyAttributeCount,
                              CKA_MODULUS_BITS, &reqAttr);
            if (reqAttr == NULL)
                return CKR_TEMPLATE_INCOMPLETE;
            if (reqAttr->pValue != NULL &&
                    reqAttr->ulValueLen == sizeof(CK_ULONG) &&
                    *(CK_ULONG*)reqAttr->pValue < (CK_ULONG)RSA_MIN_SIZE)
                return CKR_ATTRIBUTE_VALUE_INVALID;

            *phPublicKey = *phPrivateKey = CK_INVALID_HANDLE;

            rv = NewObject(session, CKK_RSA, CKO_PUBLIC_KEY, pPublicKeyTemplate,
                           ulPublicKeyAttributeCount, &pub);
            if (rv == CKR_OK) {
                rv = NewObject(session, CKK_RSA, CKO_PRIVATE_KEY,
                                pPrivateKeyTemplate, ulPrivateKeyAttributeCount,
                                &priv);
            }
            if (rv == CKR_OK) {
                ret = WP11_Rsa_GenerateKeyPair(pub, priv,
                                                 WP11_Session_GetSlot(session));
                if (ret > 0)
                    rv = (CK_RV)ret;
                else if (ret != 0)
                    rv = CKR_FUNCTION_FAILED;
            }
            break;
#endif
#ifdef HAVE_ECC
        case CKM_EC_KEY_PAIR_GEN:
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }

            /* CKA_EC_PARAMS carries the curve domain parameters. */
            FindAttributeType(pPublicKeyTemplate, ulPublicKeyAttributeCount,
                              CKA_EC_PARAMS, &reqAttr);
            if (reqAttr == NULL)
                return CKR_TEMPLATE_INCOMPLETE;

            *phPublicKey = *phPrivateKey = CK_INVALID_HANDLE;

            rv = NewObject(session, CKK_EC, CKO_PUBLIC_KEY, pPublicKeyTemplate,
                                               ulPublicKeyAttributeCount, &pub);
             if (rv == CKR_OK) {
                rv = NewObject(session, CKK_EC, CKO_PRIVATE_KEY,
                                pPrivateKeyTemplate, ulPrivateKeyAttributeCount,
                                &priv);
            }
            if (rv == CKR_OK) {
                ret = WP11_Ec_GenerateKeyPair(pub, priv,
                                                 WP11_Session_GetSlot(session));
                if (ret != 0)
                    rv = CKR_FUNCTION_FAILED;
            }
            break;
#endif
#ifdef WOLFPKCS11_LMS_PRIVATE
        case CKM_HSS_KEY_PAIR_GEN: {
            CK_ULONG hssLevels;
            CK_LMS_TYPE hssLms;
            CK_LMOTS_TYPE hssLmots;
            CK_ATTRIBUTE* valueAttr = NULL;
            CK_ATTRIBUTE_PTR privTmpl = NULL;
            CK_ULONG privTmplCnt = 0;
            CK_ATTRIBUTE* devAttr = NULL;

            /* v3.3: the keygen mechanism carries no parameter. */
            if (pMechanism->pParameter != NULL ||
                    pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            rv = StatefulKeyPairGenCheckPriv(pPrivateKeyTemplate,
                ulPrivateKeyAttributeCount);
            if (rv != CKR_OK)
                return rv;
            FindAttributeType(pPublicKeyTemplate, ulPublicKeyAttributeCount,
                CKA_VALUE, &valueAttr);
            if (valueAttr != NULL)
                return CKR_TEMPLATE_INCONSISTENT;
            /* The state is sealed with the user's token key. */
            if (!WP11_Slot_IsUserLoggedIn(WP11_Session_GetSlot(session)) &&
                    !WP11_Slot_Has_Empty_Pin(WP11_Session_GetSlot(session))) {
                return CKR_USER_NOT_LOGGED_IN;
            }

            rv = HssKeyPairGenParams(pPublicKeyTemplate,
                ulPublicKeyAttributeCount, pPrivateKeyTemplate,
                ulPrivateKeyAttributeCount, &hssLevels, &hssLms, &hssLmots);
            if (rv != CKR_OK)
                return rv;

            *phPublicKey = *phPrivateKey = CK_INVALID_HANDLE;
            rv = HssStripGenParams(pPrivateKeyTemplate,
                ulPrivateKeyAttributeCount, &privTmpl, &privTmplCnt);
            if (rv == CKR_OK) {
                rv = NewObject(session, CKK_HSS, CKO_PUBLIC_KEY,
                    pPublicKeyTemplate, ulPublicKeyAttributeCount, &pub);
            }
            if (rv == CKR_OK) {
                rv = NewObject(session, CKK_HSS, CKO_PRIVATE_KEY, privTmpl,
                    privTmplCnt, &priv);
            }
            if (rv == CKR_OK)
                rv = StatefulProtectPriv(priv);
            if (privTmpl != NULL)
                XFREE(privTmpl, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (rv == CKR_OK) {
                /* Only a device named in the template holds the state. */
                FindAttributeType(pPrivateKeyTemplate,
                    ulPrivateKeyAttributeCount, CKA_WOLFSSL_DEVID, &devAttr);
                ret = WP11_Hss_GenerateKeyPair(pub, priv, hssLevels, hssLms,
                    hssLmots, devAttr != NULL, WP11_Session_GetSlot(session));
                if (ret == BAD_FUNC_ARG)
                    rv = CKR_ATTRIBUTE_VALUE_INVALID;
                else if (ret == MEMORY_E)
                    rv = CKR_DEVICE_MEMORY;
                else if (ret == WC_HW_E)
                    rv = CKR_DEVICE_ERROR;
                else if (ret != 0)
                    rv = CKR_FUNCTION_FAILED;
            }
            break;
        }
#endif
#ifdef WOLFPKCS11_XMSS_PRIVATE
        case CKM_XMSS_KEY_PAIR_GEN:
        case CKM_XMSSMT_KEY_PAIR_GEN: {
            CK_ULONG xmssParamSet;
            CK_KEY_TYPE xmssType = (pMechanism->mechanism ==
                CKM_XMSS_KEY_PAIR_GEN) ? CKK_XMSS : CKK_XMSSMT;
            CK_ATTRIBUTE* valueAttr = NULL;

            if (pMechanism->pParameter != NULL ||
                    pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            rv = StatefulKeyPairGenCheckPriv(pPrivateKeyTemplate,
                ulPrivateKeyAttributeCount);
            if (rv != CKR_OK)
                return rv;
            /* Keygen makes the public key, so a template value is refused. */
            FindAttributeType(pPublicKeyTemplate, ulPublicKeyAttributeCount,
                CKA_VALUE, &valueAttr);
            if (valueAttr != NULL)
                return CKR_TEMPLATE_INCONSISTENT;
            /* The state is sealed with the user's token key. */
            if (!WP11_Slot_IsUserLoggedIn(WP11_Session_GetSlot(session)) &&
                    !WP11_Slot_Has_Empty_Pin(WP11_Session_GetSlot(session))) {
                return CKR_USER_NOT_LOGGED_IN;
            }
            rv = XmssFindGenAttr(pPublicKeyTemplate,
                ulPublicKeyAttributeCount, pPrivateKeyTemplate,
                ulPrivateKeyAttributeCount, CKA_PARAMETER_SET, &xmssParamSet);
            if (rv != CKR_OK)
                return rv;

            *phPublicKey = *phPrivateKey = CK_INVALID_HANDLE;
            rv = NewObject(session, xmssType, CKO_PUBLIC_KEY,
                pPublicKeyTemplate, ulPublicKeyAttributeCount, &pub);
            if (rv == CKR_OK) {
                rv = NewObject(session, xmssType, CKO_PRIVATE_KEY,
                    pPrivateKeyTemplate, ulPrivateKeyAttributeCount, &priv);
            }
            if (rv == CKR_OK)
                rv = StatefulProtectPriv(priv);
            if (rv == CKR_OK) {
                ret = WP11_Xmss_GenerateKeyPair(pub, priv, xmssParamSet,
                    WP11_Session_GetSlot(session));
                if (ret == NOT_COMPILED_IN)
                    rv = CKR_PARAMETER_SET_NOT_SUPPORTED;
                else if (ret == BAD_FUNC_ARG)
                    rv = CKR_ATTRIBUTE_VALUE_INVALID;
                else if (ret == MEMORY_E)
                    rv = CKR_DEVICE_MEMORY;
                else if (ret != 0)
                    rv = CKR_FUNCTION_FAILED;
            }
            break;
        }
#endif
#ifdef WOLFPKCS11_MLDSA
        case CKM_ML_DSA_KEY_PAIR_GEN:
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }

            rv = MlKeyPairGenCheck(pPublicKeyTemplate,
                ulPublicKeyAttributeCount, pPrivateKeyTemplate,
                ulPrivateKeyAttributeCount, &reqAttr);
            if (rv != CKR_OK)
                return rv;

            *phPublicKey = *phPrivateKey = CK_INVALID_HANDLE;
            rv = NewObject(session, CKK_ML_DSA, CKO_PUBLIC_KEY,
                           pPublicKeyTemplate, ulPublicKeyAttributeCount, &pub);
            if (rv == CKR_OK) {
                rv = NewObject(session, CKK_ML_DSA, CKO_PRIVATE_KEY,
                               pPrivateKeyTemplate, ulPrivateKeyAttributeCount,
                               &priv);
            }
            if (rv == CKR_OK) {
                ret = WP11_Mldsa_GenerateKeyPair(pub, priv,
                                                 WP11_Session_GetSlot(session));
                if (ret != 0)
                    rv = CKR_FUNCTION_FAILED;
            }
            break;
#endif
#ifdef WOLFPKCS11_MLKEM
        case CKM_ML_KEM_KEY_PAIR_GEN:
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }

            rv = MlKeyPairGenCheck(pPublicKeyTemplate,
                ulPublicKeyAttributeCount, pPrivateKeyTemplate,
                ulPrivateKeyAttributeCount, &reqAttr);
            if (rv != CKR_OK)
                return rv;

            *phPublicKey = *phPrivateKey = CK_INVALID_HANDLE;

            rv = NewObject(session, CKK_ML_KEM, CKO_PUBLIC_KEY,
                           pPublicKeyTemplate, ulPublicKeyAttributeCount, &pub);
            if (rv == CKR_OK) {
                CK_ATTRIBUTE_PTR privTmplCpy = NULL;
                if (ulPrivateKeyAttributeCount >
                                       (ULONG_MAX / sizeof(CK_ATTRIBUTE)) - 1) {
                    rv = CKR_ARGUMENTS_BAD;
                }
                else {
                    /* Copy the CKA_PARAMETER_SET attribute from the public key
                    * template to the private key one to properly initialize the
                    * private key in NewObject() below. */
                    privTmplCpy = (CK_ATTRIBUTE_PTR)XMALLOC(
                        (ulPrivateKeyAttributeCount + 1) * sizeof(CK_ATTRIBUTE),
                        NULL, DYNAMIC_TYPE_TMP_BUFFER);
                    if (privTmplCpy == NULL) {
                        rv = CKR_HOST_MEMORY;
                    }
                }
                if (rv == CKR_OK) {
                    unsigned int i;
                    unsigned int privParamIdx =
                                       (unsigned int)ulPrivateKeyAttributeCount;
                    CK_ULONG newAttrCount;
                    /* Copy existing attributes; note any existing
                     * CKA_PARAMETER_SET in the private template. */
                    for (i = 0; i < ulPrivateKeyAttributeCount; i++) {
                        privTmplCpy[i] = pPrivateKeyTemplate[i];
                        if (pPrivateKeyTemplate[i].type == CKA_PARAMETER_SET &&
                            privParamIdx == ulPrivateKeyAttributeCount) {
                            privParamIdx = i;
                        }
                    }
                    if (privParamIdx < ulPrivateKeyAttributeCount) {
                        privTmplCpy[privParamIdx].pValue = reqAttr->pValue;
                        privTmplCpy[privParamIdx].ulValueLen =
                            reqAttr->ulValueLen;
                        newAttrCount = ulPrivateKeyAttributeCount;
                    }
                    else {
                        privTmplCpy[ulPrivateKeyAttributeCount].type =
                            CKA_PARAMETER_SET;
                        privTmplCpy[ulPrivateKeyAttributeCount].pValue =
                            reqAttr->pValue;
                        privTmplCpy[ulPrivateKeyAttributeCount].ulValueLen =
                            reqAttr->ulValueLen;
                        newAttrCount = ulPrivateKeyAttributeCount + 1;
                    }
                    rv = NewObject(session, CKK_ML_KEM, CKO_PRIVATE_KEY,
                            privTmplCpy, newAttrCount, &priv);
                }
                XFREE(privTmplCpy, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            }
            if (rv == CKR_OK) {
                ret = WP11_MlKem_GenerateKeyPair(pub, priv,
                                                 WP11_Session_GetSlot(session));
                if (ret != 0)
                    rv = CKR_FUNCTION_FAILED;
            }
            break;
#endif
#ifndef NO_DH
        case CKM_DH_PKCS_KEY_PAIR_GEN:
            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }

            /* DH needs the domain parameters CKA_PRIME and CKA_BASE. */
            FindAttributeType(pPublicKeyTemplate, ulPublicKeyAttributeCount,
                              CKA_PRIME, &reqAttr);
            if (reqAttr == NULL)
                return CKR_TEMPLATE_INCOMPLETE;
            FindAttributeType(pPublicKeyTemplate, ulPublicKeyAttributeCount,
                              CKA_BASE, &reqAttr);
            if (reqAttr == NULL)
                return CKR_TEMPLATE_INCOMPLETE;

            *phPublicKey = *phPrivateKey = CK_INVALID_HANDLE;

            rv = NewObject(session, CKK_DH, CKO_PUBLIC_KEY, pPublicKeyTemplate,
                                               ulPublicKeyAttributeCount, &pub);
            if (rv == CKR_OK) {
                rv = NewObject(session, CKK_DH, CKO_PRIVATE_KEY,
                                pPrivateKeyTemplate, ulPrivateKeyAttributeCount,
                                &priv);
            }
            if (rv == CKR_OK) {
                ret = WP11_Dh_GenerateKeyPair(pub, priv,
                                                 WP11_Session_GetSlot(session));
                if (ret != 0)
                    rv = CKR_FUNCTION_FAILED;
            }
            break;
#endif
        default:
            (void)ret;
            (void)ulPublicKeyAttributeCount;
            (void)ulPrivateKeyAttributeCount;
            return CKR_MECHANISM_INVALID;
    }

    if (pub != NULL && rv == CKR_OK) {
        rv = SetInitialStates(pub);
    }

    if (priv != NULL && rv == CKR_OK) {
        rv = SetInitialStates(priv);
    }

#ifdef WOLFPKCS11_KEYPAIR_GEN_COMMON_LABEL
    if (rv == CKR_OK) {
        CK_ULONG len;
        ret = WP11_Object_GetAttr(pub, CKA_LABEL, NULL, &len);
        if (ret == 0 && len == 0) {
            CK_ULONG i;
            for (i = 0; i < ulPrivateKeyAttributeCount; i++) {
                CK_ATTRIBUTE* attr = &pPrivateKeyTemplate[i];
                if (attr->type == CKA_LABEL) {
                    ret = WP11_Object_SetAttr(pub, CKA_LABEL, attr->pValue,
                                                              attr->ulValueLen);
                    if (ret == MEMORY_E)
                        rv = CKR_DEVICE_MEMORY;
                    else if (ret != 0)
                        rv = CKR_FUNCTION_FAILED;
                    break;
                }
            }
        }
    }
#endif
    if (rv == CKR_OK) {
        rv = AddObject(session, pub, pPublicKeyTemplate,
                                        ulPublicKeyAttributeCount, phPublicKey);
    }
    if (rv == CKR_OK) {
        rv = AddObject(session, priv, pPrivateKeyTemplate,
                                      ulPrivateKeyAttributeCount, phPrivateKey);
    }
#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
    if (rv == CKR_OK && (pMechanism->mechanism == CKM_HSS_KEY_PAIR_GEN ||
            pMechanism->mechanism == CKM_XMSS_KEY_PAIR_GEN ||
            pMechanism->mechanism == CKM_XMSSMT_KEY_PAIR_GEN) &&
            !WP11_Stateful_IsStored(priv)) {
        rv = CKR_DEVICE_ERROR;
    }
#endif

    if (rv != CKR_OK && pub != NULL) {
        if (*phPublicKey != CK_INVALID_HANDLE)
            RemoveAddedObject(session, pub, phPublicKey);
        else
            WP11_Object_Free(pub);
    }
    if (rv != CKR_OK && priv != NULL) {
        if (*phPrivateKey != CK_INVALID_HANDLE)
            RemoveAddedObject(session, priv, phPrivateKey);
        else
            WP11_Object_Free(priv);
    }

    return rv;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_GenerateKeyPair(CK_SESSION_HANDLE hSession,
                        CK_MECHANISM_PTR pMechanism,
                        CK_ATTRIBUTE_PTR pPublicKeyTemplate,
                        CK_ULONG ulPublicKeyAttributeCount,
                        CK_ATTRIBUTE_PTR pPrivateKeyTemplate,
                        CK_ULONG ulPrivateKeyAttributeCount,
                        CK_OBJECT_HANDLE_PTR phPublicKey,
                        CK_OBJECT_HANDLE_PTR phPrivateKey)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_GenerateKeyPair(hSession, pMechanism, pPublicKeyTemplate,
                                ulPublicKeyAttributeCount, pPrivateKeyTemplate,
                                ulPrivateKeyAttributeCount, phPublicKey,
                                phPrivateKey);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

#ifndef NO_AES
/**
 * Get the IV of an AES mechanism that wraps or unwraps a key.
 *
 * @param  pMechanism  [in]   Mechanism with parameters.
 * @param  iv          [out]  IV of the mechanism, NULL for none or the
 *                            default. For CKM_AES_KEY_WRAP_PAD it is the
 *                            4-byte AIV prefix, as in KeyWrapIv().
 * @return  CKR_MECHANISM_PARAM_INVALID when the parameters are not valid.
 *          CKR_MECHANISM_INVALID when the mechanism is not built.
 *          CKR_OK on success.
 */
static CK_RV AesWrapIv(CK_MECHANISM_PTR pMechanism, byte** iv)
{
#ifdef HAVE_AES_KEYWRAP
    word32 ivLen;
#endif

    switch (pMechanism->mechanism) {
#ifdef HAVE_AES_KEYWRAP
        case CKM_AES_KEY_WRAP:
        case CKM_AES_KEY_WRAP_PAD:
            return KeyWrapIv(pMechanism, iv, &ivLen);
#endif
#ifdef HAVE_AES_CBC
        case CKM_AES_CBC_PAD:
            if (pMechanism->pParameter == NULL ||
                    pMechanism->ulParameterLen != AES_IV_SIZE)
                return CKR_MECHANISM_PARAM_INVALID;
            break;
#endif
#ifdef HAVE_AESECB
        case CKM_AES_ECB:
            if (pMechanism->pParameter != NULL ||
                    pMechanism->ulParameterLen != 0)
                return CKR_MECHANISM_PARAM_INVALID;
            break;
#endif
        default:
            return CKR_MECHANISM_INVALID;
    }
    *iv = (byte*)pMechanism->pParameter;
    return CKR_OK;
}
#endif

/**
 * Wrap a key using another key.
 *
 * @param  hSession          [in]      Handle of session.
 * @param  pMechanism        [in]      Type of operation to perform with
 *                                     parameters.
 * @param  hWrappingKey      [in]      Handle of key to wrap with.
 * @param  hKey              [in]      Handle of key to wrap.
 * @param  pWrappedKey       [in]      Buffer to hold wrapped key.
 * @param  pulWrappedKeyLen  [in,out]  On in, length of buffer.
 *                                     On out, length of wrapped key in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pMechanism or pulWrappedKeyLen is NULL.
 *          CKR_KEY_HANDLE_INVALID when hKey object handle is not valid.
 *          CKR_WRAPPING_KEY_HANDLE_INVALID when hWrappingKey handle is not
 *          valid.
 *          CKR_KEY_UNEXTRACTABLE when hKey has CKA_EXTRACTABLE set to
 *          CK_FALSE.
 *          CKR_KEY_NOT_WRAPPABLE when hKey has CKA_WRAP_WITH_TRUSTED set to
 *          CK_TRUE but hWrappingKey does not have CKA_TRUSTED set to CK_TRUE,
 *          when the key class/type combination is not supported for
 *          wrapping, or when an EC private key has no private scalar in
 *          software, as for a key generated on a TPM.
 *          CKR_USER_NOT_LOGGED_IN when a logout scrubbed the value of hKey
 *          or of an AES hWrappingKey.
 *          CKR_MECHANISM_INVALID when the mechanism is not supported with this
 *          type of operation.
 *          CKR_FUNCTION_FAILED when the AES operation fails.
 *          CKR_MECHANISM_PARAM_INVALID when the mechanism parameter is not
 *          valid for the mechanism.
 *          CKR_BUFFER_TOO_SMALL when pWrappedKey is too small.
 *          CKR_KEY_SIZE_RANGE when the key's encoding has a length the
 *          mechanism cannot wrap.
 *          CKR_HOST_MEMORY when dynamic memory allocation fails.
 */
static CK_RV wp11_C_WrapKey(CK_SESSION_HANDLE hSession,
                            CK_MECHANISM_PTR pMechanism,
                            CK_OBJECT_HANDLE hWrappingKey,
                            CK_OBJECT_HANDLE hKey, CK_BYTE_PTR pWrappedKey,
                            CK_ULONG_PTR pulWrappedKeyLen)
{
    int ret;
    CK_RV rv;
    WP11_Session* session = NULL;
    WP11_Object* key = NULL;
    WP11_Object* wrappingKey = NULL;
    CK_KEY_TYPE wrapkeyType;
    CK_KEY_TYPE  keyType = CKK_RSA;
    CK_OBJECT_CLASS keyClass = CKO_PRIVATE_KEY;
    word32 serialSize = 0;
    byte* serialBuff = NULL;
#ifndef NO_AES
    byte* padBuff;
    word32 padSize;
    byte* iv = NULL;
    word32 wrapSz;
#endif
    CK_BBOOL getVar;
    CK_ULONG getVarLen = sizeof(CK_BBOOL);

    WOLFPKCS11_ENTER("C_WrapKey");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, hWrappingKey=%lu, hKey=%lu", (unsigned long)hSession, (unsigned long)hWrappingKey, (unsigned long)hKey);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_WrapKey", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_WrapKey", rv);
        return rv;
    }
    if (pMechanism == NULL || pulWrappedKeyLen == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_WrapKey", rv);
        return rv;
    }

    ret = WP11_Object_Find(session, hKey, &key);
    if (ret != 0)
        return CKR_KEY_HANDLE_INVALID;

    ret = WP11_Object_GetAttr(key, CKA_EXTRACTABLE, &getVar, &getVarLen);
    if (ret != 0) {
        return CKR_KEY_NOT_WRAPPABLE;
    }
    if (getVar == CK_FALSE) {
        return CKR_KEY_UNEXTRACTABLE;
    }

    ret = WP11_Object_Find(session, hWrappingKey, &wrappingKey);
    if (ret != 0)
        return CKR_WRAPPING_KEY_HANDLE_INVALID;

    ret = CheckOpSupported(wrappingKey, CKA_WRAP);
    if (ret == CKR_KEY_HANDLE_INVALID)
        return CKR_WRAPPING_KEY_HANDLE_INVALID;
    if (ret != CKR_OK)
        return ret;

    /* key can only be wrapped by a trusted wrapping key */
    getVarLen = sizeof(CK_BBOOL);
    ret = WP11_Object_GetAttr(key, CKA_WRAP_WITH_TRUSTED,
                                        &getVar, &getVarLen);
    if (ret == CKR_OK && getVar == CK_TRUE) {
        CK_BBOOL trustedVar = CK_FALSE;
        CK_ULONG trustedVarLen = sizeof(CK_BBOOL);
        ret = WP11_Object_GetAttr(wrappingKey, CKA_TRUSTED,
                                        &trustedVar, &trustedVarLen);
        if (ret != CKR_OK || trustedVar != CK_TRUE) {
            return CKR_KEY_NOT_WRAPPABLE;
        }
    }

    wrapkeyType = WP11_Object_GetType(wrappingKey);

    keyType = WP11_Object_GetType(key);

    keyClass = WP11_Object_GetClass(key);

    rv = CHECK_WRAPPABLE(keyClass, keyType);
    if (rv != CKR_OK) {
        return rv;
    }
    rv = CheckKeyDecoded(key);
    if (rv != CKR_OK)
        return rv;
    rv = CheckWrapTemplate(wrappingKey, key);
    if (rv != CKR_OK)
        return rv;

    switch (keyType) {
#if !defined(NO_RSA) && !defined(WOLFPKCS11_NO_STORE)
        case CKK_RSA:
            ret = WP11_Rsa_SerializeKeyPTPKC8(key, NULL, &serialSize);
            if (ret != 0)
                return CKR_FUNCTION_FAILED;

            serialBuff = (byte*)XMALLOC(serialSize, NULL,
                DYNAMIC_TYPE_TMP_BUFFER);
            if (serialBuff == NULL)
                return CKR_HOST_MEMORY;

            ret = WP11_Rsa_SerializeKeyPTPKC8(key, serialBuff, &serialSize);
            if (ret != 0) {
                rv = CKR_FUNCTION_FAILED;
                goto err_out;
            }
            break;
#endif
#if defined(HAVE_ECC) && defined(HAVE_PKCS8) && defined(HAVE_ECC_KEY_EXPORT)
        case CKK_EC:
            ret = WP11_Ec_SerializeKeyPTPKC8(key, NULL, &serialSize);
            /* A key kept on a TPM has no private scalar to export. */
            if (ret == NOT_AVAILABLE_E)
                return CKR_KEY_NOT_WRAPPABLE;
            /* A logout since CheckKeyDecoded() scrubbed the key value. */
            if (ret == BAD_STATE_E)
                return UndecodedKeyRv(WP11_Session_GetSlot(session));
            if (ret != 0)
                return CKR_FUNCTION_FAILED;

            serialBuff = (byte*)XMALLOC(serialSize, NULL,
                DYNAMIC_TYPE_TMP_BUFFER);
            if (serialBuff == NULL)
                return CKR_HOST_MEMORY;

            ret = WP11_Ec_SerializeKeyPTPKC8(key, serialBuff, &serialSize);
            if (ret == BAD_STATE_E) {
                rv = UndecodedKeyRv(WP11_Session_GetSlot(session));
                goto err_out;
            }
            if (ret != 0) {
                rv = CKR_FUNCTION_FAILED;
                goto err_out;
            }
            break;
#endif
#if defined(WOLFSSL_STM32U5_DHUK) || !defined(WOLFPKCS11_NO_STORE)
#ifndef NO_AES
        case CKK_AES:
#endif
        case CKK_HKDF:
        case CKK_GENERIC_SECRET:
            ret = WP11_Generic_SerializeKey(key, NULL, &serialSize);
            if (ret != 0) {
                rv = CKR_FUNCTION_FAILED;
                goto err_out;
            }

            serialBuff = (byte*)XMALLOC(serialSize, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER);
            if (serialBuff == NULL)
                return CKR_HOST_MEMORY;

            ret = WP11_Generic_SerializeKey(key, serialBuff, &serialSize);
            if (ret != 0) {
                rv = CKR_FUNCTION_FAILED;
                goto err_out;
            }
            break;
#endif
        default:
            rv = CKR_KEY_NOT_WRAPPABLE;
            goto err_out;
    }

    switch (pMechanism->mechanism) {
#ifndef NO_AES
#ifdef HAVE_AES_KEYWRAP
        case CKM_AES_KEY_WRAP:
        case CKM_AES_KEY_WRAP_PAD:
#endif
        case CKM_AES_CBC_PAD:
        case CKM_AES_ECB:
            if (wrapkeyType != CKK_AES) {
                rv = CKR_WRAPPING_KEY_TYPE_INCONSISTENT;
                goto err_out;
            }
            /* AES-ECB zero-pads a secret key value to the block size. */
            if (pMechanism->mechanism == CKM_AES_ECB &&
                    keyClass == CKO_SECRET_KEY &&
                    (serialSize % AES_BLOCK_SIZE) != 0) {
                padSize = serialSize + AES_BLOCK_SIZE -
                          (serialSize % AES_BLOCK_SIZE);
                padBuff = (byte*)XMALLOC(padSize, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER);
                if (padBuff == NULL) {
                    rv = CKR_HOST_MEMORY;
                    goto err_out;
                }
                XMEMCPY(padBuff, serialBuff, serialSize);
                XMEMSET(padBuff + serialSize, 0, padSize - serialSize);
                wc_ForceZero(serialBuff, serialSize);
                XFREE(serialBuff, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                serialBuff = padBuff;
                serialSize = padSize;
            }
            /* Only a block aligned key encoding can be ECB wrapped. */
            if (pMechanism->mechanism == CKM_AES_ECB &&
                    (serialSize % AES_BLOCK_SIZE) != 0) {
                rv = CKR_KEY_SIZE_RANGE;
                goto err_out;
            }

        #ifdef WOLFSSL_STM32U5_DHUK
            if (WP11_Object_GetDevId(wrappingKey) ==
                    WOLFSSL_STM32U5_DHUK_DEVID) {
                if (pMechanism->pParameter != NULL &&
                    pMechanism->ulParameterLen != AES_IV_SIZE) {
                    rv = CKR_ATTRIBUTE_VALUE_INVALID;
                    goto err_out;
                }

                if (wc_Stm32_Aes_Wrap(NULL, serialBuff, serialSize, pWrappedKey,
                        (word32*)pulWrappedKeyLen, pMechanism->pParameter,
                        pMechanism->ulParameterLen) != 0) {
                    rv = CKR_FUNCTION_FAILED;
                    goto err_out;
                }
            }
            else
        #endif
            {
                rv = AesWrapIv(pMechanism, &iv);
                if (rv != CKR_OK)
                    goto err_out;
                if (pMechanism->mechanism == CKM_AES_KEY_WRAP &&
                        (serialSize < 2 * KEYWRAP_BLOCK_SIZE ||
                         (serialSize % KEYWRAP_BLOCK_SIZE) != 0)) {
                    rv = CKR_KEY_SIZE_RANGE;
                    goto err_out;
                }

                if (pMechanism->mechanism == CKM_AES_KEY_WRAP)
                    wrapSz = serialSize + KEYWRAP_BLOCK_SIZE;
                else if (pMechanism->mechanism == CKM_AES_KEY_WRAP_PAD)
                    wrapSz = KWP_WRAP_SZ(serialSize);
                else if (pMechanism->mechanism == CKM_AES_CBC_PAD) {
                    wrapSz = (serialSize & ~(word32)(AES_BLOCK_SIZE - 1)) +
                             AES_BLOCK_SIZE;
                }
                else
                    wrapSz = serialSize;
                if (pWrappedKey == NULL) {
                    *pulWrappedKeyLen = wrapSz;
                    goto err_out;
                }
                if (*pulWrappedKeyLen < wrapSz) {
                    *pulWrappedKeyLen = wrapSz;
                    rv = CKR_BUFFER_TOO_SMALL;
                    goto err_out;
                }

                ret = WP11_Aes_WrapKey(pMechanism->mechanism, iv, wrappingKey,
                                       serialBuff, serialSize, pWrappedKey,
                                       &wrapSz);
                if (ret == MEMORY_E)
                    rv = CKR_HOST_MEMORY;
                else if (ret == WP11_OBJECT_ALREADY_REMOVED)
                    rv = CKR_WRAPPING_KEY_HANDLE_INVALID;
                else if (ret == BAD_STATE_E)
                    rv = UndecodedKeyRv(WP11_Session_GetSlot(session));
                else if (ret != 0)
                    rv = CKR_FUNCTION_FAILED;
                if (rv != CKR_OK)
                    goto err_out;
                *pulWrappedKeyLen = wrapSz;
            }
            break;
#endif
#ifndef NO_RSA
        case CKM_RSA_PKCS:
        {
            word32 encDataLen;
            if (wrapkeyType != CKK_RSA) {
                rv = CKR_WRAPPING_KEY_TYPE_INCONSISTENT;
                goto err_out;
            }

            if (pMechanism->pParameter != NULL ||
                pMechanism->ulParameterLen != 0) {
                rv = CKR_MECHANISM_PARAM_INVALID;
                goto err_out;
            }

            encDataLen = WP11_Rsa_KeyLen(wrappingKey);
            if (encDataLen == 0) {
                rv = CKR_FUNCTION_FAILED;
                goto err_out;
            }
            if (pWrappedKey == NULL) {
                *pulWrappedKeyLen = encDataLen;
                rv = CKR_OK;
                goto err_out;
            }
            if (*pulWrappedKeyLen < encDataLen) {
                *pulWrappedKeyLen = encDataLen;
                rv = CKR_BUFFER_TOO_SMALL;
                goto err_out;
            }

            ret = WP11_RsaPkcs15_PublicEncrypt(serialBuff, serialSize,
                                                pWrappedKey, &encDataLen,
                                                wrappingKey,
                                                WP11_Session_GetSlot(session)
                                                );
            if (ret != 0) {
                rv = CKR_FUNCTION_FAILED;
                goto err_out;
            }
            *pulWrappedKeyLen = encDataLen;

            break;
        }
#endif
        default:
            rv = CKR_MECHANISM_INVALID;
            break;
    }
    (void)pWrappedKey;
    (void)wrapkeyType;

err_out:

    if (serialBuff != NULL) {
        wc_ForceZero(serialBuff, serialSize);
        XFREE(serialBuff, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }

    return rv;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_WrapKey(CK_SESSION_HANDLE hSession,
                CK_MECHANISM_PTR pMechanism,
                CK_OBJECT_HANDLE hWrappingKey, CK_OBJECT_HANDLE hKey,
                CK_BYTE_PTR pWrappedKey,
                CK_ULONG_PTR pulWrappedKeyLen)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_WrapKey(hSession, pMechanism, hWrappingKey, hKey, pWrappedKey,
                        pulWrappedKeyLen);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/* Reject an unwrap template that gives a value of the key. The value comes
 * from the wrapped key, which would replace the template's, and PKCS#11 says
 * these attributes must not be given when a key is unwrapped: those
 * IsKeyValueAttr names, and an RSA private key's CKA_PUBLIC_EXPONENT.
 * An EC private key's CKA_EC_PARAMS stays allowed: a bare ECPrivateKey may
 * name no curve, and WP11_Ec_ParsePrivKey checks a curve named by both. */
static CK_RV CheckUnwrapKeyAttrs(CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                                 CK_OBJECT_CLASS keyClass, CK_KEY_TYPE keyType)
{
    int i;

    /* The caller bounds the count to INT_MAX, so the int index walks the
     * whole template. */
    for (i = 0; i < (int)ulCount; i++) {
        if (IsKeyValueAttr(&pTemplate[i], keyClass, keyType) ||
                (keyType == CKK_RSA &&
                 pTemplate[i].type == CKA_PUBLIC_EXPONENT))
            return CKR_TEMPLATE_INCONSISTENT;
    }

    return CKR_OK;
}

/**
 * Unwrap an RSA or EC private key or an AES, HKDF or generic secret key with
 * AES key wrap (padded or not), AES-CBC-PAD, AES-ECB or RSA PKCS#1 v1.5, as
 * built. Private keys are unwrapped from PKCS#8.
 *
 * @param  hSession          [in]   Handle of session.
 * @param  pMechanism        [in]   Type of operation to perform with
 *                                  parameters.
 * @param  hUnwrappingKey    [in]   Handle of key to unwrap with.
 * @param  pWrappedKey       [in]   Wrapped key data.
 * @param  ulWrappedKeyLen   [in]   Length of wrapped key in bytes.
 * @param  pTemplate         [in]   Array of attributes to create key object
 *                                  with.
 * @param  ulAttributeCount  [in]   Count of array elements.
 * @param  phKey             [out]  Handle of unwrapped key.
 * @param  merged            [in]   Keys found when the template was merged.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pMechanism, pWrappedKey, pTemplate or phKey
 *          is NULL, ulWrappedKeyLen is 0, or ulAttributeCount is more than
 *          INT_MAX.
 *          CKR_UNWRAPPING_KEY_HANDLE_INVALID when the unwrapping key handle is
 *          not valid.
 *          CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT when the unwrapping key type
 *          does not match the mechanism.
 *          CKR_WRAPPED_KEY_LEN_RANGE when the wrapped or unwrapped key length
 *          is not valid.
 *          CKR_WRAPPED_KEY_INVALID when the wrapped key does not unwrap to a
 *          valid key.
 *          CKR_USER_NOT_LOGGED_IN when a logout scrubbed the unwrapping key's
 *          value.
 *          CKR_OK on success.
 *          CKR_TEMPLATE_INCONSISTENT when the template's key type cannot be
 *          unwrapped, the template gives a value of the key (CKA_VALUE; an
 *          RSA key's CKA_MODULUS, CKA_PUBLIC_EXPONENT, CKA_PRIVATE_EXPONENT,
 *          CKA_PRIME_1, CKA_PRIME_2, CKA_EXPONENT_1, CKA_EXPONENT_2 or
 *          CKA_COEFFICIENT; or an EC key's non-empty CKA_EC_POINT), or the
 *          template's CKA_EC_PARAMS names another curve than the wrapped EC
 *          key.
 *          CKR_MECHANISM_INVALID when the mechanism is not supported with this
 *          type of operation.
 *          CKR_FUNCTION_FAILED when the AES operation fails.
 *          CKR_MECHANISM_PARAM_INVALID when the mechanism parameter is not
 *          valid for the mechanism.
 *          CKR_HOST_MEMORY when dynamic memory allocation fails.
 */
static CK_RV wp11_C_UnwrapKey(CK_SESSION_HANDLE hSession,
                              CK_MECHANISM_PTR pMechanism,
                              CK_OBJECT_HANDLE hUnwrappingKey,
                              CK_BYTE_PTR pWrappedKey, CK_ULONG ulWrappedKeyLen,
                              CK_ATTRIBUTE_PTR pTemplate,
                              CK_ULONG ulAttributeCount,
                              CK_OBJECT_HANDLE_PTR phKey,
                              WP11_Object** merged)
{
    CK_RV rv;
    int ret;
    WP11_Session* session = NULL;
    WP11_Object* unwrappingKey = NULL;
    CK_KEY_TYPE wrapkeyType;
    CK_KEY_TYPE       keyType = CKK_RSA;
    CK_OBJECT_CLASS   keyClass = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE*     attr = NULL;
    byte* workBuffer = NULL;
    CK_ULONG ulUnwrappedLen = ulWrappedKeyLen;
#ifndef NO_RSA
    word32 decryptedLen;
#endif
#ifndef NO_AES
    byte* iv = NULL;
    word32 unwrapSz;
    CK_ULONG minSz;
#endif

    WOLFPKCS11_ENTER("C_UnwrapKey");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, hUnwrappingKey=%lu, ulWrappedKeyLen=%lu, ulAttributeCount=%lu", (unsigned long)hSession, (unsigned long)hUnwrappingKey, (unsigned long)ulWrappedKeyLen, (unsigned long)ulAttributeCount);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_UnwrapKey", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_UnwrapKey", rv);
        return rv;
    }

    if (pMechanism == NULL || pWrappedKey == NULL || ulWrappedKeyLen == 0 ||
            pTemplate == NULL || ulAttributeCount > (CK_ULONG)INT_MAX ||
            phKey == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_UnwrapKey", rv);
        return rv;
    }
    WP11_Session_NoteLogin(session);

    /* Only require R/W session for token objects */
    if (!WP11_Session_IsRW(session)) {
        CK_ATTRIBUTE* tokenAttr = NULL;
        FindAttributeType(pTemplate, ulAttributeCount, CKA_TOKEN, &tokenAttr);
        if (tokenAttr != NULL) {
            if (tokenAttr->pValue == NULL ||
                tokenAttr->ulValueLen != sizeof(CK_BBOOL)) {
                rv = CKR_ATTRIBUTE_VALUE_INVALID;
                WOLFPKCS11_LEAVE("C_UnwrapKey", rv);
                return rv;
            }
            if (*(CK_BBOOL*)tokenAttr->pValue == CK_TRUE) {
                rv = CKR_SESSION_READ_ONLY;
                WOLFPKCS11_LEAVE("C_UnwrapKey", rv);
                return rv;
            }
        }
    }

    /* C_UnwrapKey requires CKA_CLASS in the unwrapped key template per
     * spec; no API-implied class to fall back on. */
    rv = CheckPrivateLogin(session, pTemplate, ulAttributeCount,
                           WP11_NO_IMPLICIT_CLASS);
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_UnwrapKey", rv);
        return rv;
    }

    *phKey = CK_INVALID_HANDLE;

    ret = WP11_Object_Find(session, hUnwrappingKey, &unwrappingKey);
    if (ret != 0 || unwrappingKey != merged[0])
        return CKR_UNWRAPPING_KEY_HANDLE_INVALID;

    ret = CheckOpSupported(unwrappingKey, CKA_UNWRAP);
    if (ret == CKR_KEY_HANDLE_INVALID)
        return CKR_UNWRAPPING_KEY_HANDLE_INVALID;
    if (ret != CKR_OK)
        return ret;

    rv = FindValidAttributeType(pTemplate, ulAttributeCount, CKA_KEY_TYPE,
        &attr, sizeof(CK_KEY_TYPE));
    if (rv != CKR_OK)
        return rv;

    keyType = *(CK_KEY_TYPE*)attr->pValue;
    rv = CHECK_KEYTYPE(keyType);
    if (rv != CKR_OK)
        return rv;

    rv = FindValidAttributeType(pTemplate, ulAttributeCount, CKA_CLASS, &attr,
        sizeof(CK_OBJECT_CLASS));
    if (rv != CKR_OK)
        return rv;

    keyClass = *(CK_OBJECT_CLASS*)attr->pValue;
    rv = CHECK_KEYCLASS(keyClass);
    if (rv != CKR_OK)
        return rv;

    rv = CHECK_WRAPPABLE(keyClass, keyType);
    if (rv != CKR_OK)
        return CKR_TEMPLATE_INCONSISTENT;

    /* The key's value comes from the wrapped key, not the template. */
    rv = CheckUnwrapKeyAttrs(pTemplate, ulAttributeCount, keyClass, keyType);
    if (rv != CKR_OK)
        return rv;

    if (!CK_ULONG_FITS_WORD32(ulWrappedKeyLen))
        return CKR_WRAPPED_KEY_LEN_RANGE;

    wrapkeyType = WP11_Object_GetType(unwrappingKey);

    switch (pMechanism->mechanism) {
#ifndef NO_AES
#ifdef HAVE_AES_KEYWRAP
        case CKM_AES_KEY_WRAP:
        case CKM_AES_KEY_WRAP_PAD:
#endif
        case CKM_AES_CBC_PAD:
        case CKM_AES_ECB:

            if (wrapkeyType != CKK_AES)
                return CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT;
            rv = AesWrapIv(pMechanism, &iv);
            if (rv != CKR_OK)
                return rv;

            if (pMechanism->mechanism == CKM_AES_KEY_WRAP ||
                    pMechanism->mechanism == CKM_AES_KEY_WRAP_PAD) {
                minSz = (pMechanism->mechanism == CKM_AES_KEY_WRAP) ?
                    3 * KEYWRAP_BLOCK_SIZE : 2 * KEYWRAP_BLOCK_SIZE;
                if (ulWrappedKeyLen < minSz ||
                        (ulWrappedKeyLen % KEYWRAP_BLOCK_SIZE) != 0)
                    return CKR_WRAPPED_KEY_LEN_RANGE;
            }
            else if ((ulWrappedKeyLen % AES_BLOCK_SIZE) != 0) {
                return CKR_WRAPPED_KEY_LEN_RANGE;
            }

            workBuffer = (byte*)XMALLOC(ulWrappedKeyLen, NULL,
                DYNAMIC_TYPE_TMP_BUFFER);
            if (workBuffer == NULL)
                return CKR_HOST_MEMORY;

            unwrapSz = (word32)ulWrappedKeyLen;
            ret = WP11_Aes_UnwrapKey(pMechanism->mechanism, iv, unwrappingKey,
                                     pWrappedKey, (word32)ulWrappedKeyLen,
                                     workBuffer, &unwrapSz);
            if (ret == MEMORY_E)
                rv = CKR_HOST_MEMORY;
            else if (ret == WP11_OBJECT_ALREADY_REMOVED)
                rv = CKR_UNWRAPPING_KEY_HANDLE_INVALID;
            else if (ret == BAD_STATE_E)
                rv = UndecodedKeyRv(WP11_Session_GetSlot(session));
            else if (ret == BAD_KEYWRAP_IV_E || ret == BAD_PADDING_E)
                rv = CKR_WRAPPED_KEY_INVALID;
            else if (ret != 0)
                rv = CKR_FUNCTION_FAILED;
            if (rv != CKR_OK)
                goto err_out;
            ulUnwrappedLen = unwrapSz;

            /* ECB zero pads; a 32 byte AES value may be a padded AES-192 key. */
            if (pMechanism->mechanism == CKM_AES_ECB &&
                    keyClass == CKO_SECRET_KEY) {
                FindAttributeType(pTemplate, ulAttributeCount, CKA_VALUE_LEN,
                    &attr);
                if (attr == NULL && (keyType != CKK_AES ||
                        ulUnwrappedLen != AES_128_KEY_SIZE)) {
                    rv = CKR_TEMPLATE_INCOMPLETE;
                    goto err_out;
                }
                if (attr != NULL && (attr->pValue == NULL ||
                        attr->ulValueLen != sizeof(CK_ULONG) ||
                        *(CK_ULONG*)attr->pValue == 0 ||
                        *(CK_ULONG*)attr->pValue > ulUnwrappedLen)) {
                    rv = CKR_TEMPLATE_INCONSISTENT;
                    goto err_out;
                }
                if (attr != NULL)
                    ulUnwrappedLen = *(CK_ULONG*)attr->pValue;
            }

            break;
#endif
#ifndef NO_RSA
        case CKM_RSA_PKCS:
            if (wrapkeyType != CKK_RSA)
                return CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT;

            if (pMechanism->pParameter != NULL ||
                                              pMechanism->ulParameterLen != 0) {
                rv = CKR_MECHANISM_PARAM_INVALID;
                goto err_out;
            }
            if (ulWrappedKeyLen != (CK_ULONG)WP11_Rsa_KeyLen(unwrappingKey)) {
                rv = CKR_WRAPPED_KEY_LEN_RANGE;
                goto err_out;
            }

            workBuffer = (byte*)XMALLOC(ulWrappedKeyLen, NULL,
                DYNAMIC_TYPE_TMP_BUFFER);
            if (workBuffer == NULL)
                return CKR_HOST_MEMORY;

            decryptedLen = (word32)ulUnwrappedLen;
            ret = WP11_RsaPkcs15_PrivateDecrypt(pWrappedKey, decryptedLen,
                                                workBuffer, &decryptedLen,
                                                unwrappingKey,
                                                WP11_Session_GetSlot(session));
            ulUnwrappedLen = (CK_ULONG)decryptedLen;

            if (ret != 0) {
                rv = CKR_WRAPPED_KEY_INVALID;
                goto err_out;
            }

            break;
#endif
        default:
            rv = CKR_MECHANISM_INVALID;
            goto err_out;
    }

    switch (keyType) {
#ifndef NO_RSA
        case CKK_RSA:
            rv = AddRSAPrivateKeyObject(session, pTemplate, ulAttributeCount,
                workBuffer, ulUnwrappedLen, phKey);
            break;
#endif
#ifdef HAVE_ECC
        case CKK_EC:
            rv = AddECPrivateKeyObject(session, pTemplate, ulAttributeCount,
                workBuffer, ulUnwrappedLen, phKey);
            break;
#endif
#ifndef NO_AES
        case CKK_AES:
#endif
        case CKK_HKDF:
        case CKK_GENERIC_SECRET: {
            WP11_Object* keyObj = NULL;
            unsigned char* keyData[2] = {
                (unsigned char*)&ulUnwrappedLen,
                workBuffer
            };
            CK_ULONG keyDataLens[2] = { sizeof(CK_ULONG), ulUnwrappedLen };
            CK_ULONG tmplLen;

            *phKey = CK_INVALID_HANDLE;
            rv = GetTemplateValueLen(unwrappingKey, CKA_UNWRAP_TEMPLATE,
                                     &tmplLen);
            if (rv == CKR_OK && tmplLen != 0 && tmplLen != ulUnwrappedLen)
                rv = CKR_TEMPLATE_INCONSISTENT;
            if (rv == CKR_OK) {
                rv = CreateObject(session, pTemplate, ulAttributeCount,
                                  WP11_NO_IMPLICIT_CLASS, &keyObj);
            }
            if (rv == CKR_OK) {
                ret = WP11_Object_SetSecretKey(keyObj, keyData, keyDataLens);
                /* The unwrapped value is a length the key type cannot take. */
                if (ret == BUFFER_E)
                    rv = CKR_WRAPPED_KEY_LEN_RANGE;
                else if (ret == BAD_FUNC_ARG)
                    rv = CKR_WRAPPED_KEY_INVALID;
                else if (ret != 0)
                    rv = CKR_FUNCTION_FAILED;
            }
            if (rv == CKR_OK) {
                rv = AddObject(session, keyObj, pTemplate, ulAttributeCount,
                               phKey);
            }
            if (rv != CKR_OK) {
                if (*phKey != CK_INVALID_HANDLE)
                    RemoveAddedObject(session, keyObj, phKey);
                else if (keyObj != NULL)
                    WP11_Object_Free(keyObj);
            }
            break;
        }
        default:
            rv = CKR_TEMPLATE_INCONSISTENT;
            goto err_out;
    }
    (void)wrapkeyType;

err_out:

    if (workBuffer != NULL) {
        wc_ForceZero(workBuffer, ulWrappedKeyLen);
        XFREE(workBuffer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }

    return rv;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_UnwrapKey(CK_SESSION_HANDLE hSession,
                  CK_MECHANISM_PTR pMechanism,
                  CK_OBJECT_HANDLE hUnwrappingKey,
                  CK_BYTE_PTR pWrappedKey, CK_ULONG ulWrappedKeyLen,
                  CK_ATTRIBUTE_PTR pTemplate,
                  CK_ULONG ulAttributeCount,
                  CK_OBJECT_HANDLE_PTR phKey)
{
    CK_RV rv;
    MergedTemplate m;
    WP11_Session* session;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    /* Read the key as stored before its template is merged. */
    if (WP11_Library_IsInitialized() &&
            WP11_Session_Get(hSession, &session) == 0) {
        (void)RefreshForObject(session, hUnwrappingKey);
    }
    rv = BuildKeyTemplate(hSession, hUnwrappingKey, CK_INVALID_HANDLE,
                          CKA_UNWRAP_TEMPLATE, pTemplate, ulAttributeCount,
                          &m);
    if (rv != CKR_OK && phKey != NULL)
        *phKey = CK_INVALID_HANDLE;
    else if (rv == CKR_OK) {
        rv = wp11_C_UnwrapKey(hSession, pMechanism, hUnwrappingKey,
                              pWrappedKey, ulWrappedKeyLen, m.attrs, m.cnt,
                              phKey, m.key);
    }
    FreeMergedTemplate(&m);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

#ifdef WP11_DERIVE_SECRET_KEY
static void GetBaseProtection(WP11_Object* obj, CK_BBOOL* sensitive,
                              CK_BBOOL* extractable)
{
    CK_ULONG len = sizeof(CK_BBOOL);

    if (WP11_Object_GetAttr(obj, CKA_SENSITIVE, sensitive, &len) != 0)
        *sensitive = CK_FALSE;
    len = sizeof(CK_BBOOL);
    if (WP11_Object_GetAttr(obj, CKA_EXTRACTABLE, extractable, &len) != 0)
        *extractable = CK_TRUE;
}

static CK_BBOOL KeyWrapTrusted(WP11_Object* obj)
{
    CK_BBOOL trusted = CK_FALSE;
    CK_ULONG len = sizeof(CK_BBOOL);

    if (WP11_Object_GetAttr(obj, CKA_WRAP_WITH_TRUSTED, &trusted, &len) != 0)
        trusted = CK_FALSE;
    return trusted;
}

static int ApplyBaseProtection(WP11_Object* obj, CK_BBOOL baseSensitive,
                               CK_BBOOL baseExtractable,
                               CK_BBOOL baseWrapTrusted)
{
    CK_BBOOL bbTrue = CK_TRUE;
    CK_BBOOL bbFalse = CK_FALSE;
    int ret = 0;

    if (baseSensitive == CK_TRUE)
        ret = WP11_Object_SetAttr(obj, CKA_SENSITIVE, &bbTrue, sizeof(bbTrue));
    if (ret == 0 && baseExtractable == CK_FALSE) {
        ret = WP11_Object_SetAttr(obj, CKA_EXTRACTABLE, &bbFalse,
                                  sizeof(bbFalse));
    }
    if (ret == 0 && baseWrapTrusted == CK_TRUE) {
        ret = WP11_Object_SetAttr(obj, CKA_WRAP_WITH_TRUSTED, &bbTrue,
                                  sizeof(bbTrue));
    }
    return ret;
}

#ifndef WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT
/* Every occurrence counts, as CreateObject applies them all. */
static int TemplateBoolIs(CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                          CK_ATTRIBUTE_TYPE type, CK_BBOOL value)
{
    CK_ULONG i;

    for (i = 0; i < ulCount; i++) {
        if (pTemplate[i].type == type && pTemplate[i].pValue != NULL &&
                pTemplate[i].ulValueLen == sizeof(CK_BBOOL) &&
                *(CK_BBOOL*)pTemplate[i].pValue == value) {
            return 1;
        }
    }
    return 0;
}

static CK_RV CheckDeriveProtection(CK_ATTRIBUTE_PTR pTemplate,
                                   CK_ULONG ulCount, CK_BBOOL baseSensitive,
                                   CK_BBOOL baseExtractable,
                                   CK_BBOOL baseWrapTrusted)
{
    if ((baseSensitive == CK_TRUE &&
            TemplateBoolIs(pTemplate, ulCount, CKA_SENSITIVE, CK_FALSE)) ||
            (baseExtractable == CK_FALSE &&
            TemplateBoolIs(pTemplate, ulCount, CKA_EXTRACTABLE, CK_TRUE)) ||
            (baseWrapTrusted == CK_TRUE &&
            TemplateBoolIs(pTemplate, ulCount, CKA_WRAP_WITH_TRUSTED,
                           CK_FALSE))) {
        return CKR_TEMPLATE_INCONSISTENT;
    }
    return CKR_OK;
}
#endif

/**
 * Determine the key length of the object.
 *
 * @param  obj         [in]   Symmetric key object.
 * @param  len         [in]   Length of data to make key from.
 * @param  symmKeyLen  [out]  Length of symmetric key in bytes.
 * @return  0 on success.
 */
static int SymmKeyLen(WP11_Object* obj, word32 len, CK_ULONG* symmKeyLen)
{
    int ret;
    word32 valueLen = 0;
    byte data[sizeof(CK_ULONG)];
    CK_ULONG dataLen = sizeof(data);

    ret = WP11_Object_GetAttr(obj, CKA_VALUE_LEN, data, &dataLen);
    if (ret != 0)
        return ret;

    valueLen = (word32)*(CK_ULONG*)data;

    switch (WP11_Object_GetType(obj)) {
        case CKK_AES:
#if defined(WOLFPKCS11_NSS) && !defined(NO_AES)
            /* This is the only wrapping mechanism that we support. NSS chooses
             * the wrapping mechanism from the list in wrapMechanismList in
             * PK11_GetBestWrapMechanism. Unfortunately this relies on a default
             * key length value so let's default to the strongest key. */
            if (valueLen == 0) {
                if (len >= AES_256_KEY_SIZE)
                    valueLen = AES_256_KEY_SIZE;
                else if (len >= AES_192_KEY_SIZE)
                    valueLen = AES_192_KEY_SIZE;
                else
                    valueLen = AES_128_KEY_SIZE;
            }
            FALL_THROUGH;
#endif
        case CKK_HKDF:
        case CKK_GENERIC_SECRET:
        default:
            if (valueLen > 0 && valueLen <= len)
                len = valueLen;
            *symmKeyLen = (CK_ULONG)len;
            break;
    }

    return ret;
}

#ifndef WOLFPKCS11_NO_DERIVE_LENGTH_GUARD
static int DerivedKeyTooShort(CK_BBOOL baseSensitive, CK_BBOOL baseExtractable,
                              CK_ULONG len)
{
    return (baseSensitive == CK_TRUE || baseExtractable == CK_FALSE) &&
           len > 0 && len < WP11_DERIVE_MIN_KEY_SZ;
}
#endif
#endif

#ifdef WOLFSSL_HAVE_PRF
static int SetKeyExtract(WP11_Session* session, byte* ptr, CK_ULONG length,
                         CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulAttributeCount,
                         CK_BBOOL isMac, CK_BBOOL baseSensitive,
                         CK_BBOOL baseExtractable, CK_BBOOL baseWrapTrusted,
                         CK_BBOOL baseAlwaysSensitive,
                         CK_BBOOL baseNeverExtractable, WP11_Object** key)
{
    WP11_Object* secret = NULL;
    int ret;
    CK_ULONG symmKeyLen;
    CK_BBOOL ckTrue = CK_TRUE;
    CK_BBOOL ckFalse = CK_FALSE;
    unsigned char* secretKeyData[2] = { NULL, NULL };
    CK_ULONG secretKeyLen[2] = { 0, 0 };

    ret = (int)CreateObject(session, pTemplate, ulAttributeCount,
                            CKO_SECRET_KEY, &secret);
    if (ret != 0)
        return ret;
    ret = ApplyBaseProtection(secret, baseSensitive, baseExtractable,
                              baseWrapTrusted);
    if (ret != 0) {
        WP11_Object_Free(secret);
        return CKR_FUNCTION_FAILED;
    }

    ret = SymmKeyLen(secret, (word32)length, &symmKeyLen);
#ifndef WOLFPKCS11_NO_DERIVE_LENGTH_GUARD
    if (ret == 0 && DerivedKeyTooShort(baseSensitive, baseExtractable,
                                       symmKeyLen)) {
        WP11_Object_Free(secret);
        return (length < WP11_DERIVE_MIN_KEY_SZ) ? CKR_MECHANISM_PARAM_INVALID :
                                                   CKR_ATTRIBUTE_VALUE_INVALID;
    }
#endif
    if (ret == 0) {
        /* Only use the bottom part of the secret for the key. */
        secretKeyData[0] = (unsigned char*)&symmKeyLen;
        secretKeyLen[0] = sizeof(CK_ULONG);
        secretKeyData[1] = ptr + (length - symmKeyLen);
        secretKeyLen[1] = symmKeyLen;
        ret = WP11_Object_SetSecretKey(secret, secretKeyData, secretKeyLen);
        if (ret != CKR_OK) {
            WP11_Object_Free(secret);
            return CKR_FUNCTION_FAILED;
        }
        ret = (int)SetDerivedStates(secret, baseAlwaysSensitive,
                                    baseNeverExtractable);
        if (ret != CKR_OK) {
            WP11_Object_Free(secret);
            return CKR_FUNCTION_FAILED;
        }
    }
    else {
        WP11_Object_Free(secret);
        return CKR_FUNCTION_FAILED;
    }
    if (isMac) {
        ret = WP11_Object_SetAttr(secret, CKA_DERIVE, &ckTrue,
                                  sizeof(CK_BBOOL));
        if (ret == CKR_OK)
            ret = WP11_Object_SetAttr(secret, CKA_ENCRYPT, &ckFalse,
                                      sizeof(CK_BBOOL));
        if (ret == CKR_OK)
            ret = WP11_Object_SetAttr(secret, CKA_DECRYPT, &ckFalse,
                                      sizeof(CK_BBOOL));
        if (ret == CKR_OK)
            ret = WP11_Object_SetAttr(secret, CKA_SIGN, &ckTrue,
                                      sizeof(CK_BBOOL));
        if (ret == CKR_OK)
            ret = WP11_Object_SetAttr(secret, CKA_VERIFY, &ckTrue,
                                      sizeof(CK_BBOOL));
        if (ret == CKR_OK)
            ret = WP11_Object_SetAttr(secret, CKA_WRAP, &ckFalse,
                                      sizeof(CK_BBOOL));
        if (ret == CKR_OK)
            ret = WP11_Object_SetAttr(secret, CKA_UNWRAP, &ckFalse,
                                      sizeof(CK_BBOOL));
        if (ret != CKR_OK) {
            WP11_Object_Free(secret);
            return CKR_FUNCTION_FAILED;
        }
    }

    *key = secret;
    return CKR_OK;
}

/* The MAC keys are generic secrets of the MAC size; the template's key type
 * and length are for the cipher keys. */
static CK_RV MacKeyTemplate(CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
                            CK_KEY_TYPE* keyType, CK_ATTRIBUTE** macTmpl,
                            CK_ULONG* macCnt)
{
    CK_ATTRIBUTE* attrs;
    size_t total = (size_t)ulCount + 1;
    CK_ULONG i;
    CK_ULONG n = 0;

    if (total > ((size_t)-1) / sizeof(CK_ATTRIBUTE))
        return CKR_DEVICE_MEMORY;
    attrs = (CK_ATTRIBUTE*)XMALLOC(total * sizeof(CK_ATTRIBUTE), NULL,
                                   DYNAMIC_TYPE_TMP_BUFFER);
    if (attrs == NULL)
        return CKR_DEVICE_MEMORY;
    for (i = 0; i < ulCount; i++) {
        if (pTemplate[i].type != CKA_KEY_TYPE &&
                pTemplate[i].type != CKA_VALUE_LEN) {
            attrs[n++] = pTemplate[i];
        }
    }
    attrs[n].type = CKA_KEY_TYPE;
    attrs[n].pValue = keyType;
    attrs[n].ulValueLen = sizeof(*keyType);

    *macTmpl = attrs;
    *macCnt = n + 1;
    return CKR_OK;
}

/* The sizes are passed in bytes, as checked by the caller, and not read from
 * the caller's parameters again. used is set when keys or IVs were returned,
 * even briefly. */
static int Tls12_Extract_Keys(WP11_Session* session,
                            CK_SSL3_KEY_MAT_OUT* keyMat, CK_ULONG macSz,
                            CK_ULONG keySz, CK_ULONG ivSz,
                            CK_ATTRIBUTE_PTR pTemplate,
                            CK_ULONG ulAttributeCount, byte* derivedKey,
                            CK_BBOOL baseSensitive, CK_BBOOL baseExtractable,
                            CK_BBOOL baseWrapTrusted,
                            CK_BBOOL baseAlwaysSensitive,
                            CK_BBOOL baseNeverExtractable, int* used)
{
    int ret = 0;
    int i;
    unsigned char* ptr = derivedKey;
    CK_ULONG length = 0;
    CK_OBJECT_HANDLE* handles[4];
    WP11_Object* keys[4] = { NULL, NULL, NULL, NULL };
    CK_BYTE_PTR ivClient;
    CK_BYTE_PTR ivServer;
    int added = 0;
    CK_KEY_TYPE macKeyType = CKK_GENERIC_SECRET;
    CK_ATTRIBUTE* macTmpl = NULL;
    CK_ULONG macCnt = 0;

    *used = 0;
    if (keyMat == NULL) {
        return CKR_FUNCTION_FAILED;
    }
    ret = (int)MacKeyTemplate(pTemplate, ulAttributeCount, &macKeyType,
                              &macTmpl, &macCnt);
    if (ret != 0)
        return ret;

    handles[0] = &keyMat->hClientMacSecret;
    handles[1] = &keyMat->hServerMacSecret;
    handles[2] = &keyMat->hClientKey;
    handles[3] = &keyMat->hServerKey;

    for (i = 0; i < 4 && ret == 0; i++) {
        length = (i < 2) ? macSz : keySz;
        ret = SetKeyExtract(session, ptr, length,
                (i < 2) ? macTmpl : pTemplate,
                (i < 2) ? macCnt : ulAttributeCount,
                (i < 2) ? CK_TRUE : CK_FALSE,
                baseSensitive, baseExtractable, baseWrapTrusted,
                baseAlwaysSensitive, baseNeverExtractable, &keys[i]);
        ptr += length;
    }
    XFREE(macTmpl, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    /* Check every key before one can be used. */
    for (i = 0; i < 4 && ret == 0; i++) {
        ret = (int)CheckSecretKeyCheckValue(keys[i], pTemplate,
                                            ulAttributeCount);
    }
    while (ret == 0 && added < 4) {
        ret = (int)AddObject(session, keys[added], pTemplate, ulAttributeCount,
                             handles[added]);
        if (ret == 0)
            added++;
    }
    /* Another session can use an added key until it is removed. */
    if (added > 0)
        *used = 1;
    if (ret != 0) {
        for (i = 0; i < 4; i++) {
            if (i < added)
                RemoveAddedObject(session, keys[i], handles[i]);
            else if (keys[i] != NULL)
                WP11_Object_Free(keys[i]);
        }
        return ret;
    }
    ivClient = keyMat->pIVClient;
    ivServer = keyMat->pIVServer;
    if (ivClient != NULL) {
        XMEMCPY(ivClient, ptr, ivSz);
    }
    ptr += ivSz;
    if (ivServer != NULL) {
        XMEMCPY(ivServer, ptr, ivSz);
    }
    return ret;
}
#endif

#ifdef WOLFPKCS11_CONCATENATE
static CK_RV ConcatKeyRv(WP11_Session* session, int ret)
{
    if (ret == 0)
        return CKR_OK;
    if (ret == BAD_STATE_E)
        return UndecodedKeyRv(WP11_Session_GetSlot(session));
    if (ret == NOT_AVAILABLE_E)
        return CKR_KEY_FUNCTION_NOT_PERMITTED;
    return CKR_FUNCTION_FAILED;
}

#endif

#if defined(WOLFPKCS11_CONCATENATE) && \
    !defined(WOLFPKCS11_NO_DERIVE_LENGTH_GUARD)
/* A result that ends inside a protected key lets each of its bytes be found
 * by brute force, so it must hold all or none of such a key. */
static int ConcatCutsProtectedKey(WP11_Object* key, CK_ULONG off,
                                  CK_ULONG len, CK_ULONG reqLen)
{
    CK_BBOOL sensitive = CK_TRUE;
    CK_BBOOL extractable = CK_FALSE;
    CK_ULONG bLen = sizeof(CK_BBOOL);

    if (reqLen <= off || reqLen >= off + len)
        return 0;
    if (WP11_Object_GetAttr(key, CKA_SENSITIVE, &sensitive, &bLen) != 0)
        sensitive = CK_TRUE;
    bLen = sizeof(CK_BBOOL);
    if (WP11_Object_GetAttr(key, CKA_EXTRACTABLE, &extractable, &bLen) != 0)
        extractable = CK_FALSE;
    return sensitive == CK_TRUE || extractable == CK_FALSE;
}
#endif

/**
 * Generate a symmetric key into a new key object.
 *
 * @param  hSession    [in]   Handle of session.
 * @param  pMechanism  [in]   Type of operation to perform with parameters.
 * @param  hBaseKey    [in]   Handle to base key object.
 * @param  pTemplate   [in]   Array of attributes to create key object with.
 * @param  ulCount     [in]   Count of array elements.
 * @param  phKey       [out]  Handle to new key object.
 * @param  merged      [in]   Keys found when the template was merged.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pMechanism, pTemplate or phKey is NULL.
 *          CKR_KEY_HANDLE_INVALID when key object handle is not valid.
 *          CKR_MECHANISM_PARAM_INVALID when mechanism's parameters are not
 *          valid for the operation.
 *          CKR_ATTRIBUTE_VALUE_INVALID when attribute value is not valid for
 *          data type.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when setting an attribute fails.
 *          CKR_MECHANISM_INVALID when the mechanism is not supported with this
 *          type of operation.
 *          CKR_KEY_HANDLE_INVALID when the other key handle is not valid.
 *          CKR_KEY_TYPE_INCONSISTENT when a concatenated key is not a secret
 *          key.
 *          CKR_KEY_FUNCTION_NOT_PERMITTED when a key may not be derived from.
 *          CKR_KEY_SIZE_RANGE when the derived key is too long.
 *          CKR_TEMPLATE_INCOMPLETE when an AES key has no CKA_VALUE_LEN and
 *          is concatenated, or the derived length is not an AES key size.
 *          CKR_TEMPLATE_INCONSISTENT when the template asks for a key that is
 *          less protected than the base key or the concatenated key, or gives
 *          a CKA_VALUE.
 *          CKR_USER_NOT_LOGGED_IN when a token key value is not decoded.
 *          CKR_OK on success.
 */
static CK_RV wp11_C_DeriveKey(CK_SESSION_HANDLE hSession,
                              CK_MECHANISM_PTR pMechanism,
                              CK_OBJECT_HANDLE hBaseKey,
                              CK_ATTRIBUTE_PTR pTemplate,
                              CK_ULONG ulAttributeCount,
                              CK_OBJECT_HANDLE_PTR phKey,
                              WP11_Object** merged)
{
    int ret;
    CK_RV rv = CKR_OK;
    WP11_Session* session;
    WP11_Object* obj = NULL;
#ifdef WP11_DERIVE_SECRET_KEY
    /* The CKM_CONCATENATE_BASE_AND_KEY second key or the HKDF salt key. */
    WP11_Object* otherKey = NULL;
    byte* derivedKey = NULL;
    word32 keyLen;
    CK_ULONG symmKeyLen;
    unsigned char* secretKeyData[2] = { NULL, NULL };
    CK_ULONG secretKeyLen[2] = { 0, 0 };
    /* F-4533: protection attributes inherited from the base key. */
    CK_BBOOL baseSensitive = CK_FALSE;
    CK_BBOOL baseExtractable = CK_TRUE;
    CK_ULONG bLen;
#ifdef WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT
    int inherit = 0;
#else
    int inherit = 1;
#endif
    int dataOnly = 0;
#ifndef WOLFPKCS11_NO_DERIVE_LENGTH_GUARD
    int concat = 0;
#endif
    CK_BBOOL wrapTrusted = CK_FALSE;
    CK_BBOOL baseAlwaysSensitive = CK_FALSE;
    CK_BBOOL baseNeverExtractable = CK_FALSE;
    CK_BBOOL otherState;
    CK_ULONG histLen;
    CK_ATTRIBUTE* valueLenAttr = NULL;
    CK_ULONG reqValueLen = 0;
#if !defined(NO_AES) && !defined(WOLFPKCS11_NSS)
    CK_ATTRIBUTE* keyTypeAttr = NULL;
#endif
#if defined(WOLFSSL_HAVE_PRF) && !defined(WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT)
    int tlsMaster = 0;
#endif
#endif
#ifndef NO_DH
    CK_ULONG dhPrimeLen = 0;
#endif

    WOLFPKCS11_ENTER("C_DeriveKey");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, hBaseKey=%lu, ulAttributeCount=%lu", (unsigned long)hSession, (unsigned long)hBaseKey, (unsigned long)ulAttributeCount);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_DeriveKey", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_DeriveKey", rv);
        return rv;
    }
    if (pMechanism == NULL || pTemplate == NULL ||
            ulAttributeCount > (CK_ULONG)INT_MAX) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_DeriveKey", rv);
        return rv;
    }
    WP11_Session_NoteLogin(session);
    /* phKey can be NULL for CKM_TLS12_KEY_AND_MAC_DERIVE as it is ignored */
    if ((phKey == NULL) &&
        (pMechanism->mechanism != CKM_TLS12_KEY_AND_MAC_DERIVE)) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_DeriveKey", rv);
        return rv;
    }
    /* Only require R/W session for token objects */
    if (!WP11_Session_IsRW(session)) {
        CK_ATTRIBUTE* tokenAttr = NULL;
        FindAttributeType(pTemplate, ulAttributeCount, CKA_TOKEN, &tokenAttr);
        if (tokenAttr != NULL) {
            if (tokenAttr->pValue == NULL ||
                tokenAttr->ulValueLen != sizeof(CK_BBOOL)) {
                rv = CKR_ATTRIBUTE_VALUE_INVALID;
                WOLFPKCS11_LEAVE("C_DeriveKey", rv);
                return rv;
            }
            if (*(CK_BBOOL*)tokenAttr->pValue == CK_TRUE) {
                rv = CKR_SESSION_READ_ONLY;
                WOLFPKCS11_LEAVE("C_DeriveKey", rv);
                return rv;
            }
        }
    }

    ret = WP11_Object_Find(session, hBaseKey, &obj);
    if (ret != 0 || obj != merged[0])
        return CKR_KEY_HANDLE_INVALID;

    /* F-4064: spec-compliance gate - reject keys whose CKA_DERIVE is CK_FALSE.
     * Skipped for NSS, which generates ephemeral EC keys for TLS ECDHE without
     * setting CKA_DERIVE=CK_TRUE and relies on the historic permissive
     * behavior (WP11_NSS_PERMISSIVE_KEY_DEFAULTS is auto-enabled for NSS). */
#ifndef WP11_NSS_PERMISSIVE_KEY_DEFAULTS
    ret = CheckOpSupported(obj, CKA_DERIVE);
#else
    ret = CheckKeyObject(obj, CKA_DERIVE);
    if (ret == CKR_OK)
        ret = (int)CheckKeyDecoded(obj);
#endif
    if (ret != CKR_OK)
        return ret;
    if (pMechanism->mechanism != CKM_TLS12_KEY_AND_MAC_DERIVE &&
            TLS12_ONLY(obj))
        return CKR_KEY_FUNCTION_NOT_PERMITTED;

    rv = CheckPrivateLogin(session, pTemplate, ulAttributeCount,
                           CKO_SECRET_KEY);
    if (rv == CKR_OK)
        rv = CheckSecretKeyTemplate(pTemplate, ulAttributeCount);
    if (rv != CKR_OK)
        return rv;

    switch (pMechanism->mechanism) {
#ifdef HAVE_ECC
        case CKM_ECDH1_DERIVE: {
            CK_ECDH1_DERIVE_PARAMS* params;

            if (WP11_Object_GetType(obj) != CKK_EC)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != sizeof(CK_ECDH1_DERIVE_PARAMS))
                 return CKR_MECHANISM_PARAM_INVALID;
            params = (CK_ECDH1_DERIVE_PARAMS*)pMechanism->pParameter;
            if (params->pPublicData == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (params->ulPublicDataLen == 0)
                return CKR_MECHANISM_PARAM_INVALID;
            /* Largest DER-wrapped uncompressed point of a supported curve. */
            if (params->ulPublicDataLen > (CK_ULONG)(2 * MAX_ECC_BYTES + 4))
                return CKR_MECHANISM_PARAM_INVALID;
            if (params->kdf != CKD_NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (params->pSharedData != NULL || params->ulSharedDataLen != 0)
                return CKR_MECHANISM_PARAM_INVALID;

            keyLen = (word32)(params->ulPublicDataLen / 2);
            derivedKey = (byte*)XMALLOC(keyLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (derivedKey == NULL)
                return CKR_DEVICE_MEMORY;
            XMEMSET(derivedKey, 0, keyLen);

            ret = WP11_EC_Derive(params->pPublicData,
                                    (word32)params->ulPublicDataLen, derivedKey,
                                    &keyLen, obj);
            if (ret == (int)CKR_MECHANISM_PARAM_INVALID)
                rv = CKR_MECHANISM_PARAM_INVALID;
            else if (ret == MEMORY_E || ret == MP_MEM)
                rv = CKR_DEVICE_MEMORY;
            else if (ret != 0)
                rv = CKR_FUNCTION_FAILED;
            break;
        }
#endif
#ifdef WOLFPKCS11_HKDF
        case CKM_HKDF_DERIVE:
        case CKM_HKDF_DATA: {
            CK_HKDF_PARAMS_PTR kdfParams;
            CK_ATTRIBUTE *lenAttr = NULL;
            WP11_Object* saltObj = NULL;

            /* Data-derive feeds a CKO_DATA object, which has no key type.
             * Only a key base object is checked for an HKDF-compatible type. */
            if (WP11_Object_GetClass(obj) != CKO_DATA &&
                WP11_Object_GetType(obj) != CKK_HKDF &&
                WP11_Object_GetType(obj) != CKK_GENERIC_SECRET)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen != sizeof(CK_HKDF_PARAMS))
                return CKR_MECHANISM_PARAM_INVALID;
            kdfParams = (CK_HKDF_PARAMS_PTR)pMechanism->pParameter;
            if (!kdfParams->bExpand && !kdfParams->bExtract)
                return CKR_MECHANISM_PARAM_INVALID;
            if (kdfParams->bExtract &&
                kdfParams->ulSaltType == CKF_HKDF_SALT_DATA &&
                !CK_ULONG_FITS_WORD32(kdfParams->ulSaltLen))
                return CKR_MECHANISM_PARAM_INVALID;
            if (kdfParams->bExpand &&
                !CK_ULONG_FITS_WORD32(kdfParams->ulInfoLen))
                return CKR_MECHANISM_PARAM_INVALID;
            if (kdfParams->bExtract &&
                    kdfParams->ulSaltType == CKF_HKDF_SALT_KEY) {
                /* The salt key is the HMAC key of HKDF-Extract. */
                if (WP11_Object_Find(session, kdfParams->hSaltKey,
                                     &saltObj) != 0)
                    return CKR_MECHANISM_PARAM_INVALID;
                if (saltObj != merged[1])
                    return CKR_KEY_HANDLE_INVALID;
                if (WP11_Object_GetClass(saltObj) != CKO_SECRET_KEY ||
                        !WP11_KeyType_IsSecret(WP11_Object_GetType(saltObj)))
                    return CKR_MECHANISM_PARAM_INVALID;
#ifndef WP11_NSS_PERMISSIVE_KEY_DEFAULTS
                ret = CheckOpSupported(saltObj, CKA_DERIVE);
#else
                ret = (int)CheckKeyDecoded(saltObj);
#endif
                if (ret != CKR_OK)
                    return ret;
                if (TLS12_ONLY(saltObj))
                    return CKR_KEY_FUNCTION_NOT_PERMITTED;
#ifndef WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT
                /* The derived key depends on the salt key's value, so it
                 * takes the salt key's protection as it does that of the
                 * second key of CKM_CONCATENATE_BASE_AND_KEY. */
                otherKey = saltObj;
#endif
            }

            FindAttributeType(pTemplate, ulAttributeCount, CKA_VALUE_LEN,
                &lenAttr);
            if (kdfParams->bExpand) {
                CK_ULONG reqLen;
                if (!lenAttr || !lenAttr->pValue) {
                    return CKR_ATTRIBUTE_VALUE_INVALID;
                }
                if (lenAttr->ulValueLen != sizeof(CK_ULONG)) {
                    return CKR_ATTRIBUTE_VALUE_INVALID;
                }
                XMEMCPY(&reqLen, lenAttr->pValue, sizeof(CK_ULONG));
                if (reqLen == 0 || reqLen > WP11_MAX_SYM_KEY_SZ) {
                    return CKR_ATTRIBUTE_VALUE_INVALID;
                }
                keyLen = (word32)reqLen;
            }
            else {
                keyLen = WC_MAX_DIGEST_SIZE;
            }
            derivedKey = (byte*)XMALLOC(keyLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (derivedKey == NULL)
                return CKR_DEVICE_MEMORY;
            XMEMSET(derivedKey, 0, keyLen);

            ret = WP11_KDF_Derive(session, kdfParams, derivedKey, &keyLen, obj);

            /* A parameter check reports a CK_RV, not a wolfCrypt error. */
            if (ret > 0)
                rv = (CK_RV)ret;
            else if (ret != 0)
                rv = CKR_FUNCTION_FAILED;
            break;
        }
#endif
#ifndef NO_DH
        case CKM_DH_PKCS_DERIVE:
            if (WP11_Object_GetType(obj) != CKK_DH)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen == 0 ||
                pMechanism->ulParameterLen > WP11_MAX_DH_KEY_SZ)
                return CKR_MECHANISM_PARAM_INVALID;

            /* The secret is bounded by the prime, not by the peer value. */
            if (WP11_Object_GetAttr(obj, CKA_PRIME, NULL, &dhPrimeLen) != 0 ||
                    dhPrimeLen > WP11_MAX_DH_KEY_SZ)
                return CKR_FUNCTION_FAILED;
            keyLen = (word32)dhPrimeLen;
            derivedKey = (byte*)XMALLOC(keyLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (derivedKey == NULL)
                return CKR_DEVICE_MEMORY;
            XMEMSET(derivedKey, 0, keyLen);

            /* Without a CKA_VALUE_LEN the secret drops its leading zero
             * bytes, as TLS 1.2 (RFC 5246 8.1.2) uses it. */
            FindAttributeType(pTemplate, ulAttributeCount, CKA_VALUE_LEN,
                              &valueLenAttr);
            if ((valueLenAttr != NULL) && (valueLenAttr->pValue != NULL) &&
                    (valueLenAttr->ulValueLen == sizeof(CK_ULONG))) {
                XMEMCPY(&reqValueLen, valueLenAttr->pValue, sizeof(CK_ULONG));
            }
            ret = WP11_Dh_Derive((unsigned char*)pMechanism->pParameter,
                                    (int)pMechanism->ulParameterLen, derivedKey,
                                    &keyLen, reqValueLen == 0, obj);
            if (ret != 0)
                rv = CKR_FUNCTION_FAILED;
            break;
#endif
#ifndef NO_AES
#ifdef HAVE_AES_CBC
        case CKM_AES_CBC_ENCRYPT_DATA: {
            CK_AES_CBC_ENCRYPT_DATA_PARAMS* params;
            if (WP11_Object_GetType(obj) != CKK_AES)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen !=
                    sizeof(CK_AES_CBC_ENCRYPT_DATA_PARAMS))
                return CKR_MECHANISM_PARAM_INVALID;
            params = (CK_AES_CBC_ENCRYPT_DATA_PARAMS*)pMechanism->pParameter;
            if (!CK_ULONG_FITS_WORD32(params->length) || params->length % 16)
                return CKR_MECHANISM_PARAM_INVALID;

            keyLen = (word32)params->length;
            derivedKey = (byte*)XMALLOC(keyLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (derivedKey == NULL)
                return CKR_DEVICE_MEMORY;
            XMEMSET(derivedKey, 0, keyLen);

            ret = WP11_AesCbc_DeriveKey(params->pData, (word32)params->length,
                    derivedKey, params->iv, obj);
            if (ret != 0)
                rv = CKR_FUNCTION_FAILED;
            break;
        }
#endif
#endif
#ifdef WOLFSSL_HAVE_PRF
        case CKM_TLS12_KEY_AND_MAC_DERIVE:
        {
            CK_TLS12_KEY_MAT_PARAMS* tlsParams = NULL;
            CK_SSL3_KEY_MAT_OUT* keyMat;
            CK_MECHANISM_TYPE prf;
            CK_ULONG macBits;
            CK_ULONG keyBits;
            CK_ULONG ivBits;
            CK_ULONG tmplLen;
            int used = 0;
#ifndef WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT
            int tied = 0;
#endif
            if (WP11_Object_GetType(obj) != CKK_GENERIC_SECRET)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen !=
                sizeof(CK_TLS12_KEY_MAT_PARAMS))
                return CKR_MECHANISM_PARAM_INVALID;
            tlsParams = (CK_TLS12_KEY_MAT_PARAMS*) pMechanism->pParameter;
            /* Read once: the checks below must hold for what is used. */
            keyMat = tlsParams->pReturnedKeyMaterial;
            prf = tlsParams->prfHashMechanism;
            macBits = tlsParams->ulMacSizeInBits;
            keyBits = tlsParams->ulKeySizeInBits;
            ivBits = tlsParams->ulIVSizeInBits;
            if (keyMat == NULL ||
                tlsParams->RandomInfo.pClientRandom == NULL ||
                tlsParams->RandomInfo.pServerRandom == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            keyMat->hClientMacSecret = CK_INVALID_HANDLE;
            keyMat->hServerMacSecret = CK_INVALID_HANDLE;
            keyMat->hClientKey = CK_INVALID_HANDLE;
            keyMat->hServerKey = CK_INVALID_HANDLE;
#ifndef WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT
            GetBaseProtection(obj, &baseSensitive, &baseExtractable);
            wrapTrusted = KeyWrapTrusted(obj);
            rv = CheckDeriveProtection(pTemplate, ulAttributeCount,
                                       baseSensitive, baseExtractable,
                                       wrapTrusted);
            if (rv != CKR_OK)
                return rv;
#endif
            rv = CheckMacKeyTemplate(obj);
            if (rv != CKR_OK)
                return rv;

            /* Each field is extracted separately in whole bytes */
            if ((macBits % 8) != 0 || (keyBits % 8) != 0 ||
                    (ivBits % 8) != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            rv = GetTemplateValueLen(obj, CKA_DERIVE_TEMPLATE, &tmplLen);
            if (rv != CKR_OK)
                return rv;
            /* A derive template length must match the MAC key size. */
            if (tmplLen != 0 && tmplLen != macBits / 8)
                return CKR_TEMPLATE_INCONSISTENT;
            FindAttributeType(pTemplate, ulAttributeCount, CKA_VALUE_LEN,
                              &valueLenAttr);
            if ((valueLenAttr != NULL) && (valueLenAttr->pValue != NULL) &&
                    (valueLenAttr->ulValueLen == sizeof(CK_ULONG))) {
                XMEMCPY(&reqValueLen, valueLenAttr->pValue, sizeof(CK_ULONG));
                if (reqValueLen != keyBits / 8)
                    return CKR_TEMPLATE_INCONSISTENT;
            }
            /* The caps also keep the key block length far below word32. */
            if (macBits > TLS12_KEY_MAT_MAX_MAC_BITS ||
                    keyBits > TLS12_KEY_MAT_MAX_KEY_BITS) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            /* The IVs are returned in the clear and the key block is the same
             * byte stream whatever sizes are asked for. Allow only a cipher
             * sized IV after a cipher sized key, as every TLS 1.2 cipher suite
             * has, so the IVs can't be used to read out the key block from its
             * start. */
            if (ivBits > TLS12_KEY_MAT_MAX_IV_BITS)
                return CKR_MECHANISM_PARAM_INVALID;
            if (ivBits != 0 && keyBits < TLS12_KEY_MAT_MIN_IV_KEY_BITS)
                return CKR_MECHANISM_PARAM_INVALID;
            keyLen = (word32)((2 * (macBits + keyBits + ivBits)) / 8);
            if (keyLen == 0)
                return CKR_MECHANISM_PARAM_INVALID;

            derivedKey = (byte*)XMALLOC(keyLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (derivedKey == NULL)
                return CKR_DEVICE_MEMORY;
            XMEMSET(derivedKey, 0, keyLen);
            ret = 0;
#ifndef WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT
            /* The keys of a protected master secret come out protected, so
             * tie the secret to one PRF hash and set of sizes before the PRF
             * runs. Other sizes would return those keys' bytes as IVs. */
            if (baseSensitive == CK_TRUE || baseExtractable == CK_FALSE) {
                ret = WP11_Object_StartTls12KeyMat(obj, prf, macBits, keyBits,
                                                   ivBits);
                /* A reload replaced the base key since it was looked up. */
                if (ret == WP11_OBJECT_ALREADY_REMOVED)
                    ret = (int)CKR_FUNCTION_FAILED;
                else if (ret == BAD_STATE_E)
                    ret = (int)CKR_KEY_FUNCTION_NOT_PERMITTED;
                tied = (ret == 0);
            }
#endif
            if (ret == 0) {
                ret = WP11_Tls12_Master_Key_Derive(&tlsParams->RandomInfo,
                                                   prf, "key expansion", 13,
                                                   derivedKey, keyLen,
                                                   CK_FALSE, obj);
            }
            if (ret == 0) {
                histLen = sizeof(CK_BBOOL);
                if (WP11_Object_GetAttr(obj, CKA_ALWAYS_SENSITIVE,
                                        &baseAlwaysSensitive, &histLen) != 0)
                    baseAlwaysSensitive = CK_FALSE;
                histLen = sizeof(CK_BBOOL);
                if (WP11_Object_GetAttr(obj, CKA_NEVER_EXTRACTABLE,
                                        &baseNeverExtractable, &histLen) != 0)
                    baseNeverExtractable = CK_FALSE;
                ret = Tls12_Extract_Keys(session, keyMat, macBits / 8,
                                         keyBits / 8, ivBits / 8, pTemplate,
                                         ulAttributeCount, derivedKey,
                                         baseSensitive, baseExtractable,
                                         wrapTrusted, baseAlwaysSensitive,
                                         baseNeverExtractable, &used);
            }
#ifndef WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT
            if (tied)
                WP11_Object_EndTls12KeyMat(obj, used);
#else
            (void)used;
#endif

            /* Freeing here so that we don't attempt to generate a key at the
             * end of the function */
            wc_ForceZero(derivedKey, keyLen);
            XFREE(derivedKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            derivedKey = NULL;

            /* Key extraction reports a CK_RV, the derive a wolfCrypt error. */
            if (ret > 0)
                rv = (CK_RV)ret;
            else if (ret != 0)
                rv = CKR_FUNCTION_FAILED;
            break;
        }
        case CKM_TLS12_MASTER_KEY_DERIVE:
        case CKM_TLS12_MASTER_KEY_DERIVE_DH:
        {
            CK_TLS12_MASTER_KEY_DERIVE_PARAMS* prfParams;
            if (WP11_Object_GetType(obj) != CKK_GENERIC_SECRET)
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen !=
                sizeof(CK_TLS12_MASTER_KEY_DERIVE_PARAMS))
                return CKR_MECHANISM_PARAM_INVALID;
            prfParams = (CK_TLS12_MASTER_KEY_DERIVE_PARAMS*)
                pMechanism->pParameter;
            if (prfParams->RandomInfo.pClientRandom == NULL ||
                prfParams->RandomInfo.pServerRandom == NULL)
                return CKR_MECHANISM_PARAM_INVALID;

            if (pMechanism->mechanism == CKM_TLS12_MASTER_KEY_DERIVE) {
                if (prfParams->pVersion == NULL)
                    return CKR_MECHANISM_PARAM_INVALID;
                if ((prfParams->pVersion->major != 3) ||
                    (prfParams->pVersion->minor != 3))
                    return CKR_MECHANISM_PARAM_INVALID;
            }

            keyLen = PRF_KEY_SIZE;
            derivedKey = (byte*)XMALLOC(keyLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (derivedKey == NULL)
                return CKR_DEVICE_MEMORY;
            XMEMSET(derivedKey, 0, keyLen);

            ret = WP11_Tls12_Master_Key_Derive(&prfParams->RandomInfo,
                                               prfParams->prfHashMechanism,
                                               "master secret", 13,
                                               derivedKey, keyLen, CK_TRUE,
                                               obj);

            /* Parameter checks report a CK_RV, the derive a wolfCrypt
             * error. */
            if (ret > 0)
                rv = (CK_RV)ret;
            else if (ret != 0)
                rv = CKR_FUNCTION_FAILED;
#ifndef WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT
            tlsMaster = 1;
#endif
            break;
        }
#ifdef WOLFPKCS11_NSS
        case CKM_NSS_TLS_EXTENDED_MASTER_KEY_DERIVE:
        case CKM_NSS_TLS_EXTENDED_MASTER_KEY_DERIVE_DH:
        {
            CK_NSS_TLS_EXTENDED_MASTER_KEY_DERIVE_PARAMS* nssParams = NULL;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->ulParameterLen !=
                sizeof(CK_NSS_TLS_EXTENDED_MASTER_KEY_DERIVE_PARAMS))
                return CKR_MECHANISM_PARAM_INVALID;
            nssParams = (CK_NSS_TLS_EXTENDED_MASTER_KEY_DERIVE_PARAMS*)
                pMechanism->pParameter;
            if (nssParams->pSessionHash == NULL ||
                !CK_ULONG_FITS_WORD32(nssParams->ulSessionHashLen))
                return CKR_MECHANISM_PARAM_INVALID;

            keyLen = PRF_KEY_SIZE;
            derivedKey = (byte*)XMALLOC(keyLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (derivedKey == NULL)
                return CKR_DEVICE_MEMORY;
            XMEMSET(derivedKey, 0, keyLen);

            ret = WP11_Nss_Tls12_Master_Key_Derive(nssParams->pSessionHash,
                                                   nssParams->ulSessionHashLen,
                                                   nssParams->prfHashMechanism,
                                                   "extended master secret", 22,
                                                   derivedKey, keyLen, obj);

            /* Parameter checks report a CK_RV, the derive a wolfCrypt
             * error. */
            if (ret > 0)
                rv = (CK_RV)ret;
            else if (ret != 0)
                rv = CKR_FUNCTION_FAILED;
            break;
        }
#endif
#endif
#ifdef WOLFPKCS11_CONCATENATE
        case CKM_CONCATENATE_BASE_AND_KEY:
        case CKM_CONCATENATE_BASE_AND_DATA:
        case CKM_CONCATENATE_DATA_AND_BASE: {
            CK_KEY_DERIVATION_STRING_DATA* strData = NULL;
            CK_ATTRIBUTE* lenAttr = NULL;
            CK_ATTRIBUTE* typeAttr = NULL;
            CK_ULONG baseLen = 0;
            CK_ULONG addLen = 0;
            CK_ULONG totalLen;
            CK_ULONG reqLen;
            word32 keySz;

            if (WP11_Object_GetClass(obj) != CKO_SECRET_KEY ||
                    !WP11_KeyType_IsSecret(WP11_Object_GetType(obj)))
                return CKR_KEY_TYPE_INCONSISTENT;
            if (pMechanism->pParameter == NULL)
                return CKR_MECHANISM_PARAM_INVALID;
            if (pMechanism->mechanism == CKM_CONCATENATE_BASE_AND_KEY) {
                if (pMechanism->ulParameterLen != sizeof(CK_OBJECT_HANDLE))
                    return CKR_MECHANISM_PARAM_INVALID;
                if (WP11_Object_Find(session,
                        *(CK_OBJECT_HANDLE*)pMechanism->pParameter,
                        &otherKey) != 0 || otherKey != merged[1])
                    return CKR_KEY_HANDLE_INVALID;
                if (WP11_Object_GetClass(otherKey) != CKO_SECRET_KEY ||
                        !WP11_KeyType_IsSecret(WP11_Object_GetType(otherKey)))
                    return CKR_KEY_TYPE_INCONSISTENT;
                if (TLS12_ONLY(otherKey))
                    return CKR_KEY_FUNCTION_NOT_PERMITTED;
#ifndef WP11_NSS_PERMISSIVE_KEY_DEFAULTS
                ret = CheckOpSupported(otherKey, CKA_DERIVE);
                if (ret != CKR_OK)
                    return ret;
#endif
                ret = WP11_Concat_KeyLen(otherKey, &keySz);
                if (ret != 0)
                    return ConcatKeyRv(session, ret);
                addLen = keySz;
            }
            else {
                if (pMechanism->ulParameterLen !=
                        sizeof(CK_KEY_DERIVATION_STRING_DATA))
                    return CKR_MECHANISM_PARAM_INVALID;
                strData = (CK_KEY_DERIVATION_STRING_DATA*)
                    pMechanism->pParameter;
                if (strData->pData == NULL && strData->ulLen > 0)
                    return CKR_MECHANISM_PARAM_INVALID;
                if (strData->ulLen >
                        (CK_ULONG)WOLFSSL_MAX_32BIT - WP11_MAX_SYM_KEY_SZ)
                    return CKR_KEY_SIZE_RANGE;
                addLen = strData->ulLen;
            }
            ret = WP11_Concat_KeyLen(obj, &keySz);
            if (ret != 0)
                return ConcatKeyRv(session, ret);
            baseLen = keySz;
            totalLen = baseLen + addLen;
            reqLen = totalLen;

            FindAttributeType(pTemplate, ulAttributeCount, CKA_VALUE_LEN,
                              &lenAttr);
            if (lenAttr != NULL) {
                if (lenAttr->pValue == NULL ||
                        lenAttr->ulValueLen != sizeof(CK_ULONG))
                    return CKR_ATTRIBUTE_VALUE_INVALID;
                XMEMCPY(&reqLen, lenAttr->pValue, sizeof(CK_ULONG));
                if (reqLen == 0 || reqLen > totalLen)
                    return CKR_ATTRIBUTE_VALUE_INVALID;
#ifndef WOLFPKCS11_NO_DERIVE_LENGTH_GUARD
                if (ConcatCutsProtectedKey(obj, (pMechanism->mechanism ==
                        CKM_CONCATENATE_DATA_AND_BASE) ? addLen : 0, baseLen,
                        reqLen) || (otherKey != NULL &&
                        ConcatCutsProtectedKey(otherKey, baseLen, addLen,
                                               reqLen)))
                    return CKR_ATTRIBUTE_VALUE_INVALID;
#endif
            }
            else {
                FindAttributeType(pTemplate, ulAttributeCount, CKA_KEY_TYPE,
                                  &typeAttr);
                if (typeAttr != NULL &&
                        *(CK_KEY_TYPE*)typeAttr->pValue == CKK_AES)
                    return CKR_TEMPLATE_INCOMPLETE;
            }
            if (reqLen == 0 || reqLen > WP11_MAX_SYM_KEY_SZ)
                return CKR_KEY_SIZE_RANGE;
            inherit = 1;
#ifndef WOLFPKCS11_NO_DERIVE_LENGTH_GUARD
            concat = 1;
#endif
            dataOnly = pMechanism->mechanism == CKM_CONCATENATE_DATA_AND_BASE &&
                       reqLen <= addLen;

            keyLen = (word32)reqLen;
            derivedKey = (byte*)XMALLOC(keyLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            if (derivedKey == NULL)
                return CKR_DEVICE_MEMORY;
            XMEMSET(derivedKey, 0, keyLen);

            ret = WP11_Concat_Derive(obj, otherKey,
                    (strData != NULL) ? strData->pData : NULL,
                    (strData != NULL) ? (word32)strData->ulLen : 0,
                    pMechanism->mechanism == CKM_CONCATENATE_DATA_AND_BASE,
                    derivedKey, keyLen);
            rv = ConcatKeyRv(session, ret);
            break;
        }
#endif
        default:
            (void)ulAttributeCount;
            return CKR_MECHANISM_INVALID;
    }

#ifdef WP11_DERIVE_SECRET_KEY
    if ((ret == 0) && (derivedKey != NULL)) {
        /* F-4533: read the base key's protection bits while `obj' still
         * refers to it, before CreateObject reuses `obj' for the new key. */
        if (inherit) {
            /* A data object base is readable and its CKA_EXTRACTABLE reads
             * CK_FALSE, so only an HKDF salt key protects the derived key. */
            if (WP11_Object_GetClass(obj) != CKO_DATA) {
                GetBaseProtection(obj, &baseSensitive, &baseExtractable);
                wrapTrusted = KeyWrapTrusted(obj);
            }
            if (otherKey != NULL && KeyWrapTrusted(otherKey) == CK_TRUE)
                wrapTrusted = CK_TRUE;
            bLen = sizeof(CK_BBOOL);
            if (otherKey != NULL && WP11_Object_GetAttr(otherKey,
                    CKA_SENSITIVE, &otherState, &bLen) == 0 &&
                    otherState == CK_TRUE)
                baseSensitive = CK_TRUE;
            bLen = sizeof(CK_BBOOL);
            if (otherKey != NULL && WP11_Object_GetAttr(otherKey,
                    CKA_EXTRACTABLE, &otherState, &bLen) == 0 &&
                    otherState == CK_FALSE)
                baseExtractable = CK_FALSE;
        }
        histLen = sizeof(CK_BBOOL);
        if (WP11_Object_GetAttr(obj, CKA_ALWAYS_SENSITIVE,
                                &baseAlwaysSensitive, &histLen) != 0)
            baseAlwaysSensitive = CK_FALSE;
        histLen = sizeof(CK_BBOOL);
        if (WP11_Object_GetAttr(obj, CKA_NEVER_EXTRACTABLE,
                                &baseNeverExtractable, &histLen) != 0)
            baseNeverExtractable = CK_FALSE;
        if (otherKey != NULL) {
            histLen = sizeof(CK_BBOOL);
            if (WP11_Object_GetAttr(otherKey, CKA_ALWAYS_SENSITIVE,
                                    &otherState, &histLen) != 0 ||
                    otherState != CK_TRUE)
                baseAlwaysSensitive = CK_FALSE;
            histLen = sizeof(CK_BBOOL);
            if (WP11_Object_GetAttr(otherKey, CKA_NEVER_EXTRACTABLE,
                                    &otherState, &histLen) != 0 ||
                    otherState != CK_TRUE)
                baseNeverExtractable = CK_FALSE;
        }
        if (dataOnly) {
            baseAlwaysSensitive = CK_FALSE;
            baseNeverExtractable = CK_FALSE;
        }
        FindAttributeType(pTemplate, ulAttributeCount, CKA_VALUE_LEN,
                          &valueLenAttr);
        if ((valueLenAttr != NULL) && (valueLenAttr->pValue != NULL) &&
                (valueLenAttr->ulValueLen == sizeof(CK_ULONG))) {
            XMEMCPY(&reqValueLen, valueLenAttr->pValue, sizeof(CK_ULONG));
        }
        if (reqValueLen > keyLen)
            rv = CKR_ATTRIBUTE_VALUE_INVALID;
#ifndef WOLFPKCS11_NO_DERIVE_LENGTH_GUARD
        if (rv == CKR_OK && !concat &&
                DerivedKeyTooShort(baseSensitive, baseExtractable,
                                   (reqValueLen > 0) ? reqValueLen : keyLen))
            rv = CKR_ATTRIBUTE_VALUE_INVALID;
#endif
#ifndef WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT
        if (rv == CKR_OK) {
            rv = CheckDeriveProtection(pTemplate, ulAttributeCount,
                                       baseSensitive, baseExtractable,
                                       wrapTrusted);
        }
#endif
#if !defined(NO_AES) && !defined(WOLFPKCS11_NSS)
        if (rv == CKR_OK && valueLenAttr == NULL) {
            FindAttributeType(pTemplate, ulAttributeCount, CKA_KEY_TYPE,
                              &keyTypeAttr);
            if (keyTypeAttr != NULL &&
                    *(CK_KEY_TYPE*)keyTypeAttr->pValue == CKK_AES &&
                    keyLen != AES_128_KEY_SIZE && keyLen != AES_192_KEY_SIZE &&
                    keyLen != AES_256_KEY_SIZE) {
                rv = CKR_TEMPLATE_INCOMPLETE;
            }
        }
#endif
        if (rv == CKR_OK) {
            rv = CreateObject(session, pTemplate, ulAttributeCount,
                              CKO_SECRET_KEY, &obj);
        }
        if (rv == CKR_OK) {
            /* obj now refers to the newly created derived key. */
            /* A derived key defaults to its base key's protection. */
            if (ApplyBaseProtection(obj, baseSensitive, baseExtractable,
                                    wrapTrusted) != 0)
                rv = CKR_FUNCTION_FAILED;
            if (rv != CKR_OK)
                WP11_Object_Free(obj);
        }
        if (rv == CKR_OK) {
            ret = SymmKeyLen(obj, keyLen, &symmKeyLen);
            if (ret == 0) {
                /* Only use the bottom part of the secret for the key. */
                secretKeyData[0] = (unsigned char*)&symmKeyLen;
                secretKeyLen[0] = sizeof(CK_ULONG);
                secretKeyData[1] = derivedKey + (keyLen - symmKeyLen);
                secretKeyLen[1] = symmKeyLen;
                ret = WP11_Object_SetSecretKey(obj, secretKeyData,
                                                secretKeyLen);
                if (ret != 0) {
                    WP11_Object_Free(obj);
                    rv = CKR_FUNCTION_FAILED;
                }
#if defined(WOLFSSL_HAVE_PRF) && !defined(WOLFPKCS11_LEGACY_DERIVE_NO_INHERIT)
                /* Kept to the TLS mechanisms from the start, as its sizes
                 * aren't known until the first key and MAC derive. Done before
                 * AddObject, so no other call can use it first. */
                if (ret == 0 && tlsMaster) {
                    CK_BBOOL masterSensitive;
                    CK_BBOOL masterExtractable;

                    GetBaseProtection(obj, &masterSensitive,
                                      &masterExtractable);
                    if (masterSensitive == CK_TRUE ||
                            masterExtractable == CK_FALSE)
                        WP11_Object_SetTls12Only(obj);
                }
#endif
                if (ret == 0) {
                    /* Set before AddObject so a token store has them. */
                    rv = SetDerivedStates(obj, baseAlwaysSensitive,
                                          baseNeverExtractable);
                    if (rv == CKR_OK) {
                        rv = AddObject(session, obj, pTemplate,
                                        ulAttributeCount, phKey);
                    }
                    if (rv != CKR_OK)
                        WP11_Object_Free(obj);
                }
            }
            else {
                WP11_Object_Free(obj);
                rv = CKR_FUNCTION_FAILED;
            }
        }
    }

    if (derivedKey != NULL) {
        wc_ForceZero(derivedKey, keyLen);
        XFREE(derivedKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif

    return rv;
}

/* Logout must not free an object this call may still be using. */
CK_RV C_DeriveKey(CK_SESSION_HANDLE hSession,
                  CK_MECHANISM_PTR pMechanism,
                  CK_OBJECT_HANDLE hBaseKey,
                  CK_ATTRIBUTE_PTR pTemplate,
                  CK_ULONG ulAttributeCount,
                  CK_OBJECT_HANDLE_PTR phKey)
{
    CK_RV rv;
    MergedTemplate m;
    CK_OBJECT_HANDLE hOther = CK_INVALID_HANDLE;
    CK_MECHANISM mech;
    WP11_Session* session;
#ifdef WOLFPKCS11_HKDF
    CK_HKDF_PARAMS hkdf;
#endif
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    /* Derive with the same second key whose template was merged. */
    if (pMechanism != NULL) {
        mech = *pMechanism;
#ifdef WOLFPKCS11_CONCATENATE
        if (mech.mechanism == CKM_CONCATENATE_BASE_AND_KEY &&
                mech.pParameter != NULL &&
                mech.ulParameterLen == sizeof(CK_OBJECT_HANDLE)) {
            hOther = *(CK_OBJECT_HANDLE*)mech.pParameter;
            mech.pParameter = &hOther;
        }
#endif
#ifdef WOLFPKCS11_HKDF
        if ((mech.mechanism == CKM_HKDF_DERIVE ||
                mech.mechanism == CKM_HKDF_DATA) &&
                mech.pParameter != NULL &&
                mech.ulParameterLen == sizeof(CK_HKDF_PARAMS)) {
            hkdf = *(CK_HKDF_PARAMS*)mech.pParameter;
            if (hkdf.bExtract && hkdf.ulSaltType == CKF_HKDF_SALT_KEY)
                hOther = hkdf.hSaltKey;
            mech.pParameter = &hkdf;
        }
#endif
        pMechanism = &mech;
    }
    /* Read the keys as stored before their templates are merged. */
    if (WP11_Library_IsInitialized() &&
            WP11_Session_Get(hSession, &session) == 0) {
        (void)RefreshForObject(session,
            WP11_Object_HandleOnToken(hBaseKey) ? hBaseKey : hOther);
    }
    rv = BuildKeyTemplate(hSession, hBaseKey, hOther, CKA_DERIVE_TEMPLATE,
                          pTemplate, ulAttributeCount, &m);
    if (rv != CKR_OK && phKey != NULL)
        *phKey = CK_INVALID_HANDLE;
    else if (rv == CKR_OK) {
        rv = wp11_C_DeriveKey(hSession, pMechanism, hBaseKey, m.attrs, m.cnt,
                              phKey, m.key);
    }
    FreeMergedTemplate(&m);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

/**
 * Seed the token's random number generator.
 *
 * @param  hSession   [in]  Handle of session.
 * @param  pSeed      [in]  Seed data.
 * @param  ulSeedLen  [in]  Length of seed data in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pSeed is NULL.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when seeding the random fails.
 *          CKR_OK on success.
 */
CK_RV C_SeedRandom(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pSeed,
                   CK_ULONG ulSeedLen)
{
    int ret;
    WP11_Session* session;
    WP11_Slot* slot;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_SeedRandom");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulSeedLen=%lu", (unsigned long)hSession, (unsigned long)ulSeedLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_SeedRandom", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_SeedRandom", rv);
        return rv;
    }
    if (pSeed == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_SeedRandom", rv);
        return rv;
    }

    /* The seed is passed to the RNG as a one-shot nonce whose length is an
     * int; a length that does not fit cannot be honoured without truncation
     * (and repeatedly re-seeding would discard, not accumulate, entropy), so
     * reject it rather than silently using a truncated length. */
    if (ulSeedLen > (CK_ULONG)INT_MAX) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_SeedRandom", rv);
        return rv;
    }

    slot = WP11_Session_GetSlot(session);
    ret = WP11_Slot_SeedRandom(slot, pSeed, (int)ulSeedLen);
    if (ret == MEMORY_E) {
        rv = CKR_DEVICE_MEMORY;
        WOLFPKCS11_LEAVE("C_SeedRandom", rv);
        return rv;
    }
    if (ret != 0) {
        rv = CKR_FUNCTION_FAILED;
        WOLFPKCS11_LEAVE("C_SeedRandom", rv);
        return rv;
    }

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_SeedRandom", rv);
    return rv;
}

/**
 * Generate random data using token's random number generator.
 *
 * @param  hSession     [in]  Handle of session.
 * @param  pRandomData  [in]  Buffer to hold random data.
 * @param  ulRandomLen  [in]  Length of buffer in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pRandomData is NULL.
 *          CKR_DEVICE_MEMORY when dynamic memory allocation fails.
 *          CKR_FUNCTION_FAILED when generating random data fails.
 *          CKR_OK on success.
 */
CK_RV C_GenerateRandom(CK_SESSION_HANDLE hSession,
                       CK_BYTE_PTR pRandomData, CK_ULONG ulRandomLen)
{
    int ret;
    WP11_Session* session;
    WP11_Slot* slot;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_GenerateRandom");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulRandomLen=%lu", (unsigned long)hSession, (unsigned long)ulRandomLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_GenerateRandom", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_GenerateRandom", rv);
        return rv;
    }
    if (pRandomData == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_GenerateRandom", rv);
        return rv;
    }

    slot = WP11_Session_GetSlot(session);
    /* ulRandomLen is a CK_ULONG which may exceed the range of the int taken by
     * WP11_Slot_GenerateRandom(). Generate in bounded chunks so the entire
     * requested buffer is filled instead of silently truncating the length. */
    ret = 0;
    {
        CK_ULONG offset = 0;
        while (offset < ulRandomLen) {
            CK_ULONG remaining = ulRandomLen - offset;
            int chunk = (remaining > WOLFPKCS11_RNG_MAX_GEN) ?
                (int)WOLFPKCS11_RNG_MAX_GEN : (int)remaining;
            ret = WP11_Slot_GenerateRandom(slot, pRandomData + offset, chunk);
            if (ret != 0)
                break;
            offset += (CK_ULONG)chunk;
        }
    }
    if (ret == MEMORY_E) {
        rv = CKR_DEVICE_MEMORY;
        WOLFPKCS11_LEAVE("C_GenerateRandom", rv);
        return rv;
    }
    if (ret != 0) {
        rv = CKR_FUNCTION_FAILED;
        WOLFPKCS11_LEAVE("C_GenerateRandom", rv);
        return rv;
    }

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_GenerateRandom", rv);
    return rv;
}

#if defined (WOLFPKCS11_PKCS11_V3_0)

CK_RV C_MessageEncryptInit(CK_SESSION_HANDLE hSession,
                           CK_MECHANISM_PTR pMechanism,
                           CK_OBJECT_HANDLE hKey)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pMechanism;
    (void)hKey;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_EncryptMessage(CK_SESSION_HANDLE hSession, CK_VOID_PTR pParameter,
                       CK_ULONG ulParameterLen, CK_BYTE_PTR pAssociatedData,
                       CK_ULONG ulAssociatedDataLen, CK_BYTE_PTR pPlaintext,
                       CK_ULONG ulPlaintextLen, CK_BYTE_PTR pCiphertext,
                       CK_ULONG_PTR pulCiphertextLen)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pParameter;
    (void)ulParameterLen;
    (void)pAssociatedData;
    (void)ulAssociatedDataLen;
    (void)pPlaintext;
    (void)ulPlaintextLen;
    (void)pCiphertext;
    (void)pulCiphertextLen;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_EncryptMessageBegin(CK_SESSION_HANDLE hSession,
                            CK_VOID_PTR pParameter,
                            CK_ULONG ulParameterLen,
                            CK_BYTE_PTR pAssociatedData,
                            CK_ULONG ulAssociatedDataLen)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pParameter;
    (void)ulParameterLen;
    (void)pAssociatedData;
    (void)ulAssociatedDataLen;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_EncryptMessageNext(CK_SESSION_HANDLE hSession,
                           CK_VOID_PTR pParameter,
                           CK_ULONG ulParameterLen,
                           CK_BYTE_PTR pPlaintextPart,
                           CK_ULONG ulPlaintextPartLen,
                           CK_BYTE_PTR pCiphertextPart,
                           CK_ULONG_PTR pulCiphertextPartLen,
                           CK_FLAGS flags)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pParameter;
    (void)ulParameterLen;
    (void)pPlaintextPart;
    (void)ulPlaintextPartLen;
    (void)pCiphertextPart;
    (void)pulCiphertextPartLen;
    (void)flags;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_MessageEncryptFinal(CK_SESSION_HANDLE hSession)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_MessageDecryptInit(CK_SESSION_HANDLE hSession,
                           CK_MECHANISM_PTR pMechanism,
                           CK_OBJECT_HANDLE hKey)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pMechanism;
    (void)hKey;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_DecryptMessage(CK_SESSION_HANDLE hSession,
                       CK_VOID_PTR pParameter,
                       CK_ULONG ulParameterLen,
                       CK_BYTE_PTR pAssociatedData,
                       CK_ULONG ulAssociatedDataLen,
                       CK_BYTE_PTR pCiphertext,
                       CK_ULONG ulCiphertextLen,
                       CK_BYTE_PTR pPlaintext,
                       CK_ULONG_PTR pulPlaintextLen)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pParameter;
    (void)ulParameterLen;
    (void)pAssociatedData;
    (void)ulAssociatedDataLen;
    (void)pCiphertext;
    (void)ulCiphertextLen;
    (void)pPlaintext;
    (void)pulPlaintextLen;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_DecryptMessageBegin(CK_SESSION_HANDLE hSession,
                            CK_VOID_PTR pParameter,
                            CK_ULONG ulParameterLen,
                            CK_BYTE_PTR pAssociatedData,
                            CK_ULONG ulAssociatedDataLen)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pParameter;
    (void)ulParameterLen;
    (void)pAssociatedData;
    (void)ulAssociatedDataLen;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_DecryptMessageNext(CK_SESSION_HANDLE hSession,
                           CK_VOID_PTR pParameter,
                           CK_ULONG ulParameterLen,
                           CK_BYTE_PTR pCiphertextPart,
                           CK_ULONG ulCiphertextPartLen,
                           CK_BYTE_PTR pPlaintextPart,
                           CK_ULONG_PTR pulPlaintextPartLen,
                           CK_FLAGS flags)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pParameter;
    (void)ulParameterLen;
    (void)pCiphertextPart;
    (void)ulCiphertextPartLen;
    (void)pPlaintextPart;
    (void)pulPlaintextPartLen;
    (void)flags;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_MessageDecryptFinal(CK_SESSION_HANDLE hSession)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_MessageSignInit(CK_SESSION_HANDLE hSession,
                        CK_MECHANISM_PTR pMechanism,
                        CK_OBJECT_HANDLE hKey)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pMechanism;
    (void)hKey;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_SignMessage(CK_SESSION_HANDLE hSession,
                    CK_VOID_PTR pParameter,
                    CK_ULONG ulParameterLen,
                    CK_BYTE_PTR pData,
                    CK_ULONG ulDataLen,
                    CK_BYTE_PTR pSignature,
                    CK_ULONG_PTR pulSignatureLen)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pParameter;
    (void)ulParameterLen;
    (void)pData;
    (void)ulDataLen;
    (void)pSignature;
    (void)pulSignatureLen;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_SignMessageBegin(CK_SESSION_HANDLE hSession,
                         CK_VOID_PTR pParameter,
                         CK_ULONG ulParameterLen)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pParameter;
    (void)ulParameterLen;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_SignMessageNext(CK_SESSION_HANDLE hSession,
                        CK_VOID_PTR pParameter,
                        CK_ULONG ulParameterLen,
                        CK_BYTE_PTR pData,
                        CK_ULONG ulDataLen,
                        CK_BYTE_PTR pSignature,
                        CK_ULONG_PTR pulSignatureLen)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pParameter;
    (void)ulParameterLen;
    (void)pData;
    (void)ulDataLen;
    (void)pSignature;
    (void)pulSignatureLen;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_MessageSignFinal(CK_SESSION_HANDLE hSession)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_MessageVerifyInit(CK_SESSION_HANDLE hSession,
                          CK_MECHANISM_PTR pMechanism,
                          CK_OBJECT_HANDLE hKey)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pMechanism;
    (void)hKey;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_VerifyMessage(CK_SESSION_HANDLE hSession,
                      CK_VOID_PTR pParameter,
                      CK_ULONG ulParameterLen,
                      CK_BYTE_PTR pData,
                      CK_ULONG ulDataLen,
                      CK_BYTE_PTR pSignature,
                      CK_ULONG ulSignatureLen)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pParameter;
    (void)ulParameterLen;
    (void)pData;
    (void)ulDataLen;
    (void)pSignature;
    (void)ulSignatureLen;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_VerifyMessageBegin(CK_SESSION_HANDLE hSession,
                           CK_VOID_PTR pParameter,
                           CK_ULONG ulParameterLen)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pParameter;
    (void)ulParameterLen;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_VerifyMessageNext(CK_SESSION_HANDLE hSession,
                          CK_VOID_PTR pParameter,
                          CK_ULONG ulParameterLen,
                          CK_BYTE_PTR pData,
                          CK_ULONG ulDataLen,
                          CK_BYTE_PTR pSignature,
                          CK_ULONG ulSignatureLen)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pParameter;
    (void)ulParameterLen;
    (void)pData;
    (void)ulDataLen;
    (void)pSignature;
    (void)ulSignatureLen;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_MessageVerifyFinal(CK_SESSION_HANDLE hSession)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

#endif /* defined WOLFPKCS11_PKCS11_V3_0 */

#if defined (WOLFPKCS11_PKCS11_V3_2)

#ifdef WOLFPKCS11_MLKEM
/* The new key is the whole shared secret, as CKM_ML_KEM defines no KDF. */
static CK_RV CheckKemValueLen(CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount)
{
    CK_ULONG i;
    CK_ULONG len;

    for (i = 0; i < ulCount; i++) {
        if (pTemplate[i].type != CKA_VALUE_LEN)
            continue;
        if (pTemplate[i].pValue == NULL ||
                pTemplate[i].ulValueLen != sizeof(CK_ULONG)) {
            return CKR_ATTRIBUTE_VALUE_INVALID;
        }
        XMEMCPY(&len, pTemplate[i].pValue, sizeof(CK_ULONG));
        if (len != WC_ML_KEM_SS_SZ)
            return CKR_TEMPLATE_INCONSISTENT;
    }
    return CKR_OK;
}
#endif

static CK_RV wp11_C_EncapsulateKey(CK_SESSION_HANDLE hSession,
                                   CK_MECHANISM_PTR pMechanism,
                                   CK_OBJECT_HANDLE hPublicKey,
                                   CK_ATTRIBUTE_PTR pTemplate,
                                   CK_ULONG ulAttributeCount,
                                   CK_BYTE_PTR pCiphertext,
                                   CK_ULONG_PTR pulCiphertextLen,
                                   CK_OBJECT_HANDLE_PTR phKey)
{
#ifdef WOLFPKCS11_MLKEM
    int ret;
    CK_RV rv = CKR_OK;
    WP11_Session* session;
    WP11_Object* pubObj = NULL;
    WP11_Object* secretObj = NULL;
    byte* derivedKey = NULL;
    word32 keyLen = 0;
    unsigned char* secretKeyData[2] = { NULL, NULL };
    CK_ULONG secretKeyLen[2] = { 0, 0 };
#endif

    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;
#ifdef WOLFPKCS11_MLKEM
    if (WP11_Session_Get(hSession, &session) != 0)
        return CKR_SESSION_HANDLE_INVALID;
    /* The template is walked with an int index. */
    if (pMechanism == NULL || pTemplate == NULL || phKey == NULL ||
        pulCiphertextLen == NULL || ulAttributeCount > (CK_ULONG)INT_MAX)
        return CKR_ARGUMENTS_BAD;

    ret = WP11_Object_Find(session, hPublicKey, &pubObj);
    if (ret != 0)
        return CKR_KEY_HANDLE_INVALID;
    if (WP11_Object_GetClass(pubObj) != CKO_PUBLIC_KEY)
        return CKR_KEY_HANDLE_INVALID;

    /* Only require R/W session for token objects */
    if (!WP11_Session_IsRW(session)) {
        CK_ATTRIBUTE* tokenAttr = NULL;
        FindAttributeType(pTemplate, ulAttributeCount, CKA_TOKEN, &tokenAttr);
        if (tokenAttr != NULL) {
            if (tokenAttr->pValue == NULL ||
                tokenAttr->ulValueLen != sizeof(CK_BBOOL)) {
                rv = CKR_ATTRIBUTE_VALUE_INVALID;
                return rv;
            }
            if (*(CK_BBOOL*)tokenAttr->pValue == CK_TRUE) {
                rv = CKR_SESSION_READ_ONLY;
                return rv;
            }
        }
    }

    /* Refuse before the size query or any ciphertext is written. */
    WP11_Session_NoteLogin(session);
    rv = CheckPrivateLogin(session, pTemplate, ulAttributeCount,
                           CKO_SECRET_KEY);
    if (rv == CKR_OK)
        rv = CheckSecretKeyTemplate(pTemplate, ulAttributeCount);
    if (rv != CKR_OK)
        return rv;

    switch (pMechanism->mechanism) {
        case CKM_ML_KEM:
            if (pMechanism->pParameter != NULL ||
                pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            if (WP11_Object_GetType(pubObj) != CKK_ML_KEM)
                return CKR_KEY_TYPE_INCONSISTENT;
            rv = (CK_RV)CheckOpSupportedRv(pubObj, CKA_ENCAPSULATE,
                                           CKR_KEY_FUNCTION_NOT_PERMITTED);
            if (rv == CKR_OK)
                rv = CheckKemValueLen(pTemplate, ulAttributeCount);
            if (rv != CKR_OK)
                return rv;
            ret = WP11_MlKem_Encapsulate(pubObj, &derivedKey, &keyLen,
                                         pCiphertext, pulCiphertextLen);
            if (ret < 0)
                rv = CKR_FUNCTION_FAILED;
            else if (ret > 0)
                rv = (CK_RV)ret;
            break;
        default:
            return CKR_MECHANISM_INVALID;
    }

    /* If the user called with an empty pCiphertext to query the ciphertext
     * length, WP11_MlKem_Encapsulate() sets the size to pulCiphertextLen and
     * returns 0. In this case, we have to exit early. */
    if (rv == CKR_OK && pCiphertext == NULL)
        return CKR_OK;

    if (rv == CKR_OK) {
        rv = CreateObject(session, pTemplate, ulAttributeCount,
                          CKO_SECRET_KEY, &secretObj);
        if (rv == CKR_OK) {
            secretKeyData[1] = derivedKey;
            secretKeyLen[1] = keyLen;
            ret = WP11_Object_SetSecretKey(secretObj, secretKeyData,
                                           secretKeyLen);
            if (ret != 0)
                rv = CKR_FUNCTION_FAILED;
            if (rv == CKR_OK)
                rv = AddObject(session, secretObj, pTemplate, ulAttributeCount,
                               phKey);
        }
        if (rv != CKR_OK && secretObj != NULL) {
            WP11_Object_Free(secretObj);
            secretObj = NULL;
        }
    }

    if (derivedKey != NULL) {
        wc_ForceZero(derivedKey, keyLen);
        XFREE(derivedKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }

    return rv;
#else
    (void)hSession;
    (void)pMechanism;
    (void)hPublicKey;
    (void)pTemplate;
    (void)ulAttributeCount;
    (void)phKey;
    (void)pCiphertext;
    (void)pulCiphertextLen;
    return CKR_FUNCTION_NOT_SUPPORTED;
#endif
}

/* Logout must not free an object this call may still be using. */
CK_RV C_EncapsulateKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                       CK_OBJECT_HANDLE hPublicKey, CK_ATTRIBUTE_PTR pTemplate,
                       CK_ULONG ulAttributeCount, CK_BYTE_PTR pCiphertext,
                       CK_ULONG_PTR pulCiphertextLen, CK_OBJECT_HANDLE_PTR phKey)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_EncapsulateKey(hSession, pMechanism, hPublicKey, pTemplate,
                               ulAttributeCount, pCiphertext, pulCiphertextLen,
                               phKey);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

static CK_RV wp11_C_DecapsulateKey(CK_SESSION_HANDLE hSession,
                                   CK_MECHANISM_PTR pMechanism,
                                   CK_OBJECT_HANDLE hPrivateKey,
                                   CK_ATTRIBUTE_PTR pTemplate,
                                   CK_ULONG ulAttributeCount,
                                   CK_BYTE_PTR pCiphertext,
                                   CK_ULONG ulCiphertextLen,
                                   CK_OBJECT_HANDLE_PTR phKey)
{
#ifdef WOLFPKCS11_MLKEM
    int ret;
    CK_RV rv = CKR_OK;
    WP11_Session* session;
    WP11_Object* privObj = NULL;
    WP11_Object* secretObj = NULL;
    byte* derivedKey = NULL;
    word32 keyLen = 0;
    unsigned char* secretKeyData[2] = { NULL, NULL };
    CK_ULONG secretKeyLen[2] = { 0, 0 };
#endif

    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;
#ifdef WOLFPKCS11_MLKEM
    if (WP11_Session_Get(hSession, &session) != 0)
        return CKR_SESSION_HANDLE_INVALID;
    /* The template is walked with an int index. */
    if (pMechanism == NULL || pCiphertext == NULL || pTemplate == NULL ||
        phKey == NULL || ulAttributeCount > (CK_ULONG)INT_MAX)
        return CKR_ARGUMENTS_BAD;

    ret = WP11_Object_Find(session, hPrivateKey, &privObj);
    if (ret != 0)
        return CKR_UNWRAPPING_KEY_HANDLE_INVALID;
    if (WP11_Object_GetClass(privObj) != CKO_PRIVATE_KEY)
        return CKR_UNWRAPPING_KEY_HANDLE_INVALID;

    /* Only require R/W session for token objects */
    if (!WP11_Session_IsRW(session)) {
        CK_ATTRIBUTE* tokenAttr = NULL;
        FindAttributeType(pTemplate, ulAttributeCount, CKA_TOKEN, &tokenAttr);
        if (tokenAttr != NULL) {
            if (tokenAttr->pValue == NULL ||
                tokenAttr->ulValueLen != sizeof(CK_BBOOL)) {
                rv = CKR_ATTRIBUTE_VALUE_INVALID;
                return rv;
            }
            if (*(CK_BBOOL*)tokenAttr->pValue == CK_TRUE) {
                rv = CKR_SESSION_READ_ONLY;
                return rv;
            }
        }
    }

    /* Refuse before the private key is used. */
    WP11_Session_NoteLogin(session);
    rv = CheckPrivateLogin(session, pTemplate, ulAttributeCount,
                           CKO_SECRET_KEY);
    if (rv == CKR_OK)
        rv = CheckSecretKeyTemplate(pTemplate, ulAttributeCount);
    if (rv != CKR_OK)
        return rv;

    switch (pMechanism->mechanism) {
        case CKM_ML_KEM:
            if (pMechanism->pParameter != NULL ||
                pMechanism->ulParameterLen != 0) {
                return CKR_MECHANISM_PARAM_INVALID;
            }
            if (WP11_Object_GetType(privObj) != CKK_ML_KEM)
                return CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT;
            rv = (CK_RV)CheckOpSupportedRv(privObj, CKA_DECAPSULATE,
                                           CKR_KEY_FUNCTION_NOT_PERMITTED);
            if (rv == CKR_OK)
                rv = CheckKemValueLen(pTemplate, ulAttributeCount);
            if (rv != CKR_OK)
                return rv;
            ret = WP11_MlKem_Decapsulate(privObj, &derivedKey, &keyLen,
                                         pCiphertext, ulCiphertextLen);
            if (ret < 0)
                rv = CKR_FUNCTION_FAILED;
            else if (ret > 0)
                rv = (CK_RV)ret;
            break;
        default:
            return CKR_MECHANISM_INVALID;
    }

    if (rv == CKR_OK) {
        rv = CreateObject(session, pTemplate, ulAttributeCount,
                          CKO_SECRET_KEY, &secretObj);
        if (rv == CKR_OK) {
            secretKeyData[1] = derivedKey;
            secretKeyLen[1] = keyLen;
            ret = WP11_Object_SetSecretKey(secretObj, secretKeyData,
                                           secretKeyLen);
            if (ret != 0)
                rv = CKR_FUNCTION_FAILED;
            if (rv == CKR_OK)
                rv = AddObject(session, secretObj, pTemplate, ulAttributeCount,
                               phKey);
        }
        if (rv != CKR_OK && secretObj != NULL) {
            WP11_Object_Free(secretObj);
            secretObj = NULL;
        }
    }

    if (derivedKey != NULL) {
        wc_ForceZero(derivedKey, keyLen);
        XFREE(derivedKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }

    return rv;
#else
    (void)hSession;
    (void)pMechanism;
    (void)hPrivateKey;
    (void)pCiphertext;
    (void)ulCiphertextLen;
    (void)pTemplate;
    (void)ulAttributeCount;
    (void)phKey;
    return CKR_FUNCTION_NOT_SUPPORTED;
#endif
}

/* Logout must not free an object this call may still be using. */
CK_RV C_DecapsulateKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                       CK_OBJECT_HANDLE hPrivateKey, CK_ATTRIBUTE_PTR pTemplate,
                       CK_ULONG ulAttributeCount, CK_BYTE_PTR pCiphertext,
                       CK_ULONG ulCiphertextLen, CK_OBJECT_HANDLE_PTR phKey)
{
    CK_RV rv;
    WP11_ObjectCalls* calls = WP11_Slot_ObjectCallEnter(hSession);

    rv = wp11_C_DecapsulateKey(hSession, pMechanism, hPrivateKey, pTemplate,
                               ulAttributeCount, pCiphertext, ulCiphertextLen,
                               phKey);
    WP11_Slot_ObjectCallLeave(calls);
    return rv;
}

CK_RV C_VerifySignatureInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                            CK_OBJECT_HANDLE hKey, CK_BYTE_PTR pSignature,
                            CK_ULONG ulSignatureLen)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pMechanism;
    (void)hKey;
    (void)pSignature;
    (void)ulSignatureLen;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_VerifySignature(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData,
                        CK_ULONG ulDataLen)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pData;
    (void)ulDataLen;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_VerifySignatureUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart,
                              CK_ULONG ulPartLen)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pPart;
    (void)ulPartLen;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_VerifySignatureFinal(CK_SESSION_HANDLE hSession)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

#endif /* defined WOLFPKCS11_PKCS11_V3_2 */
