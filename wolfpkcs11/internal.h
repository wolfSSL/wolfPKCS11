/* internal.h
 *
 * Copyright (C) 2006-2023 wolfSSL Inc.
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


#ifndef WOLFPKCS11_INTERNAL_H
#define WOLFPKCS11_INTERNAL_H

#ifndef WOLFSSL_USER_SETTINGS
    #include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/wc_encrypt.h>
#include <wolfssl/wolfcrypt/hash.h>

#include <wolfpkcs11/pkcs11.h>
#include <wolfpkcs11/version.h>

/* WOLFPKCS11_* feature macros are defined by pkcs11.h. */
#ifdef WOLFPKCS11_MLDSA
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#endif

#ifdef WOLFPKCS11_LMS
#include <wolfssl/wolfcrypt/wc_lms.h>
#endif

#ifdef WOLFPKCS11_XMSS
#include <wolfssl/wolfcrypt/wc_xmss.h>
#endif

/* wc_ForceZero was added in wolfSSL 5.8.4. Provide a fallback for older
 * versions to securely zero sensitive memory. */
#include <wolfssl/version.h>
#if !defined(LIBWOLFSSL_VERSION_HEX) || LIBWOLFSSL_VERSION_HEX < 0x05008004
    static WC_INLINE void wc_ForceZero(void* mem, size_t len) {
        volatile byte* p = (volatile byte*)mem;
        while (len--) *p++ = 0;
    }
#endif

/* Builds whose hash state is not all in the digest, buffer and lengths. */
#if !defined(WOLFPKCS11_NO_DIGEST_STATE) && \
    (defined(WOLFSSL_NO_HASH_RAW) || defined(WOLFSSL_HASH_KEEP) || \
     defined(WOLFSSL_TI_HASH) || defined(WOLFSSL_AFALG_HASH) || \
     defined(WOLFSSL_DEVCRYPTO_HASH) || defined(WOLFSSL_KCAPI_HASH) || \
     (defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_HASH) && \
      !defined(WOLFSSL_QNX_CAAM)) || \
     defined(WOLFSSL_IMXRT1170_CAAM) || \
     ((defined(WOLFSSL_RENESAS_TSIP_TLS) || \
       defined(WOLFSSL_RENESAS_TSIP_CRYPTONLY)) && \
      !defined(NO_WOLFSSL_RENESAS_TSIP_CRYPT_HASH)) || \
     ((defined(WOLFSSL_RENESAS_SCEPROTECT) || \
       defined(WOLFSSL_RENESAS_RSIP)) && \
      !defined(NO_WOLFSSL_RENESAS_FSPSM_HASH)) || \
     defined(WOLFSSL_RENESAS_RX64_HASH) || defined(FREESCALE_LTC_SHA) || \
     defined(WOLFSSL_SE050_HASH) || defined(STM32_HASH) || \
     defined(WOLFSSL_SILABS_SE_ACCEL) || defined(WOLFSSL_IMXRT_DCP) || \
     defined(PSOC6_HASH_SHA1) || defined(PSOC6_HASH_SHA2) || \
     defined(WOLFSSL_CRYPTOCELL) || defined(WOLFSSL_MAX3266X) || \
     defined(WOLFSSL_MAX3266X_OLD) || defined(WOLFSSL_PIC32MZ_HASH) || \
     defined(WOLFSSL_NXP_HASHCRYPT_SHA) || \
     (defined(WOLFSSL_ESP32_CRYPT) && \
      !defined(NO_WOLFSSL_ESP32_CRYPT_HASH)) || \
     (defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_PSA_NO_HASH)))
    #define WOLFPKCS11_NO_DIGEST_STATE
#endif

#ifdef __cplusplus
extern "C" {
#endif

#ifdef HAVE_FIPS
    #define NO_MD5
    #define WOLFPKCS11_PBKDF2
#endif

/* FIPS has no scrypt and SHA256 is not strong enough */
#ifndef PBKDF2_ITERATIONS
    #define PBKDF2_ITERATIONS 600000
#endif

#ifdef WOLFPKCS11_NO_MD5
    #undef NO_MD5
    #define NO_MD5
#endif

/* store requires AES */
#ifdef NO_AES
    #undef  WOLFPKCS11_NO_STORE
    #define WOLFPKCS11_NO_STORE
#endif

#ifndef WP11_STORE_MAX_PATH
    #ifdef WOLFPKCS11_NSS
        #define WP11_STORE_MAX_PATH 600
    #else
        #define WP11_STORE_MAX_PATH 120
    #endif
#endif

/* The NSS configdir is a file store path. */
#if defined(WOLFPKCS11_NSS) && !defined(WOLFPKCS11_NO_STORE) && \
    !defined(WOLFPKCS11_CUSTOM_STORE) && !defined(WOLFPKCS11_TPM_STORE)
    #define WP11_NSS_STORE_DIR
#endif

#if !defined(WOLFSSL_PUBLIC_MP)
#error Please build wolfSSL using recommended options: \
./configure --enable-aescfb --enable-rsapss --enable-keygen \
--enable-pwdbased --enable-scrypt \
C_EXTRA_FLAGS="-DWOLFSSL_PUBLIC_MP -DWC_RSA_DIRECT"
#endif

#if defined(WOLFPKCS11_HKDF) && (!defined(HAVE_HKDF) || defined(NO_HMAC))
#error Compiling with HKDF requires HMAC and wolfSSL to be compiled with HKDF.
#endif

/* Disable SHA3 if not supported by wolfSSL */
#ifndef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        #define WOLFSSL_NOSHA3_224
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        #define WOLFSSL_NOSHA3_256
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        #define WOLFSSL_NOSHA3_384
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        #define WOLFSSL_NOSHA3_512
    #endif
#endif

#if defined(WOLFPKCS11_MLDSA) && !defined(WOLFSSL_HAVE_MLDSA)
#error Compiling with ML-DSA requires ML-DSA support in wolfSSL.
#endif

#if defined(WOLFPKCS11_MLKEM) && !defined(WOLFSSL_HAVE_MLKEM)
#error Compiling with ML-KEM requires ML-KEM support in wolfSSL.
#endif

#if defined(WOLFPKCS11_LMS) && !defined(WOLFSSL_HAVE_LMS)
#error Compiling with LMS/HSS requires LMS support in wolfSSL (--enable-lms).
#endif

#if defined(WOLFPKCS11_XMSS) && !defined(WOLFSSL_HAVE_XMSS)
#error Compiling with XMSS requires XMSS support in wolfSSL (--enable-xmss).
#endif

#if defined(WOLFPKCS11_LMS_PRIVATE) && defined(WOLFSSL_LMS_VERIFY_ONLY)
#error LMS/HSS keygen+sign (--enable-lms-private) needs a sign-capable wolfSSL LMS build, not verify-only.
#endif
#if defined(WOLFPKCS11_LMS_PRIVATE) && !defined(WOLFPKCS11_LMS)
#error WOLFPKCS11_LMS_PRIVATE requires WOLFPKCS11_LMS.
#endif
#if defined(WOLFPKCS11_XMSS_PRIVATE) && defined(WOLFSSL_XMSS_VERIFY_ONLY)
#error XMSS keygen+sign (--enable-xmss-private) needs a sign-capable wolfSSL XMSS build, not verify-only.
#endif
#if defined(WOLFPKCS11_XMSS_PRIVATE) && !defined(WOLFPKCS11_XMSS)
#error WOLFPKCS11_XMSS_PRIVATE requires WOLFPKCS11_XMSS.
#endif
#if defined(WOLFPKCS11_XMSS_PRIVATE) && \
    (!defined(LIBWOLFSSL_VERSION_HEX) || LIBWOLFSSL_VERSION_HEX < 0x05009004)
#error XMSS keygen+sign (--enable-xmss-private) needs wolfSSL 5.9.4 or later.
#endif

/* Durable signature state for stateful hash-based private keys. */
#if defined(WOLFPKCS11_LMS_PRIVATE) || defined(WOLFPKCS11_XMSS_PRIVATE)
#define WOLFPKCS11_STATEFUL_SIG_PRIVATE
#endif
/* A device holding the signature state, through wolfSSL crypto callbacks. */
#define WP11_HSS_DEVICE_ID_LEN    16
#if defined(WOLFPKCS11_LMS_PRIVATE) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_PRIVATE_KEY_ID) && !defined(WOLF_CRYPTO_CB_FIND) && \
    defined(LIBWOLFSSL_VERSION_HEX) && LIBWOLFSSL_VERSION_HEX >= 0x05009004 && \
    LMS_MAX_ID_LEN >= WP11_HSS_DEVICE_ID_LEN
#define WOLFPKCS11_HSS_DEVICE
#endif

#if defined(WOLFPKCS11_STATEFUL_SIG_PRIVATE) && defined(NO_HMAC)
#error LMS/HSS and XMSS private keys require HMAC to seal the signature state (not --disable-hmac).
#endif
#if defined(WOLFPKCS11_STATEFUL_SIG_PRIVATE) && defined(WOLFPKCS11_NO_STORE)
#error LMS/HSS and XMSS private keys require object storage for durable signature state (not WOLFPKCS11_NO_STORE).
#endif
#if defined(WOLFPKCS11_STATEFUL_SIG_PRIVATE) && \
    defined(WOLFPKCS11_CUSTOM_STORE) && \
    !defined(WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT)
#error LMS/HSS and XMSS private keys with WOLFPKCS11_CUSTOM_STORE need WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT, so a signature is only released once its state is stored.
#endif

/* We need the next two for NSS, just for storage, even if we have no algos */
#ifndef WC_MD5_DIGEST_SIZE
#define WC_MD5_DIGEST_SIZE 16
#endif

#ifndef WC_SHA_DIGEST_SIZE
#define WC_SHA_DIGEST_SIZE 20
#endif

/* Crypto-Ki supported version information. */
#define WOLFPKCS11_MAJOR_VERSION  (LIBWOLFPKCS11_VERSION_HEX >> 24)
#define WOLFPKCS11_MINOR_VERSION  ((LIBWOLFPKCS11_VERSION_HEX >> 16) & 0xff)


/* Maximum number of sessions allocated per slot/token. */
#ifndef WP11_SESSION_CNT_MAX
#ifdef WOLFPKCS11_NSS
#define WP11_SESSION_CNT_MAX           7000
#else
#define WP11_SESSION_CNT_MAX           80
#endif
#endif
/* Minimum number of sessions allocated per slot/token. */
#ifndef WP11_SESSION_CNT_MIN
#define WP11_SESSION_CNT_MIN           2
#endif

/* Session was opened read-only or read/write. */
#define WP11_SESSION_RO                1
#define WP11_SESSION_RW                2

/* Maximum number of objects in a session. */
#ifndef WP11_SESSION_OBJECT_CNT_MAX
#ifdef WOLFPKCS11_NSS
#define WP11_SESSION_OBJECT_CNT_MAX    6400
#else
#define WP11_SESSION_OBJECT_CNT_MAX    8
#endif
#endif

/* Maximum number of objects in a token. */
#ifndef WP11_TOKEN_OBJECT_CNT_MAX
#ifdef WOLFPKCS11_NSS
#define WP11_TOKEN_OBJECT_CNT_MAX      6400
#else
#define WP11_TOKEN_OBJECT_CNT_MAX      64
#endif
#endif

#ifndef WP11_MAX_TEMPLATE_ATTRS
#define WP11_MAX_TEMPLATE_ATTRS        32
#endif
#ifndef WP11_MAX_TEMPLATE_SZ
#define WP11_MAX_TEMPLATE_SZ           2048
#endif

/* Token initialization state. */
#define WP11_TOKEN_STATE_UNKNOWN       0
#define WP11_TOKEN_STATE_INITIALIZED   1

/* Application state - session login. */
#define WP11_APP_STATE_RO_PUBLIC       CKS_RO_PUBLIC_SESSION
#define WP11_APP_STATE_RW_PUBLIC       CKS_RW_PUBLIC_SESSION
#define WP11_APP_STATE_RW_SO           CKS_RW_SO_FUNCTIONS
#define WP11_APP_STATE_RO_USER         CKS_RO_USER_FUNCTIONS
#define WP11_APP_STATE_RW_USER         CKS_RW_USER_FUNCTIONS

/* Login types */
#define WP11_LOGIN_SO                  1
#define WP11_LOGIN_USER                2

/* Session find states */
#define WP11_FIND_STATE_NULL           0
#define WP11_FIND_STATE_INIT           1
#define WP11_FIND_STATE_FOUND          2
/* Initial number of matching object handles to allocate. */
#ifndef WP11_FIND_MAX
#ifdef WOLFPKCS11_NSS
#define WP11_FIND_MAX                  100
#else
#define WP11_FIND_MAX                  10
#endif
#endif

/* Flags for object. */
#define WP11_FLAG_PRIVATE              0x00000001
#define WP11_FLAG_SENSITIVE            0x00000002
#define WP11_FLAG_EXTRACTABLE          0x00000004
/* Bit 0x00000008 was the original WP11_FLAG_MODIFIABLE (non-inverted) but
 * read incorrectly for unset objects (defaulted to CKA_MODIFIABLE=CK_FALSE
 * in violation of the spec default of CK_TRUE). The bit is now reserved and
 * unused; CKA_MODIFIABLE is tracked by WP11_FLAG_NOT_MODIFIABLE below using
 * a fresh bit so existing on-disk objects (where 0x00000008 may be set or
 * clear from older builds) all read as the spec default CKA_MODIFIABLE=TRUE
 * under new code rather than silently flipping immutability state. */
#define WP11_FLAG_RESERVED_MODIFIABLE  0x00000008
#define WP11_FLAG_ALWAYS_SENSITIVE     0x00000010
#define WP11_FLAG_NEVER_EXTRACTABLE    0x00000020
#define WP11_FLAG_ALWAYS_AUTHENTICATE  0x00000040
#define WP11_FLAG_WRAP_WITH_TRUSTED    0x00000080
#define WP11_FLAG_TRUSTED              0x00000100
#ifdef WOLFPKCS11_TPM
#define WP11_FLAG_TPM                  0x00000200
#endif
#define WP11_FLAG_DECRYPT              0x00000400
#define WP11_FLAG_ENCRYPT              0x00000800
#define WP11_FLAG_SIGN                 0x00001000
#define WP11_FLAG_VERIFY               0x00002000
#define WP11_FLAG_SIGN_RECOVER         0x00004000
#define WP11_FLAG_VERIFY_RECOVER       0x00008000
#define WP11_FLAG_UNWRAP               0x00010000
#define WP11_FLAG_WRAP                 0x00020000
#define WP11_FLAG_DERIVE               0x00040000
#define WP11_FLAG_ENCAPSULATE          0x00080000
#define WP11_FLAG_DECAPSULATE          0x00100000
/* Flags that let a key be used for an operation. Add new ones here so that a
 * copy of a CKA_MODIFIABLE=CK_FALSE key can not gain them. */
#define WP11_FLAG_KEY_USAGE            (WP11_FLAG_DECRYPT        | \
                                        WP11_FLAG_ENCRYPT        | \
                                        WP11_FLAG_SIGN           | \
                                        WP11_FLAG_VERIFY         | \
                                        WP11_FLAG_SIGN_RECOVER   | \
                                        WP11_FLAG_VERIFY_RECOVER | \
                                        WP11_FLAG_UNWRAP         | \
                                        WP11_FLAG_WRAP           | \
                                        WP11_FLAG_DERIVE         | \
                                        WP11_FLAG_ENCAPSULATE    | \
                                        WP11_FLAG_DECAPSULATE)
/* These three flags invert their attribute's spec default (CK_TRUE). When the
 * flag is set, the attribute reads as CK_FALSE; clear means CK_TRUE. */
#define WP11_FLAG_NOT_COPYABLE         0x00200000
#define WP11_FLAG_NOT_DESTROYABLE      0x00400000
#define WP11_FLAG_NOT_MODIFIABLE       0x00800000

/* Context-specific login state of a session's operation. */
#define WP11_AUTH_NONE                 0  /* Key does not require it */
#define WP11_AUTH_NEEDED               1
#define WP11_AUTH_CHECKING             2  /* PIN check in progress */
#define WP11_AUTH_DONE                 3

/* Flags for token. */
#define WP11_TOKEN_FLAG_USER_PIN_SET   0x00000001
#define WP11_TOKEN_FLAG_SO_PIN_SET     0x00000002
/* The token record holds the SO key seed and both public-object key copies. */
#define WP11_TOKEN_FLAG_PUB_EXT        0x00000004
#define WP11_TOKEN_FLAG_PUB_USER       0x00000008
#define WP11_TOKEN_FLAG_PUB_SO         0x00000010

/* Public-object key encrypted under a key encryption key: IV, key and tag. */
#define WP11_PUB_KEY_WRAP_SZ           (12 + 32 + 16)

/* RFC 5649 alternative initial value prefix, the CKM_AES_KEY_WRAP_PAD IV. */
#define WP11_KWP_AIV_SZ                4

/* Operation session has initialized for. */
#define WP11_INIT_AES_CBC_ENC          0x0001
#define WP11_INIT_AES_CBC_DEC          0x0002
#define WP11_INIT_AES_GCM_ENC          0x0003
#define WP11_INIT_AES_GCM_DEC          0x0004
#define WP11_INIT_AES_CBC_PAD_ENC      0x0005
#define WP11_INIT_AES_CBC_PAD_DEC      0x0006
#define WP11_INIT_AES_CCM_ENC          0x0007
#define WP11_INIT_AES_CCM_DEC          0x0008
#define WP11_INIT_AES_ECB_ENC          0x0009
#define WP11_INIT_AES_ECB_DEC          0x000A
#define WP11_INIT_AES_CTS_ENC          0x000B
#define WP11_INIT_AES_CTS_DEC          0x000C
#define WP11_INIT_AES_CTR_ENC          0x000D
#define WP11_INIT_AES_CTR_DEC          0x000E
#define WP11_INIT_HMAC_SIGN            0x0010
#define WP11_INIT_HMAC_VERIFY          0x0011
#define WP11_INIT_DIGEST               0x0012
#define WP11_INIT_RSA_X_509_ENC        0x0020
#define WP11_INIT_RSA_X_509_DEC        0x0021
#define WP11_INIT_RSA_PKCS_ENC         0x0022
#define WP11_INIT_RSA_PKCS_DEC         0x0023
#define WP11_INIT_RSA_PKCS_OAEP_ENC    0x0024
#define WP11_INIT_RSA_PKCS_OAEP_DEC    0x0025
#define WP11_INIT_RSA_PKCS_SIGN        0x0030
#define WP11_INIT_RSA_PKCS_VERIFY      0x0031
#define WP11_INIT_RSA_PKCS_PSS_SIGN    0x0032
#define WP11_INIT_RSA_PKCS_PSS_VERIFY  0x0033
#define WP11_INIT_RSA_X_509_SIGN       0x0034
#define WP11_INIT_RSA_X_509_VERIFY     0x0035
#define WP11_INIT_RSA_PKCS_VERIFY_RECOVER 0x0036
#define WP11_INIT_RSA_X_509_VERIFY_RECOVER 0x0037
#define WP11_INIT_ECDSA_SIGN           0x0040
#define WP11_INIT_ECDSA_VERIFY         0x0041
#define WP11_INIT_AES_CMAC_SIGN        0x0050
#define WP11_INIT_AES_CMAC_VERIFY      0x0051
#define WP11_INIT_AES_KEYWRAP_ENC      0x0060
#define WP11_INIT_AES_KEYWRAP_DEC      0x0061
#define WP11_INIT_TLS_MAC_SIGN         0x0070
#define WP11_INIT_TLS_MAC_VERIFY       0x0071
#define WP11_INIT_MLDSA_SIGN           0x0080
#define WP11_INIT_MLDSA_VERIFY         0x0081
#define WP11_INIT_HSS_SIGN             0x0090
#define WP11_INIT_HSS_VERIFY           0x0091
#define WP11_INIT_XMSS_SIGN            0x00A0
#define WP11_INIT_XMSS_VERIFY          0x00A1

/* Operation categories for CKR_OPERATION_ACTIVE checks */
#define WP11_OP_ENCRYPT                0
#define WP11_OP_DECRYPT                1
#define WP11_OP_DIGEST                 2
#define WP11_OP_SIGN                   3
#define WP11_OP_VERIFY                 4

/* Some operations can have an additional hashing step before the sign/verify */
#define WP11_INIT_DIGEST_SHIFT         12
#define WP11_INIT_DIGEST_MASK          (0xF << WP11_INIT_DIGEST_SHIFT)
#define WP11_INIT_SHA1                 (0x1 << WP11_INIT_DIGEST_SHIFT)
#define WP11_INIT_SHA224               (0x2 << WP11_INIT_DIGEST_SHIFT)
#define WP11_INIT_SHA256               (0x3 << WP11_INIT_DIGEST_SHIFT)
#define WP11_INIT_SHA384               (0x4 << WP11_INIT_DIGEST_SHIFT)
#define WP11_INIT_SHA512               (0x5 << WP11_INIT_DIGEST_SHIFT)
#define WP11_INIT_SHA3_224             (0x6 << WP11_INIT_DIGEST_SHIFT)
#define WP11_INIT_SHA3_256             (0x7 << WP11_INIT_DIGEST_SHIFT)
#define WP11_INIT_SHA3_384             (0x8 << WP11_INIT_DIGEST_SHIFT)
#define WP11_INIT_SHA3_512             (0x9 << WP11_INIT_DIGEST_SHIFT)
#define WP11_INIT_MD5                  (0xA << WP11_INIT_DIGEST_SHIFT)


/* scrypt parameters when generating hash from PIN. */
#ifndef WP11_HASH_PIN_COST
#define WP11_HASH_PIN_COST             10
#endif
#ifndef WP11_HASH_PIN_BLOCKSIZE
#define WP11_HASH_PIN_BLOCKSIZE        8
#endif
#ifndef WP11_HASH_PIN_PARALLEL
#define WP11_HASH_PIN_PARALLEL         1
#endif

/* PIN length constraints. The NSS default is 0: an empty user PIN is allowed
 * and intentionally disables login (C_GetTokenInfo clears CKF_LOGIN_REQUIRED
 * and token objects are decoded at load without C_Login) for NSS tool
 * compatibility (certutil / PK11_InitPin bootstrap empty-password databases).
 * Integrators who require an enforced minimum can override with
 * -DWP11_MIN_PIN_LEN=N (N>0). */
#ifndef WP11_MIN_PIN_LEN
#ifdef WOLFPKCS11_NSS
#define WP11_MIN_PIN_LEN               0
#else
#define WP11_MIN_PIN_LEN               4
#endif
#endif
#ifndef WP11_MAX_PIN_LEN
#define WP11_MAX_PIN_LEN               32
#endif

/* Maximum size of storage for generated/derived symmetric key. */
#ifndef WP11_MAX_SYM_KEY_SZ
#ifdef WOLFPKCS11_NSS
#define WP11_MAX_SYM_KEY_SZ            (2048)
#elif !defined(NO_DH)
#define WP11_MAX_SYM_KEY_SZ            (4096/8)
#elif defined(WOLFPKCS11_CONCATENATE)
#define WP11_MAX_SYM_KEY_SZ            256
#else
#define WP11_MAX_SYM_KEY_SZ            ((521+7)/8)
#endif
#endif
#if !defined(NO_AES) && WP11_MAX_SYM_KEY_SZ < 32
#error "WP11_MAX_SYM_KEY_SZ must hold an AES-256 key"
#endif

/* Maximum size of storage for generated/derived DH key. */
#ifdef WOLFPKCS11_NSS
#define WP11_MAX_DH_KEY_SZ             (8192/8)
#else
#define WP11_MAX_DH_KEY_SZ             (4096/8)
#endif

/* Login failure constants. */
#ifndef WP11_MAX_LOGIN_FAILS_SO
#define WP11_MAX_LOGIN_FAILS_SO        3
#endif
/* Timeout added on each time a maximum failed SO logins are made */
#ifndef WP11_SO_LOGIN_FAIL_TIMEOUT
#define WP11_SO_LOGIN_FAIL_TIMEOUT     600
#endif
#ifndef WP11_MAX_LOGIN_FAILS_USER
#define WP11_MAX_LOGIN_FAILS_USER      3
#endif
/* Timeout added on each time a maximum failed User logins are made */
#ifndef WP11_USER_LOGIN_FAIL_TIMEOUT
#define WP11_USER_LOGIN_FAIL_TIMEOUT   60
#endif

/* Internal errors. */
#define PIN_INVALID_E                  -1
#define PIN_NOT_SET_E                  -2
#define READ_ONLY_E                    -3
#define NOT_AVAILABLE_E                -4
#define FIND_FULL_E                    -5
#define FIND_NO_MORE_E                 -6
#define SESSION_EXISTS_E               -7
#define SESSION_COUNT_E                -8
#define LOGGED_IN_E                    -9
#define OBJ_COUNT_E                    -10
#define OBJ_TYPE_E                     -11
#define PARAM_E                        -12
#define LOGGED_IN_ANOTHER_E            -13
#define WP11_CTR_OVERFLOW_E             -14
#define PIN_LOCKED_E                   -15
#define PIN_BUSY_E                     -16
#define NO_AUTH_OP_E                   -17


typedef struct WP11_Object WP11_Object;
typedef struct WP11_Session WP11_Session;
typedef struct WP11_Slot WP11_Slot;
typedef struct WP11_ObjectCalls WP11_ObjectCalls;


WP11_LOCAL int WP11_Library_Init(void);
WP11_LOCAL int WP11_Library_Final(void);
WP11_LOCAL int WP11_Library_IsInitialized(void);

WP11_LOCAL int WP11_SlotIdValid(CK_SLOT_ID slotId);

WP11_LOCAL int WP11_GetSlotList(int tokenIn, CK_SLOT_ID* slotList, CK_ULONG* count);

WP11_LOCAL int WP11_Slot_Get(CK_SLOT_ID slotId, WP11_Slot** slot);
WP11_LOCAL int WP11_Slot_OpenSession(WP11_Slot* slot, unsigned long flags, void* app,
                          CK_NOTIFY notify, CK_SESSION_HANDLE* session);
WP11_LOCAL void WP11_Slot_CloseSession(WP11_Slot* slot, WP11_Session* session);
WP11_LOCAL void WP11_Slot_CloseSessions(WP11_Slot* slot);
WP11_LOCAL int WP11_Slot_HasSession(WP11_Slot* slot);
WP11_LOCAL int WP11_Slot_CheckSOPin(WP11_Slot* slot, char* pin, int pinLen);
WP11_LOCAL int WP11_Slot_CheckSOPinLockout(WP11_Slot* slot, char* pin,
                                           int pinLen);
WP11_LOCAL int WP11_Slot_CheckUserPin(WP11_Slot* slot, char* pin, int pinLen);
WP11_LOCAL int WP11_Slot_Has_Empty_Pin(WP11_Slot* slot);
WP11_LOCAL int WP11_Slot_SOPin_IsSet(WP11_Slot* slot);
WP11_LOCAL int WP11_Slot_SOLogin(WP11_Slot* slot, char* pin, int pinLen);
WP11_LOCAL int WP11_Slot_UserLogin(WP11_Slot* slot, char* pin, int pinLen);
WP11_LOCAL int WP11_Session_ContextLogin(WP11_Slot* slot,
                                         WP11_Session* session, char* pin,
                                         int pinLen);
WP11_LOCAL int WP11_Session_NeedsAuth(WP11_Session* session);
WP11_LOCAL int WP11_Slot_IsLoggedIn(WP11_Slot* slot);
WP11_LOCAL int WP11_Slot_IsUserLoggedIn(WP11_Slot* slot);
WP11_LOCAL void WP11_Slot_Logout(WP11_Slot* slot);
WP11_LOCAL WP11_ObjectCalls* WP11_Slot_ObjectCallEnter(
    CK_SESSION_HANDLE hSession);
WP11_LOCAL void WP11_Slot_ObjectCallLeave(WP11_ObjectCalls* calls);
WP11_LOCAL void WP11_Slot_DiscardObject(WP11_Slot* slot, WP11_Object* object);
#ifdef DEBUG_WOLFPKCS11
#ifndef WOLFPKCS11_NO_STORE
WP11_API int WP11_Slot_TokenKeyIsZero(CK_SLOT_ID slotId);
#endif
WP11_API int WP11_Slot_TokenDecodedObjectCount(CK_SLOT_ID slotId);
WP11_API void WP11_Session_SetFindHook(void (*hook)(void));
WP11_API void WP11_Object_SetFindHook(void (*hook)(void));
WP11_API void WP11_Object_SetUpdateHook(void (*hook)(void));
WP11_API void WP11_Session_SetAddObjectHook(void (*hook)(void));
WP11_API void WP11_Slot_SetPinCheckHook(void (*hook)(void));
WP11_API void WP11_Test_SetPinStoreHook(void (*hook)(void));
WP11_API void WP11_Test_FailTokenInit(int fail);
WP11_API void WP11_Test_FailSeedRandom(int fail);
#ifndef WOLFPKCS11_NO_STORE
WP11_API void WP11_Test_StoreLegacyFormat(int on);
#endif
#if !defined(WOLFPKCS11_NO_STORE) && !defined(WOLFPKCS11_CUSTOM_STORE) && \
    !defined(WOLFPKCS11_TPM_STORE) && !defined(_WIN32) && !defined(_MSC_VER)
/* Exit status of a process ended by the store rename test hook. */
#define WP11_TEST_STORE_EXIT_CODE 75
WP11_API void WP11_Test_StoreExitAfterRenames(int renames);
WP11_API void WP11_Test_StoreCloseFailAfter(int closes);
WP11_API void WP11_Test_StoreDirSyncEinval(int on);
#endif
#if !defined(WOLFPKCS11_NO_STORE) && !defined(WOLFPKCS11_CUSTOM_STORE)
WP11_API int WP11_Test_StoreReadFailAfter(int reads);
#endif
#ifndef WOLFPKCS11_NO_STORE
WP11_API int WP11_Test_StoreWriteFailAfter(int writes);
WP11_API int WP11_Test_StoreWriteFailOnce(int writes);
#endif
#if defined(WOLFPKCS11_TPM_STORE) && !defined(WOLFPKCS11_NO_STORE)
WP11_API void WP11_Test_TpmStoreShortBy(int bytes);
WP11_API void WP11_Test_TpmStoreOpenRc(int rc);
#endif
WP11_API void WP11_Test_SetEmptyPinCheckHook(void (*hook)(void));
WP11_API void WP11_Test_SetKeyDecodedHook(void (*hook)(void));
WP11_API void WP11_Test_SetDiscardHook(void (*hook)(void));
WP11_API void WP11_Test_SetGetObjectHook(void (*hook)(void));
#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
WP11_API int WP11_Test_StatefulPolicy(word64 cls, word64 type, word64 mech,
    int local, word32 flags, const byte* tmpl, int tmplLen, byte* digest);
WP11_API int WP11_Test_StatefulRecordKey(const byte* tokenKey,
    word32 tokenKeySz, const byte* salt, byte* key);
#endif
#if defined(WOLFPKCS11_TPM) && (!defined(NO_RSA) || defined(HAVE_ECC))
WP11_API int WP11_Test_DecodeTpmKey(CK_SLOT_ID slotId, unsigned char* keyData,
    int keyDataLen);
#endif
#endif
WP11_LOCAL int WP11_Slot_SetSOPinSince(WP11_Slot* slot, char* pin, int pinLen,
                                      word32 since);
WP11_LOCAL int WP11_Slot_SetUserPinSince(WP11_Slot* slot, char* pin,
                                        int pinLen, word32 since);
WP11_LOCAL int WP11_Slot_ChangeUserPin(WP11_Slot* slot, char* oldPin,
                                       int oldPinLen, char* pin, int pinLen);
WP11_LOCAL int WP11_Slot_TokenReset(WP11_Slot* slot, char* pin, int pinLen,
                                    char* label, const word32* since);
WP11_LOCAL void WP11_Slot_GetTokenLabel(WP11_Slot* slot, char* label);
WP11_LOCAL void WP11_BlankPad(CK_UTF8CHAR* field, int len);
WP11_LOCAL int WP11_Slot_IsTokenInitialized(WP11_Slot* slot);
WP11_LOCAL int WP11_Slot_Refresh(WP11_Slot* slot);
WP11_LOCAL int WP11_Slot_Revert(WP11_Slot* slot);
WP11_LOCAL int WP11_Slot_IsWriteProtected(WP11_Slot* slot);
WP11_LOCAL CK_RV WP11_Slot_StaleRv(WP11_Slot* slot, int ret);
WP11_LOCAL int WP11_Slot_FindTokenObject(WP11_Slot* slot,
                                         CK_OBJECT_HANDLE handle,
                                         WP11_Object** object);
WP11_LOCAL word32 WP11_Slot_SOPinCount(WP11_Slot* slot);
WP11_LOCAL void WP11_Session_NoteLogin(WP11_Session* session);
WP11_LOCAL int WP11_Slot_TokenFailedLogin(WP11_Slot* slot, int login);
WP11_LOCAL time_t WP11_Slot_TokenFailedExpire(WP11_Slot* slot, int login);
WP11_LOCAL int WP11_Slot_IsTokenUserPinInitialized(WP11_Slot* slot);

WP11_LOCAL int WP11_Session_Get(CK_SESSION_HANDLE sessionHandle, WP11_Session** session);
WP11_LOCAL int WP11_Session_GetState(WP11_Session* session);
WP11_LOCAL int WP11_Session_IsRW(WP11_Session* session);
WP11_LOCAL int WP11_Session_IsOpInitialized(WP11_Session* session, int init);
WP11_LOCAL int WP11_Session_IsOpCategoryInit(WP11_Session* session,
    int opCategory);
WP11_LOCAL int WP11_Session_IsOpCategoryActive(WP11_Session* session,
    int opCategory);
WP11_LOCAL int WP11_Session_UpdateData(WP11_Session *session, byte *data, word32 dataLen);
WP11_LOCAL void WP11_Session_GetData(WP11_Session *session, byte** data, word32* dataLen);
WP11_LOCAL void WP11_Session_FreeData(WP11_Session *session);
WP11_LOCAL int WP11_Session_IsHashOpInitialized(WP11_Session* session, int mechanism);
WP11_LOCAL enum wc_HashType WP11_Session_ToHashType(WP11_Session* session);
WP11_LOCAL void WP11_Session_SetOpInitialized(WP11_Session* session, int init);
WP11_LOCAL void WP11_Session_SetOpUpdated(WP11_Session* session);
WP11_LOCAL int WP11_Session_IsOpUpdated(WP11_Session* session);
WP11_LOCAL int WP11_Session_SignHashUpdate(WP11_Session* session,
    unsigned char* data, word32 dataLen);
WP11_LOCAL int WP11_Session_SignHashFinal(WP11_Session* session,
    unsigned char* digest, int* digestSz);
WP11_LOCAL void WP11_Session_AbortOp(WP11_Session* session);
WP11_LOCAL WP11_Slot* WP11_Session_GetSlot(WP11_Session* session);
WP11_LOCAL CK_SLOT_ID WP11_Session_GetSlotId(WP11_Session* session);
WP11_LOCAL CK_MECHANISM_TYPE WP11_Session_GetMechanism(WP11_Session* session);
WP11_LOCAL void WP11_Session_SetMechanism(WP11_Session* session,
                               CK_MECHANISM_TYPE mechanism);
WP11_LOCAL int WP11_Session_SetPssParams(WP11_Session* session, CK_MECHANISM_TYPE hashAlg,
                              CK_MECHANISM_TYPE mgf, CK_ULONG sLen);
WP11_LOCAL int WP11_Session_GetPssHashLen(WP11_Session* session);
WP11_LOCAL int WP11_Session_SetOaepParams(WP11_Session* session, CK_MECHANISM_TYPE hashAlg,
                               CK_MECHANISM_TYPE mgf, byte* label, int labelSz);
WP11_LOCAL int WP11_Session_GetOaepHashLen(WP11_Session* session);
WP11_LOCAL int WP11_Session_SetCbcParams(WP11_Session* session, unsigned char* iv, int enc,
                              WP11_Object* object);
WP11_LOCAL int WP11_Session_SetCtrParams(WP11_Session* session, CK_ULONG ulCounterBits,
                              CK_BYTE* cb, WP11_Object* object);
WP11_LOCAL int WP11_Session_SetAesWrapParams(WP11_Session* session, byte* iv, word32 ivLen,
                                  WP11_Object* object, int enc);
WP11_LOCAL int WP11_Session_SetGcmParams(WP11_Session* session, unsigned char* iv,
                              int ivSz, unsigned char* aad, int aadLen,
                              int tagBits);
WP11_LOCAL int WP11_Session_SetCcmParams(WP11_Session* session, int dataSz,
                              unsigned char* iv, int ivSz,
                              unsigned char* aad, int aadSz,
                              int macSz);
WP11_LOCAL int WP11_Session_SetCtsParams(WP11_Session* session, unsigned char* iv,
                              int enc, WP11_Object* object);
WP11_LOCAL int WP11_Session_SetMldsaParams(WP11_Session* session, CK_VOID_PTR params,
                                           CK_ULONG paramsLen);
WP11_LOCAL int WP11_Session_AddObject(WP11_Session* session, int onToken,
                           WP11_Object* object);
/* Returned by WP11_Session_RemoveObjectByHandle when the object was no longer
 * linked, i.e. a concurrent caller (e.g. a second C_DestroyObject on the same
 * shared token-object handle) already removed it. A positive value, distinct
 * from the 0 / negative store-status codes returned on a successful removal. The
 * caller must not free the object a second time. */
#define WP11_OBJECT_ALREADY_REMOVED 1
/* Returned by WP11_Session_RemoveObjectByHandle when a store without a batch
 * failed and still holds the object. It is left in place and must not be
 * freed. */
#define WP11_OBJECT_STILL_STORED 4
/* Returned by WP11_Session_RemoveObjectByHandle (only when checkDestroyable is
 * set) when the object is still linked but has CKA_DESTROYABLE = CK_FALSE. The
 * object is left in place and must not be freed. */
#define WP11_OBJECT_NOT_DESTROYABLE 2
/* Returned by WP11_Session_RemoveObjectByHandle (only when checkDestroyable is
 * set) when the state that a copy of the stateful key holds could not be
 * cleared: the store failed to, a store pass that has to go first failed again,
 * or the user has not logged in, so that the key's own state is not checked
 * yet. The object is left in place and must not be freed. */
#define WP11_OBJECT_COPY_LEFT 3
WP11_LOCAL int WP11_Session_RemoveObjectByHandle(WP11_Session* session,
                              WP11_Object* object, CK_OBJECT_HANDLE handle,
                              int checkDestroyable);
#ifdef DEBUG_WOLFPKCS11
WP11_API int WP11_Test_RemoveObjectStale(CK_SESSION_HANDLE hSession,
    CK_OBJECT_HANDLE liveHandle, CK_OBJECT_HANDLE staleHandle);
WP11_API int WP11_Test_SetNextObjId(CK_SLOT_ID slotId, int onToken,
    int nextObjId);
#ifndef WOLFPKCS11_NO_STORE
WP11_API int WP11_Test_SetObjectClass(CK_SESSION_HANDLE hSession,
    CK_OBJECT_HANDLE hObject, CK_OBJECT_CLASS objClass);
#if !defined(WOLFPKCS11_CUSTOM_STORE) && !defined(WOLFPKCS11_TPM_STORE)
WP11_API int WP11_Test_StoreName(int type);
#endif
#endif
#endif
WP11_LOCAL int WP11_Object_HandleOnToken(CK_OBJECT_HANDLE handle);
WP11_LOCAL void WP11_Session_GetObject(WP11_Session* session, WP11_Object** object);
WP11_LOCAL int WP11_Session_SetObject(WP11_Session* session, WP11_Object* object);

WP11_LOCAL int WP11_Session_FindInit(WP11_Session* session);
WP11_LOCAL int WP11_Session_Find(WP11_Session* session, int onToken,
                      CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount);
WP11_LOCAL int WP11_Session_FindGet(WP11_Session* session, CK_OBJECT_HANDLE* id);
WP11_LOCAL void WP11_Session_FindFinal(WP11_Session* session);
WP11_LOCAL int WP11_Session_IsFindActive(WP11_Session* session);

WP11_LOCAL int WP11_ConstantCompare(const byte* a, const byte* b, int length);

WP11_LOCAL int WP11_Object_New(WP11_Session* session, CK_KEY_TYPE type,
                    WP11_Object** object);
WP11_LOCAL int wp11_Object_AllocateTypeData(WP11_Object* object);
WP11_LOCAL void WP11_Object_Free(WP11_Object* object);
WP11_LOCAL int WP11_Object_Copy(WP11_Object *src, WP11_Object *dest);

WP11_LOCAL CK_OBJECT_HANDLE WP11_Object_GetHandle(WP11_Object* object);
WP11_LOCAL int WP11_Object_OnToken(WP11_Object* object);
WP11_LOCAL int WP11_Object_Persist(WP11_Object* object);
WP11_LOCAL void WP11_Object_MarkDirty(WP11_Object* object);
WP11_LOCAL int WP11_KeyType_IsSecret(CK_KEY_TYPE type);
WP11_LOCAL CK_KEY_TYPE WP11_Object_GetType(WP11_Object* object);
WP11_LOCAL WP11_Slot* WP11_Object_GetSlot(WP11_Object* object);
WP11_LOCAL int WP11_Object_KeyState(WP11_Object* object);
WP11_LOCAL CK_ULONG WP11_Object_GetDevId(WP11_Object* object);

WP11_LOCAL int WP11_Object_SetRsaKey(WP11_Object* object, unsigned char** data,
                          CK_ULONG* len);
WP11_LOCAL int WP11_Object_SetEcKey(WP11_Object* object, unsigned char** data,
                         CK_ULONG* len);
WP11_LOCAL int WP11_Object_SetMldsaKey(WP11_Object* object, unsigned char** data,
                                       CK_ULONG* len);
WP11_LOCAL int WP11_Object_SetDhKey(WP11_Object* object, unsigned char** data,
                         CK_ULONG* len);
WP11_LOCAL int WP11_Object_SetSecretKey(WP11_Object* object, unsigned char** data,
                             CK_ULONG* len);
WP11_LOCAL int WP11_Object_SetCert(WP11_Object* object, unsigned char** data,
                             CK_ULONG* len);
WP11_LOCAL int WP11_Object_DataObject(WP11_Object* object, unsigned char** data,
                           CK_ULONG* len, int* present);

WP11_LOCAL int WP11_Object_SetClass(WP11_Object* object, CK_OBJECT_CLASS objClass);
WP11_LOCAL CK_OBJECT_CLASS WP11_Object_GetClass(WP11_Object* object);
WP11_LOCAL int WP11_Object_IsCopyable(WP11_Object* object);
WP11_LOCAL int WP11_Object_IsDestroyable(WP11_Object* object);
WP11_LOCAL int WP11_Object_IsModifiable(WP11_Object* object);
WP11_LOCAL word32 WP11_Object_GetFlags(WP11_Object* object);
WP11_LOCAL int WP11_Object_IsAlwaysAuth(WP11_Object* object);

#ifdef WOLFPKCS11_NSS
WP11_LOCAL int WP11_Object_SetTrust(WP11_Object* object, unsigned char** data,
                         CK_ULONG* len);
#ifdef WP11_NSS_STORE_DIR
int WP11_SetStoreDir(const char *dir, size_t dirSz);
#endif
#endif

WP11_LOCAL int WP11_Object_Find(WP11_Session* session, CK_OBJECT_HANDLE objHandle,
                     WP11_Object** object);
WP11_LOCAL int WP11_Object_GetAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type, byte* data,
                        CK_ULONG* len);
WP11_LOCAL int WP11_Object_SetAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type, byte* data,
                        CK_ULONG len);
WP11_LOCAL int WP11_Object_UpdateAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type,
                        byte* data, CK_ULONG len);
WP11_LOCAL void WP11_Object_SetKeyGeneration(WP11_Object* object,
                        CK_MECHANISM_TYPE mechanism);
WP11_LOCAL int WP11_Object_MatchAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type,
                          byte* data, CK_ULONG len);
WP11_LOCAL int WP11_Object_SetAttrTemplates(WP11_Object* object,
                                            const byte* data, int len);
WP11_LOCAL int WP11_Object_GetAttrTemplates(WP11_Object* object, byte** data,
                                            int* len);
WP11_LOCAL int WP11_Generic_SerializeKey(WP11_Object* object, byte* output, word32* poutsz);

WP11_LOCAL int WP11_Rsa_SerializeKey(WP11_Object* object, byte* output, word32* poutsz);

WP11_LOCAL int WP11_Rsa_SerializeKeyPTPKC8(WP11_Object* object, byte* output, word32* poutsz);

WP11_LOCAL int WP11_Rsa_ParsePrivKey(byte* data, word32 dataLen, WP11_Object* privKey);

WP11_LOCAL int WP11_Rsa_PrivKey2PubKey(WP11_Object* privKey, WP11_Object* pubKey, byte* workbuf, word32 worksz);

WP11_LOCAL int WP11_Rsa_GenerateKeyPair(WP11_Object* pub, WP11_Object* priv,
                             WP11_Slot* slot);

WP11_LOCAL word32 WP11_Rsa_KeyLen(WP11_Object* key);

WP11_LOCAL int WP11_Rsa_PublicEncrypt(unsigned char* in, word32 inLen, unsigned char* out,
                           word32* outLen, WP11_Object* pub, WP11_Slot* slot);
WP11_LOCAL int WP11_Rsa_PrivateDecrypt(unsigned char* in, word32 inLen, unsigned char* out,
                            word32* outLen, WP11_Object* priv, WP11_Slot* slot);
WP11_LOCAL int WP11_RsaPkcs15_PublicEncrypt(unsigned char* in, word32 inLen,
                                 unsigned char* out, word32* outLen,
                                 WP11_Object* pub, WP11_Slot* slot);
WP11_LOCAL int WP11_RsaPkcs15_PrivateDecrypt(unsigned char* in, word32 inLen,
                                  unsigned char* out, word32* outLen,
                                  WP11_Object* priv, WP11_Slot* slot);
WP11_LOCAL int WP11_RsaOaep_PublicEncrypt(unsigned char* in, word32 inLen,
                               unsigned char* out, word32* outLen,
                               WP11_Object* pub, WP11_Session* session);
WP11_LOCAL int WP11_RsaOaep_PrivateDecrypt(unsigned char* in, word32 inLen,
                                unsigned char* out, word32* outLen,
                                WP11_Object* priv, WP11_Session* session);
WP11_LOCAL int WP11_Rsa_Sign(unsigned char* in, word32 inLen, unsigned char* sig,
                  word32* sigLen, WP11_Object* priv, WP11_Slot* slot);
WP11_LOCAL int WP11_Rsa_Verify(unsigned char* sig, word32 sigLen, unsigned char* in,
                    word32 inLen, int* stat, WP11_Object* pub);
WP11_LOCAL int WP11_RsaPkcs15_Sign(unsigned char* encHash, word32 encHashLen,
                        unsigned char* sig, word32* sigLen, WP11_Object* priv,
                        WP11_Slot* slot);
WP11_LOCAL int WP11_RsaPkcs15_Verify(unsigned char* sig, word32 sigLen,
                          unsigned char* encHash, word32 encHashLen, int* stat,
                          WP11_Object* pub);
WP11_LOCAL int WP11_RsaPKCSPSS_Sign(unsigned char* hash, word32 hashLen,
                         unsigned char* sig, word32* sigLen,
                         WP11_Object* pub, WP11_Session* session);
WP11_LOCAL int WP11_RsaPKCSPSS_Verify(unsigned char* sig, word32 sigLen,
                           unsigned char* hash, word32 hashLen, int* stat,
                           WP11_Object* pub, WP11_Session* session);
WP11_LOCAL int WP11_Rsa_Verify_Recover(CK_MECHANISM_TYPE mechanism, unsigned char* sig,
                            word32 sigLen, unsigned char* out,
                            CK_ULONG_PTR outLen, WP11_Object* pub);

WP11_LOCAL int WP11_Ec_GenerateKeyPair(WP11_Object* pub, WP11_Object* priv,
                            WP11_Slot* slot);
WP11_LOCAL int WP11_Ec_SigLen(WP11_Object* key);
WP11_LOCAL int WP11_Ec_ParsePrivKey(byte* data, word32 dataLen,
                                    WP11_Object* privKey);
WP11_LOCAL int WP11_Ec_SerializeKeyPTPKC8(WP11_Object* object, byte* output,
                                          word32* poutsz);
WP11_LOCAL int WP11_Ec_Sign(unsigned char* hash, word32 hashLen, unsigned char* sig,
                 word32* sigLen, WP11_Object* priv, WP11_Slot* slot);
WP11_LOCAL int WP11_Ec_Verify(unsigned char* sig, word32 sigLen, unsigned char* hash,
                   word32 hashLen, int* stat, WP11_Object* pub);
WP11_LOCAL int WP11_EC_Derive(unsigned char* point, word32 pointLen, unsigned char* key,
                   word32* keyLen, WP11_Object* priv);

WP11_LOCAL int WP11_Mldsa_GenerateKeyPair(WP11_Object* pub, WP11_Object* priv,
                                          WP11_Slot* slot);
WP11_LOCAL int WP11_Mldsa_SigLen(WP11_Object* key);
WP11_LOCAL int WP11_Mldsa_Sign(unsigned char* data, word32 dataLen, unsigned char* sig,
                               word32* sigLen, WP11_Object* priv, WP11_Session* session);
WP11_LOCAL int WP11_Mldsa_Verify(unsigned char* sig, word32 sigLen, unsigned char* data,
                                 word32 dataLen, int* stat, WP11_Object* pub,
                                 WP11_Session* session);

#ifdef WOLFPKCS11_LMS
WP11_LOCAL int WP11_Object_SetHssKey(WP11_Object* object, unsigned char** data,
                                     CK_ULONG* len);
WP11_LOCAL word32 WP11_Hss_SigLen(WP11_Object* key);
WP11_LOCAL int WP11_Hss_Verify(unsigned char* sig, word32 sigLen,
                               unsigned char* data, word32 dataLen, int* stat,
                               WP11_Object* pub);
#ifdef WOLFPKCS11_LMS_PRIVATE
WP11_LOCAL int WP11_Hss_GenerateKeyPair(WP11_Object* pub, WP11_Object* priv,
                                        CK_ULONG levels, CK_LMS_TYPE lmsType,
                                        CK_LMOTS_TYPE lmotsType,
                                        int useDevice, WP11_Slot* slot);
WP11_LOCAL int WP11_Hss_Sign(unsigned char* data, word32 dataLen,
                             unsigned char* sig, word32* sigLen,
                             WP11_Object* priv);
#endif
#endif

#ifdef WOLFPKCS11_XMSS
WP11_LOCAL int WP11_Object_SetXmssKey(WP11_Object* object, unsigned char** data,
                                      CK_ULONG* len);
WP11_LOCAL word32 WP11_Xmss_SigLen(WP11_Object* pub);
WP11_LOCAL int WP11_Xmss_Verify(unsigned char* sig, word32 sigLen,
                                unsigned char* data, word32 dataLen, int* stat,
                                WP11_Object* pub);
#ifdef WOLFPKCS11_XMSS_PRIVATE
WP11_LOCAL int WP11_Xmss_GenerateKeyPair(WP11_Object* pub, WP11_Object* priv,
                                         CK_ULONG paramSet, WP11_Slot* slot);
WP11_LOCAL int WP11_Xmss_Sign(unsigned char* data, word32 dataLen,
                              unsigned char* sig, word32* sigLen,
                              WP11_Object* priv);
#endif
#endif

#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
WP11_LOCAL int WP11_Stateful_IsStored(WP11_Object* key);
#endif

WP11_LOCAL int WP11_Dh_GenerateKeyPair(WP11_Object* pub, WP11_Object* priv,
                            WP11_Slot* slot);
WP11_LOCAL int WP11_Dh_Derive(unsigned char* pub, word32 pubLen, unsigned char* key,
                   word32* keyLen, int strip, WP11_Object* priv);

#ifdef WOLFPKCS11_MLKEM
WP11_LOCAL int WP11_Object_SetMlKemKey(WP11_Object* object, unsigned char** data,
                            CK_ULONG* len);
WP11_LOCAL int WP11_MlKem_GenerateKeyPair(WP11_Object* pub, WP11_Object* priv,
                               WP11_Slot* slot);
WP11_LOCAL int WP11_MlKem_Encapsulate(WP11_Object* pub, unsigned char** sharedSecret,
                           word32* ssLen, CK_BYTE_PTR pCiphertext,
                           CK_ULONG_PTR pulCiphertextLen);
WP11_LOCAL int WP11_MlKem_Decapsulate(WP11_Object* priv, unsigned char** sharedSecret,
                           word32* ssLen, CK_BYTE_PTR pCiphertext,
                           CK_ULONG ulCiphertextLen);
#endif

WP11_LOCAL int WP11_GenerateRandomKey(WP11_Object* secret, WP11_Slot* slot,
                            CK_MECHANISM_TYPE mechanism);

WP11_LOCAL int WP11_KDF_Derive(WP11_Session* session, CK_HKDF_PARAMS_PTR params,
                    unsigned char* key, word32* keyLen, WP11_Object* priv);
#ifdef WOLFPKCS11_CONCATENATE
WP11_LOCAL int WP11_Concat_KeyLen(WP11_Object* key, word32* len);
WP11_LOCAL int WP11_Concat_Derive(WP11_Object* base, WP11_Object* other,
                                  const byte* data, word32 dataLen,
                                  int dataFirst, byte* out, word32 outLen);
#endif

WP11_LOCAL int WP11_Tls12_Master_Key_Derive(CK_SSL3_RANDOM_DATA* random,
                                 CK_MECHANISM_TYPE mech, const char* label,
                                 CK_ULONG ulLabelLen, byte* enc,
                                 CK_ULONG encLen, CK_BBOOL clientFirst,
                                 WP11_Object* key);
WP11_LOCAL void WP11_Object_SetTls12Only(WP11_Object* object);
WP11_LOCAL int WP11_Object_IsTls12Only(WP11_Object* object);
WP11_LOCAL int WP11_Object_StartTls12KeyMat(WP11_Object* object,
                                            CK_MECHANISM_TYPE prf,
                                            CK_ULONG macBits,
                                            CK_ULONG keyBits,
                                            CK_ULONG ivBits);
WP11_LOCAL void WP11_Object_EndTls12KeyMat(WP11_Object* object, int used);

WP11_LOCAL int WP11_Nss_Tls12_Master_Key_Derive(CK_BYTE_PTR pSessionHash,
                                     CK_ULONG ulSessionHashLen,
                                     CK_MECHANISM_TYPE mech, const char* label,
                                     CK_ULONG ulLabelLen, byte* enc,
                                     CK_ULONG encLen, WP11_Object* key);

WP11_LOCAL int WP11_AesGenerateKey(WP11_Object* secret, WP11_Slot* slot);

WP11_LOCAL int WP11_AesCbc_DeriveKey(unsigned char* plain, word32 plainSz,
                        unsigned char* enc, byte* iv,
                        WP11_Object* key);
WP11_LOCAL int WP11_AesCbc_PartLen(WP11_Session* session);
WP11_LOCAL int WP11_AesCbc_Encrypt(unsigned char* plain, word32 plainSz,
                        unsigned char* enc, word32* encSz,
                        WP11_Session* session);
WP11_LOCAL int WP11_AesCbc_EncryptUpdate(unsigned char* plain, word32 plainSz,
                        unsigned char* enc, word32* encSz,
                        WP11_Session* session);
WP11_LOCAL int WP11_AesCbc_EncryptFinal(WP11_Session* session);
WP11_LOCAL int WP11_AesCbc_Decrypt(unsigned char* enc, word32 encSz, unsigned char* dec,
                        word32* decSz, WP11_Session* session);
WP11_LOCAL int WP11_AesCbc_DecryptUpdate(unsigned char* enc, word32 encSz,
                              unsigned char* dec, word32* decSz,
                              WP11_Session* session);
WP11_LOCAL int WP11_AesCbc_DecryptFinal(WP11_Session* session);
WP11_LOCAL int WP11_AesCbcPad_Encrypt(unsigned char* plain, word32 plainSz,
                           unsigned char* enc, word32* encSz,
                           WP11_Session* session);
WP11_LOCAL int WP11_AesCbcPad_EncryptUpdate(unsigned char* plain, word32 plainSz,
                           unsigned char* enc, word32* encSz,
                           WP11_Session* session);
WP11_LOCAL int WP11_AesCbcPad_EncryptFinal(unsigned char* enc, word32* encSz,
                                WP11_Session* session);
WP11_LOCAL int WP11_AesCbcPad_Decrypt(unsigned char* enc, word32 encSz, unsigned char* dec,
                           word32* decSz, WP11_Session* session);
WP11_LOCAL int WP11_AesCbcPad_DecryptUpdate(unsigned char* enc, word32 encSz,
                                 unsigned char* dec, word32* decSz,
                                 WP11_Session* session);
WP11_LOCAL int WP11_AesCbcPad_DecryptFinal(unsigned char* dec, word32* decSz,
                                WP11_Session* session);


WP11_LOCAL int WP11_AesCtr_Do(unsigned char* in, word32 inSz, unsigned char* out,
        word32* outSz, WP11_Session* session);
WP11_LOCAL int WP11_AesCtr_Update(unsigned char* in, word32 inSz, unsigned char* out,
        word32* outSz, WP11_Session* session);
WP11_LOCAL int WP11_AesCtr_Final(WP11_Session* session);

WP11_LOCAL int WP11_AesGcm_GetTagBits(WP11_Session* session);
WP11_LOCAL int WP11_AesGcm_EncDataLen(WP11_Session* session);
WP11_LOCAL int WP11_AesGcm_Encrypt(unsigned char* plain, word32 plainSz,
                        unsigned char* enc, word32* encSz, WP11_Object* secret,
                        WP11_Session* session);
WP11_LOCAL int WP11_AesGcm_EncryptUpdate(unsigned char* plain, word32 plainSz,
                              unsigned char* enc, word32* encSz,
                              WP11_Object* secret, WP11_Session* session);
WP11_LOCAL int WP11_AesGcm_EncryptFinal(unsigned char* enc, word32* encSz,
                             WP11_Object* secret, WP11_Session* session);
WP11_LOCAL int WP11_AesGcm_Decrypt(unsigned char* enc, word32 encSz, unsigned char* dec,
                        word32* decSz, WP11_Object* secret,
                        WP11_Session* session);
WP11_LOCAL int WP11_AesGcm_DecryptUpdate(unsigned char* enc, word32 encSz,
                              WP11_Session* session);
WP11_LOCAL int WP11_AesGcm_DecryptFinal(unsigned char* dec, word32* decSz,
                             WP11_Object* secret, WP11_Session* session);

WP11_LOCAL int WP11_AesCcm_DataLen(WP11_Session* session);
WP11_LOCAL int WP11_AesCcm_GetMacLen(WP11_Session* session);
WP11_LOCAL int WP11_AesCcm_Encrypt(unsigned char* plain, word32 plainSz,
                        unsigned char* enc, word32* encSz, WP11_Object* secret,
                        WP11_Session* session);
WP11_LOCAL int WP11_AesCcm_Decrypt(unsigned char* enc, word32 encSz, unsigned char* dec,
                        word32* decSz, WP11_Object* secret,
                        WP11_Session* session);
WP11_LOCAL int WP11_AesEcb_Encrypt(unsigned char* plain, word32 plainSz,
                        unsigned char* enc, word32* encSz, WP11_Object* secret,
                        WP11_Session* session);
WP11_LOCAL int WP11_AesEcb_Decrypt(unsigned char* enc, word32 encSz, unsigned char* dec,
                        word32* decSz, WP11_Object* secret,
                        WP11_Session* session);
WP11_LOCAL void WP11_Session_SetEcbParams(WP11_Session* session);
WP11_LOCAL int WP11_AesEcb_PartLen(WP11_Session* session);
WP11_LOCAL int WP11_AesEcb_Update(unsigned char* in, word32 inSz,
                        unsigned char* out, word32* outSz, int enc,
                        WP11_Object* secret, WP11_Session* session);

WP11_LOCAL int WP11_AesKeyWrap_Encrypt(unsigned char* plain, word32 plainSz,
        unsigned char* enc, word32* encSz, WP11_Session* session);
WP11_LOCAL int WP11_AesKeyWrap_Decrypt(unsigned char* enc, word32 encSz,
        unsigned char* dec, word32* decSz, WP11_Session* session);
WP11_LOCAL int WP11_AesKeyWrapPad_Encrypt(unsigned char* plain, word32 plainSz,
        unsigned char* enc, word32* encSz, WP11_Session* session);
WP11_LOCAL int WP11_AesKeyWrapPad_Decrypt(unsigned char* enc, word32 encSz,
        unsigned char* dec, word32* decSz, WP11_Session* session);

WP11_LOCAL int WP11_Aes_WrapKey(CK_MECHANISM_TYPE mech, unsigned char* iv,
        WP11_Object* secret, unsigned char* in, word32 inSz,
        unsigned char* out, word32* outSz);
WP11_LOCAL int WP11_Aes_UnwrapKey(CK_MECHANISM_TYPE mech, unsigned char* iv,
        WP11_Object* secret, unsigned char* in, word32 inSz,
        unsigned char* out, word32* outSz);

WP11_LOCAL int WP11_AesCts_Encrypt(unsigned char* plain, word32 plainSz,
                        unsigned char* enc, word32* encSz,
                        WP11_Session* session);
WP11_LOCAL int WP11_AesCts_EncryptUpdate(unsigned char* plain, word32 plainSz,
                              unsigned char* enc, word32* encSz,
                              WP11_Session* session);
WP11_LOCAL int WP11_AesCts_EncryptFinal(unsigned char* enc, word32* encSz,
                             WP11_Session* session);
WP11_LOCAL int WP11_AesCts_Decrypt(unsigned char* enc, word32 encSz, unsigned char* dec,
                        word32* decSz, WP11_Session* session);
WP11_LOCAL int WP11_AesCts_DecryptUpdate(unsigned char* enc, word32 encSz,
                              unsigned char* dec, word32* decSz,
                              WP11_Session* session);
WP11_LOCAL int WP11_AesCts_DecryptFinal(unsigned char* dec, word32* decSz,
                             WP11_Session* session);

WP11_LOCAL int WP11_Aes_Cmac_Init(WP11_Object* secret, WP11_Session* session,
        word32 sigLen);
WP11_LOCAL word32 WP11_Aes_Cmac_SigLen(WP11_Session* session);
WP11_LOCAL int WP11_Aes_Cmac_Check_Len(CK_BYTE_PTR pSignature,
        CK_ULONG_PTR pulSignatureLen, WP11_Session* session);
WP11_LOCAL int WP11_Aes_Cmac_Sign(unsigned char* data, word32 dataLen, unsigned char* sig,
        word32* sigLen, WP11_Session* session);
WP11_LOCAL int WP11_Aes_Cmac_Sign_Update(unsigned char* data, word32 dataLen,
        WP11_Session* session);
WP11_LOCAL int WP11_Aes_Cmac_Sign_Final(unsigned char* sig, word32* sigLen,
        WP11_Session* session);
WP11_LOCAL int WP11_Aes_Cmac_Verify(unsigned char* data, word32 dataLen,
        unsigned char* sig, word32 sigLen, int* stat, WP11_Session* session);
WP11_LOCAL int WP11_Aes_Cmac_Verify_Final(unsigned char* sig, word32 sigLen, int* stat,
        WP11_Session* session);

#ifndef NO_HMAC
WP11_LOCAL int WP11_PBKDF2(byte* output, const byte* passwd, int pLen,
    const byte* salt, int sLen, int iterations, int kLen, int hashType,
    WP11_Session* session);
#endif
WP11_LOCAL int WP11_PKCS12_PBKDF(byte* output, const byte* passwd, int pLen,
    const byte* salt, int sLen, int iterations, int kLen, int hashType);

WP11_LOCAL int WP11_Hmac_SigLen(WP11_Session* session);
WP11_LOCAL int WP11_Hmac_Init(CK_MECHANISM_TYPE mechanism, WP11_Object* secret,
                   WP11_Session* session, CK_ULONG digestSize);
WP11_LOCAL int WP11_Hmac_Sign(unsigned char* data, word32 dataLen, unsigned char* sig,
                   word32* sigLen, WP11_Session* session);
WP11_LOCAL int WP11_Hmac_Verify(unsigned char* sig, word32 sigLen, unsigned char* data,
                     word32 dataLen, int* stat, WP11_Session* session);
WP11_LOCAL int WP11_Hmac_Update(unsigned char* data, word32 dataLen,
                     WP11_Session* session);
WP11_LOCAL int WP11_Hmac_SignFinal(unsigned char* sig, word32* sigLen,
                        WP11_Session* session);
WP11_LOCAL int WP11_Hmac_VerifyFinal(unsigned char* sig, word32 sigLen, int* stat,
                          WP11_Session* session);

WP11_LOCAL int WP11_TLS_MAC_init(unsigned long hashType, unsigned long macLen, byte server,
                      CK_OBJECT_HANDLE hKey, WP11_Session *session);
WP11_LOCAL word32 WP11_TLS_MAC_get_len(WP11_Session *session);
WP11_LOCAL int WP11_TLS_MAC_sign(byte* data, word32 dataLen, byte* sig, word32* sigLen,
                      WP11_Session *session);
WP11_LOCAL int WP11_TLS_MAC_verify(byte* data, word32 dataLen, byte* sig, word32 sigLen,
        int* stat, WP11_Session *session);

WP11_LOCAL int WP11_Digest_Init(CK_MECHANISM_TYPE mechanism, WP11_Session* session);
WP11_LOCAL int WP11_Digest_Update(unsigned char* data, word32 dataLen,
                       WP11_Session* session);
WP11_LOCAL int WP11_Digest_Final(unsigned char* data, word32* dataLen,
                      WP11_Session* session);
WP11_LOCAL int WP11_Digest_Single(unsigned char* data, word32 dataLen,
                       unsigned char* dataOut, word32* dataOutLen,
                       WP11_Session* session);
WP11_LOCAL int WP11_Digest_Key(WP11_Object* key, WP11_Session* session);

WP11_LOCAL int WP11_Slot_SeedRandom(WP11_Slot* slot, unsigned char* seed, int seedLen);
WP11_LOCAL int WP11_Slot_GenerateRandom(WP11_Slot* slot, unsigned char* data, int len);

WP11_LOCAL int WP11_GetOperationState(WP11_Session* session, unsigned char* stateData,
                           unsigned long* stateDataLen);

WP11_LOCAL int WP11_SetOperationState(WP11_Session* session, unsigned char* stateData,
                           unsigned long stateDataLen);



#ifdef DEBUG_WOLFPKCS11
extern int wolfpkcs11_debugging;

#ifndef WOLFPKCS11_ENTER
#define WOLFPKCS11_ENTER(funcName) \
    do { if (wolfpkcs11_debugging) printf("WOLFPKCS11 ENTER: %s\n", funcName); } while(0)
#endif
#ifndef WOLFPKCS11_LEAVE
#define WOLFPKCS11_LEAVE(funcName, ret) \
    do { if (wolfpkcs11_debugging) printf("WOLFPKCS11 LEAVE: %s, returning %lu\n", funcName, (unsigned long)ret); } while(0)
#endif
#ifndef WOLFPKCS11_MSG
#define WOLFPKCS11_MSG(fmt, ...) \
    do { if (wolfpkcs11_debugging) printf("WOLFPKCS11: " fmt "\n", ##__VA_ARGS__); } while(0)
#endif
#else
#define WOLFPKCS11_ENTER(funcName)
#define WOLFPKCS11_LEAVE(funcName, ret)
#define WOLFPKCS11_MSG(fmt, ...)
#endif

#ifdef __cplusplus
}
#endif


#endif /* WOLFPKCS11_INTERNAL_H */
