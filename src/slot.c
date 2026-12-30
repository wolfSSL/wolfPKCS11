/* slot.c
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

#ifdef HAVE_CONFIG_H
    #include <wolfpkcs11/config.h>
#endif

#ifndef WOLFSSL_USER_SETTINGS
#include <wolfssl/options.h>
#else
#include "user_settings.h"
#endif
#include <wolfssl/wolfcrypt/settings.h>

#include <wolfpkcs11/pkcs11.h>
#include <wolfpkcs11/internal.h>

#ifdef WOLFPKCS11_TPM
    #include <wolftpm/tpm2_wrap.h>
#endif


/**
 * Gets a list of slot identifiers for available slots.
 *
 * @param  tokenPresent  [in]      Require slot to have a token inserted.
 * @param  pSlotList     [in]      Array of slot ids to fill.
 *                                 NULL indicates the length is required.
 * @param  pulCount      [in,out]  On in, the number of array entries in
 *                                 pSlotList.
 *                                 On out, the number of slot ids put in array.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_ARGUMENTS_BAD when pulCount is NULL or tokenPresent isn't
 *          a valid boolean value.
 *          CKR_BUFFER_TOO_SMALL when more slot ids match that entries in array.
 *          CKR_OK on success.
 */
CK_RV C_GetSlotList(CK_BBOOL tokenPresent, CK_SLOT_ID_PTR pSlotList,
                    CK_ULONG_PTR pulCount)
{
    int ret;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_GetSlotList");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  tokenPresent=%s", tokenPresent ? "TRUE" : "FALSE");
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_GetSlotList", rv);
        return rv;
    }
    if (tokenPresent != CK_FALSE && tokenPresent != CK_TRUE) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_GetSlotList", rv);
        return rv;
    }
    if (pulCount == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_GetSlotList", rv);
        return rv;
    }

    ret = WP11_GetSlotList(tokenPresent, pSlotList, pulCount);
    if (ret == BUFFER_E) {
        rv = CKR_BUFFER_TOO_SMALL;
        WOLFPKCS11_LEAVE("C_GetSlotList", rv);
        return rv;
    }

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_GetSlotList", rv);
    return rv;
}

/* Index into slot id string to place number. */
#define SLOT_ID_IDX     20

/* Template for slot information. */
static CK_SLOT_INFO slotInfoTemplate = {
    "wolfSSL HSM slot ID xx",
    "wolfpkcs11",
    CKF_TOKEN_PRESENT
    ,
    { WOLFPKCS11_MAJOR_VERSION, WOLFPKCS11_MINOR_VERSION },
    { WOLFPKCS11_MAJOR_VERSION, WOLFPKCS11_MINOR_VERSION }
};

/**
 * Get information on the slot.
 *
 * @param  slotID  [in]  Id of slot to query.
 * @param  pInfo   [in]  Slot information copied into it.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SLOT_ID_INVALID when no slot with id can be found.
 *          CKR_ARGUMENTS_BAD when pInfo is NULL.
 *          CKR_OK on success.
 */
CK_RV C_GetSlotInfo(CK_SLOT_ID slotID, CK_SLOT_INFO_PTR pInfo)
{
    CK_RV rv;

    WOLFPKCS11_ENTER("C_GetSlotInfo");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  slotID=%lu", (unsigned long)slotID);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_GetSlotInfo", rv);
        return rv;
    }
    if (!WP11_SlotIdValid(slotID)) {
        rv = CKR_SLOT_ID_INVALID;
        WOLFPKCS11_LEAVE("C_GetSlotInfo", rv);
        return rv;
    }
    if (pInfo == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_GetSlotInfo", rv);
        return rv;
    }

    XMEMCPY(pInfo, &slotInfoTemplate, sizeof(slotInfoTemplate));
    WP11_BlankPad(pInfo->slotDescription, sizeof(pInfo->slotDescription));
    WP11_BlankPad(pInfo->manufacturerID, sizeof(pInfo->manufacturerID));
    /* Put in the slot id value as two decimal digits. */
    pInfo->slotDescription[SLOT_ID_IDX + 0] = ((slotID / 10) % 10) + '0';
    pInfo->slotDescription[SLOT_ID_IDX + 1] = ((slotID     ) % 10) + '0';

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_GetSlotInfo", rv);
    return rv;
}

static CK_RV checkPinLen(CK_ULONG pinLen)
{
#if (WP11_MIN_PIN_LEN > 0)
    if (pinLen > WP11_MAX_PIN_LEN || pinLen < WP11_MIN_PIN_LEN)
#else
    if (pinLen > WP11_MAX_PIN_LEN)
#endif
        return CKR_PIN_LEN_RANGE;
    return CKR_OK;
}

/* Template for token information. */
static CK_TOKEN_INFO tokenInfoTemplate = {
    "",
    "wolfpkcs11",
    "wolfpkcs11",
    {
        '0', '0', '0', '0', '0', '0', '0', '0', '0',
        '0', '0', '0', '0', '0', '0', '0'
    }, /* serialNumber */
    CKF_RNG | CKF_CLOCK_ON_TOKEN | CKF_LOGIN_REQUIRED,
    WP11_SESSION_CNT_MAX, /* ulMaxSessionCount */
    CK_UNAVAILABLE_INFORMATION, /* ulSessionCount */
    WP11_SESSION_CNT_MAX, /* ulMaxRwSessionCount */
    CK_UNAVAILABLE_INFORMATION, /* ulRwSessionCount */
    WP11_MAX_PIN_LEN, /* ulMaxPinLen */
    WP11_MIN_PIN_LEN, /* ulMinPinLen */
    CK_UNAVAILABLE_INFORMATION, /* ulTotalPublicMemory */
    CK_UNAVAILABLE_INFORMATION, /* ulFreePublicMemory */
    CK_UNAVAILABLE_INFORMATION, /* ulTotalPrivateMemory */
    CK_UNAVAILABLE_INFORMATION, /* ulFreePrivateMemory */
    { WOLFPKCS11_MAJOR_VERSION, WOLFPKCS11_MINOR_VERSION },
    { WOLFPKCS11_MAJOR_VERSION, WOLFPKCS11_MINOR_VERSION },
    {
        'Y', 'Y', 'Y', 'Y', 'M', 'M', 'D', 'D', 'h', 'h', 'm', 'm', 's', 's',
        '0', '0'
    }
};

/**
 * Get information on the token.
 *
 * @param  slotID  [in]  Id of slot to use.
 * @param  pInfo   [in]  Token information copied into it.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SLOT_ID_INVALID when no slot with id can be found.
 *          CKR_ARGUMENTS_BAD when pInfo is NULL.
 *          CKR_OK on success.
 */
CK_RV C_GetTokenInfo(CK_SLOT_ID slotID, CK_TOKEN_INFO_PTR pInfo)
{
    CK_RV rv;
#ifndef WOLFPKCS11_NO_TIME
    time_t now, expire;
    struct tm nowTM;
    struct tm* utc;
#endif
    WP11_Slot* slot;
    int cnt;

    WOLFPKCS11_ENTER("C_GetTokenInfo");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  slotID=%lu", (unsigned long)slotID);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_GetTokenInfo", rv);
        return rv;
    }
    if (WP11_Slot_Get(slotID, &slot) != 0) {
        rv = CKR_SLOT_ID_INVALID;
        WOLFPKCS11_LEAVE("C_GetTokenInfo", rv);
        return rv;
    }
    if (pInfo == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_GetTokenInfo", rv);
        return rv;
    }

    XMEMCPY(pInfo, &tokenInfoTemplate, sizeof(tokenInfoTemplate));
    WP11_BlankPad(pInfo->manufacturerID, sizeof(pInfo->manufacturerID));
    WP11_BlankPad(pInfo->model, sizeof(pInfo->model));
    WP11_Slot_GetTokenLabel(slot, (char*)pInfo->label);
    pInfo->serialNumber[14] = ((slotID / 10) % 10) + '0';
    pInfo->serialNumber[15] = ((slotID /  1) % 10) + '0';
    if (WP11_Slot_Has_Empty_Pin(slot) ||
        !WP11_Slot_IsTokenUserPinInitialized(slot)) {
        pInfo->flags &= ~(CKF_LOGIN_REQUIRED);
    }

#ifndef WOLFPKCS11_NO_TIME
    now = XTIME(0);
    XMEMSET(&nowTM, 0, sizeof(nowTM));
    /* XGMTIME may map to gmtime(), which ignores nowTM. */
    utc = NULL;
    if (now != (time_t)-1)
        utc = XGMTIME(&now, &nowTM);
    if (utc != NULL) {
        pInfo->utcTime[ 0] = (((1900 + utc->tm_year) / 1000) % 10) + '0';
        pInfo->utcTime[ 1] = (((1900 + utc->tm_year) /  100) % 10) + '0';
        pInfo->utcTime[ 2] = (((1900 + utc->tm_year) /   10) % 10) + '0';
        pInfo->utcTime[ 3] = (((1900 + utc->tm_year) /    1) % 10) + '0';
        pInfo->utcTime[ 4] = (((1 + utc->tm_mon) / 10) % 10) + '0';
        pInfo->utcTime[ 5] = (((1 + utc->tm_mon) /  1) % 10) + '0';
        pInfo->utcTime[ 6] = ((utc->tm_mday / 10) % 10) + '0';
        pInfo->utcTime[ 7] = ((utc->tm_mday /  1) % 10) + '0';
        pInfo->utcTime[ 8] = ((utc->tm_hour / 10) % 10) + '0';
        pInfo->utcTime[ 9] = ((utc->tm_hour /  1) % 10) + '0';
        pInfo->utcTime[10] = ((utc->tm_min / 10) % 10) + '0';
        pInfo->utcTime[11] = ((utc->tm_min /  1) % 10) + '0';
        pInfo->utcTime[12] = ((utc->tm_sec / 10) % 10) + '0';
        pInfo->utcTime[13] = ((utc->tm_sec /  1) % 10) + '0';
    }
    else {
        pInfo->flags &= ~(CKF_CLOCK_ON_TOKEN);
        XMEMSET(pInfo->utcTime, ' ', sizeof(pInfo->utcTime));
    }
#else
    pInfo->flags &= ~(CKF_CLOCK_ON_TOKEN);
    XMEMSET(pInfo->utcTime, ' ', sizeof(pInfo->utcTime));
#endif

    cnt = WP11_Slot_TokenFailedLogin(slot, WP11_LOGIN_SO);
#ifndef WOLFPKCS11_NO_TIME
    expire = WP11_Slot_TokenFailedExpire(slot, WP11_LOGIN_SO);
#endif
    if (cnt > 0)
        pInfo->flags |= CKF_SO_PIN_COUNT_LOW;
    if (cnt == WP11_MAX_LOGIN_FAILS_SO - 1)
        pInfo->flags |= CKF_SO_PIN_FINAL_TRY;
#ifndef WOLFPKCS11_NO_TIME
    else if (cnt >= WP11_MAX_LOGIN_FAILS_SO && now < expire)
        pInfo->flags |= CKF_SO_PIN_LOCKED;
#endif

    cnt = WP11_Slot_TokenFailedLogin(slot, WP11_LOGIN_USER);
#ifndef WOLFPKCS11_NO_TIME
    expire = WP11_Slot_TokenFailedExpire(slot, WP11_LOGIN_USER);
#endif
    if (cnt > 0)
        pInfo->flags |= CKF_USER_PIN_COUNT_LOW;
    if (cnt == WP11_MAX_LOGIN_FAILS_USER - 1)
        pInfo->flags |= CKF_USER_PIN_FINAL_TRY;
#ifndef WOLFPKCS11_NO_TIME
    else if (cnt >= WP11_MAX_LOGIN_FAILS_USER && now < expire)
        pInfo->flags |= CKF_USER_PIN_LOCKED;
#endif

    if (WP11_Slot_IsTokenInitialized(slot))
        pInfo->flags |= CKF_TOKEN_INITIALIZED;
    if (WP11_Slot_IsTokenUserPinInitialized(slot))
        pInfo->flags |= CKF_USER_PIN_INITIALIZED;
    if (WP11_Slot_IsWriteProtected(slot))
        pInfo->flags |= CKF_WRITE_PROTECTED;

    return CKR_OK;
}

/* List of mechanism supported. */
static CK_MECHANISM_TYPE mechanismList[] = {
#ifndef NO_RSA
#ifdef WOLFSSL_KEY_GEN
    CKM_RSA_PKCS_KEY_PAIR_GEN,
#endif
    CKM_RSA_X_509,
#ifndef NO_SHA
    CKM_SHA1_RSA_PKCS,
#endif
    CKM_RSA_PKCS,
#ifdef WOLFSSL_SHA224
    CKM_SHA224_RSA_PKCS,
#endif
#ifndef NO_SHA256
    CKM_SHA256_RSA_PKCS,
#endif
#ifdef WOLFSSL_SHA384
    CKM_SHA384_RSA_PKCS,
#endif
#ifdef WOLFSSL_SHA512
    CKM_SHA512_RSA_PKCS,
#endif
#ifndef WC_NO_RSA_OAEP
    CKM_RSA_PKCS_OAEP,
#endif
#ifdef WC_RSA_PSS
    CKM_RSA_PKCS_PSS,
#ifndef NO_SHA
    CKM_SHA1_RSA_PKCS_PSS,
#endif
#ifdef WOLFSSL_SHA224
    CKM_SHA224_RSA_PKCS_PSS,
#endif
#ifndef NO_SHA256
    CKM_SHA256_RSA_PKCS_PSS,
#endif
#ifdef WOLFSSL_SHA384
    CKM_SHA384_RSA_PKCS_PSS,
#endif
#ifdef WOLFSSL_SHA512
    CKM_SHA512_RSA_PKCS_PSS,
#endif
#endif
#endif
#ifdef HAVE_ECC
    CKM_EC_KEY_PAIR_GEN,
    CKM_ECDSA,
#ifndef NO_SHA
    CKM_ECDSA_SHA1,
#endif
#ifdef WOLFSSL_SHA224
    CKM_ECDSA_SHA224,
#endif
#ifndef NO_SHA256
    CKM_ECDSA_SHA256,
#endif
#ifdef WOLFSSL_SHA384
    CKM_ECDSA_SHA384,
#endif
#ifdef WOLFSSL_SHA512
    CKM_ECDSA_SHA512,
#endif
    CKM_ECDH1_DERIVE,
#endif
#ifdef WOLFPKCS11_MLDSA
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKM_ML_DSA,
    CKM_HASH_ML_DSA,
#endif
#ifdef WOLFPKCS11_HKDF
    CKM_HKDF_DERIVE,
    CKM_HKDF_DATA,
    CKM_HKDF_KEY_GEN,
#endif
#ifndef NO_DH
    CKM_DH_PKCS_KEY_PAIR_GEN,
    CKM_DH_PKCS_DERIVE,
#endif
#ifdef WOLFPKCS11_MLKEM
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKM_ML_KEM,
#endif
#ifdef WOLFPKCS11_LMS
    CKM_HSS,
#ifdef WOLFPKCS11_LMS_PRIVATE
    CKM_HSS_KEY_PAIR_GEN,
#endif
#endif
#ifdef WOLFPKCS11_XMSS
    CKM_XMSS,
    CKM_XMSSMT,
#ifdef WOLFPKCS11_XMSS_PRIVATE
    CKM_XMSS_KEY_PAIR_GEN,
    CKM_XMSSMT_KEY_PAIR_GEN,
#endif
#endif
#ifndef NO_AES
    CKM_AES_KEY_GEN,
#ifdef HAVE_AES_KEYWRAP
    CKM_AES_KEY_WRAP,
    CKM_AES_KEY_WRAP_PAD,
#endif
#ifdef HAVE_AES_CBC
    CKM_AES_CBC,
    CKM_AES_CBC_PAD,
    CKM_AES_CBC_ENCRYPT_DATA,
#endif
#ifdef HAVE_AESCTR
    CKM_AES_CTR,
#endif
#ifdef HAVE_AESGCM
    CKM_AES_GCM,
#endif
#ifdef HAVE_AESCCM
    CKM_AES_CCM,
#endif
#ifdef HAVE_AESECB
    CKM_AES_ECB,
#endif
#ifdef HAVE_AESCTS
    CKM_AES_CTS,
#endif
#ifdef HAVE_AESCMAC
    CKM_AES_CMAC,
    CKM_AES_CMAC_GENERAL,
#endif
#endif
#ifndef NO_HMAC
#ifndef NO_MD5
    CKM_MD5_HMAC,
    CKM_MD5,
#endif
#ifndef NO_SHA
    CKM_SHA1_HMAC,
    CKM_SHA1,
#endif
#ifdef WOLFSSL_SHA224
    CKM_SHA224_HMAC,
    CKM_SHA224,
#endif
#ifndef NO_SHA256
    CKM_SHA256_HMAC,
    CKM_SHA256,
#endif
#ifdef WOLFSSL_SHA384
    CKM_SHA384_HMAC,
    CKM_SHA384,
#endif
#ifdef WOLFSSL_SHA512
    CKM_SHA512_HMAC,
    CKM_SHA512,
#endif
#ifdef WOLFSSL_SHA3
#ifndef WOLFSSL_NOSHA3_224
    CKM_SHA3_224_HMAC,
    CKM_SHA3_224,
#endif
#ifndef WOLFSSL_NOSHA3_256
    CKM_SHA3_256_HMAC,
    CKM_SHA3_256,
#endif
#ifndef WOLFSSL_NOSHA3_384
    CKM_SHA3_384_HMAC,
    CKM_SHA3_384,
#endif
#ifndef WOLFSSL_NOSHA3_512
    CKM_SHA3_512_HMAC,
    CKM_SHA3_512,
#endif
#endif
#endif
#ifdef WOLFSSL_HAVE_PRF
    CKM_TLS12_KEY_AND_MAC_DERIVE,
    CKM_TLS12_MASTER_KEY_DERIVE,
    CKM_TLS12_MASTER_KEY_DERIVE_DH,
#ifdef WOLFPKCS11_NSS
    CKM_NSS_TLS_EXTENDED_MASTER_KEY_DERIVE,
    CKM_NSS_TLS_EXTENDED_MASTER_KEY_DERIVE_DH,
#endif
#endif
#ifdef WOLFPKCS11_NSS
    /* NSS uses this as a target-key marker when unwrapping TLS secrets. */
    CKM_SSL3_MASTER_KEY_DERIVE,
#ifndef NO_HMAC
    CKM_NSS_PKCS12_PBE_SHA224_HMAC_KEY_GEN,
    CKM_NSS_PKCS12_PBE_SHA256_HMAC_KEY_GEN,
    CKM_NSS_PKCS12_PBE_SHA384_HMAC_KEY_GEN,
    CKM_NSS_PKCS12_PBE_SHA512_HMAC_KEY_GEN,
#endif
#endif
#ifdef WOLFSSL_HAVE_PRF
    CKM_TLS_MAC,
#endif
    CKM_GENERIC_SECRET_KEY_GEN,
#ifdef WOLFPKCS11_CONCATENATE
    CKM_CONCATENATE_BASE_AND_KEY,
    CKM_CONCATENATE_BASE_AND_DATA,
    CKM_CONCATENATE_DATA_AND_BASE,
#endif
#ifndef NO_HMAC
    CKM_PKCS5_PBKD2
#endif
};

/* Count of mechanisms in list. */
static int mechanismCnt = ((int)(sizeof(mechanismList)/sizeof(*mechanismList)));

/**
 * Get list of supported mechanisms for the slot.
 *
 * @param  slotID           [in]      Id of slot to use.
 * @param  pMechanismList   [in]      Array to hold mechanisms.
 *                                    NULL indicates the length is required.
 * @param  pulCount         [in,out]  On in, the number of array entries in
 *                                    pMechanismList.
 *                                    On out, the number of mechanisms put in
 *                                    array.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SLOT_ID_INVALID when no slot with id can be found.
 *          CKR_ARGUMENTS_BAD when pulCount is NULL.
 *          CKR_BUFFER_TOO_SMALL when there are more mechanisms than entries in
 *          array.
 *          CKR_OK on success.
 */
CK_RV C_GetMechanismList(CK_SLOT_ID slotID,
                         CK_MECHANISM_TYPE_PTR pMechanismList,
                         CK_ULONG_PTR pulCount)
{
    CK_RV rv;
    int i;

    WOLFPKCS11_ENTER("C_GetMechanismList");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  slotID=%lu", (unsigned long)slotID);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_GetMechanismList", rv);
        return rv;
    }
    if (!WP11_SlotIdValid(slotID)) {
        rv = CKR_SLOT_ID_INVALID;
        WOLFPKCS11_LEAVE("C_GetMechanismList", rv);
        return rv;
    }
    if (pulCount == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_GetMechanismList", rv);
        return rv;
    }

    if (pMechanismList == NULL) {
        *pulCount = mechanismCnt;
        rv = CKR_OK;
        WOLFPKCS11_LEAVE("C_GetMechanismList", rv);
        return rv;
    }
    else if (*pulCount < (CK_ULONG)mechanismCnt) {
        /* PKCS#11: on CKR_BUFFER_TOO_SMALL *pulCount must be set to the
         * required count so the two-call (size-query then fetch) idiom works. */
        *pulCount = mechanismCnt;
        rv = CKR_BUFFER_TOO_SMALL;
        WOLFPKCS11_LEAVE("C_GetMechanismList", rv);
        return rv;
    }
    else {
        for (i = 0; i < mechanismCnt; i++)
            pMechanismList[i] = mechanismList[i];
        *pulCount = mechanismCnt;
    }

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_GetMechanismList", rv);
    return rv;
}

/* Matches the key serialization C_WrapKey compiles in for RSA and secret
 * keys; without any, every wrap fails with CKR_KEY_NOT_WRAPPABLE. */
#if defined(WOLFSSL_STM32U5_DHUK) || !defined(WOLFPKCS11_NO_STORE)
    #define WP11_MECH_WRAP_FLAG    CKF_WRAP
#else
    #define WP11_MECH_WRAP_FLAG    0
#endif

#ifndef NO_RSA
#ifdef WOLFSSL_KEY_GEN
/* Info on RSA key generation mechanism. */
static CK_MECHANISM_INFO rsaKgMechInfo = {
    RSA_MIN_SIZE, RSA_MAX_SIZE, CKF_GENERATE_KEY_PAIR
};
#endif
/* Info on RSA X.509 mechanism. */
static CK_MECHANISM_INFO rsaX509MechInfo = {
#ifdef WC_RSA_DIRECT
    1024, RSA_MAX_SIZE, CKF_ENCRYPT | CKF_DECRYPT | CKF_SIGN | CKF_VERIFY |
    CKF_VERIFY_RECOVER
#else
    1024, RSA_MAX_SIZE, CKF_ENCRYPT | CKF_DECRYPT
#endif
};
/* Info on RSA PKCS#1.5 mechanism. */
static CK_MECHANISM_INFO rsaPkcsMechInfo = {
    1024, RSA_MAX_SIZE, CKF_ENCRYPT | CKF_DECRYPT | CKF_SIGN | CKF_VERIFY |
    CKF_VERIFY_RECOVER | WP11_MECH_WRAP_FLAG | CKF_UNWRAP
};
#ifndef WC_NO_RSA_OAEP
/* Info on RSA PKCS#1 OAEP mechanism. */
static CK_MECHANISM_INFO rsaOaepMechInfo = {
    1024, RSA_MAX_SIZE, CKF_ENCRYPT | CKF_DECRYPT
};
#endif
#ifdef WC_RSA_PSS
/* Info on RSA PKCS#1 PSS mechanism. */
static CK_MECHANISM_INFO rsaPssMechInfo = {
    1024, RSA_MAX_SIZE, CKF_SIGN | CKF_VERIFY
};
#endif
static CK_MECHANISM_INFO shaRsaPkcsMechInfo = {
    1024, RSA_MAX_SIZE, CKF_SIGN | CKF_VERIFY
};
#endif
#ifdef HAVE_ECC
/* Only named prime curves with uncompressed points are supported. */
#define WP11_EC_MECH_FLAGS \
    (CKF_EC_F_P | CKF_EC_NAMEDCURVE | CKF_EC_UNCOMPRESS)
/* Info on EC key generation mechanism. */
static CK_MECHANISM_INFO ecKgMechInfo = {
    256, 521, CKF_GENERATE_KEY_PAIR | WP11_EC_MECH_FLAGS
};
/* Info on ECDSA mechanism. */
static CK_MECHANISM_INFO ecdsaMechInfo = {
    256, 521, CKF_SIGN | CKF_VERIFY | WP11_EC_MECH_FLAGS
};
#ifndef NO_SHA
static CK_MECHANISM_INFO ecdsaSha1MechInfo = {
    256, 521, CKF_SIGN | CKF_VERIFY | WP11_EC_MECH_FLAGS
};
#endif
#ifdef WOLFSSL_SHA224
static CK_MECHANISM_INFO ecdsaSha224MechInfo = {
    256, 521, CKF_SIGN | CKF_VERIFY | WP11_EC_MECH_FLAGS
};
#endif
#ifndef NO_SHA256
static CK_MECHANISM_INFO ecdsaSha256MechInfo = {
    256, 521, CKF_SIGN | CKF_VERIFY | WP11_EC_MECH_FLAGS
};
#endif
#ifdef WOLFSSL_SHA384
static CK_MECHANISM_INFO ecdsaSha384MechInfo = {
    256, 521, CKF_SIGN | CKF_VERIFY | WP11_EC_MECH_FLAGS
};
#endif
#ifdef WOLFSSL_SHA512
static CK_MECHANISM_INFO ecdsaSha512MechInfo = {
    256, 521, CKF_SIGN | CKF_VERIFY | WP11_EC_MECH_FLAGS
};
#endif
/* Info on ECDH mechanism. */
static CK_MECHANISM_INFO ecdhMechInfo = {
    256, 521, CKF_DERIVE | WP11_EC_MECH_FLAGS
};
#endif
#ifdef WOLFPKCS11_MLDSA
/* Info on ML-DSA key generation mechanism. */
static CK_MECHANISM_INFO mldsaKgMechInfo = {
    WC_MLDSA_44_PUB_KEY_SIZE,
    WC_MLDSA_87_PUB_KEY_SIZE,
    CKF_GENERATE_KEY_PAIR
};
/* Info on ML-DSA mechanism (also for pre-hash variant). */
static CK_MECHANISM_INFO mldsaMechInfo = {
    WC_MLDSA_44_PUB_KEY_SIZE,
    WC_MLDSA_87_PUB_KEY_SIZE,
    CKF_SIGN | CKF_VERIFY
};
#endif
#ifdef WOLFPKCS11_LMS
/* PKCS#11 defines no key size for HSS, so the range is 0..0. */
static CK_MECHANISM_INFO hssMechInfo = {
    0, 0, CKF_VERIFY
#ifdef WOLFPKCS11_LMS_PRIVATE
    | CKF_SIGN
#endif
};
#ifdef WOLFPKCS11_LMS_PRIVATE
/* Info on the HSS key-pair generation mechanism. */
static CK_MECHANISM_INFO hssKgMechInfo = {
    0, 0, CKF_GENERATE_KEY_PAIR
};
#endif
#endif
#ifdef WOLFPKCS11_XMSS
/* PKCS#11 defines no key size for XMSS, so the range is 0..0. */
static CK_MECHANISM_INFO xmssMechInfo = {
    0, 0, CKF_VERIFY
#ifdef WOLFPKCS11_XMSS_PRIVATE
    | CKF_SIGN
#endif
};
#ifdef WOLFPKCS11_XMSS_PRIVATE
static CK_MECHANISM_INFO xmssKgMechInfo = {
    0, 0, CKF_GENERATE_KEY_PAIR
};
#endif
#endif
#ifdef WOLFPKCS11_HKDF
static CK_MECHANISM_INFO hkdfMechInfo = {
    1, WP11_MAX_SYM_KEY_SZ, CKF_DERIVE
};
static CK_MECHANISM_INFO hkdfDatMechInfo = {
    1, WP11_MAX_SYM_KEY_SZ, CKF_DERIVE
};
static CK_MECHANISM_INFO hkdfKeyGenMechInfo = {
    20, 64, CKF_GENERATE
};
#endif
#ifndef NO_DH
/* Info on DH key generation mechanism. */
static CK_MECHANISM_INFO dhKgMechInfo = {
    1024, 4096, CKF_GENERATE_KEY_PAIR
};
/* Info on DH key derivation mechanism. */
static CK_MECHANISM_INFO dhPkcsMechInfo = {
    1024, 4096, CKF_DERIVE
};
#endif
#ifdef WOLFPKCS11_MLKEM
/* Info on ML-KEM key generation mechanism. */
static CK_MECHANISM_INFO mlKemKgMechInfo = {
    800, 1568, CKF_GENERATE_KEY_PAIR
};
/* Info on ML-KEM mechanism. */
static CK_MECHANISM_INFO mlKemMechInfo = {
    800, 1568, CKF_ENCAPSULATE | CKF_DECAPSULATE
};
#endif
#ifdef WOLFSSL_HAVE_PRF
static CK_MECHANISM_INFO tls12MasterKeyDeriveDhInfo = {
    8, 128, CKF_DERIVE
};
static CK_MECHANISM_INFO tls12MasterKeyDeriveInfo = {
    48, 48, CKF_DERIVE
};
static CK_MECHANISM_INFO tls12KeyAndMacDeriveInfo = {
    48, 48, CKF_DERIVE
};
#ifdef WOLFPKCS11_NSS
static CK_MECHANISM_INFO nssTls12MasterKeyDeriveDhInfo = {
    48, 128, CKF_DERIVE
};
static CK_MECHANISM_INFO nssTls12MasterKeyDeriveInfo = {
    48, 128, CKF_DERIVE
};
#endif
#endif
#ifdef WOLFPKCS11_NSS
#ifndef NO_HMAC
static CK_MECHANISM_INFO nssPkcs12PbeSha224HmacKeyGenMechInfo = {
    224, 224, CKF_GENERATE
};
static CK_MECHANISM_INFO nssPkcs12PbeSha256HmacKeyGenMechInfo = {
    256, 256, CKF_GENERATE
};
static CK_MECHANISM_INFO nssPkcs12PbeSha384HmacKeyGenMechInfo = {
    384, 384, CKF_GENERATE
};
static CK_MECHANISM_INFO nssPkcs12PbeSha512HmacKeyGenMechInfo = {
    512, 512, CKF_GENERATE
};
#endif
/* NSS requires this mechanism identifier when selecting the slot used to
 * unwrap cached TLS secrets. C_DeriveKey does not implement the mechanism, so
 * do not advertise CKF_DERIVE. */
static CK_MECHANISM_INFO ssl3MasterKeyTargetInfo = {
    48, 48, 0
};
#endif
#ifdef WOLFSSL_HAVE_PRF
static CK_MECHANISM_INFO tlsMacMechInfo = {
    0, 512, CKF_SIGN | CKF_VERIFY
};
#endif
#ifndef NO_AES
static CK_MECHANISM_INFO aesKeyGenMechInfo = {
    16, 32, CKF_GENERATE
};
#ifdef HAVE_AES_KEYWRAP
static CK_MECHANISM_INFO aesKeyWrapMechInfo = {
    16, 32, CKF_ENCRYPT | CKF_DECRYPT | WP11_MECH_WRAP_FLAG | CKF_UNWRAP
};
#endif
#ifdef HAVE_AES_CBC
/* Info on AES-CBC mechanism. */
static CK_MECHANISM_INFO aesCbcMechInfo = {
    16, 32, CKF_ENCRYPT | CKF_DECRYPT
};
static CK_MECHANISM_INFO aesCbcPadMechInfo = {
    16, 32, CKF_ENCRYPT | CKF_DECRYPT | WP11_MECH_WRAP_FLAG | CKF_UNWRAP
};
static CK_MECHANISM_INFO aesCbcEncryptDataMechInfo = {
    1, 32, CKF_DERIVE
};
#endif
#ifdef HAVE_AESCTR
/* Info on AES-CTR mechanism. */
static CK_MECHANISM_INFO aesCtrMechInfo = {
    16, 32, CKF_ENCRYPT | CKF_DECRYPT
};
#endif
#ifdef HAVE_AESGCM
/* Info on AES-GCM mechanism. */
static CK_MECHANISM_INFO aesGcmMechInfo = {
    16, 32, CKF_ENCRYPT | CKF_DECRYPT
};
#endif
#ifdef HAVE_AESCCM
/* Info on AES-CCM mechanism. */
static CK_MECHANISM_INFO aesCcmMechInfo = {
    16, 32, CKF_ENCRYPT | CKF_DECRYPT
};
#endif
#ifdef HAVE_AESECB
/* Info on AES-ECB mechanism. */
static CK_MECHANISM_INFO aesEcbMechInfo = {
    16, 32, CKF_ENCRYPT | CKF_DECRYPT | WP11_MECH_WRAP_FLAG | CKF_UNWRAP
};
#endif
#ifdef HAVE_AESCTS
/* Info on AES-CTS mechanism. */
static CK_MECHANISM_INFO aesCtsMechInfo = {
    16, 32, CKF_ENCRYPT | CKF_DECRYPT
};
#endif
#ifdef HAVE_AESCMAC
static CK_MECHANISM_INFO aesCbcSigVerMechInfo = {
    16, 32, CKF_SIGN | CKF_VERIFY
};
#endif
#endif
#ifndef NO_HMAC
#ifndef NO_MD5
/* Info on HMAC-MD5 mechanism. */
static CK_MECHANISM_INFO hmacMd5MechInfo = {
    16, 512, CKF_SIGN | CKF_VERIFY
};
static CK_MECHANISM_INFO md5MechInfo = {
    0, 0, CKF_DIGEST
};
#endif
#ifndef NO_SHA
/* Info on HMAC-SHA1 mechanism. */
static CK_MECHANISM_INFO hmacSha1MechInfo = {
    20, 512, CKF_SIGN | CKF_VERIFY
};
static CK_MECHANISM_INFO sha1MechInfo = {
    0, 0, CKF_DIGEST
};
#endif
#ifdef WOLFSSL_SHA224
/* Info on HMAC-SHA224 mechanism. */
static CK_MECHANISM_INFO hmacSha224MechInfo = {
    28, 512, CKF_SIGN | CKF_VERIFY
};
static CK_MECHANISM_INFO sha224MechInfo = {
    0, 0, CKF_DIGEST
};
#endif
#ifndef NO_SHA256
/* Info on HMAC-SHA256 mechanism. */
static CK_MECHANISM_INFO hmacSha256MechInfo = {
    32, 512, CKF_SIGN | CKF_VERIFY
};
static CK_MECHANISM_INFO sha256MechInfo = {
    0, 0, CKF_DIGEST
};
#endif
#ifdef WOLFSSL_SHA384
/* Info on HMAC-SHA384 mechanism. */
static CK_MECHANISM_INFO hmacSha384MechInfo = {
    48, 512, CKF_SIGN | CKF_VERIFY
};
static CK_MECHANISM_INFO sha384MechInfo = {
    0, 0, CKF_DIGEST
};
#endif
#ifdef WOLFSSL_SHA512
/* Info on HMAC-SHA512 mechanism. */
static CK_MECHANISM_INFO hmacSha512MechInfo = {
    64, 512, CKF_SIGN | CKF_VERIFY
};
static CK_MECHANISM_INFO sha512MechInfo = {
    0, 0, CKF_DIGEST
};
#endif
#ifdef WOLFSSL_SHA3
#ifndef WOLFSSL_NOSHA3_224
static CK_MECHANISM_INFO hmacSha3224MechInfo = {
    28, 512, CKF_SIGN | CKF_VERIFY
};
#endif
#ifndef WOLFSSL_NOSHA3_256
static CK_MECHANISM_INFO hmacSha3256MechInfo = {
    32, 512, CKF_SIGN | CKF_VERIFY
};
#endif
#ifndef WOLFSSL_NOSHA3_384
static CK_MECHANISM_INFO hmacSha3384MechInfo = {
    48, 512, CKF_SIGN | CKF_VERIFY
};
#endif
#ifndef WOLFSSL_NOSHA3_512
static CK_MECHANISM_INFO hmacSha3512MechInfo = {
    64, 512, CKF_SIGN | CKF_VERIFY
};
#endif
static CK_MECHANISM_INFO sha3MechInfo = {
    0, 0, CKF_DIGEST
};
#endif
#endif
/* Key sizes in bits. */
static CK_MECHANISM_INFO genSecKeyGenMechInfo = {
    8, WP11_MAX_SYM_KEY_SZ * 8, CKF_GENERATE
};
#ifdef WOLFPKCS11_CONCATENATE
static CK_MECHANISM_INFO concatMechInfo = {
    8, WP11_MAX_SYM_KEY_SZ * 8, CKF_DERIVE
};
#endif

#ifndef NO_HMAC
static CK_MECHANISM_INFO pkcs5Pbkdf2MechInfo = {
    1, 256, CKF_GENERATE
};
#endif

/**
 * Get information on a mechanism.
 *
 * @param  slotID  [in]  Id of slot to use.
 * @param  type    [in]  Mechanism type.
 * @param  pInfo   [in]  Mechanism information copied into it.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SLOT_ID_INVALID when no slot with id can be found.
 *          CKR_ARGUMENTS_BAD when pInfo is NULL.
 *          CKR_MECHANISM_INVALID when mechanism is not supported.
 *          CKR_OK on success.
 */
CK_RV C_GetMechanismInfo(CK_SLOT_ID slotID, CK_MECHANISM_TYPE type,
                         CK_MECHANISM_INFO_PTR pInfo)
{
    CK_RV rv;

    WOLFPKCS11_ENTER("C_GetMechanismInfo");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  slotID=%lu, type=%lu", (unsigned long)slotID, (unsigned long)type);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_GetMechanismInfo", rv);
        return rv;
    }
    if (!WP11_SlotIdValid(slotID)) {
        rv = CKR_SLOT_ID_INVALID;
        WOLFPKCS11_LEAVE("C_GetMechanismInfo", rv);
        return rv;
    }
    if (pInfo == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_GetMechanismInfo", rv);
        return rv;
    }

    switch (type) {
#ifndef NO_RSA
    #ifdef WOLFSSL_KEY_GEN
        case CKM_RSA_PKCS_KEY_PAIR_GEN:
            XMEMCPY(pInfo, &rsaKgMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
    #endif
        case CKM_RSA_X_509:
            XMEMCPY(pInfo, &rsaX509MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_RSA_PKCS:
            XMEMCPY(pInfo, &rsaPkcsMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
    #ifndef WC_NO_RSA_OAEP
        case CKM_RSA_PKCS_OAEP:
            XMEMCPY(pInfo, &rsaOaepMechInfo, sizeof(CK_MECHANISM_INFO));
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
            XMEMCPY(pInfo, &shaRsaPkcsMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
    #ifdef WC_RSA_PSS
        case CKM_RSA_PKCS_PSS:
            XMEMCPY(pInfo, &rsaPssMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
        #ifndef NO_SHA
        case CKM_SHA1_RSA_PKCS_PSS:
        #endif
        #ifndef NO_SHA256
        case CKM_SHA256_RSA_PKCS_PSS:
        #endif
        #ifdef WOLFSSL_SHA224
        case CKM_SHA224_RSA_PKCS_PSS:
        #endif
        #ifdef WOLFSSL_SHA384
        case CKM_SHA384_RSA_PKCS_PSS:
        #endif
        #ifdef WOLFSSL_SHA512
        case CKM_SHA512_RSA_PKCS_PSS:
        #endif
            XMEMCPY(pInfo, &shaRsaPkcsMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
    #endif
#endif
#ifdef HAVE_ECC
        case CKM_EC_KEY_PAIR_GEN:
            XMEMCPY(pInfo, &ecKgMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_ECDSA:
            XMEMCPY(pInfo, &ecdsaMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#ifndef NO_SHA
        case CKM_ECDSA_SHA1:
            XMEMCPY(pInfo, &ecdsaSha1MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef WOLFSSL_SHA224
        case CKM_ECDSA_SHA224:
            XMEMCPY(pInfo, &ecdsaSha224MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifndef NO_SHA256
        case CKM_ECDSA_SHA256:
            XMEMCPY(pInfo, &ecdsaSha256MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef WOLFSSL_SHA384
        case CKM_ECDSA_SHA384:
            XMEMCPY(pInfo, &ecdsaSha384MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef WOLFSSL_SHA512
        case CKM_ECDSA_SHA512:
            XMEMCPY(pInfo, &ecdsaSha512MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
        case CKM_ECDH1_DERIVE:
            XMEMCPY(pInfo, &ecdhMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef WOLFPKCS11_MLDSA
        case CKM_ML_DSA_KEY_PAIR_GEN:
            XMEMCPY(pInfo, &mldsaKgMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_HASH_ML_DSA:
        case CKM_ML_DSA:
            XMEMCPY(pInfo, &mldsaMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef WOLFPKCS11_LMS
        case CKM_HSS:
            XMEMCPY(pInfo, &hssMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#ifdef WOLFPKCS11_LMS_PRIVATE
        case CKM_HSS_KEY_PAIR_GEN:
            XMEMCPY(pInfo, &hssKgMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#endif
#ifdef WOLFPKCS11_XMSS
        case CKM_XMSS:
        case CKM_XMSSMT:
            XMEMCPY(pInfo, &xmssMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#ifdef WOLFPKCS11_XMSS_PRIVATE
        case CKM_XMSS_KEY_PAIR_GEN:
        case CKM_XMSSMT_KEY_PAIR_GEN:
            XMEMCPY(pInfo, &xmssKgMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#endif
#ifdef WOLFPKCS11_HKDF
        case CKM_HKDF_DERIVE:
            XMEMCPY(pInfo, &hkdfMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_HKDF_DATA:
            XMEMCPY(pInfo, &hkdfDatMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_HKDF_KEY_GEN:
            XMEMCPY(pInfo, &hkdfKeyGenMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifndef NO_DH
        case CKM_DH_PKCS_KEY_PAIR_GEN:
            XMEMCPY(pInfo, &dhKgMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_DH_PKCS_DERIVE:
            XMEMCPY(pInfo, &dhPkcsMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef WOLFPKCS11_MLKEM
        case CKM_ML_KEM_KEY_PAIR_GEN:
            XMEMCPY(pInfo, &mlKemKgMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_ML_KEM:
            XMEMCPY(pInfo, &mlKemMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifndef NO_AES
        case CKM_AES_KEY_GEN:
            XMEMCPY(pInfo, &aesKeyGenMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#ifdef HAVE_AES_KEYWRAP
        case CKM_AES_KEY_WRAP:
        case CKM_AES_KEY_WRAP_PAD:
            XMEMCPY(pInfo, &aesKeyWrapMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef HAVE_AES_CBC
        case CKM_AES_CBC_PAD:
            XMEMCPY(pInfo, &aesCbcPadMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_AES_CBC:
            XMEMCPY(pInfo, &aesCbcMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_AES_CBC_ENCRYPT_DATA:
            XMEMCPY(pInfo, &aesCbcEncryptDataMechInfo,
                    sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef HAVE_AESCTR
        case CKM_AES_CTR:
            XMEMCPY(pInfo, &aesCtrMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef HAVE_AESGCM
        case CKM_AES_GCM:
            XMEMCPY(pInfo, &aesGcmMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef HAVE_AESCCM
        case CKM_AES_CCM:
            XMEMCPY(pInfo, &aesCcmMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef HAVE_AESECB
        case CKM_AES_ECB:
            XMEMCPY(pInfo, &aesEcbMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef HAVE_AESCTS
        case CKM_AES_CTS:
            XMEMCPY(pInfo, &aesCtsMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef HAVE_AESCMAC
        case CKM_AES_CMAC:
        case CKM_AES_CMAC_GENERAL:
            XMEMCPY(pInfo, &aesCbcSigVerMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#endif
#ifndef NO_HMAC
#ifndef NO_MD5
        case CKM_MD5_HMAC:
            XMEMCPY(pInfo, &hmacMd5MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_MD5:
            XMEMCPY(pInfo, &md5MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifndef NO_SHA
        case CKM_SHA1_HMAC:
            XMEMCPY(pInfo, &hmacSha1MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_SHA1:
            XMEMCPY(pInfo, &sha1MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef WOLFSSL_SHA224
        case CKM_SHA224_HMAC:
            XMEMCPY(pInfo, &hmacSha224MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_SHA224:
            XMEMCPY(pInfo, &sha224MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifndef NO_SHA256
        case CKM_SHA256_HMAC:
            XMEMCPY(pInfo, &hmacSha256MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_SHA256:
            XMEMCPY(pInfo, &sha256MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef WOLFSSL_SHA384
        case CKM_SHA384_HMAC:
            XMEMCPY(pInfo, &hmacSha384MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_SHA384:
            XMEMCPY(pInfo, &sha384MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef WOLFSSL_SHA512
        case CKM_SHA512_HMAC:
            XMEMCPY(pInfo, &hmacSha512MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_SHA512:
            XMEMCPY(pInfo, &sha512MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef WOLFSSL_SHA3
#ifndef WOLFSSL_NOSHA3_224
        case CKM_SHA3_224_HMAC:
            XMEMCPY(pInfo, &hmacSha3224MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifndef WOLFSSL_NOSHA3_256
        case CKM_SHA3_256_HMAC:
            XMEMCPY(pInfo, &hmacSha3256MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifndef WOLFSSL_NOSHA3_384
        case CKM_SHA3_384_HMAC:
            XMEMCPY(pInfo, &hmacSha3384MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifndef WOLFSSL_NOSHA3_512
        case CKM_SHA3_512_HMAC:
            XMEMCPY(pInfo, &hmacSha3512MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifndef WOLFSSL_NOSHA3_224
        case CKM_SHA3_224:
#endif
#ifndef WOLFSSL_NOSHA3_256
        case CKM_SHA3_256:
#endif
#ifndef WOLFSSL_NOSHA3_384
        case CKM_SHA3_384:
#endif
#ifndef WOLFSSL_NOSHA3_512
        case CKM_SHA3_512:
#endif
            XMEMCPY(pInfo, &sha3MechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#endif
#ifdef WOLFSSL_HAVE_PRF
        case CKM_TLS12_KEY_AND_MAC_DERIVE:
            XMEMCPY(pInfo, &tls12KeyAndMacDeriveInfo,
                    sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_TLS12_MASTER_KEY_DERIVE:
            XMEMCPY(pInfo, &tls12MasterKeyDeriveInfo,
                    sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_TLS12_MASTER_KEY_DERIVE_DH:
            XMEMCPY(pInfo, &tls12MasterKeyDeriveDhInfo,
                    sizeof(CK_MECHANISM_INFO));
            break;
#ifdef WOLFPKCS11_NSS
        case CKM_NSS_TLS_EXTENDED_MASTER_KEY_DERIVE:
            XMEMCPY(pInfo, &nssTls12MasterKeyDeriveInfo,
                    sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_NSS_TLS_EXTENDED_MASTER_KEY_DERIVE_DH:
            XMEMCPY(pInfo, &nssTls12MasterKeyDeriveDhInfo,
                    sizeof(CK_MECHANISM_INFO));
            break;
#endif
#endif
#ifdef WOLFPKCS11_NSS
#ifndef NO_HMAC
        case CKM_NSS_PKCS12_PBE_SHA224_HMAC_KEY_GEN:
            XMEMCPY(pInfo, &nssPkcs12PbeSha224HmacKeyGenMechInfo,
                    sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_NSS_PKCS12_PBE_SHA256_HMAC_KEY_GEN:
            XMEMCPY(pInfo, &nssPkcs12PbeSha256HmacKeyGenMechInfo,
                    sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_NSS_PKCS12_PBE_SHA384_HMAC_KEY_GEN:
            XMEMCPY(pInfo, &nssPkcs12PbeSha384HmacKeyGenMechInfo,
                    sizeof(CK_MECHANISM_INFO));
            break;
        case CKM_NSS_PKCS12_PBE_SHA512_HMAC_KEY_GEN:
            XMEMCPY(pInfo, &nssPkcs12PbeSha512HmacKeyGenMechInfo,
                    sizeof(CK_MECHANISM_INFO));
            break;
#endif
        case CKM_SSL3_MASTER_KEY_DERIVE:
            XMEMCPY(pInfo, &ssl3MasterKeyTargetInfo,
                    sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifdef WOLFSSL_HAVE_PRF
        case CKM_TLS_MAC:
            XMEMCPY(pInfo, &tlsMacMechInfo,
                    sizeof(CK_MECHANISM_INFO));
            break;
#endif
        case CKM_GENERIC_SECRET_KEY_GEN:
            XMEMCPY(pInfo, &genSecKeyGenMechInfo,
                    sizeof(CK_MECHANISM_INFO));
            break;
#ifdef WOLFPKCS11_CONCATENATE
        case CKM_CONCATENATE_BASE_AND_KEY:
        case CKM_CONCATENATE_BASE_AND_DATA:
        case CKM_CONCATENATE_DATA_AND_BASE:
            XMEMCPY(pInfo, &concatMechInfo, sizeof(CK_MECHANISM_INFO));
            break;
#endif
#ifndef NO_HMAC
        case CKM_PKCS5_PBKD2:
            XMEMCPY(pInfo, &pkcs5Pbkdf2MechInfo,
                    sizeof(CK_MECHANISM_INFO));
            break;
#endif
        default:
            return CKR_MECHANISM_INVALID;
    }

    return CKR_OK;
}

/**
 * Initialize or re-initialize token in slot.
 *
 * @param  slotId    [in]  Id of slot to use.
 * @param  pPin      [in]  PIN for Security Officer (SO).
 * @param  ulPinLen  [in]  Length of PIN in bytes.
 * @param  pLabel    [in]  Label for token.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SLOT_ID_INVALID when no slot with id can be found.
 *          CKR_ARGUMENTS_BAD when pPin or pLabel is NULL.
 *          CKR_PIN_LEN_RANGE when length of PIN is not valid.
 *          CKR_PIN_INCORRECT when PIN does not match initialized PIN.
 *          CKR_PIN_LOCKED when the SO PIN is locked out.
 *          CKR_SESSION_EXISTS when a session is open on the token.
 *          CKR_FUNCTION_FAILED when resetting token fails or other PIN checks
 *          in progress use up the attempts left.
 *          CKR_OK on success.
 */
CK_RV C_InitToken(CK_SLOT_ID slotID, CK_UTF8CHAR_PTR pPin,
                  CK_ULONG ulPinLen, CK_UTF8CHAR_PTR pLabel)
{
    CK_RV rv;
    int ret;
    WP11_Slot* slot;
    word32 soPinCnt;

    WOLFPKCS11_ENTER("C_InitToken");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  slotID=%lu, ulPinLen=%lu", (unsigned long)slotID, (unsigned long)ulPinLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_InitToken", rv);
        return rv;
    }
    if (WP11_Slot_Get(slotID, &slot) != 0) {
        rv = CKR_SLOT_ID_INVALID;
        WOLFPKCS11_LEAVE("C_InitToken", rv);
        return rv;
    }
    if (pPin == NULL || pLabel == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_InitToken", rv);
        return rv;
    }

    rv = checkPinLen(ulPinLen);
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_InitToken", rv);
        return rv;
    }

    /* PKCS#11: an open session on the token must fail C_InitToken with
     * CKR_SESSION_EXISTS regardless of whether the token is already
     * initialized. Check this unconditionally before any token-reset logic. */
    if (WP11_Slot_HasSession(slot)) {
        rv = CKR_SESSION_EXISTS;
        WOLFPKCS11_LEAVE("C_InitToken", rv);
        return rv;
    }
    /* Check the SO PIN against the PIN data another process stored. */
    rv = WP11_Slot_StaleRv(slot, WP11_Slot_Refresh(slot));
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_InitToken", rv);
        return rv;
    }
    soPinCnt = WP11_Slot_SOPinCount(slot);

    if (WP11_Slot_IsTokenInitialized(slot)) {
        if (WP11_Slot_SOPin_IsSet(slot)) {
            /* Verify the SO PIN with the failed-login lockout applied, so this
             * path cannot be used to brute-force the SO PIN (Fenrir F-4632).
             * Use the lockout check rather than WP11_Slot_SOLogin: C_InitToken
             * must not log in or set loginState, and it rejects open sessions
             * earlier so the SOLogin read-only-session check is not wanted. */
            ret = WP11_Slot_CheckSOPinLockout(slot, (char*)pPin, (int)ulPinLen);
            if (ret != 0) {
                if (ret == PIN_LOCKED_E)
                    rv = CKR_PIN_LOCKED;
                else if (ret == PIN_BUSY_E || ret == BAD_STATE_E)
                    rv = CKR_FUNCTION_FAILED;
                else
                    rv = CKR_PIN_INCORRECT;
                WOLFPKCS11_LEAVE("C_InitToken", rv);
                return rv;
            }
        }
    }

    ret = WP11_Slot_TokenReset(slot, (char*)pPin, (int)ulPinLen, (char*)pLabel,
                               &soPinCnt);
    if (ret != 0) {
        rv = CKR_FUNCTION_FAILED;
        WOLFPKCS11_LEAVE("C_InitToken", rv);
        return rv;
    }

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_InitToken", rv);
    return rv;
}

/**
 * Initialize User PIN.
 *
 * @param  hSession  [in]  Session handle.
 * @param  pPin      [in]  PIN to set for User.
 * @param  ulPinLen  [in]  Length of PIN in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pPin is NULL.
 *          CKR_USER_NOT_LOGGED_IN when not logged in as Security Officer.
 *          CKR_PIN_LEN_RANGE when length of PIN is not valid.
 *          CKR_FUNCTION_FAILED when setting User PIN fails.
 *          CKR_OK on success.
 */
CK_RV C_InitPIN(CK_SESSION_HANDLE hSession, CK_UTF8CHAR_PTR pPin,
                CK_ULONG ulPinLen)
{
    CK_RV rv;
    int ret;
    WP11_Slot* slot;
    word32 soPinCnt;
    WP11_Session* session;

    WOLFPKCS11_ENTER("C_InitPIN");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulPinLen=%lu", (unsigned long)hSession, (unsigned long)ulPinLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_InitPIN", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_InitPIN", rv);
        return rv;
    }
    if (pPin == NULL && ulPinLen > 0) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_InitPIN", rv);
        return rv;
    }
    if (WP11_Session_GetState(session) != WP11_APP_STATE_RW_SO) {
        rv = CKR_USER_NOT_LOGGED_IN;
        WOLFPKCS11_LEAVE("C_InitPIN", rv);
        return rv;
    }

    rv = checkPinLen(ulPinLen);
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_InitPIN", rv);
        return rv;
    }

    slot = WP11_Session_GetSlot(session);
    rv = WP11_Slot_StaleRv(slot, WP11_Slot_Refresh(slot));
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_InitPIN", rv);
        return rv;
    }
    /* Loading the token again ends the SO login when the SO PIN changed. */
    soPinCnt = WP11_Slot_SOPinCount(slot);
    if (WP11_Session_GetState(session) != WP11_APP_STATE_RW_SO) {
        rv = CKR_USER_NOT_LOGGED_IN;
        WOLFPKCS11_LEAVE("C_InitPIN", rv);
        return rv;
    }
    ret = WP11_Slot_SetUserPinSince(slot, (char*)pPin, (int)ulPinLen,
                                    soPinCnt);
    if (ret != 0) {
        rv = WP11_Slot_StaleRv(slot, ret);
        WOLFPKCS11_LEAVE("C_InitPIN", rv);
        return rv;
    }

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_InitPIN", rv);
    return rv;
}

/**
 * Change the PIN of the currently logged in user.
 *
 * @param  hSession     [in]  Session handle.
 * @param  pOldPin      [in]  Old PIN of user.
 * @param  ulOldPinLen  [in]  Length of old PIN in bytes.
 * @param  pNewPin      [in]  New PIN to set for user.
 * @param  ulNewPinLen  [in]  Length of new PIN in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pOldPin or pNewPin is NULL.
 *          CKR_PIN_INCORRECT when length of old PIN is not valid, old PIN
 *          does not verify or no previous PIN is set.
 *          CKR_PIN_LOCKED when the PIN is locked out.
 *          CKR_PIN_LEN_RANGE when length of new PIN is not valid.
 *          CKR_SESSION_READ_ONLY when session not read/write.
 *          CKR_FUNCTION_FAILED when setting user PIN fails or other PIN checks
 *          in progress use up the attempts left.
 *          CKR_OK on success.
 */
CK_RV C_SetPIN(CK_SESSION_HANDLE hSession, CK_UTF8CHAR_PTR pOldPin,
               CK_ULONG ulOldLen, CK_UTF8CHAR_PTR pNewPin,
               CK_ULONG ulNewLen)
{
    int ret;
    int state;
    WP11_Slot* slot;
    word32 soPinCnt;
    WP11_Session* session;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_SetPIN");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulOldLen=%lu, ulNewLen=%lu",
                       (unsigned long)hSession, (unsigned long)ulOldLen, (unsigned long)ulNewLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_SetPIN", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_SetPIN", rv);
        return rv;
    }
    if (pOldPin == NULL || pNewPin == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_SetPIN", rv);
        return rv;
    }
    if (checkPinLen(ulOldLen) != CKR_OK) {
        rv = CKR_PIN_INCORRECT;
        WOLFPKCS11_LEAVE("C_SetPIN", rv);
        return rv;
    }
    rv = checkPinLen(ulNewLen);
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_SetPIN", rv);
        return rv;
    }

    slot = WP11_Session_GetSlot(session);
    state = WP11_Session_GetState(session);
    if (state != WP11_APP_STATE_RW_SO && state != WP11_APP_STATE_RW_USER &&
                                            state != WP11_APP_STATE_RW_PUBLIC) {
        rv = CKR_SESSION_READ_ONLY;
        WOLFPKCS11_LEAVE("C_SetPIN", rv);
        return rv;
    }

    /* Check the old PIN against the PIN data another process stored. */
    rv = WP11_Slot_StaleRv(slot, WP11_Slot_Refresh(slot));
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_SetPIN", rv);
        return rv;
    }
    soPinCnt = WP11_Slot_SOPinCount(slot);
    /* Loading the token again ends the SO login when the SO PIN changed. */
    if (state == WP11_APP_STATE_RW_SO &&
            WP11_Session_GetState(session) != WP11_APP_STATE_RW_SO) {
        rv = CKR_USER_NOT_LOGGED_IN;
        WOLFPKCS11_LEAVE("C_SetPIN", rv);
        return rv;
    }
    state = WP11_Session_GetState(session);

    if (state == WP11_APP_STATE_RW_SO) {
        ret = WP11_Slot_CheckSOPinLockout(slot, (char*)pOldPin, (int)ulOldLen);
        if (ret == PIN_LOCKED_E) {
            rv = CKR_PIN_LOCKED;
            WOLFPKCS11_LEAVE("C_SetPIN", rv);
            return rv;
        }
        if (ret == PIN_BUSY_E || ret == BAD_STATE_E) {
            rv = CKR_FUNCTION_FAILED;
            WOLFPKCS11_LEAVE("C_SetPIN", rv);
            return rv;
        }
        if (ret != 0) {
            rv = CKR_PIN_INCORRECT;
            WOLFPKCS11_LEAVE("C_SetPIN", rv);
            return rv;
        }

        /* Not when the SO PIN changed since the old PIN check. */
        ret = WP11_Slot_SetSOPinSince(slot, (char*)pNewPin, (int)ulNewLen,
                                      soPinCnt);
        if (ret != 0) {
            rv = WP11_Slot_StaleRv(slot, ret);
            WOLFPKCS11_LEAVE("C_SetPIN", rv);
            return rv;
        }
    }
    else {
        ret = WP11_Slot_ChangeUserPin(slot, (char*)pOldPin, (int)ulOldLen,
                                      (char*)pNewPin, (int)ulNewLen);
        if (ret == PIN_LOCKED_E) {
            rv = CKR_PIN_LOCKED;
            WOLFPKCS11_LEAVE("C_SetPIN", rv);
            return rv;
        }
        if (ret == PIN_NOT_SET_E || ret == PIN_INVALID_E) {
            rv = CKR_PIN_INCORRECT;
            WOLFPKCS11_LEAVE("C_SetPIN", rv);
            return rv;
        }
        if (ret != 0) {
            rv = WP11_Slot_StaleRv(slot, ret);
            WOLFPKCS11_LEAVE("C_SetPIN", rv);
            return rv;
        }
    }

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_SetPIN", rv);
    return rv;
}

/**
 * Open session on the token.
 *
 * @param  slotID        [in]  Id of slot to use.
 * @param  flags         [in]  Flags to indicate type of session to open.
 *                             CKF_SERIAL_SESSION must be set.
 * @param  pApplication  [in]  Application data to pass to notify callback.
 *                             Ignored.
 * @param  Notify        [in]  Notification callback.
 *                             Ignored.
 * @param  phsession     [in]  Session handle of opened session.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SLOT_ID_INVALID when no slot with id can be found.
 *          CKR_SESSION_PARALLEL_NOT_SUPPORTED when CKF_SERIAL_SESSION is not
 *          set in the flags.
 *          CKR_ARGUMENTS_BAD when phSession is NULL.
 *          CKR_SESSION_READ_WRITE_SO_EXISTS when there is an existing open
 *          Security Officer session.
 *          CKR_SESSION_COUNT when no more sessions can be opened on token.
 *          CKR_HOST_MEMORY when allocating the session fails.
 *          CKR_FUNCTION_FAILED when opening the session fails otherwise.
 *          CKR_OK on success.
 */
CK_RV C_OpenSession(CK_SLOT_ID slotID, CK_FLAGS flags,
                    CK_VOID_PTR pApplication, CK_NOTIFY Notify,
                    CK_SESSION_HANDLE_PTR phSession)
{
    CK_RV rv;
    WP11_Slot* slot;
    int ret;

    WOLFPKCS11_ENTER("C_OpenSession");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  slotID=%lu, flags=%lu", (unsigned long)slotID, (unsigned long)flags);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_OpenSession", rv);
        return rv;
    }
    if (WP11_Slot_Get(slotID, &slot) != 0) {
        rv = CKR_SLOT_ID_INVALID;
        WOLFPKCS11_LEAVE("C_OpenSession", rv);
        return rv;
    }
    if ((flags & CKF_SERIAL_SESSION) == 0) {
        rv = CKR_SESSION_PARALLEL_NOT_SUPPORTED;
        WOLFPKCS11_LEAVE("C_OpenSession", rv);
        return rv;
    }
    if (phSession == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_OpenSession", rv);
        return rv;
    }

    ret = WP11_Slot_OpenSession(slot, flags, pApplication, Notify, phSession);
    if (ret == SESSION_EXISTS_E) {
        rv = CKR_SESSION_READ_WRITE_SO_EXISTS;
        WOLFPKCS11_LEAVE("C_OpenSession", rv);
        return rv;
    }
    if (ret == SESSION_COUNT_E) {
        rv = CKR_SESSION_COUNT;
        WOLFPKCS11_LEAVE("C_OpenSession", rv);
        return rv;
    }
    if (ret == MEMORY_E) {
        rv = CKR_HOST_MEMORY;
        WOLFPKCS11_LEAVE("C_OpenSession", rv);
        return rv;
    }
    if (ret != 0) {
        rv = CKR_FUNCTION_FAILED;
        WOLFPKCS11_LEAVE("C_OpenSession", rv);
        return rv;
    }

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_OpenSession", rv);
    return rv;
}

/**
 * Close the session.
 *
 * @param  hSession  [in]  Session handle.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_OK on success.
 */
CK_RV C_CloseSession(CK_SESSION_HANDLE hSession)
{
    CK_RV rv;
    WP11_Slot* slot;
    WP11_Session* session;

    WOLFPKCS11_ENTER("C_CloseSession");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu", (unsigned long)hSession);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_CloseSession", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_CloseSession", rv);
        return rv;
    }

    slot = WP11_Session_GetSlot(session);
    WP11_Slot_CloseSession(slot, session);

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_CloseSession", rv);
    return rv;
}

/**
 * Close all open sessions on token in slot.
 *
 * @param  slotID        [in]  Id of slot to use.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SLOT_ID_INVALID when no slot with id can be found.
 *          CKR_OK on success.
 */
CK_RV C_CloseAllSessions(CK_SLOT_ID slotID)
{
    CK_RV rv;
    WP11_Slot* slot;

    WOLFPKCS11_ENTER("C_CloseAllSessions");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  slotID=%lu", (unsigned long)slotID);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_CloseAllSessions", rv);
        return rv;
    }
    if (WP11_Slot_Get(slotID, &slot) != 0) {
        rv = CKR_SLOT_ID_INVALID;
        WOLFPKCS11_LEAVE("C_CloseAllSessions", rv);
        return rv;
    }
    WP11_Slot_CloseSessions(slot);

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_CloseAllSessions", rv);
    return rv;
}

/**
 * Get the session info.
 *
 * @param  hSession  [in]  Session handle.
 * @param  pInfo     [in]  Session information copies into it.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pInfo is NULL.
 *          CKR_OK on success.
 */
CK_RV C_GetSessionInfo(CK_SESSION_HANDLE hSession,
                       CK_SESSION_INFO_PTR pInfo)
{
    CK_RV rv;
    WP11_Session* session;

    WOLFPKCS11_ENTER("C_GetSessionInfo");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu", (unsigned long)hSession);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_GetSessionInfo", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_GetSessionInfo", rv);
        return rv;
    }
    if (pInfo == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_GetSessionInfo", rv);
        return rv;
    }

    pInfo->slotID = WP11_Session_GetSlotId(session);
    pInfo->state = WP11_Session_GetState(session);
    pInfo->flags = CKF_SERIAL_SESSION;
    if (WP11_Session_IsRW(session))
        pInfo->flags |= CKF_RW_SESSION;
    pInfo->ulDeviceError = 0;

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_GetSessionInfo", rv);
    return rv;
}

/**
 * Get the state of the current operation.
 * Only intended for Digest state.
 *
 * @param  hSession            [in]      Session handle.
 * @param  pOperationState     [in]      Buffer to hold operation state.
 *                                       NULL indicates the length is required.
 * @param  pOperationStateLen  [in,out]  On in, length of buffer in bytes.
 *                                       On out, length of serialized state in
 *                                       bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pulOperationStateLen is NULL.
 *          CKR_STATE_UNSAVEABLE indicating the state is not saveable.
 */
CK_RV C_GetOperationState(CK_SESSION_HANDLE hSession,
                          CK_BYTE_PTR pOperationState,
                          CK_ULONG_PTR pulOperationStateLen)
{
    WP11_Session* session;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_GetOperationState");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu", (unsigned long)hSession);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_GetOperationState", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_GetOperationState", rv);
        return rv;
    }
    if (pulOperationStateLen == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_GetOperationState", rv);
        return rv;
    }

    rv = WP11_GetOperationState(session, pOperationState, pulOperationStateLen);
    WOLFPKCS11_LEAVE("C_GetOperationState", rv);
    return rv;
}

/**
 * Replace the session's operation with the digest operation held in
 * serialized state.
 *
 * @param  hSession             [in]  Session handle.
 * @param  pOperationState      [in]  Serialized state.
 * @param  ulOperationStateLen  [in]  Length of serialized state in bytes.
 * @param  hEncryptionKey       [in]  Must be CK_INVALID_HANDLE.
 * @param  hAuthenticationKey   [in]  Must be CK_INVALID_HANDLE.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pOperationState is NULL.
 *          CKR_KEY_NOT_NEEDED when a key handle is given.
 *          CKR_SAVED_STATE_INVALID indicating the state is not valid.
 *          CKR_OK on success.
 */
CK_RV C_SetOperationState(CK_SESSION_HANDLE hSession,
                          CK_BYTE_PTR pOperationState,
                          CK_ULONG ulOperationStateLen,
                          CK_OBJECT_HANDLE hEncryptionKey,
                          CK_OBJECT_HANDLE hAuthenticationKey)
{
    WP11_Session* session;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_SetOperationState");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, ulOperationStateLen=%lu",
                       (unsigned long)hSession, (unsigned long)ulOperationStateLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_SetOperationState", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_SetOperationState", rv);
        return rv;
    }
    if (pOperationState == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_SetOperationState", rv);
        return rv;
    }

    /* Only keyless digest states can be saved, so no key is ever needed. */
    if (hEncryptionKey != CK_INVALID_HANDLE ||
            hAuthenticationKey != CK_INVALID_HANDLE) {
        rv = CKR_KEY_NOT_NEEDED;
        WOLFPKCS11_LEAVE("C_SetOperationState", rv);
        return rv;
    }

    rv = WP11_SetOperationState(session, pOperationState, ulOperationStateLen);
    WOLFPKCS11_LEAVE("C_SetOperationState", rv);
    return rv;
}

/**
 * Log the specified user type into the session.
 *
 * @param  hSession  [in]  Session handle.
 * @param  userType  [in]  Type of user to login.
 * @param  pPin      [in]  PIN to use to login.
 * @param  ulPinLen  [in]  Length of PIN in bytes.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_ARGUMENTS_BAD when pPin is NULL.
 *          CKR_USER_ALREADY_LOGGED_IN when already logged into session.
 *          CKR_SESSION_READ_ONLY_EXISTS when logging into read/write session
 *          and a read-only session is open.
 *          CKR_USER_PIN_NOT_INITIALIZED when PIN is not initialized for user
 *          type.
 *          CKR_USER_ANOTHER_ALREADY_LOGGED_IN when a different user type is
 *          already logged in.
 *          CKR_PIN_LEN_RANGE when the PIN length is out of range.
 *          CKR_PIN_INCORRECT when the PIN does not verify.
 *          CKR_PIN_LOCKED when the PIN is locked out, which a
 *          CKU_CONTEXT_SPECIFIC login also answers by logging the user out.
 *          CKR_FUNCTION_FAILED when other PIN checks in progress use up the
 *          attempts left.
 *          CKR_OPERATION_NOT_INITIALIZED when the user type is
 *          CKU_CONTEXT_SPECIFIC and the session has no active operation with a
 *          CKA_ALWAYS_AUTHENTICATE key.
 *          CKR_USER_TYPE_INVALID when other user type is specified.
 *          CKR_OK on success.
 */
CK_RV C_Login(CK_SESSION_HANDLE hSession, CK_USER_TYPE userType,
              CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen)
{
    int ret = 0;
    CK_RV rv = CKR_OK;
    WP11_Slot* slot;
    WP11_Session* session;

    WOLFPKCS11_ENTER("C_Login");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu, userType=%lu, ulPinLen=%lu",
                       (unsigned long)hSession, (unsigned long)userType, (unsigned long)ulPinLen);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_Login", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_Login", rv);
        return rv;
    }
    if (pPin == NULL) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_Login", rv);
        return rv;
    }

    rv = checkPinLen(ulPinLen);
    if (rv != CKR_OK) {
        WOLFPKCS11_LEAVE("C_Login", rv);
        return rv;
    }

    if (userType != CKU_SO && userType != CKU_USER &&
            userType != CKU_CONTEXT_SPECIFIC) {
        rv = CKR_USER_TYPE_INVALID;
        WOLFPKCS11_LEAVE("C_Login", rv);
        return rv;
    }

    slot = WP11_Session_GetSlot(session);
    /* Check the PIN against the PIN data another process stored. A token
     * that holds unstored changes cannot be loaded again and is used as is. */
    ret = WP11_Slot_Refresh(slot);
    if (ret != 0 && !(ret == BAD_STATE_E && WP11_Slot_IsWriteProtected(slot))) {
        rv = WP11_Slot_StaleRv(slot, ret);
        WOLFPKCS11_LEAVE("C_Login", rv);
        return rv;
    }
    if (userType == CKU_SO) {
        ret = WP11_Slot_SOLogin(slot, (char*)pPin, (int)ulPinLen);
    }
    else if (userType == CKU_CONTEXT_SPECIFIC) {
        ret = WP11_Session_ContextLogin(slot, session, (char*)pPin,
                                        (int)ulPinLen);
    }
    else {
        ret = WP11_Slot_UserLogin(slot, (char*)pPin, (int)ulPinLen);
    }

    switch (ret) {
        case NO_AUTH_OP_E:
            rv = CKR_OPERATION_NOT_INITIALIZED;
            break;
        case LOGGED_IN_E:
            rv = CKR_USER_ALREADY_LOGGED_IN;
            break;
        case LOGGED_IN_ANOTHER_E:
            rv = CKR_USER_ANOTHER_ALREADY_LOGGED_IN;
            break;
        case PIN_NOT_SET_E:
            rv = CKR_USER_PIN_NOT_INITIALIZED;
            break;
        /* No better error matches for pin too short for PBKDF2 HMAC */
        case BAD_LENGTH_E:
        case HMAC_MIN_KEYLEN_E:
        case PIN_INVALID_E:
            rv = CKR_PIN_INCORRECT;
            break;
        case PIN_LOCKED_E:
            rv = CKR_PIN_LOCKED;
            break;
        case PIN_BUSY_E:
        case BAD_STATE_E:
            rv = CKR_FUNCTION_FAILED;
            break;
        case READ_ONLY_E:
            /* Only possible for SO login */
            rv = CKR_SESSION_READ_ONLY_EXISTS;
            break;
        case MEMORY_E:
            rv = CKR_HOST_MEMORY;
            break;
        case 0:
            rv = CKR_OK;
            break;
#ifdef WOLFPKCS11_TPM
        case TPM_RC_MEMORY:
        case TPM_RC_SESSION_MEMORY:
        case TPM_RC_OBJECT_MEMORY:
            rv = CKR_DEVICE_MEMORY;
            break;
#endif
        default:
            rv = CKR_DEVICE_ERROR;
            break;
    }

    WOLFPKCS11_MSG("Login function ret: %d", ret);

    WOLFPKCS11_LEAVE("C_Login", rv);
    return rv;
}

/**
 * Log out the user from the session.
 *
 * @param  hSession  [in]  Session handle.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_OK on success.
 */
CK_RV C_Logout(CK_SESSION_HANDLE hSession)
{
    CK_RV rv;
    WP11_Slot* slot;
    WP11_Session* session;

    WOLFPKCS11_ENTER("C_Logout");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu", (unsigned long)hSession);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_Logout", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_Logout", rv);
        return rv;
    }

    slot = WP11_Session_GetSlot(session);

    if (!WP11_Slot_IsLoggedIn(slot)) {
        rv = CKR_USER_NOT_LOGGED_IN;
        WOLFPKCS11_LEAVE("C_Logout", rv);
        return rv;
    }

    WP11_Slot_Logout(slot);

    rv = CKR_OK;
    WOLFPKCS11_LEAVE("C_Logout", rv);
    return rv;
}

/**
 * Get the status of the current cryptographic function.
 *
 * @param  hSession  [in]  Session handle.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_FUNCTION_NOT_PARALLEL indicating function not supported.
 */
CK_RV C_GetFunctionStatus(CK_SESSION_HANDLE hSession)
{
    WP11_Session* session;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_GetFunctionStatus");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu", (unsigned long)hSession);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_GetFunctionStatus", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_GetFunctionStatus", rv);
        return rv;
    }
    rv = CKR_FUNCTION_NOT_PARALLEL;
    WOLFPKCS11_LEAVE("C_GetFunctionStatus", rv);
    return rv;
}

/**
 * Cancel the current cryptographic function.
 *
 * @param  hSession  [in]  Session handle.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_SESSION_HANDLE_INVALID when session handle is not valid.
 *          CKR_FUNCTION_NOT_PARALLEL indicating function not supported.
 */
CK_RV C_CancelFunction(CK_SESSION_HANDLE hSession)
{
    WP11_Session* session;
    CK_RV rv;

    WOLFPKCS11_ENTER("C_CancelFunction");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  hSession=%lu", (unsigned long)hSession);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_CancelFunction", rv);
        return rv;
    }
    if (WP11_Session_Get(hSession, &session) != 0) {
        rv = CKR_SESSION_HANDLE_INVALID;
        WOLFPKCS11_LEAVE("C_CancelFunction", rv);
        return rv;
    }
    rv = CKR_FUNCTION_NOT_PARALLEL;
    WOLFPKCS11_LEAVE("C_CancelFunction", rv);
    return rv;
}

/**
 * Wait for an event on any slot.
 *
 * @param  flags      [in]   Indicate whether to block.
 * @param  pSlot      [out]  Handle of slot that event occurred on.
 * @param  pReserved  [in]   Reserved for future use.
 * @return  CKR_CRYPTOKI_NOT_INITIALIZED when library not initialized.
 *          CKR_ARGUMENTS_BAD when pSlot is NULL, pReserved is not NULL or
 *          flags has bits other than CKF_DONT_BLOCK.
 *          CKR_NO_EVENT when CKF_DONT_BLOCK is set.
 *          CKR_FUNCTION_NOT_SUPPORTED when blocking is requested.
 */
CK_RV C_WaitForSlotEvent(CK_FLAGS flags, CK_SLOT_ID_PTR pSlot,
                         CK_VOID_PTR pReserved)
{
    CK_RV rv;

    WOLFPKCS11_ENTER("C_WaitForSlotEvent");
    #ifdef DEBUG_WOLFPKCS11
    if (wolfpkcs11_debugging) {
        WOLFPKCS11_MSG("  flags=%lu", (unsigned long)flags);
    }
    #endif

    if (!WP11_Library_IsInitialized()) {
        rv = CKR_CRYPTOKI_NOT_INITIALIZED;
        WOLFPKCS11_LEAVE("C_WaitForSlotEvent", rv);
        return rv;
    }
    /* PKCS#11: pSlot is an output parameter, pReserved must be NULL, and
     * only the CKF_DONT_BLOCK bit is defined for flags. Reject malformed
     * callers before returning the supported non-blocking result. */
    if (pSlot == NULL || pReserved != NULL ||
                                            (flags & ~CKF_DONT_BLOCK) != 0) {
        rv = CKR_ARGUMENTS_BAD;
        WOLFPKCS11_LEAVE("C_WaitForSlotEvent", rv);
        return rv;
    }

    /* wolfPKCS11 has no removable slots, so no slot event ever occurs. For a
     * non-blocking query the spec answer is CKR_NO_EVENT; blocking calls
     * would deadlock forever, so report unsupported. */
    if ((flags & CKF_DONT_BLOCK) != 0)
        rv = CKR_NO_EVENT;
    else
        rv = CKR_FUNCTION_NOT_SUPPORTED;
    WOLFPKCS11_LEAVE("C_WaitForSlotEvent", rv);
    return rv;
}

#if defined (WOLFPKCS11_PKCS11_V3_0)

CK_RV C_LoginUser(CK_SESSION_HANDLE hSession, CK_USER_TYPE userType,
                  CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen,
                  CK_UTF8CHAR_PTR pUsername, CK_ULONG ulUsernameLen)
{
    CK_RV rv;

    WOLFPKCS11_ENTER("C_LoginUser");

    /* Ignore username for the moment and just login with the PIN. */
    (void)pUsername;
    (void)ulUsernameLen;
    rv = C_Login(hSession, userType, pPin, ulPinLen);

    WOLFPKCS11_LEAVE("C_LoginUser", rv);
    return rv;
}

CK_RV C_SessionCancel(CK_SESSION_HANDLE hSession, CK_FLAGS flags)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)flags;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

#endif /* defined WOLFPKCS11_PKCS11_V3_0 */

#if defined (WOLFPKCS11_PKCS11_V3_2)

CK_RV C_GetSessionValidationFlags(CK_SESSION_HANDLE hSession, CK_ULONG type,
                                  CK_FLAGS * pFlags)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)type;
    (void)pFlags;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_AsyncComplete(CK_SESSION_HANDLE hSession, CK_UTF8CHAR_PTR pFunctionName,
                      CK_ASYNC_DATA_PTR pResult)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pFunctionName;
    (void)pResult;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_AsyncGetID(CK_SESSION_HANDLE hSession, CK_UTF8CHAR_PTR pFunctionName,
                   CK_ULONG_PTR pulID)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pFunctionName;
    (void)pulID;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

CK_RV C_AsyncJoin(CK_SESSION_HANDLE hSession, CK_UTF8CHAR_PTR pFunctionName,
                  CK_ULONG ulID, CK_BYTE_PTR pData, CK_ULONG ulData)
{
    if (!WP11_Library_IsInitialized())
        return CKR_CRYPTOKI_NOT_INITIALIZED;

    (void)hSession;
    (void)pFunctionName;
    (void)ulID;
    (void)pData;
    (void)ulData;

    return CKR_FUNCTION_NOT_SUPPORTED;
}

#endif /* defined WOLFPKCS11_PKCS11_V3_2 */
