/* internal.c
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

#include "wp11_types.h"
#include "hbs.h"

#if defined(WOLFPKCS11_PIN_KDF_SOFTWARE) && defined(WOLFPKCS11_PBKDF2)
    #if defined(WOLF_CRYPTO_CB_FIND)
        #error WOLFPKCS11_PIN_KDF_SOFTWARE conflicts with WOLF_CRYPTO_CB_FIND
    #elif defined(WOLF_CRYPTO_CB) && LIBWOLFSSL_VERSION_HEX < 0x05007004
        /* Older SHA-256 init replaces INVALID_DEVID with the default device */
        #error WOLFPKCS11_PIN_KDF_SOFTWARE requires wolfSSL 5.7.4 or later
    #endif
#endif
#if defined(WOLFPKCS11_DEFAULT_DEVID) && (defined(WOLFPKCS11_TPM) || \
    defined(WOLFSSL_MAXQ10XX_CRYPTO) || defined(WOLFSSL_STM32U5_DHUK))
    #error WOLFPKCS11_DEFAULT_DEVID conflicts with a TPM, MAXQ or STM32U5 slot
#endif

#ifdef WOLFPKCS11_TPM
    /* Hoisted: the store section's forward declaration is compiled out under
     * WOLFPKCS11_NO_STORE, but the wrap path below still calls it. */
    #if !defined(NO_RSA) || defined(HAVE_ECC)
    static int WP11_Object_WrapTpmKey(WP11_Object* object);
    #endif
#endif

#ifdef DEBUG_WOLFPKCS11
int wolfpkcs11_debugging = 0;

WP11_API void wolfPKCS11_Debugging_On(void)
{
    wolfpkcs11_debugging = 1;
    WOLFPKCS11_MSG("debug logging enabled");
}

WP11_API void wolfPKCS11_Debugging_Off(void)
{
    WOLFPKCS11_MSG("debug logging disabled");
    wolfpkcs11_debugging = 0;
}
#endif


#if defined(HAVE_FIPS) && FIPS_VERSION_LT(6,0)
#define USE_LOCAL_CURVE_OID_LOOKUP
typedef struct WP11_Ecc_Curve
{
    ecc_curve_id curve_id;
    byte curve_oid[9];
    CK_LONG curve_size;
} WP11_Ecc_Curve;

const WP11_Ecc_Curve DefinedCurves[] = {
    { ECC_SECP192R1,  {0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x01}, 8 },
    { ECC_PRIME192V2, {0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x02}, 8 },
    { ECC_PRIME192V3, {0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x03}, 8 },
    { ECC_PRIME239V1, {0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x04}, 8 },
    { ECC_PRIME239V2, {0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x05}, 8 },
    { ECC_PRIME239V3, {0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x06}, 8 },
    { ECC_SECP256R1,  {0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07}, 8 },

    { ECC_SECP112R1,  {0x2B,0x81,0x04,0x00,0x06}, 5 },
    { ECC_SECP112R2,  {0x2B,0x81,0x04,0x00,0x07}, 5 },
    { ECC_SECP128R1,  {0x2B,0x81,0x04,0x00,0x1C}, 5 },
    { ECC_SECP128R2,  {0x2B,0x81,0x04,0x00,0x1D}, 5 },
    { ECC_SECP160R1,  {0x2B,0x81,0x04,0x00,0x08}, 5 },
    { ECC_SECP160R2,  {0x2B,0x81,0x04,0x00,0x1E}, 5 },
    { ECC_SECP224R1,  {0x2B,0x81,0x04,0x00,0x21}, 5 },
    { ECC_SECP384R1,  {0x2B,0x81,0x04,0x00,0x22}, 5 },
    { ECC_SECP521R1,  {0x2B,0x81,0x04,0x00,0x23}, 5 },

    { ECC_SECP160K1,  {0x2B,0x81,0x04,0x00,0x09}, 5 },
    { ECC_SECP192K1,  {0x2B,0x81,0x04,0x00,0x1F}, 5 },
    { ECC_SECP224K1,  {0x2B,0x81,0x04,0x00,0x20}, 5 },
    { ECC_SECP256K1,  {0x2B,0x81,0x04,0x00,0x0A}, 5 },

    { ECC_BRAINPOOLP160R1, {0x2B,0x24,0x03,0x03,0x02,0x08,0x01,0x01,0x01}, 9 },
    { ECC_BRAINPOOLP192R1, {0x2B,0x24,0x03,0x03,0x02,0x08,0x01,0x01,0x03}, 9 },
    { ECC_BRAINPOOLP224R1, {0x2B,0x24,0x03,0x03,0x02,0x08,0x01,0x01,0x05}, 9 },
    { ECC_BRAINPOOLP256R1, {0x2B,0x24,0x03,0x03,0x02,0x08,0x01,0x01,0x07}, 9 },
    { ECC_BRAINPOOLP320R1, {0x2B,0x24,0x03,0x03,0x02,0x08,0x01,0x01,0x09}, 9 },
    { ECC_BRAINPOOLP384R1, {0x2B,0x24,0x03,0x03,0x02,0x08,0x01,0x01,0x0B}, 9 },
    { ECC_BRAINPOOLP512R1, {0x2B,0x24,0x03,0x03,0x02,0x08,0x01,0x01,0x0D}, 9 },

    { ECC_CURVE_MAX, { 0x0 }, 0 }
};
#endif

/* Number of slots. */
#define slotCnt 1
/* List of slot objects. */
static WP11_Slot slotList[1];
/* Global random used in random API, cryptographic operations and generating
 * seed when creating new hash of PIN.
 */
static WC_RNG globalRandom;
/* Count of times library has had init called. */
static int libraryInitCount = 0;
/* Lock for globals including global random. */
static WP11_Lock globalLock;

#if !defined(WP11_NO_LOCKING) && defined(WOLFSSL_MUTEX_INITIALIZER) && \
    defined(WOLFSSL_MUTEX_INITIALIZER_CLAUSE)
/* Permanently-live mutex that serializes WP11_Library_Init,
 * WP11_Library_Final, and WP11_Library_IsInitialized. Needed because
 * globalLock above is created inside Init and destroyed inside Final, so
 * concurrent C_Initialize / C_Finalize / any-C_-call would otherwise race
 * on globalLock's lifetime (Fenrir F-4798, F-4799). Static init avoids the
 * chicken-and-egg of needing a lock to protect lock creation.
 *
 * WOLFSSL_MUTEX_INITIALIZER_CLAUSE expands to "= WOLFSSL_MUTEX_INITIALIZER(...)"
 * on builds that support a static mutex initializer. Older wolfSSL (e.g.
 * v5.6.6) exposes only the object-like WOLFSSL_MUTEX_INITIALIZER with no
 * lockname argument and lacks the _CLAUSE wrapper; gating on _CLAUSE keeps
 * those builds on the non-static fallback path below rather than failing to
 * compile. */
static wolfSSL_Mutex libraryInitLock
    WOLFSSL_MUTEX_INITIALIZER_CLAUSE(libraryInitLock);
#define WP11_HAVE_LIBRARY_INIT_LOCK
#endif

#if !defined(WP11_NO_LOCKING) && defined(WOLFSSL_MUTEX_INITIALIZER) && \
    defined(WOLFSSL_MUTEX_INITIALIZER_CLAUSE) && defined(WP11_NSS_STORE_DIR)
/* Permanently-live leaf mutex serializing the module-global storeDir, which
 * is set at C_Initialize (before globalLock exists), read in
 * wolfPKCS11_Store_Name, and freed in WP11_Library_Final after globalLock is
 * released. Without it the free races the set/read (Fenrir F-5868, F-5150).
 * Static init mirrors libraryInitLock. It is always acquired as a leaf (no
 * other lock is taken while it is held), so it cannot invert any ordering. */
static wolfSSL_Mutex storeDirLock
    WOLFSSL_MUTEX_INITIALIZER_CLAUSE(storeDirLock);
#define WP11_HAVE_STORE_DIR_LOCK
#endif


#ifdef WP11_LOCK_COND
/* Mutex and condition variable operations. The INIT, LOCK and WAIT operations
 * evaluate to non-zero on success. */
#ifdef WOLFSSL_PTHREADS
/**
 * Wait on the lock's condition variable with thread cancellation disabled.
 *
 * pthread_cond_wait() is a cancellation point, but acquiring the lock was not
 * one when it was built from mutexes alone. A thread cancelled while waiting
 * would exit holding the mutex, hanging every later user of the lock
 * (including the current holder's unlock), so keep acquisition
 * non-cancellable.
 *
 * @param  cond   [in]  Condition variable to wait on.
 * @param  mutex  [in]  Mutex held by the caller.
 * @return  1 on success.
 *          0 on failure.
 */
static int wp11_Lock_CondWait(pthread_cond_t* cond, pthread_mutex_t* mutex)
{
    int ret;
#ifdef PTHREAD_CANCEL_DISABLE
    int state;
    int prevState;

    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &prevState);
#endif
    ret = pthread_cond_wait(cond, mutex);
#ifdef PTHREAD_CANCEL_DISABLE
    pthread_setcancelstate(prevState, &state);
#endif

    return ret == 0;
}

#define WP11_LOCK_MUTEX_INIT(m)        (pthread_mutex_init((m), NULL) == 0)
#define WP11_LOCK_MUTEX_FREE(m)        pthread_mutex_destroy(m)
#define WP11_LOCK_MUTEX_LOCK(m)        (pthread_mutex_lock(m) == 0)
#define WP11_LOCK_MUTEX_UNLOCK(m)      pthread_mutex_unlock(m)
#define WP11_LOCK_COND_INIT(c)         (pthread_cond_init((c), NULL) == 0)
#define WP11_LOCK_COND_FREE(c)         pthread_cond_destroy(c)
#define WP11_LOCK_COND_WAIT(c, m)      wp11_Lock_CondWait((c), (m))
#define WP11_LOCK_COND_WAKE_ALL(c)     pthread_cond_broadcast(c)
#else
#define WP11_LOCK_MUTEX_INIT(m)        (InitializeCriticalSection(m), 1)
#define WP11_LOCK_MUTEX_FREE(m)        DeleteCriticalSection(m)
#define WP11_LOCK_MUTEX_LOCK(m)        (EnterCriticalSection(m), 1)
#define WP11_LOCK_MUTEX_UNLOCK(m)      LeaveCriticalSection(m)
#define WP11_LOCK_COND_INIT(c)         (InitializeConditionVariable(c), 1)
/* A CONDITION_VARIABLE has nothing to free. */
#define WP11_LOCK_COND_FREE(c)         (void)(c)
#define WP11_LOCK_COND_WAIT(c, m)      \
    (SleepConditionVariableCS((c), (m), INFINITE) != 0)
#define WP11_LOCK_COND_WAKE_ALL(c)     WakeAllConditionVariable(c)
#endif

/**
 * Initialize a lock.
 *
 * @param  lock  [in]  Lock object.
 * @return  BAD_MUTEX_E on failure.
 *          0 on success.
 */
static int WP11_Lock_Init(WP11_Lock* lock)
{
    int ret = 0;

    if (!WP11_LOCK_MUTEX_INIT(&lock->mutex))
        ret = BAD_MUTEX_E;
    if (ret == 0 && !WP11_LOCK_COND_INIT(&lock->cond)) {
        WP11_LOCK_MUTEX_FREE(&lock->mutex);
        ret = BAD_MUTEX_E;
    }
    if (ret == 0) {
        lock->cnt = 0;
        lock->writer = 0;
    }

    return ret;
}

/**
 * Free a lock.
 *
 * @param  lock  [in]  Lock object.
 */
static void WP11_Lock_Free(WP11_Lock* lock)
{
    WP11_LOCK_COND_FREE(&lock->cond);
    WP11_LOCK_MUTEX_FREE(&lock->mutex);
}

/**
 * Lock for read/write.
 *
 * Waits until there is no writer and no reader.
 *
 * @param  lock  [in]  Lock object.
 * @return  BAD_MUTEX_E on failure.
 *          0 on success.
 */
int WP11_Lock_LockRW(WP11_Lock* lock)
{
    int ret = 0;

    if (!WP11_LOCK_MUTEX_LOCK(&lock->mutex))
        return BAD_MUTEX_E;
    while (ret == 0 && (lock->writer || lock->cnt > 0)) {
        if (!WP11_LOCK_COND_WAIT(&lock->cond, &lock->mutex))
            ret = BAD_MUTEX_E;
    }
    if (ret == 0)
        lock->writer = 1;
#ifdef DEBUG_LOCK
    fprintf(stderr, "LRW: %p - %d\n", (void*)lock, lock->cnt);
#endif
    WP11_LOCK_MUTEX_UNLOCK(&lock->mutex);

    return ret;
}

/**
 * Unlock after read/write.
 *
 * @param  lock  [in]  Lock object.
 * @return  BAD_MUTEX_E on failure.
 *          0 on success.
 */
int WP11_Lock_UnlockRW(WP11_Lock* lock)
{
    if (!WP11_LOCK_MUTEX_LOCK(&lock->mutex))
        return BAD_MUTEX_E;
#ifdef DEBUG_LOCK
    fprintf(stderr, "URW: %p - %d\n", (void*)lock, lock->cnt);
#endif
    lock->writer = 0;
    WP11_LOCK_COND_WAKE_ALL(&lock->cond);
    WP11_LOCK_MUTEX_UNLOCK(&lock->mutex);

    return 0;
}

/**
 * Lock for read-only.
 *
 * Waits only while a writer holds the lock: a waiting writer does not stop
 * new readers, so a thread already holding the read lock can take it again.
 *
 * @param  lock  [in]  Lock object.
 * @return  BAD_MUTEX_E on failure.
 *          0 on success.
 */
int WP11_Lock_LockRO(WP11_Lock* lock)
{
    int ret = 0;

    if (!WP11_LOCK_MUTEX_LOCK(&lock->mutex))
        return BAD_MUTEX_E;
    while (ret == 0 && lock->writer) {
        if (!WP11_LOCK_COND_WAIT(&lock->cond, &lock->mutex))
            ret = BAD_MUTEX_E;
    }
    if (ret == 0)
        lock->cnt++;
#ifdef DEBUG_LOCK
    fprintf(stderr, "LRO: %p - %d\n", (void*)lock, lock->cnt);
#endif
    WP11_LOCK_MUTEX_UNLOCK(&lock->mutex);

    return ret;
}

/**
 * Unlock after reading.
 *
 * @param  lock  [in]  Lock object.
 * @return  BAD_MUTEX_E on failure.
 *          0 on success.
 */
int WP11_Lock_UnlockRO(WP11_Lock* lock)
{
    if (!WP11_LOCK_MUTEX_LOCK(&lock->mutex))
        return BAD_MUTEX_E;
    /* Wake waiting writers once the last reader has left. */
    if (--lock->cnt == 0)
        WP11_LOCK_COND_WAKE_ALL(&lock->cond);
#ifdef DEBUG_LOCK
    fprintf(stderr, "URO: %p - %d\n", (void*)lock, lock->cnt);
#endif
    WP11_LOCK_MUTEX_UNLOCK(&lock->mutex);

    return 0;
}
#elif !defined(WP11_NO_LOCKING)
/* Fallback two-mutex lock: see the WP11_Lock type for when it is used. */

/**
 * Initialize a lock.
 *
 * @param  lock  [in]  Lock object.
 * @return  BAD_MUTEX_E on failure.
 *          0 on success.
 */
static int WP11_Lock_Init(WP11_Lock* lock)
{
    int ret;

    ret = wc_InitMutex(&lock->read);
    if (ret == 0) {
        ret = wc_InitMutex(&lock->write);
        if (ret != 0)
            wc_FreeMutex(&lock->read);
    }
    if (ret == 0)
        lock->cnt = 0;
    if (ret != 0)
        ret = BAD_MUTEX_E;

    return ret;
}

/**
 * Free a lock.
 *
 * @param  lock  [in]  Lock object.
 */
static void WP11_Lock_Free(WP11_Lock* lock)
{
    wc_FreeMutex(&lock->write);
    wc_FreeMutex(&lock->read);
}

/**
 * Lock for read/write.
 *
 * @param  lock  [in]  Lock object.
 * @return  BAD_MUTEX_E on failure.
 *          0 on success.
 */
int WP11_Lock_LockRW(WP11_Lock* lock)
{
    int ret;

    ret = wc_LockMutex(&lock->write);
#ifdef DEBUG_LOCK
    fprintf(stderr, "LRW: %p - %d\n", &lock->write, lock->cnt);
#endif

    return ret;
}

/**
 * Unlock after read/write.
 *
 * @param  lock  [in]  Lock object.
 * @return  BAD_MUTEX_E on failure.
 *          0 on success.
 */
int WP11_Lock_UnlockRW(WP11_Lock* lock)
{
    int ret;

#ifdef DEBUG_LOCK
    fprintf(stderr, "URW: %p - %d\n", &lock->write, lock->cnt);
#endif
    ret = wc_UnLockMutex(&lock->write);
    if (ret != 0)
        ret = BAD_MUTEX_E;

    return ret;
}

/**
 * Lock for read-only.
 *
 * @param  lock  [in]  Lock object.
 * @return  BAD_MUTEX_E on failure.
 *          0 on success.
 */
int WP11_Lock_LockRO(WP11_Lock* lock)
{
    int ret;

    ret = wc_LockMutex(&lock->read);
    if (ret == 0) {
        if (++lock->cnt == 1)
            ret = wc_LockMutex(&lock->write);
#ifdef DEBUG_LOCK
        fprintf(stderr, "LRO: %p - %d\n", &lock->write, lock->cnt);
#endif
    }
    if (ret == 0)
        ret = wc_UnLockMutex(&lock->read);
    if (ret != 0)
        ret = BAD_MUTEX_E;

    return ret;
}

/**
 * Unlock after reading.
 *
 * @param  lock  [in]  Lock object.
 * @return  BAD_MUTEX_E on failure.
 *          0 on success.
 */
int WP11_Lock_UnlockRO(WP11_Lock* lock)
{
    int ret;

    ret = wc_LockMutex(&lock->read);
    if (ret == 0) {
        if (--lock->cnt == 0)
            ret = wc_UnLockMutex(&lock->write);
#ifdef DEBUG_LOCK
        fprintf(stderr, "URO: %p - %d\n", &lock->write, lock->cnt);
#endif
    }
    if (ret == 0)
        ret = wc_UnLockMutex(&lock->read);
    if (ret != 0)
        ret = BAD_MUTEX_E;

    return ret;
}
#endif

static int Rng_New(WC_RNG* baseRng, WP11_Lock* lock, WC_RNG* rng)
{
    int ret;
    unsigned char seed[RNG_SEED_SZ];

    WP11_Lock_LockRW(lock);
    ret = wc_RNG_GenerateBlock(baseRng, seed, sizeof(seed));
    WP11_Lock_UnlockRW(lock);
    (void)lock;

    if (ret == 0)
        ret = wc_InitRngNonce_ex(rng, seed, sizeof(seed), NULL, INVALID_DEVID);
    wc_ForceZero(seed, sizeof(seed));

    return ret;
}

static void Rng_Free(WC_RNG* rng)
{
    wc_FreeRng(rng);
}

/* Make a private RNG seeded from the token RNG of a slot. */
int wp11_Slot_NewRng(WP11_Slot* slot, WC_RNG* rng)
{
    return Rng_New(&slot->token.rng, &slot->token.rngLock, rng);
}


/**
 * Allocate and initialize a new session.
 *
 * @param  slot     [in]   Slot object session is connected with.
 * @param  handle   [in]   Session handle for the session object.
 * @param  session  [out]  New, initialized session object or NULL on error.
 * @return  MEMORY_E when dynamic memory allocation fails.
 *          0 on success.
 */
static int wp11_Session_New(WP11_Slot* slot, CK_OBJECT_HANDLE handle,
                            WP11_Session** session)
{
    int ret = 0;
    WP11_Session* sess;

    sess = (WP11_Session*)XMALLOC(sizeof(*sess), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (sess == NULL)
        ret = MEMORY_E;

    if (ret == 0) {
        XMEMSET(sess, 0, sizeof(*sess));
        sess->slotId = slot->id;
        sess->slot = slot;
        sess->handle = handle;
        sess->devId = slot->devId;
        sess->signHashType = WC_HASH_TYPE_NONE;
        *session = sess;
    }

    return ret;
}

#ifdef DEBUG_WOLFPKCS11
/* Set by WP11_Test_SetEmptyPinCheckHook(). */
static void (*wp11_EmptyPinCheckHook)(void) = NULL;

/**
 * Test hook: set a function for WP11_Slot_Has_Empty_Pin() to call after its
 * uncached empty-PIN check and before it caches the result, with no locks
 * held. Exposed only in debug builds so a white-box test can change the PIN
 * at exactly that point.
 *
 * @param  hook  [in]  Function to call, or NULL to remove the hook.
 */
WP11_API void WP11_Test_SetEmptyPinCheckHook(void (*hook)(void))
{
    wp11_EmptyPinCheckHook = hook;
}

static void (*wp11_DiscardHook)(void) = NULL;
static void (*wp11_GetObjectHook)(void) = NULL;

/**
 * Test hook: set a function for WP11_Slot_DiscardObject() to call on entry,
 * with no locks held.
 *
 * @param  hook  [in]  Function to call, or NULL to remove the hook.
 */
WP11_API void WP11_Test_SetDiscardHook(void (*hook)(void))
{
    wp11_DiscardHook = hook;
}

/**
 * Test hook: set a function for WP11_Session_GetObject() to call after it
 * read the key, with no locks held.
 *
 * @param  hook  [in]  Function to call, or NULL to remove the hook.
 */
WP11_API void WP11_Test_SetGetObjectHook(void (*hook)(void))
{
    wp11_GetObjectHook = hook;
}
#endif

/**
 * Check if the slot has an empty user PIN.
 *
 * @param  slot     [in]   Slot object.
 * @return  1 if the slot has an empty user PIN.
 *          0 if the slot does not have an empty user PIN.
 */
int WP11_Slot_Has_Empty_Pin(WP11_Slot* slot)
{
    int ret = 0;
    int pinSet;
    int cached;
    byte seed[PIN_SEED_SZ];

    if (slot == NULL)
        return 0;

    WP11_Lock_LockRO(&slot->lock);
    pinSet = (slot->token.tokenFlags & WP11_TOKEN_FLAG_USER_PIN_SET) != 0;
    cached = slot->token.userPinEmpty;
    XMEMCPY(seed, slot->token.userPinSeed, sizeof(seed));
    WP11_Lock_UnlockRO(&slot->lock);

    if (pinSet) {
        if (cached == 0) {
            /* Cache result as WP11_Slot_CheckUserPin is very expensive */
            ret = (WP11_Slot_CheckUserPin(slot, (char*)"", 0) == 0);
#ifdef DEBUG_WOLFPKCS11
            if (wp11_EmptyPinCheckHook != NULL)
                wp11_EmptyPinCheckHook();
#endif
            WP11_Lock_LockRW(&slot->lock);
            /* Only cache a verdict for the PIN that was checked. */
            if (slot->token.userPinEmpty == 0 &&
                    XMEMCMP(seed, slot->token.userPinSeed, sizeof(seed)) == 0) {
                slot->token.userPinEmpty = ret ? 1 : 2;
            }
            WP11_Lock_UnlockRW(&slot->lock);
        }
        else {
            ret = (cached == 1);
        }
    }

    return ret;
}

/**
 * Check if the slot has an SO PIN set.
 *
 * @param  slot     [in]   Slot object.
 * @return  1 if the slot has an SO PIN set.
 *          0 if the slot does not have an SO PIN set.
 */
int WP11_Slot_SOPin_IsSet(WP11_Slot* slot)
{
    int ret;

    if (slot == NULL)
        return 0;

    /* A reload clears the flags until the token is read again. */
    WP11_Lock_LockRO(&slot->lock);
    ret = slot->token.tokenFlags & WP11_TOKEN_FLAG_SO_PIN_SET;
    WP11_Lock_UnlockRO(&slot->lock);
    return ret;
}


/**
 * Add a new session to the token in the slot.
 *
 * @param  slot     [in]   Slot object.
 * @param  session  [out]  New, initialized session object or NULL on error.
 * @return  MEMORY_E when out of memory.
 *          0 on success.
 */
static int wp11_Slot_AddSession(WP11_Slot* slot, WP11_Session** session)
{
    int ret;
    CK_OBJECT_HANDLE handle;

    /* Calculate session handle value. */
    if (slot->session != NULL)
        handle = slot->session->handle + 1;
    else
        handle = SESS_HANDLE(slot->id, 1);
    ret = wp11_Session_New(slot, handle, session);
    if (ret == 0) {
        /* Add to front of list */
        (*session)->next = slot->session;
        slot->session = *session;
    }

    return ret;
}

/**
 * Check whether the object has a lock of its own, as session objects do.
 * Token objects use the token lock.
 *
 * @param  object  [in]  Object.
 * @return  1 when the object owns its lock, 0 otherwise.
 */
static int wp11_Object_HasOwnLock(WP11_Object* object)
{
    return object->lock != NULL && object->lock != &object->slot->token.lock;
}

/**
 * Give a session object a lock of its own.
 *
 * @param  object  [in]  Session object being added.
 * @return  MEMORY_E when dynamic memory allocation fails.
 *          BAD_MUTEX_E when the lock cannot be initialized.
 *          0 on success.
 */
static int wp11_Object_NewSessionLock(WP11_Object* object)
{
    int ret = 0;
#ifndef WP11_NO_LOCKING
    WP11_Lock* lock;

    lock = (WP11_Lock*)XMALLOC(sizeof(*lock), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (lock == NULL)
        ret = MEMORY_E;
    if (ret == 0 && WP11_Lock_Init(lock) != 0) {
        XFREE(lock, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        ret = BAD_MUTEX_E;
    }
    if (ret == 0)
        object->lock = lock;
#else
    (void)object;
#endif

    return ret;
}

/**
 * Get the operation flags of an object under its lock, which for a token
 * object is the token lock.
 *
 * @param  object  [in]  Object.
 * @return  Operation flags of the object.
 */
static word32 wp11_Object_Flags(WP11_Object* object)
{
    word32 flags;

    if (object->lock != NULL)
        WP11_Lock_LockRO(object->lock);
    flags = object->opFlag;
    if (object->lock != NULL)
        WP11_Lock_UnlockRO(object->lock);
    return flags;
}

/**
 * Get the operation flags of an object found on an object list. Caller holds
 * the token lock, which guards token objects.
 *
 * @param  object  [in]  Object on a session or token list.
 * @return  Operation flags of the object.
 */
static word32 wp11_Object_ListFlags(WP11_Object* object)
{
    if (wp11_Object_HasOwnLock(object))
        return wp11_Object_Flags(object);
    return object->opFlag;
}

static void wp11_Session_FreeOp(WP11_Session* session);
static void wp11_Slot_UnlinkObject(WP11_Slot* slot, WP11_Object* object,
                                   WP11_Object** list);
static void wp11_Slot_FreeUnlinkedObjects(WP11_Slot* slot);
static void wp11_Slot_ClearObjectOps(WP11_Slot* slot, WP11_Object* object,
                                     int all);
static int wp11_Object_KeyStateLocked(WP11_Object* object);
#if !defined(NO_AES) && defined(HAVE_AES_KEYWRAP)
static int wp11_Aes_SetKey(Aes* aes, WP11_Object* secret,
                           const unsigned char* iv, int dir);
#endif

/**
 * Finalize a session - clean-up but don't clear out.
 * Objects go to the slot's discarded list for the caller to free.
 * Caller holds the slot lock for writing.
 *
 * @param  session  [in]  Session object.
 */
static void wp11_Session_Final(WP11_Session* session)
{
    WP11_Object* obj;
    WP11_Slot* slot = session->slot;

    session->curr = NULL;
    /* Calls on other sessions may be using the objects, so they are freed
     * like destroyed objects. A closed session's lists are normally empty. */
    if (session->inUse || session->object != NULL ||
            session->retired != NULL) {
        WP11_Lock_LockRW(&slot->token.lock);
        while ((obj = session->object) != NULL) {
            session->object = obj->next;
            session->objCnt--;
            obj->session = NULL;
            wp11_Slot_ClearObjectOps(slot, obj, 0);
            wp11_Slot_UnlinkObject(slot, obj, &slot->discarded);
        }
        while ((obj = session->retired) != NULL) {
            session->retired = obj->next;
            obj->session = NULL;
            wp11_Slot_UnlinkObject(slot, obj, &slot->discarded);
        }
        WP11_Lock_UnlockRW(&slot->token.lock);
        session->inUse = 0;
    }
    /* Finalize any find. */
    WP11_Session_FindFinal(session);

    wp11_Session_FreeOp(session);
}

/**
 * Free the running hash of a multi-part hash-and-sign or verify operation.
 *
 * @param  session  [in]  Session object.
 */
static void wp11_Session_FreeSignHash(WP11_Session* session)
{
    if (session->signHashType != WC_HASH_TYPE_NONE) {
        wc_HashFree(&session->signHash, session->signHashType);
        wc_ForceZero(&session->signHash, sizeof(session->signHash));
        session->signHashType = WC_HASH_TYPE_NONE;
    }
}

#ifndef NO_AES
/**
 * Free the AES object and zeroize it.
 *
 * @param  aes  [in]  AES object.
 */
static WC_MAYBE_UNUSED void wp11_AesFree(Aes* aes)
{
    wc_AesFree(aes);
    wc_ForceZero(aes, sizeof(*aes));
}
#endif

/**
 * Release the resources owned by the session's current operation and mark no
 * operation as initialized.
 *
 * @param  session  [in]  Session object.
 */
static void wp11_Session_FreeOp(WP11_Session* session)
{
    wp11_Session_FreeSignHash(session);
#if !defined(NO_RSA) && !defined(WC_NO_RSA_OAEP)
    if (session->mechanism == CKM_RSA_PKCS_OAEP &&
                                           session->params.oaep.label != NULL) {
        XFREE(session->params.oaep.label, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        session->params.oaep.label = NULL;
    }
#endif
#ifndef NO_AES
#ifdef HAVE_AES_CBC
    if ((session->mechanism == CKM_AES_CBC ||
                      session->mechanism == CKM_AES_CBC_PAD) && session->init) {
        wc_AesFree(&session->params.cbc.aes);
        wc_ForceZero(session->params.cbc.partial,
                     sizeof(session->params.cbc.partial));
        session->init = 0;
    }
#endif
#ifdef HAVE_AESCTR
    if (session->mechanism == CKM_AES_CTR && session->init) {
        wc_AesFree(&session->params.ctr.aes);
        session->init = 0;
    }
#endif
#ifdef HAVE_AESGCM
    if (session->mechanism == CKM_AES_GCM) {
        if (session->params.gcm.aad != NULL) {
            XFREE(session->params.gcm.aad, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            session->params.gcm.aad = NULL;
        }
        if (session->params.gcm.enc != NULL) {
            wc_ForceZero(session->params.gcm.enc,
                         (word32)session->params.gcm.encSz);
            XFREE(session->params.gcm.enc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            session->params.gcm.enc = NULL;
            session->params.gcm.encSz = 0;
        }
#ifdef WOLFSSL_AESGCM_STREAM
        if (session->params.gcm.streamInit) {
            wc_AesFree(&session->params.gcm.aes);
            session->params.gcm.streamInit = 0;
        }
#endif
    }
#endif
#ifdef HAVE_AESCTS
    if (session->mechanism == CKM_AES_CTS && session->init) {
        wc_AesFree(&session->params.cts.aes);
        session->init = 0;
    }
#endif
#ifdef HAVE_AES_KEYWRAP
    if ((session->mechanism == CKM_AES_KEY_WRAP ||
                  session->mechanism == CKM_AES_KEY_WRAP_PAD) && session->init) {
        wc_AesFree(&session->params.kw.aes);
        session->init = 0;
    }
#endif
#ifdef HAVE_AESCCM
    if (session->mechanism == CKM_AES_CCM) {
        if (session->params.ccm.aad != NULL) {
            XFREE(session->params.ccm.aad, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            session->params.ccm.aad = NULL;
        }
    }
#endif
#endif
#ifndef NO_HMAC
    if ((session->init & ~WP11_INIT_DIGEST_MASK) == WP11_INIT_HMAC_SIGN ||
        (session->init & ~WP11_INIT_DIGEST_MASK) == WP11_INIT_HMAC_VERIFY) {
        wc_HmacFree(&session->params.hmac.hmac);
        session->init &= WP11_INIT_DIGEST_MASK;
    }
#endif
#ifdef HAVE_AESCMAC
    if ((session->init & ~WP11_INIT_DIGEST_MASK) == WP11_INIT_AES_CMAC_SIGN ||
        (session->init & ~WP11_INIT_DIGEST_MASK) == WP11_INIT_AES_CMAC_VERIFY) {
#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3))
        (void)wc_CmacFree(&session->params.cmac.cmac);
#else
        wc_ForceZero(&session->params.cmac.cmac,
                      sizeof(session->params.cmac.cmac));
#endif
        session->init &= WP11_INIT_DIGEST_MASK;
    }
#endif
    if ((session->init & ~WP11_INIT_DIGEST_MASK) == WP11_INIT_DIGEST) {
        wc_HashFree(&session->params.digest.hash,
                     session->params.digest.hashType);
        session->init &= ~WP11_INIT_DIGEST_MASK;
    }
    WP11_Session_FreeData(session);
    /* Older wolfSSL versions do not zeroize the key schedule in wc_AesFree. */
    wc_ForceZero(&session->params, sizeof(session->params));
    /* Ensure no stale bits remain after all cleanup. */
    session->init = 0;
    session->opUpdated = 0;
    session->authState = WP11_AUTH_NONE;
}

/**
 * Abort the active operation on the session, releasing what it owns.
 *
 * @param  session  [in]  Session object.
 */
void WP11_Session_AbortOp(WP11_Session* session)
{
    if (session->init != 0)
        wp11_Session_FreeOp(session);
}

#ifndef WOLFPKCS11_NO_STORE
#ifndef WOLFPKCS11_CUSTOM_STORE

#ifdef WOLFPKCS11_TPM_STORE

/* determine which hierarchy to store in platform or owner */
#ifndef WOLFPKCS11_TPM_AUTH_TYPE
    #define WOLFPKCS11_TPM_AUTH_TYPE  1 /* 1=TPM_RH_OWNER, 2=TPM_RH_PLATFORM */
#endif

#ifndef WOLFPKCS11_TPM_NV_BASE
    #if WOLFPKCS11_TPM_AUTH_TYPE == 1
        /* Owner Range: 0x1800000 -> 0x1c00000 */
        #undef  WOLFPKCS11_TPM_AUTH_TYPE
        #define WOLFPKCS11_TPM_AUTH_TYPE TPM_RH_OWNER
        #define WOLFPKCS11_TPM_NV_BASE TPM_20_OWNER_NV_SPACE
    #else
        /* Platform Range: 0x1400000 -> 0x1800000 */
        #undef  WOLFPKCS11_TPM_AUTH_TYPE
        #define WOLFPKCS11_TPM_AUTH_TYPE TPM_RH_PLATFORM
        #define WOLFPKCS11_TPM_NV_BASE TPM_20_PLATFORM_MFG_NV_SPACE
    #endif
#endif

typedef struct WP11_TpmStore {
    WOLFTPM2_DEV* dev;
    WOLFTPM2_NV nv;
    word32 offset;
    byte* buf;          /* write record staged until commit, follows context */
    word32 bufSz;
    word32 nvIndex;
    int writeFailed;
} WP11_TpmStore;
static WP11_TpmStore tpmStores[1]; /* maximum of 1 open store */
static word32 tpmNvIndexMax = 0;    /* TPM_PT_NV_INDEX_MAX, 0 when unknown */
#ifdef DEBUG_WOLFPKCS11
static int tpmStoreShortBy = 0;

/**
 * Test hook: stage every record in a buffer short by the given number of
 * bytes, so a write runs past it.
 *
 * @param  bytes  [in]  Bytes to leave out, or 0 to disable the hook.
 */
WP11_API void WP11_Test_TpmStoreShortBy(int bytes)
{
    tpmStoreShortBy = bytes;
}

static int tpmStoreOpenRc = 0;

/**
 * Test hook: fail every NV index open for reading with the given TPM code.
 *
 * @param  rc  [in]  TPM response code, or 0 to disable the hook.
 */
WP11_API void WP11_Test_TpmStoreOpenRc(int rc)
{
    tpmStoreOpenRc = rc;
}
#endif

/**
 * Read the largest NV index the TPM allows, so a record that cannot fit in
 * one is refused before any NV index is touched.
 *
 * @return  0 on success.
 * @return  TPM RC or BAD_FUNC_ARG when the limit could not be read.
 */
static int wolfPKCS11_Store_TpmReadLimits(void)
{
    int rc;
    GetCapability_In in;
    GetCapability_Out out;
    TPML_TAGGED_TPM_PROPERTY* props;

    XMEMSET(&in, 0, sizeof(in));
    XMEMSET(&out, 0, sizeof(out));
    in.capability = TPM_CAP_TPM_PROPERTIES;
    in.property = TPM_PT_NV_INDEX_MAX;
    in.propertyCount = 1;
    rc = TPM2_GetCapability(&in, &out);
    if (rc == TPM_RC_SUCCESS) {
        props = &out.capabilityData.data.tpmProperties;
        if (out.capabilityData.capability != TPM_CAP_TPM_PROPERTIES ||
                props->count < 1 ||
                props->tpmProperty[0].property != TPM_PT_NV_INDEX_MAX ||
                props->tpmProperty[0].value == 0) {
            rc = BAD_FUNC_ARG;
        }
        else {
            tpmNvIndexMax = props->tpmProperty[0].value;
        }
    }
    if (rc != 0)
        printf("TPM NV index size limit unknown: %d\n", rc);

    return rc;
}

/* Internal function to get maximum size for each store type */
static int wolfPKCS11_Store_GetMaxSize(int type, int variableSz)
{
    int maxSz = 0;
    switch (type) {
        case WOLFPKCS11_STORE_TOKEN:
            maxSz =
                FIELD_SIZE(WP11_Token, label) +
                sizeof(word32) + /* soPinLen */
                FIELD_SIZE(WP11_Token, soPinSeed) +
                FIELD_SIZE(WP11_Token, soFailedLogin) +
                FIELD_SIZE(WP11_Token, soLastFailedLogin) +
                FIELD_SIZE(WP11_Token, soFailLoginTimeout) +
                sizeof(word32) + /* userPinLen */
                FIELD_SIZE(WP11_Token, userPinSeed) +
                FIELD_SIZE(WP11_Token, userFailedLogin) +
                FIELD_SIZE(WP11_Token, userLastFailedLogin) +
                FIELD_SIZE(WP11_Token, userFailLoginTimeout) +
#ifdef WOLFSSL_STM32U5_DHUK
                (sizeof(word32) + 16 + PIN_SEED_SZ) + /* length + IV +
                                                       * encrypted seed */
#else
                FIELD_SIZE(WP11_Token, seed) +
#endif
                FIELD_SIZE(WP11_Token, objCnt) +
                FIELD_SIZE(WP11_Token, tokenFlags) +
                FIELD_SIZE(WP11_Token, nextObjId) +
#ifdef WOLFSSL_STM32U5_DHUK
                (sizeof(word32) + 16 + PIN_SEED_SZ) +
#else
                FIELD_SIZE(WP11_Token, soKeySeed) +
#endif
                FIELD_SIZE(WP11_Token, pubByUser) +
                FIELD_SIZE(WP11_Token, pubBySo) +
                FIELD_SIZE(WP11_Token, userPinSeed) +
                FIELD_SIZE(WP11_Token, soPinSeed) +
                variableSz /* soPinLen + userPinLen + (objCnt * long) */
            ;
            break;
        case WOLFPKCS11_STORE_OBJECT:
            maxSz =
                FIELD_SIZE(WP11_Object, iv) +
                FIELD_SIZE(WP11_Object, handle) +
                FIELD_SIZE(WP11_Object, objClass) +
                FIELD_SIZE(WP11_Object, keyGenMech) +
                1 /* FIELD_SIZE(WP11_Object, onToken) */ +
                1 /* FIELD_SIZE(WP11_Object, local) */ +
                4 /* FIELD_SIZE(WP11_Object, flag) */ +
                FIELD_SIZE(WP11_Object, opFlag) +
                FIELD_SIZE(WP11_Object, startDate) +
                FIELD_SIZE(WP11_Object, endDate) +
                sizeof(word32) + /* keyIdLenSz */
                sizeof(word32) + /* labelLen */
                sizeof(word32) + /* issuerLen */
                sizeof(word32) + /* serialLen */
                sizeof(word32) + /* subjectLen */
#ifdef WOLFPKCS11_NSS
                sizeof(word32) + /* emailLen */
#endif
                sizeof(word32) + /* attrTmplLen */
                FIELD_SIZE(WP11_Object, category) +
                variableSz /* keyIdLen + labelLen + issuerLen + serialLen +
                            * subjectLen + emailLen + attrTmplLen */
            ;
            break;
        case WOLFPKCS11_STORE_DATA:
            maxSz =
                sizeof(word32) /* id */ +
                sizeof(word32) /* dataLen */ +
                sizeof(word32) /* applicationLen */ +
                sizeof(word32) /* objectIdLen */ +
                variableSz /* dataLen + applicationLen + objectIdLen */
            ;
            break;
        case WOLFPKCS11_STORE_SYMMKEY:
        case WOLFPKCS11_STORE_RSAKEY_PRIV:
        case WOLFPKCS11_STORE_RSAKEY_PUB:
        case WOLFPKCS11_STORE_ECCKEY_PRIV:
        case WOLFPKCS11_STORE_ECCKEY_PUB:
        case WOLFPKCS11_STORE_DHKEY_PRIV:
        case WOLFPKCS11_STORE_DHKEY_PUB:
        case WOLFPKCS11_STORE_CERT:
        case WOLFPKCS11_STORE_TRUST:
        case WOLFPKCS11_STORE_MLDSAKEY_PRIV:
        case WOLFPKCS11_STORE_MLDSAKEY_PUB:
        case WOLFPKCS11_STORE_MLKEMKEY_PRIV:
        case WOLFPKCS11_STORE_MLKEMKEY_PUB:
        case WOLFPKCS11_STORE_HSSKEY_PUB:
    #ifdef WOLFPKCS11_LMS_PRIVATE
        case WOLFPKCS11_STORE_HSSKEY_PRIV:
    #endif
        case WOLFPKCS11_STORE_XMSSKEY_PUB:
    #ifdef WOLFPKCS11_XMSS_PRIVATE
        case WOLFPKCS11_STORE_XMSSKEY_PRIV:
    #endif
            maxSz = sizeof(word32) + variableSz;
            break;

        default:
            maxSz = BAD_FUNC_ARG;
            break;
    }
    return maxSz;
}
#endif /* WOLFPKCS11_TPM_STORE */

/* Functions that handle storing data. */
#ifdef WOLFPKCS11_TPM_STORE
static word32 wolfPKCS11_Store_Handle(int type, CK_ULONG id1, CK_ULONG id2)
{
    /* Build unique handle. Store types run past 0x0F, so use five bits. */
    word32 nvIndex = WOLFPKCS11_TPM_NV_BASE +
        ((type & 0x1F) << 16) +
            (((word32)id1 & 0xFF) << 8) +
             ((word32)id2 & 0xFF);
    return nvIndex;
}
#else

#ifdef WP11_NSS_STORE_DIR
static char* storeDir = NULL;

int WP11_SetStoreDir(const char *dir, size_t dirSz)
{
    int ret = 0;
#ifdef WP11_HAVE_STORE_DIR_LOCK
    /* Serialize against the free in WP11_Library_Final and any concurrent set
     * so the XFREE/XMALLOC/XMEMCPY sequence is not raced (F-5868). */
    if (wc_LockMutex(&storeDirLock) != 0)
        return BAD_MUTEX_E;
#endif
    if (storeDir != NULL)
        XFREE(storeDir, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    storeDir = NULL;
    if (dir != NULL) {
        storeDir = (char*) XMALLOC(dirSz + 1, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (storeDir == NULL) {
            ret = MEMORY_E;
        }
        else {
            XMEMCPY(storeDir, dir, dirSz);
            storeDir[dirSz] = '\0'; /* Ensure null termination */
        }
    }
#ifdef WP11_HAVE_STORE_DIR_LOCK
    wc_UnLockMutex(&storeDirLock);
#endif
    return ret;
}
#endif

typedef struct WP11_FileStoreCtx {
    XFILE file;
    int   is_write;
    int   has_temp;
    int   durable;   /* Committed at close, never staged in a store batch */
    char  final_name[WP11_STORE_MAX_PATH];
    char  temp_name[WP11_STORE_MAX_PATH];
} WP11_FileStoreCtx;

#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
/* Call after the store is opened for write, before writing. */
void wp11_storage_set_durable(void* store, int durable)
{
    WP11_FileStoreCtx* ctx = (WP11_FileStoreCtx*)store;
    if (ctx != NULL)
        ctx->durable = durable ? 1 : 0;
}
#endif

static void wolfPKCS11_StoreAbortTemp(WP11_FileStoreCtx* ctx)
{
    if (ctx != NULL && ctx->has_temp) {
        remove(ctx->temp_name);
        ctx->has_temp = 0;
    }
}

#if defined(DEBUG_WOLFPKCS11) && !defined(_WIN32) && !defined(_MSC_VER)
static int wp11_storeExitAfter = 0;
static int wp11_storeCloseFailAfter = -1;
static int wp11_storeDirSyncEinval = 0;

/**
 * Test hook: end the process right after the given number of store renames,
 * standing in for a crash part way through a store pass.
 *
 * @param  renames  [in]  Renames to allow, or 0 to disable the hook.
 */
WP11_API void WP11_Test_StoreExitAfterRenames(int renames)
{
    wp11_storeExitAfter = renames;
}

/**
 * Test hook: make the close of a written store record fail once, after the
 * given number of closes succeed.
 *
 * @param  closes  [in]  Closes to allow first, or -1 to disable the hook.
 */
WP11_API void WP11_Test_StoreCloseFailAfter(int closes)
{
    wp11_storeCloseFailAfter = closes;
}

/**
 * Test hook: make every directory flush fail with EINVAL, as on a filesystem
 * without directory flushing.
 *
 * @param  on  [in]  Non-zero to enable the hook, 0 to disable it.
 */
WP11_API void WP11_Test_StoreDirSyncEinval(int on)
{
    wp11_storeDirSyncEinval = on;
}
#endif

static int wolfPKCS11_StoreRename(const char* from, const char* to)
{
    int ret = 0;

#if defined(_WIN32) || defined(_MSC_VER)
    if (!MoveFileExA(from, to,
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        ret = READ_ONLY_E;
    }
#else
    if (rename(from, to) != 0) {
        ret = READ_ONLY_E;
    }
#endif
#if defined(DEBUG_WOLFPKCS11) && !defined(_WIN32) && !defined(_MSC_VER)
    if (ret == 0 && wp11_storeExitAfter > 0 && --wp11_storeExitAfter == 0)
        _exit(WP11_TEST_STORE_EXIT_CODE);
#endif

    return ret;
}

/**
 * Flush a written store file to stable storage.
 *
 * @param [in]  file  Open file written by the store.
 * @return  0 on success.
 * @return  READ_ONLY_E when the data may not have reached the device.
 */
static int wolfPKCS11_StoreSyncFile(XFILE file)
{
    int ret = 0;
#if defined(_WIN32) || defined(_MSC_VER)
    intptr_t osHandle;
#endif

    if (XFFLUSH(file) != 0)
        ret = READ_ONLY_E;
#if defined(_WIN32) || defined(_MSC_VER)
    if (ret == 0) {
        osHandle = _get_osfhandle(_fileno(file));
        if (!FlushFileBuffers((HANDLE)osHandle))
            ret = READ_ONLY_E;
    }
#else
    if (ret == 0 && fsync(fileno(file)) != 0)
        ret = READ_ONLY_E;
#endif

    return ret;
}

/**
 * Make the renames done in a store directory durable. Windows has no
 * directory flush; its renames are done write-through instead.
 *
 * @param [in]  dir     Store directory.
 * @param [in]  strict  Fail on filesystems without directory flushing.
 * @return  0 on success.
 * @return  READ_ONLY_E when the directory could not be flushed.
 */
static int wolfPKCS11_StoreSyncDir(const char* dir, int strict)
{
    int ret = 0;
#if !defined(_WIN32) && !defined(_MSC_VER)
    int fd;
    int rc;

    fd = open(dir, O_RDONLY);
    if (fd < 0) {
        ret = READ_ONLY_E;
    }
    else {
        rc = fsync(fd);
    #ifdef DEBUG_WOLFPKCS11
        if (wp11_storeDirSyncEinval) {
            rc = -1;
            errno = EINVAL;
        }
    #endif
        /* Filesystems without directory flushing answer EINVAL. */
        if (rc != 0 && (strict || errno != EINVAL))
            ret = READ_ONLY_E;
        close(fd);
    }
#else
    (void)dir;
    (void)strict;
#endif

    return ret;
}

/**
 * Make a rename of a store file durable by flushing its directory.
 *
 * @param [in]  name    Renamed store file.
 * @param [in]  strict  Fail on filesystems without directory flushing.
 * @return  0 on success.
 * @return  READ_ONLY_E when the directory could not be flushed.
 */
static int wolfPKCS11_StoreSyncParent(const char* name, int strict)
{
    size_t len = XSTRLEN(name);
    size_t i;
    size_t sep = 0;
    char dir[WP11_STORE_MAX_PATH];

    for (i = 0; i < len; i++) {
        if (name[i] == '/' || name[i] == '\\')
            sep = i;
    }
    if (sep == 0 || sep >= sizeof(dir))
        return READ_ONLY_E;
    XMEMCPY(dir, name, sep);
    dir[sep] = '\0';

    return wolfPKCS11_StoreSyncDir(dir, strict);
}

static int wolfPKCS11_StoreCommitTemp(WP11_FileStoreCtx* ctx)
{
    int ret = 0;

    if (ctx == NULL || ctx->has_temp == 0) {
        return 0;
    }

    ret = wolfPKCS11_StoreRename(ctx->temp_name, ctx->final_name);
    if (ret == 0) {
        ctx->has_temp = 0;
        ret = wolfPKCS11_StoreSyncParent(ctx->final_name, ctx->durable);
    }

    return ret;
}

/**
 * Check that a store directory is a directory and not a link.
 *
 * @param [in]  dirPath  Store directory.
 * @return  0 on success.
 * @return  NOT_AVAILABLE_E when the directory does not exist.
 * @return  READ_ONLY_E otherwise.
 */
static int wolfPKCS11_StoreValidateDir(const char* dirPath)
{
#if defined(_WIN32) || defined(_MSC_VER)
    DWORD attrs;
    DWORD err;

    attrs = GetFileAttributesA(dirPath);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            return NOT_AVAILABLE_E;
        }
        return READ_ONLY_E;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return READ_ONLY_E;
    }
    return 0;
#else
    struct stat st;

    if (lstat(dirPath, &st) != 0) {
        return (errno == ENOENT) ? NOT_AVAILABLE_E : READ_ONLY_E;
    }
    if (!S_ISDIR(st.st_mode)) {
        return READ_ONLY_E;
    }
#ifdef S_ISLNK
    if (S_ISLNK(st.st_mode)) {
        return READ_ONLY_E;
    }
#endif
    return 0;
#endif
}

static int wolfPKCS11_StoreEnsureDir(const char* dirPath)
{
    int ret;

    if (dirPath == NULL || dirPath[0] == '\0') {
        return READ_ONLY_E;
    }

    ret = wolfPKCS11_StoreValidateDir(dirPath);
    if (ret == 0) {
        return 0;
    }

    if (MKDIR(dirPath) == 0 || errno == EEXIST) {
        ret = wolfPKCS11_StoreValidateDir(dirPath);
        return (ret == NOT_AVAILABLE_E) ? READ_ONLY_E : ret;
    }

    return READ_ONLY_E;
}

static int wolfPKCS11_StoreCreateTempFile(WP11_FileStoreCtx* ctx,
    const char* dirPath)
{
    if (ctx == NULL) {
        return READ_ONLY_E;
    }

#if defined(_WIN32) || defined(_MSC_VER)
    char templateBuf[WP11_STORE_MAX_PATH];
    int ret;
    int fd;

    ret = XSNPRINTF(templateBuf, sizeof(templateBuf),
        "%s/wp11_tmp_%08lx_%08lx_XXXXXX", dirPath,
        (unsigned long)_getpid(), (unsigned long)GetTickCount());
    if (ret <= 0 || ret >= (int)sizeof(templateBuf)) {
        return READ_ONLY_E;
    }

    if (_mktemp_s(templateBuf, sizeof(templateBuf)) != 0) {
        return READ_ONLY_E;
    }

    fd = _open(templateBuf, _O_CREAT | _O_EXCL | _O_BINARY | _O_WRONLY,
               _S_IREAD | _S_IWRITE);
    if (fd == -1) {
        return READ_ONLY_E;
    }

    ctx->file = _fdopen(fd, "wb");
    if (ctx->file == NULL) {
        _close(fd);
        _unlink(templateBuf);
        return READ_ONLY_E;
    }

    XSTRNCPY(ctx->temp_name, templateBuf, sizeof(ctx->temp_name));
    ctx->temp_name[sizeof(ctx->temp_name) - 1] = '\0';
    ctx->has_temp = 1;

    return 0;
#else
    char templateBuf[WP11_STORE_MAX_PATH];
    int fd;
    int ret;

    ret = XSNPRINTF(templateBuf, sizeof(templateBuf),
        "%s/wp11_tmp_%08lx_%08lx_XXXXXX", dirPath,
        (unsigned long)getpid(), (unsigned long)time(NULL));
    if (ret <= 0 || ret >= (int)sizeof(templateBuf)) {
        return READ_ONLY_E;
    }

    fd = mkstemp(templateBuf);
    if (fd < 0) {
        return READ_ONLY_E;
    }

    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        close(fd);
        unlink(templateBuf);
        return READ_ONLY_E;
    }

    ctx->file = fdopen(fd, "wb");
    if (ctx->file == NULL) {
        close(fd);
        unlink(templateBuf);
        return READ_ONLY_E;
    }

    XSTRNCPY(ctx->temp_name, templateBuf, sizeof(ctx->temp_name));
    ctx->temp_name[sizeof(ctx->temp_name) - 1] = '\0';
    ctx->has_temp = 1;

    return 0;
#endif
}

static int wolfPKCS11_Store_Name(int type, CK_ULONG id1, CK_ULONG id2, char* name,
    int nameLen)
{
    int ret = 0;
    const char* str = NULL;
    const char* kind = NULL;
    /* XSNPRINTF is unbounded in some builds, so this must cover the longest
     * name below: "/wp11_mldsakey_priv_" and two 16 digit ids. */
    enum { WP11_STORE_SUFFIX_RESERVE = 53 };
#ifndef WOLFPKCS11_NO_ENV
    char homePath[256];
#endif
#ifdef WP11_HAVE_STORE_DIR_LOCK
    char storeDirCopy[WP11_STORE_MAX_PATH];
#endif

    /* Path order:
     * 1. Environment variable WOLFPKCS11_TOKEN_PATH
     * 2. NSS store directory, if set using C_Initialize
     * 3. WOLFPKCS11_DEFAULT_TOKEN_PATH, if set at build time
     * 4. Home directory with .wolfPKCS11 (or %APPDATA% with wolfPKCS11 for
     *    Windows)
     */
#ifndef WOLFPKCS11_NO_ENV
    str = XGETENV("WOLFPKCS11_TOKEN_PATH");
#endif

#ifdef WP11_NSS_STORE_DIR
    if (str == NULL) {
#ifdef WP11_HAVE_STORE_DIR_LOCK
        /* Copy storeDir into a local under storeDirLock so a concurrent
         * WP11_Library_Final free cannot leave str dangling while we format
         * the path below (F-5150). The lock is released before use. */
        if (wc_LockMutex(&storeDirLock) != 0)
            return -1;
        if (storeDir != NULL) {
            size_t sdLen = XSTRLEN(storeDir);
            if (sdLen >= sizeof(storeDirCopy)) {
                wc_UnLockMutex(&storeDirLock);
                return -1;
            }
            XMEMCPY(storeDirCopy, storeDir, sdLen + 1);
            str = storeDirCopy;
        }
        wc_UnLockMutex(&storeDirLock);
#else
        str = storeDir;
#endif
    }
#endif

#ifdef WOLFPKCS11_DEFAULT_TOKEN_PATH
    /* Must be a string literal, e.g. "/var/lib/wolfpkcs11". An empty string
     * is treated as unset. */
    if (str == NULL && WOLFPKCS11_DEFAULT_TOKEN_PATH[0] != '\0') {
        str = WOLFPKCS11_DEFAULT_TOKEN_PATH;
    }
#endif

#ifndef WOLFPKCS11_NO_ENV
    if (str == NULL) {
        const char* homeDir = NULL;

    #if defined(_WIN32) || defined(_MSC_VER)
        homeDir = XGETENV("APPDATA");
        if (homeDir != NULL && XSTRLEN(homeDir) <= sizeof(homePath) - 13) {
            int len = XSNPRINTF(homePath, sizeof(homePath), "%s\\wolfPKCS11",
                                homeDir);
            if (len > 0 && len < (int)sizeof(homePath)) {
                str = homePath;
            }
        }
    #else
        homeDir = XGETENV("HOME");
        if (homeDir != NULL && XSTRLEN(homeDir) <= sizeof(homePath) - 13) {
            int len = XSNPRINTF(homePath, sizeof(homePath), "%s/.wolfPKCS11",
                                homeDir);
            if (len > 0 && len < (int)sizeof(homePath)) {
                str = homePath;
            }
        }
    #endif
    }
#endif

    if (str == NULL) {
        return -1;
    }
    if (nameLen <= WP11_STORE_SUFFIX_RESERVE) {
        return -1;
    }
    if (XSTRLEN(str) > (size_t)(nameLen - WP11_STORE_SUFFIX_RESERVE - 1)) {
        return -1;
    }

    /* Set different filename for each type of data and different ids. */
    switch (type) {
        case WOLFPKCS11_STORE_TOKEN:
            kind = "token";
            break;
        case WOLFPKCS11_STORE_OBJECT:
            kind = "obj";
            break;
        case WOLFPKCS11_STORE_SYMMKEY:
            kind = "symmkey";
            break;
        case WOLFPKCS11_STORE_RSAKEY_PRIV:
            kind = "rsakey_priv";
            break;
        case WOLFPKCS11_STORE_RSAKEY_PUB:
            kind = "rsakey_pub";
            break;
        case WOLFPKCS11_STORE_ECCKEY_PRIV:
            kind = "ecckey_priv";
            break;
        case WOLFPKCS11_STORE_ECCKEY_PUB:
            kind = "ecckey_pub";
            break;
        case WOLFPKCS11_STORE_DHKEY_PRIV:
            kind = "dhkey_priv";
            break;
        case WOLFPKCS11_STORE_DHKEY_PUB:
            kind = "dhkey_pub";
            break;
        case WOLFPKCS11_STORE_CERT:
            kind = "cert";
            break;
        case WOLFPKCS11_STORE_TRUST:
            kind = "trust";
            break;
        case WOLFPKCS11_STORE_DATA:
            kind = "data";
            break;
        case WOLFPKCS11_STORE_MLDSAKEY_PRIV:
            kind = "mldsakey_priv";
            break;
        case WOLFPKCS11_STORE_MLDSAKEY_PUB:
            kind = "mldsakey_pub";
            break;
        case WOLFPKCS11_STORE_MLKEMKEY_PRIV:
            kind = "mlkemkey_priv";
            break;
        case WOLFPKCS11_STORE_MLKEMKEY_PUB:
            kind = "mlkemkey_pub";
            break;
        case WOLFPKCS11_STORE_HSSKEY_PUB:
            kind = "hsskey_pub";
            break;
        case WOLFPKCS11_STORE_HSSKEY_PRIV:
            kind = "hsskey_priv";
            break;
        case WOLFPKCS11_STORE_XMSSKEY_PUB:
            kind = "xmsskey_pub";
            break;
        case WOLFPKCS11_STORE_XMSSKEY_PRIV:
            kind = "xmsskey_priv";
            break;

        default:
            return -1;
    }

    if (type == WOLFPKCS11_STORE_TOKEN) {
        ret = XSNPRINTF(name, nameLen, "%s/wp11_%s_%016lx", str, kind, id1);
    }
    else {
        ret = XSNPRINTF(name, nameLen, "%s/wp11_%s_%016lx_%016lx", str, kind,
            id1, id2);
    }

    return ret;
}

#ifdef DEBUG_WOLFPKCS11
/**
 * Test hook: build the store file name for a store type under the current
 * token path.
 *
 * @param  type  [in]  Store type.
 * @return  Length of the name on success.
 *          -1 when no name can be built for the type.
 */
WP11_API int WP11_Test_StoreName(int type)
{
    char name[WP11_STORE_MAX_PATH];

    return wolfPKCS11_Store_Name(type, 1, 1, name, (int)sizeof(name));
}
#endif

/* One token store pass commits as a unit: staged records, then a marker. */
#define WP11_STORE_BATCH
#define WP11_STORE_STAGED_MAX  (WP11_STORE_MAX_PATH + 8)

static void wp11_Slot_EndReplacedHandle(WP11_Slot* slot,
                                        CK_OBJECT_HANDLE handle, int all);

#define WP11_BATCH_DISCARD     0
#define WP11_BATCH_APPLY       1
#define WP11_BATCH_CHECK       2

/* Count file flag set while the purge of a token reset is not finished. */
#define WP11_BATCH_PURGE       0x01
/* Count file flag set once a purge failed: only store passes retry it. */
#define WP11_BATCH_PURGE_FAILED 0x02
/* Size of a count file record: the count of passes and the flags. */
#define WP11_BATCH_GEN_SZ      (sizeof(word64) + 1)

typedef struct WP11_StoreBatch {
    WP11_Slot* slot;
    XFILE intent;
#if defined(_WIN32) || defined(_MSC_VER)
    HANDLE lockFile;
#else
    int lockFd;
#endif
    int locked;
    int absent;
    int active;
    int failed;
    word64 gen;
    byte genFlags;
    WP11_Token* genToken;
    size_t dirLen;
    char dir[WP11_STORE_MAX_PATH];
    char intentName[WP11_STORE_STAGED_MAX];
    char commitName[WP11_STORE_STAGED_MAX];
    char lockName[WP11_STORE_STAGED_MAX];
    char genName[WP11_STORE_STAGED_MAX];
} WP11_StoreBatch;

static WP11_StoreBatch storeBatch;

/**
 * Work out the store directory and the batch file names for a token.
 *
 * @param [in]  tokenId  Id of token.
 * @return  0 on success.
 * @return  READ_ONLY_E when the names cannot be built.
 */
static int wolfPKCS11_StoreBatchNames(int tokenId)
{
    int ret = 0;
    int len;
    int i;
    int sep = -1;

    len = wolfPKCS11_Store_Name(WOLFPKCS11_STORE_TOKEN, (CK_ULONG)tokenId, 0,
        storeBatch.dir, sizeof(storeBatch.dir));
    if (len <= 0 || len >= (int)sizeof(storeBatch.dir))
        ret = READ_ONLY_E;
    for (i = 0; ret == 0 && i < len; i++) {
        if (storeBatch.dir[i] == '/' || storeBatch.dir[i] == '\\')
            sep = i;
    }
    if (ret == 0 && sep <= 0)
        ret = READ_ONLY_E;
    if (ret == 0) {
        storeBatch.dir[sep] = '\0';
        storeBatch.dirLen = (size_t)sep;
        len = XSNPRINTF(storeBatch.intentName, sizeof(storeBatch.intentName),
            "%s/wp11_txn_%016lx_intent", storeBatch.dir,
            (unsigned long)tokenId);
        if (len <= 0 || len >= (int)sizeof(storeBatch.intentName))
            ret = READ_ONLY_E;
    }
    if (ret == 0) {
        len = XSNPRINTF(storeBatch.commitName, sizeof(storeBatch.commitName),
            "%s/wp11_txn_%016lx_commit", storeBatch.dir,
            (unsigned long)tokenId);
        if (len <= 0 || len >= (int)sizeof(storeBatch.commitName))
            ret = READ_ONLY_E;
    }
    if (ret == 0) {
        len = XSNPRINTF(storeBatch.lockName, sizeof(storeBatch.lockName),
            "%s/wp11_txn_%016lx_lock", storeBatch.dir,
            (unsigned long)tokenId);
        if (len <= 0 || len >= (int)sizeof(storeBatch.lockName))
            ret = READ_ONLY_E;
    }
    if (ret == 0) {
        len = XSNPRINTF(storeBatch.genName, sizeof(storeBatch.genName),
            "%s/wp11_txn_%016lx_gen", storeBatch.dir,
            (unsigned long)tokenId);
        if (len <= 0 || len >= (int)sizeof(storeBatch.genName))
            ret = READ_ONLY_E;
    }

    return ret;
}

/**
 * Take or release the lock file that keeps other processes out of the batch
 * files while a pass or a recovery runs.
 *
 * @param [in]  lock  1 to take the lock, 0 to release it.
 * @return  0 on success.
 * @return  READ_ONLY_E when the lock cannot be taken.
 */
static int wolfPKCS11_StoreBatchLockFile(int lock)
{
    int ret = 0;
#if defined(_WIN32) || defined(_MSC_VER)
    OVERLAPPED ov;

    XMEMSET(&ov, 0, sizeof(ov));
    if (lock) {
        storeBatch.lockFile = CreateFileA(storeBatch.lockName,
            GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            NULL, OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (storeBatch.lockFile == INVALID_HANDLE_VALUE)
            ret = READ_ONLY_E;
        if (ret == 0 && !LockFileEx(storeBatch.lockFile,
                LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov)) {
            CloseHandle(storeBatch.lockFile);
            ret = READ_ONLY_E;
        }
        storeBatch.locked = (ret == 0);
    }
    else if (storeBatch.locked) {
        (void)UnlockFileEx(storeBatch.lockFile, 0, 1, 0, &ov);
        CloseHandle(storeBatch.lockFile);
        storeBatch.locked = 0;
    }
#else
    struct flock fl;

    XMEMSET(&fl, 0, sizeof(fl));
    fl.l_whence = SEEK_SET;
    if (lock) {
        storeBatch.lockFd = open(storeBatch.lockName,
            O_RDWR | O_CREAT | O_NOFOLLOW, S_IRUSR | S_IWUSR);
        if (storeBatch.lockFd < 0)
            ret = READ_ONLY_E;
        fl.l_type = F_WRLCK;
        while (ret == 0 && fcntl(storeBatch.lockFd, F_SETLKW, &fl) != 0) {
            if (errno != EINTR) {
                close(storeBatch.lockFd);
                ret = READ_ONLY_E;
            }
        }
        storeBatch.locked = (ret == 0);
    }
    else if (storeBatch.locked) {
        fl.l_type = F_UNLCK;
        (void)fcntl(storeBatch.lockFd, F_SETLK, &fl);
        close(storeBatch.lockFd);
        storeBatch.locked = 0;
    }
#endif

    return ret;
}

/**
 * Check that a listed name is the basename of a store file. Lists hold
 * basenames so a recovery does not depend on how the directory was spelled.
 *
 * @param [in]  name  Name read from a batch list.
 * @return  1 when acceptable, 0 otherwise.
 */
static int wolfPKCS11_StoreBatchNameOk(const char* name)
{
    size_t len = XSTRLEN(name);
    size_t i;
    int ok;

    ok = len > 5 && XSTRNCMP(name, "wp11_", 5) == 0 &&
         storeBatch.dirLen + 1 + len < WP11_STORE_MAX_PATH;
    for (i = 0; ok && i < len; i++) {
        if (name[i] == '/' || name[i] == '\\')
            ok = 0;
    }

    return ok;
}

/**
 * Check that a final record name can be replaced by a rename.
 *
 * @param [in]  name  Final record name.
 * @return  1 when absent or a regular file, 0 otherwise.
 */
static int wolfPKCS11_StoreBatchReplaceable(const char* name)
{
#if defined(_WIN32) || defined(_MSC_VER)
    DWORD attrs = GetFileAttributesA(name);

    return attrs == INVALID_FILE_ATTRIBUTES ||
           (attrs & (FILE_ATTRIBUTE_DIRECTORY |
                     FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
#else
    struct stat st;

    if (lstat(name, &st) != 0)
        return errno == ENOENT;
    return S_ISREG(st.st_mode);
#endif
}

/**
 * Act on each staged record a batch list names: remove it, rename it into
 * place, or check that it can be renamed into place.
 *
 * @param [in]  listName  Intent or commit file.
 * @param [in]  mode      WP11_BATCH_DISCARD, WP11_BATCH_APPLY or
 *                        WP11_BATCH_CHECK.
 * @return  0 on success.
 * @return  READ_ONLY_E when the list is unreadable or malformed, or a record
 *          cannot be put in place. Discarding never fails.
 */
static int wolfPKCS11_StoreBatchApply(const char* listName, int mode)
{
    int ret = 0;
    XFILE list;
    XFILE staged;
    size_t len;
    size_t stagedLen;
    size_t i;
    const char* base;
    char line[WP11_STORE_MAX_PATH + 2];
    char finalName[WP11_STORE_MAX_PATH];
    char stagedName[WP11_STORE_STAGED_MAX];

    list = XFOPEN(listName, "rb");
    if (list == XBADFILE)
        return (mode == WP11_BATCH_DISCARD) ? 0 : READ_ONLY_E;
    while (fgets(line, sizeof(line), list) != NULL) {
        len = XSTRLEN(line);
        /* The intent can end in a line a crash cut short; a marker cannot. */
        if (len == 0 || line[len - 1] != '\n') {
            if (mode != WP11_BATCH_DISCARD)
                ret = READ_ONLY_E;
            continue;
        }
        line[len - 1] = '\0';
        /* A list written with full paths is read by its basenames too. */
        base = line;
        for (i = 0; i + 1 < len; i++) {
            if (line[i] == '/' || line[i] == '\\')
                base = line + i + 1;
        }
        if (!wolfPKCS11_StoreBatchNameOk(base)) {
            if (mode != WP11_BATCH_DISCARD)
                ret = READ_ONLY_E;
            continue;
        }
        len = (size_t)XSNPRINTF(finalName, sizeof(finalName), "%s/%s",
            storeBatch.dir, base);
        stagedLen = sizeof(stagedName);
        if (len < sizeof(finalName)) {
            stagedLen = (size_t)XSNPRINTF(stagedName, sizeof(stagedName),
                "%s.new", finalName);
        }
        if (len >= sizeof(finalName) || stagedLen >= sizeof(stagedName)) {
            if (mode != WP11_BATCH_DISCARD)
                ret = READ_ONLY_E;
            continue;
        }
        if (mode == WP11_BATCH_DISCARD) {
            (void)remove(stagedName);
        }
        else if (mode == WP11_BATCH_CHECK) {
            if (!wolfPKCS11_StoreBatchReplaceable(finalName))
                ret = READ_ONLY_E;
        }
        else if (wolfPKCS11_StoreRename(stagedName, finalName) != 0) {
            /* Already renamed by an earlier, interrupted roll forward. */
            staged = XFOPEN(stagedName, "rb");
            if (staged != XBADFILE) {
                XFCLOSE(staged);
                ret = READ_ONLY_E;
            }
        }
    }
    if (ferror(list) && mode != WP11_BATCH_DISCARD)
        ret = READ_ONLY_E;
    XFCLOSE(list);

    return ret;
}

/**
 * Finish a store pass that reached its commit point, or drop one that did
 * not. Caller holds the batch locks and has set the batch names.
 *
 * @return  0 on success.
 * @return  READ_ONLY_E when a committed pass could not be finished, or the
 *          marker cannot be opened; the marker is kept so a later attempt
 *          can finish it.
 */
static int wolfPKCS11_StoreBatchRecover(void)
{
    int ret = 0;
    XFILE marker;

    errno = 0;
    marker = XFOPEN(storeBatch.commitName, "rb");
    if (marker != XBADFILE) {
        XFCLOSE(marker);
        ret = wolfPKCS11_StoreBatchApply(storeBatch.commitName,
            WP11_BATCH_APPLY);
        /* The marker outlives the records it names until they are durable. */
        if (ret == 0)
            ret = wolfPKCS11_StoreSyncDir(storeBatch.dir, 0);
        if (ret == 0)
            (void)remove(storeBatch.commitName);
    }
    else if (errno == ENOENT) {
        (void)wolfPKCS11_StoreBatchApply(storeBatch.intentName,
            WP11_BATCH_DISCARD);
        (void)remove(storeBatch.intentName);
    }
    else {
        ret = READ_ONLY_E;
    }

    return ret;
}

/**
 * Read the count of committed store passes and the flags kept after it.
 * Caller holds the lock file.
 *
 * @param [out]  gen    Count of passes, 0 when none was written.
 * @param [out]  flags  WP11_BATCH_PURGE when set. May be NULL.
 * @return  0 on success.
 * @return  READ_ONLY_E when the count file cannot be read.
 */
static int wolfPKCS11_StoreBatchGen(word64* gen, byte* flags)
{
    byte buf[WP11_BATCH_GEN_SZ + 1];
    size_t got;
    int i;
    XFILE f;

    *gen = 0;
    if (flags != NULL)
        *flags = 0;
    errno = 0;
    f = XFOPEN(storeBatch.genName, "rb");
    if (f == XBADFILE)
        return (errno == ENOENT) ? 0 : READ_ONLY_E;
    got = XFREAD(buf, 1, sizeof(buf), f);
    XFCLOSE(f);
    if (got != WP11_BATCH_GEN_SZ)
        return READ_ONLY_E;
    for (i = 0; i < (int)sizeof(word64); i++)
        *gen = (*gen << 8) | buf[i];
    if (flags != NULL)
        *flags = buf[sizeof(word64)];
    return 0;
}

/**
 * Write the count of committed store passes and the flags durably. Caller
 * holds the lock file.
 *
 * @param [in]  gen    Count of passes.
 * @param [in]  flags  WP11_BATCH_* flags.
 * @return  0 on success.
 * @return  READ_ONLY_E when the count file cannot be written.
 */
static int wolfPKCS11_StoreBatchSetGen(word64 gen, byte flags)
{
    int ret;
    byte buf[WP11_BATCH_GEN_SZ];
    int i;
    WP11_FileStoreCtx ctx;

    for (i = (int)sizeof(word64) - 1; i >= 0; i--) {
        buf[i] = (byte)gen;
        gen >>= 8;
    }
    buf[sizeof(word64)] = flags;
    XMEMSET(&ctx, 0, sizeof(ctx));
    ctx.file = XBADFILE;
    if (XSTRLEN(storeBatch.genName) >= sizeof(ctx.final_name))
        return READ_ONLY_E;
    XSTRNCPY(ctx.final_name, storeBatch.genName, sizeof(ctx.final_name));
    ret = wolfPKCS11_StoreCreateTempFile(&ctx, storeBatch.dir);
    if (ret == 0 && XFWRITE(buf, 1, sizeof(buf), ctx.file) != sizeof(buf))
        ret = READ_ONLY_E;
    if (ret == 0)
        ret = wolfPKCS11_StoreSyncFile(ctx.file);
    if (ctx.file != XBADFILE && XFCLOSE(ctx.file) != 0)
        ret = READ_ONLY_E;
    if (ret == 0)
        ret = wolfPKCS11_StoreCommitTemp(&ctx);
    if (ret != 0)
        wolfPKCS11_StoreAbortTemp(&ctx);
    return ret;
}

/**
 * Bring the store for a token to a committed state before it is read. On
 * return the batch locks are held, so the token and object records read
 * until wolfPKCS11_StoreBatchRelease belong to one committed pass.
 *
 * @param [in]   tokenId  Id of token.
 * @param [out]  held     Slot whose batch locks are held, or NULL.
 * @return  0 on success.
 * @return  Other value when an interrupted pass could not be finished.
 */
static int wolfPKCS11_StoreBatchCheck(int tokenId, WP11_Slot** held)
{
    int ret = 0;
    XFILE marker;
    WP11_Slot* slot;

    *held = NULL;
#ifndef WOLFPKCS11_NO_ENV
    /* Storage is turned off, so nothing is read and nothing is finished. */
    if (XGETENV("WOLFPKCS11_NO_STORE") != NULL)
        return 0;
#endif
    if (WP11_Slot_Get((CK_SLOT_ID)tokenId, &slot) != 0)
        return 0;
    WP11_Lock_LockRW(&slot->storeLock);
    *held = slot;
    storeBatch.absent = 0;
    if (wolfPKCS11_StoreBatchNames(tokenId) == 0) {
        if (wolfPKCS11_StoreBatchLockFile(1) == 0) {
            ret = wolfPKCS11_StoreBatchRecover();
        }
        else if (wolfPKCS11_StoreValidateDir(storeBatch.dir) ==
                NOT_AVAILABLE_E) {
            storeBatch.absent = 1;
        }
        else {
            /* A committed pass that cannot be finished must not be read. */
            errno = 0;
            marker = XFOPEN(storeBatch.commitName, "rb");
            if (marker != XBADFILE) {
                XFCLOSE(marker);
                ret = READ_ONLY_E;
            }
            else if (errno != ENOENT) {
                ret = READ_ONLY_E;
            }
        }
    }

    return ret;
}

/**
 * Release the batch locks held since wolfPKCS11_StoreBatchCheck.
 *
 * @param [in]  held  Slot returned by wolfPKCS11_StoreBatchCheck.
 */
static void wolfPKCS11_StoreBatchRelease(WP11_Slot* held)
{
    if (held != NULL) {
        (void)wolfPKCS11_StoreBatchLockFile(0);
        WP11_Lock_UnlockRW(&held->storeLock);
    }
}

/**
 * Read the count of committed store passes while the lock file is held.
 *
 * @param [in]   held   Slot returned by wolfPKCS11_StoreBatchCheck.
 * @param [out]  gen    Count of passes.
 * @param [out]  flags  WP11_BATCH_* flags. May be NULL.
 * @return  0 on success.
 * @return  READ_ONLY_E when the lock file is not held or the count cannot be
 *          read.
 */
static int wolfPKCS11_StoreBatchHeldGen(WP11_Slot* held, word64* gen,
    byte* flags)
{
    /* No pass has committed to a store that does not exist yet. */
    if (held != NULL && storeBatch.absent) {
        *gen = 0;
        if (flags != NULL)
            *flags = 0;
        return 0;
    }
    if (held == NULL || !storeBatch.locked)
        return READ_ONLY_E;
    return wolfPKCS11_StoreBatchGen(gen, flags);
}

/**
 * Record the outcome of a purge in the count file: clear the pending purge
 * once the removals are durable, or note that it failed. Caller holds the
 * lock file.
 *
 * @param [in]  removed  1 when every record was removed, 0 otherwise.
 * @return  0 on success.
 * @return  READ_ONLY_E when the count file cannot be read or written.
 * @return  Other value when the store directory cannot be synced.
 */
static int wolfPKCS11_StoreBatchPurgeDone(int removed)
{
    int ret = 0;
    word64 gen = 0;
    byte flags = 0;

    if (removed)
        ret = wolfPKCS11_StoreSyncDir(storeBatch.dir, 0);
    if (ret == 0)
        ret = wolfPKCS11_StoreBatchGen(&gen, &flags);
    if (ret == 0 && removed && (flags & WP11_BATCH_PURGE)) {
        ret = wolfPKCS11_StoreBatchSetGen(gen,
            flags & ~(WP11_BATCH_PURGE | WP11_BATCH_PURGE_FAILED));
    }
    else if (ret == 0 && !removed && !(flags & WP11_BATCH_PURGE_FAILED)) {
        ret = wolfPKCS11_StoreBatchSetGen(gen, flags | WP11_BATCH_PURGE_FAILED);
    }
    return ret;
}

/**
 * Check whether a store pass committed since the token read the count.
 *
 * @param [in]  token  Token object.
 * @param [in]  gen    Count of passes on storage.
 * @return  1 when the count moved or was never read, 0 otherwise.
 */
static int wp11_Token_GenMoved(WP11_Token* token, word64 gen)
{
    return !token->storeGenKnown || token->storeGen != gen;
}

/**
 * Start a store pass: records closed from now on are staged, not committed.
 * On success the batch locks are held until wolfPKCS11_StoreBatchEnd. When
 * the pass cannot start, nothing is written and the error is returned.
 *
 * @param [in]  tokenId  Id of token being stored.
 * @return  0 on success.
 * @return  Other value when an interrupted pass could not be finished.
 */
static int wolfPKCS11_StoreBatchBegin(int tokenId)
{
    int ret = 0;
#ifndef WOLFPKCS11_NO_ENV
    const char* str;
#endif
#if defined(_WIN32) || defined(_MSC_VER)
    HANDLE h;
#endif
    int fd;
    WP11_Slot* slot;

#ifndef WOLFPKCS11_NO_ENV
    /* Storage is turned off, so the pass writes nothing. */
    str = XGETENV("WOLFPKCS11_NO_STORE");
    if (str != NULL)
        return 0;
#endif
    if (WP11_Slot_Get((CK_SLOT_ID)tokenId, &slot) != 0)
        return BAD_FUNC_ARG;
    /* The batch state is only written while the store lock is held. */
    WP11_Lock_LockRW(&slot->storeLock);
    storeBatch.slot = slot;
    ret = wolfPKCS11_StoreBatchNames(tokenId);
    if (ret == 0)
        ret = wolfPKCS11_StoreEnsureDir(storeBatch.dir);
    if (ret == 0)
        ret = wolfPKCS11_StoreBatchLockFile(1);
    if (ret == 0)
        ret = wolfPKCS11_StoreBatchRecover();
    if (ret == 0)
        ret = wolfPKCS11_StoreBatchGen(&storeBatch.gen, &storeBatch.genFlags);
    storeBatch.genToken = NULL;
    if (ret == 0) {
    #if defined(_WIN32) || defined(_MSC_VER)
        /* Create afresh without following a link planted at the name. */
        (void)DeleteFileA(storeBatch.intentName);
        h = CreateFileA(storeBatch.intentName, GENERIC_WRITE, 0, NULL,
            CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            NULL);
        fd = (h != INVALID_HANDLE_VALUE) ?
            _open_osfhandle((intptr_t)h, _O_WRONLY | _O_BINARY) : -1;
        if (h != INVALID_HANDLE_VALUE && fd < 0)
            CloseHandle(h);
        storeBatch.intent = (fd >= 0) ? _fdopen(fd, "wb") : XBADFILE;
        if (fd >= 0 && storeBatch.intent == XBADFILE)
            _close(fd);
    #else
        fd = open(storeBatch.intentName,
            O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, S_IRUSR | S_IWUSR);
        storeBatch.intent = (fd >= 0) ? fdopen(fd, "wb") : XBADFILE;
        if (fd >= 0 && storeBatch.intent == XBADFILE)
            close(fd);
    #endif
        if (storeBatch.intent == XBADFILE)
            ret = READ_ONLY_E;
    }
    if (ret == 0) {
        storeBatch.active = 1;
        storeBatch.failed = 0;
    }
    else {
        (void)wolfPKCS11_StoreBatchLockFile(0);
        storeBatch.slot = NULL;
        WP11_Lock_UnlockRW(&slot->storeLock);
    }

    return ret;
}

/**
 * Stage a written record as "<name>.new" and list its basename in the intent
 * file. The record must be in the store directory of the pass.
 *
 * @param [in, out]  ctx  File store context with a written temporary file.
 * @return  0 on success.
 * @return  READ_ONLY_E when the record could not be staged.
 */
static int wolfPKCS11_StoreStageTemp(WP11_FileStoreCtx* ctx)
{
    int ret = 0;
    int len;
    const char* base;
    char stagedName[WP11_STORE_STAGED_MAX];

    base = ctx->final_name + storeBatch.dirLen + 1;
    if (XSTRNCMP(ctx->final_name, storeBatch.dir, storeBatch.dirLen) != 0 ||
            ctx->final_name[storeBatch.dirLen] != '/' ||
            !wolfPKCS11_StoreBatchNameOk(base)) {
        ret = READ_ONLY_E;
    }
    if (ret == 0) {
        len = XSNPRINTF(stagedName, sizeof(stagedName), "%s.new",
            ctx->final_name);
        if (len <= 0 || len >= (int)sizeof(stagedName))
            ret = READ_ONLY_E;
    }
    if (ret == 0)
        ret = wolfPKCS11_StoreRename(ctx->temp_name, stagedName);
    if (ret == 0) {
        ctx->has_temp = 0;
        if (fputs(base, storeBatch.intent) < 0 ||
                fputc('\n', storeBatch.intent) == EOF ||
                fflush(storeBatch.intent) != 0) {
            ret = READ_ONLY_E;
        }
    }

    return ret;
}

/**
 * Remove the copy of a record staged by a store pass that did not finish.
 *
 * @param [in]  finalName  Name of the record.
 */
static void wolfPKCS11_StoreDropStaged(const char* finalName)
{
    char stagedName[WP11_STORE_STAGED_MAX];
    int len;

    len = XSNPRINTF(stagedName, sizeof(stagedName), "%s.new", finalName);
    if (len > 0 && len < (int)sizeof(stagedName))
        (void)remove(stagedName);
}

/**
 * End a store pass. When committing, the intent becomes the commit marker and
 * the staged records are renamed into place; otherwise they are removed.
 * Once the marker exists the pass is committed and reported as such, and any
 * record left unrenamed is finished by the next store or load.
 * Releases the batch locks taken by wolfPKCS11_StoreBatchBegin, unless held
 * is given and the pass committed.
 *
 * @param [in]   commit  1 when every record of the pass was written.
 * @param [out]  held    When not NULL, slot whose batch locks are kept after
 *                       a committed pass, for wolfPKCS11_StoreBatchRelease.
 * @return  0 when the pass is committed or there was nothing to commit.
 * @return  READ_ONLY_E when the pass was not committed.
 */
static int wolfPKCS11_StoreBatchEnd(int commit, WP11_Slot** held)
{
    int ret = 0;
    int hold = 0;
    int bumped = 0;
    byte flags;
    WP11_Slot* slot;

    if (held != NULL)
        *held = NULL;
    if (storeBatch.active) {
        storeBatch.active = 0;
        if (commit && wolfPKCS11_StoreSyncFile(storeBatch.intent) != 0)
            storeBatch.failed = 1;
        if (XFCLOSE(storeBatch.intent) != 0)
            storeBatch.failed = 1;
        storeBatch.intent = XBADFILE;
        if (storeBatch.failed)
            ret = READ_ONLY_E;
        if (ret == 0 && commit) {
            ret = wolfPKCS11_StoreBatchApply(storeBatch.intentName,
                WP11_BATCH_CHECK);
        }
        /* The staged records must be durable before the marker can be. */
        if (ret == 0 && commit)
            ret = wolfPKCS11_StoreSyncDir(storeBatch.dir, 0);
        /* Written before the marker so a committed pass is always counted. */
        if (ret == 0 && commit && storeBatch.genToken != NULL) {
            bumped = 1;
            flags = storeBatch.genFlags;
            /* A new reset's purge has not been tried yet. */
            if (storeBatch.genToken->storeReset)
                flags &= ~WP11_BATCH_PURGE_FAILED;
            if (storeBatch.genToken->storePurge)
                flags |= WP11_BATCH_PURGE;
            ret = wolfPKCS11_StoreBatchSetGen(storeBatch.gen + 1, flags);
        }
        if (ret == 0 && commit) {
            ret = wolfPKCS11_StoreRename(storeBatch.intentName,
                storeBatch.commitName);
        }
        if (ret == 0 && commit) {
            (void)wolfPKCS11_StoreSyncDir(storeBatch.dir, 0);
            if (wolfPKCS11_StoreBatchApply(storeBatch.commitName,
                    WP11_BATCH_APPLY) == 0 &&
                    wolfPKCS11_StoreSyncDir(storeBatch.dir, 0) == 0) {
                (void)remove(storeBatch.commitName);
            }
            if (bumped) {
                storeBatch.genToken->storeGen = storeBatch.gen + 1;
                storeBatch.genToken->storeGenKnown = 1;
                storeBatch.genToken->storeGenAdopt = 0;
                storeBatch.genToken->storeReset = 0;
            }
        }
        else {
            (void)wolfPKCS11_StoreBatchApply(storeBatch.intentName,
                WP11_BATCH_DISCARD);
            (void)remove(storeBatch.intentName);
            if (bumped && wolfPKCS11_StoreBatchSetGen(storeBatch.gen,
                    storeBatch.genFlags) != 0) {
                storeBatch.genToken->storeGen = storeBatch.gen + 1;
            }
        }
        storeBatch.genToken = NULL;
        hold = (held != NULL && ret == 0 && commit);
        if (!hold)
            (void)wolfPKCS11_StoreBatchLockFile(0);
    }
    slot = storeBatch.slot;
    if (slot != NULL) {
        storeBatch.slot = NULL;
        if (hold)
            *held = slot;
        else
            WP11_Lock_UnlockRW(&slot->storeLock);
    }

    return ret;
}
#endif

int wolfPKCS11_Store_Remove(int type, CK_ULONG id1, CK_ULONG id2)
{
    int ret;
#ifndef WOLFPKCS11_NO_ENV
    const char* str = NULL;
#endif
#ifdef WOLFPKCS11_TPM_STORE
    WP11_TpmStore* tpmStore = &tpmStores[0];
    word32 nvIndex;
    WOLFTPM2_HANDLE parent;
#else
    char name[WP11_STORE_MAX_PATH] = "\0";
#endif

#ifdef WOLFPKCS11_DEBUG_STORE
    printf("Store remove: Type %d, id1 %ld, id2 %ld\n", type, id1, id2);
#endif

#ifndef WOLFPKCS11_NO_ENV
    str = XGETENV("WOLFPKCS11_NO_STORE");
    if (str != NULL) {
        return NOT_AVAILABLE_E;
    }
#endif

#ifdef WOLFPKCS11_TPM_STORE
    /* get unique handle */
    nvIndex = wolfPKCS11_Store_Handle(type, id1, id2);

    XMEMSET(&parent, 0, sizeof(parent));
    parent.hndl = WOLFPKCS11_TPM_AUTH_TYPE;
    ret = wolfTPM2_NVDeleteAuth(tpmStore->dev, &parent, nvIndex);
    /* TPM_RC_HANDLE carries the handle number: nothing is stored there. */
    if (ret > 0 && (ret & (RC_FMT1 | 0x3F)) == TPM_RC_HANDLE) {
        ret = 0;
    }
    else if (ret != 0) {
        printf("Error %d (%s) removing NV handle 0x%x: \n",
            ret, wolfTPM2_GetRCString(ret), nvIndex);
        /* Callers take a negative value as failure, not a TPM RC. */
        ret = WC_HW_E;
    }
#else
    /* remove file */
    ret = wolfPKCS11_Store_Name(type, id1, id2, name, sizeof(name));
    if (ret > 0 && ret < (int)sizeof(name)) {
        ret = remove(name);
        if (ret < 0 && errno == ENOENT) {
            /* Nothing was stored, so nothing is left behind. */
            ret = 0;
        }
        if (ret < 0) {
            printf("remove(%s) failed: %d\n", name, ret);
        }
    }
#endif
    return ret;
}

#ifdef DEBUG_WOLFPKCS11
static int wp11_storeReadFailAfter = -1;

/**
 * Test hook: make one store read or record open fail with an I/O error,
 * after the given number of them succeed.
 *
 * @param  reads  [in]  Reads to allow first, or -1 to disable the hook.
 * @return  Reads still allowed before this call, or -1 when the armed read
 *          failure happened or none was armed.
 */
WP11_API int WP11_Test_StoreReadFailAfter(int reads)
{
    int left = wp11_storeReadFailAfter;

    wp11_storeReadFailAfter = reads;
    return left;
}

/* Returns 1 when the armed store read failure is due. */
static int wp11_StoreReadFailNow(void)
{
    return wp11_storeReadFailAfter >= 0 && wp11_storeReadFailAfter-- == 0;
}
#endif

/**
 * Opens access to location to read/write token data.
 *
 * @param [in]   type   Type of data to be stored. See WOLFPKCS11_STORE_*.
 * @param [in]   id1    Numeric identifier 1.
 * @param [in]   id2    Numeric identifier 2.
 * @param [in]   read   1 when opening for read and 0 for write.
 * @param [in]   variableSz additional size needed for type (needed on write)
 * @param [out]  store  Returns file pointer.
 * @return  0 on success.
 * @return  NOT_AVAILABLE_E when data not available.
 * @return  Other value to indicate failure.
 */
int wolfPKCS11_Store_OpenSz(int type, CK_ULONG id1, CK_ULONG id2, int read,
    int variableSz, void** store)
{
    int ret = 0;
#ifndef WOLFPKCS11_NO_ENV
    const char* str = NULL;
#endif
#ifdef WOLFPKCS11_TPM_STORE
    WP11_Slot* slot = &slotList[0];
    WP11_TpmStore* tpmStore = &tpmStores[0];
    word32 nvIndex;
    int maxSz;
#else
    WP11_FileStoreCtx* ctx = NULL;
    char name[WP11_STORE_MAX_PATH] = "\0";
#endif

#ifdef WOLFPKCS11_DEBUG_STORE
    printf("Store open: Type %d, id1 %ld, id2 %ld, read %d, variableSz %d\n",
        type, id1, id2, read, variableSz);
#endif

#ifndef WOLFPKCS11_NO_ENV
    str = XGETENV("WOLFPKCS11_NO_STORE");
    if (str != NULL) {
        return NOT_AVAILABLE_E;
    }
#endif

#ifdef WOLFPKCS11_TPM_STORE
    XMEMSET(tpmStore, 0, sizeof(*tpmStore));
    tpmStore->dev = &slot->tpmDev;

    /* Build unique handle */
    nvIndex = wolfPKCS11_Store_Handle(type, id1, id2);

    maxSz = wolfPKCS11_Store_GetMaxSize(type, variableSz);
    if (maxSz <= 0) {
        ret = NOT_AVAILABLE_E;
    }
    if (ret == 0 && read) {
        /* Try and open handle */
        ret = wolfTPM2_NVOpen(tpmStore->dev, &tpmStore->nv, nvIndex, NULL, 0);
    #ifdef DEBUG_WOLFPKCS11
        if (tpmStoreOpenRc != 0)
            ret = tpmStoreOpenRc;
        else if (ret == 0 && wp11_StoreReadFailNow())
            ret = TPM_RC_FAILURE;
    #endif
        if (ret != 0) {
            /* Only an NV index that does not exist is a missing record. */
            ret = ((ret & RC_MAX_FMT1) == TPM_RC_HANDLE) ? NOT_AVAILABLE_E :
                READ_ONLY_E;
        }
    }
    else if (ret == 0 && tpmNvIndexMax != 0 && (word32)maxSz > tpmNvIndexMax) {
        /* Too big for one NV index: refuse it before anything is written. */
        printf("Store record of %d bytes exceeds the TPM NV index limit of "
            "%u\n", maxSz, (unsigned int)tpmNvIndexMax);
        ret = BUFFER_E;
    }
    else if (ret == 0) {
    #ifdef DEBUG_WOLFPKCS11
        if (tpmStoreShortBy > 0 && maxSz > tpmStoreShortBy)
            maxSz -= tpmStoreShortBy;
    #endif
        /* Stage the record in its own context, NV is only touched on commit */
        tpmStore = (WP11_TpmStore*)XMALLOC(sizeof(*tpmStore) + (size_t)maxSz,
            NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (tpmStore == NULL) {
            ret = MEMORY_E;
        }
        else {
            XMEMSET(tpmStore, 0, sizeof(*tpmStore));
            tpmStore->dev = &slot->tpmDev;
            tpmStore->buf = (byte*)(tpmStore + 1);
            tpmStore->bufSz = (word32)maxSz;
            tpmStore->nvIndex = nvIndex;
        }
    }
    if (ret == 0) {
        /* place handle into pointer */
        *store = tpmStore;
    }
    #ifdef WOLFPKCS11_DEBUG_STORE
    printf("Store Open %p: ret %d, max size %d, handle 0x%x\n",
        *store, ret, maxSz, nvIndex);
    #endif

#else
    /* build filename */
    ret = wolfPKCS11_Store_Name(type, id1, id2, name, sizeof(name));

    if (ret > 0 && ret < (int)sizeof(name)) {
        ret = 0;
    }
    else {
        ret = -1;
    }

    if (ret == 0) {
        ctx = (WP11_FileStoreCtx*)XMALLOC(sizeof(*ctx), NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
        if (ctx == NULL) {
            ret = MEMORY_E;
        }
    }

    if (ret == 0) {
        char dirPath[WP11_STORE_MAX_PATH];
        const char* lastSlash = NULL;
        size_t nameLen = XSTRLEN(name);
        size_t i;

        XMEMSET(ctx, 0, sizeof(*ctx));
        ctx->file = XBADFILE;
        ctx->is_write = (read == 0);

        {
            size_t finalLen = XSTRLEN(name);
            if (finalLen >= sizeof(ctx->final_name)) {
                ret = READ_ONLY_E;
            }
            else {
                XMEMCPY(ctx->final_name, name, finalLen + 1);
            }
        }

        if (ret == 0 && read) {
            errno = 0;
            ctx->file = XFOPEN(name, "rb");
            if (ctx->file == NULL) {
                ret = (errno == ENOENT) ? NOT_AVAILABLE_E : READ_ONLY_E;
            }
        #ifdef DEBUG_WOLFPKCS11
            else if (wp11_StoreReadFailNow()) {
                /* Test hook: the open fails. */
                XFCLOSE(ctx->file);
                ctx->file = NULL;
                ret = READ_ONLY_E;
            }
        #endif
        }
        else if (ret == 0) {
            for (i = 0; i < nameLen; i++) {
                if (name[i] == '/' || name[i] == '\\') {
                    lastSlash = &name[i];
                }
            }

            if (lastSlash == NULL) {
                ret = READ_ONLY_E;
            }
            else {
                int dirLen = (int)(lastSlash - name);

                if (dirLen <= 0 || dirLen >= (int)sizeof(dirPath)) {
                    ret = READ_ONLY_E;
                }
                else {
                    XMEMCPY(dirPath, name, dirLen);
                    dirPath[dirLen] = '\0';

                    ret = wolfPKCS11_StoreEnsureDir(dirPath);
                    if (ret == 0) {
                        ret = wolfPKCS11_StoreCreateTempFile(ctx, dirPath);
                    }
                }
            }
        }
    }

    if (ret == 0 && (ctx->file == NULL || ctx->file == XBADFILE)) {
        ret = READ_ONLY_E;
    }

    if (ret == 0) {
        *store = ctx;
    }
    else if (ctx != NULL) {
        if (ctx->file != NULL && ctx->file != XBADFILE) {
            XFCLOSE(ctx->file);
        }
        if (ctx->has_temp) {
            wolfPKCS11_StoreAbortTemp(ctx);
        }
        XFREE(ctx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        ctx = NULL;
    }

    (void)variableSz; /* not used in file-backed storage */
    #ifdef WOLFPKCS11_DEBUG_STORE
    printf("Store Open %p: ret %d, name %s\n", (ret == 0) ? *store : NULL, ret, name);
    #endif
#endif
    return ret;
}

/**
 * Opens access to location to read/write token data.
 *
 * @param [in]   type   Type of data to be stored. See WOLFPKCS11_STORE_*.
 * @param [in]   id1    Numeric identifier 1.
 * @param [in]   id2    Numeric identifier 2.
 * @param [in]   read   1 when opening for read and 0 for write.
 * @param [out]  store  Returns file pointer.
 * @return  0 on success.
 * @return  NOT_AVAILABLE_E when data not available.
 * @return  Other value to indicate failure.
 */
int wolfPKCS11_Store_Open(int type, CK_ULONG id1, CK_ULONG id2, int read,
    void** store)
{
    return wolfPKCS11_Store_OpenSz(type, id1, id2, read, 0, store);
}

#ifdef WOLFPKCS11_TPM_STORE
/**
 * Writes the staged record to its NV index, growing the index when needed.
 *
 * @param [in]  tpmStore  TPM store context holding the staged record.
 * @return  0 on success.
 * @return  FIND_FULL_E when the TPM has no room for the NV index.
 * @return  WC_HW_E when the TPM reports another error.
 * @return  Other negative value when the record could not be written.
 */
static int wolfPKCS11_Store_TpmCommit(WP11_TpmStore* tpmStore)
{
    int ret;
    int create = 0;
    word32 nvAttributes = 0;
    word32 readSz;
    WOLFTPM2_HANDLE parent;
    TPMS_NV_PUBLIC nvPublic;

    XMEMSET(&parent, 0, sizeof(parent));
    XMEMSET(&nvPublic, 0, sizeof(nvPublic));
    parent.hndl = WOLFPKCS11_TPM_AUTH_TYPE;

    ret = wolfTPM2_GetNvAttributesTemplate(parent.hndl, &nvAttributes);
    if (ret == 0 && wolfTPM2_NVReadPublic(tpmStore->dev, tpmStore->nvIndex,
            &nvPublic) != 0) {
        /* No NV index holds this record yet. */
        create = 1;
    }
    else if (ret == 0 && nvPublic.dataSize < tpmStore->bufSz) {
        /* NV is not large enough, delete and re-create */
        printf("Expanding TPM NV Handle 0x%x: %d -> %d\n",
            tpmStore->nvIndex, (int)nvPublic.dataSize, (int)tpmStore->bufSz);
        create = 1;
        if (tpmStore->offset == 0) {
            /* Nothing staged, so carry the stored record into the new index */
            ret = wolfTPM2_NVOpen(tpmStore->dev, &tpmStore->nv,
                tpmStore->nvIndex, NULL, 0);
            if (ret == 0) {
                ret = wolfTPM2_SetAuthHandle(tpmStore->dev, 0,
                    &tpmStore->nv.handle);
            }
            if (ret == 0) {
                readSz = nvPublic.dataSize;
                ret = wolfTPM2_NVReadAuth(tpmStore->dev, &tpmStore->nv,
                    tpmStore->nvIndex, tpmStore->buf, &readSz, 0);
                if (ret == 0)
                    tpmStore->offset = readSz;
            }
            if (ret == TPM_RC_NV_UNINITIALIZED)
                ret = 0;
        }
        if (ret == 0) {
            ret = wolfTPM2_NVDeleteAuth(tpmStore->dev, &parent,
                tpmStore->nvIndex);
            if (ret != 0) {
                printf("Error %d (%s) removing NV handle 0x%x: \n",
                    ret, wolfTPM2_GetRCString(ret), tpmStore->nvIndex);
            }
        }
    }

    if (ret == 0 && create) {
        ret = wolfTPM2_NVCreateAuth(tpmStore->dev, &parent, &tpmStore->nv,
            tpmStore->nvIndex, nvAttributes, tpmStore->bufSz, NULL, 0);
    }
    else if (ret == 0 && tpmStore->offset > 0) {
        ret = wolfTPM2_NVOpen(tpmStore->dev, &tpmStore->nv, tpmStore->nvIndex,
            NULL, 0);
    }
    if (ret == 0 && tpmStore->offset > 0) {
        /* wolfTPM splits this into as few maximum sized NV writes as fit */
        ret = wolfTPM2_NVWriteAuth(tpmStore->dev, &tpmStore->nv,
            tpmStore->nv.handle.hndl, tpmStore->buf, tpmStore->offset, 0);
    }
    /* Callers only treat a negative value as a failure. */
    if (ret == TPM_RC_NV_SPACE)
        ret = FIND_FULL_E;
    else if (ret > 0)
        ret = WC_HW_E;
    return ret;
}
#endif

/**
 * Closes access to location being read or written.
 * Any dynamic memory associated with the store is freed here.
 *
 * @param [in]  store   Context for operation.
 * @param [in]  commit  1 to commit written data and 0 to discard it.
 * @return  0 on success.
 * @return  Other value when written data could not be committed.
 */
int wolfPKCS11_Store_CloseCommit(void* store, int commit)
{
    int ret = 0;
#ifdef WOLFPKCS11_TPM_STORE
    WP11_TpmStore* tpmStore = (WP11_TpmStore*)store;
    size_t ctxSz;
#else
    WP11_FileStoreCtx* ctx = (WP11_FileStoreCtx*)store;
#endif

#ifdef WOLFPKCS11_DEBUG_STORE
    printf("Store close: %p\n", store);
#endif

#ifdef WOLFPKCS11_TPM_STORE
    if (tpmStore != NULL && tpmStore->buf != NULL) {
        if (tpmStore->writeFailed) {
            ret = BUFFER_E;
        }
        else if (commit) {
            ret = wolfPKCS11_Store_TpmCommit(tpmStore);
        }
        ctxSz = sizeof(*tpmStore) + tpmStore->bufSz;
        wc_ForceZero(tpmStore, ctxSz);
        XFREE(tpmStore, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#else
    if (ctx != NULL) {
        int commitRet = 0;
    #ifdef WP11_STORE_BATCH
        int staged = 0;
    #endif

        if (ctx->file != XBADFILE && ctx->file != NULL) {
            if (ctx->is_write && commit &&
                    wolfPKCS11_StoreSyncFile(ctx->file) != 0) {
                commit = 0;
                ret = BUFFER_E;
            }
        #if defined(DEBUG_WOLFPKCS11) && !defined(_WIN32) && !defined(_MSC_VER)
            if (ctx->is_write && wp11_storeCloseFailAfter >= 0 &&
                    wp11_storeCloseFailAfter-- == 0) {
                /* Test hook: with the descriptor gone the close fails. */
                (void)close(fileno(ctx->file));
            }
        #endif
            if (XFCLOSE(ctx->file) != 0 && ctx->is_write) {
                commit = 0;
                ret = BUFFER_E;
            }
            ctx->file = XBADFILE;
        }

        if (ctx->is_write && ctx->has_temp && commit) {
        #ifdef WP11_STORE_BATCH
            staged = !ctx->durable && storeBatch.active;
            /* An unfinished pass would otherwise rename its older copy over
             * this one. */
            if (ctx->durable)
                wolfPKCS11_StoreDropStaged(ctx->final_name);
            if (staged)
                commitRet = wolfPKCS11_StoreStageTemp(ctx);
            else
        #endif
                commitRet = wolfPKCS11_StoreCommitTemp(ctx);
            ret = commitRet;
            if (commitRet != 0) {
            #ifdef WP11_STORE_BATCH
                if (staged)
                    storeBatch.failed = 1;
            #endif
                wolfPKCS11_StoreAbortTemp(ctx);
#ifdef WOLFPKCS11_DEBUG_STORE
                printf("Store commit failed for %s (ret %d)\n",
                    ctx->final_name, commitRet);
#endif
            }
        }
        else if (ctx->has_temp) {
            wolfPKCS11_StoreAbortTemp(ctx);
        }

        XMEMSET(ctx, 0, sizeof(*ctx));
        XFREE(ctx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif
    return ret;
}

/**
 * Closes access to location being read or written.
 * Any dynamic memory associated with the store is freed here.
 *
 * @param [in]  store  Context for operation.
 */
void wolfPKCS11_Store_Close(void* store)
{
    (void)wolfPKCS11_Store_CloseCommit(store, 1);
}

/**
 * Reads a specific number of bytes into buffer.
 *
 * @param [in]       store   Context for operation.
 * @param [in, out]  buffer  Buffer to hold data read.
 * @param [in]       len     Length of data required.
 * @return  Length of data read into buffer.
 * @return  -ve to indicate failure.
 */
int wolfPKCS11_Store_Read(void* store, unsigned char* buffer, int len)
{
    int ret = READ_ONLY_E;
#ifdef WOLFPKCS11_TPM_STORE
    WP11_TpmStore* tpmStore = (WP11_TpmStore*)store;
    word32 readSize;
#else
    WP11_FileStoreCtx* ctx = (WP11_FileStoreCtx*)store;
#endif

#ifdef WOLFPKCS11_DEBUG_STORE
    printf("Store %p read: buffer %p, len %d\n", store, buffer, len);
#endif
#ifdef WOLFPKCS11_TPM_STORE
    readSize = len;
    wolfTPM2_SetAuthHandle(tpmStore->dev, 0, &tpmStore->nv.handle);
    ret = wolfTPM2_NVReadAuth(tpmStore->dev, &tpmStore->nv,
        tpmStore->nv.handle.hndl, buffer, &readSize, tpmStore->offset);
#ifdef DEBUG_WOLFPKCS11
    if (wp11_StoreReadFailNow()) {
        /* Test hook: the TPM rejects a read parameter. */
        ret = TPM_RC_VALUE;
    }
#endif
    if (ret == 0) {
        tpmStore->offset += readSize;
        ret = readSize;
    }
    else {
        /* calling code expects BUFFER_E if the read is out of range */
        if (ret == TPM_RC_NV_RANGE)
            ret = BUFFER_E;
        else {
        #ifdef WOLFPKCS11_DEBUG_STORE
            printf("TPM NV Read Error 0x%x: %s\n", ret, wolfTPM2_GetRCString(ret));
        #endif
            ret = READ_ONLY_E;
        }
    }
#else
    if (ctx != NULL && ctx->file != XBADFILE && ctx->file != NULL) {
        ret = (int)XFREAD(buffer, 1, len, ctx->file);
    #ifdef XFERROR
        if (ret < len && XFERROR(ctx->file))
            ret = READ_ONLY_E;
    #else
        if (ret < len && ferror(ctx->file))
            ret = READ_ONLY_E;
    #endif
    #ifdef DEBUG_WOLFPKCS11
        if (wp11_StoreReadFailNow()) {
            /* Test hook: the read fails. */
            ret = READ_ONLY_E;
        }
    #endif
    }
#endif
    return ret;
}

#ifndef WOLFPKCS11_TPM_STORE
/**
 * Get the number of bytes left to read from a store file.
 *
 * @param [in]   store  Context for operation.
 * @param [out]  left   Number of bytes after the read position.
 * @return  0 on success.
 * @return  READ_ONLY_E when the position cannot be worked out or restored.
 */
static int wolfPKCS11_Store_Left(void* store, long* left)
{
    WP11_FileStoreCtx* ctx = (WP11_FileStoreCtx*)store;
    long pos = -1;
    long end = -1;

    /* stdio directly: the file store's handles are FILE* (see fdopen()). */
    if (ctx != NULL && ctx->file != XBADFILE && ctx->file != NULL) {
        pos = ftell(ctx->file);
        if (pos >= 0 && fseek(ctx->file, 0, SEEK_END) == 0)
            end = ftell(ctx->file);
        if (pos >= 0 && fseek(ctx->file, pos, SEEK_SET) != 0)
            end = -1;
    }
    if (pos < 0 || end < pos)
        return READ_ONLY_E;
    *left = end - pos;
    return 0;
}
#endif

/**
 * Writes a specific number of bytes from buffer.
 *
 * @param [in]  store   Context for operation.
 * @param [in]  buffer  Data to write.
 * @param [in]  len     Length of data to write.
 * @return  Length of data written into buffer.
 * @return  -ve to indicate failure.
 */
int wolfPKCS11_Store_Write(void* store, unsigned char* buffer, int len)
{
    int ret = BUFFER_E;
#ifdef WOLFPKCS11_TPM_STORE
    WP11_TpmStore* tpmStore = (WP11_TpmStore*)store;
#else
    WP11_FileStoreCtx* ctx = (WP11_FileStoreCtx*)store;
#endif

#ifdef WOLFPKCS11_DEBUG_STORE
    printf("Store %p write: buffer %p, len %d\n", store, buffer, len);
#endif

#ifdef WOLFPKCS11_TPM_STORE
    if (tpmStore != NULL) {
        if (tpmStore->buf == NULL || buffer == NULL || len < 0 ||
                (word32)len > tpmStore->bufSz - tpmStore->offset) {
            tpmStore->writeFailed = 1;
        }
        else {
            XMEMCPY(tpmStore->buf + tpmStore->offset, buffer, (size_t)len);
            tpmStore->offset += (word32)len;
            ret = len;
        }
    }
#else
    if (ctx != NULL && ctx->file != XBADFILE && ctx->file != NULL) {
        ret = (int)XFWRITE(buffer, 1, len, ctx->file);
        if (ret == len) {
           /* Ensure data makes it to storage. */
           (void)XFFLUSH(ctx->file);
        }
    }
#endif

    return ret;
}
#endif

#ifdef WOLFPKCS11_CUSTOM_STORE
/*
 * Maps a custom store's failure code to BUFFER_E.
 * The store's own code could otherwise read as another status, such as
 * PIN_INVALID_E.
 *
 * @param [in]  ret        Result of the store call.
 * @param [in]  keepNotAv  1 to keep NOT_AVAILABLE_E, which means the data is
 *                         not stored.
 * @return  0, or NOT_AVAILABLE_E when kept, as passed in.
 * @return  BUFFER_E for any other failure.
 */
static int wp11_storage_custom_ret(int ret, int keepNotAv)
{
    if (ret != 0 && (ret != NOT_AVAILABLE_E || !keepNotAv))
        ret = BUFFER_E;
    return ret;
}
#endif

/*
 * Opens access to location to read token data.
 *
 * @param [in]   type   Type of data to be stored. See WOLFPKCS11_STORE_*.
 * @param [in]   id1    Numeric identifier 1.
 * @param [in]   id2    Numeric identifier 2.
 * @param [in]   read   1 when opening for read and 0 for write.
 * @param [in]   variableSz additional size needed for type
 * @param [out]  store  Returns pointer to context data.
 * @return  0 on success.
 * @return  NOT_AVAILABLE_E when data not available.
 * @return  Other value to indicate failure.
 */
int wp11_storage_open_readonly(int type, CK_ULONG id1, CK_ULONG id2,
                               void** storage)
{
    int ret = wolfPKCS11_Store_Open(type, id1, id2, 1, storage);

#ifdef WOLFPKCS11_CUSTOM_STORE
    /* Not BUFFER_E: that reads as a missing or damaged stateful key record. */
    if (ret != 0 && ret != NOT_AVAILABLE_E)
        ret = WC_HW_E;
#endif
    return ret;
}

/*
 * Opens access to location to write token data.
 *
 * @param [in]   type   Type of data to be stored. See WOLFPKCS11_STORE_*.
 * @param [in]   id1    Numeric identifier 1.
 * @param [in]   id2    Numeric identifier 2.
 * @param [in]   variableSz additional size needed for type
 * @param [out]  store  Returns pointer to context data.
 * @return  0 on success.
 * @return  NOT_AVAILABLE_E when data not available.
 * @return  FIND_FULL_E when a custom store has no room for a new record.
 * @return  Other value to indicate failure.
 */
int wp11_storage_open(int type, CK_ULONG id1, CK_ULONG id2,
                      int variableSz, void** storage)
{
#ifdef WOLFPKCS11_TPM_STORE
    return wolfPKCS11_Store_OpenSz(type, id1, id2, 0, variableSz, storage);
#else
    int ret;

    (void)variableSz; /* not used */
    ret = wolfPKCS11_Store_Open(type, id1, id2, 0, storage);
#ifdef WOLFPKCS11_CUSTOM_STORE
    /* NOT_AVAILABLE_E fails too: it would read as storage turned off, and the
     * data would not be stored. */
    if (ret != FIND_FULL_E)
        ret = wp11_storage_custom_ret(ret, 0);
#endif
    return ret;
#endif
}

/* Whether the records written in one store pass commit together. */
int wp11_storage_atomic(void)
{
#ifdef WP11_STORE_BATCH
    return 1;
#else
    return 0;
#endif
}

int wp11_storage_remove(int type, CK_ULONG id1, CK_ULONG id2)
{
    int ret = wolfPKCS11_Store_Remove(type, id1, id2);

#ifdef WOLFPKCS11_CUSTOM_STORE
    /* NOT_AVAILABLE_E is kept: there was nothing to remove. */
    ret = wp11_storage_custom_ret(ret, 1);
#endif
    return ret;
}

/*
 * Closes access to location being read or written.
 * Any dynamic memory associated with the store is freed here.
 *
 * @param [in]  store  Context for operation.
 */
void wp11_storage_close(void* storage)
{
    wolfPKCS11_Store_Close(storage);
}

#if defined(WOLFPKCS11_STATEFUL_SIG_PRIVATE) && \
    (defined(WOLFPKCS11_TPM_STORE) || defined(WOLFPKCS11_CUSTOM_STORE))
/* These stores commit every write at close. */
void wp11_storage_set_durable(void* store, int durable)
{
    (void)store;
    (void)durable;
}
#endif

/*
 * Closes access to location being written, committing the data only when
 * writing succeeded.
 *
 * @param [in]  storage  Context for operation.
 * @param [in]  ret      Result of writing the data.
 * @return  ret when writing failed.
 * @return  Result of committing the data otherwise.
 */
int wp11_storage_close_write(void* storage, int ret)
{
#if defined(WOLFPKCS11_CUSTOM_STORE) && \
    !defined(WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT)
    /* The store cannot report a failed commit. */
    wolfPKCS11_Store_Close(storage);
#else
    int closeRet = wolfPKCS11_Store_CloseCommit(storage, ret == 0);

#ifdef WOLFPKCS11_CUSTOM_STORE
    /* Any failure means the data did not commit. A custom store's code could
     * otherwise read as NOT_AVAILABLE_E, which means storage is turned off. */
    if (closeRet != 0)
        closeRet = BUFFER_E;
#endif
    if (ret == 0)
        ret = closeRet;
#endif
    return ret;
}

/**
 * Get the number of bytes left to read, when the store can tell.
 *
 * @param [in]   storage  Context for operation.
 * @param [out]  left     Number of bytes left to read.
 * @return  0 on success.
 * @return  NOT_AVAILABLE_E when the store cannot tell.
 * @return  Other value on failure.
 */
static int wp11_storage_left(void* storage, long* left)
{
#if !defined(WOLFPKCS11_CUSTOM_STORE) && !defined(WOLFPKCS11_TPM_STORE)
    return wolfPKCS11_Store_Left(storage, left);
#else
    (void)storage;
    (void)left;
    return NOT_AVAILABLE_E;
#endif
}

#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
/**
 * Check that a durable write of a record can be committed.
 *
 * @param [in]  type  Type of data to be stored. See WOLFPKCS11_STORE_*.
 * @param [in]  id1   Numeric identifier 1.
 * @param [in]  id2   Numeric identifier 2.
 * @return  0 on success.
 * @return  READ_ONLY_E when the store directory cannot be flushed.
 */
int wp11_storage_check_durable(int type, CK_ULONG id1, CK_ULONG id2)
{
#if !defined(WOLFPKCS11_CUSTOM_STORE) && !defined(WOLFPKCS11_TPM_STORE)
    char name[WP11_STORE_MAX_PATH];

    if (wolfPKCS11_Store_Name(type, id1, id2, name, (int)sizeof(name)) <= 0)
        return READ_ONLY_E;
    return wolfPKCS11_StoreSyncParent(name, 1);
#else
    (void)type;
    (void)id1;
    (void)id2;
    return 0;
#endif
}
#endif

/**
 * Reads a specific number of bytes into buffer.
 *
 * @param [in]       store   Context for operation.
 * @param [in, out]  buffer  Buffer to hold data read.
 * @param [in]       len     Length of data required.
 * @return  0 on success.
 * @return  BUFFER_E when fewer than len bytes are left.
 * @return  Other -ve value when the store read fails.
 */
static int wp11_storage_read(void* storage, unsigned char* buffer, int len)
{
    int ret = 0;
    unsigned char* p = buffer;

    /* Keep reading until no data returned, error or full. */
    while (len > 0) {
        ret = wolfPKCS11_Store_Read(storage, p, len);
        if (ret <= 0) {
            break;
        }
        len -= ret;
        p += ret;
    }
    if (len == 0) {
        /* All read successfully. */
        ret = 0;
    }
    else if (ret == 0) {
        /* Failed to read all data. */
        ret = BUFFER_E;
    }
#ifdef WOLFPKCS11_CUSTOM_STORE
    else {
        /* A custom store's failure code could otherwise read as another
         * status, such as PIN_INVALID_E. Not BUFFER_E: loaders take that as
         * the end of a record in an older format. */
        ret = WC_HW_E;
    }
#endif

    return ret;
}

#ifdef DEBUG_WOLFPKCS11
static int storeWriteFailAfter = -1;
static int storeWriteFailOnce = 0;

/**
 * Test hook: make storage writes fail after a number of them succeed.
 * Exposed only in debug builds so a test can interrupt a record mid-write.
 *
 * @param  writes  [in]  Writes that succeed before every later write fails,
 *                       or -1 to stop failing writes.
 * @return  0 always.
 */
WP11_API int WP11_Test_StoreWriteFailAfter(int writes)
{
    storeWriteFailAfter = writes;
    storeWriteFailOnce = 0;
    return 0;
}

/**
 * Test hook: make one storage write fail after a number of them succeed.
 *
 * @param  writes  [in]  Writes that succeed before the one that fails.
 * @return  0 always.
 */
WP11_API int WP11_Test_StoreWriteFailOnce(int writes)
{
    storeWriteFailAfter = writes;
    storeWriteFailOnce = 1;
    return 0;
}
#endif

/**
 * Writes a specific number of bytes from buffer.
 *
 * @param [in]  store   Context for operation.
 * @param [in]  buffer  Data to write.
 * @param [in]  len     Length of data to write.
 * @return  0 on success.
 * @return  BUFFER_E to indicate failure.
 */
static int wp11_storage_write(void* storage, unsigned char* buffer, int len)
{
    int ret = 0;
    unsigned char* p = buffer;

#ifdef DEBUG_WOLFPKCS11
    if (storeWriteFailAfter == 0) {
        if (storeWriteFailOnce)
            storeWriteFailAfter = -1;
        return BUFFER_E;
    }
    if (storeWriteFailAfter > 0)
        storeWriteFailAfter--;
#endif

    /* Keep writing until no data written, error or all written. */
    while (len > 0) {
        ret = wolfPKCS11_Store_Write(storage, p, len);
        if (ret <= 0) {
            break;
        }
        len -= ret;
        p += ret;
    }
    if (len == 0) {
        /* All written successfully. */
        ret = 0;
    }
    else {
        /* Failed to write all data. A custom store's failure code could
         * otherwise read as another status, such as PIN_INVALID_E. */
        ret = BUFFER_E;
    }

    return ret;
}

/**
 * Read a boolean value.
 *
 * @param [in]       store  Context for operation.
 * @param [in, out]  val    Boolean value read.
 * @return  0 on success.
 * @return  BUFFER_E to indicate failure.
 */
static int wp11_storage_read_boolean(void* storage, byte* val)
{
    return wp11_storage_read(storage, val, sizeof(byte));
}

/**
 * Write a boolean value.
 *
 * @param [in]  store  Context for operation.
 * @param [in]  val    Boolean value to write.
 * @return  0 on success.
 * @return  BUFFER_E to indicate failure.
 */
static int wp11_storage_write_boolean(void* storage, byte val)
{
     return wp11_storage_write(storage, &val, sizeof(byte));
}

/**
 * Read an integer value.
 *
 * @param [in]       store  Context for operation.
 * @param [in, out]  val    Integer value read.
 * @return  0 on success.
 * @return  BUFFER_E to indicate failure.
 */
static int wp11_storage_read_int(void* storage, int* val)
{
    int ret;
    unsigned char num[sizeof(int)];
    int i;

    /* Read big-endian byte array. */
    ret = wp11_storage_read(storage, num, sizeof(num));
    if (ret == 0) {
        /* Convert to integer. */
        *val = num[0];
        for (i = 1; i < (int)sizeof(num); i++) {
            *val <<= 8;
            *val += num[i];
        }
    }

    return ret;
}

/**
 * Write an integer value.
 *
 * @param [in]  store  Context for operation.
 * @param [in]  val    Integer value to write.
 * @return  0 on success.
 * @return  BUFFER_E to indicate failure.
 */
static int wp11_storage_write_int(void* storage, int val)
{
    unsigned char num[sizeof(int)];
    int i;

    /* Convert integer to big-endian byte array. */
    for (i = 0; i < (int)sizeof(num); i++) {
        num[i] = val >> ((sizeof(num) - 1 - i) * 8);
    }

    /* Write big-endian byte array. */
    return wp11_storage_write(storage, num, sizeof(num));
}

/**
 * Read an unsigned 32-bit value.
 *
 * @param [in]       store  Context for operation.
 * @param [in, out]  val    Unsigned 32-bit value read.
 * @return  0 on success.
 * @return  BUFFER_E to indicate failure.
 */
static int wp11_storage_read_word32(void* storage, word32* val)
{
    int ret;
    unsigned char num[4];

    /* Read big-endian byte array. */
    ret = wp11_storage_read(storage, num, sizeof(num));
    if (ret == 0) {
        /* Convert to 32-bit value. */
        *val = ((word32)num[0] << 24) |
               ((word32)num[1] << 16) |
               ((word32)num[2] <<  8) |
               ((word32)num[3] <<  0);
    }

    return ret;
}

/**
 * Write an unsigned 32-bit value.
 *
 * @param [in]  store  Context for operation.
 * @param [in]  val    Unsigned 32-bit value to write.
 * @return  0 on success.
 * @return  BUFFER_E to indicate failure.
 */
static int wp11_storage_write_word32(void* storage, word32 val)
{
    unsigned char num[sizeof(word32)];
    int i;

    /* Convert unsigned 32-bit number to big-endian byte array. */
    for (i = 0; i < (int)sizeof(num); i++) {
        num[i] = val >> ((sizeof(num) - 1 - i) * 8);
    }

    /* Write big-endian byte array. */
    return wp11_storage_write(storage, num, sizeof(num));
}

/**
 * Read an unsigned long value.
 *
 * @param [in]       store  Context for operation.
 * @param [in, out]  val    Unsigned long value read.
 * @return  0 on success.
 */
static int wp11_storage_read_ulong(void* storage, CK_ULONG* val)
{
    int ret;
    unsigned char num[sizeof(CK_ULONG)];
    int i;

    /* Read big-endian byte array. */
    ret = wp11_storage_read(storage, num, sizeof(num));
    if (ret == 0) {
        /* Convert to unsigned long value. */
        *val = num[0];
        for (i = 1; i < (int)sizeof(num); i++) {
            *val <<= 8;
            *val += num[i];
        }
    }

    return ret;
}

/**
 * Write an unsigned long value.
 *
 * @param [in]  store  Context for operation.
 * @param [in]  val    Unsigned long value to write.
 * @return  0 on success.
 * @return  BUFFER_E to indicate failure.
 */
static int wp11_storage_write_ulong(void* storage, CK_ULONG val)
{
    unsigned char num[sizeof(CK_ULONG)];
    int i;

    /* Convert unsigned long number to big-endian byte array. */
    for (i = 0; i < (int)sizeof(num); i++) {
        num[i] = (unsigned char)(val >> ((sizeof(num) - 1 - i) * 8));
    }

    /* Write big-endian byte array. */
    return wp11_storage_write(storage, num, sizeof(num));
}

/**
 * Read a time_t value.
 *
 * @param [in]       store  Context for operation.
 * @param [in, out]  val    time_t value read.
 * @return  0 on success.
 */
static int wp11_storage_read_time(void* storage, time_t* timeVal)
{
    int ret;
    unsigned char num[sizeof(time_t)];
    int i;

    /* Read big-endian byte array. */
    ret = wp11_storage_read(storage, num, sizeof(num));
    if (ret == 0) {
        /* Convert to time_t value. */
        *timeVal = num[0];
        for (i = 1; i < (int)sizeof(num); i++) {
            *timeVal <<= 8;
            *timeVal += num[i];
        }
    }

    return ret;
}

/**
 * Write a time_t value.
 *
 * @param [in]  storage  Context for operation.
 * @param [in]  timeVal  time_t value to write.
 * @return  0 on success.
 * @return  BUFFER_E to indicate failure.
 */
static int wp11_storage_write_time(void* storage, time_t timeVal)
{
    unsigned char num[sizeof(time_t)];
    int i;

    /* Convert time_t number to big-endian byte array. */
    for (i = 0; i < (int)sizeof(num); i++) {
        num[i] = (unsigned char)(timeVal >> ((sizeof(num) - 1 - i) * 8));
    }

    /* Write big-endian byte array. */
    return wp11_storage_write(storage, num, sizeof(num));
}

/**
 * Read an array of bytes with a fixed length.
 *
 * @param [in]       store   Context for operation.
 * @param [in, out]  buffer  Buffer to hold data read.
 * @param [in]       len     Length of data to read.
 * @return  0 on success.
 * @return  BUFFER_E to indicate failure.
 */
static int wp11_storage_read_fixed_array(void* storage,
                                         unsigned char* buffer, int len)
{
    return wp11_storage_read(storage, buffer, len);
}

/**
 * Write an array of bytes with a fixed length.
 *
 * @param [in]  store   Context for operation.
 * @param [in]  buffer  Data to write.
 * @param [in]  len     Length of data to write.
 * @return  0 on success.
 * @return  BUFFER_E to indicate failure.
 */
static int wp11_storage_write_fixed_array(void* storage,
                                          unsigned char* buffer, int len)
{
    return wp11_storage_write(storage, buffer, len);
}

/**
 * Read an array of bytes with variable length.
 *
 * @param [in]       store   Context for operation.
 * @param [in, out]  buffer  Buffer to hold data read.
 * @param [in, out]  len     Length of data read.
 * @param [in]       max     Length of buffer.
 * @return  0 on success.
 * @return  BUFFER_E to indicate failure.
 */
static int wp11_storage_read_array(void* storage, unsigned char* buffer,
                                   word32* len, word32 max)
{
    int ret;

    /* Read length of array. */
    ret = wp11_storage_read_word32(storage, len);
    if (ret == 0 && *len > max) {
        ret = BUFFER_E;
    }
    if (ret == 0) {
        /* Read array data. */
        ret = wp11_storage_read(storage, buffer, *len);
    }

    return ret;
}

/**
 * Write an array of bytes with variable length.
 *
 * @param [in]  store   Context for operation.
 * @param [in]  buffer  Data to write.
 * @param [in]  len     Length of data to write.
 * @return  0 on success.
 * @return  BUFFER_E to indicate failure.
 */
int wp11_storage_write_array(void* storage,
                             unsigned char* buffer, word32 len)
{
    int ret;

    /* Write length of array. */
    ret = wp11_storage_write_word32(storage, len);
    if (ret == 0) {
        /* Write array. */
        ret = wp11_storage_write(storage, buffer, len);
    }

    return ret;
}

/**
 * Read an array of bytes with variable length and allocate buffer to hold it.
 *
 * @param [in]   storage  Context for operation.
 * @param [out]  buffer   Allocated data, set on success when *len > 0.
 * @param [out]  len      Length of data, read from storage.
 * @return  0 on success.
 * @return  BUFFER_E when the stored data ends first.
 * @return  ASN_PARSE_E when the stored length is negative, or longer than
 *          the data a file store holds.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  Other -ve value when the store read fails.
 */
int wp11_storage_read_alloc_array(void* storage,
                                  unsigned char** buffer, int* len)
{
    int ret;
    int have = 0;
    int bufSz = 0;
    int newSz;
    int first = WP11_STORE_READ_CHUNK_SZ;
    long left = 0;
    unsigned char* buf = NULL;
    unsigned char* tmp;

    /* Read length of array. */
    ret = wp11_storage_read_int(storage, len);
    if (ret == 0 && *len < 0) {
        *len = 0;
        /* Not BUFFER_E, which callers accept as an older record's end. */
        ret = ASN_PARSE_E;
    }
    if (ret == 0 && *len > 0) {
        /* When the store knows its size, allocate once if the data is there. */
        ret = wp11_storage_left(storage, &left);
        if (ret == 0 && (long)*len > left) {
            *len = 0;
            ret = ASN_PARSE_E;
        }
        else if (ret == 0)
            first = *len;
        else if (ret == NOT_AVAILABLE_E)
            ret = 0;
    }
    /* Otherwise grow the buffer only as stored data is read, so a corrupt
     * length cannot drive an allocation larger than the data present. */
    while (ret == 0 && have < *len) {
        if (bufSz == 0)
            newSz = first;
        else if (bufSz <= *len / 2)
            newSz = bufSz * 2;
        else
            newSz = *len;
        if (newSz > *len)
            newSz = *len;

        tmp = (unsigned char*)XMALLOC(newSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (tmp == NULL) {
            ret = MEMORY_E;
        }
        else {
            if (buf != NULL) {
                XMEMCPY(tmp, buf, have);
                wc_ForceZero(buf, (word32)have);
                XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            }
            buf = tmp;
            bufSz = newSz;
            /* Read array data into the newly allocated space. */
            ret = wp11_storage_read(storage, buf + have, bufSz - have);
            if (ret == 0)
                have = bufSz;
        }
    }

    if (ret != 0 && (buf != NULL || ret == MEMORY_E)) {
        if (buf != NULL) {
            wc_ForceZero(buf, (word32)bufSz);
            XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
        *buffer = NULL;
    }
    else if (buf != NULL) {
        *buffer = buf;
    }

    return ret;
}

/**
 * Read a string.
 *
 * @param [in]       store  Context for operation.
 * @param [in, out]  str    Buffer to hold string.
 * @param [in]       max    Maximum length allowed for string.
 * @return  0 on success.
 * @return  BUFFER_E to indicate failure.
 */
static int wp11_storage_read_string(void* storage, char* str, int max)
{
    return wp11_storage_read(storage, (unsigned char*)str, max);
}

/**
 * Write a string as max bytes with no length prefix.
 *
 * @param [in]  store  Context for operation.
 * @param [in]  str    String to write.
 * @param [in]  max    Number of bytes to write.
 * @return  0 on success.
 * @return  BUFFER_E to indicate failure.
 */
static int wp11_storage_write_string(void* storage, char* str, int max)
{
    return wp11_storage_write(storage, (unsigned char *)str, max);
}
#endif /* !WOLFPKCS11_NO_STORE */

/* check all length bytes for equality, return 1 on success and 0 on failure */
int WP11_ConstantCompare(const byte* a, const byte* b, int length)
{
    int i;
    int compareSum = 0;

    for (i = 0; i < length; i++) {
        compareSum |= a[i] ^ b[i];
    }

    return compareSum == 0 ? 1 : 0;
}

/**
 * Create a new Object object.
 *
 * @param  slot     [in]   Slot object.
 * @param  type     [in]   Type of Object.
 * @param  object   [out]  New Object object.
 * @return  MEMORY_E when dynamic memory allocation fails.
 *          0 on success.
 */
static int wp11_Object_New(WP11_Slot* slot, CK_KEY_TYPE type,
                           WP11_Object** object)
{
    int ret = 0;
    WP11_Object* obj;

    obj = (WP11_Object*)XMALLOC(sizeof(*obj), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (obj == NULL)
        ret = MEMORY_E;

    if (ret == 0) {
        XMEMSET(obj, 0, sizeof(*obj));
        obj->type = type;
        obj->onToken = 0;
        obj->slot = slot;
        obj->keyGenMech = CK_UNAVAILABLE_INFORMATION;
        obj->devId = slot->devId; /* default to slot's devId */
    /* TPM key allocation will be done later when object class is known */
    }

    /* Type-specific allocation will be done later when object class is known */

    if (ret != 0 && obj != NULL) {
        WP11_Object_Free(obj);
        obj = NULL;
    }

    *object = obj;

    return ret;
}

/**
 * Allocate type-specific data for an object based on its class and type.
 * This should be called after the object class is known.
 *
 * @param  object  [in]  Object to allocate type-specific data for.
 * @return  MEMORY_E when dynamic memory allocation fails.
 *          NOT_AVAILABLE_E when key type not supported.
 *          0 on success.
 */
int wp11_Object_AllocateTypeData(WP11_Object* object)
{
    int ret = 0;
    CK_OBJECT_CLASS objClass;

    if (object == NULL) {
        return BAD_FUNC_ARG;
    }

    objClass = object->objClass;

    /* If object class is not set (-1), infer it from key type */
    if (objClass == (CK_OBJECT_CLASS)-1) {
        switch (object->type) {
            case CKK_RSA:
            case CKK_EC:
            case CKK_DH:
                /* These could be either public or private keys, but we can't
                 * tell at this point. The specific allocation will be done
                 * later when the actual object class is determined from
                 * attributes. */
                return 0;
            case CKK_AES:
            case CKK_GENERIC_SECRET:
            case CKK_HKDF:
                objClass = CKO_SECRET_KEY;
                break;
            default:
                /* Unknown type, don't allocate */
                return 0;
        }
    }

    /* Only allocate type-specific data for key objects, not certificates or
     * other objects */
    if (objClass != CKO_PRIVATE_KEY &&
        objClass != CKO_PUBLIC_KEY &&
        objClass != CKO_SECRET_KEY) {
        /* For non-key objects like certificates, no type-specific allocation
         * needed */
        return 0;
    }

#ifdef WOLFPKCS11_TPM
    /* Allocate TPM key data for supported key types */
    if ((object->type == CKK_EC || object->type == CKK_RSA) &&
        object->tpmKey == NULL) {
        object->tpmKey = (WOLFTPM2_KEYBLOB*)XMALLOC(
            sizeof(WOLFTPM2_KEYBLOB), NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (object->tpmKey == NULL) {
            ret = MEMORY_E;
        }
        else {
            XMEMSET(object->tpmKey, 0, sizeof(WOLFTPM2_KEYBLOB));
            object->tpmKey->handle.hndl = TPM_RH_NULL;
        }
    }
#endif

    if (ret == 0) {
        switch (object->type) {
            #ifdef HAVE_ECC
            case CKK_EC:
                if (object->data.ecKey == NULL) {
                    object->data.ecKey = (ecc_key*)XMALLOC(sizeof(ecc_key),
                        NULL, DYNAMIC_TYPE_ECC);
                    if (object->data.ecKey == NULL) {
                        ret = MEMORY_E;
                    }
                    else {
                        XMEMSET(object->data.ecKey, 0, sizeof(ecc_key));
                    }
                }
                break;
            #endif
            #ifndef NO_RSA
            case CKK_RSA:
                if (object->data.rsaKey == NULL) {
                    object->data.rsaKey = (RsaKey*)XMALLOC(sizeof(RsaKey),
                        NULL, DYNAMIC_TYPE_RSA);
                    if (object->data.rsaKey == NULL) {
                        ret = MEMORY_E;
                    }
                    else {
                        XMEMSET(object->data.rsaKey, 0, sizeof(RsaKey));
                    }
                }
                break;
            #endif
            #ifdef WOLFPKCS11_MLDSA
            case CKK_ML_DSA:
                if (object->data.mldsaKey == NULL) {
                    object->data.mldsaKey = (wc_MlDsaKey*)XMALLOC(
                        sizeof(wc_MlDsaKey), NULL, DYNAMIC_TYPE_MLDSA);
                    if (object->data.mldsaKey == NULL) {
                        ret = MEMORY_E;
                    }
                    else {
                        XMEMSET(object->data.mldsaKey, 0, sizeof(wc_MlDsaKey));
                    }
                }
                break;
            #endif
            #ifdef WOLFPKCS11_MLKEM
            case CKK_ML_KEM:
                if (object->data.mlKemKey == NULL) {
                    object->data.mlKemKey = (MlKemKey*)XMALLOC(
                        sizeof(MlKemKey), NULL, DYNAMIC_TYPE_KEY);
                    if (object->data.mlKemKey == NULL) {
                        ret = MEMORY_E;
                    }
                    else {
                        XMEMSET(object->data.mlKemKey, 0, sizeof(MlKemKey));
                    }
                }
                break;
            #endif
            #ifdef WOLFPKCS11_LMS
            case CKK_HSS:
                if (object->data.lmsKey == NULL) {
                    object->data.lmsKey = (LmsKey*)XMALLOC(
                        sizeof(LmsKey), NULL, DYNAMIC_TYPE_KEY);
                    if (object->data.lmsKey == NULL) {
                        ret = MEMORY_E;
                    }
                    else {
                        XMEMSET(object->data.lmsKey, 0, sizeof(LmsKey));
                    }
                }
                break;
            #endif
            #ifdef WOLFPKCS11_XMSS
            case CKK_XMSS:
            case CKK_XMSSMT:
                if (object->data.xmssKey == NULL) {
                    object->data.xmssKey = (XmssKey*)XMALLOC(
                        sizeof(XmssKey), NULL, DYNAMIC_TYPE_KEY);
                    if (object->data.xmssKey == NULL) {
                        ret = MEMORY_E;
                    }
                    else {
                        XMEMSET(object->data.xmssKey, 0, sizeof(XmssKey));
                    }
                }
                break;
            #endif
            #ifndef NO_DH
            case CKK_DH:
                if (object->data.dhKey == NULL) {
                    object->data.dhKey = (WP11_DhKey*)XMALLOC(
                        sizeof(WP11_DhKey), NULL, DYNAMIC_TYPE_DH);
                    if (object->data.dhKey == NULL) {
                        ret = MEMORY_E;
                    }
                    else {
                        XMEMSET(object->data.dhKey, 0, sizeof(WP11_DhKey));
                    }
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
                if (object->data.symmKey == NULL) {
                    object->data.symmKey = (WP11_Data*)XMALLOC(
                        sizeof(WP11_Data), NULL, DYNAMIC_TYPE_AES);
                    if (object->data.symmKey == NULL) {
                        ret = MEMORY_E;
                    }
                    else {
                        XMEMSET(object->data.symmKey, 0, sizeof(WP11_Data));
                    }
                }
                break;
            #ifdef WOLFPKCS11_NSS
            case CKK_NSS_TRUST:
                /* Nothing yet */
                break;
            #endif
            default:
                ret = NOT_AVAILABLE_E;
        }
    }

    return ret;
}

/**
 * Create a new Object object.
 *
 * @param  session  [in]   Session object.
 * @param  type     [in]   Type of Object.
 * @param  object   [out]  New Object object.
 * @return  MEMORY_E when dynamic memory allocation fails.
 *          0 on success.
 */
int WP11_Object_New(WP11_Session* session, CK_KEY_TYPE type,
                    WP11_Object** object)
{
    int ret;

    ret = wp11_Object_New(session->slot, type, object);
    if (ret == 0)
        (*object)->addLogoutCnt = session->createLogoutCnt;
    return ret;
}

/**
 * Note the slot's logout count when a call that creates objects checks the
 * login, so a logout before its objects are added is detected.
 *
 * @param  session  [in]  Session object.
 */
void WP11_Session_NoteLogin(WP11_Session* session)
{
    WP11_Lock_LockRO(&session->slot->token.lock);
    session->createLogoutCnt = session->slot->userLogoutCnt;
    WP11_Lock_UnlockRO(&session->slot->token.lock);
}

#ifndef NO_RSA
static unsigned long GetRsaExponentValue(unsigned char* eData, word32 eSz)
{
    int i;
    unsigned long e = 0;

    /* Convert big-endian data into number. */
    for (i = 0; i < (int)eSz; i++) {
        e = (e << 8) | eData[i];
    }
    return e;
}
#endif

#define OBJ_COPY_DATA(src, dest, field)                                        \
    do {                                                                       \
        if (ret == 0) {                                                        \
            if (src->field != NULL) {                                          \
                dest->field = (unsigned char*)XMALLOC(src->field##Len, NULL,   \
                        DYNAMIC_TYPE_TMP_BUFFER);                              \
                if (dest->field == NULL)                                       \
                    ret = MEMORY_E;                                            \
                else {                                                         \
                    XMEMCPY(dest->field, src->field, src->field##Len);         \
                    dest->field##Len = src->field##Len;                        \
                }                                                              \
            } else {                                                          \
                dest->field = NULL;                                            \
                dest->field##Len = 0;                                          \
            }                                                                  \
        }                                                                      \
    } while (0)

/**
 * Duplicate a length-prefixed buffer for object copying. On success the
 * destination owns a freshly allocated copy; on allocation failure the
 * destination is left NULL and the caller frees any earlier copies through
 * WP11_Object_Free.
 */
static int wp11_Object_CopyBuffer(byte* src, word32 srcLen, byte** dst,
                                  word32* dstLen)
{
    int ret = 0;

    /* A NULL buffer with a non-zero length is an inconsistent source; reject
     * it rather than silently producing an empty copy. */
    if (src == NULL && srcLen != 0)
        return BAD_FUNC_ARG;

    if (src != NULL && srcLen > 0) {
        *dst = (byte*)XMALLOC(srcLen, NULL, DYNAMIC_TYPE_CERT);
        if (*dst == NULL)
            ret = MEMORY_E;
        else {
            XMEMCPY(*dst, src, srcLen);
            *dstLen = srcLen;
        }
    }
    else {
        *dst = NULL;
        *dstLen = 0;
    }

    return ret;
}

/**
 * Copy an object. Not all fields are supported.
 * @param  src  [in]   Source object.
 * @param  dest [out]  Destination object.
 * @return  0 on success.
 *         <0 on failure.
 */
int WP11_Object_Copy(WP11_Object *src, WP11_Object *dest)
{
    int ret = 0;

    if (src == NULL || dest == NULL)
        return BAD_FUNC_ARG;

    /* Not copyable; reject before any field is copied. */
    if (src->objClass == CKO_CERTIFICATE)
        return BAD_FUNC_ARG;
#ifdef WOLFPKCS11_NSS
    if (src->objClass == CKO_NSS_TRUST)
        return BAD_FUNC_ARG;
#endif
#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
    /* A copy would sign from the same one-time keys. */
    if (wp11_Stateful_IsKey(src))
        return NOT_AVAILABLE_E;
#endif

    /* We save data copying for the last step */

    /* Copy the common mutable fields, and a data object's payload, under the
     * source lock so a concurrent C_SetAttributeValue cannot free any of them
     * mid-copy. */
    if (src->lock != NULL)
        WP11_Lock_LockRO(src->lock);

    dest->size = src->size;
#ifndef WOLFPKCS11_NO_STORE
    OBJ_COPY_DATA(src, dest, keyData);
    XMEMCPY(dest->iv, src->iv, sizeof(dest->iv));
    dest->encoded = src->encoded;
    dest->undecoded = src->undecoded;
    dest->unbound = src->unbound;
    dest->pubKeyRec = src->pubKeyRec;
#endif
    dest->objClass = src->objClass;
    dest->keyGenMech = src->keyGenMech;
    dest->local = src->local;
    dest->opFlag = src->opFlag;
    XMEMCPY(dest->startDate, src->startDate, sizeof(dest->startDate));
    XMEMCPY(dest->endDate, src->endDate, sizeof(dest->endDate));
    OBJ_COPY_DATA(src, dest, keyId);
    OBJ_COPY_DATA(src, dest, label);
    OBJ_COPY_DATA(src, dest, issuer);
    OBJ_COPY_DATA(src, dest, serial);
    OBJ_COPY_DATA(src, dest, subject);
    OBJ_COPY_DATA(src, dest, attrTmpl);

    dest->category = src->category;
    dest->devId    = src->devId;
#ifdef WOLFSSL_HAVE_PRF
    /* Until keys are made with its sizes, a copy could be tied to others. A
     * copy made after keeps the tie. */
    if (src->tlsKeyMat.tlsOnly && !src->tlsKeyMat.used)
        ret = NOT_AVAILABLE_E;
    dest->tlsKeyMat = src->tlsKeyMat;
    dest->tlsKeyMat.running = 0;
#endif

    if (ret == 0 && src->objClass == CKO_DATA) {
        ret = wp11_Object_CopyBuffer(src->data.genericData.data,
            src->data.genericData.dataLen,
            &dest->data.genericData.data, &dest->data.genericData.dataLen);
        if (ret == 0) {
            ret = wp11_Object_CopyBuffer(src->data.genericData.application,
                src->data.genericData.applicationLen,
                &dest->data.genericData.application,
                &dest->data.genericData.applicationLen);
        }
        if (ret == 0) {
            ret = wp11_Object_CopyBuffer(src->data.genericData.objectId,
                src->data.genericData.objectIdLen,
                &dest->data.genericData.objectId,
                &dest->data.genericData.objectIdLen);
        }
    }

    if (ret == 0 && src->objClass != CKO_DATA) {
#ifdef WOLFPKCS11_TPM
        /* Handle TPM keys - copy tpmKey structure directly */
        if (src->opFlag & WP11_FLAG_TPM) {
            /* Copy the TPM key blob structure directly */
            XMEMCPY(dest->tpmKey, src->tpmKey, sizeof(WOLFTPM2_KEYBLOB));

            /* Initialize TPM handle to NULL for the destination */
            dest->tpmKey->handle.hndl = TPM_RH_NULL;

            /* Initialize the wolf key structures based on key type */
            switch (src->type) {
#ifndef NO_RSA
                case CKK_RSA:
                    ret = wc_InitRsaKey_ex(dest->data.rsaKey, NULL,
                                           dest->devId);
                    break;
#endif
#ifdef HAVE_ECC
                case CKK_EC:
                    ret = wc_ecc_init_ex(dest->data.ecKey, NULL,
                                         dest->devId);
                    break;
#endif
                default:
                    ret = 0;
                    break;
            }
            /* Populate wolf key structures from copied tpmKey */
            if (ret == 0) {
                switch (src->type) {
#ifndef NO_RSA
                    case CKK_RSA:
                        /* Load public portion into wolf RsaKey structure */
                        ret = wolfTPM2_RsaKey_TpmToWolf(&dest->slot->tpmDev,
                            (WOLFTPM2_KEY*)dest->tpmKey, dest->data.rsaKey);
                        break;
#endif
#ifdef HAVE_ECC
                    case CKK_EC:
                        /* Load public portion into wolf EccKey structure */
                        ret = wolfTPM2_EccKey_TpmToWolf(&dest->slot->tpmDev,
                            (WOLFTPM2_KEY*)dest->tpmKey, dest->data.ecKey);
                        break;
#endif
                    default:
                        /* For other key types, no decode needed */
                        break;
                }
            }
        }
        else
#endif
        {
#ifndef WOLFPKCS11_NO_STORE
            /* When the source key is encoded (encrypted at rest), the crypto
             * key struct has been freed. The keyData blob is already copied
             * above via OBJ_COPY_DATA, so skip the deep key copy. */
            if (src->encoded) {
                dest->type = src->type;
            }
            else
#endif
            switch (src->type) {
#ifndef NO_RSA
                case CKK_RSA: {
                    byte* derBuf = NULL;
                    int derSz = 0;

                    /* Initialize destination RSA key */
                    ret = wc_InitRsaKey_ex(dest->data.rsaKey, NULL,
                                           dest->devId);
                    if (ret != 0)
                        break;

                    /* Determine if this is a private or public key and get DER
                     * size */
                    if (src->objClass == CKO_PRIVATE_KEY) {
                        ret = wc_RsaKeyToDer(src->data.rsaKey, NULL, 0);
                    }
                    else {
                        ret = wc_RsaKeyToPublicDer(src->data.rsaKey, NULL, 0);
                    }

                    if (ret == 0) /* Should not happen */
                        ret = BUFFER_E;
                    if (ret > 0) {
                        derSz = ret;
                        ret = 0;
                    }
                    if (ret == 0) {
                        derBuf = (byte*)XMALLOC(derSz, NULL,
                            DYNAMIC_TYPE_TMP_BUFFER);
                        if (derBuf == NULL)
                            ret = MEMORY_E;
                    }
                    if (ret == 0) {
                        /* Encode the source key to DER */
                        if (src->objClass == CKO_PRIVATE_KEY) {
                            ret = wc_RsaKeyToDer(src->data.rsaKey, derBuf,
                                derSz);
                        }
                        else {
                            ret = wc_RsaKeyToPublicDer(src->data.rsaKey, derBuf,
                                derSz);
                        }
                        if (ret == 0) /* Should not happen */
                            ret = BUFFER_E;
                        if (ret > 0)
                            ret = 0;
                    }
                    if (ret == 0) {
                        /* Decode the DER data into the destination key */
                        word32 idx = 0;
                        if (src->objClass == CKO_PRIVATE_KEY) {
                            ret = wc_RsaPrivateKeyDecode(derBuf, &idx,
                                                         dest->data.rsaKey,
                                                         (word32)derSz);
                        }
                        else {
                            ret = wc_RsaPublicKeyDecode(derBuf, &idx,
                                                        dest->data.rsaKey,
                                                        (word32)derSz);
                        }
                    }

                    if (derBuf != NULL) {
                        wc_ForceZero(derBuf, derSz);
                        XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                    }

                    /* Free destination key on failure */
                    if (ret != 0) {
                        wc_FreeRsaKey(dest->data.rsaKey);
                    }
                    break;
                }
#endif
#ifdef HAVE_ECC
                case CKK_EC: {
                    byte* derBuf = NULL;
                    int derSz = 0;

                    /* Initialize destination ECC key */
                    ret = wc_ecc_init_ex(dest->data.ecKey, NULL,
                                         dest->devId);
                    if (ret != 0)
                        break;

                    /* Determine if this is a private or public key and get DER
                     * size */
                    if (src->objClass == CKO_PRIVATE_KEY) {
                        PRIVATE_KEY_UNLOCK();
                        derSz = wc_EccKeyDerSize(src->data.ecKey, 0);
                        PRIVATE_KEY_LOCK();
                    }
                    else
                        derSz = wc_EccPublicKeyDerSize(src->data.ecKey, 1);

                    if (derSz < 0)
                        ret = derSz;

                    /* Allocate buffer with retry logic */
                    if (ret == 0) {
                        derBuf = (byte*)XMALLOC(derSz, NULL,
                                                DYNAMIC_TYPE_TMP_BUFFER);
                        if (derBuf == NULL)
                            ret = MEMORY_E;
                    }

                    if (ret == 0) {
                        /* Encode the source key to DER with retry logic */
                        if (src->objClass == CKO_PRIVATE_KEY) {
                            PRIVATE_KEY_UNLOCK();
                            ret = wc_EccPrivateKeyToDer(src->data.ecKey,
                                derBuf, derSz);
                            PRIVATE_KEY_LOCK();
                        }
                        else {
                            ret = wc_EccPublicKeyToDer(src->data.ecKey, derBuf,
                                                       derSz, 1);
                        }

                        /* Normalize positive return to success */
                        if (ret > 0) {
                            derSz = ret; /* Update actual size used */
                            ret = 0;
                        }
                    }

                    if (ret == 0) {
                        /* Decode the DER data into the destination key */
                        word32 idx = 0;
                        if (src->objClass == CKO_PRIVATE_KEY) {
                            ret = wc_EccPrivateKeyDecode(derBuf, &idx,
                                                         dest->data.ecKey,
                                                         (word32)derSz);
                        }
                        else {
                            ret = wc_EccPublicKeyDecode(derBuf, &idx,
                                                        dest->data.ecKey,
                                                        (word32)derSz);
                        }
                    }

                    /* Clean up */
                    if (derBuf != NULL) {
                        wc_ForceZero(derBuf, derSz);
                        XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                    }

                    /* Free destination key on failure */
                    if (ret != 0) {
                        wc_ecc_free(dest->data.ecKey);
                    }

                    break;
                }
#endif
#ifdef WOLFPKCS11_MLDSA
                case CKK_ML_DSA: {
                    byte* buf = NULL;
                    word32 bufSz = 0;
                    byte level = 0;

                    /* Get the level from the source key */
                    ret = wc_MlDsaKey_GetParams(src->data.mldsaKey, &level);

                    /* Determine raw key size */
                    if (ret == 0) {
                        if (src->objClass == CKO_PRIVATE_KEY) {
                            ret = wc_MlDsaKey_GetPrivLen(src->data.mldsaKey,
                                (int*)&bufSz);
                        }
                        else {
                            ret = wc_MlDsaKey_GetPubLen(src->data.mldsaKey,
                                (int*)&bufSz);
                        }
                    }
                    if (ret == 0) {
                        buf = (byte*)XMALLOC(bufSz, NULL,
                            DYNAMIC_TYPE_TMP_BUFFER);
                        if (buf == NULL)
                            ret = MEMORY_E;
                    }

                    /* Export raw key from source */
                    if (ret == 0) {
                        if (src->objClass == CKO_PRIVATE_KEY) {
                            PRIVATE_KEY_UNLOCK();
                            ret = wc_MlDsaKey_ExportPrivRaw(src->data.mldsaKey,
                                buf, &bufSz);
                            PRIVATE_KEY_LOCK();
                        }
                        else {
                            ret = wc_MlDsaKey_ExportPubRaw(src->data.mldsaKey,
                                buf, &bufSz);
                        }
                    }

                    /* Init destination key and import */
                    if (ret == 0) {
                        ret = wc_MlDsaKey_Init(dest->data.mldsaKey, NULL,
                            dest->devId);
                    }
                    if (ret == 0) {
                        ret = wc_MlDsaKey_SetParams(dest->data.mldsaKey, level);
                        if (ret != 0)
                            wc_MlDsaKey_Free(dest->data.mldsaKey);
                    }
                    if (ret == 0) {
                        if (src->objClass == CKO_PRIVATE_KEY) {
                            ret = wc_MlDsaKey_ImportPrivRaw(dest->data.mldsaKey,
                                buf, bufSz);
                        }
                        else {
                            ret = wc_MlDsaKey_ImportPubRaw(dest->data.mldsaKey,
                                buf, bufSz);
                        }
                        if (ret != 0)
                            wc_MlDsaKey_Free(dest->data.mldsaKey);
                    }

                    if (buf != NULL) {
                        wc_ForceZero(buf, bufSz);
                        XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                    }

                    break;
                }
#endif
#ifdef WOLFPKCS11_MLKEM
                case CKK_ML_KEM: {
                    byte* buf = NULL;
                    word32 bufSz = 0;
                    int level = src->data.mlKemKey->type;

                    /* Determine encoded key size */
                    if (src->objClass == CKO_PRIVATE_KEY) {
                        ret = wc_MlKemKey_PrivateKeySize(src->data.mlKemKey,
                            &bufSz);
                    }
                    else {
                        ret = wc_MlKemKey_PublicKeySize(src->data.mlKemKey,
                            &bufSz);
                    }
                    if (ret == 0) {
                        buf = (byte*)XMALLOC(bufSz, NULL,
                            DYNAMIC_TYPE_TMP_BUFFER);
                        if (buf == NULL)
                            ret = MEMORY_E;
                    }

                    /* Encode source key */
                    if (ret == 0) {
                        if (src->objClass == CKO_PRIVATE_KEY) {
                            PRIVATE_KEY_UNLOCK();
                            ret = wc_MlKemKey_EncodePrivateKey(
                                src->data.mlKemKey, buf, bufSz);
                            PRIVATE_KEY_LOCK();
                        }
                        else {
                            ret = wc_MlKemKey_EncodePublicKey(
                                src->data.mlKemKey, buf, bufSz);
                        }
                    }

                    /* Init destination key and decode */
                    if (ret == 0) {
                        ret = wc_MlKemKey_Init(dest->data.mlKemKey, level,
                            NULL, dest->devId);
                    }
                    if (ret == 0) {
                        if (src->objClass == CKO_PRIVATE_KEY) {
                            ret = wc_MlKemKey_DecodePrivateKey(
                                dest->data.mlKemKey, buf, bufSz);
                        }
                        else {
                            ret = wc_MlKemKey_DecodePublicKey(
                                dest->data.mlKemKey, buf, bufSz);
                        }
                        if (ret != 0)
                            wc_MlKemKey_Free(dest->data.mlKemKey);
                    }

                    if (buf != NULL) {
                        wc_ForceZero(buf, bufSz);
                        XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                    }

                    break;
                }
#endif
#ifndef NO_DH
                case CKK_DH:
                    ret = BAD_FUNC_ARG;
                    break;
#endif
#ifdef WOLFPKCS11_LMS
                case CKK_HSS:
#endif
#ifdef WOLFPKCS11_XMSS
                case CKK_XMSS:
                case CKK_XMSSMT:
#endif
#if defined(WOLFPKCS11_LMS) || defined(WOLFPKCS11_XMSS)
                    /* A copy would duplicate one-time signature state. */
                    ret = BAD_FUNC_ARG;
                    break;
#endif
#ifndef NO_AES
                case CKK_AES:
#endif
#ifdef WOLFPKCS11_HKDF
                case CKK_HKDF:
#endif
                case CKK_GENERIC_SECRET:
                    XMEMCPY(dest->data.symmKey->data, src->data.symmKey->data,
                        src->data.symmKey->len);
                    dest->data.symmKey->len = src->data.symmKey->len;
                    break;
            }
        }
    }

    if (src->lock != NULL)
        WP11_Lock_UnlockRO(src->lock);

    return ret;
}

#ifndef WOLFPKCS11_NO_STORE
/**
 * Encrypt the data with AES-GCM.
 *
 * The tag is append to the encrypted data.
 *
 * @param [out]  out    Output buffer to hold encrypted data and tag.
 * @param [in]   data   Data to be encrypted.
 * @param [in]   len    Length of data.
 * @param [in]   key    AES key.
 * @param [in]   keySz  Length of AES key in bytes.
 * @param [in]   iv     IV/nonce.
 * @param [in]   ivSz   Length of IV in bytes.
 * @param [in]   aad    Additional authenticated data. May be NULL.
 * @param [in]   aadSz  Length of additional authenticated data in bytes.
 * @return  0 on success.
 * @return  -ve on failure.
 */
int wp11_EncryptData(byte* out, const byte* data, int len, const byte* key,
                     int keySz, const byte* iv, int ivSz, const byte* aad,
                     word32 aadSz, int devId)
{
    Aes aes;
    int ret;

    XMEMSET(&aes, 0, sizeof(aes));
    ret = wc_AesInit(&aes, NULL, devId);
    if (ret == 0) {
        ret = wc_AesGcmSetKey(&aes, key, keySz);
    }
    if (ret == 0) {
        ret = wc_AesGcmEncrypt(&aes, out, data, len, iv, ivSz, out + len,
                                                    AES_BLOCK_SIZE, aad, aadSz);
    }
    wp11_AesFree(&aes);

    return ret;
}

/**
 * Decrypt the data with AES-GCM.
 *
 * The tag is append to the encrypted data.
 *
 * @param [out]  out    Output buffer to hold decrypted data.
 * @param [in]   data   Data and tag to be decrypted.
 * @param [in]   len    Length of data.
 * @param [in]   key    AES key.
 * @param [in]   keySz  Length of AES key in bytes.
 * @param [in]   iv     IV/nonce.
 * @param [in]   ivSz   Length of IV in bytes.
 * @param [in]   aad    Additional authenticated data. May be NULL.
 * @param [in]   aadSz  Length of additional authenticated data in bytes.
 * @return  0 on success.
 * @return  AES_GCM_AUTH_E when encrypted data could not be verified.
 * @return  Other -ve on failure.
 */
int wp11_DecryptData(byte* out, const byte* data, int len, const byte* key,
                     int keySz, const byte* iv, int ivSz, const byte* aad,
                     word32 aadSz, int devId)
{
    Aes aes;
    int ret;

    XMEMSET(&aes, 0, sizeof(aes));
    ret = wc_AesInit(&aes, NULL, devId);
    if (ret == 0) {
        ret = wc_AesGcmSetKey(&aes, key, keySz);
    }
    if (ret == 0) {
        ret = wc_AesGcmDecrypt(&aes, out, data, len, iv, ivSz, data + len,
                                                    AES_BLOCK_SIZE, aad, aadSz);
    }
    wp11_AesFree(&aes);

    return ret;
}

/* Left out of the bound policy: set by the SO or the library, not the user. */
#ifdef WOLFPKCS11_TPM
#define WP11_FLAG_POLICY_EXCLUDED   (WP11_FLAG_TRUSTED | WP11_FLAG_TPM)
#else
#define WP11_FLAG_POLICY_EXCLUDED   WP11_FLAG_TRUSTED
#endif

#define WP11_POLICY_AAD_VER 1
#define WP11_POLICY_AAD_SZ  (1 + 3 * sizeof(CK_ULONG) + 1 + sizeof(word32))

/**
 * Serialize the object attributes that govern use of its key material.
 * The encoded attribute-array templates are appended when there are any.
 *
 * @param [in]   object  Key object.
 * @param [in]   buf     Buffer of WP11_POLICY_AAD_SZ bytes.
 * @param [out]  aad     Serialized attributes; buf, or allocated when the
 *                       object has templates.
 * @param [out]  aadSz   Length of serialized attributes.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 */
static int wp11_Object_PolicyAad(WP11_Object* object, byte* buf, byte** aad,
                                 word32* aadSz)
{
    CK_ULONG vals[3];
    word32 flags = object->opFlag & ~(word32)WP11_FLAG_POLICY_EXCLUDED;
    byte* out = buf;
    int idx = 0;
    int i;
    int j;

    *aad = buf;
    *aadSz = WP11_POLICY_AAD_SZ;
    if (object->attrTmplLen > 0) {
        out = (byte*)XMALLOC(WP11_POLICY_AAD_SZ + object->attrTmplLen, NULL,
                             DYNAMIC_TYPE_TMP_BUFFER);
        if (out == NULL)
            return MEMORY_E;
        XMEMCPY(out + WP11_POLICY_AAD_SZ, object->attrTmpl,
                object->attrTmplLen);
        *aad = out;
        *aadSz += (word32)object->attrTmplLen;
    }

    vals[0] = object->objClass;
    vals[1] = object->type;
    vals[2] = object->keyGenMech;
    out[idx++] = WP11_POLICY_AAD_VER;
    for (i = 0; i < 3; i++) {
        for (j = (int)sizeof(CK_ULONG) - 1; j >= 0; j--)
            out[idx++] = (byte)(vals[i] >> (j * 8));
    }
    out[idx++] = (byte)object->local;
    for (j = (int)sizeof(word32) - 1; j >= 0; j--)
        out[idx++] = (byte)(flags >> (j * 8));

    return 0;
}

static void wp11_Object_PolicyAadFree(byte* aad, byte* buf)
{
    if (aad != buf)
        XFREE(aad, NULL, DYNAMIC_TYPE_TMP_BUFFER);
}

static int wp11_Token_KeyInUse(const WP11_Token* token);
static int wp11_Token_HasPubKeyRecs(const WP11_Token* token);
static int wp11_Token_PubKeySet(const WP11_Token* token);
static int wp11_Token_PubKeyNew(WP11_Token* token);

#ifdef DEBUG_WOLFPKCS11
static int wp11_storeLegacy = 0;

/**
 * Test hook: store as releases before the public-object key did, with no key
 * copies in the token record and every key under the token key.
 *
 * @param  on  [in]  Non-zero to store the old format, 0 for the current one.
 */
WP11_API void WP11_Test_StoreLegacyFormat(int on)
{
    wp11_storeLegacy = on;
}
#endif

/**
 * Check whether an object's key data goes under the public-object key.
 *
 * @param  object  [in]  Key object.
 * @return  1 for the public-object key, 0 for the token key.
 */
static int wp11_Object_UsesPubKey(WP11_Object* object)
{
#ifdef DEBUG_WOLFPKCS11
    if (wp11_storeLegacy)
        return 0;
#endif
    /* Keys move to the public-object key once storage holds a copy of it. */
    if (!object->pubKeyRec && !object->slot->token.pubKeyStored)
        return 0;
    return (object->opFlag & WP11_FLAG_PRIVATE) == 0;
}

/**
 * Encrypt key material with the token key, or the public-object key for a key
 * with CKA_PRIVATE false, bound to the object's policy.
 *
 * @param [in, out]  object  Key object.
 * @param [out]      out     Buffer for encrypted data and tag.
 * @param [in]       data    Key material.
 * @param [in]       len     Length of key material.
 * @return  0 on success.
 * @return  PIN_INVALID_E when the key to encrypt with is not loaded.
 * @return  Other -ve on failure.
 */
static int wp11_Object_EncryptKeyData(WP11_Object* object, byte* out,
                                      byte* data, int len)
{
    int ret;
    byte buf[WP11_POLICY_AAD_SZ];
    byte* aad;
    word32 aadSz;
    WP11_Token* token = &object->slot->token;
    int pub = wp11_Object_UsesPubKey(object);

    if (pub) {
        ret = wp11_Token_PubKeyNew(token);
        if (ret != 0)
            return ret;
        if (!wp11_Token_PubKeySet(token))
            return PIN_INVALID_E;
    }
    else if (!wp11_Token_KeyInUse(token))
        return PIN_INVALID_E;

    ret = wp11_Object_PolicyAad(object, buf, &aad, &aadSz);
    if (ret == 0) {
        ret = wp11_EncryptData(out, data, len, pub ? token->pubKey : token->key,
                               AES_256_KEY_SIZE, object->iv,
                               sizeof(object->iv), aad, aadSz, object->devId);
    }
    if (ret == 0) {
        object->unbound = 0;
        object->pubKeyRec = (byte)pub;
    }
    wp11_Object_PolicyAadFree(aad, buf);

    return ret;
}

/**
 * Decrypt key material with the key it is under, verifying the object's policy.
 * Key data stored before the policy was bound is accepted and marked so it is
 * bound when next stored.
 *
 * @param [in, out]  object  Key object.
 * @param [out]      out     Buffer for decrypted key material.
 * @param [in]       data    Encrypted data and tag.
 * @param [in]       len     Length of encrypted data.
 * @return  0 on success.
 * @return  AES_GCM_AUTH_E when encrypted data could not be verified.
 * @return  Other -ve on failure.
 */
static int wp11_Object_DecryptKeyData(WP11_Object* object, byte* out,
                                      byte* data, int len)
{
    int ret;
    byte buf[WP11_POLICY_AAD_SZ];
    byte* aad;
    word32 aadSz;
    WP11_Token* token = &object->slot->token;
    const byte* key = object->pubKeyRec ? token->pubKey : token->key;

    if (object->pubKeyRec && !wp11_Token_PubKeySet(token))
        return AES_GCM_AUTH_E;

    ret = wp11_Object_PolicyAad(object, buf, &aad, &aadSz);
    if (ret == 0) {
        ret = wp11_DecryptData(out, data, len, key, AES_256_KEY_SIZE,
                               object->iv, sizeof(object->iv), aad, aadSz,
                               object->devId);
    }
    wp11_Object_PolicyAadFree(aad, buf);
    /* Records stored before policy binding carry no templates. */
    if (ret == AES_GCM_AUTH_E && object->attrTmplLen == 0) {
        ret = wp11_DecryptData(out, data, len, key, AES_256_KEY_SIZE,
                               object->iv, sizeof(object->iv), NULL, 0,
                               object->devId);
        if (ret == 0)
            object->unbound = 1;
    }

    return ret;
}

static int wp11_Object_IsEncrypted(WP11_Object* object);
static int wp11_Object_Encode(WP11_Object* object, int protect);

/**
 * Finish encoding key data into a new buffer: on success release the previous
 * record, on failure drop the new buffer and put the previous record back so
 * the key still decodes at the next login.
 *
 * @param [in, out]  object   Key object.
 * @param [in]       oldData  Key data buffer before the encode.
 * @param [in]       oldLen   Length of key data before the encode.
 * @param [in]       newLen   Size of the buffer allocated for the encode.
 * @param [in]       ret      Result of the encode.
 */
void wp11_Object_EncodeDone(WP11_Object* object, unsigned char* oldData,
                            int oldLen, word32 newLen, int ret)
{
    if (ret == 0) {
        XFREE(oldData, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    else {
        if (object->keyData != oldData && object->keyData != NULL) {
            wc_ForceZero(object->keyData, newLen);
            XFREE(object->keyData, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
        object->keyData = oldData;
        object->keyDataLen = oldLen;
    }
}

/**
 * "Decode" the certificate.
 *
 * Certificates are not encrypted.
 *
 * @param [in, out]  object  Certificate object.
 */
static void wp11_Object_Decode_Cert(WP11_Object* object)
{
    if (object->data.cert.data == NULL) {
        object->data.cert.data = object->keyData;
        object->data.cert.len = object->keyDataLen;
    }
    object->encoded = 0;
}

#ifdef WOLFPKCS11_NSS
/**
 * "Decode" the trust.
 *
 * Trust is not encrypted.
 *
 * @param [in, out]  object  Trust object.
 * @return  0 on success.
 * @return  BUFFER_E when the stored trust data is not the expected size.
 */
static int wp11_Object_Decode_Trust(WP11_Object* object)
{
    int ret = 0;

    if (object->keyData != NULL) {
        if (object->keyDataLen != (int)sizeof(WP11_Trust)) {
            ret = BUFFER_E;
        }
        else {
            XMEMCPY((unsigned char*)&object->data.trust, object->keyData,
                object->keyDataLen);
        }
    }
    object->encoded = (ret != 0);

    return ret;
}
#endif

static void wp11_Object_Decode_Data(WP11_Object* object)
{
    /* No longer needed since wp11_Object_Load_Data handles
     * deserialization directly */
    object->encoded = 0;
}

/**
 * Load a certificate from storage.
 *
 * @param [in, out]  object   Certificate object.
 * @param [in]       tokenId  Id of token this cert belongs to.
 * @param [in]       objId    Id of object for token.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  BUFFER_E when loading fails.
 * @return  NOT_AVAILABLE_E when unable to locate data.
 */
static int wp11_Object_Load_Cert(WP11_Object* object, int tokenId, int objId)
{
    int ret;
    void* storage = NULL;

    /* Open access to cert. */
    ret = wp11_storage_open_readonly(WOLFPKCS11_STORE_CERT, tokenId, objId,
        &storage);
    if (ret == 0) {
        /* Read certificate. */
        ret = wp11_storage_read_alloc_array(storage, &object->keyData,
            &object->keyDataLen);
        wp11_storage_close(storage);
        /* Decode without login needed */
        wp11_Object_Decode_Cert(object);
    }

    return ret;
}

#ifdef WOLFPKCS11_NSS
/**
 * Load trust object from storage.
 *
 * @param [in, out]  object   Trust object.
 * @param [in]       tokenId  Id of token this cert belongs to.
 * @param [in]       objId    Id of object for token.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  BUFFER_E when loading fails.
 * @return  NOT_AVAILABLE_E when unable to locate data.
 */
static int wp11_Object_Load_Trust(WP11_Object* object, int tokenId, int objId)
{
    int ret;
    void* storage = NULL;

    /* Open access to trust. */
    ret = wp11_storage_open_readonly(WOLFPKCS11_STORE_TRUST, tokenId, objId,
        &storage);
    if (ret == 0) {
        /* Read trust. */
        ret = wp11_storage_read_alloc_array(storage, &object->keyData,
            &object->keyDataLen);
        wp11_storage_close(storage);
        /* An empty record would leave the trust zeroed but decoded. */
        if (ret == 0 && object->keyData == NULL)
            ret = BUFFER_E;
        if (ret == 0)
            ret = wp11_Object_Decode_Trust(object);
    }

    return ret;
}
#endif

static int wp11_Object_Load_Data(WP11_Object* object, int tokenId, int objId)
{
    int ret;
    void* storage = NULL;
    int tempLen = 0;

    /* Open access to data. */
    ret = wp11_storage_open_readonly(WOLFPKCS11_STORE_DATA, tokenId, objId,
        &storage);
    if (ret == 0) {
        ret = wp11_storage_read_alloc_array(storage,
            &object->data.genericData.data,
            &tempLen);
        if (ret == 0)
            object->data.genericData.dataLen = (word32)tempLen;

        /* Read application length and application. */
        if (ret == 0) {
            ret = wp11_storage_read_alloc_array(storage,
                &object->data.genericData.application,
                &tempLen);
            if (ret == 0)
                object->data.genericData.applicationLen = (word32)tempLen;
        }

        /* Read object ID length and object ID. */
        if (ret == 0) {
            ret = wp11_storage_read_alloc_array(storage,
                &object->data.genericData.objectId,
                &tempLen);
            if (ret == 0)
                object->data.genericData.objectIdLen = (word32)tempLen;
        }

        wp11_storage_close(storage);
    }

    return ret;
}

#ifdef WOLFSSL_MAXQ10XX_CRYPTO
#ifdef MAXQ10XX_PRODUCTION_KEY
#include "maxq10xx_key.h"
#elif defined(WOLFPKCS11_MAXQ10XX_TEST_KEY)
/* INSECURE TEST KEY. The private scalar (last 32 bytes) is public in the
 * source, so anyone can forge a valid MXQ_ImportRootCert provisioning
 * signature for an arbitrary root certificate. For development against the
 * MAXQ10xx evaluation kit only - never ship this. */
static mxq_u1 KeyPairImport[] = {
    0xd0,0x97,0x31,0xc7,0x63,0xc0,0x9e,0xe3,0x9a,0xb4,0xd0,0xce,0xa7,0x89,0xab,
    0x52,0xc8,0x80,0x3a,0x91,0x77,0x29,0xc3,0xa0,0x79,0x2e,0xe6,0x61,0x8b,0x2d,
    0x53,0x70,0xcc,0xa4,0x62,0xd5,0x4a,0x47,0x74,0xea,0x22,0xfa,0xa9,0xd4,0x95,
    0x4e,0xca,0x32,0x70,0x88,0xd6,0xeb,0x58,0x24,0xa3,0xc5,0xbf,0x29,0xdc,0xfd,
    0xe5,0xde,0x8f,0x48,0x19,0xe8,0xc6,0x4f,0xf2,0x46,0x10,0xe2,0x58,0xb9,0xb6,
    0x72,0x5e,0x88,0xaf,0xc2,0xee,0x8b,0x6f,0xe5,0x36,0xe3,0x60,0x7c,0xf8,0x2c,
    0xea,0x3a,0x4f,0xe3,0x6d,0x73
};
#else
#error "MAXQ10xx root-cert provisioning key is undefined. Define MAXQ10XX_PRODUCTION_KEY (with a real maxq10xx_key.h) for production, or WOLFPKCS11_MAXQ10XX_TEST_KEY to explicitly opt into the built-in INSECURE test key for evaluation-kit development."
#endif /* MAXQ10XX_PRODUCTION_KEY */

static int crypto_sha256(const byte *buf, word32 len, byte *hash,
    word32 hashSz, word32 blkSz)
{
    int ret;
    word32 i = 0, chunk;
    wc_Sha256 sha256;

    /* validate arguments */
    if ((buf == NULL && len > 0) || hash == NULL ||
        hashSz < WC_SHA256_DIGEST_SIZE || blkSz == 0) {
        return BAD_FUNC_ARG;
    }

    /* Init Sha256 structure */
    ret = wc_InitSha256(&sha256);
    if (ret != 0) {
        return ret;
    }

    sha256.maxq_ctx.soft_hash = 1;

    while (i < len) {
        chunk = blkSz;
        if ((chunk + i) > len) {
            chunk = len - i;
        }
        /* Perform chunked update */
        ret = wc_Sha256Update(&sha256, (buf + i), chunk);
        if (ret != 0) {
            break;
        }
        i += chunk;
    }

    if (ret == 0) {
        /* Get final digest result */
        ret = wc_Sha256Final(&sha256, hash);
    }
    return ret;
}

static int crypto_ecc_sign(const byte *key, word32 keySz,
    const byte *hash, word32 hashSz, byte *sig, word32* sigSz,
    word32 curveSz, int curveId, WC_RNG* rng)
{
    int ret;
    mp_int r, s;
    ecc_key ecc;

    /* validate arguments */
    if (key == NULL || hash == NULL || sig == NULL || sigSz == NULL ||
        curveSz == 0 || hashSz == 0 || keySz < curveSz ||
        *sigSz < (curveSz * 2)) {
        return BAD_FUNC_ARG;
    }

    /* Initialize signature result */
    XMEMSET(sig, 0, curveSz * 2);

    /* Setup the ECC key */
    ret = wc_ecc_init(&ecc);
    if (ret < 0) {
        return ret;
    }

    ecc.maxq_ctx.hw_ecc = -1;

    /* Setup the signature r/s variables */
    ret = mp_init(&r);
    if (ret != MP_OKAY) {
        wc_ecc_free(&ecc);
        return ret;
    }

    ret = mp_init(&s);
    if (ret != MP_OKAY) {
        mp_clear(&r);
        wc_ecc_free(&ecc);
        return ret;
    }

    ret = wc_ecc_import_private_key_ex(key, keySz, /* private key "d" */
                                       NULL, 0,    /* public (optional) */
                                       &ecc, curveId);

    if (ret == 0) {
        ret = wc_ecc_sign_hash_ex(hash, hashSz, /* computed hash digest */
                                  rng, &ecc,    /* random and key context */
                                  &r, &s);
    }

    if (ret == 0) {
        /* export r/s */
        mp_to_unsigned_bin_len(&r, sig, curveSz);
        mp_to_unsigned_bin_len(&s, sig + curveSz, curveSz);
    }

    mp_clear(&r);
    mp_clear(&s);
    wc_ecc_free(&ecc);
    return ret;
}

static int ECDSA_sign(mxq_u1* dest, int* signlen, mxq_u1* key,
                      mxq_u1* data, mxq_length data_length, int curve)
{
    int ret;
    int hashlen = WC_SHA256_DIGEST_SIZE;
    unsigned char hash[WC_SHA256_DIGEST_SIZE];
    WC_RNG rng;
    int wc_curve_id = ECC_SECP256R1;
    int wc_curve_size = 32;
    word32 sigSz = 0;

    if (curve != MXQ_KEYPARAM_EC_P256R1) {
        return BAD_FUNC_ARG;
    }

    sigSz = (2 * wc_curve_size);
    if (*signlen < (int)sigSz) {
        return BAD_FUNC_ARG;
    }

    ret = wc_InitRng(&rng);
    if (ret != 0) {
        return ret;
    }

    ret = crypto_sha256(data, data_length, /* input message */
                        hash, hashlen,     /* hash digest result */
                        32                 /* configurable block/chunk size */
                       );

    if (ret == 0) {
        ret = crypto_ecc_sign(
            (key + (2 * wc_curve_size)), wc_curve_size,    /* private key */
            hash, hashlen,               /* computed hash digest */
            dest, &sigSz,                /* signature r/s */
            wc_curve_size,               /* curve size in bytes */
            wc_curve_id,                 /* curve id */
            &rng);

        *signlen = sigSz;
    }

    wc_FreeRng(&rng);
    return ret;
}

static int wp11_maxq10xx_store_cert(int objId, byte *data, word32 len)
{
    DecodedCert decodedCert;
    byte *certBody = NULL;

    int    signature_len = MAX_SIG_DATASIZE;
    mxq_u1 signature[MAX_SIG_DATASIZE];

    int           sign_key_curve = MXQ_KEYPARAM_EC_P256R1;
    int           sign_key_algo = ALGO_ECDSA_SHA_256;

    mxq_err_t mxq_rc;
    mxq_keyuse_t  uu1 = MXQ_KEYUSE_VERIFY_KEY_CERT;
    mxq_algo_id_t aa1 = ALGO_ECDSA_SHA_256;
    mxq_keyuse_t  uu2 = MXQ_KEYUSE_NONE;
    mxq_algo_id_t aa2 = ALGO_NONE;
    int verifkeyid = 0x1000;

    mxq_keytype_id_t key_type = MXQ_KEYTYPE_ECC;
    mxq_keyparam_id_t mxq_keytype = MXQ_KEYPARAM_EC_P256R1;
    int keycomplen = ECC_KEYCOMPLEN;

    mxq_length destlen = MAX_CERT_DATASIZE;
    mxq_u1     dest[MAX_CERT_DATASIZE];

    int ret = 0;

    /* We need the public key offset so we need to decode the cert. */
    InitDecodedCert(&decodedCert, data, len, 0);

    ret = ParseCert(&decodedCert, CERT_TYPE, NO_VERIFY, NULL);
    #ifdef WOLFPKCS11_DEBUG_STORE
    fprintf(stderr, "ParseCert returned %d\n", ret);
    #endif

    if (ret == 0) {
        if (decodedCert.signatureOID != CTC_SHA256wECDSA) {
            #ifdef WOLFPKCS11_DEBUG_STORE
            fprintf(stderr, "MAXQ: signature algo not supported\n");
            #endif
            ret = BAD_FUNC_ARG;
        }

        if (decodedCert.keyOID != ECDSAk) {
            #ifdef WOLFPKCS11_DEBUG_STORE
            fprintf(stderr, "MAXQ: key algo not supported\n");
            #endif
            ret = BAD_FUNC_ARG;
        }

        if (decodedCert.pkCurveOID != ECC_SECP256R1_OID) {
            #ifdef WOLFPKCS11_DEBUG_STORE
            fprintf(stderr, "MAXQ: key curve not supported\n");
            #endif
            ret = BAD_FUNC_ARG;
        }

        certBody = (byte *)decodedCert.source;
    }

    if (ret == 0) {
        mxq_rc = MXQ_Build_EC_Cert(dest, &destlen, key_type, mxq_keytype,
            keycomplen, keycomplen, decodedCert.publicKeyIndex,
            decodedCert.certBegin, decodedCert.sigIndex - decodedCert.certBegin,
            decodedCert.maxIdx, 0, 0, uu1, aa1, uu2, aa2, certBody);
        if (mxq_rc) {
            #ifdef WOLFPKCS11_DEBUG_STORE
            fprintf(stderr, "MAXQ: MXQ_Build_EC_Cert failure\n");
            #endif
            ret = WC_HW_E;
        }
    }

    if (ret == 0) {
        ret = ECDSA_sign(signature, &signature_len, KeyPairImport,
            dest, destlen, sign_key_curve);
        if (ret != 0) {
            #ifdef WOLFPKCS11_DEBUG_STORE
            fprintf(stderr, "MAXQ: wolfssl signing failure\n");
            #endif
        }
    }

    if (ret == 0) {
        mxq_rc = MXQ_ImportRootCert(objId, sign_key_algo, verifkeyid,
            dest, destlen, signature, signature_len);
        if (mxq_rc) {
            #ifdef WOLFPKCS11_DEBUG_STORE
            fprintf(stderr, "MAXQ: MXQ_ImportRootCert failure\n");
            #endif
            ret = WC_HW_E;
        }
    }

    FreeDecodedCert(&decodedCert);
    return ret;
}
#endif /* WOLFSSL_MAXQ10XX_CRYPTO */

/**
 * Store an certificate to storage.
 *
 * @param [in]  object   Certificate object.
 * @param [in]  tokenId  Id of token this cert belongs to.
 * @param [in]  objId    Id of object for token.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  BUFFER_E when storing fails.
 * @return  NOT_AVAILABLE_E when unable to write data.
 */
static int wp11_Object_Store_Cert(WP11_Object* object, int tokenId, int objId)
{
    int ret;
    void* storage = NULL;

    if (object->data.cert.len <= 0) {
        ret = BAD_FUNC_ARG;
        goto exit;
    }

    /* Open access to cert. */
    ret = wp11_storage_open(WOLFPKCS11_STORE_CERT, tokenId, objId,
        object->data.cert.len, &storage);
    if (ret == 0) {
        /* Write cert to storage. */
        ret = wp11_storage_write_array(storage, object->data.cert.data,
                                                         object->data.cert.len);
        ret = wp11_storage_close_write(storage, ret);
    }

#ifdef WOLFSSL_MAXQ10XX_CRYPTO
    /* Save to MAXQ10XX */
    if (ret == 0) {
        ret = wp11_maxq10xx_store_cert(objId, object->data.cert.data,
                                       object->data.cert.len);
    }
#endif /* WOLFSSL_MAXQ10XX_CRYPTO */

exit:
    return ret;
}

#ifdef WOLFPKCS11_NSS
/**
 * Store an trust object to storage.
 *
 * @param [in]  object   Trust object.
 * @param [in]  tokenId  Id of token this cert belongs to.
 * @param [in]  objId    Id of object for token.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  BUFFER_E when storing fails.
 * @return  NOT_AVAILABLE_E when unable to write data.
 */
static int wp11_Object_Store_Trust(WP11_Object* object, int tokenId, int objId)
{
    int ret;
    void* storage = NULL;

    /* Open access to trust. */
    ret = wp11_storage_open(WOLFPKCS11_STORE_TRUST, tokenId, objId,
        sizeof(WP11_Trust), &storage);
    if (ret == 0) {
        /* Write trust to storage. */
        ret = wp11_storage_write_array(storage,
            (unsigned char*)&object->data.trust, sizeof(WP11_Trust));
        ret = wp11_storage_close_write(storage, ret);
    }

    return ret;
}
#endif /* WOLFPKCS11_NSS */

#ifdef WOLFPKCS11_TPM
#if !defined(NO_RSA) || defined(HAVE_ECC)
static int WP11_Object_DecodeTpmKey(WP11_Object* object)
{
    int ret = 0;
    word32 idx = 0;
    word32 keyDataLen;
    UINT16 pubAreaSize = 0;
    /* Largest valid marshalled public area: the TPM2B_PUBLIC payload, i.e. the
     * structure without its UINT16 size prefix. */
    const word32 maxPubAreaSize = (word32)sizeof(TPM2B_PUBLIC) -
                                  (word32)sizeof(UINT16);

    if (object == NULL || object->keyData == NULL || object->slot == NULL) {
        return BAD_FUNC_ARG;
    }
    /* keyData is loaded from on-disk storage and is not covered by the token
     * master key, so treat keyDataLen as untrusted and bounds-check every
     * read against it. Layout: pubAreaSize | public(2+pubAreaSize) |
     * priv.size | priv.buffer(priv.size). */
    if (object->keyDataLen < 0)
        return BUFFER_E;
    keyDataLen = (word32)object->keyDataLen;

    /* Extract public size */
    if (keyDataLen < idx + (word32)sizeof(pubAreaSize))
        return BUFFER_E;
    XMEMCPY(&pubAreaSize, object->keyData, sizeof(pubAreaSize));
    idx += sizeof(pubAreaSize);
    if ((word32)pubAreaSize <= maxPubAreaSize) {
        /* Parse public. The public blob is sizeof(UINT16) + pubAreaSize bytes;
         * pass the remaining keyData length so the parser cannot read past the
         * blob. */
        int parsedPubSize = pubAreaSize;
        if (keyDataLen < idx + (word32)sizeof(UINT16) + (word32)pubAreaSize)
            return BUFFER_E;
        ret = TPM2_ParsePublic(&object->tpmKey->pub, object->keyData + idx,
            keyDataLen - idx, &parsedPubSize);
        if (ret == 0) {
            idx += sizeof(UINT16) + pubAreaSize;

            if (keyDataLen < idx + (word32)sizeof(object->tpmKey->priv.size))
                return BUFFER_E;
            XMEMCPY(&object->tpmKey->priv.size, object->keyData + idx,
                sizeof(object->tpmKey->priv.size));
            if (object->tpmKey->priv.size <
                                    (int)sizeof(object->tpmKey->priv.buffer)) {
                idx += sizeof(object->tpmKey->priv.size);
                /* Extract private size and private */
                if (keyDataLen < idx + (word32)object->tpmKey->priv.size)
                    return BUFFER_E;
                XMEMCPY(object->tpmKey->priv.buffer, object->keyData + idx,
                    object->tpmKey->priv.size);
            }
            else {
                ret = BUFFER_E;
            }
        }
    }
    else {
        ret = BUFFER_E;
    }

    if (ret == 0) {
        if (object->tpmKey->pub.publicArea.type == TPM_ALG_RSA) {
        #ifndef NO_RSA
            /* load public portion into wolf RsaKey structure */
            ret = wolfTPM2_RsaKey_TpmToWolf(&object->slot->tpmDev,
                (WOLFTPM2_KEY*)object->tpmKey, object->data.rsaKey);
        #else
            ret = NOT_COMPILED_IN;
        #endif
        }
        else if (object->tpmKey->pub.publicArea.type == TPM_ALG_ECC) {
        #ifdef HAVE_ECC
            /* load public portion into wolf EccKey structure */
            ret = wolfTPM2_EccKey_TpmToWolf(&object->slot->tpmDev,
                (WOLFTPM2_KEY*)object->tpmKey, object->data.ecKey);
        #else
            ret = NOT_COMPILED_IN;
        #endif
        }
        else {
            ret = BAD_FUNC_ARG;
        }
    }

    return ret;
}

#ifdef DEBUG_WOLFPKCS11
/**
 * Test hook: run WP11_Object_DecodeTpmKey against a caller-supplied keyData
 * blob to exercise the storage-blob bounds checks without a live TPM. A
 * truncated blob must return BUFFER_E rather than read past the buffer.
 *
 * @param  slotId      [in]  Slot id (1-based).
 * @param  keyData     [in]  Encoded TPM key blob (possibly truncated).
 * @param  keyDataLen  [in]  Length of keyData in bytes.
 * @return  decode status; BUFFER_E for a short/truncated blob.
 */
WP11_API int WP11_Test_DecodeTpmKey(CK_SLOT_ID slotId, unsigned char* keyData,
    int keyDataLen)
{
    WP11_Slot* slot = NULL;
    WP11_Object object;
    WOLFTPM2_KEYBLOB blob;

    if (WP11_Slot_Get(slotId, &slot) != 0 || slot == NULL)
        return BAD_FUNC_ARG;

    XMEMSET(&object, 0, sizeof(object));
    XMEMSET(&blob, 0, sizeof(blob));
    object.slot = slot;
    object.tpmKey = &blob;
    object.keyData = keyData;
    object.keyDataLen = keyDataLen;

    return WP11_Object_DecodeTpmKey(&object);
}
#endif /* DEBUG_WOLFPKCS11 */

static int WP11_Object_EncodeTpmKey(WP11_Object* object, byte* keyData,
    int keyDataLen)
{
    int ret = 0;
    byte pubAreaBuffer[sizeof(TPM2B_PUBLIC)];
    int pubAreaSize = 0;
    int idx = 0;

    if (object == NULL) {
        return BAD_FUNC_ARG;
    }


    /* if key is not already wrapped as a TPM key, wrap it */
    if ((object->opFlag & WP11_FLAG_TPM) == 0) {
        ret = WP11_Object_WrapTpmKey(object);
    }

    /* if this is not a TPM private key, return 0 and encode as DER */
    if (ret == 0 &&
        (object->tpmKey->pub.size == 0 ||
         object->tpmKey->priv.size == 0)) {
        return 0; /* not a TPM key */
    }

    if (ret == 0) {
        /* save off the public and private portion of the TPM key.
         * Private is encrypted by a symmetric key only known by the TPM.
         * Make publicArea in encoded format to eliminate empty fields */
        ret = TPM2_AppendPublic(pubAreaBuffer, (word32)sizeof(pubAreaBuffer),
            &pubAreaSize, &object->tpmKey->pub);
        if (ret == 0) {
            ret = sizeof(UINT16) +
                    sizeof(UINT16) + pubAreaSize +
                    sizeof(UINT16) + object->tpmKey->priv.size;
            if (keyData != NULL) {
                if (ret <= keyDataLen) {
                    /* Write size marker for the public part */
                    XMEMCPY(keyData, &pubAreaSize,
                            sizeof(UINT16));
                    idx += sizeof(UINT16);
                    /* Write the public part with bytes aligned */
                    XMEMCPY(keyData + idx, pubAreaBuffer,
                            sizeof(UINT16) + pubAreaSize);
                    idx += sizeof(UINT16) + pubAreaSize;
                    /* Write the private part, size marker is included */
                    XMEMCPY(keyData + idx, &object->tpmKey->priv,
                            sizeof(UINT16) + object->tpmKey->priv.size);
                    idx += sizeof(UINT16) + object->tpmKey->priv.size;

                    object->opFlag |= WP11_FLAG_TPM;
                }
                else {
                    ret = BUFFER_E;
                }
            }
            else {
                /* return size only */
            }
        }
    }
    return ret;
}
#endif /* !NO_RSA || HAVE_ECC */
#endif /* WOLFPKCS11_TPM */


static int wp11_Object_Store_Data(WP11_Object* object, int tokenId, int objId)
{
    int ret;
    void* storage = NULL;

    int variableSz = (object->data.genericData.dataLen +
        object->data.genericData.applicationLen +
        object->data.genericData.objectIdLen);

    /* Open access to data. */
    ret = wp11_storage_open(WOLFPKCS11_STORE_DATA, tokenId, objId,
        variableSz, &storage);
    if (ret == 0) {
        /* Write data length and data. */
        ret = wp11_storage_write_array(storage,
            object->data.genericData.data,
            object->data.genericData.dataLen);

        /* Write application length and application. */
        if (ret == 0) {
            ret = wp11_storage_write_array(storage,
                object->data.genericData.application,
                object->data.genericData.applicationLen);
        }

        /* Write object ID length and object ID. */
        if (ret == 0) {
            ret = wp11_storage_write_array(storage,
                object->data.genericData.objectId,
                object->data.genericData.objectIdLen);
        }

        ret = wp11_storage_close_write(storage, ret);
    }

    return ret;
}

#ifndef NO_RSA
/**
 * Decode the RSA key.
 *
 * Encoded private keys are encrypted.
 *
 * @param [in, out]  object  RSA key object.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Object_Decode_RsaKey(WP11_Object* object)
{
    int ret = 0;
    word32 idx = 0;
    RsaKey* key = object->data.rsaKey;

    /* A key decoded before, e.g. at an earlier login, holds allocations that
     * re-initialising it would leak. */
    if (!object->encoded)
        wc_FreeRsaKey(key);
    ret = wc_InitRsaKey_ex(key, NULL, object->devId);
    if (ret != 0) {
        return ret;
    }

#ifdef WOLFPKCS11_TPM
    if (object->opFlag & WP11_FLAG_TPM) {
        ret = WP11_Object_DecodeTpmKey(object);
    }
    else
#endif
    if (object->objClass == CKO_PRIVATE_KEY) {
        unsigned char* der = NULL;
        int len = object->keyDataLen - AES_BLOCK_SIZE;

        if (object->keyDataLen <= AES_BLOCK_SIZE)
            ret = BAD_FUNC_ARG;
        if (ret == 0)
            der = (unsigned char*)XMALLOC(len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (ret == 0 && der == NULL) {
            ret = MEMORY_E;
        }
        if (ret == 0) {
            ret = wp11_Object_DecryptKeyData(object, der, object->keyData, len);
        }
        if (ret == 0) {
            /* Decode RSA private key. */
            ret = wc_RsaPrivateKeyDecode(der, &idx, key, len);
        }
        if (der != NULL) {
            wc_ForceZero(der, len);
            XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
    }
    else {
        /* Decode RSA public key. */
        ret = wc_RsaPublicKeyDecode(object->keyData, &idx, key,
                                                            object->keyDataLen);
    }
    /* Drop partially decoded components and the init before a retry. */
    if (ret != 0)
        wc_FreeRsaKey(key);
    object->encoded = (ret != 0);

    return ret;
}

/**
 * Encode the RSA key.
 *
 * Private keys are encoded and then encrypted.
 *
 * @param [in, out]  object  RSA key object.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Object_Encode_RsaKey(WP11_Object* object)
{
    int ret;
    unsigned char* oldData = object->keyData;
    int oldLen = object->keyDataLen;

#ifdef WOLFPKCS11_TPM
    ret = WP11_Object_EncodeTpmKey(object, NULL, 0);
    if (ret > 0) {
        object->keyDataLen = ret;
        ret = 0;
    }
    else
#endif
    if (object->objClass == CKO_PRIVATE_KEY) {
    #if defined(WOLFSSL_KEY_GEN) || defined(OPENSSL_EXTRA)
        /* Get length of encoded private key. */
        ret = wc_RsaKeyToDer(object->data.rsaKey, NULL, 0);
        if (ret >= 0) {
            object->keyDataLen = ret + AES_BLOCK_SIZE;
            ret = 0;
        }
    #else
        ret = NOT_COMPILED_IN;
    #endif
    }
    else {
    #if defined(WOLFSSL_KEY_GEN) || defined(OPENSSL_EXTRA) || \
        defined(WOLFSSL_CERT_GEN)
        /* Get length of encoded public key. */
        ret = wc_RsaKeyToPublicDer(object->data.rsaKey, NULL, 0);
        if (ret >= 0) {
            object->keyDataLen = ret;
            ret = 0;
        }
    #else
        ret = NOT_COMPILED_IN;
    #endif
    }

    if (ret == 0) {
        /* Allocate buffer to hold encoded key. */
        object->keyData = (unsigned char*)XMALLOC(object->keyDataLen, NULL,
                                                       DYNAMIC_TYPE_TMP_BUFFER);
        if (object->keyData == NULL)
            ret = MEMORY_E;
    }

#ifdef WOLFPKCS11_TPM
    if (ret == 0) {
        ret = WP11_Object_EncodeTpmKey(object, object->keyData,
            object->keyDataLen);
    }
    if (ret > 0) {
        ret = 0;
    }
    else
#endif
    if (ret == 0 && object->objClass == CKO_PRIVATE_KEY) {
    #if defined(WOLFSSL_KEY_GEN) || defined(OPENSSL_EXTRA)
        /* Encode private key. */
        ret = wc_RsaKeyToDer(object->data.rsaKey, object->keyData,
                                                            object->keyDataLen);
        if (ret >= 0) {
            ret = wp11_Object_EncryptKeyData(object, object->keyData,
                                             object->keyData, ret);
        }
    #else
        ret = NOT_COMPILED_IN;
    #endif
    }
    else if (ret == 0 && object->objClass == CKO_PUBLIC_KEY) {
        /* Encode public key. */
        ret = wc_RsaKeyToPublicDer(object->data.rsaKey, object->keyData,
                                                            object->keyDataLen);
        if (ret >= 0) {
            ret = 0;
        }
    }

    wp11_Object_EncodeDone(object, oldData, oldLen, (word32)object->keyDataLen,
                           ret);

    return ret;
}

/**
 * Export the RSA key.
 *
 * Keys are encoded in DER.
 *
 * @param [in, out]  object  RSA key object.
 * @param [out]  output  holds encoded key and can be null.
 * @param [in/out]  poutsz  in and out size of output buffer
 * @return  0 on success.
 * @return  -ve on failure.
 */
int WP11_Rsa_SerializeKey(WP11_Object* object, byte* output, word32* poutsz)
{
    int ret;
    word32 insz, outsz = 0;

    if (object == NULL || poutsz == NULL)
        return PARAM_E;

    insz = *poutsz;

    if (object->type != CKK_RSA)
        return OBJ_TYPE_E;

    if (object->objClass == CKO_PRIVATE_KEY) {
    #if defined(WOLFSSL_KEY_GEN) || defined(OPENSSL_EXTRA)
        /* Get length of encoded private key. */
        ret = wc_RsaKeyToDer(object->data.rsaKey, output, insz);
        if (ret >= 0) {
            outsz = ret;
            ret = 0;
        }
    #else
        ret = NOT_COMPILED_IN;
    #endif
    }
    else {
    #if defined(WOLFSSL_KEY_GEN) || defined(OPENSSL_EXTRA) || \
        defined(WOLFSSL_CERT_GEN)
        /* Get length of encoded public key. */
        ret = wc_RsaKeyToPublicDer(object->data.rsaKey, output, insz);
        if (ret >= 0) {
            outsz = ret;
            ret = 0;
        }
    #else
        ret = NOT_COMPILED_IN;
    #endif
    }
    (void)output;
    (void)insz;

    if (ret == 0)
        *poutsz = outsz;

    return ret;
}

/**
 * Export the RSA key in plain-text PKCS8.
 *
 * Keys are encoded in PKCS8 w/o encryption
 *
 * @param [in, out]  object  RSA key object.
 * @param [out]  output  holds encoded key and can be null.
 * @param [in/out]  poutsz  in and out size of output buffer
 * @return  0 on success.
 * @return  -ve on failure.
 */
int WP11_Rsa_SerializeKeyPTPKC8(WP11_Object* object, byte* output, word32* poutsz)
{
    int ret;
    word32 dersz = 0;
    word32 derAlloc = 0;
    byte* der = NULL;

    if (object == NULL || poutsz == NULL)
        return PARAM_E;

    if (object->type != CKK_RSA)
        return OBJ_TYPE_E;

    if (object->objClass != CKO_PRIVATE_KEY)
        return OBJ_TYPE_E;

    if (object->lock != NULL)
        WP11_Lock_LockRO(object->lock);
    ret = wp11_Object_KeyStateLocked(object);
    if (ret == 0)
        ret = WP11_Rsa_SerializeKey(object, NULL, &dersz);
    if (ret == 0) {
        der = (unsigned char*)XMALLOC(dersz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (der == NULL)
            ret = MEMORY_E;
        else
            derAlloc = dersz;
    }
    if (ret == 0)
        ret = WP11_Rsa_SerializeKey(object, der, &dersz);
    if (object->lock != NULL)
        WP11_Lock_UnlockRO(object->lock);

    if (ret == 0) {
        /* Get length of encoded private key. */
        ret = wc_CreatePKCS8Key(output, poutsz, der,
                                dersz, RSAk, NULL, 0);
        if ( ret == LENGTH_ONLY_E || ret > 0)
            ret = 0;
    }

    if (NULL != der) {
        wc_ForceZero(der, derAlloc);
        XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }

    return ret;
}

/**
 * Load an RSA key from storage.
 *
 * @param [in, out]  object   RSA key object.
 * @param [in]       tokenId  Id of token this key belongs to.
 * @param [in]       objId    Id of object for token.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  BUFFER_E when loading fails.
 * @return  NOT_AVAILABLE_E when unable to locate data.
 */
static int wp11_Object_Load_RsaKey(WP11_Object* object, int tokenId, int objId)
{
    int ret;
    void* storage = NULL;
    int storeType;

    /* Determine store type - private keys may be encrypted. */
    if (object->objClass == CKO_PRIVATE_KEY)
        storeType = WOLFPKCS11_STORE_RSAKEY_PRIV;
    else
        storeType = WOLFPKCS11_STORE_RSAKEY_PUB;

    /* Open access to RSA key. */
    ret = wp11_storage_open_readonly(storeType, tokenId, objId, &storage);
    if (ret == 0) {
        /* Read of DER encoded RSA key. */
        ret = wp11_storage_read_alloc_array(storage, &object->keyData,
                                            &object->keyDataLen);
        wp11_storage_close(storage);
    }

    return ret;
}

/**
 * Store an RSA key to storage.
 *
 * @param [in]  object   RSA key object.
 * @param [in]  tokenId  Id of token this key belongs to.
 * @param [in]  objId    Id of object for token.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  BUFFER_E when storing fails.
 * @return  NOT_AVAILABLE_E when unable to write data.
 */
static int wp11_Object_Store_RsaKey(WP11_Object* object, int tokenId, int objId)
{
    int ret = 0;
    void* storage = NULL;
    int storeType;

    if (object->keyData == NULL) {
        ret = wp11_Object_Encode_RsaKey(object);
        if (ret != 0)
            return ret;
    }

    /* Determine store type - private keys may be encrypted. */
    if (object->objClass == CKO_PRIVATE_KEY)
        storeType = WOLFPKCS11_STORE_RSAKEY_PRIV;
    else
        storeType = WOLFPKCS11_STORE_RSAKEY_PUB;

    /* Open access to RSA key. */
    if (ret == 0)
        ret = wp11_storage_open(storeType, tokenId, objId, object->keyDataLen,
                            &storage);
    if (ret == 0) {
        /* Write encoded RSA key to storage. */
        ret = wp11_storage_write_array(storage, object->keyData,
                                                            object->keyDataLen);

        ret = wp11_storage_close_write(storage, ret);
    }

    return ret;
}
#endif /* !NO_RSA */

#ifdef HAVE_ECC
/**
 * Decode the ECC key.
 *
 * Encoded private keys are encrypted.
 *
 * @param [in, out]  object  ECC key object.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Object_Decode_EccKey(WP11_Object* object)
{
    int ret = 0;
    word32 idx = 0;
    ecc_key* key = object->data.ecKey;

    /* A key decoded before, e.g. at an earlier login, holds allocations that
     * re-initialising it would leak. */
    if (!object->encoded)
        wc_ecc_free(key);
    ret = wc_ecc_init_ex(key, NULL, object->devId);
    if (ret != 0) {
        return ret;
    }

#ifdef WOLFPKCS11_TPM
    if (object->opFlag & WP11_FLAG_TPM) {
        ret = WP11_Object_DecodeTpmKey(object);
    }
    else
#endif
    if (object->objClass == CKO_PRIVATE_KEY) {
        unsigned char* der = NULL;
        int len = object->keyDataLen - AES_BLOCK_SIZE;

        if (object->keyDataLen <= AES_BLOCK_SIZE)
            ret = BAD_FUNC_ARG;
        if (ret == 0)
            der = (unsigned char*)XMALLOC(len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (ret == 0 && der == NULL) {
            ret = MEMORY_E;
        }
        if (ret == 0) {
            ret = wp11_Object_DecryptKeyData(object, der, object->keyData, len);
        }
        if (ret == 0) {
            /* Decode ECC private key. */
            ret = wc_EccPrivateKeyDecode(der, &idx, key, len);
        }
        if (der != NULL) {
            wc_ForceZero(der, len);
            XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
    }
    else {
        /* Decode ECC public key. */
        ret = wc_EccPublicKeyDecode(object->keyData, &idx, key,
                                                            object->keyDataLen);
    }
    /* Drop partially decoded components and the init before a retry. */
    if (ret != 0)
        wc_ecc_free(key);
    object->encoded = (ret != 0);

    return ret;
}

/**
 * Encode the ECC key.
 *
 * Private keys are encoded and then encrypted.
 *
 * @param [in, out]  object  ECC key object.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Object_Encode_EccKey(WP11_Object* object)
{
    int ret;
    unsigned char* oldData = object->keyData;
    int oldLen = object->keyDataLen;

#ifdef WOLFPKCS11_TPM
    ret = WP11_Object_EncodeTpmKey(object, NULL, 0);
    if (ret > 0) {
        object->keyDataLen = ret;
        ret = 0;
    }
    else
#endif
    if (object->objClass == CKO_PRIVATE_KEY) {
        /* Get length of encoded private key. */
        PRIVATE_KEY_UNLOCK();
        ret = wc_EccKeyDerSize(object->data.ecKey, 0);
        PRIVATE_KEY_LOCK();
        if (ret >= 0) {
            object->keyDataLen = ret + AES_BLOCK_SIZE;
            ret = 0;
        }
    }
    else {
        /* Get length of encoded public key. */
        ret = wc_EccPublicKeyToDer(object->data.ecKey, NULL, 0, 1);
        if (ret >= 0) {
            object->keyDataLen = ret;
            ret = 0;
        }
    }

    if (ret == 0) {
        /* Allocate buffer to hold encoded key. */
        object->keyData = (unsigned char*)XMALLOC(object->keyDataLen, NULL,
                                                       DYNAMIC_TYPE_TMP_BUFFER);
        if (object->keyData == NULL)
            ret = MEMORY_E;
    }

#ifdef WOLFPKCS11_TPM
    if (ret == 0) {
        ret = WP11_Object_EncodeTpmKey(object, object->keyData,
            object->keyDataLen);
    }
    if (ret > 0) {
        ret = 0;
    }
    else
#endif
    if (ret == 0 && object->objClass == CKO_PRIVATE_KEY) {
        /* Encode private key. */
        PRIVATE_KEY_UNLOCK();
        ret = wc_EccPrivateKeyToDer(object->data.ecKey, object->keyData,
                                                            object->keyDataLen);
        PRIVATE_KEY_LOCK();
        if (ret >= 0) {
            ret = wp11_Object_EncryptKeyData(object, object->keyData,
                                             object->keyData, ret);
        }
    }
    else if (ret == 0 && object->objClass == CKO_PUBLIC_KEY) {
        /* Encode public key. */
        ret = wc_EccPublicKeyToDer(object->data.ecKey, object->keyData,
                                                         object->keyDataLen, 1);
        if (ret >= 0) {
            ret = 0;
        }
    }

    wp11_Object_EncodeDone(object, oldData, oldLen, (word32)object->keyDataLen,
                           ret);

    return ret;
}

/**
 * Load an ECC key from storage.
 *
 * @param [in, out]  object   ECC key object.
 * @param [in]       tokenId  Id of token this key belongs to.
 * @param [in]       objId    Id of object for token.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  BUFFER_E when loading fails.
 * @return  NOT_AVAILABLE_E when unable to locate data.
 */
static int wp11_Object_Load_EccKey(WP11_Object* object, int tokenId, int objId)
{
    int ret;
    void* storage = NULL;
    int storeType;

    /* Determine store type - private keys may be encrypted. */
    if (object->objClass == CKO_PRIVATE_KEY)
        storeType = WOLFPKCS11_STORE_ECCKEY_PRIV;
    else
        storeType = WOLFPKCS11_STORE_ECCKEY_PUB;

    /* Open access to ECC key. */
    ret = wp11_storage_open_readonly(storeType, tokenId, objId, &storage);
    if (ret == 0) {
        /* Read DER encoded ECC key. */
        ret = wp11_storage_read_alloc_array(storage, &object->keyData,
                                                           &object->keyDataLen);
        wp11_storage_close(storage);
    }

    return ret;
}

/**
 * Store an ECC key to storage.
 *
 * @param [in]  object   ECC key object.
 * @param [in]  tokenId  Id of token this key belongs to.
 * @param [in]  objId    Id of object for token.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  BUFFER_E when storing fails.
 * @return  NOT_AVAILABLE_E when unable to write data.
 */
static int wp11_Object_Store_EccKey(WP11_Object* object, int tokenId, int objId)
{
    int ret = 0;
    void* storage = NULL;
    int storeType;

    if (object->keyData == NULL) {
        ret = wp11_Object_Encode_EccKey(object);
        if (ret != 0)
            return ret;
    }

    /* Determine store type - private keys may be encrypted. */
    if (object->objClass == CKO_PRIVATE_KEY)
        storeType = WOLFPKCS11_STORE_ECCKEY_PRIV;
    else
        storeType = WOLFPKCS11_STORE_ECCKEY_PUB;

    /* Open access to ECC key. */
    if (ret == 0)
        ret = wp11_storage_open(storeType, tokenId, objId, object->keyDataLen,
                            &storage);
    if (ret == 0) {
        /* Write encoded ECC key to storage. */
        ret = wp11_storage_write_array(storage, object->keyData,
                                                            object->keyDataLen);

        ret = wp11_storage_close_write(storage, ret);
    }

    return ret;
}
#endif /* HAVE_ECC */

#ifdef WOLFPKCS11_MLDSA
static int MldsaKeyTryDecode(wc_MlDsaKey* key, byte level, byte* data,
                             word32 len, CK_OBJECT_CLASS class, int devId)
{
    int ret = 0;
    word32 idx = 0;

    /* Init key */
    ret = wc_MlDsaKey_Init(key, NULL, devId);

    if (ret == 0) {
        /* Set level */
        ret = wc_MlDsaKey_SetParams(key, level);
    }
    if (ret == 0) {
        if (class == CKO_PRIVATE_KEY) {
            /* Decode ML-DSA private key. */
            ret = wc_MlDsaKey_PrivateKeyDecode(key, data, len, &idx);
        }
        else {
            /* Decode ML-DSA public key. */
            ret = wc_MlDsaKey_PublicKeyDecode(key, data, len, &idx);
        }
    }

    if (ret != 0) {
        wc_MlDsaKey_Free(key);
    }

    return ret;
}

/* Decode again at the level found, on the object's device, so that failed
 * level tries never reach the device. */
static int MldsaKeyOnDevice(WP11_Object* object, byte* data, word32 len)
{
    int ret;
    byte level = 0;

    if (object->devId == INVALID_DEVID)
        return 0;
    ret = wc_MlDsaKey_GetParams(object->data.mldsaKey, &level);
    if (ret == 0) {
        wc_MlDsaKey_Free(object->data.mldsaKey);
        ret = MldsaKeyTryDecode(object->data.mldsaKey, level, data, len,
                                object->objClass, object->devId);
    }
    return ret;
}

/**
 * Decode the ML-DSA key.
 *
 * Encoded private keys are encrypted.
 *
 * @param [in, out]  object  ML-DSA key object.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Object_Decode_MldsaKey(WP11_Object* object)
{
    int ret = 0;

    /* A key decoded before, e.g. at an earlier login, holds allocations that
     * re-initialising it would leak. */
    if (!object->encoded)
        wc_MlDsaKey_Free(object->data.mldsaKey);

    if (object->objClass == CKO_PRIVATE_KEY) {
        unsigned char* der = NULL;
        int len = object->keyDataLen - AES_BLOCK_SIZE;

        if (object->keyDataLen <= AES_BLOCK_SIZE)
            ret = BAD_FUNC_ARG;
        if (ret == 0)
            der = (unsigned char*)XMALLOC(len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (ret == 0 && der == NULL) {
            ret = MEMORY_E;
        }
        if (ret == 0) {
            ret = wp11_Object_DecryptKeyData(object, der, object->keyData, len);
        }
        if (ret == 0) {
            /* Decode ML-DSA private key. */
            ret = MldsaKeyTryDecode(object->data.mldsaKey, WC_ML_DSA_44,
                                    der, len, object->objClass, INVALID_DEVID);
            if (ret != 0) {
                ret = MldsaKeyTryDecode(object->data.mldsaKey, WC_ML_DSA_65,
                                        der, len, object->objClass,
                                        INVALID_DEVID);
            }
            if (ret != 0) {
                ret = MldsaKeyTryDecode(object->data.mldsaKey, WC_ML_DSA_87,
                                        der, len, object->objClass,
                                        INVALID_DEVID);
            }
            if (ret == 0)
                ret = MldsaKeyOnDevice(object, der, len);
        }
        if (der != NULL) {
            wc_ForceZero(der, len);
            XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
    }
    else {
        /* Decode ML-DSA public key. */
        ret = MldsaKeyTryDecode(object->data.mldsaKey, WC_ML_DSA_44,
                                object->keyData, object->keyDataLen,
                                object->objClass, INVALID_DEVID);
        if (ret != 0) {
            ret = MldsaKeyTryDecode(object->data.mldsaKey, WC_ML_DSA_65,
                                    object->keyData, object->keyDataLen,
                                    object->objClass, INVALID_DEVID);
        }
        if (ret != 0) {
            ret = MldsaKeyTryDecode(object->data.mldsaKey, WC_ML_DSA_87,
                                    object->keyData, object->keyDataLen,
                                    object->objClass, INVALID_DEVID);
        }
        if (ret == 0) {
            ret = MldsaKeyOnDevice(object, object->keyData,
                                   object->keyDataLen);
        }
    }
    object->encoded = (ret != 0);

    return ret;
}

/**
 * Encode the ML-DSA key.
 *
 * Private keys are encoded and then encrypted.
 *
 * @param [in, out]  object  ML-DSA key object.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Object_Encode_MldsaKey(WP11_Object* object)
{
    int ret;
    unsigned char* oldData = object->keyData;
    int oldLen = object->keyDataLen;

    if (object->objClass == CKO_PRIVATE_KEY) {
        /* Get length of encoded private key. */
        PRIVATE_KEY_UNLOCK();
        ret = wc_MlDsaKey_PrivateKeyToDer(object->data.mldsaKey, NULL, 0);
        PRIVATE_KEY_LOCK();
        if (ret >= 0) {
            object->keyDataLen = ret + AES_BLOCK_SIZE;
            ret = 0;
        }
    }
    else {
        /* Get length of encoded public key. */
        ret = wc_MlDsaKey_PublicKeyToDer(object->data.mldsaKey, NULL, 0, 1);
        if (ret >= 0) {
            object->keyDataLen = ret;
            ret = 0;
        }
    }

    if (ret == 0) {
        /* Allocate buffer to hold encoded key. */
        object->keyData = (unsigned char*)XMALLOC(object->keyDataLen, NULL,
                                                  DYNAMIC_TYPE_TMP_BUFFER);
        if (object->keyData == NULL)
            ret = MEMORY_E;
    }

    if (ret == 0 && object->objClass == CKO_PRIVATE_KEY) {
        /* Encode private key. */
        PRIVATE_KEY_UNLOCK();
        ret = wc_MlDsaKey_PrivateKeyToDer(object->data.mldsaKey,
                                          object->keyData,
                                          object->keyDataLen);
        PRIVATE_KEY_LOCK();
        if (ret >= 0) {
            ret = wp11_Object_EncryptKeyData(object, object->keyData,
                                             object->keyData, ret);
        }
    }
    else if (ret == 0 && object->objClass == CKO_PUBLIC_KEY) {
        /* Encode public key. */
        ret = wc_MlDsaKey_PublicKeyToDer(object->data.mldsaKey,
                                         object->keyData,
                                         object->keyDataLen, 1);
        if (ret >= 0) {
            ret = 0;
        }
    }

    wp11_Object_EncodeDone(object, oldData, oldLen, (word32)object->keyDataLen,
                           ret);

    return ret;
}

/**
 * Load a ML-DSA key from storage.
 *
 * @param [in, out]  object   ML-DSA key object.
 * @param [in]       tokenId  Id of token this key belongs to.
 * @param [in]       objId    Id of object for token.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  BUFFER_E when loading fails.
 * @return  NOT_AVAILABLE_E when unable to locate data.
 */
static int wp11_Object_Load_MldsaKey(WP11_Object* object, int tokenId,
                                     int objId)
{
    int ret;
    void* storage = NULL;
    int storeType;

    /* Determine store type - private keys may be encrypted. */
    if (object->objClass == CKO_PRIVATE_KEY)
        storeType = WOLFPKCS11_STORE_MLDSAKEY_PRIV;
    else
        storeType = WOLFPKCS11_STORE_MLDSAKEY_PUB;

    /* Open access to ML-DSA key. */
    ret = wp11_storage_open_readonly(storeType, tokenId, objId, &storage);
    if (ret == 0) {
        /* Read DER encoded ML-DSA key. */
        ret = wp11_storage_read_alloc_array(storage, &object->keyData,
                                                           &object->keyDataLen);
        wp11_storage_close(storage);
    }

    return ret;
}

/**
 * Store a ML-DSA key to storage.
 *
 * @param [in]  object   ML-DSA key object.
 * @param [in]  tokenId  Id of token this key belongs to.
 * @param [in]  objId    Id of object for token.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  BUFFER_E when storing fails.
 * @return  NOT_AVAILABLE_E when unable to write data.
 */
static int wp11_Object_Store_MldsaKey(WP11_Object* object, int tokenId,
                                      int objId)
{
    int ret = 0;
    void* storage = NULL;
    int storeType;

    if (object->keyData == NULL) {
        ret = wp11_Object_Encode_MldsaKey(object);
    }

    /* Determine store type - private keys may be encrypted. */
    if (object->objClass == CKO_PRIVATE_KEY)
        storeType = WOLFPKCS11_STORE_MLDSAKEY_PRIV;
    else
        storeType = WOLFPKCS11_STORE_MLDSAKEY_PUB;

    if (ret == 0) {
        /* Open access to ML-DSA key. */
        ret = wp11_storage_open(storeType, tokenId, objId, object->keyDataLen,
                                &storage);
    }
    if (ret == 0) {
        /* Write encoded ML-DSA key to storage. */
        ret = wp11_storage_write_array(storage, object->keyData,
                                                            object->keyDataLen);

        ret = wp11_storage_close_write(storage, ret);
    }

    return ret;
}
#endif /* WOLFPKCS11_MLDSA */

#ifndef NO_DH
/**
 * Decode the DH key.
 *
 * Encoded private keys are encrypted.
 *
 * @param [in, out]  object  DH key object.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Object_Decode_DhKey(WP11_Object* object)
{
    int ret = 0;

    if (object->objClass == CKO_PRIVATE_KEY) {
        if (object->keyDataLen <= AES_BLOCK_SIZE)
            ret = BAD_FUNC_ARG;
        else if (object->keyDataLen - AES_BLOCK_SIZE > WP11_MAX_DH_KEY_SZ)
            ret = BUFFER_E;
        if (ret == 0) {
            ret = wp11_Object_DecryptKeyData(object, object->data.dhKey->key,
                      object->keyData, object->keyDataLen - AES_BLOCK_SIZE);
            if (ret != 0) {
                wc_ForceZero(object->data.dhKey->key,
                             (word32)(object->keyDataLen - AES_BLOCK_SIZE));
            }
        }
        if (ret == 0)
            object->data.dhKey->len = object->keyDataLen - AES_BLOCK_SIZE;
    }
    else if (object->keyDataLen > WP11_MAX_DH_KEY_SZ) {
        ret = BUFFER_E;
    }
    else {
        XMEMCPY(object->data.dhKey->key, object->keyData, object->keyDataLen);
        object->data.dhKey->len = object->keyDataLen;
    }
    object->encoded = (ret != 0);

    return ret;
}

/**
 * Encode the DH key.
 *
 * Private keys are encrypted.
 *
 * @param [in, out]  object  DH key object.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Object_Encode_DhKey(WP11_Object* object)
{
    int ret = 0;
    unsigned char* oldData = object->keyData;
    int oldLen = object->keyDataLen;
    word32 newLen = object->data.dhKey->len + AES_BLOCK_SIZE;

    object->keyDataLen = (int)newLen;
    /* Allocate buffer to hold encoded key. */
    object->keyData = (unsigned char*)XMALLOC(newLen, NULL,
                                              DYNAMIC_TYPE_TMP_BUFFER);
    if (object->keyData == NULL)
        ret = MEMORY_E;

    if (ret == 0) {
        if (object->objClass == CKO_PRIVATE_KEY) {
            ret = wp11_Object_EncryptKeyData(object, object->keyData,
                                             object->data.dhKey->key,
                                             object->data.dhKey->len);
            if (ret == 0)
                object->keyDataLen = object->data.dhKey->len + AES_BLOCK_SIZE;
        }
        else {
            XMEMCPY(object->keyData, object->data.dhKey->key,
                                                        object->data.dhKey->len);
            object->keyDataLen = object->data.dhKey->len;
        }
    }
    wp11_Object_EncodeDone(object, oldData, oldLen, newLen, ret);

    return ret;
}

/**
 * Load an DH key from storage.
 *
 * @param [in, out]  object   DH key object.
 * @param [in]       tokenId  Id of token this key belongs to.
 * @param [in]       objId    Id of object for token.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  BUFFER_E when loading fails.
 * @return  NOT_AVAILABLE_E when unable to locate data.
 */
static int wp11_Object_Load_DhKey(WP11_Object* object, int tokenId, int objId)
{
    int ret;
    void* storage = NULL;
    unsigned char* der = NULL;
    int len;
    word32 idx = 0;
    int storeType;

    /* Determine store type - private keys may be encrypted. */
    if (object->objClass == CKO_PRIVATE_KEY)
        storeType = WOLFPKCS11_STORE_DHKEY_PRIV;
    else
        storeType = WOLFPKCS11_STORE_DHKEY_PUB;

    /* Open access to DH key. */
    ret = wp11_storage_open_readonly(storeType, tokenId, objId, &storage);
    if (ret == 0) {
        /* Read DH key. */
        ret = wp11_storage_read_alloc_array(storage, &object->keyData,
            &object->keyDataLen);
        if (ret == 0) {
            /* Read DER encoded DH parameters. */
            ret = wp11_storage_read_alloc_array(storage, &der, &len);
        }
        if (ret == 0) {
            /* Decode DH parameters. */
            ret = wc_DhKeyDecode(der, &idx, &object->data.dhKey->params, len);
        }
        if (der != NULL) {
            XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }

        wp11_storage_close(storage);
    }

    return ret;
}

#if !defined(WOLFSSL_DH_EXTRA) || LIBWOLFSSL_VERSION_HEX < 0x04008000
/* Calculates the minimum number of bytes required to encode the value.
 *
 * @param [in] value  Value to be encoded.
 * @return  Number of bytes to encode value.
 */
static word32 wp11_BytePrecision(word32 value)
{
    word32 i;
    for (i = (word32)sizeof(value); i; --i)
        if (value >> ((i - 1) * 8))
            break;

    return i;
}

/* Encode a length for DER.
 *
 * @param [in]  length  Value to encode.
 * @param [out] output  Buffer to encode into.
 * @return  Number of bytes encoded.
 */
static word32 wp11_SetLength(word32 length, byte* output)
{
    /* Start encoding at start of buffer. */
    word32 i = 0;

    if (length < 0x80) {
        /* Only one byte needed to encode. */
        if (output) {
            /* Write out length value. */
            output[i] = (byte)length;
        }
        /* Skip over length. */
        i++;
    }
    else {
        /* Calculate the number of bytes required to encode value. */
        byte j = (byte)wp11_BytePrecision(length);

        if (output) {
            /* Encode count byte. */
            output[i] = j | 0x80;
        }
        /* Skip over count byte. */
        i++;

        /* Encode value as a big-endian byte array. */
        for (; j > 0; --j) {
            if (output) {
                /* Encode next most-significant byte. */
                output[i] = (byte)(length >> ((j - 1) * 8));
            }
            /* Skip over byte. */
            i++;
        }
    }

    /* Return number of bytes in encoded length. */
    return i;
}

/* Encode DH key parameters to DER format into output and setting len to outSz.
 *
 * If output is NULL then max expected size is set to outSz and LENGTH_ONLY_E is
 * returned.
 *
 * Assumes key and outSz are not NULL.
 *
 * @param [in]   key     Dh key with parameters.
 * @param [out]  output  Buffer to place DER data. May be NULL.
 * @param [out]  outSz   Length of DER data.
 *
 * @return  Number of bytes written on success
 * @return  LENGTH_ONLY_E when NULL output buffer passed in. outSz will be set.
 * @return  Other -ve on failure.
 */
static int wp11_DhParamsToDer(DhKey* key, byte* output, word32* outSz)
{
    int ret = 0;
    word32 len = 0, idx = 0, len2;

    len  = 5;                               /* Sequence */
    len += 1 + 4;                           /* Integer */
    len += mp_leading_bit(&key->p) ? 1 : 0;
    len += mp_unsigned_bin_size(&key->p);
    len += 1 + 4;                           /* Integer */
    len += mp_leading_bit(&key->g) ? 1 : 0;
    len += mp_unsigned_bin_size(&key->g);

    if (output == NULL) {
        *outSz = len;
        return LENGTH_ONLY_E;
    }

    if (ret == 0) {
        idx = len;
        len2 = mp_unsigned_bin_size(&key->g);
        idx -= len2;
        ret = mp_to_unsigned_bin(&key->g, output + idx);
    }
    if (ret >= 0) {
        if (mp_leading_bit(&key->g)) {
            output[--idx] = 0x00;
            len2++;
        }
        idx -= wp11_SetLength(len2, NULL);
        wp11_SetLength(len2, output + idx);
        output[--idx] = 0x02;

        len2 = mp_unsigned_bin_size(&key->p);
        idx -= len2;
        ret = mp_to_unsigned_bin(&key->p, output + idx);
    }
    if (ret >= 0) {
        if (mp_leading_bit(&key->p)) {
            output[--idx] = 0x00;
            len2++;
        }
        idx -= wp11_SetLength(len2, NULL);
        wp11_SetLength(len2, output + idx);
        output[--idx] = 0x02;

        len2 = len - idx;
        idx -= wp11_SetLength(len2, NULL);
        idx -= 1;
        output[idx] = 0x30;
        wp11_SetLength(len2, output + idx + 1);
    }
    if (ret >= 0) {
        XMEMMOVE(output, output + idx, len - idx);
        *outSz = len - idx;
    }

    return ret;
}

#define wc_DhParamsToDer    wp11_DhParamsToDer
#endif /* !WOLFSSL_DH_EXTRA || LIBWOLFSSL_VERSION_HEX < 0x04008000 */

/**
 * Store an DH key to storage.
 *
 * @param [in]  object   DH key object.
 * @param [in]  tokenId  Id of token this key belongs to.
 * @param [in]  objId    Id of object for token.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  BUFFER_E when storing fails.
 * @return  NOT_AVAILABLE_E when unable to write data.
 */
static int wp11_Object_Store_DhKey(WP11_Object* object, int tokenId, int objId)
{
    int ret = 0;
    void* storage = NULL;
    unsigned char* der = NULL;
    word32 len = 0;
    int storeType;

    if (object->keyData == NULL) {
        ret = wp11_Object_Encode_DhKey(object);
    }
    if (ret == 0) {
        /* Get length of encoded DH parameters. */
        ret = wc_DhParamsToDer(&object->data.dhKey->params, NULL, &len);
        if (ret == LENGTH_ONLY_E) {
            ret = 0;
        }
    }
    if (ret == 0) {
        /* Allocate buffer to hold encoded key. */
        der = (unsigned char*)XMALLOC(len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (der == NULL)
            ret = MEMORY_E;
    }
    if (ret == 0) {
        /* Encode DH parameters. */
        ret = wc_DhParamsToDer(&object->data.dhKey->params, der, &len);
        if (ret >= 0) {
            ret = 0;
        }
    }

    /* Determine store type - private keys may be encrypted. */
    if (object->objClass == CKO_PRIVATE_KEY)
        storeType = WOLFPKCS11_STORE_DHKEY_PRIV;
    else
        storeType = WOLFPKCS11_STORE_DHKEY_PUB;

    /* Open access to DH key. */
    if (ret == 0) {
        ret = wp11_storage_open(storeType, tokenId, objId,
            object->keyDataLen + len, &storage);
    }
    if (ret == 0) {
        ret = wp11_storage_write_array(storage, object->keyData,
                                                            object->keyDataLen);
        if (ret == 0) {
            /* Write encoded DH parameters to storage. */
            ret = wp11_storage_write_array(storage, der, len);
        }

        ret = wp11_storage_close_write(storage, ret);
    }
    if (der != NULL) {
        XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }

    return ret;
}
#endif /* !NO_DH */

#ifdef WOLFPKCS11_MLKEM
static int MlKemKeyTryDecode(MlKemKey* key, int level, byte* data, word32 len,
                             int devId, CK_OBJECT_CLASS objClass)
{
    int ret;

    ret = wc_MlKemKey_Init(key, level, NULL, devId);
    if (ret == 0) {
        if (objClass == CKO_PRIVATE_KEY) {
            ret = wc_MlKemKey_DecodePrivateKey(key, data, len);
        }
        else {
            ret = wc_MlKemKey_DecodePublicKey(key, data, len);
        }
        if (ret != 0) {
            wc_MlKemKey_Free(key);
        }
    }

    return ret;
}

/**
 * Decode the ML-KEM key.
 *
 * Encoded private keys are encrypted.
 *
 * @param [in, out]  object  ML-KEM key object.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Object_Decode_MlKemKey(WP11_Object* object)
{
    int ret = 0;

    /* A key decoded before, e.g. at an earlier login, holds allocations that
     * re-initialising it would leak. */
    if (!object->encoded)
        wc_MlKemKey_Free(object->data.mlKemKey);

    if (object->objClass == CKO_PRIVATE_KEY) {
        unsigned char* der;
        int len;

        if (object->keyDataLen <= AES_BLOCK_SIZE)
            return BAD_FUNC_ARG;
        len = object->keyDataLen - AES_BLOCK_SIZE;

        der = (unsigned char*)XMALLOC(len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (der == NULL) {
            ret = MEMORY_E;
        }
        if (ret == 0) {
            ret = wp11_Object_DecryptKeyData(object, der, object->keyData, len);
        }
        if (ret == 0) {
            ret = MlKemKeyTryDecode(object->data.mlKemKey, WC_ML_KEM_512,
                                    der, len, object->devId, object->objClass);
            if (ret != 0) {
                ret = MlKemKeyTryDecode(object->data.mlKemKey, WC_ML_KEM_768,
                                        der, len, object->devId,
                                        object->objClass);
            }
            if (ret != 0) {
                ret = MlKemKeyTryDecode(object->data.mlKemKey, WC_ML_KEM_1024,
                                        der, len, object->devId,
                                        object->objClass);
            }
        }
        if (der != NULL) {
            wc_ForceZero(der, len);
            XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
    }
    else {
        ret = MlKemKeyTryDecode(object->data.mlKemKey, WC_ML_KEM_512,
                                object->keyData, object->keyDataLen,
                                object->devId, object->objClass);
        if (ret != 0) {
            ret = MlKemKeyTryDecode(object->data.mlKemKey, WC_ML_KEM_768,
                                    object->keyData, object->keyDataLen,
                                    object->devId, object->objClass);
        }
        if (ret != 0) {
            ret = MlKemKeyTryDecode(object->data.mlKemKey, WC_ML_KEM_1024,
                                    object->keyData, object->keyDataLen,
                                    object->devId, object->objClass);
        }
    }
    object->encoded = (ret != 0);

    return ret;
}

/**
 * Encode the ML-KEM key.
 *
 * Private keys are encoded and then encrypted.
 *
 * @param [in, out]  object  ML-KEM key object.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Object_Encode_MlKemKey(WP11_Object* object)
{
    int ret;
    word32 keyLen = 0;
    unsigned char* oldData = object->keyData;
    int oldLen = object->keyDataLen;

    if (object->objClass == CKO_PRIVATE_KEY) {
        ret = wc_MlKemKey_PrivateKeySize(object->data.mlKemKey, &keyLen);
        if (ret == 0) {
            object->keyDataLen = keyLen + AES_BLOCK_SIZE;
        }
    }
    else {
        ret = wc_MlKemKey_PublicKeySize(object->data.mlKemKey, &keyLen);
        if (ret == 0) {
            object->keyDataLen = keyLen;
        }
    }

    if (ret == 0) {
        object->keyData = (unsigned char*)XMALLOC(object->keyDataLen, NULL,
                                                  DYNAMIC_TYPE_TMP_BUFFER);
        if (object->keyData == NULL)
            ret = MEMORY_E;
    }

    if (ret == 0 && object->objClass == CKO_PRIVATE_KEY) {
        PRIVATE_KEY_UNLOCK();
        ret = wc_MlKemKey_EncodePrivateKey(object->data.mlKemKey,
                                           object->keyData, keyLen);
        PRIVATE_KEY_LOCK();
        if (ret == 0) {
            ret = wp11_Object_EncryptKeyData(object, object->keyData,
                                             object->keyData, keyLen);
        }
    }
    else if (ret == 0 && object->objClass == CKO_PUBLIC_KEY) {
        ret = wc_MlKemKey_EncodePublicKey(object->data.mlKemKey,
                                          object->keyData, keyLen);
    }

    wp11_Object_EncodeDone(object, oldData, oldLen, (word32)object->keyDataLen,
                           ret);

    return ret;
}

/**
 * Load a ML-KEM key from storage.
 *
 * @param [in, out]  object   ML-KEM key object.
 * @param [in]       tokenId  Id of token this key belongs to.
 * @param [in]       objId    Id of object for token.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  BUFFER_E when loading fails.
 * @return  NOT_AVAILABLE_E when unable to locate data.
 */
static int wp11_Object_Load_MlKemKey(WP11_Object* object, int tokenId,
                                     int objId)
{
    int ret;
    void* storage = NULL;
    int storeType;

    if (object->objClass == CKO_PRIVATE_KEY)
        storeType = WOLFPKCS11_STORE_MLKEMKEY_PRIV;
    else
        storeType = WOLFPKCS11_STORE_MLKEMKEY_PUB;

    ret = wp11_storage_open_readonly(storeType, tokenId, objId, &storage);
    if (ret == 0) {
        ret = wp11_storage_read_alloc_array(storage, &object->keyData,
                                            &object->keyDataLen);
        wp11_storage_close(storage);
    }

    return ret;
}

/**
 * Store a ML-KEM key to storage.
 *
 * @param [in]  object   ML-KEM key object.
 * @param [in]  tokenId  Id of token this key belongs to.
 * @param [in]  objId    Id of object for token.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  BUFFER_E when storing fails.
 * @return  NOT_AVAILABLE_E when unable to write data.
 */
static int wp11_Object_Store_MlKemKey(WP11_Object* object, int tokenId,
                                      int objId)
{
    int ret = 0;
    void* storage = NULL;
    int storeType;

    if (object->keyData == NULL) {
        ret = wp11_Object_Encode_MlKemKey(object);
        if (ret != 0)
            return ret;
    }

    if (object->objClass == CKO_PRIVATE_KEY)
        storeType = WOLFPKCS11_STORE_MLKEMKEY_PRIV;
    else
        storeType = WOLFPKCS11_STORE_MLKEMKEY_PUB;

    ret = wp11_storage_open(storeType, tokenId, objId, object->keyDataLen,
                            &storage);
    if (ret == 0) {
        ret = wp11_storage_write_array(storage, object->keyData,
                                       object->keyDataLen);
        ret = wp11_storage_close_write(storage, ret);
    }

    return ret;
}
#endif /* WOLFPKCS11_MLKEM */

#endif /* !WOLFPKCS11_NO_STORE */


#ifndef WOLFPKCS11_NO_STORE

/**
 * Get the length of the secret in a stored symmetric key record.
 *
 * @param [in]   object  Symmetric key object.
 * @param [out]  len     Length of the secret in bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when the record is shorter than the tag.
 * @return  BUFFER_E when the secret does not fit the key buffer.
 */
static int wp11_Object_SymmKeyLen(WP11_Object* object, word32* len)
{
    /* keyDataLen is signed and covers the encrypted payload plus the trailing
     * AES_BLOCK_SIZE tag. Reject lengths below the tag so the payload length
     * below cannot go negative when used as an unsigned length. A length of
     * exactly AES_BLOCK_SIZE is a valid zero-byte secret: the encoder writes
     * symmKey->len + AES_BLOCK_SIZE, so a zero-length key must still load. */
    if (object->keyDataLen < AES_BLOCK_SIZE)
        return BAD_FUNC_ARG;
    if ((word32)(object->keyDataLen - AES_BLOCK_SIZE) > WP11_MAX_SYM_KEY_SZ)
        return BUFFER_E;
    *len = (word32)(object->keyDataLen - AES_BLOCK_SIZE);
    return 0;
}

/**
 * Decode the symmetric key - requires decryption.
 *
 * @param [in, out]  object  Symmetric key object.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Object_Decode_SymmKey(WP11_Object* object)
{
    int ret;
    word32 len = 0;

    ret = wp11_Object_SymmKeyLen(object, &len);
    if (ret == 0) {
        ret = wp11_Object_DecryptKeyData(object, object->data.symmKey->data,
                                         object->keyData, (int)len);
        if (ret != 0)
            wc_ForceZero(object->data.symmKey->data, len);
    }
    if (ret == 0)
        object->data.symmKey->len = len;
    object->encoded = (ret != 0);

    return ret;
}

/**
 * Encode the symmetric key - requires encryption.
 *
 * @param [in, out]  object  Symmetric key object.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Object_Encode_SymmKey(WP11_Object* object)
{
    int ret = 0;
    unsigned char* oldData = object->keyData;
    int oldLen = object->keyDataLen;
    word32 newLen = object->data.symmKey->len + AES_BLOCK_SIZE;

    object->keyDataLen = (int)newLen;
    /* Allocate buffer to hold encoded key. */
    object->keyData = (unsigned char*)XMALLOC(newLen, NULL,
                                              DYNAMIC_TYPE_TMP_BUFFER);
    if (object->keyData == NULL)
        ret = MEMORY_E;

    if (ret == 0) {
        ret = wp11_Object_EncryptKeyData(object, object->keyData,
                                         object->data.symmKey->data,
                                         object->data.symmKey->len);
    }
    wp11_Object_EncodeDone(object, oldData, oldLen, newLen, ret);

    return ret;
}

/**
 * Load an symmetric key from storage.
 *
 * @param [in, out]  object   Symmetric key object.
 * @param [in]       tokenId  Id of token this key belongs to.
 * @param [in]       objId    Id of object for token.
 * @return  0 on success.
 * @return  BUFFER_E when loading fails.
 * @return  NOT_AVAILABLE_E when unable to locate data.
 */
static int wp11_Object_Load_SymmKey(WP11_Object* object, int tokenId, int objId)
{
    int ret;
    void* storage = NULL;
    word32 len = 0;

    /* Open access to symmetric key. */
    ret = wp11_storage_open_readonly(WOLFPKCS11_STORE_SYMMKEY, tokenId, objId,
                                     &storage);
    if (ret == 0) {
        /* Read symmetric key from storage. */
        ret = wp11_storage_read_alloc_array(storage, &object->keyData,
            &object->keyDataLen);
        wp11_storage_close(storage);
    }
    /* CKA_VALUE_LEN is readable before the key is decoded. */
    if (ret == 0 && wp11_Object_SymmKeyLen(object, &len) == 0)
        object->data.symmKey->len = len;

    return ret;
}

/**
 * Store a symmetric key to storage.
 *
 * @param [in]  object   Symmetric key object.
 * @param [in]  tokenId  Id of token this key belongs to.
 * @param [in]  objId    Id of object for token.
 * @return  0 on success.
 * @return  BUFFER_E when storing fails.
 * @return  NOT_AVAILABLE_E when unable to write data.
 */
static int wp11_Object_Store_SymmKey(WP11_Object* object, int tokenId,
                                     int objId)
{
    int ret = 0;
    void* storage = NULL;

    if (object->keyData == NULL) {
        ret = wp11_Object_Encode_SymmKey(object);
    }

    /* Open access to symmetric key. */
    if (ret == 0) {
        ret = wp11_storage_open(WOLFPKCS11_STORE_SYMMKEY, tokenId, objId,
                                object->keyDataLen, &storage);
    }
    if (ret == 0) {
        /* Write symmetric key to storage. */
        ret = wp11_storage_write_array(storage, object->keyData,
                                                            object->keyDataLen);

        ret = wp11_storage_close_write(storage, ret);
    }

    return ret;
}

/* Object record flag: the attribute-array templates follow the category.
 * Records before v2.0 stored WP11_FLAG_* bits 0x0001-0x0200 in this word. */
#define WP11_OBJ_REC_TMPL  0x80000000U
/* Object record flag: the key data is under the public-object key. */
#define WP11_OBJ_REC_PUBKEY  0x40000000U

static int wp11_Object_Load_Object(WP11_Object* object, int tokenId, int objId)
{
    int ret;
    void* storage = NULL;
    word32 recFlags = 0;

    /* Open access to key object. */
    ret = wp11_storage_open_readonly(WOLFPKCS11_STORE_OBJECT, tokenId, objId,
        &storage);
    if (ret == 0) {
        /* Read the IV. (12) */
        ret = wp11_storage_read_fixed_array(storage, object->iv,
                                                            sizeof(object->iv));
        if (ret == 0) {
            /* Read handle value. (8) */
            ret = wp11_storage_read_ulong(storage, &object->handle);
        }
        if (ret == 0) {
            /* Read object class. (8) */
            ret = wp11_storage_read_ulong(storage, &object->objClass);
        }
        if (ret == 0) {
            /* Read key gen mechanism. (8) */
            ret = wp11_storage_read_ulong(storage, &object->keyGenMech);
        }
        if (ret == 0) {
            /* Read whether the object is on a token. (1) */
            byte onToken = 0;
            ret = wp11_storage_read_boolean(storage, &onToken);
            if (ret == 0) {
                object->onToken = (onToken != 0);
            }
        }
        if (ret == 0) {
            /* Read whether the object is local. (1) */
            byte local = 0;
            ret = wp11_storage_read_boolean(storage, &local);
            if (ret == 0) {
                object->local = (local != 0);
            }
        }
        if (ret == 0) {
            /* Record format flags. (4) */
            ret = wp11_storage_read_word32(storage, &recFlags);
            object->pubKeyRec = (recFlags & WP11_OBJ_REC_PUBKEY) != 0;
        }
        if (ret == 0) {
            /* Read the operational flags of the object. (4) */
            ret = wp11_storage_read_word32(storage, &object->opFlag);
        }
        if (ret == 0) {
            /* Read the start date. (8) */
            ret = wp11_storage_read_fixed_array(storage,
                  (unsigned char*)object->startDate, sizeof(object->startDate));
        }
        if (ret == 0) {
            /* Read the end date. (8) */
            ret = wp11_storage_read_fixed_array(storage,
                      (unsigned char*)object->endDate, sizeof(object->endDate));
        }

        if (ret == 0) {
            /* Read id for the object. (variable keyIdLen) */
            ret = wp11_storage_read_alloc_array(storage, &object->keyId,
                                                &object->keyIdLen);
        }
        if (ret == 0) {
            /* Read label for the object. (variable labelLen) */
            ret = wp11_storage_read_alloc_array(storage, &object->label,
                                                &object->labelLen);
        }
        if (ret == 0) {
            /* Read issuer of the object. (variable issuerLen) */
            ret = wp11_storage_read_alloc_array(storage, &object->issuer,
                                                &object->issuerLen);
            if (ret == 0) {
                /* Read serial number of the object. (variable serialLen) */
                ret = wp11_storage_read_alloc_array(storage,
                    &object->serial, &object->serialLen);

                if (ret == 0) {
                    /* Read subject of the object. (variable subjectLen) */
                    ret = wp11_storage_read_alloc_array(storage,
                       &object->subject, &object->subjectLen);
                }
                if (ret == 0) {
                    /* Read the category of the object. (4) */
                    ret = wp11_storage_read_word32(storage, &object->category);
                }
#ifdef WOLFPKCS11_NSS
                if (ret == 0) {
                    /* Read email of the object. (variable emailLen) */
                    ret = wp11_storage_read_alloc_array(storage,
                        &object->email, &object->emailLen);
                    if (ret == BUFFER_E) {
                        object->emailLen = 0;
                        ret = 0;
                    }
                }
#endif
                if (ret == 0 && (recFlags & WP11_OBJ_REC_TMPL) != 0) {
                    /* Read the attribute-array templates. (variable) */
                    ret = wp11_storage_read_alloc_array(storage,
                        &object->attrTmpl, &object->attrTmplLen);
                    /* Only a record that ends before the length is older. */
                    if (ret == BUFFER_E && object->attrTmplLen == 0)
                        ret = 0;
                    else if (ret == BUFFER_E) {
                        object->attrTmplLen = 0;
                        ret = ASN_PARSE_E;
                    }
                }
            }
            else if (ret == BUFFER_E) {
                /* Older version of the storage format, doesn't have these, so
                 * skip reading.
                 */
                object->issuerLen = 0;
                ret = 0;
            }
        }

        wp11_storage_close(storage);
    }
    return ret;
}

/**
 * Load a key object from storage.
 *
 * @param [in, out]  object   Key object.
 * @param [in]       tokenId  Id of token this key belongs to.
 * @param [in]       objId    Id of object for token.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  BUFFER_E when loading fails.
 * @return  NOT_AVAILABLE_E when unable to locate data.
 */
static int wp11_Object_Load(WP11_Object* object, int tokenId, int objId)
{
    int ret;

    ret = wp11_Object_Load_Object(object, tokenId, objId);
    if (ret == 0) {
        /* Now that we know the object class, allocate type-specific data */
        ret = wp11_Object_AllocateTypeData(object);
    }
    if (ret == 0) {
        if (object->objClass == CKO_CERTIFICATE) {
            ret = wp11_Object_Load_Cert(object, tokenId, objId);
        }
#ifdef WOLFPKCS11_NSS
        else if (object->objClass == CKO_NSS_TRUST) {
            ret = wp11_Object_Load_Trust(object, tokenId, objId);
        }
#endif
        else if (object->objClass == CKO_DATA) {
            ret = wp11_Object_Load_Data(object, tokenId, objId);
        }
        else {
            /* Load separate key data. */
            switch (object->type) {
            #ifndef NO_RSA
                case CKK_RSA:
                    ret = wp11_Object_Load_RsaKey(object, tokenId, objId);
                    break;
            #endif
            #ifdef HAVE_ECC
                case CKK_EC:
                    ret = wp11_Object_Load_EccKey(object, tokenId, objId);
                    break;
            #endif
            #ifdef WOLFPKCS11_MLDSA
                case CKK_ML_DSA:
                    ret = wp11_Object_Load_MldsaKey(object, tokenId, objId);
                    break;
            #endif
            #ifndef NO_DH
                case CKK_DH:
                    ret = wp11_Object_Load_DhKey(object, tokenId, objId);
                    break;
            #endif
            #ifdef WOLFPKCS11_MLKEM
                case CKK_ML_KEM:
                    ret = wp11_Object_Load_MlKemKey(object, tokenId, objId);
                    break;
            #endif
            #ifdef WOLFPKCS11_LMS
                case CKK_HSS:
                    ret = wp11_Object_Load_HssKey(object, tokenId, objId);
                    break;
            #endif
            #ifdef WOLFPKCS11_XMSS
                case CKK_XMSS:
                case CKK_XMSSMT:
                    ret = wp11_Object_Load_XmssKey(object, tokenId, objId);
                    break;
            #endif
            #ifndef NO_AES
                case CKK_AES:
            #endif
            #ifdef WOLFPKCS11_HKDF
                case CKK_HKDF:
            #endif
                case CKK_GENERIC_SECRET:
                    ret = wp11_Object_Load_SymmKey(object, tokenId, objId);
                    break;
                default:
                    ret = NOT_AVAILABLE_E;
            }
        }
    }
    if (ret == 0 && wp11_Object_IsEncrypted(object))
        object->undecoded = 1;

    return ret;
}

static int wp11_Object_Store_Object(WP11_Object* object, int tokenId, int objId)
{
    int ret;
    void* storage = NULL;
    word32 recFlags = WP11_OBJ_REC_TMPL;
    int variableSz = (object->keyIdLen + object->labelLen +
        object->issuerLen + object->serialLen + object->subjectLen
#ifdef WOLFPKCS11_NSS
        + object->emailLen
#endif
        + object->attrTmplLen);

    if (object->pubKeyRec)
        recFlags |= WP11_OBJ_REC_PUBKEY;
    /* Open access to key object. */
    ret = wp11_storage_open(WOLFPKCS11_STORE_OBJECT, tokenId, objId, variableSz,
        &storage);
    if (ret == 0) {
        /* Write the IV (12) */
        ret = wp11_storage_write_fixed_array(storage, object->iv,
                                             sizeof(object->iv));
        if (ret == 0) {
            /* Write handle value. (8) */
            ret = wp11_storage_write_ulong(storage, object->handle);
        }
        if (ret == 0) {
            /* Write object class. (8) */
            ret = wp11_storage_write_ulong(storage, object->objClass);
        }
        if (ret == 0) {
            /* Write key gen mechanism. (8) */
            ret = wp11_storage_write_ulong(storage, object->keyGenMech);
        }
        if (ret == 0) {
            /* Write whether the object is on a token. (1) */
            ret = wp11_storage_write_boolean(storage, object->onToken);
        }
        if (ret == 0) {
            /* Write whether the object is local. (1) */
            ret = wp11_storage_write_boolean(storage, object->local);
        }
        if (ret == 0) {
            /* Record format flags. (4) */
            ret = wp11_storage_write_word32(storage, recFlags);
        }
        if (ret == 0) {
            /* Write the operational flags of the object. (4) */
            ret = wp11_storage_write_word32(storage, object->opFlag);
        }
        if (ret == 0) {
            /* Write the start date. (8) */
            ret = wp11_storage_write_fixed_array(storage,
                  (unsigned char*)object->startDate, sizeof(object->startDate));
        }
        if (ret == 0) {
            /* Write the end date. (8) */
            ret = wp11_storage_write_fixed_array(storage,
                      (unsigned char*)object->endDate, sizeof(object->endDate));
        }

        if (ret == 0) {
            /* Write id of the object. (variable keyIdLen) */
            ret = wp11_storage_write_array(storage, object->keyId,
                                                              object->keyIdLen);
        }
        if (ret == 0) {
            /* Write label of the object. (variable labelLen) */
            ret = wp11_storage_write_array(storage, object->label,
                                                              object->labelLen);
        }
        if (ret == 0) {
            /* Write issuer of the object. (variable issuerLen) */
            ret = wp11_storage_write_array(storage, object->issuer,
                                           object->issuerLen);
        }
        if (ret == 0) {
            /* Write serial of the object. (variable serialLen) */
            ret = wp11_storage_write_array(storage, object->serial,
                                           object->serialLen);
        }
        if (ret == 0) {
            /* Write subject of the object. (variable subjectLen) */
            ret = wp11_storage_write_array(storage, object->subject,
                                           object->subjectLen);
        }
        if (ret == 0) {
            /* Write the category of the object. (4) */
            ret = wp11_storage_write_word32(storage, object->category);
        }
#ifdef WOLFPKCS11_NSS
        if (ret == 0) {
            /* Write email of the object. (variable emailLen) */
            ret = wp11_storage_write_array(storage, object->email,
                                            object->emailLen);
        }
#endif
        if (ret == 0) {
            /* Write the attribute-array templates. (variable) */
            ret = wp11_storage_write_array(storage, object->attrTmpl,
                                           object->attrTmplLen);
        }

        ret = wp11_storage_close_write(storage, ret);
    }
    return ret;
}

static int wp11_Object_StoreType(WP11_Object* object);

/**
 * Store a key object to storage.
 *
 * @param [in]  object   Key object.
 * @param [in]  tokenId  Id of token this key belongs to.
 * @param [in]  objId    Id of object for token.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  FIND_FULL_E when a store without a batch has no room for a record.
 * @return  BUFFER_E when storing fails.
 * @return  NOT_AVAILABLE_E when unable to write data.
 */
static int wp11_Object_Store(WP11_Object* object, int tokenId, int objId)
{
    int ret = 0;
    int keyLast = 1;
#ifndef WP11_STORE_BATCH
    int openRet;
    void* storage = NULL;
#endif

    /* Bind decoded key data to the current policy before writing anything, so
     * a failure leaves the stored record unchanged. */
    if (object->unbound && !object->encoded && wp11_Object_IsEncrypted(object))
        ret = wp11_Object_Encode(object, 0);
#ifndef WP11_STORE_BATCH
    /* The object record goes last when the key or value record is a new one,
     * as when an object replaces one of another store type: a full store
     * refuses that, and the replaced object's record must still be there. */
    if (ret == 0) {
        openRet = wp11_storage_open_readonly(wp11_Object_StoreType(object),
            tokenId, objId, &storage);
        if (openRet == 0)
            wp11_storage_close(storage);
        keyLast = (openRet != NOT_AVAILABLE_E);
    }
#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
    if (ret == 0 && wp11_Stateful_IsKey(object))
        ret = wp11_Stateful_Reserve(object, tokenId, objId, &keyLast);
#endif
#endif
    /* Open access to key object. */
    if (ret == 0 && keyLast)
        ret = wp11_Object_Store_Object(object, tokenId, objId);

    if (ret == 0) {
        if (object->objClass == CKO_CERTIFICATE) {
            ret = wp11_Object_Store_Cert(object, tokenId, objId);
        }
#ifdef WOLFPKCS11_NSS
        else if (object->objClass == CKO_NSS_TRUST) {
            ret = wp11_Object_Store_Trust(object, tokenId, objId);
        }
#endif
        else if (object->objClass == CKO_DATA) {
            ret = wp11_Object_Store_Data(object, tokenId, objId);
        }
        else {
            /* Store key data separately. */
            switch (object->type) {
            #ifndef NO_RSA
                case CKK_RSA:
                    ret = wp11_Object_Store_RsaKey(object, tokenId, objId);
                    break;
            #endif
            #ifdef HAVE_ECC
                case CKK_EC:
                    ret = wp11_Object_Store_EccKey(object, tokenId, objId);
                    break;
            #endif
            #ifdef WOLFPKCS11_MLDSA
                case CKK_ML_DSA:
                    ret = wp11_Object_Store_MldsaKey(object, tokenId, objId);
                    break;
            #endif
            #ifndef NO_DH
                case CKK_DH:
                    ret = wp11_Object_Store_DhKey(object, tokenId, objId);
                    break;
            #endif
            #ifdef WOLFPKCS11_MLKEM
                case CKK_ML_KEM:
                    ret = wp11_Object_Store_MlKemKey(object, tokenId, objId);
                    break;
            #endif
            #ifdef WOLFPKCS11_LMS
                case CKK_HSS:
                    ret = wp11_Object_Store_HssKey(object, tokenId, objId);
                    break;
            #endif
            #ifdef WOLFPKCS11_XMSS
                case CKK_XMSS:
                case CKK_XMSSMT:
                    ret = wp11_Object_Store_XmssKey(object, tokenId, objId);
                    break;
            #endif
            #ifndef NO_AES
                case CKK_AES:
            #endif
            #ifdef WOLFPKCS11_HKDF
                case CKK_HKDF:
            #endif
                case CKK_GENERIC_SECRET:
                    ret = wp11_Object_Store_SymmKey(object, tokenId, objId);
                    break;
                default:
                    ret = NOT_AVAILABLE_E;
            }
        }
    }
    if (ret == 0 && !keyLast)
        ret = wp11_Object_Store_Object(object, tokenId, objId);

    return ret;
}

/**
 * Decode the key object. Private keys require decryption.
 *
 * When decryption authentication fails then the wrong user is trying to access
 * the private key.
 *
 * @param [in, out]  object  Key object.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Object_Decode(WP11_Object* object)
{
    int ret;

    if (object->objClass == CKO_CERTIFICATE) {
        wp11_Object_Decode_Cert(object);
        ret = 0;
    }
#ifdef WOLFPKCS11_NSS
    else if (object->objClass == CKO_NSS_TRUST) {
        ret = wp11_Object_Decode_Trust(object);
    }
#endif
    else if (object->objClass == CKO_DATA) {
        wp11_Object_Decode_Data(object);
        ret = 0;
    }
    else {
        switch (object->type) {
        #ifndef NO_RSA
            case CKK_RSA:
                ret = wp11_Object_Decode_RsaKey(object);
                break;
        #endif
        #ifdef HAVE_ECC
            case CKK_EC:
                ret = wp11_Object_Decode_EccKey(object);
                break;
        #endif
        #ifdef WOLFPKCS11_MLDSA
            case CKK_ML_DSA:
                ret = wp11_Object_Decode_MldsaKey(object);
                break;
        #endif
        #ifndef NO_DH
            case CKK_DH:
                ret = wp11_Object_Decode_DhKey(object);
                break;
        #endif
        #ifdef WOLFPKCS11_MLKEM
            case CKK_ML_KEM:
                ret = wp11_Object_Decode_MlKemKey(object);
                break;
        #endif
        #ifdef WOLFPKCS11_LMS
            case CKK_HSS:
                ret = wp11_Object_Decode_HssKey(object);
                break;
        #endif
        #ifdef WOLFPKCS11_XMSS
            case CKK_XMSS:
            case CKK_XMSSMT:
                ret = wp11_Object_Decode_XmssKey(object);
                break;
        #endif
        #ifndef NO_AES
            case CKK_AES:
        #endif
        #ifdef WOLFPKCS11_HKDF
            case CKK_HKDF:
        #endif
            case CKK_GENERIC_SECRET:
                ret = wp11_Object_Decode_SymmKey(object);
                break;
            default:
                ret = NOT_AVAILABLE_E;
        }
    }

    if (ret == 0) {
        object->undecoded = 0;
        /* Older releases stored derived secret keys with no class. Adopt the
         * secret key class and rebind the key data to it straight away. */
        if (object->objClass == (CK_OBJECT_CLASS)-1 &&
                WP11_KeyType_IsSecret(object->type)) {
            object->objClass = CKO_SECRET_KEY;
            if (wp11_Object_Encode(object, 0) != 0)
                object->objClass = (CK_OBJECT_CLASS)-1;
        }
    }
    /* Authentication failure means this object isn't for this user. */
    if (ret == AES_GCM_AUTH_E)
        ret = 0;

    return ret;
}

/**
 * Encode the key object. Private keys require encryption.
 *
 * @param [in, out]  object   Key object.
 * @param [in]       protect  Unencrypted private key data is cleared.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Object_EncodeData(WP11_Object* object, int protect)
{
    int ret;

#ifdef WOLFPKCS11_NSS
    if ((object->objClass == CKO_CERTIFICATE) ||
        (object->objClass == CKO_NSS_TRUST))
#else
    if (object->objClass == CKO_CERTIFICATE)
#endif
        ret = 0;
    else if (object->objClass == CKO_DATA) {
        ret = 0;
    }
    else {
        switch (object->type) {
        #ifndef NO_RSA
            case CKK_RSA:
                ret = wp11_Object_Encode_RsaKey(object);
                if (protect && ret == 0 && object->objClass == CKO_PRIVATE_KEY) {
                    wc_FreeRsaKey(object->data.rsaKey);
                    object->encoded = 1;
                }
                break;
        #endif
        #ifdef HAVE_ECC
            case CKK_EC:
                ret = wp11_Object_Encode_EccKey(object);
                if (protect && ret == 0 && object->objClass == CKO_PRIVATE_KEY) {
                    wc_ecc_free(object->data.ecKey);
                    object->encoded = 1;
                }
                break;
        #endif
        #ifdef WOLFPKCS11_MLDSA
            case CKK_ML_DSA:
                ret = wp11_Object_Encode_MldsaKey(object);
                if (protect && ret == 0 && object->objClass == CKO_PRIVATE_KEY) {
                    wc_MlDsaKey_Free(object->data.mldsaKey);
                    object->encoded = 1;
                }
                break;
        #endif
        #ifndef NO_DH
            case CKK_DH:
                ret = wp11_Object_Encode_DhKey(object);
                if (protect && ret == 0 && object->objClass == CKO_PRIVATE_KEY) {
                    wc_ForceZero(object->data.dhKey->key, object->data.dhKey->len);
                    object->encoded = 1;
                }
                break;
        #endif
        #ifdef WOLFPKCS11_MLKEM
            case CKK_ML_KEM:
                ret = wp11_Object_Encode_MlKemKey(object);
                if (protect && ret == 0 && object->objClass == CKO_PRIVATE_KEY) {
                    wc_MlKemKey_Free(object->data.mlKemKey);
                    object->encoded = 1;
                }
                break;
        #endif
        #ifdef WOLFPKCS11_LMS
            case CKK_HSS:
                ret = wp11_Object_Encode_HssKey(object);
        #ifdef WOLFPKCS11_LMS_PRIVATE
                if (protect && ret == 0 && object->objClass == CKO_PRIVATE_KEY) {
                    wc_LmsKey_Free(object->data.lmsKey);
                    object->encoded = 1;
                    object->statefulState = 0;
                }
        #endif
                break;
        #endif
        #ifdef WOLFPKCS11_XMSS
            case CKK_XMSS:
            case CKK_XMSSMT:
                ret = wp11_Object_Encode_XmssKey(object);
        #ifdef WOLFPKCS11_XMSS_PRIVATE
                if (protect && ret == 0 &&
                        object->objClass == CKO_PRIVATE_KEY) {
                    wc_XmssKey_Free(object->data.xmssKey);
                    object->encoded = 1;
                    object->statefulState = 0;
                }
        #endif
                break;
        #endif
        #ifndef NO_AES
            case CKK_AES:
        #endif
        #ifdef WOLFPKCS11_HKDF
            case CKK_HKDF:
        #endif
            case CKK_GENERIC_SECRET:
                ret = wp11_Object_Encode_SymmKey(object);
                if (protect && ret == 0) {
                    wc_ForceZero(object->data.symmKey->data, object->data.symmKey->len);
                    object->encoded = 1;
                }
                break;
            default:
                ret = NOT_AVAILABLE_E;
        }
    }

    return ret;
}

/**
 * Check whether the object's encoded key data is encrypted with the token key.
 *
 * @param [in]  object  Key object.
 * @return  1 when the encoded key data is encrypted.
 * @return  0 otherwise.
 */
static int wp11_Object_IsEncrypted(WP11_Object* object)
{
    int encrypt = object->objClass == CKO_PRIVATE_KEY ||
                  object->type == CKK_AES ||
                  object->type == CKK_GENERIC_SECRET;

#ifdef WOLFPKCS11_HKDF
    encrypt = encrypt || object->type == CKK_HKDF;
#endif

    return encrypt;
}

static int wp11_Object_Encode(WP11_Object* object, int protect)
{
    int ret = 0;
    int encrypt = wp11_Object_IsEncrypted(object);
    byte oldIv[GCM_NONCE_MID_SZ];

    /* Every AES-GCM encryption under the token key needs a fresh nonce. Do
     * this immediately before encoding, while the plaintext is still the
     * source of the ciphertext that will be persisted. */
    XMEMCPY(oldIv, object->iv, sizeof(oldIv));
    if (encrypt) {
        WP11_Lock_LockRW(&object->slot->token.rngLock);
        ret = wc_RNG_GenerateBlock(&object->slot->token.rng, object->iv,
                                   sizeof(object->iv));
        WP11_Lock_UnlockRW(&object->slot->token.rngLock);
    }
    if (ret == 0)
        ret = wp11_Object_EncodeData(object, protect);
    /* The previous record stays in use when the encode fails. */
    if (ret != 0)
        XMEMCPY(object->iv, oldIv, sizeof(object->iv));

    return ret;
}

#ifndef WOLFPKCS11_NO_STORE
/* Encrypted key data for an object that is swapped in or out on re-key. */
typedef struct WP11_ReKeyData {
    WP11_Object* object;                  /* Object the key data is for    */
    byte* keyData;                        /* Key data not in the object    */
    byte iv[FIELD_SIZE(WP11_Object, iv)]; /* IV used with keyData          */
    byte stateful;                        /* resealed holds the old mark   */
    byte resealed;                        /* statefulResealed before       */
} WP11_ReKeyData;

/**
 * Check whether the object has stored key data encrypted with the token key,
 * or with the public-object key.
 *
 * @param [in]  object  Key object.
 * @param [in]  pub     1 for the public-object key, 0 for the token key.
 * @return  1 when the key data must be re-encrypted on a change of that key.
 * @return  0 otherwise.
 */
static int wp11_Object_NeedsReKey(WP11_Object* object, int pub)
{
    if (object->keyData == NULL || object->pubKeyRec != pub)
        return 0;
    if (object->objClass != CKO_PRIVATE_KEY &&
            object->objClass != CKO_SECRET_KEY) {
        return 0;
    }
#ifdef WOLFPKCS11_TPM
    if (object->opFlag & WP11_FLAG_TPM)
        return 0;
#endif
#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
    /* Re-keyed by wp11_Stateful_ReKey: the record holds its own IV. */
    if (wp11_Stateful_IsKey(object))
        return 0;
#endif
    return wp11_Object_IsEncrypted(object);
}

/**
 * Re-encrypt the object's stored key data under a new token key and fresh IV.
 *
 * @param [in]   object  Key object.
 * @param [in]   oldKey  Token key the key data is currently encrypted with.
 * @param [in]   newKey  Token key to encrypt the key data with.
 * @param [out]  reKey   New encrypted key data and IV.
 * @return  0 on success.
 * @return  AES_GCM_AUTH_E when the key data is not encrypted with oldKey.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  Other -ve on failure.
 */
static int wp11_Object_ReKey(WP11_Object* object, byte* oldKey, byte* newKey,
                             WP11_ReKeyData* reKey)
{
    int ret = 0;
    int len = 0;
    byte* plain = NULL;
    byte buf[WP11_POLICY_AAD_SZ];
    byte* aad = buf;
    word32 aadSz = 0;

    /* Key data is the encrypted payload followed by the AES-GCM tag. */
    if (object->keyDataLen < AES_BLOCK_SIZE)
        ret = BAD_FUNC_ARG;
    if (ret == 0) {
        len = object->keyDataLen - AES_BLOCK_SIZE;
        /* Non-zero allocation for a zero-length secret. */
        plain = (byte*)XMALLOC(len + 1, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        reKey->keyData = (byte*)XMALLOC(object->keyDataLen, NULL,
                                        DYNAMIC_TYPE_TMP_BUFFER);
        if (plain == NULL || reKey->keyData == NULL)
            ret = MEMORY_E;
    }
    if (ret == 0)
        ret = wp11_Object_PolicyAad(object, buf, &aad, &aadSz);
    if (ret == 0) {
        ret = wp11_DecryptData(plain, object->keyData, len, oldKey,
                               sizeof(object->slot->token.key), object->iv,
                               sizeof(object->iv), aad, aadSz, object->devId);
        /* Key data stored before policy binding has no AAD or templates. */
        if (ret == AES_GCM_AUTH_E && object->attrTmplLen == 0) {
            ret = wp11_DecryptData(plain, object->keyData, len, oldKey,
                                   sizeof(object->slot->token.key),
                                   object->iv, sizeof(object->iv), NULL, 0,
                                   object->devId);
        }
    }
    if (ret == 0) {
        WP11_Lock_LockRW(&object->slot->token.rngLock);
        ret = wc_RNG_GenerateBlock(&object->slot->token.rng, reKey->iv,
                                   sizeof(reKey->iv));
        WP11_Lock_UnlockRW(&object->slot->token.rngLock);
    }
    if (ret == 0) {
        ret = wp11_EncryptData(reKey->keyData, plain, len, newKey,
                               sizeof(object->slot->token.key), reKey->iv,
                               sizeof(reKey->iv), aad, aadSz, object->devId);
    }
    wp11_Object_PolicyAadFree(aad, buf);

    if (plain != NULL) {
        wc_ForceZero(plain, len + 1);
        XFREE(plain, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    if (ret != 0) {
        XFREE(reKey->keyData, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        reKey->keyData = NULL;
    }

    return ret;
}

/**
 * Create new encrypted key data for all protected token objects. Only a
 * stateful key changes: it may take over a newer stored record.
 * Must be called with the slot lock and the token lock held.
 *
 * @param [in]   token   Token object.
 * @param [in]   oldKey  Current token key. NULL to leave its keys.
 * @param [in]   newKey  New token key.
 * @param [in]   oldPub  Current public-object key. NULL to leave its keys.
 * @param [in]   newPub  New public-object key.
 * @param [out]  reKey   New key data for each token object.
 * @param [out]  cnt     Number of entries in reKey.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  Other -ve on failure. Key data that does not decrypt under its key
 *          is left as it is.
 */
static int wp11_Token_ReKeyPrepare(WP11_Token* token, byte* oldKey,
                                   byte* newKey, byte* oldPub, byte* newPub,
                                   WP11_ReKeyData** reKey, int* cnt)
{
    int ret = 0;
    int i;
    WP11_Object* object;
    WP11_ReKeyData* data;

    *reKey = NULL;
    *cnt = 0;
    for (object = token->object; object != NULL; object = object->next)
        (*cnt)++;
    if (*cnt == 0)
        return 0;

    data = (WP11_ReKeyData*)XMALLOC(*cnt * sizeof(*data), NULL,
                                    DYNAMIC_TYPE_TMP_BUFFER);
    if (data == NULL) {
        *cnt = 0;
        return MEMORY_E;
    }
    XMEMSET(data, 0, *cnt * sizeof(*data));

    object = token->object;
    for (i = 0; ret == 0 && i < *cnt; i++) {
        data[i].object = object;
        if (oldKey != NULL && wp11_Object_NeedsReKey(object, 0)) {
            ret = wp11_Object_ReKey(object, oldKey, newKey, &data[i]);
            if (ret == AES_GCM_AUTH_E)
                ret = 0;
        }
        else if (oldPub != NULL && wp11_Object_NeedsReKey(object, 1)) {
            ret = wp11_Object_ReKey(object, oldPub, newPub, &data[i]);
            if (ret == AES_GCM_AUTH_E || ret == BAD_FUNC_ARG)
                ret = 0;
        }
    #ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
        else if (oldKey != NULL && wp11_Stateful_IsKey(object) &&
                object->keyData != NULL) {
            XMEMCPY(data[i].iv, object->iv, sizeof(data[i].iv));
            data[i].stateful = 1;
            data[i].resealed = object->statefulResealed;
            ret = wp11_Stateful_ReKey(object, oldKey, newKey,
                &data[i].keyData);
            if (ret == AES_GCM_AUTH_E || ret == BAD_FUNC_ARG)
                ret = 0;
        }
    #endif
        object = object->next;
    }

    *reKey = data;
    return ret;
}

/**
 * Exchange each object's key data and IV with those in the re-key data.
 * Calling a second time restores the original key data.
 * Must be called with the slot lock and the token lock held.
 *
 * @param [in, out]  reKey  Re-key data.
 * @param [in]       cnt    Number of entries in reKey.
 */
static void wp11_Token_ReKeySwap(WP11_ReKeyData* reKey, int cnt)
{
    int i;
    byte* keyData;
    byte iv[FIELD_SIZE(WP11_Object, iv)];
    WP11_Object* object;

    for (i = 0; i < cnt; i++) {
        if (reKey[i].keyData != NULL) {
            object = reKey[i].object;

            keyData = object->keyData;
            object->keyData = reKey[i].keyData;
            reKey[i].keyData = keyData;

            XMEMCPY(iv, object->iv, sizeof(iv));
            XMEMCPY(object->iv, reKey[i].iv, sizeof(object->iv));
            XMEMCPY(reKey[i].iv, iv, sizeof(reKey[i].iv));
        }
    }
}

#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
/**
 * Put back the re-seal marks that a failed re-key set on stateful keys.
 * Must be called with the token lock held.
 *
 * @param [in]  reKey  Re-key data.
 * @param [in]  cnt    Number of entries in reKey.
 */
static void wp11_Token_ReKeyUndoMarks(WP11_ReKeyData* reKey, int cnt)
{
    int i;

    for (i = 0; i < cnt; i++) {
        if (reKey[i].stateful)
            reKey[i].object->statefulResealed = reKey[i].resealed;
    }
}
#endif

/**
 * Free the re-key data.
 *
 * @param [in]  reKey  Re-key data. May be NULL.
 * @param [in]  cnt    Number of entries in reKey.
 */
static void wp11_Token_ReKeyFree(WP11_ReKeyData* reKey, int cnt)
{
    int i;

    if (reKey != NULL) {
        for (i = 0; i < cnt; i++)
            XFREE(reKey[i].keyData, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(reKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
}
#endif /* !WOLFPKCS11_NO_STORE */

/**
 * Discard the decoded key material of an object, keeping its encrypted form.
 *
 * @param [in, out]  object  Key object.
 */
static void wp11_Object_Scrub(WP11_Object* object)
{
    switch (object->type) {
    #ifndef NO_RSA
        case CKK_RSA:
            if (object->objClass == CKO_PRIVATE_KEY) {
                wc_FreeRsaKey(object->data.rsaKey);
                object->encoded = 1;
            }
            break;
    #endif
    #ifdef HAVE_ECC
        case CKK_EC:
            if (object->objClass == CKO_PRIVATE_KEY) {
                wc_ecc_free(object->data.ecKey);
                object->encoded = 1;
            }
            break;
    #endif
    #ifdef WOLFPKCS11_MLDSA
        case CKK_ML_DSA:
            if (object->objClass == CKO_PRIVATE_KEY) {
                wc_MlDsaKey_Free(object->data.mldsaKey);
                object->encoded = 1;
            }
            break;
    #endif
    #ifndef NO_DH
        case CKK_DH:
            if (object->objClass == CKO_PRIVATE_KEY) {
                wc_ForceZero(object->data.dhKey->key, object->data.dhKey->len);
                object->encoded = 1;
            }
            break;
    #endif
    #ifdef WOLFPKCS11_MLKEM
        case CKK_ML_KEM:
            if (object->objClass == CKO_PRIVATE_KEY) {
                wc_MlKemKey_Free(object->data.mlKemKey);
                object->encoded = 1;
            }
            break;
    #endif
    #ifdef WOLFPKCS11_LMS_PRIVATE
        case CKK_HSS:
            if (object->objClass == CKO_PRIVATE_KEY) {
                wc_LmsKey_Free(object->data.lmsKey);
                object->encoded = 1;
                object->statefulState = 0;
            }
            break;
    #endif
    #ifdef WOLFPKCS11_XMSS_PRIVATE
        case CKK_XMSS:
        case CKK_XMSSMT:
            if (object->objClass == CKO_PRIVATE_KEY) {
                wc_XmssKey_Free(object->data.xmssKey);
                object->encoded = 1;
                object->statefulState = 0;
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
            wc_ForceZero(object->data.symmKey->data, object->data.symmKey->len);
            object->encoded = 1;
            break;
        default:
            break;
    }
}

/**
 * Encrypt the token's decoded objects with the current token key.
 *
 * @param [in, out]  token    Token object.
 * @param [in]       protect  Unencrypted private key data is cleared.
 * @return  0 on success.
 * @return  -ve on failure of any object.
 */
static int wp11_Token_EncodeObjects(WP11_Token* token, int protect)
{
    int ret = 0;
    int err;
    WP11_Object* object;

    for (object = token->object; object != NULL; object = object->next) {
        if (wp11_Object_IsEncrypted(object) && !object->encoded &&
                !object->undecoded) {
            err = wp11_Object_Encode(object, protect);
            if (ret == 0)
                ret = err;
        }
    }

    return ret;
}

#ifndef WOLFPKCS11_NO_STORE
/**
 * Decode the token's encrypted objects not decoded yet and the objects
 * marked undecoded. An object that fails to decode is marked undecoded.
 *
 * @param [in, out]  token  Token object.
 * @param [in]       priv   Whether to decode private objects. NSS builds
 *                          always do.
 */
static void wp11_Token_DecodeObjects(WP11_Token* token, int priv)
{
    WP11_Object* object;

#ifdef WOLFPKCS11_NSS
    (void)priv;
#endif
    for (object = token->object; object != NULL; object = object->next) {
    #ifndef WOLFPKCS11_NSS
        if (!priv && (wp11_Object_ListFlags(object) & WP11_FLAG_PRIVATE))
            continue;
    #endif
        if (((wp11_Object_IsEncrypted(object) && object->encoded) ||
                object->undecoded) && wp11_Object_Decode(object) != 0) {
            object->undecoded = 1;
        }
    }
}
#endif

/**
 * Get the store type of the record holding an object's key or value data,
 * which is written alongside its WOLFPKCS11_STORE_OBJECT record.
 *
 * @param [in]  object  Object object.
 * @return  WOLFPKCS11_STORE_* value, or -1 when the object has no such record.
 */
static int wp11_Object_StoreType(WP11_Object* object)
{
    int storeObjType = -1;

    /* CKK_* and CKC_* values overlap, check for cert separately */
    if (object->objClass == CKO_CERTIFICATE) {
        storeObjType = WOLFPKCS11_STORE_CERT;
    }
#ifdef WOLFPKCS11_NSS
    else if (object->objClass == CKO_NSS_TRUST) {
        storeObjType = WOLFPKCS11_STORE_TRUST;
    }
#endif
    else if (object->objClass == CKO_DATA) {
        storeObjType = WOLFPKCS11_STORE_DATA;
    }
    else {
    /* Open access to symmetric key. */
    switch (object->type) {
    #ifndef NO_RSA
        case CKK_RSA:
            if (object->objClass == CKO_PRIVATE_KEY)
                storeObjType = WOLFPKCS11_STORE_RSAKEY_PRIV;
            else
                storeObjType = WOLFPKCS11_STORE_RSAKEY_PUB;
            break;
    #endif
    #ifdef HAVE_ECC
        case CKK_EC:
            if (object->objClass == CKO_PRIVATE_KEY)
                storeObjType = WOLFPKCS11_STORE_ECCKEY_PRIV;
            else
                storeObjType = WOLFPKCS11_STORE_ECCKEY_PUB;
            break;
    #endif
    #ifdef WOLFPKCS11_MLDSA
        case CKK_ML_DSA:
            if (object->objClass == CKO_PRIVATE_KEY)
                storeObjType = WOLFPKCS11_STORE_MLDSAKEY_PRIV;
            else
                storeObjType = WOLFPKCS11_STORE_MLDSAKEY_PUB;
            break;
    #endif
    #ifndef NO_DH
        case CKK_DH:
            if (object->objClass == CKO_PRIVATE_KEY)
                storeObjType = WOLFPKCS11_STORE_DHKEY_PRIV;
            else
                storeObjType = WOLFPKCS11_STORE_DHKEY_PUB;
            break;
    #endif
    #ifdef WOLFPKCS11_MLKEM
        case CKK_ML_KEM:
            if (object->objClass == CKO_PRIVATE_KEY)
                storeObjType = WOLFPKCS11_STORE_MLKEMKEY_PRIV;
            else
                storeObjType = WOLFPKCS11_STORE_MLKEMKEY_PUB;
            break;
    #endif
    #ifdef WOLFPKCS11_LMS
        case CKK_HSS:
            storeObjType = WOLFPKCS11_STORE_HSSKEY_PUB;
    #ifdef WOLFPKCS11_LMS_PRIVATE
            if (object->objClass == CKO_PRIVATE_KEY)
                storeObjType = WOLFPKCS11_STORE_HSSKEY_PRIV;
    #endif
            break;
    #endif
    #ifdef WOLFPKCS11_XMSS
        case CKK_XMSS:
        case CKK_XMSSMT:
            storeObjType = WOLFPKCS11_STORE_XMSSKEY_PUB;
    #ifdef WOLFPKCS11_XMSS_PRIVATE
            if (object->objClass == CKO_PRIVATE_KEY)
                storeObjType = WOLFPKCS11_STORE_XMSSKEY_PRIV;
    #endif
            break;
    #endif
    #ifndef NO_AES
        case CKK_AES:
    #endif
    #ifdef WOLFPKCS11_HKDF
        case CKK_HKDF:
    #endif
        case CKK_GENERIC_SECRET:
            storeObjType = WOLFPKCS11_STORE_SYMMKEY;
            break;
        }
    }

    return storeObjType;
}

/**
 * Unstore a key object to storage.
 *
 * Empties the contents of the object.
 *
 * @param [in]  object   Key object.
 * @param [in]  tokenId  Id of token this key belongs to.
 * @param [in]  objId    Id of object for token.
 */
static int wp11_Object_Unstore(WP11_Object* object, int tokenId, int objId)
{
    int ret;

    if (objId < 0) {
        return BAD_FUNC_ARG;
    }

    /* Remove store object. A failed store may have left only the other
     * record. */
    ret = wp11_storage_remove(WOLFPKCS11_STORE_OBJECT, tokenId, objId);
    if (ret != 0 && ret != NOT_AVAILABLE_E) {
        return ret;
    }

    /* remove actual object by type */
    return wp11_storage_remove(wp11_Object_StoreType(object), tokenId, objId);
}
#endif /* !WOLFPKCS11_NO_STORE */


/**
 * Initialize the token.
 *
 * @param  token  [in]  Token object.
 */
#ifdef DEBUG_WOLFPKCS11
static int wp11_tokenInitFail = 0;

/**
 * Test hook: make the next token initialization fail at the RNG step.
 *
 * @param  fail  [in]  Non-zero to fail the next initialization.
 */
WP11_API void WP11_Test_FailTokenInit(int fail)
{
    wp11_tokenInitFail = fail;
}
#endif

static int wp11_Token_Init(WP11_Token* token, const char* label)
{
    int ret;

    ret = WP11_Lock_Init(&token->lock);
    if (ret == 0)
        ret = WP11_Lock_Init(&token->rngLock);
#ifdef DEBUG_WOLFPKCS11
    if (ret == 0 && wp11_tokenInitFail) {
        wp11_tokenInitFail = 0;
        ret = RNG_FAILURE_E;
    }
#endif
    if (ret == 0)
        ret = Rng_New(&globalRandom, &globalLock, &token->rng);
    if (ret == 0) {
        /* Do not set token->state = WP11_TOKEN_STATE_INITIALIZED here.
         * wp11_Slot_Init calls this on every fresh slot, and the state must
         * stay UNKNOWN until either C_InitToken provisions the token
         * (WP11_Slot_TokenReset) or wp11_Token_Load successfully reads a
         * persisted token. Otherwise C_GetTokenInfo would advertise
         * CKF_TOKEN_INITIALIZED on a token that was never provisioned, and
         * applications using that flag to skip provisioning would proceed
         * with an unconfigured token (Fenrir 3407). */
        token->loginState = WP11_APP_STATE_RW_PUBLIC;
        token->nextObjId = 1;
        XMEMCPY(token->label, label, sizeof(token->label));
    }

    return ret;
}

/**
 * Free the dynamic memory associated with the token.
 *
 * @param  token  [in]  Token object.
 */
static void wp11_Token_Final(WP11_Token* token)
{
    WP11_Object* obj = token->object;
    WP11_Object* next;

    while (obj != NULL) {
        next = obj->next;
        WP11_Object_Free(obj);
        obj = next;
    }
    Rng_Free(&token->rng);
    WP11_Lock_Free(&token->rngLock);
    WP11_Lock_Free(&token->lock);
    wc_ForceZero(token, sizeof(*token));
}

#ifndef WOLFPKCS11_NO_STORE
/* Forward declaration for HashPIN - needed for empty PIN decode path */
static int HashPIN(char* pin, int pinLen, byte* seed, int seedLen, byte* hash,
                   int hashLen, WP11_Slot* slot);

#ifdef WOLFSSL_STM32U5_DHUK
/* DHUK seed storage: IV (16) + AES-CBC ciphertext of seed (16).
 * Wraps the token key seed and the SO key seed with the DHUK. */
#define WP11_SEED_DHUK_IV_SZ  16
#define WP11_SEED_WRAPPED_SZ  (WP11_SEED_DHUK_IV_SZ + PIN_SEED_SZ)

#if defined(HAVE_AES_CBC)
/* Dummy key for wc_AesSetKey when using DHUK; hardware uses DHUK. */
static const byte wp11_dhuk_dummy_key[32] = {0};

static int wp11_token_write_seed_dhuk(void* storage, WP11_Token* token,
                                      const byte* seed)
{
    int ret;
    Aes aes;
    byte iv[WP11_SEED_DHUK_IV_SZ];
    byte wrappedSeed[PIN_SEED_SZ];
    /* Single buffer: big-endian word32 length + IV + encrypted seed */
    byte buf[sizeof(word32) + WP11_SEED_DHUK_IV_SZ + PIN_SEED_SZ];

    WP11_Lock_LockRW(&token->rngLock);
    ret = wc_RNG_GenerateBlock(&token->rng, iv, sizeof(iv));
    WP11_Lock_UnlockRW(&token->rngLock);
    if (ret != 0)
        return ret;

    ret = wc_AesInit(&aes, NULL, WOLFSSL_STM32U5_DHUK_DEVID);
    if (ret != 0)
        return ret;
    ret = wc_AesSetKey(&aes, wp11_dhuk_dummy_key, sizeof(wp11_dhuk_dummy_key),
                       iv, AES_ENCRYPTION);
    if (ret != 0) {
        wc_AesFree(&aes);
        return ret;
    }
    ret = wc_AesCbcEncrypt(&aes, wrappedSeed, seed, (word32)PIN_SEED_SZ);
    wc_AesFree(&aes);
    if (ret != 0)
        return ret;

    /* Assemble length (big-endian) + IV + encrypted seed into one buffer */
    buf[0] = (byte)(WP11_SEED_WRAPPED_SZ >> 24);
    buf[1] = (byte)(WP11_SEED_WRAPPED_SZ >> 16);
    buf[2] = (byte)(WP11_SEED_WRAPPED_SZ >> 8);
    buf[3] = (byte)(WP11_SEED_WRAPPED_SZ >> 0);
    XMEMCPY(buf + sizeof(word32), iv, WP11_SEED_DHUK_IV_SZ);
    XMEMCPY(buf + sizeof(word32) + WP11_SEED_DHUK_IV_SZ, wrappedSeed,
             PIN_SEED_SZ);

    /* Single write to avoid multiple flash size-update round-trips */
    return wp11_storage_write(storage, buf, (int)sizeof(buf));
}

static int wp11_token_read_seed_dhuk(void* storage, byte* seed)
{
    int ret;
    Aes aes;
    byte iv[WP11_SEED_DHUK_IV_SZ];
    word32 wrappedLen;
    byte wrappedSeed[PIN_SEED_SZ];
    /* Single buffer: big-endian word32 length + IV + encrypted seed */
    byte buf[sizeof(word32) + WP11_SEED_DHUK_IV_SZ + PIN_SEED_SZ];

    /* Single read to mirror the single write */
    ret = wp11_storage_read(storage, buf, (int)sizeof(buf));
    if (ret != 0)
        return ret;

    /* Parse length (big-endian word32) from the first 4 bytes */
    wrappedLen = ((word32)buf[0] << 24) |
                 ((word32)buf[1] << 16) |
                 ((word32)buf[2] <<  8) |
                 ((word32)buf[3] <<  0);
    if (wrappedLen != WP11_SEED_WRAPPED_SZ) {
        return BUFFER_E; /* This size check will likely catch if an older style
                          * token was read without DHUK wrapping. Treating it
                          * as a failure rather than continuing on to avoid
                          * using an unwrapped key when it is assumed that the
                          * seed was wrapped. */
    }

    /* Extract IV and encrypted seed from the buffer */
    XMEMCPY(iv, buf + sizeof(word32), WP11_SEED_DHUK_IV_SZ);
    XMEMCPY(wrappedSeed, buf + sizeof(word32) + WP11_SEED_DHUK_IV_SZ,
             PIN_SEED_SZ);

    ret = wc_AesInit(&aes, NULL, WOLFSSL_STM32U5_DHUK_DEVID);
    if (ret != 0)
        return ret;
    ret = wc_AesSetKey(&aes, wp11_dhuk_dummy_key, sizeof(wp11_dhuk_dummy_key),
                       iv, AES_DECRYPTION);
    if (ret != 0) {
        wc_AesFree(&aes);
        return ret;
    }
    ret = wc_AesCbcDecrypt(&aes, seed, wrappedSeed, PIN_SEED_SZ);
    wc_AesFree(&aes);
    return ret;
}
#else /* !HAVE_AES_CBC */
#error WOLFSSL_STM32U5_DHUK token seed storage requires HAVE_AES_CBC
#endif /* HAVE_AES_CBC */
#endif /* WOLFSSL_STM32U5_DHUK */

/**
 * Read a PIN key seed from storage.
 */
static int wp11_token_read_seed(void* storage, byte* seed)
{
#ifdef WOLFSSL_STM32U5_DHUK
    return wp11_token_read_seed_dhuk(storage, seed);
#else
    return wp11_storage_read_fixed_array(storage, seed, PIN_SEED_SZ);
#endif
}

/**
 * Write a PIN key seed to storage.
 */
static int wp11_token_write_seed(void* storage, WP11_Token* token,
                                 const byte* seed)
{
#ifdef WOLFSSL_STM32U5_DHUK
    return wp11_token_write_seed_dhuk(storage, token, seed);
#else
    (void)token;
    return wp11_storage_write_fixed_array(storage, (byte*)seed, PIN_SEED_SZ);
#endif
}

/**
 * Check whether the user's PIN data or the token key seed differ between two
 * copies of a token.
 *
 * @param  token  [in]  Token.
 * @param  prev   [in]  Earlier copy of the token.
 * @return  1 when they differ, 0 otherwise.
 */
static int wp11_Token_UserPinChanged(const WP11_Token* token,
                                     const WP11_Token* prev)
{
    return prev->userPinLen != token->userPinLen ||
        ((prev->tokenFlags ^ token->tokenFlags) &
            WP11_TOKEN_FLAG_USER_PIN_SET) != 0 ||
        XMEMCMP(prev->userPin, token->userPin, sizeof(token->userPin)) != 0 ||
        XMEMCMP(prev->userPinSeed, token->userPinSeed,
            sizeof(token->userPinSeed)) != 0 ||
        XMEMCMP(prev->seed, token->seed, sizeof(token->seed)) != 0;
}

#ifdef WP11_STORE_BATCH
/**
 * Check whether the SO's PIN data differ between two copies of a token.
 *
 * @param  token  [in]  Token.
 * @param  prev   [in]  Earlier copy of the token.
 * @return  1 when they differ, 0 otherwise.
 */
static int wp11_Token_SoPinChanged(const WP11_Token* token,
                                   const WP11_Token* prev)
{
    return prev->soPinLen != token->soPinLen ||
        XMEMCMP(prev->soPin, token->soPin, sizeof(token->soPin)) != 0 ||
        XMEMCMP(prev->soPinSeed, token->soPinSeed,
            sizeof(token->soPinSeed)) != 0;
}
#endif

/**
 * Check for an empty user PIN while loading, when the caller alone can reach
 * the token, and cache the verdict as WP11_Slot_Has_Empty_Pin would.
 *
 * @param [in]       slot   Slot object.
 * @param [in, out]  token  Token being loaded.
 * @return  1 when the user PIN is set and empty, 0 otherwise.
 */
static int wp11_Token_HasEmptyPin(WP11_Slot* slot, WP11_Token* token)
{
    int ret = 0;
    byte hash[PIN_HASH_SZ];

    if ((token->tokenFlags & WP11_TOKEN_FLAG_USER_PIN_SET) != 0) {
        if (HashPIN((char*)"", 0, token->userPinSeed,
                sizeof(token->userPinSeed), hash, sizeof(hash), slot) == 0) {
            ret = WP11_ConstantCompare(hash, token->userPin,
                                       token->userPinLen) != 0;
        }
        token->userPinEmpty = ret ? 1 : 2;
        wc_ForceZero(hash, sizeof(hash));
    }

    return ret;
}

/**
 * Check whether a key buffer holds a key, rather than zeros.
 *
 * @param  key  [in]  Key buffer.
 * @param  len  [in]  Length of key buffer.
 * @return  1 when any byte is set, 0 otherwise.
 */
static int wp11_KeyBufSet(const byte* key, size_t len)
{
    byte acc = 0;
    size_t i;

    for (i = 0; i < len; i++)
        acc |= key[i];
    return acc != 0;
}

/**
 * Check whether the token key is set, rather than zeroed by a logout.
 *
 * @param  token  [in]  Token.
 * @return  1 when any byte of the key is set, 0 otherwise.
 */
int wp11_Token_KeySet(const WP11_Token* token)
{
    return wp11_KeyBufSet(token->key, sizeof(token->key));
}

/**
 * Check whether the token key is the key token objects are encrypted with:
 * the zero key while no user PIN is set, otherwise the key from the PIN.
 *
 * @param  token  [in]  Token.
 * @return  1 when the token key is in use, 0 otherwise.
 */
static int wp11_Token_KeyInUse(const WP11_Token* token)
{
    return (token->tokenFlags & WP11_TOKEN_FLAG_USER_PIN_SET) == 0 ||
        wp11_Token_KeySet(token);
}

/**
 * Check whether the token key needs no PIN: no user PIN is set, or it is
 * empty.
 *
 * @param  token  [in]  Token.
 * @return  1 when no PIN protects the token key, 0 otherwise.
 */
static int wp11_Token_KeyPublic(const WP11_Token* token)
{
    return (token->tokenFlags & WP11_TOKEN_FLAG_USER_PIN_SET) == 0 ||
        token->userPinEmpty == 1 || token->userPinSetEmpty;
}

/**
 * Check whether the public-object key is loaded.
 *
 * @param  token  [in]  Token.
 * @return  1 when loaded, 0 otherwise.
 */
static int wp11_Token_PubKeySet(const WP11_Token* token)
{
    return wp11_KeyBufSet(token->pubKey, sizeof(token->pubKey));
}

/**
 * Encrypt the public-object key under a key encryption key.
 *
 * @param [in]   token  Token.
 * @param [in]   kek    Key encryption key.
 * @param [in]   role   'U' for the user's copy, 'S' for the SO's copy.
 * @param [out]  out    Buffer of WP11_PUB_KEY_WRAP_SZ bytes.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Token_PubKeyWrap(WP11_Token* token, const byte* kek, byte role,
                                 byte* out)
{
    int ret;

    WP11_Lock_LockRW(&token->rngLock);
    ret = wc_RNG_GenerateBlock(&token->rng, out, GCM_NONCE_MID_SZ);
    WP11_Lock_UnlockRW(&token->rngLock);
    if (ret == 0) {
        ret = wp11_EncryptData(out + GCM_NONCE_MID_SZ, token->pubKey,
                               (int)sizeof(token->pubKey), kek,
                               AES_256_KEY_SIZE, out, GCM_NONCE_MID_SZ, &role,
                               1, INVALID_DEVID);
    }

    return ret;
}

/**
 * Decrypt a copy of the public-object key.
 *
 * @param [in]   kek   Key encryption key.
 * @param [in]   role  'U' for the user's copy, 'S' for the SO's copy.
 * @param [in]   in    Copy of WP11_PUB_KEY_WRAP_SZ bytes.
 * @param [out]  key   Buffer of AES_256_KEY_SIZE bytes. Zeroed on failure.
 * @return  0 on success.
 * @return  AES_GCM_AUTH_E when the copy is not under kek.
 * @return  Other -ve on failure.
 */
static int wp11_Token_PubKeyUnwrap(const byte* kek, byte role, const byte* in,
                                   byte* key)
{
    int ret;

    ret = wp11_DecryptData(key, in + GCM_NONCE_MID_SZ, AES_256_KEY_SIZE, kek,
                           AES_256_KEY_SIZE, in, GCM_NONCE_MID_SZ, &role, 1,
                           INVALID_DEVID);
    if (ret != 0)
        wc_ForceZero(key, AES_256_KEY_SIZE);

    return ret;
}

/**
 * Load the public-object key from the copy that a loaded key opens.
 * Caller holds the token lock for writing, or is loading the token.
 *
 * @param [in, out]  token  Token.
 */
static void wp11_Token_PubKeyLoad(WP11_Token* token)
{
    if (wp11_Token_PubKeySet(token))
        return;
    if ((token->tokenFlags & WP11_TOKEN_FLAG_PUB_USER) != 0 &&
            wp11_Token_KeyInUse(token)) {
        (void)wp11_Token_PubKeyUnwrap(token->key, 'U', token->pubByUser,
                                      token->pubKey);
    }
    if (!wp11_Token_PubKeySet(token) &&
            (token->tokenFlags & WP11_TOKEN_FLAG_PUB_SO) != 0 &&
            wp11_KeyBufSet(token->soKek, sizeof(token->soKek))) {
        (void)wp11_Token_PubKeyUnwrap(token->soKek, 'S', token->pubBySo,
                                      token->pubKey);
    }
}

/**
 * Create the public-object key when the token has none, with a copy under
 * the token key in use and, while the SO is logged in, one under soKek.
 * Caller holds the token lock for writing.
 *
 * @param [in, out]  token  Token.
 * @return  0 on success or when the token already has a key or copies.
 * @return  PIN_INVALID_E when the token key is not in use.
 * @return  Other -ve on failure.
 */
static int wp11_Token_PubKeyNew(WP11_Token* token)
{
    int ret = 0;
    int flags = token->tokenFlags;

    if (wp11_Token_PubKeySet(token) ||
            (flags & (WP11_TOKEN_FLAG_PUB_USER | WP11_TOKEN_FLAG_PUB_SO)) != 0)
        return 0;
    if (!wp11_Token_KeyInUse(token))
        return PIN_INVALID_E;

    WP11_Lock_LockRW(&token->rngLock);
    ret = wc_RNG_GenerateBlock(&token->rng, token->pubKey,
                               sizeof(token->pubKey));
    if (ret == 0 && (flags & WP11_TOKEN_FLAG_PUB_EXT) == 0 &&
            !wp11_KeyBufSet(token->soKek, sizeof(token->soKek))) {
        ret = wc_RNG_GenerateBlock(&token->rng, token->soKeySeed,
                                   sizeof(token->soKeySeed));
    }
    WP11_Lock_UnlockRW(&token->rngLock);
    if (ret == 0)
        ret = wp11_Token_PubKeyWrap(token, token->key, 'U', token->pubByUser);
    if (ret == 0)
        flags |= WP11_TOKEN_FLAG_PUB_EXT | WP11_TOKEN_FLAG_PUB_USER;
    if (ret == 0 && wp11_KeyBufSet(token->soKek, sizeof(token->soKek))) {
        ret = wp11_Token_PubKeyWrap(token, token->soKek, 'S', token->pubBySo);
        if (ret == 0)
            flags |= WP11_TOKEN_FLAG_PUB_SO;
    }
    if (ret == 0)
        token->tokenFlags = flags;
    else
        wc_ForceZero(token->pubKey, sizeof(token->pubKey));

    return ret;
}

/**
 * Get the token flags as written to the token record.
 *
 * @param  token  [in]  Token.
 * @return  Token flags.
 */
static int wp11_Token_StoredFlags(const WP11_Token* token)
{
#ifdef DEBUG_WOLFPKCS11
    if (wp11_storeLegacy) {
        return token->tokenFlags & ~(WP11_TOKEN_FLAG_PUB_EXT |
            WP11_TOKEN_FLAG_PUB_USER | WP11_TOKEN_FLAG_PUB_SO);
    }
#endif
    return token->tokenFlags;
}

/**
 * Check whether the public-object key copies differ between two copies of a
 * token.
 *
 * @param  token  [in]  Token.
 * @param  prev   [in]  Earlier copy of the token.
 * @return  1 when they differ, 0 otherwise.
 */
static int wp11_Token_PubCopiesChanged(const WP11_Token* token,
                                       const WP11_Token* prev)
{
    int mask = WP11_TOKEN_FLAG_PUB_EXT | WP11_TOKEN_FLAG_PUB_USER |
        WP11_TOKEN_FLAG_PUB_SO;

    return ((token->tokenFlags ^ prev->tokenFlags) & mask) != 0 ||
        XMEMCMP(token->pubByUser, prev->pubByUser,
            sizeof(token->pubByUser)) != 0 ||
        XMEMCMP(token->pubBySo, prev->pubBySo, sizeof(token->pubBySo)) != 0;
}

/**
 * Check whether the user PIN is empty, reusing the verdict for PIN data that
 * an earlier copy of the token had, as the check derives a key from the PIN.
 *
 * @param  slot   [in]  Slot object.
 * @param  token  [in]  Token.
 * @param  prev   [in]  Earlier copy of the token. May be NULL.
 * @return  1 when the user PIN is set and empty, 0 otherwise.
 */
static int wp11_Token_EmptyPin(WP11_Slot* slot, WP11_Token* token,
                               const WP11_Token* prev)
{
    if (prev != NULL && prev->userPinEmpty != 0 &&
            (token->tokenFlags & WP11_TOKEN_FLAG_USER_PIN_SET) != 0 &&
            !wp11_Token_UserPinChanged(token, prev)) {
        token->userPinEmpty = prev->userPinEmpty;
        return token->userPinEmpty == 1;
    }
    return wp11_Token_HasEmptyPin(slot, token);
}

#ifdef WP11_STORE_BATCH
static int wp11_Token_Purge(WP11_Token* token, int tokenId);
#endif

/**
 * Load a token from storage. Runs without the slot lock from library
 * initialization, under it from a token reset, and under the slot and token
 * locks from a reload; neither its callees nor this function take them.
 *
 * @param [in]       slot     Slot the token belongs to.
 * @param [in]       tokenId  Id of token.
 * @param [in, out]  token    Token to fill.
 * @param [in]       prev     Copy of the token loaded before. May be NULL.
 * @return  0 on success or when no token is stored.
 * @return  CKR_DEVICE_ERROR when loading the token or its objects fails.
 * @return  Other -ve value when preparing or opening the storage fails.
 */
static int wp11_Token_Load(WP11_Slot* slot, int tokenId, WP11_Token* token,
                           const WP11_Token* prev)
{
    int ret;
    int loaded = 0;
    int i;
    void* storage = NULL;
    WP11_Object* object = NULL;
    WP11_Object** current;
    int objCnt = 0;
    int pubCopiesLost = 0;
    byte pinSeeds[2 * PIN_SEED_SZ];
    word32 len;
#ifdef WP11_STORE_BATCH
    WP11_Slot* batchHeld = NULL;
    byte batchFlags = 0;
#endif

    ret = 0;
#ifdef WP11_STORE_BATCH
    /* Finish or drop an interrupted pass, then keep passes out until read. */
    ret = wolfPKCS11_StoreBatchCheck(tokenId, &batchHeld);
    if (ret == 0 && wolfPKCS11_StoreBatchHeldGen(batchHeld,
            &token->storeGen, &batchFlags) == 0) {
        token->storeGenKnown = 1;
    }
#endif
    /* Open access to token object. */
    if (ret == 0) {
        ret = wp11_storage_open_readonly(WOLFPKCS11_STORE_TOKEN, tokenId, 0,
            &storage);
    }
    if (ret == 0) {
        /* Read label for token. (32) */
        ret = wp11_storage_read_string(storage, token->label,
                                       sizeof(token->label));
        if (ret == 0) {
            /* Read Security Officer's PIN. (32) */
            ret = wp11_storage_read_array(storage, token->soPin, &len,
                                          sizeof(token->soPin));
        }
        if (ret == 0) {
            /* Read Security Officer's PIN seed. (16) */
            token->soPinLen = len;
            ret = wp11_storage_read_fixed_array(storage, token->soPinSeed,
                                                sizeof(token->soPinSeed));
        }
        if (ret == 0) {
            /* Read Security Officer's failed login count. (4) */
            ret = wp11_storage_read_int(storage, &token->soFailedLogin);
        }
        if (ret == 0) {
            /* Read time of last failed login as Security Officer. (8) */
            ret = wp11_storage_read_time(storage, &token->soLastFailedLogin);
        }
        if (ret == 0) {
            /* Read failed login timeout for Security Officer. (8) */
            ret = wp11_storage_read_time(storage, &token->soFailLoginTimeout);
        }
        if (ret == 0) {
            /* Read User's PIN. (32) */
            token->userPinEmpty = 0;
            token->userPinSetEmpty = 0;
            ret = wp11_storage_read_array(storage, token->userPin, &len,
                                          sizeof(token->userPin));
        }
        if (ret == 0) {
            /* Read User's PIN seed. (16) */
            token->userPinLen = len;
            ret = wp11_storage_read_fixed_array(storage, token->userPinSeed,
                                                sizeof(token->userPinSeed));
        }
        if (ret == 0) {
            /* Read User's failed login count. (4)) */
            ret = wp11_storage_read_int(storage, &token->userFailedLogin);
        }
        if (ret == 0) {
            /* Read time of last failed login as User. (8) */
            ret = wp11_storage_read_time(storage, &token->userLastFailedLogin);
        }
        if (ret == 0) {
            /* Read failed login timeout for User. (8) */
            ret = wp11_storage_read_time(storage, &token->userFailLoginTimeout);
        }
        if (ret == 0) {
            /* Read seed used to calculate key. */
            ret = wp11_token_read_seed(storage, token->seed);
        }
        if (ret == 0) {
            /* Read count of object on token. (4) */
            ret = wp11_storage_read_int(storage, &objCnt);
        }
        /* Create an objects. */
        current = &token->object;
        for (i = 0; (ret == 0) && (i < objCnt); i++) {
            CK_KEY_TYPE type;

            /* Read type of key object for creation of key object.
             * (variable objCnt * 8) */
            ret = wp11_storage_read_ulong(storage, &type);
            if (ret == 0) {
                object = NULL;
                ret = wp11_Object_New(slot, type, &object);
            }
            if (ret == 0) {
                object->lock = &token->lock;
                /* Add to end of list. */
                *current = object;
                current = &object->next;
                token->objCnt++;
            }
        }
        if (ret == 0) {
            /* Read token flags. This is a new variable, so might not exist on
             * an upgrade. If not set, it was from a version that doesn't
             * support empty pins. So, we can calculate it from the pin lengths.
             */
            ret = wp11_storage_read_int(storage, &token->tokenFlags);
            if (ret == BUFFER_E) {
                if (token->userPinLen > 0) {
                    token->tokenFlags |= WP11_TOKEN_FLAG_USER_PIN_SET;
                }
                if (token->soPinLen > 0) {
                    token->tokenFlags |= WP11_TOKEN_FLAG_SO_PIN_SET;
                }
                token->nextObjId = 1;
                ret = 0;
            }
            else if (ret == 0) {
                ret = wp11_storage_read_int(storage, &token->nextObjId);
                /* OBJ_ID_MAX + 1 is a token that has used every id. Any other
                 * value outside 1..OBJ_ID_MAX is not a real counter. With TPM
                 * storage, a token written before the counter was stored
                 * reads back whatever follows its data. The loaded objects
                 * set a lower bound below either way. */
                if (ret == BUFFER_E || (ret == 0 && (token->nextObjId < 1 ||
                        token->nextObjId > OBJ_ID_MAX + 1))) {
                    token->nextObjId = 1;
                    ret = 0;
                }
            }
        }
        if (ret == 0 && (token->tokenFlags & WP11_TOKEN_FLAG_PUB_EXT)) {
            /* Read SO key seed, public-object key copies and PIN seeds.
             * (seed + 152) */
            ret = wp11_token_read_seed(storage, token->soKeySeed);
            if (ret == 0) {
                ret = wp11_storage_read_fixed_array(storage, token->pubByUser,
                                                    sizeof(token->pubByUser));
            }
            if (ret == 0) {
                ret = wp11_storage_read_fixed_array(storage, token->pubBySo,
                                                    sizeof(token->pubBySo));
            }
            if (ret == 0) {
                ret = wp11_storage_read_fixed_array(storage, pinSeeds,
                                                    sizeof(pinSeeds));
            }
            if (ret == 0 && (XMEMCMP(pinSeeds, token->userPinSeed,
                    PIN_SEED_SZ) != 0 || XMEMCMP(pinSeeds + PIN_SEED_SZ,
                    token->soPinSeed, PIN_SEED_SZ) != 0)) {
                ret = BUFFER_E;
            }
            /* An older release kept the flags but dropped the copies, or left
             * stale ones past its record, as TPM storage does. */
            if (ret == BUFFER_E) {
                token->tokenFlags &= ~(WP11_TOKEN_FLAG_PUB_EXT |
                    WP11_TOKEN_FLAG_PUB_USER | WP11_TOKEN_FLAG_PUB_SO);
                pubCopiesLost = 1;
                ret = 0;
            }
        }

        wp11_storage_close(storage);

        object = token->object;
        for (i = token->objCnt - 1; (ret == 0) && (i >= 0); i--) {
            /* Load the objects. */
            ret = wp11_Object_Load(object, tokenId, i);
            /* Objects not under the token key are usable before any login. */
            if (ret == 0 && !wp11_Object_IsEncrypted(object) &&
                    wp11_Object_Decode(object) != 0)
                object->undecoded = 1;
            /* Keep new token object ids above the stored ones, in case the
             * counter was not stored or was not usable. */
            if (ret == 0 && (int)OBJ_HANDLE_OBJ_ID(object->handle) >=
                    token->nextObjId) {
                token->nextObjId = (int)OBJ_HANDLE_OBJ_ID(object->handle) + 1;
            }
            object = object->next;
        }

    #ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
        if (ret == 0)
            wp11_Stateful_FindCopies(token);
    #endif
        if (ret == 0 && pubCopiesLost && wp11_Token_HasPubKeyRecs(token)) {
            WOLFPKCS11_MSG("Token load: public-object key lost, an older "
                           "release rewrote the token record");
        }
        if (ret == 0) {
            /* Set to state of initialized. */
            token->state = WP11_TOKEN_STATE_INITIALIZED;
            token->storeObjCnt = token->objCnt;
        #ifdef WOLFPKCS11_CUSTOM_STORE
            token->storeCheckLeft = 1;
        #endif
            token->storeSoFailBase = token->soFailedLogin;
            token->storeUserFailBase = token->userFailedLogin;
        }

        if (ret == 0)
            loaded = 1;
        else
            ret = CKR_DEVICE_ERROR;
    }
    else if (ret == NOT_AVAILABLE_E) {
        /* No data to read. */
        ret = 0;
    }
#ifdef WP11_STORE_BATCH
    /* Finish the purge of a reset whose process stopped before trying it. */
    if (ret == 0 && (batchFlags & WP11_BATCH_PURGE) &&
            !(batchFlags & WP11_BATCH_PURGE_FAILED) &&
            token->state == WP11_TOKEN_STATE_INITIALIZED) {
        (void)wolfPKCS11_StoreBatchPurgeDone(
            wp11_Token_Purge(token, tokenId) == 0);
    }
    wolfPKCS11_StoreBatchRelease(batchHeld);
#endif

    if (loaded && prev != NULL && wp11_Token_PubCopiesChanged(token, prev))
        wc_ForceZero(token->pubKey, sizeof(token->pubKey));
    if (loaded && prev != NULL && XMEMCMP(token->soKeySeed, prev->soKeySeed,
            sizeof(token->soKeySeed)) != 0) {
        wc_ForceZero(token->soKek, sizeof(token->soKek));
    }
    /* If there is no pin, there is no login, so decode now. Deriving a key
     * from the PIN runs after the batch locks are released. */
    if (loaded && wp11_Token_EmptyPin(slot, token, prev)) {
#ifndef WOLFPKCS11_NO_STORE
        /* Derive token->key from empty PIN + seed before decoding */
        if (prev != NULL && !wp11_Token_UserPinChanged(token, prev) &&
                wp11_Token_KeySet(prev)) {
            XMEMCPY(token->key, prev->key, sizeof(token->key));
        }
        else {
            ret = HashPIN((char*)"", 0, token->seed, sizeof(token->seed),
                          token->key, sizeof(token->key), slot);
        }
        if (ret == 0)
            wp11_Token_PubKeyLoad(token);
        object = token->object;
        while (ret == 0 && object != NULL) {
            if (wp11_Object_IsEncrypted(object) || object->undecoded)
                ret = wp11_Object_Decode(object);
            object = object->next;
        }
        if (ret != 0)
            ret = CKR_DEVICE_ERROR;
#endif
    }
    if (ret == 0 && loaded) {
        token->pubKeyStored = (token->tokenFlags & (WP11_TOKEN_FLAG_PUB_USER |
            WP11_TOKEN_FLAG_PUB_SO)) != 0;
        wp11_Token_PubKeyLoad(token);
    }

    return ret;
}

/* Records written by a token store pass. */
#define WP11_STORE_PASS_ALL     0   /* Token record and every object. */
#define WP11_STORE_PASS_TOKEN   1   /* Token record and the one object. */
#define WP11_STORE_PASS_OBJECT  2   /* Only the one object. */

/**
 * Store the token record.
 *
 * @param [in]  token    Token object.
 * @param [in]  tokenId  Id of token.
 * @param [in]  undo     Write the record as it was before the destroy that is
 *                       under way took its object off the token.
 * @return  0 on success.
 * @return  Other value when storing fails.
 */
static int wp11_Token_StoreRecord(WP11_Token* token, int tokenId, int undo)
{
    int ret;
    int i;
    void* storage = NULL;
    WP11_Object* object;
    WP11_Object* moved = token->storeUnstoreMoved;
    int objCnt = token->objCnt + (undo != 0);
    int variableSz = token->userPinLen + token->soPinLen +
        (objCnt * FIELD_SIZE(WP11_Object, type));

    /* Not known until written: the store may not keep the old record. */
    token->storeObjCnt = -1;
    ret = wp11_storage_open(WOLFPKCS11_STORE_TOKEN, tokenId, 0, variableSz,
        &storage);
    if (ret == 0) {
        /* Write label of token. (32) */
        ret = wp11_storage_write_string(storage, token->label,
                                        sizeof(token->label));
        if (ret == 0) {
            /* Write Security Officer's PIN. (variable up to 32) */
            ret = wp11_storage_write_array(storage, token->soPin,
                                                               token->soPinLen);
        }
        if (ret == 0) {
            /* Write Security Officer's PIN seed. (16) */
            ret = wp11_storage_write_fixed_array(storage, token->soPinSeed,
                                                 sizeof(token->soPinSeed));
        }
        if (ret == 0) {
            /* Write Security Officer's failed login count. (4) */
            ret = wp11_storage_write_int(storage, token->soFailedLogin);
        }
        if (ret == 0) {
            /* Write time of last failed login as Security Officer. (8) */
            ret = wp11_storage_write_time(storage, token->soLastFailedLogin);
        }
        if (ret == 0) {
            /* Write failed login timeout for Security Officer. (8) */
            ret = wp11_storage_write_time(storage, token->soFailLoginTimeout);
        }
        if (ret == 0) {
            /* Write User's PIN. (variable up to 32) */
            ret = wp11_storage_write_array(storage, token->userPin,
                                                             token->userPinLen);
        }
        if (ret == 0) {
            /* Write User's PIN seed. (16) */
            ret = wp11_storage_write_fixed_array(storage, token->userPinSeed,
                                                 sizeof(token->userPinSeed));
        }
        if (ret == 0) {
            /* Write User's failed login count. (4) */
            ret = wp11_storage_write_int(storage, token->userFailedLogin);
        }
        if (ret == 0) {
            /* Write time of last failed login as User. (8) */
            ret = wp11_storage_write_time(storage, token->userLastFailedLogin);
        }
        if (ret == 0) {
            /* Write failed login timeout for User. (8) */
            ret = wp11_storage_write_time(storage, token->userFailLoginTimeout);
        }
        if (ret == 0) {
            /* Write seed used to calculate key. */
            ret = wp11_token_write_seed(storage, token, token->seed);
        }

        if (ret == 0) {
            /* Write count of object on token. (4) */
            ret = wp11_storage_write_int(storage, objCnt);
        }
        /* The moved object was the newest, unless that is the removed one. */
        if (ret == 0 && undo) {
            ret = wp11_storage_write_ulong(storage,
                (moved != NULL) ? moved->type : token->storeUnstoreObj->type);
        }
        object = token->object;
        for (i = token->objCnt - 1; (ret == 0) && (i >= 0); i--) {
            /* Write type of key object for creation of key object.
             * (variable objCnt * 8) */
            ret = wp11_storage_write_ulong(storage,
                (undo && object == moved) ? token->storeUnstoreObj->type :
                object->type);
            object = object->next;
        }

        if (ret == 0) {
            /* Write token flags. (4) */
            ret = wp11_storage_write_int(storage,
                                         wp11_Token_StoredFlags(token));
        }

        if (ret == 0) {
            /* Write next object id. (4) */
            ret = wp11_storage_write_int(storage, token->nextObjId);
        }
        if (ret == 0 &&
                (wp11_Token_StoredFlags(token) & WP11_TOKEN_FLAG_PUB_EXT)) {
            /* Write SO key seed, public-object key copies and PIN seeds.
             * (seed + 152) */
            ret = wp11_token_write_seed(storage, token, token->soKeySeed);
            if (ret == 0) {
                ret = wp11_storage_write_fixed_array(storage, token->pubByUser,
                                                     sizeof(token->pubByUser));
            }
            if (ret == 0) {
                ret = wp11_storage_write_fixed_array(storage, token->pubBySo,
                                                     sizeof(token->pubBySo));
            }
            if (ret == 0) {
                ret = wp11_storage_write_fixed_array(storage,
                    token->userPinSeed, sizeof(token->userPinSeed));
            }
            if (ret == 0) {
                ret = wp11_storage_write_fixed_array(storage,
                    token->soPinSeed, sizeof(token->soPinSeed));
            }
        }

        ret = wp11_storage_close_write(storage, ret);
        if (ret == 0)
            token->storeObjCnt = objCnt;
    }

    return ret;
}

#ifndef WP11_STORE_BATCH
/**
 * Store the object a destroy moves into the freed id again, after the store had
 * no room for it, in the room of the removed object's key or value record.
 *
 * The moved object needs a new record there when the store types differ. Not
 * done on the first try, as a reset before the moved object is stored leaves a
 * token that does not load.
 *
 * @param [in]  token    Token object.
 * @param [in]  tokenId  Id of token.
 * @return  0 on success.
 * @return  FIND_FULL_E when there is no such record to remove.
 * @return  Other value when storing fails.
 */
static int wp11_Token_StoreMoved(WP11_Token* token, int tokenId)
{
    WP11_Object* moved = token->storeUnstoreMoved;
    int id = token->storeUnstoreId;
    int type = wp11_Object_StoreType(token->storeUnstoreObj);

    if (type == wp11_Object_StoreType(moved) ||
            wp11_storage_remove(type, tokenId, id) != 0) {
        return FIND_FULL_E;
    }
    return wp11_Object_Store(moved, tokenId, id);
}

/**
 * Put back what a destroy whose store pass failed has written over, as the
 * stored token still names the removed object, and the moved one at its old id.
 * May be called again when it fails.
 *
 * @param [in]  token    Token object.
 * @param [in]  tokenId  Id of token.
 * @return  0 on success.
 * @return  Other value when the stored token may not load, or a record of the
 *          moved object is left at the removed one's id.
 */
static int wp11_Token_UndoDestroy(WP11_Token* token, int tokenId)
{
    int ret = 0;
    int err;
    int id = token->storeUnstoreId;
    WP11_Object* object = token->storeUnstoreObj;
    WP11_Object* moved = token->storeUnstoreMoved;
    int movedType;

    if (moved != NULL) {
        movedType = wp11_Object_StoreType(moved);
        if (movedType != wp11_Object_StoreType(object)) {
            /* The removed object may need the room of the moved one's key or
             * value record, which can hold the only state of a stateful key. */
        #ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
            if (wp11_Stateful_IsKey(moved))
                ret = wp11_Stateful_MoveBack(moved, tokenId, token->objCnt);
        #endif
            if (ret == 0) {
                ret = wp11_storage_remove(movedType, tokenId, id);
                /* There was nothing to remove. */
                if (ret == NOT_AVAILABLE_E)
                    ret = 0;
            }
            err = wp11_Object_Store(object, tokenId, id);
            if (ret == 0)
                ret = err;
        }
        else {
            /* The other way round, so one state is never at both ids. */
            ret = wp11_Object_Store(object, tokenId, id);
        #ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
            if (ret == 0 && wp11_Stateful_IsKey(moved))
                ret = wp11_Stateful_MoveBack(moved, tokenId, token->objCnt);
        #endif
        }
    }
    if (token->storeObjCnt < 0) {
        err = wp11_Token_StoreRecord(token, tokenId, 1);
        if (ret == 0)
            ret = err;
    }

    return ret;
}

/**
 * Link the object a destroy took off the token again, in its old place, and the
 * moved one in front of all others, where the stored token has them.
 *
 * @param [in]  token  Token object.
 */
static void wp11_Token_RelinkRemoved(WP11_Token* token)
{
    WP11_Object* object = token->storeUnstoreObj;
    WP11_Object* moved = token->storeUnstoreMoved;
    WP11_Object** curr = &token->object;

    /* The removed object still points to the one that was after it. */
    if (moved != NULL) {
        while (*curr != moved)
            curr = &(*curr)->next;
        *curr = object;
        moved->next = token->object;
        token->object = moved;
    }
    else {
        token->object = object;
    }
    token->objCnt++;
}
#endif

/**
 * Store a token, or some of its records, to storage.
 *
 * An object's record is keyed by its position in the token's object list,
 * so only objects that are new, modified or moved need to be written.
 *
 * @param [in]  token    Token object.
 * @param [in]  tokenId  Id of token this key belongs to.
 * @param [in]  what     WP11_STORE_PASS_* value.
 * @param [in]  only     Object to store when not storing all of them. May be
 *                       NULL with WP11_STORE_PASS_TOKEN to store only the
 *                       token record.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  FIND_FULL_E when a store without a batch has no room for a record.
 * @return  BUFFER_E when storing fails.
 * @return  NOT_AVAILABLE_E when storage is turned off and nothing was
 *          written.
 */
static int wp11_Token_StorePass(WP11_Token* token, int tokenId, int what,
    WP11_Object* only)
{
    int ret = 0;
    int i;
    WP11_Object* object;
#ifdef WOLFPKCS11_TPM_STORE
    void* storage = NULL;
    int variableSz;
#endif

#ifdef WOLFPKCS11_DEBUG_STORE
    printf("wp11_Token_Store: tokenId %d, objCnt %d, what %d\n", tokenId,
        token->objCnt, what);
#endif

#ifdef WOLFPKCS11_TPM_STORE
    if (what != WP11_STORE_PASS_OBJECT) {
        /* Reserve NV space for token object before the objects use it. */
        variableSz = token->userPinLen + token->soPinLen +
            (token->objCnt * FIELD_SIZE(WP11_Object, type));
        ret = wp11_storage_open(WOLFPKCS11_STORE_TOKEN, tokenId, 0,
            variableSz, &storage);
        if (ret == 0) {
            ret = wp11_storage_close_write(storage, ret);
            storage = NULL;
        }
        /* The NV index may be gone. Objects must not take its space. */
        if (ret != 0)
            token->storeObjCnt = -1;
    }
#endif

    /* Store the objects */
    object = token->object;
    for (i = token->objCnt - 1; ret == 0 && i >= 0; i--) {
        if (what == WP11_STORE_PASS_ALL || object == only) {
            /* Write the objects. */
            ret = wp11_Object_Store(object, tokenId, i);
        #ifndef WP11_STORE_BATCH
            if (ret == FIND_FULL_E && token->storeUnstorePending &&
                    object == token->storeUnstoreMoved) {
                ret = wp11_Token_StoreMoved(token, tokenId);
            }
        #endif
            if (ret != 0) {
            #ifdef DEBUG_WOLFPKCS11
                printf("Failed to store object %d, token %d, ret: %d\n",
                    i, tokenId, ret);
            #endif
                break;
            }
        }
        object = object->next;
    }

    if (ret == 0 && what != WP11_STORE_PASS_OBJECT)
        ret = wp11_Token_StoreRecord(token, tokenId, 0);

    return ret;
}

#ifdef WOLFPKCS11_CUSTOM_STORE
/**
 * Check whether this build writes key or value records of a store type.
 *
 * @param [in]  type  WOLFPKCS11_STORE_* value.
 * @return  1 when records of the type can be written and 0 otherwise.
 */
static int wp11_StoreType_Written(int type)
{
    switch (type) {
        case WOLFPKCS11_STORE_SYMMKEY:
        case WOLFPKCS11_STORE_CERT:
        case WOLFPKCS11_STORE_DATA:
    #ifndef NO_RSA
        case WOLFPKCS11_STORE_RSAKEY_PRIV:
        case WOLFPKCS11_STORE_RSAKEY_PUB:
    #endif
    #ifdef HAVE_ECC
        case WOLFPKCS11_STORE_ECCKEY_PRIV:
        case WOLFPKCS11_STORE_ECCKEY_PUB:
    #endif
    #ifndef NO_DH
        case WOLFPKCS11_STORE_DHKEY_PRIV:
        case WOLFPKCS11_STORE_DHKEY_PUB:
    #endif
    #ifdef WOLFPKCS11_NSS
        case WOLFPKCS11_STORE_TRUST:
    #endif
    #ifdef WOLFPKCS11_MLDSA
        case WOLFPKCS11_STORE_MLDSAKEY_PRIV:
        case WOLFPKCS11_STORE_MLDSAKEY_PUB:
    #endif
    #ifdef WOLFPKCS11_MLKEM
        case WOLFPKCS11_STORE_MLKEMKEY_PRIV:
        case WOLFPKCS11_STORE_MLKEMKEY_PUB:
    #endif
    #ifdef WOLFPKCS11_LMS
        case WOLFPKCS11_STORE_HSSKEY_PUB:
    #endif
    #ifdef WOLFPKCS11_LMS_PRIVATE
        case WOLFPKCS11_STORE_HSSKEY_PRIV:
    #endif
    #ifdef WOLFPKCS11_XMSS
        case WOLFPKCS11_STORE_XMSSKEY_PUB:
    #endif
    #ifdef WOLFPKCS11_XMSS_PRIVATE
        case WOLFPKCS11_STORE_XMSSKEY_PRIV:
    #endif
            return 1;
        default:
            return 0;
    }
}
#endif

#ifdef WOLFPKCS11_TPM_STORE
/* Store types that fit the type field of an NV index. */
#define WP11_TPM_STORE_TYPES   0x20

/**
 * Mark the records of a token that have an NV index defined, as removing a
 * record that has none still costs a TPM command.
 *
 * @param [in]   tokenId  Id of token.
 * @param [out]  defined  WP11_TPM_STORE_TYPES * WP11_TOKEN_OBJECT_CNT_MAX
 *                        entries, set to 1 by store type and object id.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  Other value when the defined NV indices cannot be read.
 */
static int wp11_TpmStore_Defined(int tokenId, byte* defined)
{
    int ret = 0;
    int more = 1;
    word32 i;
    TPM_HANDLE h;
    word32 rel;
    TPM_HANDLE start = WOLFPKCS11_TPM_NV_BASE;
    TPM_HANDLE last = WOLFPKCS11_TPM_NV_BASE + (WP11_TPM_STORE_TYPES << 16) - 1;
    GetCapability_In in;
    GetCapability_Out* out;

    out = (GetCapability_Out*)XMALLOC(sizeof(*out), NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    if (out == NULL)
        return MEMORY_E;
    while (ret == 0 && more) {
        XMEMSET(&in, 0, sizeof(in));
        in.capability = TPM_CAP_HANDLES;
        in.property = start;
        in.propertyCount = MAX_CAP_HANDLES;
        ret = TPM2_GetCapability(&in, out);
        more = (ret == 0 && out->moreData &&
            out->capabilityData.data.handles.count > 0);
        for (i = 0; ret == 0 && i < out->capabilityData.data.handles.count;
                i++) {
            h = out->capabilityData.data.handles.handle[i];
            if (h > last) {
                more = 0;
                break;
            }
            start = h + 1;
            /* Fields as wolfPKCS11_Store_Handle adds them to the base. */
            rel = h - WOLFPKCS11_TPM_NV_BASE;
            if (((rel >> 8) & 0xFF) == ((word32)tokenId & 0xFF) &&
                    (rel & 0xFF) < WP11_TOKEN_OBJECT_CNT_MAX) {
                defined[(rel >> 16) * WP11_TOKEN_OBJECT_CNT_MAX +
                    (rel & 0xFF)] = 1;
            }
        }
    }
    XFREE(out, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}
#endif

#ifdef WOLFPKCS11_TPM_STORE
/* NV index handles keep only the low 8 bits of an object id. */
#define WP11_PURGE_ID_MAX \
    ((WP11_TOKEN_OBJECT_CNT_MAX > 0x100) ? 0x100 : WP11_TOKEN_OBJECT_CNT_MAX)
#else
#define WP11_PURGE_ID_MAX WP11_TOKEN_OBJECT_CNT_MAX
#endif

/**
 * Remove the records at the ids the token has no object at, and the records
 * of other types at the ids it has.
 *
 * @param [in]  token    Token object.
 * @param [in]  tokenId  Id of token.
 * @return  0 on success.
 * @return  Other value when a record could not be removed.
 */
static int wp11_Token_Purge(WP11_Token* token, int tokenId)
{
    int ret = 0;
    int err;
    int i;
    int t;
    int keep;
    WP11_Object* object = token->object;
#ifdef WOLFPKCS11_TPM_STORE
    byte* defined;

    defined = (byte*)XMALLOC(WP11_TPM_STORE_TYPES * WP11_TOKEN_OBJECT_CNT_MAX,
        NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (defined != NULL) {
        XMEMSET(defined, 0, WP11_TPM_STORE_TYPES * WP11_TOKEN_OBJECT_CNT_MAX);
        /* Without the list every record is removed. */
        if (wp11_TpmStore_Defined(tokenId, defined) != 0) {
            XFREE(defined, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            defined = NULL;
        }
    }
#endif

    /* The newest object has the highest id. */
    for (i = token->objCnt; i > WP11_PURGE_ID_MAX && object != NULL; i--)
        object = object->next;
    for (i = WP11_PURGE_ID_MAX - 1; i >= 0; i--) {
        keep = -1;
        if (i < token->objCnt && object != NULL) {
            keep = wp11_Object_StoreType(object);
            object = object->next;
        }
        for (t = WOLFPKCS11_STORE_OBJECT; t <= WOLFPKCS11_STORE_XMSSKEY_PUB;
                t++) {
        #ifdef WOLFPKCS11_CUSTOM_STORE
            /* A custom store may refuse types this build never writes. */
            if (t != WOLFPKCS11_STORE_OBJECT && !wp11_StoreType_Written(t))
                continue;
        #endif
            if (keep != -1 && (t == WOLFPKCS11_STORE_OBJECT || t == keep))
                continue;
        #ifdef WOLFPKCS11_TPM_STORE
            if (defined != NULL && !defined[t * WP11_TOKEN_OBJECT_CNT_MAX + i])
                continue;
        #endif
            err = wp11_storage_remove(t, tokenId, i);
        #ifdef WOLFPKCS11_CUSTOM_STORE
            /* There was nothing to remove. In other stores this means that
             * storage is turned off. */
            if (err == NOT_AVAILABLE_E)
                err = 0;
        #endif
            if (err != 0 && ret == 0)
                ret = err;
        }
    }

#ifdef WOLFPKCS11_TPM_STORE
    XFREE(defined, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return ret;
}

#ifdef WOLFPKCS11_CUSTOM_STORE
/**
 * Remove the records at the ids past the last object, where a create or destroy
 * that a reset cut short leaves them. Stops at the first id with none.
 *
 * @param [in]  token    Token object.
 * @param [in]  tokenId  Id of token.
 * @return  0 on success.
 * @return  Other value when a record could not be removed.
 */
static int wp11_Token_PurgeLeft(WP11_Token* token, int tokenId)
{
    int ret = 0;
    int err;
    int i;
    int t;
    int found = 1;

    for (i = token->objCnt; found && i < WP11_PURGE_ID_MAX; i++) {
        found = 0;
        for (t = WOLFPKCS11_STORE_OBJECT; t <= WOLFPKCS11_STORE_XMSSKEY_PUB;
                t++) {
            if (t != WOLFPKCS11_STORE_OBJECT && !wp11_StoreType_Written(t))
                continue;
            err = wp11_storage_remove(t, tokenId, i);
            if (err == 0)
                found = 1;
            else if (err != NOT_AVAILABLE_E && ret == 0)
                ret = err;
        }
    }

    return ret;
}
#endif

/**
 * Remove the records of an object a destroy took off the token, once the pass
 * that wrote the token without it committed. Otherwise the removed object's
 * records stay behind, unreferenced.
 *
 * @param [in]  token    Token object.
 * @param [in]  tokenId  Id of token.
 * @return  0 on success or when nothing was stored.
 * @return  Other value when a record could not be removed.
 */
static int wp11_Token_UnstoreRemoved(WP11_Token* token, int tokenId)
{
    int ret = 0;
    int storeRet;
    WP11_Object* object = token->storeUnstoreObj;
    WP11_Object* moved = token->storeUnstoreMoved;
    int id = token->storeUnstoreId;

    if (moved == NULL) {
        /* The newest object went: its records, under the highest id, are no
         * longer used. */
        storeRet = wp11_Object_Unstore(object, tokenId, id);
    }
    else {
        /* The moved object's object record replaced the removed one, and so
         * did its key record when the store types match. */
        if (wp11_Object_StoreType(object) != wp11_Object_StoreType(moved)) {
            storeRet = wp11_storage_remove(wp11_Object_StoreType(object),
                tokenId, id);
        #ifdef DEBUG_WOLFPKCS11
            if (storeRet != 0) {
                printf("Failed to unstore slot %d, id: %d, ret: %d\n",
                    tokenId, id, storeRet);
            }
        #endif
            /* NOT_AVAILABLE_E: nothing to remove. */
            if (storeRet != NOT_AVAILABLE_E)
                ret = storeRet;
        }
        /* The moved object's old id, the highest one, is no longer used. */
        storeRet = wp11_Object_Unstore(moved, tokenId, token->objCnt);
    }
#ifdef DEBUG_WOLFPKCS11
    if (storeRet != 0) {
        printf("Failed to unstore slot %d, id: %d, ret: %d\n",
            tokenId, token->objCnt, storeRet);
    }
#endif
    if (ret == 0 && storeRet != NOT_AVAILABLE_E)
        ret = storeRet;

    return ret;
}

/**
 * Store records of the token as one pass that commits as a unit.
 *
 * When an earlier pass was skipped, because storage was turned off, or failed,
 * storage may be behind the token in memory, so this pass writes everything.
 *
 * Without a batch, a destroy that fails is undone, in storage and then in
 * memory: storeUnstoreRet is then WP11_OBJECT_STILL_STORED.
 *
 * @param [in]  token    Token object.
 * @param [in]  tokenId  Id of token.
 * @param [in]  what     WP11_STORE_PASS_* value.
 * @param [in]  only     Object to store when not storing all of them.
 * @return  0 on success, or when storage is turned off.
 * @return  Other value when the pass did not commit.
 */
static int wp11_Token_StoreSome(WP11_Token* token, int tokenId, int what,
    WP11_Object* only)
{
    int ret;
    int stale = 0;
    int purged;
    int removeRet = 0;
#ifdef WP11_STORE_BATCH
    int endRet;
    WP11_Slot* held = NULL;
#else
    int i;
    int undoRet = -1;
#endif
    int undone = 0;

    if (token->storeDirty)
        what = WP11_STORE_PASS_ALL;

#ifdef WP11_STORE_BATCH
    ret = wolfPKCS11_StoreBatchBegin(tokenId);
    if (ret == 0 && storeBatch.active) {
        /* Another process committed since this token was loaded, or since a
         * reset of a token never stored, so this token would write over it. */
        if (token->storeGenAdopt ? (storeBatch.gen != 0) :
                wp11_Token_GenMoved(token, storeBatch.gen)) {
            token->storeStale = 1;
            stale = 1;
            ret = BAD_STATE_E;
        }
        else if (!token->storeKeepGen) {
            storeBatch.genToken = token;
        }
        /* A purge another process left pending is finished by this pass. */
        if (!stale && (storeBatch.genFlags & WP11_BATCH_PURGE))
            token->storePurge = 1;
    }
    if (ret == 0 || stale) {
        if (ret == 0)
            ret = wp11_Token_StorePass(token, tokenId, what, only);
        endRet = wolfPKCS11_StoreBatchEnd(ret == 0 || ret == NOT_AVAILABLE_E,
            (token->storePurge || token->storeUnstorePending) ? &held : NULL);
        if (ret == 0)
            ret = endRet;
    }
#else
    ret = 0;
#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
    /* The pass writes over the state of a removed key. */
    if (token->storeUnstorePending && token->storeUnstoreMoved != NULL &&
            wp11_Stateful_IsKey(token->storeUnstoreObj)) {
        ret = wp11_Stateful_Detach(token->storeUnstoreObj, tokenId);
    }
#endif
    if (ret != 0) {
        /* Nothing was written. */
        undoRet = 0;
    }
    else {
        ret = wp11_Token_StorePass(token, tokenId, what, only);
        /* The stored token may not load until this is done, so try twice. */
        for (i = 0; ret != 0 && ret != NOT_AVAILABLE_E && undoRet != 0 &&
                token->storeUnstorePending && i < 2; i++) {
            undoRet = wp11_Token_UndoDestroy(token, tokenId);
        }
        /* The next pass writes everything, as after any other failure. */
        if (i > 0 && undoRet != 0) {
            WOLFPKCS11_MSG("Token store: failed to put a destroyed object back,"
                           " the stored token may not load");
        }
    }
#endif
    /* Under the batch locks, so no other process stores in between. */
    if (token->storeUnstorePending) {
        if (ret == 0) {
            removeRet = wp11_Token_UnstoreRemoved(token, tokenId);
            token->storeUnstoreRet = removeRet;
        }
    #ifndef WP11_STORE_BATCH
        else if (undoRet == 0) {
            /* Without it in memory, the next pass would have to destroy it. */
            wp11_Token_RelinkRemoved(token);
            token->storeUnstoreRet = WP11_OBJECT_STILL_STORED;
            undone = 1;
        }
    #endif
        else if (ret != BAD_STATE_E && ret != NOT_AVAILABLE_E)
            /* The next pass that commits removes the records instead. */
            token->storePurge = 1;
        token->storeUnstorePending = 0;
    }
    if (ret == 0 && token->storePurge) {
        purged = (wp11_Token_Purge(token, tokenId) == 0);
        token->storePurge = !purged;
    #ifdef WP11_STORE_BATCH
        if (held != NULL && wolfPKCS11_StoreBatchPurgeDone(purged) != 0)
            token->storePurge = 1;
    #endif
    }
    /* The next pass tries again to remove a destroyed object's records. */
    if (removeRet != 0)
        token->storePurge = 1;
#ifdef WP11_STORE_BATCH
    wolfPKCS11_StoreBatchRelease(held);
#endif
#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
    wp11_Stateful_StoreDone(token, ret == 0);
#endif

    if (ret == 0) {
        if (what == WP11_STORE_PASS_ALL)
            token->storeDirty = 0;
        if (what != WP11_STORE_PASS_OBJECT) {
            if (wp11_Token_StoredFlags(token) & (WP11_TOKEN_FLAG_PUB_USER |
                    WP11_TOKEN_FLAG_PUB_SO)) {
                token->pubKeyStored = 1;
            }
            token->storeLoginDirty = 0;
            token->storeSoFailBase = token->soFailedLogin;
            token->storeUserFailBase = token->userFailedLogin;
        }
    }
    /* An undone destroy left storage as far behind as it was. */
    else if (!stale && !undone) {
        token->storeDirty = 1;
        /* Storage is turned off: nothing to write is not an error. */
        if (ret == NOT_AVAILABLE_E) {
            ret = 0;
            if (what != WP11_STORE_PASS_OBJECT &&
                    (wp11_Token_StoredFlags(token) &
                     (WP11_TOKEN_FLAG_PUB_USER | WP11_TOKEN_FLAG_PUB_SO))) {
                token->pubKeyStored = 1;
            }
        }
    }

    return ret;
}

/**
 * Store the token and all its objects as one pass that commits as a unit.
 *
 * @param [in]  token    Token object.
 * @param [in]  tokenId  Id of token.
 * @return  0 on success.
 * @return  Other value when the pass did not commit.
 */
static int wp11_Token_Store(WP11_Token* token, int tokenId)
{
    return wp11_Token_StoreSome(token, tokenId, WP11_STORE_PASS_ALL, NULL);
}

#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
/**
 * Get the store id of a token object: its position counted from the oldest.
 *
 * @param [in]  token   Token object. Caller holds its lock.
 * @param [in]  object  Object on the token.
 * @return  Store id, or -1 when the object is not on the token.
 */
int wp11_Token_ObjectId(WP11_Token* token, WP11_Object* object)
{
    int id = token->objCnt - 1;
    WP11_Object* curr;

    for (curr = token->object; curr != NULL; curr = curr->next, id--) {
        if (curr == object)
            return id;
    }
    return -1;
}

/**
 * Store the whole token when an earlier store pass failed, so stored ids
 * match the object list again.
 *
 * @param [in]  slot  Slot. Caller holds the token lock for writing.
 * @return  0 on success or when nothing was pending.
 * @return  Other value when the store pass failed.
 */
int wp11_Token_StoreIfDirty(WP11_Slot* slot)
{
    if (!slot->token.storeDirty)
        return 0;
    return wp11_Token_Store(&slot->token, (int)slot->id);
}

/**
 * Take the locks that keep token store passes, here and in other processes
 * sharing the store, away from the records of the slot.
 *
 * @param [in]   slot  Slot.
 * @param [out]  held  Value to pass to wp11_Slot_StateUnlock.
 * @return  0 on success.
 * @return  Other value when an interrupted store pass could not be finished.
 */
int wp11_Slot_StateLock(WP11_Slot* slot, void** held)
{
#ifdef WP11_STORE_BATCH
    int ret;
    WP11_Slot* batchSlot = NULL;

    ret = wolfPKCS11_StoreBatchCheck((int)slot->id, &batchSlot);
    /* No slot held means storage is turned off. */
    if (ret == 0 && batchSlot == NULL)
        ret = NOT_AVAILABLE_E;
    /* Without the lock file other processes are not kept out. */
    if (ret == 0 && !storeBatch.locked)
        ret = READ_ONLY_E;
    if (ret != 0) {
        wolfPKCS11_StoreBatchRelease(batchSlot);
        batchSlot = NULL;
    }
    *held = batchSlot;
    return ret;
#else
    WP11_Lock_LockRW(&slot->storeLock);
    *held = slot;
    return 0;
#endif
}

void wp11_Slot_StateUnlock(void* held)
{
#ifdef WP11_STORE_BATCH
    wolfPKCS11_StoreBatchRelease((WP11_Slot*)held);
#else
    if (held != NULL)
        WP11_Lock_UnlockRW(&((WP11_Slot*)held)->storeLock);
#endif
}
#endif /* WOLFPKCS11_STATEFUL_SIG_PRIVATE */
#endif /* !WOLFPKCS11_NO_STORE */

/**
 * Free first session in slot and any others not in use down to a minimum.
 *
 * @param  slot  [in]  Slot object.
 */
static void wp11_Slot_FreeSession(WP11_Slot* slot, WP11_Session* session)
{
    WP11_Session* curr;

    if (session == slot->session) {
        /* Free the first session as it is no longer required. */
        curr = slot->session;
        slot->session = curr->next;
        wp11_Session_Final(curr);
        XFREE(curr, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }

    /* Free the leading unused sessions down to the minimum. */
    while (slot->session != NULL && !slot->session->inUse &&
            SESS_HANDLE_SESS_ID(slot->session->handle) > WP11_SESSION_CNT_MIN) {
        curr = slot->session;
        slot->session = slot->session->next;
        wp11_Session_Final(curr);
        XFREE(curr, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
}


#ifdef WOLFPKCS11_TPM
static int wp11_TpmInit(WP11_Slot* slot)
{
    int ret;
    WOLFTPM2_CAPS caps;
    TPM_ALG_ID alg;

    ret = wolfTPM2_Init(&slot->tpmDev, TPM2_IoCb, TPM2_IOCB_CTX);
    if (ret == 0) {
        /* Get device capabilities + options */
        ret = wolfTPM2_GetCapabilities(&slot->tpmDev, &caps);
    }
    if (ret == 0) {
        printf("Mfg %s (%d), Vendor %s, Fw %u.%u (0x%x), "
            "FIPS 140-2 %d, CC-EAL4 %d\n",
            caps.mfgStr, caps.mfg, caps.vendorStr, caps.fwVerMajor,
            caps.fwVerMinor, caps.fwVerVendor, caps.fips140_2, caps.cc_eal4);
    #ifdef WOLFPKCS11_TPM_STORE
        /* Without the limit, an oversized record fails at commit instead. */
        (void)wolfPKCS11_Store_TpmReadLimits();
    #endif
    }
    if (ret == 0) {
        ret = wolfTPM2_SetCryptoDevCb(&slot->tpmDev, wolfTPM2_CryptoDevCb,
            &slot->tpmCtx, &slot->devId);
    }
    if (ret == 0) {
        /* Create a primary storage key - no auth needed for param enc to work */
        /* Prefer ECC as its faster */
    #ifdef HAVE_ECC
        alg = TPM_ALG_ECC;
    #elif !defined(NO_RSA)
        alg = TPM_ALG_RSA;
    #else
        alg = TPM_ALG_NULL;
    #endif
        ret = wolfTPM2_CreateSRK(&slot->tpmDev, &slot->tpmSrk, alg, NULL, 0);
        if (ret == 0) {
            /* set values needed for crypto callback */
            slot->tpmCtx.dev = &slot->tpmDev;
            slot->tpmCtx.storageKey = &slot->tpmSrk;

            /* Setup a TPM session that can be used for parameter encryption */
            ret = wolfTPM2_StartSession(&slot->tpmDev, &slot->tpmSession,
                &slot->tpmSrk, NULL, TPM_SE_HMAC, TPM_ALG_CFB);
        }
        if (ret != 0) {
            printf("TPM Create SRK or Session error %d (%s)!\n",
                ret, wolfTPM2_GetRCString(ret));
        }
    }

    if (ret != 0) {
        printf("TPM Init failed! %d (%s)\n", ret, wolfTPM2_GetRCString(ret));
    }
    return ret;
}

static void wp11_TpmFinal(WP11_Slot* slot)
{
#ifdef WOLFPKCS11_TPM
    wolfTPM2_UnloadHandle(&slot->tpmDev, &slot->tpmSession.handle);
    wolfTPM2_UnloadHandle(&slot->tpmDev, &slot->tpmSrk.handle);
#endif

    wolfTPM2_Cleanup(&slot->tpmDev);
}
#endif /* WOLFPKCS11_TPM */


/**
 * Free dynamic memory associated with the slot.
 *
 * @param  slot  [in]  Slot object.
 */
static void wp11_Slot_Final(WP11_Slot* slot)
{
    WP11_Object* obj;

    if (slot == NULL) {
        return;
    }
    while (slot->session != NULL) {
        wp11_Slot_FreeSession(slot, slot->session);
    }
    while (slot->discarded != NULL) {
        obj = slot->discarded;
        slot->discarded = obj->next;
        WP11_Object_Free(obj);
    }
    wp11_Token_Final(&slot->token);
#ifdef WOLFPKCS11_TPM
    wp11_TpmFinal(slot);
#endif
#ifndef WOLFPKCS11_NO_STORE
    WP11_Lock_Free(&slot->storeLock);
#endif
    WP11_Lock_Free(&slot->callLock);
    WP11_Lock_Free(&slot->lock);
}

/**
 * Initialize a slot.
 *
 * @param  slot  [in]  Slot object.
 * @param  id    [in]  Slot id for slot.
 * @return  MEMORY_E when failing to allocation session.
 *          BAD_MUTEX_E when the lock initialization failed.
 *          0 on success.
 */
static int wp11_Slot_Init(WP11_Slot* slot, int id)
{
    int ret = 0;
    int i;
    WP11_Session* curr;
    char label[LABEL_SZ] = { 0, };

    XMEMSET(slot, 0, sizeof(*slot));
    slot->id = id;
    /* Session objects live and die with the slot's sessions, so their ids
     * start again here, on each C_Initialize. */
    slot->nextSessObjId = 1;
    /* 0 is a valid crypto-callback device id; software needs INVALID_DEVID. */
    slot->devId = INVALID_DEVID;
    slot->token.state = WP11_TOKEN_STATE_UNKNOWN;
    slot->token.tokenFlags = 0;
    slot->calls[0].slot = slot;
    slot->calls[1].slot = slot;

    ret = WP11_Lock_Init(&slot->lock);
    if (ret == 0) {
        ret = WP11_Lock_Init(&slot->callLock);
        if (ret != 0) {
            WP11_Lock_Free(&slot->lock);
        }
    }
#ifndef WOLFPKCS11_NO_STORE
    if (ret == 0) {
        ret = WP11_Lock_Init(&slot->storeLock);
        if (ret != 0) {
            WP11_Lock_Free(&slot->callLock);
            WP11_Lock_Free(&slot->lock);
        }
    }
#endif
    if (ret == 0) {
    #if defined(WOLFPKCS11_TPM)
        ret = wp11_TpmInit(slot);
    #elif defined(WOLFPKCS11_DEFAULT_DEVID)
        /* Let embedded integrations route slot crypto through a device
         * registered with wolfCrypt without enabling a TPM-specific backend. */
        slot->devId = WOLFPKCS11_DEFAULT_DEVID;
    #elif defined (WOLFSSL_MAXQ10XX_CRYPTO)
        slot->devId = MAXQ_DEVICE_ID;
    #elif defined (WOLFSSL_STM32U5_DHUK)
        slot->devId = WOLFSSL_STM32U5_SAES_DEVID;
    #endif
        /* Create the minimum number of unused sessions. */
        for (i = 0; ret == 0 && i < WP11_SESSION_CNT_MIN; i++) {
            ret = wp11_Slot_AddSession(slot, &curr);
        }
        if (ret == 0) {
            ret = wp11_Token_Init(&slot->token, label);
        }

        if (ret != 0) {
            wp11_Slot_Final(slot);
        }
    }

    return ret;
}

#ifndef WOLFPKCS11_NO_STORE
/**
 * Load tokens in slot from storage.
 *
 * @param [in, out]  slot  Slot object.
 * @param [in]       id    Id of the slot's token in storage.
 * @return  0 on success or when no token is stored.
 * @return  CKR_DEVICE_ERROR when loading the token or its objects fails.
 * @return  Other -ve value when preparing or opening the storage fails.
 */
static int wp11_Slot_Load(WP11_Slot* slot, int id)
{
    return wp11_Token_Load(slot, id, &slot->token, NULL);
}

/**
 * Store records of the slot's token, once the token has been provisioned.
 *
 * @param [in]  slot  Slot object.
 * @param [in]  id    Id of the slot's token in storage.
 * @param [in]  what  WP11_STORE_PASS_* value.
 * @param [in]  only  Object to store when not storing all of them.
 * @return  0 on success, when storage is turned off, or when the token is not
 *          provisioned.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  BUFFER_E when storing fails.
 * @return  Other value when the pass did not commit.
 */
static int wp11_Slot_StoreSome(WP11_Slot* slot, int id, int what,
    WP11_Object* only)
{
    /* Only persist tokens that have been explicitly provisioned. Otherwise
     * a C_Initialize / C_Finalize cycle on a never-init'd slot would write
     * a placeholder token file, which a subsequent C_Initialize would then
     * load and treat as INITIALIZED (Fenrir 3407 regression). */
    if (slot->token.state != WP11_TOKEN_STATE_INITIALIZED)
        return 0;
    return wp11_Token_StoreSome(&slot->token, id, what, only);
}

/**
 * Store the slot's token and all its objects, once the token has been
 * provisioned.
 *
 * @param [in]  slot  Slot object.
 * @param [in]  id    Id of the slot's token in storage.
 * @return  0 on success, when storage is turned off, or when the token is not
 *          provisioned.
 * @return  Other value when the pass did not commit.
 */
static int wp11_Slot_Store(WP11_Slot* slot, int id)
{
    return wp11_Slot_StoreSome(slot, id, WP11_STORE_PASS_ALL, NULL);
}
#endif

/**
 * Initialize the globals for the library.
 * Multiple initializations allowed.
 *
 * @return  MEMORY_E when out of memory.
 *          BAD_MUTEX_E when initializing lock fails.
 *          0 on success.
 */
int WP11_Library_Init(void)
{
    int ret = 0;
    int i;
    int lockInit = 0;
    int cryptInit = 0;
    int rngInit = 0;
    int slotInitCnt = 0;

#ifdef WP11_HAVE_LIBRARY_INIT_LOCK
    /* Serialize the entire init sequence: both the libraryInitCount==0
     * check and globalLock construction must happen under a permanently
     * live mutex so two concurrent C_Initialize calls don't both enter
     * the construction branch. */
    if (wc_LockMutex(&libraryInitLock) != 0)
        return BAD_MUTEX_E;
#endif

    if (libraryInitCount == 0) {
        ret = WP11_Lock_Init(&globalLock);
        if (ret == 0) {
            lockInit = 1;
            ret = wolfCrypt_Init();
            if (ret == 0)
                cryptInit = 1;
#ifdef WC_RNG_SEED_CB
            if (ret == 0) {
                ret = wc_SetSeed_Cb(wc_GenerateSeed);
            }
#endif
#ifdef HAVE_FIPS
            if (ret == 0) {
                ret = wc_RunAllCast_fips();
            }
#endif
            if (ret == 0) {
#ifdef WOLFSSL_MAXQ10XX_CRYPTO
                ret = wc_InitRng_ex(&globalRandom, NULL, MAXQ_DEVICE_ID);
#else
                ret = wc_InitRng(&globalRandom);
#endif
                if (ret == 0)
                    rngInit = 1;
            }

        }
        for (i = 0; (ret == 0) && (i < slotCnt); i++) {
            ret = wp11_Slot_Init(&slotList[i], i + 1);
            if (ret == 0)
                slotInitCnt++;
        }
#ifndef WOLFPKCS11_NO_STORE
        for (i = 0; (ret == 0) && (i < slotCnt); i++) {
            ret = wp11_Slot_Load(&slotList[i], i + 1);
        }
#endif
        if (ret != 0) {
            /* Undo partial initialization so a retry starts clean. */
            for (i = 0; i < slotInitCnt; i++)
                wp11_Slot_Final(&slotList[i]);
            if (rngInit)
                wc_FreeRng(&globalRandom);
            if (cryptInit)
                wolfCrypt_Cleanup();
            if (lockInit) {
                WP11_Lock_Free(&globalLock);
            }
        }
    }
    if (ret == 0) {
        WP11_Lock_LockRW(&globalLock);
        libraryInitCount++;
        WP11_Lock_UnlockRW(&globalLock);
    }

#ifdef WP11_HAVE_LIBRARY_INIT_LOCK
    wc_UnLockMutex(&libraryInitLock);
#endif

    return ret;
}

/**
 * Finalize the globals for the library.
 * Multiple finalizations allowed.
 *
 * @return  0 on success.
 * @return  BAD_MUTEX_E when locking fails.
 * @return  Other value when storing a token fails. Cleanup is still done.
 */
int WP11_Library_Final(void)
{
    int ret = 0;
    int i;
    int cnt;

#ifdef WP11_HAVE_LIBRARY_INIT_LOCK
    /* Hold the init lock across the count decrement and the conditional
     * WP11_Lock_Free so a racing WP11_Library_IsInitialized can't observe
     * count>0, then call WP11_Lock_LockRO on a freed globalLock. */
    if (wc_LockMutex(&libraryInitLock) != 0)
        return BAD_MUTEX_E;
#endif

    WP11_Lock_LockRW(&globalLock);
    cnt = --libraryInitCount;
    WP11_Lock_UnlockRW(&globalLock);
    if (cnt == 0) {
#ifndef WOLFPKCS11_NO_STORE
        /* Store the slots. */
        for (i = 0; i < slotCnt; i++) {
            int storeRet;

            /* A pass with nothing pending keeps other processes current. */
            slotList[i].token.storeKeepGen = !slotList[i].token.storeDirty &&
                !slotList[i].token.storeLoginDirty;
            storeRet = wp11_Slot_Store(&slotList[i], i + 1);
            slotList[i].token.storeKeepGen = 0;
        #ifdef DEBUG_WOLFPKCS11
            if (storeRet != 0) {
                printf("Failed to store slot %d, ret: %d\n", i + 1, storeRet);
            }
        #endif
        #ifdef WP11_STORE_BATCH
            /* Failed logins are merged into the token another process
             * stored, then stored with it. */
            if (storeRet != 0 && slotList[i].token.storeStale &&
                    slotList[i].token.storeLoginDirty &&
                    WP11_Slot_Refresh(&slotList[i]) == 0) {
                storeRet = wp11_Slot_Store(&slotList[i], i + 1);
            }
        #endif
            /* A stale token with nothing pending has nothing to store. */
            if (slotList[i].token.storeStale && !slotList[i].token.storeDirty &&
                    !slotList[i].token.storeLoginDirty) {
                storeRet = 0;
            }
            if (ret == 0)
                ret = storeRet;
        }
#ifdef WP11_NSS_STORE_DIR
        /* Serialize the free against a concurrent WP11_SetStoreDir /
         * wolfPKCS11_Store_Name (F-5868, F-5150). Nested inside libraryInitLock
         * (held here); storeDirLock is a leaf so the fixed order
         * libraryInitLock -> storeDirLock cannot deadlock. */
        {
#ifdef WP11_HAVE_STORE_DIR_LOCK
            int storeDirLocked = (wc_LockMutex(&storeDirLock) == 0);
#endif
            XFREE(storeDir, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            storeDir = NULL;
#ifdef WP11_HAVE_STORE_DIR_LOCK
            /* Only unlock if the lock was actually acquired. */
            if (storeDirLocked)
                wc_UnLockMutex(&storeDirLock);
#endif
        }
#endif
#endif
        /* Cleanup the slots. */
        for (i = 0; i < slotCnt; i++)
            wp11_Slot_Final(&slotList[i]);

        wc_FreeRng(&globalRandom);
        WP11_Lock_Free(&globalLock);
        wolfCrypt_Cleanup();
    }

#ifdef WP11_HAVE_LIBRARY_INIT_LOCK
    wc_UnLockMutex(&libraryInitLock);
#endif

    return ret;
}

/**
 * Checks if the library is initialized.
 *
 * @return  0 when library is not initialized.
 *          1 when library is initialized.
 */
int WP11_Library_IsInitialized(void)
{
    int ret;
#ifdef WP11_HAVE_LIBRARY_INIT_LOCK
    /* Read libraryInitCount and lock globalLock under the init mutex so a
     * racing WP11_Library_Final can't free globalLock between the count
     * check and WP11_Lock_LockRO. */
    if (wc_LockMutex(&libraryInitLock) != 0)
        return 0;
    if (libraryInitCount > 0) {
        WP11_Lock_LockRO(&globalLock);
        ret = libraryInitCount > 0;
        WP11_Lock_UnlockRO(&globalLock);
    }
    else {
        ret = 0;
    }
    wc_UnLockMutex(&libraryInitLock);
    return ret;
#else
    int locked = 0;
    if (libraryInitCount > 0) {
        /* cannot used globalLock before init */
        WP11_Lock_LockRO(&globalLock);
        locked = 1;
    }
    ret = libraryInitCount > 0;
    if (locked) {
        WP11_Lock_UnlockRO(&globalLock);
    }
    return ret;
#endif
}

/**
 * Check if slot id is valid.
 *
 * @param  slotid  [in]  Slot handle value.
 * @return  0 when not valid.
 *          1 when is valid.
 */
int WP11_SlotIdValid(CK_SLOT_ID slotId)
{
    return slotId > 0 && slotId <= (CK_SLOT_ID)slotCnt;
}

/**
 * Get the list of slots identifiers.
 * When slotIdList is NULL the count is returned.
 * Otherwise, the count must be equal to or larger than the number of slot
 * identifiers to be returned.
 *
 * @param  tokenIn     [in]       Whether the token must be in.
 * @param  slotIdList  [in]       Where the list of slot identifier is stored.
 * @param  count       [in, out]  On in, the number of entries in slotIdList.
 *                                On out, the number of entries put in
 *                                slotIdList.
 * @return  BUFFER_E when the count is too small.
 *          0 on success.
 */
int WP11_GetSlotList(int tokenIn, CK_SLOT_ID* slotIdList, CK_ULONG* count)
{
    int ret = 0;
    int i;

    /* All slots are assumed to have a token inserted. */
    (void)tokenIn;

    if (slotIdList == NULL)
        *count = slotCnt;
    else if ((int)*count < slotCnt) {
        /* PKCS#11 spec: report the required size so the caller can resize
         * and retry. Without this, callers using the standard two-call size
         * query pattern stall at BUFFER_TOO_SMALL. */
        *count = slotCnt;
        ret = BUFFER_E;
    }
    else {
        for (i = 0; i < slotCnt && i < (int)*count; i++)
            slotIdList[i] = i + 1;
        *count = i;
    }

    return ret;
}

/**
 * Get the Slot object with the id.
 *
 * @param  slotid  [in]   Slot id.
 * @param  slot    [out]  Slot object.
 * @return  BAD_FUNC_ARG when the slot handle is not valid.
 *          0 on success.
 */
int WP11_Slot_Get(CK_SLOT_ID slotId, WP11_Slot** slot)
{
    int ret = 0;

    if (WP11_SlotIdValid(slotId))
        *slot = &slotList[slotId - 1];
    else
        ret = BAD_FUNC_ARG;

    return ret;
}

/**
 * Open a new session on the token in the slot.
 * Notification callback and application data ignored.
 *
 * @param  slot    [in]  Slot object.
 * @param  flags   [in]  Read/write or read-only session flag and others.
 * @param  app     [in]  Application data passed in notification callback.
 * @param  notify  [in]  Notification callback.
 * @return  BAD_FUNC_ARG when the slot handle is not valid.
 *          0 on success.
 */
int WP11_Slot_OpenSession(WP11_Slot* slot, unsigned long flags, void* app,
                          CK_NOTIFY notify, CK_SESSION_HANDLE* session)
{
    int ret = 0;
    WP11_Session* curr = NULL;

    WP11_Lock_LockRW(&slot->lock);
    /* Cannot open a read-only session if SO is logged in. */
    if ((flags & CKF_RW_SESSION) == 0) {
        if (slot->token.loginState == WP11_APP_STATE_RW_SO)
            ret = SESSION_EXISTS_E;
    }

    if (ret == 0) {
        /* Find and unused session. */
        curr = slot->session;
        for (curr = slot->session; curr != NULL; curr = curr->next) {
            if (!curr->inUse)
                break;
        }
        /* None found and already at max means cannot create a new session. */
        if (curr == NULL && slot->session != NULL &&
                                   SESS_HANDLE_SESS_ID(slot->session->handle) ==
                                                         WP11_SESSION_CNT_MAX) {
            ret = SESSION_COUNT_E;
        }
    }

    /* Add a new session. */
    if (ret == 0 && curr == NULL)
        ret = wp11_Slot_AddSession(slot, &curr);

    /* Return the handle of the session. */
    if (ret == 0) {
        /* Set slot read/write state. */
        if ((flags & CKF_RW_SESSION) == CKF_RW_SESSION)
            curr->inUse = WP11_SESSION_RW;
        else
            curr->inUse = WP11_SESSION_RO;
        *session = curr->handle;
    }
    WP11_Lock_UnlockRW(&slot->lock);

    /* Ignored at this time. */
    (void)app;
    (void)notify;

    return ret;
}

static void wp11_Slot_Logout(WP11_Slot* slot);
static void wp11_Slot_LogoutLocked(WP11_Slot* slot);
static int wp11_LoginStateIsUser(int state);

/**
 * Close a session associated with a slot.
 *
 * @param  slot     [in]  Slot of session.
 * @param  session  [in]  Session to close.
 */
void WP11_Slot_CloseSession(WP11_Slot* slot, WP11_Session* session)
{
    int dynamic;
    int stillLinked = 0;
    int noMore = 1;
    WP11_Session* curr;

    WP11_Lock_LockRW(&slot->lock);
    /* Two threads holding the same session pointer (e.g. two C_CloseSession
     * calls with the same handle) can both pass the lock-free WP11_Session_Get
     * lookup. Re-validate inside the slot lock that the session is still in
     * the list before doing anything with it. */
    for (curr = slot->session; curr != NULL; curr = curr->next) {
        if (curr == session) {
            stillLinked = 1;
            break;
        }
    }
    if (!stillLinked) {
        WP11_Lock_UnlockRW(&slot->lock);
        return;
    }
    /* Only free the session object if it is on top and there is more than the
     * minimum number of sessions associated with the slot.
     */
    dynamic = slot->session == session &&
                    SESS_HANDLE_SESS_ID(session->handle) > WP11_SESSION_CNT_MIN;

    if (dynamic)
        wp11_Slot_FreeSession(slot, session);
    else
        wp11_Session_Final(session);
    /* Free the session's objects and those its operation no longer holds. */
    WP11_Lock_LockRW(&slot->token.lock);
    wp11_Slot_FreeUnlinkedObjects(slot);
    WP11_Lock_UnlockRW(&slot->token.lock);

    /* Decide and log out under the same lock so a concurrent open is either
     * seen here or opens after the logout. */
    for (curr = slot->session; curr != NULL; curr = curr->next) {
        if (curr->inUse) {
            noMore = 0;
            break;
        }
    }
    if (noMore)
        wp11_Slot_Logout(slot);
    WP11_Lock_UnlockRW(&slot->lock);
}

/**
 * Close all sessions associated with a slot.
 *
 * @param  slot  [in]  Slot object.
 */
void WP11_Slot_CloseSessions(WP11_Slot* slot)
{
    WP11_Session* curr;

    /* Hold the slot lock across the entire walk so a concurrent
     * C_OpenSession / C_CloseSession can't mutate slot->session between
     * the NULL test and the free, or unlink the head we're about to free.
     */
    WP11_Lock_LockRW(&slot->lock);
    /* Free all sessions down to minimum. */
    while (slot->session != NULL &&
            SESS_HANDLE_SESS_ID(slot->session->handle) > WP11_SESSION_CNT_MIN) {
        wp11_Slot_FreeSession(slot, slot->session);
    }
    /* Finalize the rest. */
    for (curr = slot->session; curr != NULL; curr = curr->next)
        wp11_Session_Final(curr);
    WP11_Lock_LockRW(&slot->token.lock);
    wp11_Slot_FreeUnlinkedObjects(slot);
    WP11_Lock_UnlockRW(&slot->token.lock);
    /* PKCS#11: closing an application's last session with a token logs the
     * application out. Done under the same lock as the close. */
    wp11_Slot_Logout(slot);
    WP11_Lock_UnlockRW(&slot->lock);
}

/**
 * Check for a session in use that is associated with the slot.
 *
 * @param  slot  [in]  Slot object.
 * @return  1 when a session is in use.
 *          0 when no sessions are in use.
 */
int WP11_Slot_HasSession(WP11_Slot* slot)
{
    int ret;
    WP11_Session* curr;

    WP11_Lock_LockRO(&slot->lock);
    /* Find a session in use. */
    curr = slot->session;
    while (curr != NULL) {
        if (curr->inUse)
            break;
        curr = curr->next;
    }
    ret = curr != NULL;
    WP11_Lock_UnlockRO(&slot->lock);

    return ret;
}

/**
 * Hash the PIN into a secret.
 * WP11_HASH_PIN_COST, WP11_HASH_PIN_BLOCKSIZE and WP11_HASH_PIN_PARALLEL have
 * default values but can be specified at compile time.
 *
 * @param  pin      [in]  PIN to hash.
 * @param  pinLen   [in]  PIN length in bytes.
 * @param  seed     [in]  Seed for hashing.
 * @param  seedLen  [in]  Seed length in bytes.
 * @param  hash     [in]  Buffer to hold hash result.
 * @param  hashlen  [in]  Size of buffer.
 * @return  0 on success.
 *          -ve on failure.
 */
static int HashPIN(char* pin, int pinLen, byte* seed, int seedLen, byte* hash,
                   int hashLen, WP11_Slot* slot)
{
#ifdef WOLFPKCS11_PBKDF2
    int ret;
    int devId;

    /* A provider whose regular key operations use a crypto device may keep
     * the high-iteration PIN KDF local. This avoids turning one token login
     * into hundreds of thousands of device transactions while preserving
     * the configured PBKDF2 work factor. */
#ifdef WOLFPKCS11_PIN_KDF_SOFTWARE
    (void)slot;
    devId = INVALID_DEVID;
#else
    devId = slot->devId;
#endif
#if defined(HAVE_FIPS) && defined(WOLFPKCS11_NSS)
    if (pinLen == 0) {
        /* For FIPS, use empty pin of HMAC_FIPS_MIN_KEY bytes when pinLen is 0.
         * Otherwise we hit HMAC_MIN_KEYLEN_E.
         * Certain NSS tools will try to login a blank token with an empty pin
         * and this needs to succeed, or the tool will fail.
         */
        byte emptyPin[HMAC_FIPS_MIN_KEY];
        XMEMSET(emptyPin, 0, sizeof(emptyPin));
        PRIVATE_KEY_UNLOCK();
        ret = wc_PBKDF2_ex(hash, emptyPin, sizeof(emptyPin), seed, seedLen,
            PBKDF2_ITERATIONS, hashLen, WC_SHA256, NULL, devId);
        PRIVATE_KEY_LOCK();
        return ret;
    }
#endif
    /* FIPS: PBKDF2 output needs private key read enabled. */
    PRIVATE_KEY_UNLOCK();
    ret = wc_PBKDF2_ex(hash, (byte*)pin, pinLen, seed, seedLen,
        PBKDF2_ITERATIONS, hashLen, WC_SHA256, NULL, devId);
    PRIVATE_KEY_LOCK();
    return ret;
#elif defined(HAVE_SCRYPT)
    /* Convert PIN into secret using scrypt algorithm. */
    (void)slot;
    return wc_scrypt(hash, (byte*)pin, pinLen, seed, seedLen,
                                    WP11_HASH_PIN_COST, WP11_HASH_PIN_BLOCKSIZE,
                                    WP11_HASH_PIN_PARALLEL, hashLen);
#elif !defined(NO_SHA256)
    /* Fallback: unsalted single-pass SHA-256 of the PIN. This provides no
     * salt (the per-token seed is discarded) and no key stretching, so an
     * attacker with the token-store file can brute-force a weak PIN offline
     * and recover the token storage key. Configure WOLFPKCS11_PBKDF2 or
     * HAVE_SCRYPT for a salted, stretched KDF. The selection is compile-time
     * and otherwise silent, so warn integrators unless they opt out (F-6232).
     * Note: changing this derivation would invalidate existing token stores,
     * so hardening it in place is left as a deliberate maintainer decision. */
#ifndef WOLFPKCS11_ALLOW_WEAK_PIN_KDF
    #if defined(_MSC_VER)
        #pragma message("wolfPKCS11: no PBKDF2/scrypt - PIN hashing and token key derivation use unsalted SHA-256; define WOLFPKCS11_PBKDF2 or HAVE_SCRYPT for a strong KDF, or WOLFPKCS11_ALLOW_WEAK_PIN_KDF to silence")
    #elif defined(__GNUC__) || defined(__clang__)
        #warning "wolfPKCS11: no PBKDF2/scrypt - PIN hashing and token key derivation use unsalted SHA-256; define WOLFPKCS11_PBKDF2 or HAVE_SCRYPT for a strong KDF, or WOLFPKCS11_ALLOW_WEAK_PIN_KDF to silence"
    #endif
#endif
    /* fallback to simple SHA2-256 hash of pin */
    (void)seed;
    (void)seedLen;
    (void)slot;
    XMEMSET(hash, 0, hashLen);
    return wc_Sha256Hash((const byte*)pin, pinLen, hash);
#else
    (void)pin;
    (void)pinLen;
    (void)seed;
    (void)seedLen;
    (void)hash;
    (void)hashLen;
    (void)slot;
    return NOT_COMPILED_IN;
#endif
}

static int wp11_Slot_SetSOPin(WP11_Slot* slot, char* pin, int pinLen,
                              const word32* since);

/**
 * Reset the token.
 *
 * @param  slot    [in]  Slot object.
 * @param  pin     [in]  SO PIN to set.
 * @param  pinLen  [in]  Length of PIN in bytes.
 * @param  label   [in]  Name of token.
 * @param  since   [in]  SO PIN change count when the caller checked the SO
 *                       PIN. May be NULL.
 * @return  0 on success.
 *          -ve on failure.
 */
int WP11_Slot_TokenReset(WP11_Slot* slot, char* pin, int pinLen, char* label,
                         const word32* since)
{
    int ret = 0;
    int nextObjId;
    word32 soPinCnt;
    WP11_Token* token;
#ifndef WOLFPKCS11_NO_STORE
    word64 storeGen;
    byte storeGenKnown;
#endif
#ifdef WP11_STORE_BATCH
    char emptyLabel[LABEL_SZ];
#endif

    WP11_Lock_LockRW(&slot->lock);
    /* Not when the SO PIN changed since the caller's check. */
    soPinCnt = slot->soPinCnt;
    if (since != NULL && soPinCnt != *since) {
        WP11_Lock_UnlockRW(&slot->lock);
        return BAD_STATE_E;
    }
    /* Zeroizes token. */
    token = &slot->token;
    nextObjId = token->nextObjId;
#ifndef WOLFPKCS11_NO_STORE
    storeGen = token->storeGen;
    storeGenKnown = token->storeGenKnown;
#endif
    wp11_Token_Final(token);
    ret = wp11_Token_Init(token, label);
    /* Handles held elsewhere must not name the new token's objects. */
    if (ret == 0 && nextObjId > 0 && nextObjId <= OBJ_ID_MAX + 1)
        token->nextObjId = nextObjId;
#ifndef WOLFPKCS11_NO_STORE
    /* Records are named by id, so ids the new token does not reuse would keep
     * the old keys on storage. */
    token->storePurge = 1;
    /* Storage holds the old token until the new one is stored. */
    token->storeObjCnt = -1;
    /* A store that changed since the SO PIN was checked refuses the reset. */
    token->storeGen = storeGen;
    token->storeGenKnown = storeGenKnown;
    token->storeGenAdopt = !storeGenKnown;
    token->storeReset = 1;
#endif
    /* C_InitToken is the canonical provisioning step. Mark the token as
     * initialized here rather than in wp11_Token_Init so a fresh slot stays
     * UNKNOWN until either init or load (Fenrir 3407). */
    if (ret == 0)
        token->state = WP11_TOKEN_STATE_INITIALIZED;
    WP11_Lock_UnlockRW(&slot->lock);

    /* Locking used in setting SO PIN. */
    if (ret == 0) {
        ret = wp11_Slot_SetSOPin(slot, pin, pinLen, &soPinCnt);
#ifdef WP11_STORE_BATCH
        /* Only a staged store pass is known to leave storage unchanged. */
        if (ret != 0) {
            /* Reload under the lock so no session sees a half loaded token. */
            XMEMSET(emptyLabel, 0, sizeof(emptyLabel));
            WP11_Lock_LockRW(&slot->lock);
            wp11_Token_Final(token);
            if (wp11_Token_Init(token, emptyLabel) == 0 &&
                    wp11_Slot_Load(slot, (int)slot->id) != 0) {
                /* Storage still holds the token; leave a blank one here. */
                wp11_Token_Final(token);
                (void)wp11_Token_Init(token, emptyLabel);
            }
            WP11_Lock_UnlockRW(&slot->lock);
        }
#endif
    }
#ifndef WOLFPKCS11_NO_STORE
    if (ret == 0) {
        WP11_Lock_LockRO(&token->lock);
        /* The pass stored the token but left records it could not remove. */
        if (token->storePurge && !token->storeDirty)
            ret = READ_ONLY_E;
        WP11_Lock_UnlockRO(&token->lock);
    }
#endif

    return ret;
}

#ifndef WOLFPKCS11_NO_TIME
static void wp11_Token_LoginChanged(WP11_Token* token, int locked);

/**
 * Reserve a PIN check against the lockout. Refused once the failures so far
 * plus the checks in flight reach the limit, so racing guesses cannot exceed
 * it. Caller holds the slot lock for writing.
 *
 * @param  failed    [in,out]  Count of consecutive failed checks.
 * @param  inFlight  [in,out]  Count of checks in progress.
 * @param  last      [in]      Time of the failure that locked the PIN.
 * @param  timeout   [in]      Lockout duration.
 * @param  max       [in]      Failures allowed before lockout.
 * @param  now       [in]      Current time.
 * @return  PIN_LOCKED_E when locked out.
 *          PIN_BUSY_E when the checks in progress use up the attempts left.
 *          0 when the check may proceed.
 */
static int wp11_PinCheckReserve(WP11_Token* token, int* failed, int* inFlight,
                                time_t last, time_t timeout, int max,
                                time_t now)
{
    int ret = 0;

    /* Counts change under the token lock, as a store pass reads them. */
    WP11_Lock_LockRW(&token->lock);
    if (*failed >= max) {
        if (last + timeout < now) {
            *failed = 0;
        #ifndef WOLFPKCS11_NO_STORE
            /* Failures after the lockout are merged from zero. */
            if (failed == &token->soFailedLogin)
                token->storeSoFailBase = 0;
            else
                token->storeUserFailBase = 0;
        #endif
            wp11_Token_LoginChanged(token, 1);
        }
        else
            ret = PIN_LOCKED_E;
    }
    if (ret == 0 && *failed + *inFlight >= max)
        ret = PIN_BUSY_E;
    if (ret == 0)
        (*inFlight)++;
    WP11_Lock_UnlockRW(&token->lock);

    return ret;
}

/**
 * Give back a reserved PIN check and record its result.
 * Caller holds the slot lock for writing.
 *
 * @param  failed      [in,out]  Count of consecutive failed checks.
 * @param  inFlight    [in,out]  Count of checks in progress.
 * @param  last        [out]     Time of the failure that locked the PIN.
 * @param  timeout     [in,out]  Lockout duration.
 * @param  max         [in]      Failures allowed before lockout.
 * @param  now         [in]      Current time.
 * @param  timeoutInc  [in]      Lockout duration added on each lockout.
 * @param  ret         [in]      Result of the PIN check.
 * @return  1 when the counts changed, 0 otherwise.
 */
static int wp11_PinCheckDone(int* failed, int* inFlight, time_t* last,
                             time_t* timeout, int max, time_t now,
                             time_t timeoutInc, int ret)
{
    int changed = 0;

    (*inFlight)--;
    if (ret == PIN_INVALID_E) {
        /* Concurrent failures must not push the count past the limit. */
        if (*failed < max) {
            (*failed)++;
            if (*failed == max) {
                *last = now;
                *timeout += timeoutInc;
            }
            changed = 1;
        }
    }
    else if (ret == 0 && (*failed != 0 || *last != 0 || *timeout != 0)) {
        *failed = 0;
        *last = 0;
        *timeout = 0;
        changed = 1;
    }

    return changed;
}

/**
 * Mark the failed login counts as changed since the token was stored.
 *
 * @param  token   [in]  Token object.
 * @param  locked  [in]  1 when the caller holds the token lock.
 */
static void wp11_Token_LoginChanged(WP11_Token* token, int locked)
{
#ifndef WOLFPKCS11_NO_STORE
    if (!locked)
        WP11_Lock_LockRW(&token->lock);
    token->storeLoginDirty = 1;
    if (!locked)
        WP11_Lock_UnlockRW(&token->lock);
#else
    (void)token;
    (void)locked;
#endif
}

/**
 * Store the failed login counts so they outlive the process.
 * Caller holds no slot or token lock.
 *
 * @param  slot    [in]  Slot object.
 * @param  failed  [in]  1 when a PIN check failed, so a token another process
 *                       stored is loaded again and the store retried.
 */
static void wp11_Slot_StoreLockout(WP11_Slot* slot, int failed)
{
#ifndef WOLFPKCS11_NO_STORE
    WP11_Token* token = &slot->token;
    int ret;
    int stale;
    int tries;
    byte oldDirty;

    for (tries = 0; tries < 2; tries++) {
        ret = 0;
        WP11_Lock_LockRW(&slot->lock);
        WP11_Lock_LockRW(&token->lock);
        if (token->storeLoginDirty &&
                !(token->storeDirty && token->storeStale)) {
            oldDirty = token->storeDirty;
            ret = wp11_Slot_StoreSome(slot, (int)slot->id,
                                      WP11_STORE_PASS_TOKEN, NULL);
            /* A 0 return with the counts still pending means storage is
             * paused. */
        #ifdef WP11_STORE_BATCH
            if (token->storeLoginDirty)
        #else
            if (ret == 0 && token->storeLoginDirty)
        #endif
                token->storeDirty = oldDirty;
        }
        stale = token->storeStale;
        WP11_Lock_UnlockRW(&token->lock);
        WP11_Lock_UnlockRW(&slot->lock);
        if (ret == 0 || !failed || !stale || WP11_Slot_Refresh(slot) != 0)
            break;
    }
#else
    (void)slot;
    (void)failed;
#endif
}
#endif

#ifdef DEBUG_WOLFPKCS11
static void (*wp11_setPinStoreHook)(void) = NULL;

/**
 * Test hook: called in C_SetPIN between re-keying and storing the token.
 *
 * @param  hook  [in]  Function to call, or NULL to remove the hook.
 */
WP11_API void WP11_Test_SetPinStoreHook(void (*hook)(void))
{
    wp11_setPinStoreHook = hook;
}

static void (*wp11_pinCheckHook)(void) = NULL;

/**
 * Test hook: called before a PIN is hashed, outside any lock.
 *
 * @param  hook  [in]  Function to call, or NULL to remove the hook.
 */
WP11_API void WP11_Slot_SetPinCheckHook(void (*hook)(void))
{
    wp11_pinCheckHook = hook;
}
#endif

/**
 * Check the PIN is correct for SO (Security officer).
 *
 * @param  slot    [in]  Slot object.
 * @param  pin     [in]  PIN to check.
 * @param  pinLen  [in]  Length of PIN.
 * @return  PIN_NOT_SET_E when the token is not initialized.
 *          PIN_INVALID_E when the PIN is not correct.
 *          BAD_STATE_E when the SO PIN changed during the check.
 *          Other -ve value when hashing PIN fails.
 *          0 when PIN is correct.
 */
int WP11_Slot_CheckSOPin(WP11_Slot* slot, char* pin, int pinLen)
{
    int ret = 0;
    WP11_Token* token;
    byte hash[PIN_HASH_SZ];
    byte seed[PIN_SEED_SZ];

    WP11_Lock_LockRO(&slot->lock);
    token = &slot->token;

    /* When the SO PIN has not been set, reject any PIN check; otherwise an
     * empty PIN would constant-compare equal to the unset zero-length
     * stored PIN and grant SO authentication. NSS's PK11_InitPin bootstraps
     * a fresh database by calling C_Login(CKU_SO, "", 0) before any SO PIN
     * exists and relies on that probe succeeding, so for NSS builds the
     * empty-PIN path is left intact and only non-empty PINs are rejected.
     *
     * The redundant state-vs-INITIALIZED check that used to sit above this
     * block was harmless when wp11_Token_Init unconditionally pre-marked
     * fresh slots INITIALIZED, but now (Fenrir 3407) a fresh slot stays
     * UNKNOWN until provisioning - and the NSS bootstrap needs the empty-PIN
     * probe to succeed against an UNKNOWN-state token. The SO_PIN_SET flag
     * is the authoritative signal here: it is set during the same
     * WP11_Slot_TokenReset call that flips state to INITIALIZED, so any
     * scenario the old state check would have caught is also caught here. */
#ifdef WOLFPKCS11_NSS
    if (!(token->tokenFlags & WP11_TOKEN_FLAG_SO_PIN_SET) && pinLen > 0)
        ret = PIN_NOT_SET_E;
#else
    if (!(token->tokenFlags & WP11_TOKEN_FLAG_SO_PIN_SET))
        ret = PIN_NOT_SET_E;
#endif

    if (ret == 0) {
        XMEMCPY(seed, token->soPinSeed, sizeof(seed));
        WP11_Lock_UnlockRO(&slot->lock);

    #ifdef DEBUG_WOLFPKCS11
        if (wp11_pinCheckHook != NULL)
            wp11_pinCheckHook();
    #endif
        /* Costly Operation done out of lock. */
        ret = HashPIN(pin, pinLen, seed, sizeof(seed), hash, sizeof(hash),
                      slot);

        WP11_Lock_LockRO(&slot->lock);
    }
    /* A PIN changed during the check is not a failed guess. */
    if (ret == 0 && XMEMCMP(seed, token->soPinSeed, sizeof(seed)) != 0)
        ret = BAD_STATE_E;
    if (ret == 0 && !WP11_ConstantCompare(hash, token->soPin, token->soPinLen))
        ret = PIN_INVALID_E;
    WP11_Lock_UnlockRO(&slot->lock);

    wc_ForceZero(hash, sizeof(hash));

    return ret;
}

/**
 * Check the SO PIN with the failed-login lockout applied, but without logging
 * in. C_InitToken must verify the SO PIN before wiping the token, and the
 * verification needs the same WP11_MAX_LOGIN_FAILS_SO brute-force lockout that
 * WP11_Slot_SOLogin enforces (Fenrir F-4632). Unlike WP11_Slot_SOLogin this
 * does NOT set loginState or reject open read-only sessions: C_InitToken is not
 * a login and re-initializes the token immediately afterwards, so those side
 * effects would be wrong here.
 *
 * When WOLFPKCS11_NO_TIME is defined there is no lockout state to maintain and
 * this collapses to a plain WP11_Slot_CheckSOPin, matching the historical
 * behaviour exactly.
 *
 * @param  slot    [in]  Slot object.
 * @param  pin     [in]  PIN to check.
 * @param  pinLen  [in]  Length of PIN.
 * @return  PIN_NOT_SET_E when the token is not initialized.
 *          PIN_INVALID_E when the PIN is not correct.
 *          PIN_LOCKED_E when the SO is locked out.
 *          PIN_BUSY_E when the checks in progress use up the attempts left.
 *          Other -ve value when hashing PIN fails.
 *          0 when PIN is correct.
 */
int WP11_Slot_CheckSOPinLockout(WP11_Slot* slot, char* pin, int pinLen)
{
    int ret;
#ifndef WOLFPKCS11_NO_TIME
    time_t now;
    WP11_Token* token = &slot->token;

    if (wc_GetTime(&now, sizeof(now)) != 0)
        return PIN_INVALID_E;

    /* Reserve the check so racing guesses cannot exceed the limit. */
    WP11_Lock_LockRW(&slot->lock);
    ret = wp11_PinCheckReserve(token, &token->soFailedLogin,
                               &token->soPinInFlight, token->soLastFailedLogin,
                               token->soFailLoginTimeout,
                               WP11_MAX_LOGIN_FAILS_SO, now);
    WP11_Lock_UnlockRW(&slot->lock);
    if (ret != 0) {
        wp11_Slot_StoreLockout(slot, 0);
        return ret;
    }
#endif

    ret = WP11_Slot_CheckSOPin(slot, pin, pinLen);

#ifndef WOLFPKCS11_NO_TIME
    WP11_Lock_LockRW(&slot->lock);
    WP11_Lock_LockRW(&token->lock);
    if (wp11_PinCheckDone(&token->soFailedLogin, &token->soPinInFlight,
                          &token->soLastFailedLogin,
                          &token->soFailLoginTimeout, WP11_MAX_LOGIN_FAILS_SO,
                          now, WP11_SO_LOGIN_FAIL_TIMEOUT, ret)) {
        wp11_Token_LoginChanged(token, 1);
    }
    WP11_Lock_UnlockRW(&token->lock);
    WP11_Lock_UnlockRW(&slot->lock);
    wp11_Slot_StoreLockout(slot, ret == PIN_INVALID_E);
#endif

    return ret;
}

/**
 * Check the PIN is correct for user.
 *
 * @param  slot    [in]  Slot object.
 * @param  pin     [in]  PIN to check.
 * @param  pinLen  [in]  Length of PIN.
 * @return  PIN_NOT_SET_E when the token is not initialized.
 *          PIN_INVALID_E when the PIN is not correct.
 *          Other -ve value when hashing PIN fails.
 *          0 when PIN is correct.
 */
int WP11_Slot_CheckUserPin(WP11_Slot* slot, char* pin, int pinLen)
{
    int ret = 0;
    WP11_Token* token;
    byte hash[PIN_HASH_SZ];
    byte seed[PIN_SEED_SZ];

    WP11_Lock_LockRO(&slot->lock);
    token = &slot->token;
    /* USER_PIN_SET is the authoritative signal; the redundant
     * state-vs-INITIALIZED check that used to sit above was harmless under
     * the old eager-INITIALIZED semantics but now (Fenrir 3407) would
     * spuriously reject probes on UNKNOWN-state fresh tokens. */
    if (!(token->tokenFlags & WP11_TOKEN_FLAG_USER_PIN_SET))
        ret = PIN_NOT_SET_E;

    if (ret == 0) {
        /* C_SetPIN may replace the seed while the hash runs unlocked. */
        XMEMCPY(seed, token->userPinSeed, sizeof(seed));
        WP11_Lock_UnlockRO(&slot->lock);

    #ifdef DEBUG_WOLFPKCS11
        if (wp11_pinCheckHook != NULL)
            wp11_pinCheckHook();
    #endif
        /* Costly Operation done out of lock. */
        ret = HashPIN(pin, pinLen, seed, sizeof(seed), hash, sizeof(hash),
                      slot);

        WP11_Lock_LockRO(&slot->lock);
    }
    if (ret == 0 &&
            !WP11_ConstantCompare(hash, token->userPin, token->userPinLen))
        ret = PIN_INVALID_E;
    WP11_Lock_UnlockRO(&slot->lock);

    wc_ForceZero(hash, sizeof(hash));

    return ret;
}

#ifndef WOLFPKCS11_NO_STORE
/**
 * Give the logged in SO the public-object key: keep the SO PIN key, load the
 * key, add the SO's copy to a token that lacks one and decode the keys under
 * it. Caller holds the slot lock for writing.
 *
 * @param  slot     [in]  Slot object.
 * @param  seed     [in]  Seed the SO PIN key was derived with.
 * @param  kek      [in]  SO PIN key.
 * @param  newSeed  [in]  Whether seed is new to the token.
 */
static void wp11_Slot_SOLoginKeys(WP11_Slot* slot, const byte* seed,
                                  const byte* kek, int newSeed)
{
    WP11_Token* token = &slot->token;
    WP11_Object* object;
    int store = 0;

    WP11_Lock_LockRW(&token->lock);
    if (newSeed && (token->tokenFlags & WP11_TOKEN_FLAG_PUB_EXT) == 0) {
        XMEMCPY(token->soKeySeed, seed, sizeof(token->soKeySeed));
        token->tokenFlags |= WP11_TOKEN_FLAG_PUB_EXT;
        store = 1;
    }
    if (XMEMCMP(token->soKeySeed, seed, sizeof(token->soKeySeed)) == 0) {
        XMEMCPY(token->soKek, kek, sizeof(token->soKek));
        wp11_Token_PubKeyLoad(token);
        if (wp11_Token_PubKeySet(token) &&
                (token->tokenFlags & WP11_TOKEN_FLAG_PUB_SO) == 0 &&
                wp11_Token_PubKeyWrap(token, kek, 'S', token->pubBySo) == 0) {
            token->tokenFlags |= WP11_TOKEN_FLAG_PUB_SO;
            store = 1;
        }
    }
    if (store && wp11_Slot_StoreSome(slot, (int)slot->id,
            WP11_STORE_PASS_TOKEN, NULL) != 0) {
        WOLFPKCS11_MSG("SO login: failed to store the SO key copy");
    }
    for (object = token->object; object != NULL; object = object->next) {
        if (object->pubKeyRec && (object->encoded || object->undecoded) &&
                wp11_Object_Decode(object) != 0) {
            object->undecoded = 1;
        }
    }
    WP11_Lock_UnlockRW(&token->lock);
}
#endif

/**
 * Log the SO (Security Officer) into the token.
 *
 * @param  slot    [in]  Slot object.
 * @param  pin     [in]  PIN to use to login.
 * @param  pinLen  [in]  Length of PIN.
 * @return  READ_ONLY_E when there is a read-only session open.
 *          PIN_NOT_SET_E when the token is not initialized.
 *          PIN_INVALID_E when the PIN is not correct.
 *          PIN_LOCKED_E when the SO is locked out.
 *          PIN_BUSY_E when the checks in progress use up the attempts left.
 *          Other -ve value when hashing PIN fails.
 *          0 on success.
 */
int WP11_Slot_SOLogin(WP11_Slot* slot, char* pin, int pinLen)
{
    int ret = 0;
#ifndef WOLFPKCS11_NO_TIME
    time_t now;
#endif
    int state;
    word32 soPinCnt;
    WP11_Token* token = &slot->token;
#ifndef WOLFPKCS11_NO_STORE
    byte keySeed[PIN_SEED_SZ];
    byte kek[AES_256_KEY_SIZE];
    int newSeed;
#endif

#ifndef WOLFPKCS11_NO_TIME
    if (wc_GetTime(&now, sizeof(now)) != 0)
        ret = PIN_INVALID_E;
#endif

    /* Write lock: the lockout check below may reset the failure count. */
    WP11_Lock_LockRW(&slot->lock);
    soPinCnt = slot->soPinCnt;
#ifndef WOLFPKCS11_NO_STORE
    /* A token from an older release gets its SO key seed now. */
    newSeed = (token->tokenFlags & WP11_TOKEN_FLAG_PUB_EXT) == 0;
    if (!newSeed)
        XMEMCPY(keySeed, token->soKeySeed, sizeof(keySeed));
    else if (ret == 0) {
        WP11_Lock_LockRW(&token->rngLock);
        ret = wc_RNG_GenerateBlock(&token->rng, keySeed, sizeof(keySeed));
        WP11_Lock_UnlockRW(&token->rngLock);
    }
#endif
    if (ret == 0) {
        /* SO already logged in is the same user type; a logged-in USER is a
         * different one. */
        state = token->loginState;
        if (state == WP11_APP_STATE_RW_SO) {
            ret = LOGGED_IN_E;
        }
        else if (state == WP11_APP_STATE_RO_USER ||
                 state == WP11_APP_STATE_RW_USER) {
            ret = LOGGED_IN_ANOTHER_E;
        }
    }
#ifndef WOLFPKCS11_NSS
    /* NSS creates a read-only session at the start and doesn't close this,
     * so when the RW session is opened for this, it fails.
     */
    if (ret == 0) {
        WP11_Session* curr;
        for (curr = slot->session; curr != NULL;
             curr = curr->next) {
            if (curr->inUse == WP11_SESSION_RO)
                break;
        }
        if (curr != NULL)
            ret = READ_ONLY_E;
    }
#endif
#ifndef WOLFPKCS11_NO_TIME
    /* Reserve the check so racing guesses cannot exceed the limit. */
    if (ret == 0) {
        ret = wp11_PinCheckReserve(token, &token->soFailedLogin,
                                   &token->soPinInFlight,
                                   token->soLastFailedLogin,
                                   token->soFailLoginTimeout,
                                   WP11_MAX_LOGIN_FAILS_SO, now);
    }
#else
    token->soFailedLogin = 0;
#endif
    WP11_Lock_UnlockRW(&slot->lock);

    if (ret == 0) {
        ret = WP11_Slot_CheckSOPin(slot, pin, pinLen);
    #ifndef WOLFPKCS11_NO_TIME
        WP11_Lock_LockRW(&slot->lock);
        /* With the token lock, so no store pass takes the count as stored. */
        WP11_Lock_LockRW(&token->lock);
        if (wp11_PinCheckDone(&token->soFailedLogin, &token->soPinInFlight,
                              &token->soLastFailedLogin,
                              &token->soFailLoginTimeout,
                              WP11_MAX_LOGIN_FAILS_SO, now,
                              WP11_SO_LOGIN_FAIL_TIMEOUT, ret)) {
            wp11_Token_LoginChanged(token, 1);
        }
        WP11_Lock_UnlockRW(&token->lock);
        WP11_Lock_UnlockRW(&slot->lock);
    #endif
    }

#ifndef WOLFPKCS11_NO_STORE
    if (ret == 0) {
        ret = HashPIN(pin, pinLen, keySeed, sizeof(keySeed), kek, sizeof(kek),
                      slot);
    }
#endif
    if (ret == 0) {
        WP11_Lock_LockRW(&slot->lock);
        /* Not when the SO PIN changed since the check. */
        if (slot->soPinCnt != soPinCnt)
            ret = BAD_STATE_E;
        else
            token->loginState = WP11_APP_STATE_RW_SO;
    #ifndef WOLFPKCS11_NO_STORE
        if (ret == 0)
            wp11_Slot_SOLoginKeys(slot, keySeed, kek, newSeed);
    #endif
        WP11_Lock_UnlockRW(&slot->lock);
    }
#ifndef WOLFPKCS11_NO_TIME
    wp11_Slot_StoreLockout(slot, ret == PIN_INVALID_E);
#endif
#ifndef WOLFPKCS11_NO_STORE
    wc_ForceZero(kek, sizeof(kek));
#endif

    return ret;
}

/* Copies of PIN state and derived secrets used when logging in the user. */
typedef struct WP11_UserLoginData {
    byte userPinSeed[PIN_SEED_SZ];     /* Snapshot of user PIN seed           */
    byte userPin[PIN_HASH_SZ];         /* Snapshot of hashed user PIN         */
    byte hash[PIN_HASH_SZ];            /* Hash of PIN being checked           */
#ifndef WOLFPKCS11_NO_STORE
    byte seed[PIN_SEED_SZ];            /* Snapshot of token key seed          */
    byte key[AES_256_KEY_SIZE];        /* Token key derived from PIN          */
    byte prevKey[AES_256_KEY_SIZE];    /* Token key before the login          */
    byte prevPubKey[AES_256_KEY_SIZE]; /* Public-object key before the login  */
    int prevFlags;                     /* Token flags before the login        */
#endif
} WP11_UserLoginData;

#ifndef WOLFPKCS11_NO_STORE
/**
 * Check whether a key record is under the token key only because an older
 * release stored keys with CKA_PRIVATE false that way.
 *
 * @param  object  [in]  Token object.
 * @return  1 when the key moves to the public-object key, 0 otherwise.
 */
static int wp11_Object_PubKeyLegacy(WP11_Object* object)
{
    if (object->keyData == NULL || object->pubKeyRec || object->encoded ||
            object->undecoded || !wp11_Object_IsEncrypted(object) ||
            (object->opFlag & WP11_FLAG_PRIVATE) != 0) {
        return 0;
    }
#ifdef DEBUG_WOLFPKCS11
    if (wp11_storeLegacy)
        return 0;
#endif
#ifdef WOLFPKCS11_TPM
    if (object->opFlag & WP11_FLAG_TPM)
        return 0;
#endif
#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
    if (wp11_Stateful_IsKey(object))
        return 0;
#endif
    return 1;
}

/**
 * Move decoded keys with CKA_PRIVATE false from the token key to the
 * public-object key. The token record holding the key copies is stored first,
 * so no key record is ever under a key that storage lacks.
 * Caller holds the slot and token locks for writing.
 *
 * @param  slot  [in]  Slot object.
 */
static void wp11_Slot_MigratePubKeys(WP11_Slot* slot)
{
    WP11_Token* token = &slot->token;
    WP11_Object* object;
    int cnt = 0;

    if (!wp11_Token_PubKeySet(token))
        return;
    for (object = token->object; object != NULL; object = object->next) {
        if (wp11_Object_PubKeyLegacy(object))
            cnt++;
    }
    if (cnt == 0)
        return;
    if (wp11_Token_StoreSome(token, (int)slot->id, WP11_STORE_PASS_TOKEN,
            NULL) != 0) {
        WOLFPKCS11_MSG("Login: failed to store the public-object key");
        return;
    }
    for (object = token->object; object != NULL; object = object->next) {
        if (wp11_Object_PubKeyLegacy(object))
            object->unbound = 1;
    }
    if (wp11_Token_Store(token, (int)slot->id) != 0) {
        WOLFPKCS11_MSG("Login: failed to move keys to the public-object key");
    }
}
#endif

/**
 * Check whether a session's initialized key operation uses the object as its
 * key. A digest-only operation and a finished operation leave a stale
 * pointer behind that must not keep the object alive.
 * Caller holds the slot lock.
 *
 * @param  slot    [in]  Slot object.
 * @param  object  [in]  Object to look for.
 * @return  1 when an operation key, 0 otherwise.
 */
static int wp11_Slot_ObjectIsActive(WP11_Slot* slot, WP11_Object* object)
{
    WP11_Session* sess;

    for (sess = slot->session; sess != NULL; sess = sess->next) {
        if (sess->curr == object &&
                (sess->init & ~WP11_INIT_DIGEST_MASK) != 0) {
            return 1;
        }
    }
    return 0;
}

/**
 * Start a new object call epoch once no call from the previous one runs, so
 * calls only ever run in the current and previous epochs.
 * Caller holds the call lock.
 *
 * @param  slot  [in]  Slot object.
 */
static void wp11_Slot_AdvanceEpoch(WP11_Slot* slot)
{
    if (slot->calls[(slot->epoch + 1) & 1].cnt == 0)
        slot->epoch++;
}

/**
 * Check whether an unlinked object can be freed: every object call that began
 * by the epoch it was unlinked in has ended and no operation uses it.
 * Caller holds the slot and call locks.
 *
 * @param  slot    [in]  Slot object.
 * @param  object  [in]  Unlinked object.
 * @return  1 when nothing can still use the object, 0 otherwise.
 */
static int wp11_Slot_ObjectFreeable(WP11_Slot* slot, WP11_Object* object)
{
    int done = 1;

    if (object->freeEpoch == slot->epoch) {
        done = (slot->calls[0].cnt == 0) && (slot->calls[1].cnt == 0);
    }
    else if (object->freeEpoch == slot->epoch - 1) {
        done = (slot->calls[object->freeEpoch & 1].cnt == 0);
    }
    if (done)
        done = !wp11_Slot_ObjectIsActive(slot, object);

    return done;
}

/**
 * Move the unlinked objects of a list that nothing can still use onto the
 * free list. Caller holds the slot, token and call locks.
 *
 * @param  slot  [in]      Slot object.
 * @param  list  [in,out]  Head of the list of unlinked objects.
 * @param  free  [in,out]  Head of the list of objects to free.
 * @return  1 when objects are left on the list, 0 otherwise.
 */
static int wp11_Slot_CollectFreeable(WP11_Slot* slot, WP11_Object** list,
                                     WP11_Object** free)
{
    WP11_Object* obj;
    int left = 0;

    while (*list != NULL) {
        obj = *list;
        if (!wp11_Slot_ObjectFreeable(slot, obj)) {
            list = &obj->next;
            left = 1;
        }
        else {
            *list = obj->next;
            obj->next = *free;
            *free = obj;
        }
    }

    return left;
}

/**
 * Free (and so zeroize) the objects that destroy unlinked or logout retired
 * once no object call or key operation can still use them.
 * Caller holds the slot and token locks for writing.
 *
 * @param  slot  [in]  Slot object.
 */
static void wp11_Slot_FreeUnlinkedObjects(WP11_Slot* slot)
{
    WP11_Object* free = NULL;
    WP11_Object* obj;
    int left;
#ifndef WOLFPKCS11_NSS
    WP11_Session* sess;
#endif

    WP11_Lock_LockRW(&slot->callLock);
    wp11_Slot_AdvanceEpoch(slot);
    left = wp11_Slot_CollectFreeable(slot, &slot->discarded, &free);
#ifndef WOLFPKCS11_NSS
    for (sess = slot->session; sess != NULL; sess = sess->next) {
        if (wp11_Slot_CollectFreeable(slot, &sess->retired, &free))
            left = 1;
    }
#endif
    slot->reclaim = (byte)left;
    WP11_Lock_UnlockRW(&slot->callLock);

    while (free != NULL) {
        obj = free;
        free = obj->next;
        WP11_Object_Free(obj);
    }
}

/**
 * Put an unlinked object on a list of objects awaiting free, stamped with the
 * current epoch. Caller holds the slot and token locks for writing.
 *
 * @param  slot    [in]      Slot object.
 * @param  object  [in]      Unlinked object.
 * @param  list    [in,out]  Head of the list to put it on.
 */
static void wp11_Slot_UnlinkObject(WP11_Slot* slot, WP11_Object* object,
                                   WP11_Object** list)
{
    WP11_Lock_LockRW(&slot->callLock);
    object->unlinked = 1;
    object->freeEpoch = slot->epoch;
    object->next = *list;
    *list = object;
    slot->reclaim = 1;
    WP11_Lock_UnlockRW(&slot->callLock);
}

/**
 * Check whether a logout scrubs or retires an object.
 *
 * @param  object  [in]  Object object.
 * @return  1 when a logout ends the operations on the object, 0 otherwise.
 */
static int wp11_Object_LogoutEnds(WP11_Object* object)
{
    if (wp11_Object_ListFlags(object) & WP11_FLAG_PRIVATE)
        return 1;
#ifndef WOLFPKCS11_NO_STORE
    return object->onToken && wp11_Object_IsEncrypted(object);
#else
    return 0;
#endif
}

/* Keys that stay loaded when a logout or reload ends operations. */
#define WP11_KEEP_NONE    0
#define WP11_KEEP_PUB     1
#define WP11_KEEP_ALL     2

/**
 * Check whether a logout or reload ends the operations on an object.
 * Operations on private objects always end.
 *
 * @param  object  [in]  Object.
 * @param  keep    [in]  Keys that stay loaded: WP11_KEEP_*.
 * @return  1 when the operations end, 0 otherwise.
 */
static int wp11_Object_DropEnds(WP11_Object* object, int keep)
{
    if (wp11_Object_ListFlags(object) & WP11_FLAG_PRIVATE)
        return 1;
#ifndef WOLFPKCS11_NO_STORE
    if (keep == WP11_KEEP_ALL || (keep == WP11_KEEP_PUB && object->pubKeyRec))
        return 0;
#else
    (void)keep;
#endif
    return wp11_Object_LogoutEnds(object);
}

#if !defined(WOLFPKCS11_NSS) && !defined(WOLFPKCS11_NO_STORE)
/**
 * Scrub the decoded key of a private token object. Caller holds the token
 * lock for writing.
 *
 * @param  object  [in]  Object.
 */
static void wp11_Object_ScrubPrivate(WP11_Object* object)
{
    if (object->onToken &&
            (wp11_Object_ListFlags(object) & WP11_FLAG_PRIVATE) &&
            wp11_Object_IsEncrypted(object) && !object->encoded)
        wp11_Object_Scrub(object);
}
#endif

/**
 * Hand over an object that C_DestroyObject has unlinked and clear the
 * operations that use it. It is freed once no object call that began before
 * the unlink and no operation can use it. Outside NSS builds a private token
 * key is scrubbed when a logout ran since the unlink.
 *
 * @param  slot    [in]  Slot object.
 * @param  object  [in]  Unlinked object.
 */
void WP11_Slot_DiscardObject(WP11_Slot* slot, WP11_Object* object)
{
    int all;

#ifdef DEBUG_WOLFPKCS11
    if (wp11_DiscardHook != NULL)
        wp11_DiscardHook();
#endif
    WP11_Lock_LockRW(&slot->lock);
    WP11_Lock_LockRW(&slot->token.lock);
    wp11_Slot_UnlinkObject(slot, object, &slot->discarded);
    /* A logout since the removal did not see the object. */
    all = (object->logoutCnt != slot->logoutCnt) &&
          wp11_Object_LogoutEnds(object);
    wp11_Slot_ClearObjectOps(slot, object, all);
#if !defined(WOLFPKCS11_NSS) && !defined(WOLFPKCS11_NO_STORE)
    if (all)
        wp11_Object_ScrubPrivate(object);
#endif
#ifdef WP11_STORE_BATCH
    if (object->onToken)
        wp11_Slot_EndReplacedHandle(slot, object->handle, all);
#endif
    wp11_Slot_FreeUnlinkedObjects(slot);
    WP11_Lock_UnlockRW(&slot->token.lock);
    WP11_Lock_UnlockRW(&slot->lock);
}

/**
 * Note the start of a call that may use object pointers looked up by handle.
 * Objects unlinked while it runs are not freed until it has finished.
 *
 * @param  hSession  [in]  Session handle the call is made on.
 * @return  Calls to pass to WP11_Slot_ObjectCallLeave, or NULL.
 */
WP11_ObjectCalls* WP11_Slot_ObjectCallEnter(CK_SESSION_HANDLE hSession)
{
    WP11_Slot* slot = NULL;
    WP11_ObjectCalls* calls = NULL;

    if (WP11_Library_IsInitialized() &&
            WP11_Slot_Get(SESS_HANDLE_SLOT_ID(hSession), &slot) == 0) {
        WP11_Lock_LockRW(&slot->callLock);
        calls = &slot->calls[slot->epoch & 1];
        calls->cnt++;
        WP11_Lock_UnlockRW(&slot->callLock);
    }

    return calls;
}

/**
 * Note the end of a call started with WP11_Slot_ObjectCallEnter and free what
 * logout retired or destroy unlinked that no running call can still use.
 *
 * @param  calls  [in]  Calls returned by WP11_Slot_ObjectCallEnter.
 */
void WP11_Slot_ObjectCallLeave(WP11_ObjectCalls* calls)
{
    WP11_Slot* slot;
    int scan;

    if (calls != NULL) {
        slot = calls->slot;
        WP11_Lock_LockRW(&slot->callLock);
        calls->cnt--;
        /* Move new calls on so this epoch can drain even if calls overlap. */
        if (slot->reclaim)
            wp11_Slot_AdvanceEpoch(slot);
        /* Only an epoch that drains can make an unlinked object freeable. */
        scan = (calls->cnt == 0) && slot->reclaim;
        WP11_Lock_UnlockRW(&slot->callLock);
        if (scan) {
            WP11_Lock_LockRW(&slot->lock);
            WP11_Lock_LockRW(&slot->token.lock);
            wp11_Slot_FreeUnlinkedObjects(slot);
            WP11_Lock_UnlockRW(&slot->token.lock);
            WP11_Lock_UnlockRW(&slot->lock);
        }
    }
}

/**
 * Return whether the session's operation waits for a context-specific login.
 *
 * @param  session  [in]  Session object.
 * @return  1 when the key requires a login that has not been made.
 *          0 otherwise.
 */
int WP11_Session_NeedsAuth(WP11_Session* session)
{
    return session->authState != WP11_AUTH_NONE &&
           session->authState != WP11_AUTH_DONE;
}

/* Return whether the session is still open. Call with the slot locked. */
static int wp11_Slot_HasSession(WP11_Slot* slot, const WP11_Session* session)
{
    const WP11_Session* curr = slot->session;

    while (curr != NULL && curr != session)
        curr = curr->next;
    return curr != NULL && curr->inUse;
}

/**
 * Authenticate the user for the session's active operation, whose key has
 * CKA_ALWAYS_AUTHENTICATE set. Failures count toward the user PIN lockout,
 * which logs the user out.
 *
 * @param  slot     [in]  Slot of session.
 * @param  session  [in]  Session object. May be closed during the check.
 * @param  pin      [in]  User PIN.
 * @param  pinLen   [in]  Length of PIN.
 * @return  NO_AUTH_OP_E when no active operation requires authentication.
 *          PIN_NOT_SET_E when the user PIN is not set.
 *          PIN_INVALID_E when the PIN is not correct or changed during the
 *          check.
 *          PIN_LOCKED_E when the user is locked out.
 *          PIN_BUSY_E when the checks in progress use up the attempts left.
 *          Other -ve value when hashing PIN fails.
 *          0 on success.
 */
int WP11_Session_ContextLogin(WP11_Slot* slot, WP11_Session* session, char* pin,
                              int pinLen)
{
    int ret = 0;
#ifndef WOLFPKCS11_NO_TIME
    time_t now;
#endif
    int pinChanged = 0;
    int userPinLen = 0;
    WP11_Token* token = &slot->token;
    byte seed[PIN_SEED_SZ];
    byte userPin[PIN_HASH_SZ];
    byte hash[PIN_HASH_SZ];

#ifndef WOLFPKCS11_NO_TIME
    if (wc_GetTime(&now, sizeof(now)) != 0)
        return PIN_INVALID_E;
#endif

    WP11_Lock_LockRW(&slot->lock);
    /* A logout takes the key from the operation. */
    if (!wp11_Slot_HasSession(slot, session) ||
            session->authState == WP11_AUTH_NONE || session->curr == NULL) {
        ret = NO_AUTH_OP_E;
    }
    if (ret == 0 && !(token->tokenFlags & WP11_TOKEN_FLAG_USER_PIN_SET))
        ret = PIN_NOT_SET_E;
#ifndef WOLFPKCS11_NO_TIME
    if (ret == 0) {
        ret = wp11_PinCheckReserve(token, &token->userFailedLogin,
                                   &token->userPinInFlight,
                                   token->userLastFailedLogin,
                                   token->userFailLoginTimeout,
                                   WP11_MAX_LOGIN_FAILS_USER, now);
    }
    if (ret == PIN_LOCKED_E && wp11_LoginStateIsUser(token->loginState))
        wp11_Slot_Logout(slot);
#endif
    if (ret == 0) {
        XMEMCPY(seed, token->userPinSeed, sizeof(seed));
        XMEMCPY(userPin, token->userPin, sizeof(userPin));
        userPinLen = token->userPinLen;
        session->authState = WP11_AUTH_CHECKING;
    }
    WP11_Lock_UnlockRW(&slot->lock);

    if (ret != 0) {
    #ifndef WOLFPKCS11_NO_TIME
        if (ret != NO_AUTH_OP_E)
            wp11_Slot_StoreLockout(slot, 0);
    #endif
        return ret;
    }

#ifdef DEBUG_WOLFPKCS11
    if (wp11_pinCheckHook != NULL)
        wp11_pinCheckHook();
#endif
    /* Costly operation done out of lock. */
    ret = HashPIN(pin, pinLen, seed, sizeof(seed), hash, sizeof(hash), slot);
    if (ret == 0 && !WP11_ConstantCompare(hash, userPin, userPinLen))
        ret = PIN_INVALID_E;

    WP11_Lock_LockRW(&slot->lock);
    WP11_Lock_LockRW(&token->lock);
    if (ret == 0) {
        pinChanged = !(token->tokenFlags & WP11_TOKEN_FLAG_USER_PIN_SET) ||
                     XMEMCMP(seed, token->userPinSeed, sizeof(seed)) != 0;
        if (pinChanged)
            ret = PIN_INVALID_E;
    }
#ifndef WOLFPKCS11_NO_TIME
    /* A PIN changed during the check is not a failed guess. */
    if (wp11_PinCheckDone(&token->userFailedLogin, &token->userPinInFlight,
                          &token->userLastFailedLogin,
                          &token->userFailLoginTimeout,
                          WP11_MAX_LOGIN_FAILS_USER, now,
                          WP11_USER_LOGIN_FAIL_TIMEOUT,
                          pinChanged ? BAD_STATE_E : ret)) {
        wp11_Token_LoginChanged(token, 1);
    }
    if (ret == PIN_INVALID_E && !pinChanged &&
            token->userFailedLogin >= WP11_MAX_LOGIN_FAILS_USER) {
        ret = PIN_LOCKED_E;
    }
#endif
    /* An operation started or ended during the check is not authenticated. */
    if (wp11_Slot_HasSession(slot, session) &&
            session->authState == WP11_AUTH_CHECKING && session->curr != NULL) {
        session->authState = (ret == 0) ? WP11_AUTH_DONE : WP11_AUTH_NEEDED;
    }
    else if (ret == 0) {
        ret = NO_AUTH_OP_E;
    }
    if (ret == PIN_LOCKED_E && wp11_LoginStateIsUser(token->loginState))
        wp11_Slot_LogoutLocked(slot);
    WP11_Lock_UnlockRW(&token->lock);
    WP11_Lock_UnlockRW(&slot->lock);
#ifndef WOLFPKCS11_NO_TIME
    wp11_Slot_StoreLockout(slot, !pinChanged &&
                           (ret == PIN_INVALID_E || ret == PIN_LOCKED_E));
#endif

    wc_ForceZero(hash, sizeof(hash));
    wc_ForceZero(userPin, sizeof(userPin));

    return ret;
}

/**
 * Log the user into the token.
 *
 * @param  slot    [in]  Slot object.
 * @param  pin     [in]  PIN to use to login.
 * @param  pinLen  [in]  Length of PIN.
 * @return  LOGGED_IN_E when the user is already logged in.
 *          LOGGED_IN_ANOTHER_E when the SO is logged in.
 *          PIN_NOT_SET_E when the token is not initialized.
 *          PIN_INVALID_E when the PIN is not correct or changed during login.
 *          PIN_LOCKED_E when the user is locked out.
 *          PIN_BUSY_E when the checks in progress use up the attempts left.
 *          MEMORY_E when dynamic memory allocation fails.
 *          Other -ve value when hashing PIN fails.
 *          0 on success.
 */
int WP11_Slot_UserLogin(WP11_Slot* slot, char* pin, int pinLen)
{
    int ret = 0;
#ifndef WOLFPKCS11_NO_TIME
    time_t now;
#endif
    int state;
    int pinChanged = 0;
    WP11_Token* token = &slot->token;
    int userPinLen = 0;
#ifndef WOLFPKCS11_NO_STORE
    WP11_Object* object;
    WP11_Object* failed = NULL;
#endif
#ifdef WOLFSSL_SMALL_STACK
    WP11_UserLoginData* d;
#else
    WP11_UserLoginData d[1];
#endif

#ifdef WOLFSSL_SMALL_STACK
    d = (WP11_UserLoginData*)XMALLOC(sizeof(*d), NULL,
                                     DYNAMIC_TYPE_TMP_BUFFER);
    if (d == NULL)
        return MEMORY_E;
#endif

#ifndef WOLFPKCS11_NO_TIME
    if (wc_GetTime(&now, sizeof(now)) != 0)
        ret = PIN_INVALID_E;
#endif

    WP11_Lock_LockRW(&slot->lock);
    if (ret == 0) {
        /* USER already logged in is the same user type; a logged-in SO is a
         * different one. */
        state = token->loginState;
        if (state == WP11_APP_STATE_RO_USER ||
            state == WP11_APP_STATE_RW_USER) {
            ret = LOGGED_IN_E;
        }
        else if (state == WP11_APP_STATE_RW_SO) {
            ret = LOGGED_IN_ANOTHER_E;
        }
    }
    if (ret == 0 && !(token->tokenFlags & WP11_TOKEN_FLAG_USER_PIN_SET))
        ret = PIN_NOT_SET_E;
#ifndef WOLFPKCS11_NO_TIME
    /* Reserve the check so racing guesses cannot exceed the limit. */
    if (ret == 0) {
        ret = wp11_PinCheckReserve(token, &token->userFailedLogin,
                                   &token->userPinInFlight,
                                   token->userLastFailedLogin,
                                   token->userFailLoginTimeout,
                                   WP11_MAX_LOGIN_FAILS_USER, now);
    }
#else
    token->userFailedLogin = 0;
#endif
    /* Snapshot the current PIN state. */
    if (ret == 0) {
        XMEMCPY(d->userPinSeed, token->userPinSeed, sizeof(d->userPinSeed));
        XMEMCPY(d->userPin, token->userPin, sizeof(d->userPin));
        userPinLen = token->userPinLen;
    #ifndef WOLFPKCS11_NO_STORE
        XMEMCPY(d->seed, token->seed, sizeof(d->seed));
    #endif
    }
    WP11_Lock_UnlockRW(&slot->lock);

    if (ret != 0) {
    #ifndef WOLFPKCS11_NO_TIME
        wp11_Slot_StoreLockout(slot, 0);
    #endif
    #ifdef WOLFSSL_SMALL_STACK
        XFREE(d, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    #endif
        return ret;
    }

#ifdef DEBUG_WOLFPKCS11
    if (wp11_pinCheckHook != NULL)
        wp11_pinCheckHook();
#endif
    /* Costly Operations done out of lock. */
    ret = HashPIN(pin, pinLen, d->userPinSeed, sizeof(d->userPinSeed), d->hash,
                  sizeof(d->hash), slot);
    if (ret == 0 && !WP11_ConstantCompare(d->hash, d->userPin, userPinLen))
        ret = PIN_INVALID_E;
#ifndef WOLFPKCS11_NO_STORE
    if (ret == 0) {
        ret = HashPIN(pin, pinLen, d->seed, sizeof(d->seed), d->key,
                      sizeof(d->key), slot);
    }
#endif

    /* Lock order: slot then token. */
    WP11_Lock_LockRW(&slot->lock);
    WP11_Lock_LockRW(&token->lock);
    if (ret == 0) {
        if (!(token->tokenFlags & WP11_TOKEN_FLAG_USER_PIN_SET) ||
                XMEMCMP(d->userPinSeed, token->userPinSeed,
                        sizeof(d->userPinSeed)) != 0) {
            pinChanged = 1;
        }
    #ifndef WOLFPKCS11_NO_STORE
        if (XMEMCMP(d->seed, token->seed, sizeof(d->seed)) != 0)
            pinChanged = 1;
    #endif
        if (pinChanged)
            ret = PIN_INVALID_E;
    }
#ifndef WOLFPKCS11_NO_TIME
    /* A PIN changed during the check is not a failed guess. */
    if (wp11_PinCheckDone(&token->userFailedLogin, &token->userPinInFlight,
                          &token->userLastFailedLogin,
                          &token->userFailLoginTimeout,
                          WP11_MAX_LOGIN_FAILS_USER, now,
                          WP11_USER_LOGIN_FAIL_TIMEOUT,
                          pinChanged ? BAD_STATE_E : ret)) {
        wp11_Token_LoginChanged(token, 1);
    }
#endif
    if (ret == 0) {
    #ifndef WOLFPKCS11_NO_STORE
        XMEMCPY(d->prevKey, token->key, sizeof(d->prevKey));
        XMEMCPY(d->prevPubKey, token->pubKey, sizeof(d->prevPubKey));
        d->prevFlags = token->tokenFlags;
        XMEMCPY(token->key, d->key, sizeof(token->key));
        wp11_Token_PubKeyLoad(token);
        (void)wp11_Token_PubKeyNew(token);
        object = token->object;
        while (ret == 0 && object != NULL) {
            if ((wp11_Object_IsEncrypted(object) && object->encoded) ||
                    object->undecoded) {
                ret = wp11_Object_Decode(object);
            }
            if (ret != 0)
                failed = object;
            object = object->next;
        }
        if (ret != 0) {
            /* Login failed: drop what was decoded and the key derived from
             * the PIN. The stored ciphertext is left untouched. */
            for (object = token->object;
                    pinLen > 0 && object != NULL && object != failed;
                    object = object->next) {
                if (wp11_Object_IsEncrypted(object) && !object->encoded)
                    wp11_Object_Scrub(object);
            }
            XMEMCPY(token->key, d->prevKey, sizeof(token->key));
            XMEMCPY(token->pubKey, d->prevPubKey, sizeof(token->pubKey));
            token->tokenFlags = d->prevFlags;
        }
    #endif
        if (ret == 0) {
            token->loginState = WP11_APP_STATE_RW_USER;
        #ifndef WOLFPKCS11_NO_STORE
            wp11_Slot_MigratePubKeys(slot);
        #endif
        #ifndef WOLFPKCS11_NSS
            wp11_Slot_FreeUnlinkedObjects(slot);
        #endif
        }
    }
    WP11_Lock_UnlockRW(&token->lock);
    WP11_Lock_UnlockRW(&slot->lock);
#ifndef WOLFPKCS11_NO_TIME
    wp11_Slot_StoreLockout(slot, !pinChanged && ret == PIN_INVALID_E);
#endif

    wc_ForceZero(d, sizeof(*d));
#ifdef WOLFSSL_SMALL_STACK
    XFREE(d, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    return ret;
}

/**
 * Get the count of SO PIN changes, to tell whether the SO PIN changed between
 * a check and the change it allows.
 *
 * @param  slot  [in]  Slot object.
 * @return  Count of SO PIN changes.
 */
word32 WP11_Slot_SOPinCount(WP11_Slot* slot)
{
    word32 cnt;

    WP11_Lock_LockRO(&slot->lock);
    cnt = slot->soPinCnt;
    WP11_Lock_UnlockRO(&slot->lock);
    return cnt;
}

#ifndef WOLFPKCS11_NO_STORE
/* Token fields of the public-object key, saved to undo a failed change. */
typedef struct WP11_PubKeyState {
    byte soKeySeed[PIN_SEED_SZ];
    byte soKek[AES_256_KEY_SIZE];
    byte pubKey[AES_256_KEY_SIZE];
    byte pubByUser[WP11_PUB_KEY_WRAP_SZ];
    byte pubBySo[WP11_PUB_KEY_WRAP_SZ];
} WP11_PubKeyState;

/**
 * Save the public-object key fields of the token.
 * Caller holds the token lock.
 *
 * @param [in]   token  Token object.
 * @param [out]  state  Saved fields.
 */
static void wp11_Token_SavePubKeyState(const WP11_Token* token,
                                       WP11_PubKeyState* state)
{
    XMEMCPY(state->soKeySeed, token->soKeySeed, sizeof(state->soKeySeed));
    XMEMCPY(state->soKek, token->soKek, sizeof(state->soKek));
    XMEMCPY(state->pubKey, token->pubKey, sizeof(state->pubKey));
    XMEMCPY(state->pubByUser, token->pubByUser, sizeof(state->pubByUser));
    XMEMCPY(state->pubBySo, token->pubBySo, sizeof(state->pubBySo));
}

/**
 * Restore the public-object key fields saved from the token.
 * Caller holds the token lock for writing.
 *
 * @param [out]  token  Token object.
 * @param [in]   state  Saved fields.
 */
static void wp11_Token_RestorePubKeyState(WP11_Token* token,
                                          const WP11_PubKeyState* state)
{
    XMEMCPY(token->soKeySeed, state->soKeySeed, sizeof(token->soKeySeed));
    XMEMCPY(token->soKek, state->soKek, sizeof(token->soKek));
    XMEMCPY(token->pubKey, state->pubKey, sizeof(token->pubKey));
    XMEMCPY(token->pubByUser, state->pubByUser, sizeof(token->pubByUser));
    XMEMCPY(token->pubBySo, state->pubBySo, sizeof(token->pubBySo));
}

/**
 * Put the SO's copy of the public-object key under a new SO PIN key, and
 * create the key when the token has none and the token key is in use.
 * Caller holds the token lock for writing.
 *
 * @param [in, out]  token  Token object.
 * @param [in]       seed   Seed the new SO PIN key was derived with.
 * @param [in]       kek    New SO PIN key.
 * @param [in]       keep   Whether to keep kek as the logged in SO's key.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Token_PubKeySoCopy(WP11_Token* token, const byte* seed,
                                   const byte* kek, int keep)
{
    int ret = 0;

    XMEMCPY(token->soKeySeed, seed, sizeof(token->soKeySeed));
    XMEMCPY(token->soKek, kek, sizeof(token->soKek));
    token->tokenFlags = (token->tokenFlags | WP11_TOKEN_FLAG_PUB_EXT) &
        ~WP11_TOKEN_FLAG_PUB_SO;
    if (!wp11_Token_PubKeySet(token)) {
        ret = wp11_Token_PubKeyNew(token);
        if (ret == PIN_INVALID_E)
            ret = 0;
    }
    if (ret == 0 && wp11_Token_PubKeySet(token) &&
            (token->tokenFlags & WP11_TOKEN_FLAG_PUB_SO) == 0) {
        ret = wp11_Token_PubKeyWrap(token, kek, 'S', token->pubBySo);
        if (ret == 0)
            token->tokenFlags |= WP11_TOKEN_FLAG_PUB_SO;
    }
    if (!keep)
        wc_ForceZero(token->soKek, sizeof(token->soKek));

    return ret;
}
#endif /* !WOLFPKCS11_NO_STORE */

/**
 * Set the SO's (Security Officer's) PIN.
 * Store the hash of the PIN and new seed.
 *
 * @param  slot    [in]  Slot object.
 * @param  pin     [in]  PIN to set.
 * @param  pinLen  [in]  Length of PIN.
 * @param  since   [in]  SO PIN change count when the caller checked the old
 *                       PIN. May be NULL.
 * @return  -ve value when generating random or hashing PIN fails.
 *          BAD_STATE_E when the SO PIN changed since the check.
 *          0 on success.
 */
static int wp11_Slot_SetSOPin(WP11_Slot* slot, char* pin, int pinLen,
                              const word32* since)
{
    int ret = 0;
    int restored = 0;
    WP11_Token* token;
    byte pinSeed[PIN_SEED_SZ];
    byte pinHash[PIN_HASH_SZ];
#ifndef WOLFPKCS11_NO_STORE
    byte keySeed[PIN_SEED_SZ];
    byte kek[AES_256_KEY_SIZE];
    byte oldPin[PIN_HASH_SZ];
    byte oldPinSeed[PIN_SEED_SZ];
    int oldPinLen;
    int oldFlags;
    WP11_PubKeyState oldPub;
#endif
#ifdef WP11_STORE_BATCH
    byte oldDirty;
#endif

    WP11_Lock_LockRW(&slot->lock);
    token = &slot->token;
    /* New seed each time. */
    WP11_Lock_LockRW(&slot->token.rngLock);
    ret = wc_RNG_GenerateBlock(&slot->token.rng, pinSeed, sizeof(pinSeed));
#ifndef WOLFPKCS11_NO_STORE
    if (ret == 0) {
        ret = wc_RNG_GenerateBlock(&slot->token.rng, keySeed,
                                   sizeof(keySeed));
    }
#endif
    WP11_Lock_UnlockRW(&slot->token.rngLock);
    if (ret == 0) {
        WP11_Lock_UnlockRW(&slot->lock);
    #ifdef DEBUG_WOLFPKCS11
        if (wp11_pinCheckHook != NULL)
            wp11_pinCheckHook();
    #endif
        /* Costly Operation done out of lock. */
        ret = HashPIN(pin, pinLen, pinSeed, sizeof(pinSeed), pinHash,
                      sizeof(pinHash), slot);
    #ifndef WOLFPKCS11_NO_STORE
        if (ret == 0) {
            ret = HashPIN(pin, pinLen, keySeed, sizeof(keySeed), kek,
                          sizeof(kek), slot);
        }
    #endif
        WP11_Lock_LockRW(&slot->lock);
    }
    if (ret == 0 && since != NULL && slot->soPinCnt != *since)
        ret = BAD_STATE_E;
    if (ret == 0) {
    #ifndef WOLFPKCS11_NO_STORE
        /* Order is slot, token, storeLock: no store runs from here on. */
        WP11_Lock_LockRW(&token->lock);
        XMEMCPY(oldPin, token->soPin, sizeof(oldPin));
        XMEMCPY(oldPinSeed, token->soPinSeed, sizeof(oldPinSeed));
        oldPinLen = token->soPinLen;
        oldFlags = token->tokenFlags;
        wp11_Token_SavePubKeyState(token, &oldPub);
    #endif
    #ifdef WP11_STORE_BATCH
        oldDirty = token->storeDirty;
    #endif
        XMEMCPY(token->soPinSeed, pinSeed, sizeof(token->soPinSeed));
        XMEMCPY(token->soPin, pinHash, sizeof(token->soPin));
        token->soPinLen = sizeof(token->soPin);
        token->tokenFlags |= WP11_TOKEN_FLAG_SO_PIN_SET;
    #ifndef WOLFPKCS11_NO_STORE
        ret = wp11_Token_PubKeySoCopy(token, keySeed, kek,
            token->loginState == WP11_APP_STATE_RW_SO);
        if (ret == 0)
            ret = wp11_Token_Store(token, (int)slot->id);
        if (ret != 0 && (oldFlags & WP11_TOKEN_FLAG_SO_PIN_SET)) {
            /* Keep the PIN that is still in storage in effect. */
            XMEMCPY(token->soPin, oldPin, sizeof(oldPin));
            XMEMCPY(token->soPinSeed, oldPinSeed, sizeof(oldPinSeed));
            token->soPinLen = oldPinLen;
            token->tokenFlags = oldFlags;
            wp11_Token_RestorePubKeyState(token, &oldPub);
        #ifdef WP11_STORE_BATCH
            /* A failed batch left storage as it was. */
            token->storeDirty = oldDirty;
        #else
            /* Best effort to put the previous state back in storage. */
            (void)wp11_Token_Store(token, (int)slot->id);
        #endif
            restored = 1;
        }
        WP11_Lock_UnlockRW(&token->lock);
    #endif
        if (!restored)
            slot->soPinCnt++;
    }
    WP11_Lock_UnlockRW(&slot->lock);
    wc_ForceZero(pinHash, sizeof(pinHash));
#ifndef WOLFPKCS11_NO_STORE
    wc_ForceZero(kek, sizeof(kek));
    wc_ForceZero(oldPin, sizeof(oldPin));
    wc_ForceZero(oldPinSeed, sizeof(oldPinSeed));
    wc_ForceZero(&oldPub, sizeof(oldPub));
#endif

    return ret;
}

int WP11_Slot_SetSOPinSince(WP11_Slot* slot, char* pin, int pinLen,
                            word32 since)
{
    return wp11_Slot_SetSOPin(slot, pin, pinLen, &since);
}

/* Token fields changed when setting the user PIN. */
typedef struct WP11_UserPinState {
    byte userPinSeed[PIN_SEED_SZ];
    byte userPin[PIN_HASH_SZ];
    int userPinLen;
    byte userPinEmpty;
    int tokenFlags;
#ifndef WOLFPKCS11_NO_STORE
    byte userPinSetEmpty;
    int objCnt;
    byte seed[PIN_SEED_SZ];
    byte key[AES_256_KEY_SIZE];
    WP11_PubKeyState pub;
#endif
} WP11_UserPinState;

/* Current and new PIN state and derived secrets used when setting the user
 * PIN. */
typedef struct WP11_SetUserPinData {
    WP11_UserPinState prev;            /* Token state before the change       */
    byte userPinSeed[PIN_SEED_SZ];     /* New user PIN seed                   */
    byte userPin[PIN_HASH_SZ];         /* Old PIN check, then new hashed PIN  */
#ifndef WOLFPKCS11_NO_STORE
    byte seed[PIN_SEED_SZ];            /* New token key seed                  */
    byte key[AES_256_KEY_SIZE];        /* New token key                       */
    byte oldKey[AES_256_KEY_SIZE];     /* Token key derived from old PIN      */
    byte newPub[AES_256_KEY_SIZE];     /* New public-object key               */
#endif
} WP11_SetUserPinData;

#ifndef WOLFPKCS11_NO_STORE

/**
 * Save the token fields changed when setting the user PIN.
 * Must be called with the slot lock and the token lock held.
 *
 * @param [in]   token  Token object.
 * @param [out]  state  Saved fields.
 */
static void wp11_Token_SaveUserPinState(WP11_Token* token,
                                        WP11_UserPinState* state)
{
    XMEMCPY(state->userPinSeed, token->userPinSeed, sizeof(state->userPinSeed));
    XMEMCPY(state->userPin, token->userPin, sizeof(state->userPin));
    state->userPinLen = token->userPinLen;
    state->userPinEmpty = token->userPinEmpty;
    state->tokenFlags = token->tokenFlags;
    state->userPinSetEmpty = token->userPinSetEmpty;
    state->objCnt = token->objCnt;
    XMEMCPY(state->seed, token->seed, sizeof(state->seed));
    XMEMCPY(state->key, token->key, sizeof(state->key));
    wp11_Token_SavePubKeyState(token, &state->pub);
}

/**
 * Restore the token fields saved before setting the user PIN.
 * Must be called with the slot lock and the token lock held.
 *
 * @param [out]  token  Token object.
 * @param [in]   state  Saved fields.
 */
static void wp11_Token_RestoreUserPinState(WP11_Token* token,
                                           WP11_UserPinState* state)
{
    XMEMCPY(token->userPinSeed, state->userPinSeed, sizeof(token->userPinSeed));
    XMEMCPY(token->userPin, state->userPin, sizeof(token->userPin));
    token->userPinLen = state->userPinLen;
    token->userPinEmpty = state->userPinEmpty;
    token->tokenFlags = state->tokenFlags;
    token->userPinSetEmpty = state->userPinSetEmpty;
    token->objCnt = state->objCnt;
    XMEMCPY(token->seed, state->seed, sizeof(token->seed));
    XMEMCPY(token->key, state->key, sizeof(token->key));
    wp11_Token_RestorePubKeyState(token, &state->pub);
}

static void wp11_Slot_DropKeys(WP11_Slot* slot);
#ifndef WOLFPKCS11_NSS
static void wp11_Slot_RetirePrivateSessionObjects(WP11_Slot* slot);
#endif

/**
 * Check whether any token object has key data under the public-object key.
 *
 * @param  token  [in]  Token object.
 * @return  1 when one has, 0 otherwise.
 */
static int wp11_Token_HasPubKeyRecs(const WP11_Token* token)
{
    WP11_Object* object;

    for (object = token->object; object != NULL; object = object->next) {
        if (object->pubKeyRec)
            return 1;
    }
    return 0;
}

/**
 * Put the user's copy of the public-object key under the token key just set
 * from a new user PIN. A token without a key it can load gets a new one.
 * Must be called with the slot lock and the token lock held.
 *
 * @param  token   [in]  Token object.
 * @param  oldKey  [in]  Token key from the old user PIN. May be NULL.
 * @return  0 on success.
 * @return  AES_GCM_AUTH_E when oldKey does not open the user's copy, and token
 *          keys are under the public-object key or the SO's copy is not
 *          replaced with it.
 * @return  Other -ve on failure.
 */
static int wp11_Token_PubKeyUserCopy(WP11_Token* token, const byte* oldKey)
{
    int ret = 0;
    int copies = token->tokenFlags &
        (WP11_TOKEN_FLAG_PUB_USER | WP11_TOKEN_FLAG_PUB_SO);

    if (!wp11_Token_PubKeySet(token) && oldKey != NULL && copies != 0) {
        ret = AES_GCM_AUTH_E;
        if ((copies & WP11_TOKEN_FLAG_PUB_USER) != 0) {
            ret = wp11_Token_PubKeyUnwrap(oldKey, 'U', token->pubByUser,
                                          token->pubKey);
        }
        /* The SO copy and keys under the key still need it. */
        if (ret != 0 && (wp11_Token_HasPubKeyRecs(token) ||
                ((copies & WP11_TOKEN_FLAG_PUB_SO) != 0 &&
                 !wp11_KeyBufSet(token->soKek, sizeof(token->soKek))))) {
            return ret;
        }
        ret = 0;
    }
    if (!wp11_Token_PubKeySet(token) && copies != 0) {
        /* Keys under the key that no PIN opens any more are lost. */
        token->tokenFlags &= ~(WP11_TOKEN_FLAG_PUB_USER |
            WP11_TOKEN_FLAG_PUB_SO);
    }
    if (!wp11_Token_PubKeySet(token))
        return wp11_Token_PubKeyNew(token);
    ret = wp11_Token_PubKeyWrap(token, token->key, 'U', token->pubByUser);
    if (ret == 0) {
        token->tokenFlags |= WP11_TOKEN_FLAG_PUB_EXT |
            WP11_TOKEN_FLAG_PUB_USER;
    }

    return ret;
}

/**
 * Replace the public-object key, with a copy under the token key just set
 * from a new user PIN and one under the logged in SO's key.
 * Must be called with the slot lock and the token lock held.
 *
 * @param  token   [in]  Token object.
 * @param  pubKey  [in]  New public-object key.
 * @return  0 on success.
 * @return  -ve on failure.
 */
static int wp11_Token_PubKeyRotate(WP11_Token* token, const byte* pubKey)
{
    int ret;

    XMEMCPY(token->pubKey, pubKey, sizeof(token->pubKey));
    ret = wp11_Token_PubKeyWrap(token, token->key, 'U', token->pubByUser);
    if (ret == 0)
        ret = wp11_Token_PubKeyWrap(token, token->soKek, 'S', token->pubBySo);
    if (ret == 0) {
        token->tokenFlags |= WP11_TOKEN_FLAG_PUB_EXT |
            WP11_TOKEN_FLAG_PUB_USER | WP11_TOKEN_FLAG_PUB_SO;
    }

    return ret;
}
#endif /* !WOLFPKCS11_NO_STORE */

/**
 * Set the User's PIN, re-encrypting protected token objects when the old PIN
 * is supplied or the token key is in use.
 *
 * @param  slot       [in]  Slot object.
 * @param  since      [in]  SO PIN change count when the caller checked the
 *                          login. May be NULL.
 * @param  oldPin     [in]  Current PIN. NULL when not known.
 * @param  oldPinLen  [in]  Length of current PIN.
 * @param  pin        [in]  PIN to set.
 * @param  pinLen     [in]  Length of PIN.
 * On failure to store the token, the previous PIN and key data are restored in
 * memory and a store of the previous state is attempted.
 *
 * @return  PIN_NOT_SET_E when the old PIN is supplied and no user PIN is set.
 *          PIN_INVALID_E when the old PIN is supplied and is incorrect.
 *          PIN_LOCKED_E when the old PIN is supplied and the user is locked
 *          out.
 *          PIN_BUSY_E when the old PIN is supplied and the checks in progress
 *          use up the attempts left.
 *          BAD_STATE_E when the user PIN changed during the operation, or
 *          with since, the SO PIN changed or the SO logged out.
 *          MEMORY_E when dynamic memory allocation fails.
 *          -ve value when generating random, hashing PIN, re-encrypting or
 *          storing fails.
 *          0 on success.
 */
static int wp11_Slot_SetUserPin(WP11_Slot* slot, const word32* since,
                                char* oldPin, int oldPinLen,
                                char* pin, int pinLen)
{
    int ret = 0;
    WP11_Token* token = &slot->token;
#ifdef WOLFSSL_SMALL_STACK
    WP11_SetUserPinData* d;
#else
    WP11_SetUserPinData d[1];
#endif
#ifndef WOLFPKCS11_NO_STORE
    WP11_ReKeyData* reKey = NULL;
    int reKeyCnt = 0;
    int reKeyOld = 0;
    int rotate = 0;
    WP11_Object* object;
#endif
#ifdef WP11_STORE_BATCH
    byte oldDirty;
#endif
#ifndef WOLFPKCS11_NO_TIME
    time_t now = 0;
    int reserved = 0;
    int oldPinRet = BAD_STATE_E;
#endif

#ifdef WOLFSSL_SMALL_STACK
    d = (WP11_SetUserPinData*)XMALLOC(sizeof(*d), NULL,
                                      DYNAMIC_TYPE_TMP_BUFFER);
    if (d == NULL)
        return MEMORY_E;
#endif

#ifndef WOLFPKCS11_NO_TIME
    if (oldPin != NULL && wc_GetTime(&now, sizeof(now)) != 0)
        ret = PIN_INVALID_E;
#endif

    /* Snapshot the current PIN state. Write lock: the lockout reservation
     * below may reset the failure count. */
    WP11_Lock_LockRW(&slot->lock);
    if (ret == 0 && oldPin != NULL &&
            !(token->tokenFlags & WP11_TOKEN_FLAG_USER_PIN_SET)) {
        ret = PIN_NOT_SET_E;
    }
#ifndef WOLFPKCS11_NO_TIME
    /* A wrong old PIN counts toward the user login lockout. */
    if (ret == 0 && oldPin != NULL) {
        ret = wp11_PinCheckReserve(token, &token->userFailedLogin,
                                   &token->userPinInFlight,
                                   token->userLastFailedLogin,
                                   token->userFailLoginTimeout,
                                   WP11_MAX_LOGIN_FAILS_USER, now);
        reserved = (ret == 0);
    }
#endif
    XMEMCPY(d->prev.userPinSeed, token->userPinSeed,
            sizeof(d->prev.userPinSeed));
    XMEMCPY(d->prev.userPin, token->userPin, sizeof(d->prev.userPin));
    d->prev.userPinLen = token->userPinLen;
#ifndef WOLFPKCS11_NO_STORE
    XMEMCPY(d->prev.seed, token->seed, sizeof(d->prev.seed));
#endif
    /* New seeds each time. */
    if (ret == 0) {
        WP11_Lock_LockRW(&token->rngLock);
        ret = wc_RNG_GenerateBlock(&token->rng, d->userPinSeed,
                                   sizeof(d->userPinSeed));
    #ifndef WOLFPKCS11_NO_STORE
        if (ret == 0) {
            ret = wc_RNG_GenerateBlock(&token->rng, d->seed,
                                       sizeof(d->seed));
        }
    #endif
        WP11_Lock_UnlockRW(&token->rngLock);
    }
    WP11_Lock_UnlockRW(&slot->lock);

#ifdef DEBUG_WOLFPKCS11
    if (ret == 0 && wp11_pinCheckHook != NULL)
        wp11_pinCheckHook();
#endif
    /* Costly Operations done out of lock. */
    if (ret == 0 && oldPin != NULL) {
        ret = HashPIN(oldPin, oldPinLen, d->prev.userPinSeed,
                      sizeof(d->prev.userPinSeed), d->userPin,
                      sizeof(d->userPin), slot);
        if (ret == 0 && !WP11_ConstantCompare(d->userPin, d->prev.userPin,
                                              d->prev.userPinLen)) {
            ret = PIN_INVALID_E;
        }
    #ifndef WOLFPKCS11_NO_TIME
        oldPinRet = ret;
    #endif
        /* An old PIN too short for the PIN hash, such as below the FIPS HMAC
         * minimum key length, cannot be the current PIN. As with a login, it
         * does not count toward the lockout. */
        if (ret == HMAC_MIN_KEYLEN_E || ret == BAD_LENGTH_E)
            ret = PIN_INVALID_E;
    }
    if (ret == 0) {
        ret = HashPIN(pin, pinLen, d->userPinSeed, sizeof(d->userPinSeed),
                      d->userPin, sizeof(d->userPin), slot);
    }
#ifndef WOLFPKCS11_NO_STORE
    if (ret == 0) {
        ret = HashPIN(pin, pinLen, d->seed, sizeof(d->seed), d->key,
                      sizeof(d->key), slot);
    }
    if (ret == 0 && oldPin != NULL) {
        ret = HashPIN(oldPin, oldPinLen, d->prev.seed, sizeof(d->prev.seed),
                      d->oldKey, sizeof(d->oldKey), slot);
    }
#endif

    /* Lock order: slot then token. */
    WP11_Lock_LockRW(&slot->lock);
    WP11_Lock_LockRW(&token->lock);
#ifndef WOLFPKCS11_NO_TIME
    if (reserved) {
        if (wp11_PinCheckDone(&token->userFailedLogin,
                              &token->userPinInFlight,
                              &token->userLastFailedLogin,
                              &token->userFailLoginTimeout,
                              WP11_MAX_LOGIN_FAILS_USER, now,
                              WP11_USER_LOGIN_FAIL_TIMEOUT, oldPinRet)) {
            wp11_Token_LoginChanged(token, 1);
        }
    }
#endif
    if (ret == 0 && since != NULL && (slot->soPinCnt != *since ||
            token->loginState != WP11_APP_STATE_RW_SO)) {
        ret = BAD_STATE_E;
    }
    if (ret == 0 && oldPin != NULL) {
        if (XMEMCMP(d->prev.userPinSeed, token->userPinSeed,
                    sizeof(d->prev.userPinSeed)) != 0) {
            ret = BAD_STATE_E;
        }
    #ifndef WOLFPKCS11_NO_STORE
        if (ret == 0 && XMEMCMP(d->prev.seed, token->seed,
                                sizeof(d->prev.seed)) != 0) {
            ret = BAD_STATE_E;
        }
        reKeyOld = 1;
    #endif
    }
#ifndef WOLFPKCS11_NO_STORE
    if (ret == 0 && oldPin == NULL && wp11_Token_KeyInUse(token)) {
        XMEMCPY(d->oldKey, token->key, sizeof(d->oldKey));
        reKeyOld = 1;
    }
    if (ret == 0 && oldPin == NULL &&
            token->loginState == WP11_APP_STATE_RW_SO &&
            wp11_Token_PubKeySet(token) &&
            wp11_KeyBufSet(token->soKek, sizeof(token->soKek))) {
        WP11_Lock_LockRW(&token->rngLock);
        ret = wc_RNG_GenerateBlock(&token->rng, d->newPub, sizeof(d->newPub));
        WP11_Lock_UnlockRW(&token->rngLock);
        rotate = (ret == 0);
    }
    if (ret == 0 && (reKeyOld || rotate)) {
        /* Bind pending policy changes under the old key first, so every
         * record re-keys from key data that verifies. */
        for (object = token->object; ret == 0 && object != NULL;
                object = object->next) {
            if (object->unbound && !object->encoded &&
                    wp11_Object_IsEncrypted(object) &&
                    (reKeyOld || object->pubKeyRec)) {
                ret = wp11_Object_Encode(object, 0);
            }
        }
        if (ret == 0) {
            ret = wp11_Token_ReKeyPrepare(token,
                reKeyOld ? d->oldKey : NULL, d->key,
                rotate ? token->pubKey : NULL, d->newPub, &reKey, &reKeyCnt);
        }
    }
#endif
    if (ret == 0) {
    #ifndef WOLFPKCS11_NO_STORE
        wp11_Token_SaveUserPinState(token, &d->prev);
        wp11_Token_ReKeySwap(reKey, reKeyCnt);
    #endif
        XMEMCPY(token->userPinSeed, d->userPinSeed,
                sizeof(token->userPinSeed));
        XMEMCPY(token->userPin, d->userPin, sizeof(token->userPin));
        token->userPinLen = sizeof(token->userPin);
        token->userPinEmpty = 0;
        token->tokenFlags |= WP11_TOKEN_FLAG_USER_PIN_SET;
    #ifndef WOLFPKCS11_NO_STORE
        token->userPinSetEmpty = (pinLen == 0);
        XMEMCPY(token->seed, d->seed, sizeof(token->seed));
        XMEMCPY(token->key, d->key, sizeof(token->key));
    #ifdef WP11_STORE_BATCH
        oldDirty = token->storeDirty;
    #endif
        if (rotate)
            ret = wp11_Token_PubKeyRotate(token, d->newPub);
        else
            ret = wp11_Token_PubKeyUserCopy(token, reKeyOld ? d->oldKey : NULL);
        /* Stateful records found newer in the pass re-seal from the old key. */
        if (reKeyOld)
            token->reKeyOld = d->oldKey;
    #ifdef DEBUG_WOLFPKCS11
        if (wp11_setPinStoreHook != NULL)
            wp11_setPinStoreHook();
    #endif
        if (ret == 0)
            ret = wp11_Token_Store(token, (int)slot->id);
        token->reKeyOld = NULL;
        /* No one logged in keeps the keys of a PIN that protects them. */
        if (ret == 0 && token->loginState == WP11_APP_STATE_RW_PUBLIC &&
                !wp11_Token_KeyPublic(token)) {
            wp11_Slot_DropKeys(slot);
            slot->logoutCnt++;
            slot->userLogoutCnt++;
        #ifndef WOLFPKCS11_NSS
            wp11_Slot_RetirePrivateSessionObjects(slot);
        #endif
        }
        /* An empty PIN leaves the keys usable without a login. */
        else if (ret == 0 && token->loginState == WP11_APP_STATE_RW_PUBLIC)
            wp11_Token_DecodeObjects(token, 0);
        if (ret != 0) {
            wp11_Token_ReKeySwap(reKey, reKeyCnt);
            wp11_Token_RestoreUserPinState(token, &d->prev);
        #ifdef WP11_STORE_BATCH
            /* A failed batch left storage as it was. */
            token->storeDirty = oldDirty;
        #else
            /* Best effort to put the previous state back in storage. */
            (void)wp11_Token_Store(token, (int)slot->id);
            token->objCnt = d->prev.objCnt;
        #endif
        }
    #endif
    }
#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
    if (ret != 0)
        wp11_Token_ReKeyUndoMarks(reKey, reKeyCnt);
#endif
    WP11_Lock_UnlockRW(&token->lock);
    WP11_Lock_UnlockRW(&slot->lock);
    /* Stores the counts unless the PIN change above stored them. */
#ifndef WOLFPKCS11_NO_TIME
    wp11_Slot_StoreLockout(slot, oldPinRet == PIN_INVALID_E);
#endif

#ifndef WOLFPKCS11_NO_STORE
    wp11_Token_ReKeyFree(reKey, reKeyCnt);
#endif
    wc_ForceZero(d, sizeof(*d));
#ifdef WOLFSSL_SMALL_STACK
    XFREE(d, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    return ret;
}

/**
 * Set the User's PIN without knowledge of the current PIN.
 * Store the hash of the PIN and new seed.
 *
 * @param  slot    [in]  Slot object.
 * @param  pin     [in]  PIN to set.
 * @param  pinLen  [in]  Length of PIN.
 * @param  since   [in]  SO PIN change count when the caller checked the
 *                       login.
 * @return  -ve value when generating random or hashing PIN fails.
 *          BAD_STATE_E when the SO PIN changed since the check or the SO
 *          logged out.
 *          0 on success.
 */
int WP11_Slot_SetUserPinSince(WP11_Slot* slot, char* pin, int pinLen,
                              word32 since)
{
    return wp11_Slot_SetUserPin(slot, &since, NULL, 0, pin, pinLen);
}

/**
 * Change the User's PIN and re-encrypt protected token objects.
 *
 * @param  slot       [in]  Slot object.
 * @param  oldPin     [in]  Current PIN.
 * @param  oldPinLen  [in]  Length of current PIN.
 * @param  pin        [in]  PIN to set.
 * @param  pinLen     [in]  Length of PIN.
 * @return  PIN_NOT_SET_E when no user PIN is set.
 *          PIN_INVALID_E when the current PIN is incorrect.
 *          PIN_LOCKED_E when the user is locked out.
 *          PIN_BUSY_E when the checks in progress use up the attempts left.
 *          BAD_STATE_E when the user PIN changed during the operation.
 *          -ve value when generating random, hashing PIN or re-encrypting
 *          fails.
 *          0 on success.
 */
int WP11_Slot_ChangeUserPin(WP11_Slot* slot, char* oldPin, int oldPinLen,
                            char* pin, int pinLen)
{
    return wp11_Slot_SetUserPin(slot, NULL, oldPin, oldPinLen, pin, pinLen);
}

/**
 * Logout of the token.
 *
 * @param  slot  [in]  Slot object referencing token.
 */
/**
 * Check whether any user is logged in to the token.
 *
 * @param  slot  [in]  Slot object referencing token.
 * @return  1 when a user (SO or normal) is logged in.
 *          0 when no user is logged in (public session).
 */
int WP11_Slot_IsLoggedIn(WP11_Slot* slot)
{
    int state;

    WP11_Lock_LockRO(&slot->lock);
    state = slot->token.loginState;
    WP11_Lock_UnlockRO(&slot->lock);

    return (state != WP11_APP_STATE_RO_PUBLIC &&
            state != WP11_APP_STATE_RW_PUBLIC);
}

static int wp11_LoginStateIsUser(int state)
{
    return (state == WP11_APP_STATE_RO_USER ||
            state == WP11_APP_STATE_RW_USER);
}

/**
 * Check whether the normal user is logged in to the token.
 *
 * @param  slot  [in]  Slot object referencing token.
 * @return  1 when the normal user is logged in.
 *          0 when the session is public or the SO is logged in.
 */
int WP11_Slot_IsUserLoggedIn(WP11_Slot* slot)
{
    int state;

    WP11_Lock_LockRO(&slot->lock);
    state = slot->token.loginState;
    WP11_Lock_UnlockRO(&slot->lock);

    return wp11_LoginStateIsUser(state);
}

#ifndef WOLFPKCS11_NSS
/**
 * Invalidate the private session objects of all sessions on the slot, as
 * logging out requires: their handles stop resolving immediately and the
 * operations using them end. They are freed, which zeroizes their key
 * material, as soon as no object call is in progress. Caller holds the slot
 * and token locks for writing.
 *
 * @param  slot  [in]  Slot object.
 */
static void wp11_Slot_RetirePrivateSessionObjects(WP11_Slot* slot)
{
    WP11_Session* sess;
    WP11_Object** curr;
    WP11_Object* obj;

    for (sess = slot->session; sess != NULL; sess = sess->next) {
        curr = &sess->object;
        while (*curr != NULL) {
            obj = *curr;
            if (wp11_Object_ListFlags(obj) & WP11_FLAG_PRIVATE) {
                *curr = obj->next;
                sess->objCnt--;
                wp11_Slot_ClearObjectOps(slot, obj, 1);
                wp11_Slot_UnlinkObject(slot, obj, &sess->retired);
            }
            else {
                curr = &obj->next;
            }
        }
    }
    wp11_Slot_FreeUnlinkedObjects(slot);
}
#endif

#ifdef WP11_STORE_BATCH
/**
 * End the objects a reload replaced whose operations a logout or reload
 * ends. Caller holds the slot and token locks for writing.
 *
 * @param  slot  [in]  Slot object.
 * @param  keep  [in]  Keys that stay loaded: WP11_KEEP_*.
 */
static void wp11_Slot_EndReplaced(WP11_Slot* slot, int keep)
{
    WP11_Object* object;

    for (object = slot->discarded; object != NULL; object = object->next) {
        if (object->replaced && wp11_Object_DropEnds(object, keep)) {
            object->replaced = 0;
            wp11_Slot_ClearObjectOps(slot, object, 1);
            if (wp11_Object_IsEncrypted(object) && !object->encoded)
                wp11_Object_Scrub(object);
        }
    }
}

/**
 * End the operations on the objects a reload replaced that have the handle,
 * as for the object with that handle. Caller holds the slot and token locks
 * for writing.
 *
 * @param  slot    [in]  Slot object.
 * @param  handle  [in]  Object handle.
 * @param  all     [in]  Whether to end every operation.
 */
static void wp11_Slot_EndReplacedHandle(WP11_Slot* slot,
                                        CK_OBJECT_HANDLE handle, int all)
{
    WP11_Object* object;

    for (object = slot->discarded; object != NULL; object = object->next) {
        if (object->replaced && object->handle == handle) {
            object->replaced = 0;
            wp11_Slot_ClearObjectOps(slot, object, all);
        }
    }
}
#endif

/**
 * End the operations on destroyed objects that a logout ends.
 * Caller holds the slot and token locks for writing.
 *
 * @param  slot  [in]  Slot object.
 * @param  keep  [in]  Keys that stay loaded: WP11_KEEP_*.
 */
static void wp11_Slot_EndDiscarded(WP11_Slot* slot, int keep)
{
    WP11_Object* object;

    /* Destroyed keys stay allocated while an operation uses them. Copies a
     * reload replaced end as the current objects do. */
    for (object = slot->discarded; object != NULL; object = object->next) {
        if (wp11_Object_DropEnds(object, keep) && !object->replaced)
            wp11_Slot_ClearObjectOps(slot, object, 1);
    }
}

#ifndef WOLFPKCS11_NO_STORE
/**
 * Protect the decoded token objects, zero the token key and the public-object
 * key and end the operations on the protected objects.
 * Caller holds the slot and token locks for writing.
 *
 * @param  slot  [in]  Slot object.
 */
static void wp11_Slot_DropKeys(WP11_Slot* slot)
{
    WP11_Object* object;

    /* Protect every decoded object; one failure must not stop the rest. */
    if (wp11_Token_EncodeObjects(&slot->token, 1) != 0) {
        WOLFPKCS11_MSG("Logout: failed to protect a token object");
        /* Never let a later store encrypt it under the zeroed key. */
        for (object = slot->token.object; object != NULL;
                object = object->next) {
            if (wp11_Object_IsEncrypted(object) && !object->encoded)
                wp11_Object_Scrub(object);
        }
    }
    wc_ForceZero(slot->token.key, sizeof(slot->token.key));
    wc_ForceZero(slot->token.pubKey, sizeof(slot->token.pubKey));
    for (object = slot->token.object; object != NULL; object = object->next) {
        if (object->encoded)
            wp11_Slot_ClearObjectOps(slot, object, 1);
    }
#ifdef WP11_STORE_BATCH
    wp11_Slot_EndReplaced(slot, WP11_KEEP_NONE);
#endif
    wp11_Slot_EndDiscarded(slot, WP11_KEEP_NONE);
}
#endif

/**
 * Logout of the token. Caller holds the slot and token locks for writing.
 *
 * @param  slot  [in]  Slot object referencing token.
 */
static void wp11_Slot_LogoutLocked(WP11_Slot* slot)
{
    int dropped = 0;
    int keep = WP11_KEEP_NONE;
#ifndef WOLFPKCS11_NO_STORE
    WP11_Object* object;
    int state;
    int user;
    int keyPublic;

    state = slot->token.loginState;
    user = state == WP11_APP_STATE_RO_USER || state == WP11_APP_STATE_RW_USER;
    if (state == WP11_APP_STATE_RW_SO)
        wc_ForceZero(slot->token.soKek, sizeof(slot->token.soKek));
    keyPublic = wp11_Token_KeyPublic(&slot->token);
    /* The user keeps the keys only of a user PIN that is set and empty. */
    if (user && (slot->token.tokenFlags & WP11_TOKEN_FLAG_USER_PIN_SET) == 0)
        keyPublic = 0;
    if ((user || state == WP11_APP_STATE_RW_SO) && !keyPublic) {
        wp11_Slot_DropKeys(slot);
        dropped = 1;
        if (!user)
            slot->userLogoutCnt++;
    }
    else if (user) {
        keep = WP11_KEEP_ALL;
        for (object = slot->token.object; object != NULL;
                object = object->next) {
            if (wp11_Object_DropEnds(object, keep))
                wp11_Slot_ClearObjectOps(slot, object, 1);
        #ifndef WOLFPKCS11_NSS
            /* Public sessions cannot use private keys, so encode them. */
            if ((wp11_Object_ListFlags(object) & WP11_FLAG_PRIVATE) &&
                    wp11_Object_IsEncrypted(object) && !object->encoded &&
                    !object->undecoded && wp11_Object_Encode(object, 1) != 0) {
                wp11_Object_Scrub(object);
            }
        #endif
        }
    #ifdef WP11_STORE_BATCH
        wp11_Slot_EndReplaced(slot, keep);
    #endif
    }
    else if (state == WP11_APP_STATE_RW_SO) {
        keep = WP11_KEEP_ALL;
    }
#endif
    if (!dropped)
        wp11_Slot_EndDiscarded(slot, keep);
#if !defined(WOLFPKCS11_NSS) && !defined(WOLFPKCS11_NO_STORE)
    /* A call still using a destroyed private token key must not read it. */
    for (object = slot->discarded; user && object != NULL;
            object = object->next) {
        wp11_Object_ScrubPrivate(object);
    }
#endif
#ifndef WOLFPKCS11_NSS
    wp11_Slot_RetirePrivateSessionObjects(slot);
#endif
    slot->logoutCnt++;
    if (wp11_LoginStateIsUser(slot->token.loginState))
        slot->userLogoutCnt++;
    slot->token.loginState = WP11_APP_STATE_RW_PUBLIC;
}

/**
 * Logout of the token. Caller holds the slot lock for writing.
 *
 * @param  slot  [in]  Slot object referencing token.
 */
static void wp11_Slot_Logout(WP11_Slot* slot)
{
    /* Object state is guarded by the token lock. */
    WP11_Lock_LockRW(&slot->token.lock);
    wp11_Slot_LogoutLocked(slot);
    WP11_Lock_UnlockRW(&slot->token.lock);
}

/**
 * Logout of the token.
 *
 * @param  slot  [in]  Slot object referencing token.
 */
void WP11_Slot_Logout(WP11_Slot* slot)
{
    WP11_Lock_LockRW(&slot->lock);
    wp11_Slot_Logout(slot);
    WP11_Lock_UnlockRW(&slot->lock);
}

#ifdef DEBUG_WOLFPKCS11
#ifndef WOLFPKCS11_NO_STORE
/**
 * Test hook: report whether a slot's token object-encryption key is zeroized.
 * Exposed only in debug builds so a white-box test can observe the logout
 * scrub that has no PKCS#11-visible effect.
 *
 * @param  slotId  [in]  Slot id (1-based, as used by the PKCS#11 API).
 * @return  1 when the key buffer is all zero, 0 when any byte is set,
 *          -1 on a bad slot id.
 */
WP11_API int WP11_Slot_TokenKeyIsZero(CK_SLOT_ID slotId)
{
    WP11_Slot* slot = NULL;
    size_t i;
    byte acc = 0;

    if (WP11_Slot_Get(slotId, &slot) != 0 || slot == NULL)
        return -1;

    WP11_Lock_LockRO(&slot->lock);
    for (i = 0; i < sizeof(slot->token.key); i++)
        acc |= slot->token.key[i];
    WP11_Lock_UnlockRO(&slot->lock);

    return acc == 0 ? 1 : 0;
}
#endif

/**
 * Test hook: count the token objects whose encrypted key material is held
 * decoded in memory.
 *
 * @param  slotId  [in]  Slot id (1-based, as used by the PKCS#11 API).
 * @return  Number of decoded encrypted objects, -1 on a bad slot id.
 */
WP11_API int WP11_Slot_TokenDecodedObjectCount(CK_SLOT_ID slotId)
{
    WP11_Slot* slot = NULL;
    int cnt = 0;
#ifndef WOLFPKCS11_NO_STORE
    WP11_Object* object;
#endif

    if (WP11_Slot_Get(slotId, &slot) != 0 || slot == NULL)
        return -1;

#ifndef WOLFPKCS11_NO_STORE
    WP11_Lock_LockRO(&slot->token.lock);
    for (object = slot->token.object; object != NULL; object = object->next) {
        if (wp11_Object_IsEncrypted(object) && !object->encoded)
            cnt++;
    }
    WP11_Lock_UnlockRO(&slot->token.lock);
#endif

    return cnt;
}
#endif /* DEBUG_WOLFPKCS11 */

/**
 * Retrieve the token's label.
 * A token's label is 32 bytes long.
 *
 * @param  slot   [in]  Slot object.
 * @param  label  [in]  Buffer to put label in.
 */
void WP11_Slot_GetTokenLabel(WP11_Slot* slot, char* label)
{
    char* tokenLabel;

    WP11_Lock_LockRO(&slot->lock);
    tokenLabel = slot->token.label;
    /* An unset label is all zeros - label is padded with ' ' and no NUL. */
    if (tokenLabel[0] == '\0') {
        XMEMSET(label, ' ', LABEL_SZ);
        XMEMCPY(label, "wolfPKCS11", 10);
    } else
        XMEMCPY(label, tokenLabel, LABEL_SZ);
    WP11_Lock_UnlockRO(&slot->lock);
}

/**
 * Replace NUL bytes in a fixed-length character field with blanks.
 *
 * @param  field  [in,out]  Character field.
 * @param  len    [in]      Length of field in bytes.
 */
void WP11_BlankPad(CK_UTF8CHAR* field, int len)
{
    int i;

    for (i = 0; i < len; i++) {
        if (field[i] == '\0')
            field[i] = ' ';
    }
}

/**
 * Check if token has been initialized.
 *
 * @param  slot  [in]  Slot object referencing token.
 * @return  1 when token is initialized.
 *          0 when token is not initialized.
 */
int WP11_Slot_IsTokenInitialized(WP11_Slot* slot)
{
    int ret;

    WP11_Lock_LockRO(&slot->lock);
    ret = slot->token.state != WP11_TOKEN_STATE_UNKNOWN;
    WP11_Lock_UnlockRO(&slot->lock);

    return ret;
}

/**
 * Get the number of failed logins on the slot/token for the login type.
 *
 * @param  slot   [in]  Slot object.
 * @param  login  [in]  Security officer or user.
 * @return  Count of consecutive failed logins.
 */
int WP11_Slot_TokenFailedLogin(WP11_Slot* slot, int login)
{
    int ret;

    WP11_Lock_LockRO(&slot->lock);
    if (login == WP11_LOGIN_SO)
        ret = slot->token.soFailedLogin;
    else
        ret = slot->token.userFailedLogin;
    WP11_Lock_UnlockRO(&slot->lock);

    return ret;
}

/**
 * Get the expiry time of failed login timeout on the slot/token for the login
 * type.
 *
 * @param  slot   [in]  Slot object.
 * @param  login  [in]  Security officer or user.
 * @return  Time of the last failed login plus the lockout timeout.
 */
time_t WP11_Slot_TokenFailedExpire(WP11_Slot* slot, int login)
{
    time_t ret;

    WP11_Lock_LockRO(&slot->lock);
    if (login == WP11_LOGIN_SO)
        ret = slot->token.soLastFailedLogin + slot->token.soFailLoginTimeout;
    else {
        ret = slot->token.userLastFailedLogin +
                                               slot->token.userFailLoginTimeout;
    }
    WP11_Lock_UnlockRO(&slot->lock);

    return ret;
}

/**
 * Check whether the User PIN has been initialized for this slot/token.
 *
 * @param  slot   [in]  Slot object.
 * @return  1 when PIN initialized.
 *          0 when PIN not initialized.
 */
int WP11_Slot_IsTokenUserPinInitialized(WP11_Slot* slot)
{
    int ret;

    WP11_Lock_LockRO(&slot->lock);
    ret = slot->token.tokenFlags & WP11_TOKEN_FLAG_USER_PIN_SET;
    WP11_Lock_UnlockRO(&slot->lock);

    return ret;
}

/**
 * Get the session object identified by the session handle.
 *
 * @param  sessionHandle  [in]   Session handle identifier.
 * @param  session        [out]  Session object with the session handle.
 * @return  BAD_FUNC_ARG when no session object found.
 *          0 when session object found.
 */
int WP11_Session_Get(CK_SESSION_HANDLE sessionHandle, WP11_Session** session)
{
    int ret = 0;
    CK_SLOT_ID slotHandle = SESS_HANDLE_SLOT_ID(sessionHandle);
    WP11_Slot* slot;
    WP11_Session *sess;

    ret = WP11_Slot_Get(slotHandle, &slot);
    if (ret == 0) {
        WP11_Lock_LockRO(&slot->lock);
        sess = slot->session;
        while (sess != NULL && sess->handle != sessionHandle)
            sess = sess->next;
        if (sess == NULL || !sess->inUse)
            ret = BAD_FUNC_ARG;
        else
            *session = sess;
        WP11_Lock_UnlockRO(&slot->lock);
    }

    return ret;
}

/**
 * Get the current state of the session.
 *
 * @param  session  [in]  Session object.
 * @return  The session state.
 */
int WP11_Session_GetState(WP11_Session* session)
{
    int ret;

    WP11_Lock_LockRO(&session->slot->lock);
    if (session->slot->token.loginState == WP11_APP_STATE_RW_SO)
        ret = WP11_APP_STATE_RW_SO;
    else if (session->slot->token.loginState == WP11_APP_STATE_RW_USER) {
        if (session->inUse == WP11_SESSION_RW)
            ret = WP11_APP_STATE_RW_USER;
        else
            ret = WP11_APP_STATE_RO_USER;
    }
    else {
        if (session->inUse == WP11_SESSION_RW)
            ret = WP11_APP_STATE_RW_PUBLIC;
        else
            ret = WP11_APP_STATE_RO_PUBLIC;
    }
    WP11_Lock_UnlockRO(&session->slot->lock);

    return ret;
}

/**
 * Return whether this session is read/write. NSS builds treat every session
 * as read/write.
 *
 * @param  session  [in]  Session object.
 * @return  1 when session is read/write.
 *          0 otherwise.
 */
int WP11_Session_IsRW(WP11_Session* session)
{
#ifdef WOLFPKCS11_NSS
    (void) session;
    return 1;
#else
    return session->inUse == WP11_SESSION_RW;
#endif
}

/**
 * Return whether this session has been initialized for the operation.
 *
 * @param  session  [in]  Session object.
 * @param  init     [in]  Operation to check.
 * @return  1 when the session's operation is init.
 *          0 otherwise.
 */
int WP11_Session_IsOpInitialized(WP11_Session* session, int init)
{
    return (session->init & ~WP11_INIT_DIGEST_MASK) == init;
}

/**
 * Get the operation category for an init value.
 *
 * @param  init  [in]  Init value (with digest bits masked out).
 * @return  Operation category (WP11_OP_*), or -1 if unknown.
 */
static int wp11_init_get_op_category(int init)
{
    switch (init) {
        case WP11_INIT_AES_CBC_ENC:
        case WP11_INIT_AES_GCM_ENC:
        case WP11_INIT_AES_CBC_PAD_ENC:
        case WP11_INIT_AES_CCM_ENC:
        case WP11_INIT_AES_ECB_ENC:
        case WP11_INIT_AES_CTS_ENC:
        case WP11_INIT_AES_CTR_ENC:
        case WP11_INIT_RSA_X_509_ENC:
        case WP11_INIT_RSA_PKCS_ENC:
        case WP11_INIT_RSA_PKCS_OAEP_ENC:
        case WP11_INIT_AES_KEYWRAP_ENC:
            return WP11_OP_ENCRYPT;

        case WP11_INIT_AES_CBC_DEC:
        case WP11_INIT_AES_GCM_DEC:
        case WP11_INIT_AES_CBC_PAD_DEC:
        case WP11_INIT_AES_CCM_DEC:
        case WP11_INIT_AES_ECB_DEC:
        case WP11_INIT_AES_CTS_DEC:
        case WP11_INIT_AES_CTR_DEC:
        case WP11_INIT_RSA_X_509_DEC:
        case WP11_INIT_RSA_PKCS_DEC:
        case WP11_INIT_RSA_PKCS_OAEP_DEC:
        case WP11_INIT_AES_KEYWRAP_DEC:
            return WP11_OP_DECRYPT;

        case WP11_INIT_DIGEST:
            return WP11_OP_DIGEST;

        case WP11_INIT_HMAC_SIGN:
        case WP11_INIT_RSA_PKCS_SIGN:
        case WP11_INIT_RSA_PKCS_PSS_SIGN:
        case WP11_INIT_RSA_X_509_SIGN:
        case WP11_INIT_ECDSA_SIGN:
        case WP11_INIT_AES_CMAC_SIGN:
        case WP11_INIT_TLS_MAC_SIGN:
        case WP11_INIT_MLDSA_SIGN:
#ifdef WOLFPKCS11_LMS_PRIVATE
        case WP11_INIT_HSS_SIGN:
#endif
#ifdef WOLFPKCS11_XMSS_PRIVATE
        case WP11_INIT_XMSS_SIGN:
#endif
            return WP11_OP_SIGN;

        case WP11_INIT_HMAC_VERIFY:
        case WP11_INIT_RSA_PKCS_VERIFY:
        case WP11_INIT_RSA_PKCS_PSS_VERIFY:
        case WP11_INIT_RSA_X_509_VERIFY:
        case WP11_INIT_RSA_PKCS_VERIFY_RECOVER:
        case WP11_INIT_RSA_X_509_VERIFY_RECOVER:
        case WP11_INIT_ECDSA_VERIFY:
        case WP11_INIT_AES_CMAC_VERIFY:
        case WP11_INIT_TLS_MAC_VERIFY:
        case WP11_INIT_MLDSA_VERIFY:
#ifdef WOLFPKCS11_LMS
        case WP11_INIT_HSS_VERIFY:
#endif
#ifdef WOLFPKCS11_XMSS
        case WP11_INIT_XMSS_VERIFY:
#endif
            return WP11_OP_VERIFY;

        default:
            return -1;
    }
}

/**
 * Return whether the mechanism reads the key object each time data is
 * processed rather than copying the key at initialization.
 *
 * @param  mechanism  [in]  Mechanism of the operation.
 * @return  1 when the key object is read during the operation.
 *          0 otherwise.
 */
static int wp11_mech_reads_key(CK_MECHANISM_TYPE mechanism)
{
    return mechanism == CKM_AES_GCM || mechanism == CKM_AES_CCM ||
           mechanism == CKM_AES_ECB || mechanism == CKM_TLS_MAC
#ifdef WOLFPKCS11_NSS
           || mechanism == CKM_NSS_TLS_PRF_GENERAL_SHA256
#endif
           ;
}

/**
 * Check whether the session holds operation state of the given category, even
 * when the key the operation reads was destroyed.
 *
 * @param  session     [in]  Session object.
 * @param  opCategory  [in]  Operation category (WP11_OP_*).
 * @return  1 when an operation of the category is initialized.
 *          0 otherwise.
 */
int WP11_Session_IsOpCategoryInit(WP11_Session* session, int opCategory)
{
    int currentInit;

    if (session->init == 0)
        return 0;

    currentInit = session->init & ~WP11_INIT_DIGEST_MASK;
    return wp11_init_get_op_category(currentInit) == opCategory;
}

/**
 * Release the operation state of a session whose key was dropped by a destroy
 * or a logout.
 *
 * @param  session  [in]  Session object.
 * @return  Current object of the session, NULL when there is none.
 */
static WP11_Object* wp11_Session_ReleaseStaleOp(WP11_Session* session)
{
    WP11_Object* curr;
    int op;
    int abortOp;

    WP11_Lock_LockRO(&session->slot->lock);
    curr = session->curr;
    op = session->init & ~WP11_INIT_DIGEST_MASK;
    abortOp = (curr == NULL && op != 0 && op != WP11_INIT_DIGEST);
    WP11_Lock_UnlockRO(&session->slot->lock);
    if (abortOp)
        WP11_Session_AbortOp(session);

    return curr;
}

/**
 * Check whether the session has an active operation of the given category.
 * Per PKCS#11 spec, only operations of the same type block re-initialization.
 * An operation whose key was dropped is released first, whatever its category.
 *
 * @param  session     [in]  Session object.
 * @param  opCategory  [in]  Operation category (WP11_OP_*).
 * @return  1 when an operation of the same category is active.
 *          0 otherwise.
 */
int WP11_Session_IsOpCategoryActive(WP11_Session* session, int opCategory)
{
    (void)wp11_Session_ReleaseStaleOp(session);
    return WP11_Session_IsOpCategoryInit(session, opCategory);
}

int WP11_Session_UpdateData(WP11_Session *session, byte *data, word32 dataLen)
{
    int ret = 0;
    byte* tmp;
    word32 cap;

    /* Some allocators return NULL for a zero-byte request. */
    if (dataLen == 0)
        return 0;

    /* Guard the cumulative word32 sum against silent wrap that would lead to
     * a tiny allocation followed by an oversized XMEMCPY past it. */
    if (dataLen > (word32)0xFFFFFFFFu - session->dataSz)
        return MEMORY_E;

    if (session->data == NULL || dataLen > session->dataCap - session->dataSz) {
        /* Doubling keeps the copying linear in the total input. */
        cap = session->dataSz + dataLen;
        if (session->dataCap <= (word32)0x7FFFFFFFu &&
                cap < session->dataCap * 2) {
            cap = session->dataCap * 2;
        }
        /* Grow by copying so the old buffer can be scrubbed before freeing. */
        tmp = (byte*)XMALLOC(cap, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (tmp == NULL)
            ret = MEMORY_E;
        if (ret == 0) {
            if (session->data != NULL) {
                XMEMCPY(tmp, session->data, session->dataSz);
                wc_ForceZero(session->data, session->dataCap);
            }
            XFREE(session->data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            session->data = tmp;
            session->dataCap = cap;
        }
    }

    if (ret == 0) {
        XMEMCPY(session->data + session->dataSz, data, dataLen);
        session->dataSz += dataLen;
    }

    return ret;
}

void WP11_Session_GetData(WP11_Session *session, byte** data, word32* dataLen)
{
    *data = session->data;
    *dataLen = session->dataSz;
}

void WP11_Session_FreeData(WP11_Session *session)
{
    if (session->data != NULL)
        wc_ForceZero(session->data, session->dataCap);
    XFREE(session->data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    session->data = NULL;
    session->dataSz = 0;
    session->dataCap = 0;
    session->init = 0;
}

static int MechanismToHash(int mechanism)
{
    switch (mechanism) {
#ifdef HAVE_ECC
#ifndef NO_SHA
        case CKM_ECDSA_SHA1:
            return WP11_INIT_SHA1;
#endif
#ifdef WOLFSSL_SHA224
        case CKM_ECDSA_SHA224:
            return WP11_INIT_SHA224;
#endif
#ifndef NO_SHA256
        case CKM_ECDSA_SHA256:
            return WP11_INIT_SHA256;
#endif
#ifdef WOLFSSL_SHA384
        case CKM_ECDSA_SHA384:
            return WP11_INIT_SHA384;
#endif
#ifdef WOLFSSL_SHA512
        case CKM_ECDSA_SHA512:
            return WP11_INIT_SHA512;
#endif
#endif
#ifndef NO_RSA
#ifndef NO_SHA
        case CKM_SHA1_RSA_PKCS:
        case CKM_SHA1_RSA_PKCS_PSS:
            return WP11_INIT_SHA1;
#endif
#ifdef WOLFSSL_SHA224
        case CKM_SHA224_RSA_PKCS:
        case CKM_SHA224_RSA_PKCS_PSS:
            return WP11_INIT_SHA224;
#endif
#ifndef NO_SHA256
        case CKM_SHA256_RSA_PKCS:
        case CKM_SHA256_RSA_PKCS_PSS:
            return WP11_INIT_SHA256;
#endif
#ifdef WOLFSSL_SHA384
        case CKM_SHA384_RSA_PKCS:
        case CKM_SHA384_RSA_PKCS_PSS:
            return WP11_INIT_SHA384;
#endif
#ifdef WOLFSSL_SHA512
        case CKM_SHA512_RSA_PKCS:
        case CKM_SHA512_RSA_PKCS_PSS:
            return WP11_INIT_SHA512;
#endif
#endif
#ifndef NO_MD5
        case CKM_MD5:
        case CKM_MD5_HMAC:
            return WP11_INIT_MD5;
#endif
#ifndef NO_SHA
        case CKM_SHA1:
        case CKM_SHA1_HMAC:
            return WP11_INIT_SHA1;
#endif
#ifdef WOLFSSL_SHA224
        case CKM_SHA224:
        case CKM_SHA224_HMAC:
            return WP11_INIT_SHA224;
#endif
#ifndef NO_SHA256
        case CKM_SHA256:
        case CKM_SHA256_HMAC:
            return WP11_INIT_SHA256;
#endif
#ifdef WOLFSSL_SHA384
        case CKM_SHA384:
        case CKM_SHA384_HMAC:
            return WP11_INIT_SHA384;
#endif
#ifdef WOLFSSL_SHA512
        case CKM_SHA512:
        case CKM_SHA512_HMAC:
            return WP11_INIT_SHA512;
#endif
#ifdef WOLFSSL_SHA3
#ifndef WOLFSSL_NOSHA3_224
        case CKM_SHA3_224:
        case CKM_SHA3_224_HMAC:
            return WP11_INIT_SHA3_224;
#endif
#ifndef WOLFSSL_NOSHA3_256
        case CKM_SHA3_256:
        case CKM_SHA3_256_HMAC:
            return WP11_INIT_SHA3_256;
#endif
#ifndef WOLFSSL_NOSHA3_384
        case CKM_SHA3_384:
        case CKM_SHA3_384_HMAC:
            return WP11_INIT_SHA3_384;
#endif
#ifndef WOLFSSL_NOSHA3_512
        case CKM_SHA3_512:
        case CKM_SHA3_512_HMAC:
            return WP11_INIT_SHA3_512;
#endif
#endif
        default:
            return 0;
    }
}

/**
 * Return whether this session has been initialized for the hash operation.
 *
 * @param  session   [in]  Session object.
 * @param  mechanism [in]  Mechanism to check against.
 * @return  1 when the session's hash operation uses the mechanism's hash.
 *          0 otherwise.
 */
int WP11_Session_IsHashOpInitialized(WP11_Session* session, int mechanism)
{
    return (session->init & WP11_INIT_DIGEST_MASK) ==
            MechanismToHash(mechanism);
}

enum wc_HashType WP11_Session_ToHashType(WP11_Session* session)
{
    switch (session->init & WP11_INIT_DIGEST_MASK) {
#ifndef NO_SHA
        case WP11_INIT_SHA1:
            return WC_HASH_TYPE_SHA;
#endif
#ifdef WOLFSSL_SHA224
        case WP11_INIT_SHA224:
            return WC_HASH_TYPE_SHA224;
#endif
#ifndef NO_SHA256
        case WP11_INIT_SHA256:
            return WC_HASH_TYPE_SHA256;
#endif
#ifdef WOLFSSL_SHA384
        case WP11_INIT_SHA384:
            return WC_HASH_TYPE_SHA384;
#endif
#ifdef WOLFSSL_SHA512
        case WP11_INIT_SHA512:
            return WC_HASH_TYPE_SHA512;
#endif
        default:
            return WC_HASH_TYPE_NONE;
    }
}

/**
 * Set the operation this session has been initialized for.
 *
 * @param  session  [in]  Session object.
 */
void WP11_Session_SetOpInitialized(WP11_Session* session, int init)
{
    wp11_Session_FreeSignHash(session);
    session->init = init;
    session->opUpdated = 0;
    session->authState = WP11_AUTH_NONE;
}

/**
 * Start the running hash of a hash-and-sign or verify operation if not started.
 *
 * @param  session   [in]  Session object.
 * @param  hashType  [in]  Hash type of the operation.
 * @return  0 on success.
 *          Other value on hash failure.
 */
static int wp11_Session_StartSignHash(WP11_Session* session,
                                      enum wc_HashType hashType)
{
    int ret = 0;

    if (session->signHashType == WC_HASH_TYPE_NONE) {
        ret = wc_HashInit(&session->signHash, hashType);
        if (ret == 0)
            session->signHashType = hashType;
    }
    return ret;
}

/**
 * Hash data for a multi-part hash-and-sign or verify operation.
 *
 * @param  session  [in]  Session object.
 * @param  data     [in]  Data to hash.
 * @param  dataLen  [in]  Length of data in bytes.
 * @return  0 on success.
 *          Other value on hash failure.
 */
int WP11_Session_SignHashUpdate(WP11_Session* session, unsigned char* data,
                                word32 dataLen)
{
    int ret;
    enum wc_HashType hashType = WP11_Session_ToHashType(session);

    ret = wp11_Session_StartSignHash(session, hashType);
    if (ret == 0)
        ret = wc_HashUpdate(&session->signHash, hashType, data, dataLen);

    return ret;
}

/**
 * Finish the hash of a multi-part hash-and-sign or verify operation.
 * The hash is released whether or not this succeeds.
 *
 * @param  session   [in]   Session object.
 * @param  digest    [out]  Buffer of at least WC_MAX_DIGEST_SIZE bytes.
 * @param  digestSz  [out]  Length of digest in bytes.
 * @return  0 on success.
 *          Other value on hash failure.
 */
int WP11_Session_SignHashFinal(WP11_Session* session, unsigned char* digest,
                               int* digestSz)
{
    int ret;
    enum wc_HashType hashType = WP11_Session_ToHashType(session);

    ret = wp11_Session_StartSignHash(session, hashType);
    if (ret == 0)
        ret = wc_HashFinal(&session->signHash, hashType, digest);
    if (ret == 0) {
        *digestSz = wc_HashGetDigestSize(hashType);
        if (*digestSz < 0)
            ret = *digestSz;
    }
    wp11_Session_FreeSignHash(session);

    return ret;
}

/**
 * Record that a multi-part update was called on the active operation.
 *
 * @param  session  [in]  Session object.
 */
void WP11_Session_SetOpUpdated(WP11_Session* session)
{
    session->opUpdated = 1;
}

/**
 * Return whether a multi-part update was called on the active operation.
 *
 * @param  session  [in]  Session object.
 * @return  1 when an update was called.
 *          0 otherwise.
 */
int WP11_Session_IsOpUpdated(WP11_Session* session)
{
    return session->opUpdated;
}

/**
 * Get the slot object associated with the session.
 *
 * @param  session  [in]  Session object.
 * @return  Slot object.
 */
WP11_Slot* WP11_Session_GetSlot(WP11_Session* session)
{
    return session->slot;
}

/**
 * Get the slot id associated with the session.
 *
 * @param  session  [in]  Session object.
 * @return  Slot id.
 */
CK_SLOT_ID WP11_Session_GetSlotId(WP11_Session* session)
{
    return session->slotId;
}

/**
 * Get the mechanism associated with the session.
 *
 * @param  session  [in]  Session object.
 * @return  Mechanism of the session.
 */
CK_MECHANISM_TYPE WP11_Session_GetMechanism(WP11_Session* session)
{
    return session->mechanism;
}

/**
 * Set the mechanism for this session.
 *
 * @param  session    [in]  Session object.
 * @param  mechanism  [in]  Mechanism value.
 */
void WP11_Session_SetMechanism(WP11_Session* session,
                               CK_MECHANISM_TYPE mechanism)
{
    /* Committing a new operation ends any operation it replaces. */
    WP11_Session_AbortOp(session);
    session->mechanism = mechanism;
}

#if !defined(NO_RSA) || !defined(WC_NO_RSA_OAEP) || defined(WC_RSA_PSS) || \
    defined(WOLFPKCS11_HKDF) || defined(WOLFPKCS11_MLDSA)
/**
 * Convert the digest mechanism to a hash type for wolfCrypt.
 *
 * @param  hashMech  [in]   Digest mechanism.
 * @param  hashType  [out]  Hash type.
 * @return  BAD_FUNC_ARG when the digest mechanism is not recognized.
 *          0 on success.
 */
static int wp11_hash_type(CK_MECHANISM_TYPE hashMech,
                          enum wc_HashType *hashType)
{
    int ret = 0;

    switch (hashMech) {
        case CKM_SHA1:
        case CKM_SHA1_HMAC:
            *hashType = WC_HASH_TYPE_SHA;
            break;
        case CKM_SHA224:
        case CKM_SHA224_HMAC:
            *hashType = WC_HASH_TYPE_SHA224;
            break;
        case CKM_SHA256:
        case CKM_SHA256_HMAC:
            *hashType = WC_HASH_TYPE_SHA256;
            break;
        case CKM_SHA384:
        case CKM_SHA384_HMAC:
            *hashType = WC_HASH_TYPE_SHA384;
            break;
        case CKM_SHA512:
        case CKM_SHA512_HMAC:
            *hashType = WC_HASH_TYPE_SHA512;
            break;
    #ifndef WOLFSSL_NOSHA512_256
        case CKM_SHA512_256:
            *hashType = WC_HASH_TYPE_SHA512_256;
            break;
    #endif
        case CKM_SHA3_224:
            *hashType = WC_HASH_TYPE_SHA3_224;
            break;
        case CKM_SHA3_256:
            *hashType = WC_HASH_TYPE_SHA3_256;
            break;
        case CKM_SHA3_384:
            *hashType = WC_HASH_TYPE_SHA3_384;
            break;
        case CKM_SHA3_512:
            *hashType = WC_HASH_TYPE_SHA3_512;
            break;
        default:
            ret = BAD_FUNC_ARG;
            break;
    }

    return ret;
}
#endif

#if !defined(NO_RSA)
#if !defined(WC_NO_RSA_OAEP) || defined(WC_RSA_PSS)
/**
 * Convert the mask generation function id to a wolfCrypt MGF id.
 *
 * @param  mgfType  [in]   Mask generation function id.
 * @param  mgf      [out]  wolfCrypt MGF id.
 * @return  BAD_FUNC_ARG when the mask generation function id is not recognized.
 *          0 on success.
 */
static int wp11_mgf(CK_MECHANISM_TYPE mgfType, int *mgf)
{
    int ret = 0;

    switch (mgfType) {
        case CKG_MGF1_SHA1:
            *mgf = WC_MGF1SHA1;
            break;
        case CKG_MGF1_SHA224:
            *mgf = WC_MGF1SHA224;
            break;
        case CKG_MGF1_SHA256:
            *mgf = WC_MGF1SHA256;
            break;
        case CKG_MGF1_SHA384:
            *mgf = WC_MGF1SHA384;
            break;
        case CKG_MGF1_SHA512:
            *mgf = WC_MGF1SHA512;
            break;
        default:
            ret = BAD_FUNC_ARG;
            break;
    }

    return ret;
}
#endif /* !WC_NO_RSA_OAEP || WC_RSA_PSS */

#ifndef WC_NO_RSA_OAEP
/**
 * Set the parameters to use for an OAEP operation.
 *
 * @param  session  [in]  Session object.
 * @param  hashAlg  [in]  Digest algorithm id.
 * @param  mgf      [in]  Mask generation function id.
 * @param  label    [in]  Additional authentication data.
 * @param  labelSz  [in]  Length of data in bytes.
 * @return  MEMORY_E when dynamic memory allocation fails.
 *          BAD_FUNC_ARG when the digest algorithm id or the mask generation
 *          function id are not recognized, labelSz is negative, or label is
 *          NULL with a non-zero length.
 *          0 on success.
 */
int WP11_Session_SetOaepParams(WP11_Session* session, CK_MECHANISM_TYPE hashAlg,
                               CK_MECHANISM_TYPE mgf, byte* label, int labelSz)
{
    int ret;
    WP11_OaepParams* oaep = &session->params.oaep;
    enum wc_HashType hashType;
    int mgfType;

    ret = wp11_hash_type(hashAlg, &hashType);
    if (ret == 0)
        ret = wp11_mgf(mgf, &mgfType);
    if (ret == 0 && (labelSz < 0 || (label == NULL && labelSz != 0)))
        ret = BAD_FUNC_ARG;
    if (ret != 0)
        return ret;

    WP11_Session_AbortOp(session);
    if (session->mechanism == CKM_RSA_PKCS_OAEP && oaep->label != NULL) {
        XFREE(oaep->label, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    XMEMSET(oaep, 0, sizeof(*oaep));
    oaep->hashType = hashType;
    oaep->mgf = mgfType;
    if (ret == 0 && label == NULL) {
        oaep->label = NULL;
        oaep->labelSz = 0;
    }
    if (ret == 0 && label != NULL) {
        oaep->label = (byte*)XMALLOC(labelSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (oaep->label == NULL)
            ret = MEMORY_E;
        else {
            XMEMCPY(oaep->label, label, labelSz);
            oaep->labelSz = labelSz;
        }
    }

    return ret;
}

/**
 * Return the length of the OAEP hash in bytes.
 *
 * @param  session  [in]  Session object.
 * @return  Length of the hash in bytes, negative when the hash is unknown.
 */
int WP11_Session_GetOaepHashLen(WP11_Session* session)
{
    return wc_HashGetDigestSize(session->params.oaep.hashType);
}
#endif /* WC_NO_RSA_OAEP */

#ifdef WC_RSA_PSS
/**
 * Set the parameters to use for a PSS operation.
 *
 * @param  session  [in]  Session object.
 * @param  hashAlg  [in]  Digest algorithm id.
 * @param  mgf      [in]  Mask generation function id.
 * @param  sLen     [in]  Salt length.
 * @return  BAD_FUNC_ARG when the digest algorithm id or the mask generation
 *          function id are not recognized or salt length is too big.
 *          0 on success.
 */
int WP11_Session_SetPssParams(WP11_Session* session, CK_MECHANISM_TYPE hashAlg,
                              CK_MECHANISM_TYPE mgf, CK_ULONG sLen)
{
    int ret;
    WP11_PssParams* pss = &session->params.pss;
    enum wc_HashType hashType;
    int mgfType;

    ret = wp11_hash_type(hashAlg, &hashType);
    if (ret == 0)
        ret = wp11_mgf(mgf, &mgfType);
    /* Larger values would alias wolfCrypt's negative salt length markers. */
    if (ret == 0 && sLen > (CK_ULONG)(RSA_MAX_SIZE / 8))
        ret = BAD_FUNC_ARG;
#if !defined(WOLFSSL_PSS_LONG_SALT) || FIPS_VERSION_GE(7,0)
    /* wolfCrypt refuses these at sign and verify time. */
    if (ret == 0 && sLen > (CK_ULONG)wc_HashGetDigestSize(hashType))
        ret = BAD_FUNC_ARG;
#endif
    if (ret == 0) {
        WP11_Session_AbortOp(session);
        XMEMSET(pss, 0, sizeof(*pss));
        pss->hashType = hashType;
        pss->mgf = mgfType;
        pss->saltLen = (int)sLen;
    }

    return ret;
}

/**
 * Return the length of the PSS hash in bytes.
 *
 * @param  session  [in]  Session object.
 * @return  Length of the hash in bytes, negative when the hash is unknown.
 */
int WP11_Session_GetPssHashLen(WP11_Session* session)
{
    return wc_HashGetDigestSize(session->params.pss.hashType);
}
#endif /* WC_RSA_PSS */
#endif /* !NO_RSA */

#ifdef WOLFPKCS11_MLDSA
/**
 * Set the parameters to use for a ML-DSA operation.
 *
 * @param  session   [in]  Session object.
 * @param  params    [in]  Pointer to the parameters (may be NULL).
 * @param  paramsLen [in]  Length of parameters (may be 0).
 * @return  BAD_FUNC_ARG when the parameters contain problems.
 *          0 on success.
 */
int WP11_Session_SetMldsaParams(WP11_Session* session, CK_VOID_PTR params,
                                CK_ULONG paramsLen)
{
    int ret = 0;
    WP11_MldsaParams newParams;
    WP11_MldsaParams* mldsa = &newParams;

    XMEMSET(mldsa, 0, sizeof(*mldsa));

    if (params != NULL) {
        if (paramsLen == sizeof(CK_SIGN_ADDITIONAL_CONTEXT)) {
            CK_SIGN_ADDITIONAL_CONTEXT* ctx =
                                            (CK_SIGN_ADDITIONAL_CONTEXT*)params;

            /* Copy context if present */
            if (ctx->pContext != NULL && ctx->ulContextLen > 0) {
                /* FIPS 204 limits the context length to 255 bytes */
                if (ctx->ulContextLen > 255) {
                    ret = BAD_FUNC_ARG;
                }
                if (ret == 0) {
                    XMEMCPY(mldsa->ctx, ctx->pContext, ctx->ulContextLen);
                    mldsa->ctxSz = ctx->ulContextLen;
                }
            }
            else {
                mldsa->ctxSz = 0;
            }

            mldsa->preHashType = WC_HASH_TYPE_NONE;
            mldsa->hedgeType = (word32)ctx->hedgeVariant;
        }
        else if (paramsLen == sizeof(CK_HASH_SIGN_ADDITIONAL_CONTEXT)) {
            CK_HASH_SIGN_ADDITIONAL_CONTEXT* ctx =
                                       (CK_HASH_SIGN_ADDITIONAL_CONTEXT*)params;

            /* Copy context if present */
            if (ctx->pContext != NULL && ctx->ulContextLen > 0) {
                /* FIPS 204 limits the context length to 255 bytes */
                if (ctx->ulContextLen > 255) {
                    ret = BAD_FUNC_ARG;
                }
                if (ret == 0) {
                    XMEMCPY(mldsa->ctx, ctx->pContext, ctx->ulContextLen);
                    mldsa->ctxSz = ctx->ulContextLen;
                }
            }
            else {
                mldsa->ctxSz = 0;
            }

            /* Get hash type */
            if (ret == 0) {
                ret = wp11_hash_type(ctx->hash, &mldsa->preHashType);
            }
            mldsa->hedgeType = (word32)ctx->hedgeVariant;
        }
        else {
            ret = BAD_FUNC_ARG;
        }
    }
    else {
        mldsa->preHashType = WC_HASH_TYPE_NONE;
        mldsa->hedgeType = CKH_HEDGE_PREFERRED;
        mldsa->ctxSz = 0;
    }

    if (ret == 0) {
        WP11_Session_AbortOp(session);
        XMEMCPY(&session->params.mldsa, mldsa, sizeof(*mldsa));
    }

    return ret;
}
#endif /* WOLFPKCS11_MLDSA */

#ifndef NO_AES
#ifdef HAVE_AES_CBC
/**
 * Set the parameters to use for an AES-CBC operation.
 *
 * @param  session  [in]  Session object.
 * @param  iv       [in]  Initialization vector.
 * @param  enc      [in]  Whether operation is encryption.
 * @param  object   [in]  AES key object.
 * @return  -ve on failure.
 *          0 on success.
 */
int WP11_Session_SetCbcParams(WP11_Session* session, unsigned char* iv,
                              int enc, WP11_Object* object)
{
    int ret;
    int aesInit = 0;
    WP11_CbcParams* cbc = &session->params.cbc;
    WP11_Data* key;

    /* The session params union is shared by every mechanism and is only zeroed
     * at allocation, so a prior operation can leave stale multi-part streaming
     * state here. Reset it before use (as the other Set*Params routines do) so
     * a fresh CBC operation cannot inherit a bogus partial-block count. */
    WP11_Session_AbortOp(session);
    cbc->partialSz = 0;
    cbc->finalReady = 0;
    XMEMSET(cbc->partial, 0, sizeof(cbc->partial));
    XMEMSET(cbc->final, 0, sizeof(cbc->final));

    /* AES object on session. */
    ret = wc_AesInit(&cbc->aes, NULL, object->devId);
    if (ret == 0)
        aesInit = 1;
#ifdef WOLFSSL_STM32U5_DHUK
    if (ret == 0 && object->dhukIvLen > 0) {
        ret = wc_Stm32_Aes_SetDHUK_IV(&cbc->aes, object->dhukIv,
            object->dhukIvLen);
    }
#endif
    if (ret == 0) {
        if (object->lock != NULL)
            WP11_Lock_LockRO(object->lock);
        key = object->data.symmKey;
        ret = wp11_Object_KeyStateLocked(object);
        if (ret == 0) {
            ret = wc_AesSetKey(&cbc->aes, key->data, key->len, iv,
                               enc ? AES_ENCRYPTION : AES_DECRYPTION);
        }
        if (ret == 0)
            XMEMCPY(cbc->iv, iv, AES_IV_SIZE);
        if (object->lock != NULL)
            WP11_Lock_UnlockRO(object->lock);
    }

    if (ret != 0 && aesInit)
        wp11_AesFree(&cbc->aes);

    return ret;
}
#endif /* HAVE_AES_CBC */

#ifdef HAVE_AESCTR
/**
 * Set the parameters to use for an AES-CTR operation.
 *
 * @param session       [in]  Session object.
 * @param ulCounterBits [in]  Number of bits of the counter block. wolfCrypt
 *                            does not have a way of setting the counter bits.
 * @param cb            [in]  Counter block.
 * @param enc           [in]  Whether operation is encryption.
 * @param object        [in]  AES key object.
 * @return -ve on failure.
 *           0 on success.
 */
int WP11_Session_SetCtrParams(WP11_Session* session, CK_ULONG ulCounterBits,
                              CK_BYTE* cb, WP11_Object* object)
{
    int ret = 0;
    WP11_CtrParams* ctr = &session->params.ctr;
    WP11_Data* key;

    if (ulCounterBits > 128 || ulCounterBits == 0)
        return BAD_FUNC_ARG;

    WP11_Session_AbortOp(session);
    XMEMSET(ctr, 0, sizeof(*ctr));
    ret = wc_AesInit(&ctr->aes, NULL, object->devId);
    if (ret == 0) {
        if (object->lock != NULL)
            WP11_Lock_LockRO(object->lock);
        key = object->data.symmKey;
        ret = wp11_Object_KeyStateLocked(object);
        if (ret == 0) {
            ret = wc_AesSetKey(&ctr->aes, key->data, key->len, cb,
                               AES_ENCRYPTION);
        }
        if (object->lock != NULL)
            WP11_Lock_UnlockRO(object->lock);
        if (ret != 0)
            wp11_AesFree(&ctr->aes);
    }
    if (ret == 0) {
        XMEMCPY(ctr->counter, cb, sizeof(ctr->counter));
        ctr->counterBits = (byte)ulCounterBits;
    }

    return ret;
}
#endif /* HAVE_AESCTR */

#ifdef HAVE_AES_KEYWRAP
int WP11_Session_SetAesWrapParams(WP11_Session* session, byte* iv, word32 ivLen,
        WP11_Object* object, int enc)
{
    int ret;
    WP11_KeyWrapParams *wrap = &session->params.kw;

    WP11_Session_AbortOp(session);
    XMEMSET(wrap, 0, sizeof(*wrap));
    ret = wp11_Aes_SetKey(&wrap->aes, object, NULL,
                          enc ? AES_ENCRYPTION : AES_DECRYPTION);
    if (ret == 0) {
        if (iv != NULL)
            XMEMCPY(wrap->iv, iv, ivLen);
        wrap->ivSz = ivLen;
    }

    return ret;
}
#endif

#ifdef HAVE_AESGCM
/**
 * Set the parameters to use for an AES-GCM operation.
 *
 * @param  session  [in]  Session object.
 * @param  iv       [in]  Initialization vector.
 * @param  ivSz     [in]  Length of initialization vector in bytes.
 * @param  aad      [in]  Additional authentication data.
 * @param  aadSz    [in]  Length of additional authentication data.
 * @param  tagBits  [in]  Number of bits to use as the authentication tag.
 * @return  BAD_FUNC_ARG if the IV/nonce, AAD length or tagBits are out of
 *          range.
 *          Other -ve value on failure.
 *          0 on success.
 */
int WP11_Session_SetGcmParams(WP11_Session* session, unsigned char* iv,
                              int ivSz, unsigned char* aad, int aadLen,
                              int tagBits)
{
    int ret = 0;
    WP11_GcmParams* gcm = &session->params.gcm;

    if (tagBits < 0 || tagBits > 128 || ivSz < 0 ||
                                    ivSz > WP11_MAX_GCM_NONCE_SZ || aadLen < 0)
        ret = BAD_FUNC_ARG;
    /* Caller-supplied IV pointer and length must agree: NULL pairs with 0
     * and only with 0, and a non-NULL buffer must come with a positive
     * length. Either mismatch is a contract bug. */
    if (ret == 0 && (iv == NULL) != (ivSz == 0))
        ret = BAD_FUNC_ARG;
    /* A NULL AAD pointer must not carry a non-zero length. A non-NULL pointer
     * with zero length is a valid no-AAD encoding. */
    if (ret == 0 && aad == NULL && aadLen != 0)
        ret = BAD_FUNC_ARG;

    if (ret == 0) {
        WP11_Session_AbortOp(session);
        if (session->mechanism == CKM_AES_GCM && gcm->aad != NULL) {
            XFREE(gcm->aad, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
        if (session->mechanism == CKM_AES_GCM && gcm->enc != NULL) {
            wc_ForceZero(gcm->enc, (word32)gcm->encSz);
            XFREE(gcm->enc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
#ifdef WOLFSSL_AESGCM_STREAM
        if (session->mechanism == CKM_AES_GCM && gcm->streamInit)
            wc_AesFree(&gcm->aes);
#endif
        XMEMSET(gcm, 0, sizeof(*gcm));
        if (ivSz > 0)
            XMEMCPY(gcm->iv, iv, ivSz);
        gcm->ivSz = ivSz;
        gcm->tagBits = tagBits;
        if (aadLen > 0) {
            gcm->aad = (unsigned char*)XMALLOC(aadLen, NULL,
                DYNAMIC_TYPE_TMP_BUFFER);
            if (gcm->aad == NULL)
                ret = MEMORY_E;
            if (ret == 0) {
                XMEMCPY(gcm->aad, aad, aadLen);
                gcm->aadSz = aadLen;
            }
        }
    }

    return ret;
}
#endif /* HAVE_AESGCM */

#ifdef HAVE_AESCCM
/**
 * Set the parameters to use for an AES-CCM operation.
 *
 * @param  dataSz   [in]  Length of data in bytes.
 * @param  session  [in]  Session object.
 * @param  iv       [in]  Nonce.
 * @param  ivSz     [in]  Length of nonce in bytes.
 * @param  aad      [in]  Additional authentication data.
 * @param  aadSz    [in]  Length of additional authentication data.
 * @param  macSz    [in]  Length of the MAC in bytes.
 * @return  BAD_FUNC_ARG if the nonce, MAC or a length is out of range.
 *          Other -ve value on failure.
 *          0 on success.
 */
int WP11_Session_SetCcmParams(WP11_Session* session, int dataSz,
                              unsigned char* iv, int ivSz,
                              unsigned char* aad, int aadSz,
                              int macSz)
{
    int ret = 0;
    WP11_CcmParams* ccm = &session->params.ccm;

    if (ivSz < CCM_NONCE_MIN_SZ || ivSz > CCM_NONCE_MAX_SZ)
        ret = BAD_FUNC_ARG;
    /* CCM tags are an even number of bytes from 4 to 16. */
    if (ret == 0 && (macSz < 4 || macSz > AES_BLOCK_SIZE || (macSz & 1)))
        ret = BAD_FUNC_ARG;
    if (ret == 0 && (dataSz < 0 || aadSz < 0))
        ret = BAD_FUNC_ARG;
    /* Caller-supplied IV pointer and length must agree: NULL pairs with 0
     * and only with 0, and a non-NULL buffer must come with a positive
     * length. Either mismatch is a contract bug. */
    if (ret == 0 && (iv == NULL) != (ivSz == 0))
        ret = BAD_FUNC_ARG;
    /* A NULL AAD pointer must not carry a non-zero length. A non-NULL pointer
     * with zero length is a valid no-AAD encoding. */
    if (ret == 0 && aad == NULL && aadSz != 0)
        ret = BAD_FUNC_ARG;

    if (ret == 0) {
        WP11_Session_AbortOp(session);
        if (session->mechanism == CKM_AES_CCM && ccm->aad != NULL) {
            XFREE(ccm->aad, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
        XMEMSET(ccm, 0, sizeof(*ccm));
        ccm->dataSz = dataSz;
        if (ivSz > 0)
            XMEMCPY(ccm->iv, iv, ivSz);
        ccm->ivSz = ivSz;
        if (aadSz > 0) {
            ccm->aad = (unsigned char*)XMALLOC(aadSz, NULL,
                DYNAMIC_TYPE_TMP_BUFFER);
            if (ccm->aad == NULL) {
                ret = MEMORY_E;
            }
            if (ret == 0) {
                XMEMCPY(ccm->aad, aad, aadSz);
                ccm->aadSz = aadSz;
            }
        }
        ccm->macSz = macSz;
    }

    return ret;
}
#endif /* HAVE_AESCCM */


#ifdef HAVE_AESCTS
int WP11_Session_SetCtsParams(WP11_Session* session, unsigned char* iv,
                              int enc, WP11_Object* object)
{
    int ret;
    WP11_CtsParams* cts = &session->params.cts;
    WP11_Data* key;

    WP11_Session_AbortOp(session);
    /* AES object on session. */
    ret = wc_AesInit(&cts->aes, NULL, object->devId);
    if (ret == 0) {
        if (object->lock != NULL)
            WP11_Lock_LockRO(object->lock);
        key = object->data.symmKey;
        ret = wp11_Object_KeyStateLocked(object);
        if (ret == 0) {
            ret = wc_AesSetKey(&cts->aes, key->data, key->len, iv,
                               enc ? AES_ENCRYPTION : AES_DECRYPTION);
        }
        if (object->lock != NULL)
            WP11_Lock_UnlockRO(object->lock);
        if (ret != 0)
            wp11_AesFree(&cts->aes);
    }

    return ret;
}
#endif /* HAVE_AESCTS */
#endif /* !NO_AES */

#ifndef WOLFPKCS11_NSS
/**
 * Count the retired objects a session still holds because a call was in
 * progress. The operation key is not counted: there is only one per session.
 * Caller holds the token lock.
 *
 * @param  session  [in]  Session object.
 * @return  Number of retired objects held.
 */
static int wp11_Session_RetiredHeld(WP11_Session* session)
{
    int cnt = 0;
    WP11_Object* obj;

    for (obj = session->retired; obj != NULL; obj = obj->next) {
        if (obj != session->curr ||
                (session->init & ~WP11_INIT_DIGEST_MASK) == 0) {
            cnt++;
        }
    }
    return cnt;
}
#endif

#ifdef DEBUG_WOLFPKCS11
static void (*wp11_addObjectHook)(void) = NULL;

/**
 * Test hook: called by WP11_Session_AddObject before it takes any lock.
 *
 * @param  hook  [in]  Function to call, or NULL to remove the hook.
 */
WP11_API void WP11_Session_SetAddObjectHook(void (*hook)(void))
{
    wp11_addObjectHook = hook;
}
#endif

#ifndef WOLFPKCS11_NO_STORE
/**
 * Store the public-object key copies, creating the key when the token has
 * none, so a key with CKA_PRIVATE false about to be added can go under it.
 *
 * @param  slot  [in]  Slot object.
 * @return  0 on success, or when there is no key to store.
 * @return  BAD_STATE_E when the token is out of date.
 * @return  Other -ve when creating the key or storing fails.
 */
static int wp11_Slot_PubKeyPrepare(WP11_Slot* slot)
{
    int ret = 0;
    WP11_Token* token = &slot->token;

    WP11_Lock_LockRW(&slot->lock);
    WP11_Lock_LockRW(&token->lock);
    if (!token->pubKeyStored) {
        ret = wp11_Token_PubKeyNew(token);
        if (ret == PIN_INVALID_E)
            ret = 0;
        else if (ret == 0 && wp11_Token_PubKeySet(token)) {
            ret = wp11_Slot_StoreSome(slot, (int)slot->id,
                                      WP11_STORE_PASS_TOKEN, NULL);
        }
    }
    WP11_Lock_UnlockRW(&token->lock);
    WP11_Lock_UnlockRW(&slot->lock);

    return ret;
}
#endif

#if !defined(WOLFPKCS11_NO_STORE) && !defined(WP11_STORE_BATCH)
/**
 * Get storage ready for a create or destroy. Without a batch the ids of the
 * stored token must match those in memory, or a pass that then fails can leave
 * a token that does not load. Caller holds the token lock for writing.
 *
 * @param  slot  [in]  Slot object.
 * @return  0 on success.
 * @return  Other value when the stored token still differs.
 */
static int wp11_Slot_StoreReady(WP11_Slot* slot)
{
    int ret = 0;
    WP11_Token* token = &slot->token;

    /* A destroy did not reach storage. */
    if (token->storeObjCnt != token->objCnt)
        ret = wp11_Slot_Store(slot, (int)slot->id);
    /* Best effort, as the records removed here only take up room. */
    else if (token->storePurge)
        token->storePurge = (wp11_Token_Purge(token, (int)slot->id) != 0);
#ifdef WOLFPKCS11_CUSTOM_STORE
    if (ret == 0 && token->storeCheckLeft) {
        if (wp11_Token_PurgeLeft(token, (int)slot->id) != 0)
            token->storePurge = 1;
        token->storeCheckLeft = 0;
    }
#endif

    return ret;
}

/**
 * Remove the records of an object whose store pass failed as it was added.
 * Without a batch those written before the failure stay, and can take the
 * last room a store has. Caller holds the token lock for writing.
 *
 * @param  slot    [in]  Slot object, with the object off the token again.
 * @param  object  [in]  Object that was not added.
 * @param  id      [in]  Store id the object had.
 */
static void wp11_Slot_UndoAdd(WP11_Slot* slot, WP11_Object* object, int id)
{
    int ret = 0;
    WP11_Token* token = &slot->token;

    /* The pass got as far as the token record: put the previous one back. */
    if (token->storeObjCnt < 0)
        ret = wp11_Slot_Store(slot, (int)slot->id);
    /* A stored token that still names the object needs its records. */
    if (ret == 0)
        ret = wp11_Object_Unstore(object, (int)slot->id, id);
    /* The next pass that commits removes the records instead. */
    if (ret != 0 && ret != NOT_AVAILABLE_E)
        token->storePurge = 1;
}
#endif

/**
 * Add object to the session or token, once.
 *
 * @param  session  [in]  Session object.
 * @param  onToken  [in]  Whether to put object on token.
 * @param  object   [in]  Key Object object.
 * @return  OBJ_COUNT_E when the object list is full, or the token or session
 *          object ids are used up.
 *          MEMORY_E when the lock of a session object cannot be allocated.
 *          BAD_MUTEX_E when the lock of a session object cannot be initialized.
 *          BAD_STATE_E when the token is out of date.
 *          PIN_INVALID_E when a logout since the object was created ended the
 *          login it needs, or the token key to encrypt it with is not set.
 *          0 on success.
 */
static int wp11_Session_AddObjectOnce(WP11_Session* session, int onToken,
                                      WP11_Object* object)
{
    int ret = 0;
    WP11_Object* next;
    WP11_Token* token;
#ifndef WOLFPKCS11_NSS
    int privSession;
    int emptyPin = 0;
#endif

#ifdef DEBUG_WOLFPKCS11
    if (wp11_addObjectHook != NULL)
        wp11_addObjectHook();
#endif
    object->onToken = onToken;
    if (!onToken)
        object->session = session;

    token = &session->slot->token;
#ifndef WOLFPKCS11_NSS
    privSession = !onToken &&
        (object->opFlag & WP11_FLAG_PRIVATE) == WP11_FLAG_PRIVATE;
    if (privSession) {
        /* The cached verdict may be unset, so compute it before locking. */
        emptyPin = WP11_Slot_Has_Empty_Pin(session->slot);
        /* Held to the add so a logout cannot slip between check and add. */
        WP11_Lock_LockRO(&session->slot->lock);
        if ((token->tokenFlags & WP11_TOKEN_FLAG_USER_PIN_SET) && !emptyPin &&
                !wp11_LoginStateIsUser(token->loginState)) {
            ret = PIN_INVALID_E;
        }
    }
#endif
    WP11_Lock_LockRW(&token->lock);
    if (onToken) {
#ifndef WOLFPKCS11_NO_STORE
        WP11_Object* oldHead = token->object;
        int oldObjCnt = token->objCnt;
        int oldNextObjId = token->nextObjId;
#endif

    #ifndef WOLFPKCS11_NO_STORE
        if (ret == 0 &&
                session->slot->userLogoutCnt != object->addLogoutCnt &&
                (wp11_Object_IsEncrypted(object) ||
                 (object->opFlag & WP11_FLAG_PRIVATE) != 0)) {
            ret = PIN_INVALID_E;
        }
    #endif
        if (ret == 0 && token->objCnt >= WP11_TOKEN_OBJECT_CNT_MAX)
            ret = OBJ_COUNT_E;
        /* Ids are not reused, so a token can run out of them. */
        if (ret == 0 && token->nextObjId > OBJ_ID_MAX)
            ret = OBJ_COUNT_E;
    #ifndef WOLFPKCS11_NO_STORE
        if (ret == 0)
            ret = wp11_Object_Encode(object, 0);
    #endif
    #if !defined(WOLFPKCS11_NO_STORE) && !defined(WP11_STORE_BATCH)
        /* After a failed destroy the stored token may still name the records
         * at the id the new object takes. */
        if (ret == 0)
            ret = wp11_Slot_StoreReady(session->slot);
    #endif
        if (ret == 0) {
            token->objCnt++;
            object->lock = &token->lock;
            /* Get next item in list after this object has been added. */
            next = token->object;
            /* Determine handle value */
            object->handle = OBJ_HANDLE(onToken, token->nextObjId++);
            object->next = next;
            token->object = object;
        }
    #ifndef WOLFPKCS11_NO_STORE
        if (ret == 0) {
            byte oldDirty = token->storeDirty;

            /* The new object goes at the head of the list and takes the next
             * store id, so the records of the other objects are unchanged. */
            ret = wp11_Slot_StoreSome(session->slot, (int)session->slotId,
                WP11_STORE_PASS_TOKEN, object);
            if (ret != 0) {
            #ifdef WP11_STORE_BATCH
                /* A failed batch left storage as it was. */
                token->storeDirty = oldDirty;
            #else
                (void)oldDirty;
            #endif
                token->object = oldHead;
                token->objCnt = oldObjCnt;
                token->nextObjId = oldNextObjId;
                object->handle = CK_INVALID_HANDLE;
                object->next = NULL;
                object->lock = NULL;
            #ifndef WP11_STORE_BATCH
                /* Best effort. The original error is returned. */
                wp11_Slot_UndoAdd(session->slot, object, oldObjCnt);
            #endif
            }
        }
    #endif
    }
    else {
        if (ret == 0 && session->objCnt >= WP11_SESSION_OBJECT_CNT_MAX)
            ret = OBJ_COUNT_E;
    #ifndef WOLFPKCS11_NSS
        /* Retired objects awaiting free still use memory. */
        if (ret == 0 && session->objCnt + wp11_Session_RetiredHeld(session) >=
                WP11_SESSION_OBJECT_CNT_MAX) {
            ret = OBJ_COUNT_E;
        }
    #endif
        /* Session objects have their own ids, so they do not use up the
         * token's ids. Their handles have no onToken flag, so the two cannot
         * clash. */
        if (ret == 0 && session->slot->nextSessObjId > OBJ_ID_MAX)
            ret = OBJ_COUNT_E;
        if (ret == 0)
            ret = wp11_Object_NewSessionLock(object);
        if (ret == 0) {
            session->objCnt++;
            /* Get next item in list after this object has been added. */
            next = session->object;
            /* Determine handle value */
            object->handle = OBJ_HANDLE(onToken,
                                        session->slot->nextSessObjId++);
            object->next = next;
            session->object = object;
            object->session = session;
        }
    }
    WP11_Lock_UnlockRW(&token->lock);
#ifndef WOLFPKCS11_NSS
    if (privSession)
        WP11_Lock_UnlockRO(&session->slot->lock);
#endif

    return ret;
}

/**
 * Add object to the session or token. A token that another process has
 * stored since this process loaded it is loaded again first, and once more
 * when a store pass is refused for it.
 *
 * @param  session  [in]  Session object.
 * @param  onToken  [in]  Whether to put object on token.
 * @param  object   [in]  Key Object object.
 * @return  OBJ_COUNT_E when the object list is full, or the token or session
 *          object ids are used up.
 *          MEMORY_E when the lock of a session object cannot be allocated.
 *          BAD_MUTEX_E when the lock of a session object cannot be initialized.
 *          BAD_STATE_E when the token is out of date and cannot be loaded
 *          again.
 *          PIN_INVALID_E when loading the token again ended the login the
 *          object needs, or the token key to encrypt it with is not set.
 *          0 on success.
 */
int WP11_Session_AddObject(WP11_Session* session, int onToken,
                           WP11_Object* object)
{
    int ret = 0;
    int attempt;
    WP11_Slot* slot = session->slot;

    for (attempt = 0; attempt < 2; attempt++) {
        if (onToken) {
            ret = WP11_Slot_Refresh(slot);
            if (ret != 0) {
                ret = (ret == MEMORY_E) ? MEMORY_E : BAD_STATE_E;
                break;
            }
        #ifndef WOLFPKCS11_NO_STORE
            if ((object->opFlag & WP11_FLAG_PRIVATE) == 0 &&
                    wp11_Object_IsEncrypted(object)) {
                ret = wp11_Slot_PubKeyPrepare(slot);
            }
        #endif
        }
        if (ret == 0)
            ret = wp11_Session_AddObjectOnce(session, onToken, object);
        if (!onToken || ret != BAD_STATE_E)
            break;
    }

    return ret;
}

/**
 * Remove an object from its session or token list. A list node matches only on
 * both pointer and handle, so an object a concurrent destroy already removed,
 * or a new object at its address, is left alone.
 *
 * @param  session          [in]  Session performing the removal.
 * @param  object           [in]  Object to remove, as resolved from handle.
 * @param  handle           [in]  Handle the object was resolved from.
 * @param  checkDestroyable [in]  Non-zero for C_DestroyObject: honor
 *                                CKA_DESTROYABLE and look in the owning
 *                                session's list too. That reads *object, which
 *                                is only safe inside an object call.
 * @return  WP11_OBJECT_ALREADY_REMOVED if the object was no longer linked, i.e.
 *          a concurrent caller already removed it; the caller must not free it.
 *          WP11_OBJECT_COPY_LEFT if checkDestroyable is set and the state in a
 *          copy of the stateful key can't be cleared, or not yet; the object is
 *          left in place and must not be freed.
 *          WP11_OBJECT_NOT_DESTROYABLE if checkDestroyable is set and the object
 *          has CKA_DESTROYABLE = CK_FALSE; the object is left in place and must
 *          not be freed.
 *          WP11_OBJECT_STILL_STORED if a store without a batch failed and still
 *          holds the object; it is left in place and must not be freed.
 *          -ve on a store failure after the object was unlinked.
 *          0 on success; the caller now owns the object and must free it.
 */
int WP11_Session_RemoveObjectByHandle(WP11_Session* session,
                                      WP11_Object* object,
                                      CK_OBJECT_HANDLE handle,
                                      int checkDestroyable)
{
    int ret = 0;
    int found = 0;
    int onToken = OBJ_HANDLE_ON_TOKEN(handle);
    WP11_Object** curr;
    WP11_Token* token = &session->slot->token;
    WP11_Session* owner = session;
    int id = 0;
#ifndef WOLFPKCS11_NO_STORE
    int storeRet = 0;
#endif

    /* The token lock guards every object list on the slot (session lists
     * included). Take it before touching any list or the object. Token objects
     * are shared across sessions, so two C_DestroyObject calls on the same
     * handle can both pass the lock-free WP11_Object_Find and reach here with
     * the same pointer; the loser must detect that the winner already unlinked
     * (and is about to free) the object and bail out without a second free.
     * By then the address may even belong to a newly created object, which
     * the handle comparison rejects. */
    WP11_Lock_LockRW(&token->lock);

    if (onToken) {
        /* Token objects live on the shared token list. */
        for (curr = &token->object; *curr != NULL; curr = &(*curr)->next) {
            if (*curr == object && (*curr)->handle == handle) {
                found = 1;
                break;
            }
        }
    }
    else {
        /* The caller's own list is checked first, without reading *object. */
        for (curr = &owner->object; *curr != NULL; curr = &(*curr)->next) {
            if (*curr == object && (*curr)->handle == handle) {
                found = 1;
                break;
            }
        }
        /* Only a destroy, inside an object call, removes another session's
         * object; object->session is cleared under this lock as it leaves. */
        if (!found && checkDestroyable && object->session != NULL &&
                object->session != session) {
            owner = object->session;
            for (curr = &owner->object; *curr != NULL; curr = &(*curr)->next) {
                if (*curr == object && (*curr)->handle == handle) {
                    found = 1;
                    break;
                }
            }
        }
#ifndef WOLFPKCS11_NSS
        /* Give cleanup back an object it added that logout then retired. */
        for (curr = &owner->retired; !found && !checkDestroyable &&
                *curr != NULL; curr = &(*curr)->next) {
            if (*curr == object) {
                *curr = object->next;
                object->next = NULL;
                object->session = NULL;
                WP11_Lock_UnlockRW(&token->lock);
                return 0;
            }
        }
#endif
    }

    if (!found) {
        WP11_Lock_UnlockRW(&token->lock);
        return WP11_OBJECT_ALREADY_REMOVED;
    }

    /* The object is confirmed linked, and therefore alive, so its fields may
     * now be read safely under the lock. Enforce CKA_DESTROYABLE here rather
     * than in the caller so the check cannot race a concurrent free. */
    if (checkDestroyable &&
            (wp11_Object_ListFlags(object) & WP11_FLAG_NOT_DESTROYABLE)) {
        WP11_Lock_UnlockRW(&token->lock);
        return WP11_OBJECT_NOT_DESTROYABLE;
    }

#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
    /* No other object may take over the state of a destroyed key. */
    if (checkDestroyable && onToken && wp11_Stateful_IsKey(object) &&
            wp11_Stateful_ClearCopies(object) != 0) {
        WP11_Lock_UnlockRW(&token->lock);
        return WP11_OBJECT_COPY_LEFT;
    }
#endif

    if (onToken) {
        WP11_Object* head = token->object;
        WP11_Object* moved = NULL;

    #if !defined(WOLFPKCS11_NO_STORE) && !defined(WP11_STORE_BATCH)
        /* An earlier destroy may still have to reach storage. */
        if (wp11_Slot_StoreReady(session->slot) != 0) {
            WP11_Lock_UnlockRW(&token->lock);
            return WP11_OBJECT_STILL_STORED;
        }
    #endif

        /* Store id of an object is its position counted from the end of the
         * list, so the head has the highest id. Walk to the object to remove
         * to get its id. */
        id = token->objCnt - 1;
        for (curr = &token->object; *curr != object; curr = &(*curr)->next)
            id--;
        *curr = object->next;
        token->objCnt--;
        /* Removing the object would shift the ids of every newer object down
         * by one, and each of them would have to be rewritten. Instead move
         * the head into the place of the removed object, so it takes the
         * removed object's id and is the only object rewritten. */
        if (object != head) {
            moved = head;
            if (curr != &head->next) {
                token->object = head->next;
                head->next = *curr;
                *curr = head;
            }
        }

    #ifndef WOLFPKCS11_NO_STORE
        /* Write the moved object under the freed id, and the token record,
         * before removing any record, so a pass that fails leaves the previous
         * records loadable, or puts them back without a batch. Only a store
         * with no room for the moved object has a record removed first
         * (wp11_Token_StoreMoved). The removed object's records go once the
         * pass wrote everything, while no other process can store. */
        token->storeUnstoreObj = object;
        token->storeUnstoreMoved = moved;
        token->storeUnstoreId = id;
        token->storeUnstoreRet = 0;
        token->storeUnstorePending = 1;
        storeRet = wp11_Slot_StoreSome(session->slot, (int)session->slotId,
            WP11_STORE_PASS_TOKEN, moved);
        token->storeUnstorePending = 0;
    #ifdef DEBUG_WOLFPKCS11
        if (storeRet != 0) {
            printf("Failed to store slot %d, ret: %d\n",
                (int)session->slotId, storeRet);
        }
    #endif
        if (token->storeUnstoreRet == WP11_OBJECT_STILL_STORED) {
            WP11_Lock_UnlockRW(&token->lock);
            return WP11_OBJECT_STILL_STORED;
        }
        if (storeRet != 0)
            ret = storeRet;
        else
            ret = token->storeUnstoreRet;
    #else
        (void)moved;
    #endif
    }
    else {
        owner->objCnt--;
        for (curr = &owner->object; *curr != NULL; curr = &(*curr)->next) {
            if (*curr == object) {
                *curr = object->next;
                break;
            }
        }
        object->session = NULL;
    }

    object->logoutCnt = session->slot->logoutCnt;
    object->removed = 1;
    WP11_Lock_UnlockRW(&token->lock);
    (void)id; /* set but not used with WOLFPKCS11_NO_STORE */
    return ret;
}

#ifdef DEBUG_WOLFPKCS11
/**
 * Test hook: call WP11_Session_RemoveObjectByHandle() with a stale handle.
 *
 * Models the C_DestroyObject race where the object a caller resolved from
 * staleHandle has been freed by another thread and its memory reused for the
 * live object liveHandle: the caller then holds liveHandle's pointer but
 * staleHandle. The removal must be refused. Exposed only in debug builds so a
 * white-box test can drive that state deterministically.
 *
 * @param  hSession     [in]  Session handle.
 * @param  liveHandle   [in]  Handle of a live object; supplies the pointer.
 * @param  staleHandle  [in]  Handle of an object that was already destroyed.
 * @return  BAD_FUNC_ARG when the session or live object is not found.
 *          Otherwise the WP11_Session_RemoveObjectByHandle() result. If that
 *          removed the live object, the object has also been freed.
 */
WP11_API int WP11_Test_RemoveObjectStale(CK_SESSION_HANDLE hSession,
    CK_OBJECT_HANDLE liveHandle, CK_OBJECT_HANDLE staleHandle)
{
    WP11_Session* session;
    WP11_Object* object;
    WP11_ObjectCalls* calls;
    int ret = BAD_FUNC_ARG;

    calls = WP11_Slot_ObjectCallEnter(hSession);
    if (WP11_Session_Get(hSession, &session) == 0 &&
            WP11_Object_Find(session, liveHandle, &object) == 0) {
        ret = WP11_Session_RemoveObjectByHandle(session, object, staleHandle,
                                                1);
        if (ret != WP11_OBJECT_ALREADY_REMOVED &&
                ret != WP11_OBJECT_NOT_DESTROYABLE &&
                ret != WP11_OBJECT_COPY_LEFT) {
            /* Removed: this caller now owns the object, as C_DestroyObject
             * would. */
            if (ret != WP11_OBJECT_STILL_STORED)
                WP11_Slot_DiscardObject(session->slot, object);
        }
    }
    WP11_Slot_ObjectCallLeave(calls);

    return ret;
}

/**
 * Test hook: set the id the next token or session object on a slot will get.
 *
 * Running out of object ids takes hundreds of millions of objects through the
 * public API, so a white-box test sets the counter close to the limit instead.
 * The value is not checked, so a test can also store an out of range token
 * counter and check that loading the token replaces it.
 *
 * @param  slotId     [in]  Slot id.
 * @param  onToken    [in]  Non-zero for the token object counter, zero for
 *                          the session object counter.
 * @param  nextObjId  [in]  Next object id.
 * @return  BAD_FUNC_ARG when the slot is not found.
 *          0 on success.
 */
WP11_API int WP11_Test_SetNextObjId(CK_SLOT_ID slotId, int onToken,
                                    int nextObjId)
{
    WP11_Slot* slot;

    if (WP11_Slot_Get(slotId, &slot) != 0)
        return BAD_FUNC_ARG;

    WP11_Lock_LockRW(&slot->token.lock);
    if (onToken)
        slot->token.nextObjId = nextObjId;
    else
        slot->nextSessObjId = nextObjId;
    WP11_Lock_UnlockRW(&slot->token.lock);

    return 0;
}

#ifndef WOLFPKCS11_NO_STORE
/**
 * Test hook: give an object a class and bind its key data to that class, as
 * older releases stored derived secret keys that had no class.
 *
 * @param  hSession  [in]  Session handle.
 * @param  hObject   [in]  Object handle.
 * @param  objClass  [in]  Class for the object.
 * @return  BAD_FUNC_ARG when the session or object is not found.
 *          Other -ve when the key data cannot be bound.
 *          0 on success.
 */
WP11_API int WP11_Test_SetObjectClass(CK_SESSION_HANDLE hSession,
    CK_OBJECT_HANDLE hObject, CK_OBJECT_CLASS objClass)
{
    int ret;
    WP11_Session* session;
    WP11_Object* object;

    if (WP11_Session_Get(hSession, &session) != 0 ||
            WP11_Object_Find(session, hObject, &object) != 0) {
        return BAD_FUNC_ARG;
    }

    if (object->lock != NULL)
        WP11_Lock_LockRW(object->lock);
    object->objClass = objClass;
    ret = wp11_Object_Encode(object, 0);
    if (object->lock != NULL)
        WP11_Lock_UnlockRW(object->lock);

    return ret;
}
#endif
#endif /* DEBUG_WOLFPKCS11 */

/**
 * Drop the session's reference to its operation key unless the operation
 * copied the key at init. Caller holds the slot lock for writing.
 *
 * @param  session    [in]  Session whose operation uses the key.
 * @param  symmetric  [in]  Whether the key is a secret key.
 */
static void wp11_Session_ClearActive(WP11_Session* session, int symmetric)
{
    if (!symmetric || wp11_mech_reads_key(session->mechanism))
        session->curr = NULL;
}

/**
 * Clear the running operations of the slot's sessions that use the object as
 * their key, as when it is freed or logout scrubs or retires it.
 * Caller holds the slot lock for writing.
 *
 * @param  slot    [in]  Slot whose sessions are scanned.
 * @param  object  [in]  Object whose key is going away.
 * @param  all     [in]  Whether to end every operation, not only those that
 *                       read the key on each call.
 */
static void wp11_Slot_ClearObjectOps(WP11_Slot* slot, WP11_Object* object,
                                     int all)
{
    WP11_Session* sess;
    int symmetric = !all && WP11_KeyType_IsSecret(object->type);

    for (sess = slot->session; sess != NULL; sess = sess->next) {
        if (sess->curr == object)
            wp11_Session_ClearActive(sess, symmetric);
    }
}

/**
 * Get the current object of the session - key for operation.
 *
 * WP11_Slot_DiscardObject() may clear session->curr from another session's
 * thread, holding the slot lock for write, so access it under the slot lock.
 *
 * @param  session  [in]   Session object.
 * @param  object   [out]  Key Object object.
 */
void WP11_Session_GetObject(WP11_Session* session, WP11_Object** object)
{
    *object = wp11_Session_ReleaseStaleOp(session);
#ifdef DEBUG_WOLFPKCS11
    if (wp11_GetObjectHook != NULL)
        wp11_GetObjectHook();
#endif
}

/**
 * Check whether a logout or destroy unlinked an object that no reload
 * replaced. Call with the slot lock held.
 *
 * @param  object  [in]  Object object.
 * @return  1 when the object was unlinked, 0 otherwise.
 */
static int wp11_Object_Unlinked(WP11_Object* object)
{
    return object->unlinked && !object->replaced;
}

/**
 * Set the current object on the session - key for operation.
 *
 * Writes session->curr under the slot lock; see WP11_Session_GetObject().
 *
 * @param  session  [in]  Session object.
 * @param  object   [in]  Key Object object.
 * @return  BAD_STATE_E when the key was scrubbed by a logout, or the object
 *          unlinked, after the init read it. No object is set then.
 *          0 on success.
 */
int WP11_Session_SetObject(WP11_Session* session, WP11_Object* object)
{
    int ended = 0;

    WP11_Lock_LockRO(&session->slot->lock);
    if (object != NULL) {
        ended = wp11_Object_Unlinked(object) ||
            WP11_Object_KeyState(object) != 0;
    }
    session->curr = ended ? NULL : object;
    session->authState = WP11_AUTH_NONE;
    if (!ended && object != NULL && WP11_Object_IsAlwaysAuth(object))
        session->authState = WP11_AUTH_NEEDED;
    WP11_Lock_UnlockRO(&session->slot->lock);

    return ended ? BAD_STATE_E : 0;
}

/**
 * Initialize a find operation for an object in the session or the token.
 *
 * @param  session  [in]  Session object.
 * @return  BAD_STATE_E when a find operation is already active on the session.
 *          0 on success.
 */
int WP11_Session_FindInit(WP11_Session* session)
{
    int ret = 0;

    if (session->find.state != WP11_FIND_STATE_NULL)
        ret = BAD_STATE_E;
    if (ret == 0) {
        session->find.found = (CK_OBJECT_HANDLE*)XMALLOC(
            WP11_FIND_MAX * sizeof(*session->find.found), NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
        if (session->find.found == NULL)
            ret = MEMORY_E;
    }
    if (ret == 0) {
        session->find.state = WP11_FIND_STATE_INIT;
        session->find.count = 0;
        session->find.curr = 0;
        session->find.capacity = WP11_FIND_MAX;
    }

    return ret;
}

/**
 * Get the session whose objects a find walks after those of sess: the caller's
 * first, or last for NSS, which returns the matches in reverse.
 *
 * @param  session  [in]  Session doing the find.
 * @param  sess     [in]  Session whose objects were walked last, or NULL to
 *                        start the walk.
 * @return  The next session, or NULL when all were walked.
 */
static WP11_Session* wp11_Session_FindNextSession(WP11_Session* session,
                                                  WP11_Session* sess)
{
    WP11_Session* next;

#ifndef WOLFPKCS11_NSS
    if (sess == NULL)
        return session;
    next = (sess == session) ? session->slot->session : sess->next;
    if (next == session)
        next = next->next;
#else
    if (sess == session)
        return NULL;
    next = (sess == NULL) ? session->slot->session : sess->next;
    if (next == session)
        next = next->next;
    if (next == NULL)
        next = session;
#endif
    return next;
}

/**
 * Find the next object of the application's sessions or on the token.
 *
 * @param  session  [in]  Session object.
 * @param  onToken  [in]  Whether to look on token.
 * @param  object   [in]  Last object found.
 * @return  The next object in session or token.
 */
static WP11_Object* wp11_Session_FindNext(WP11_Session* session, int onToken,
                                          WP11_Object* object, int userLoggedIn)
{
    WP11_Object* ret = NULL;
    WP11_Session* sess = NULL;

    while (ret == NULL) {
        if (object == NULL) {
            sess = wp11_Session_FindNextSession(session, NULL);
            ret = sess->object;
        }
        else if (object->next != NULL)
            ret = object->next;
        else if (!object->onToken)
            sess = object->session;
        else
            break;
        while (ret == NULL && sess != NULL) {
            sess = wp11_Session_FindNextSession(session, sess);
            if (sess != NULL)
                ret = sess->object;
            else if (onToken)
                ret = session->slot->token.object;
        }

        if (ret == NULL)
            break;

   #ifndef WOLFPKCS11_NO_STORE
        if (ret->encoded) {
            object = ret;
            ret = NULL;
            continue;
        }
   #endif

#ifndef WOLFPKCS11_NSS
        /* F-3835: a public session must not discover CKA_PRIVATE objects.
         * An empty user PIN does not waive this - the caller can still
         * authenticate with C_Login (empty PIN included). Skipped in NSS
         * mode, which operates as the internal crypto module without calling
         * C_Login and enumerates private keys (e.g. certutil) from a public
         * session - matching the by-handle WP11_Object_Find check below. */
        if ((wp11_Object_ListFlags(ret) & WP11_FLAG_PRIVATE) &&
                !userLoggedIn) {
            object = ret;
            ret = NULL;
        }
#else
        (void)userLoggedIn;
#endif
    }

    return ret;
}

/**
 * Store a match in the found list against the session.
 *
 * @param  session  [in]  Session object.
 * @param  object   [in]  Object object to store reference to.
 * @return  MEMORY_E when the found list cannot be grown.
 *          0 on success.
 */
static int wp11_Session_FindMatched(WP11_Session* session, WP11_Object* object)
{
    int ret = 0;

    if (session->find.count == session->find.capacity) {
        int capacity = session->find.capacity * 2;
        CK_OBJECT_HANDLE* found = (CK_OBJECT_HANDLE*)XREALLOC(
            session->find.found, capacity * sizeof(*found), NULL,
            DYNAMIC_TYPE_TMP_BUFFER);

        if (found == NULL)
            ret = MEMORY_E;
        else {
            session->find.found = found;
            session->find.capacity = capacity;
        }
    }
    if (ret == 0) {
        session->find.found[session->find.count++] = object->handle;
        session->find.state = WP11_FIND_STATE_FOUND;
    }

    return ret;
}

#ifdef DEBUG_WOLFPKCS11
static void (*wp11_findHook)(void) = NULL;

/**
 * Test hook: called by WP11_Session_Find once it has read the login state.
 *
 * @param  hook  [in]  Function to call, or NULL to remove the hook.
 */
WP11_API void WP11_Session_SetFindHook(void (*hook)(void))
{
    wp11_findHook = hook;
}
#endif

/**
 * Find objects on session or token with attributes matching template.
 *
 * @param  session    [in]  Session object.
 * @param  onToken    [in]  Whether to look on token.
 * @param  pTemplate  [in]  Array of attributes that must match.
 * @param  ulCount    [in]  Number of attributes in array.
 */
int WP11_Session_Find(WP11_Session* session, int onToken,
                      CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount)
{
    WP11_Object* obj = NULL;
    int ret = 0;
    int i;
    int userLoggedIn;
    CK_ATTRIBUTE* attr;

    /* Slot then token lock, held across the walk so logout cannot race it. */
    WP11_Lock_LockRO(&session->slot->lock);
    userLoggedIn = wp11_LoginStateIsUser(session->slot->token.loginState);
#ifdef DEBUG_WOLFPKCS11
    if (wp11_findHook != NULL)
        wp11_findHook();
#endif

    /* Session object lists change under the token lock too. */
    WP11_Lock_LockRO(&session->slot->token.lock);
    while (ret == 0 && (obj = wp11_Session_FindNext(session, onToken, obj,
                                                    userLoggedIn)) != NULL) {
        for (i = 0; i < (int)ulCount; i++) {
            attr = &pTemplate[i];
            if (!WP11_Object_MatchAttr(obj, attr->type, (byte*)attr->pValue,
                                                            attr->ulValueLen)) {
                break;
            }
        }

        if (i == (int)ulCount)
            ret = wp11_Session_FindMatched(session, obj);
    }
    WP11_Lock_UnlockRO(&session->slot->token.lock);
    WP11_Lock_UnlockRO(&session->slot->lock);

    return ret;
}

/**
 * Get the next object handle from list of objects identified during find
 * operation.
 *
 * @param  session  [in]   Session object.
 * @param  handle   [out]  Object handle.
 * @return  FIND_NO_MORE_E when all in the found list has been returned.
 *          0 on success.
 */
int WP11_Session_FindGet(WP11_Session* session, CK_OBJECT_HANDLE* handle)
{
    int ret = 0;

    if (session->find.curr == session->find.count)
        ret = FIND_NO_MORE_E;
    if (ret == 0) {
#ifdef WOLFPKCS11_NSS
        /* NSS relies on the latest object being found first */
        *handle = session->find.found[session->find.count - 1 -
                                      session->find.curr++];
#else
        *handle = session->find.found[session->find.curr++];
#endif
    }

    return ret;
}

/**
 * Finalize the find operation.
 *
 * @param  session  [in]  Session object.
 */
void WP11_Session_FindFinal(WP11_Session* session)
{
    if (session->find.found != NULL) {
        XFREE(session->find.found, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        session->find.found = NULL;
    }
    session->find.count = 0;
    session->find.curr = 0;
    session->find.capacity = 0;
    session->find.state = WP11_FIND_STATE_NULL;
}

/**
 * Check whether a find operation is active on the session.
 *
 * @param  session  [in]  Session object.
 * @return  1 when a find operation is active.
 *          0 when no find operation is active.
 */
int WP11_Session_IsFindActive(WP11_Session* session)
{
    return session->find.state != WP11_FIND_STATE_NULL;
}


/**
 * Free the object and the data it owns. Does not remove it from any list.
 *
 * @param  object  [in]  Object object.
 */
void WP11_Object_Free(WP11_Object* object)
{
    int certFreed = 0;

    if (object == NULL)
        return;
#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
    if (object->statefulBuf != NULL) {
        wc_ForceZero(object->statefulBuf, object->statefulBufLen);
        XFREE(object->statefulBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif
#ifdef WOLFPKCS11_TPM
    if (object->tpmKey != NULL) {
        wolfTPM2_UnloadHandle(&object->slot->tpmDev, &object->tpmKey->handle);
        /* Drop crypto callback references to the key being freed so the
         * callback cannot act on freed memory. */
    #ifndef NO_RSA
        if (object->slot->tpmCtx.rsaKey == (WOLFTPM2_KEY*)object->tpmKey)
            object->slot->tpmCtx.rsaKey = NULL;
        #ifdef WOLFSSL_KEY_GEN
        if (object->slot->tpmCtx.rsaKeyGen == object->tpmKey)
            object->slot->tpmCtx.rsaKeyGen = NULL;
        #endif
    #endif
    #ifdef HAVE_ECC
        #if defined(LIBWOLFTPM_VERSION_HEX) && LIBWOLFTPM_VERSION_HEX > 0x03009000
        if (object->slot->tpmCtx.ecdsaKey == object->tpmKey)
            object->slot->tpmCtx.ecdsaKey = NULL;
        #else
        if (object->slot->tpmCtx.eccKey == (WOLFTPM2_KEY*)object->tpmKey)
            object->slot->tpmCtx.eccKey = NULL;
        #endif
        if (object->slot->tpmCtx.ecdhKey == (WOLFTPM2_KEY*)object->tpmKey)
            object->slot->tpmCtx.ecdhKey = NULL;
    #endif
        XFREE(object->tpmKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif

    /* Release dynamic memory. */
    if (object->label != NULL)
        XFREE(object->label, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (object->keyId != NULL)
        XFREE(object->keyId, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (object->issuer != NULL)
        XFREE(object->issuer, NULL, DYNAMIC_TYPE_CERT);
    if (object->serial != NULL)
        XFREE(object->serial, NULL, DYNAMIC_TYPE_CERT);
    if (object->subject != NULL)
        XFREE(object->subject, NULL, DYNAMIC_TYPE_CERT);
#ifdef WOLFPKCS11_NSS
    if (object->email != NULL)
        XFREE(object->email, NULL, DYNAMIC_TYPE_CERT);
#endif
    if (object->attrTmpl != NULL)
        XFREE(object->attrTmpl, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (object->objClass == CKO_CERTIFICATE) {
        XFREE(object->data.cert.data, NULL, DYNAMIC_TYPE_CERT);
        certFreed = 1;
    }
    else if (object->objClass == CKO_DATA) {
        /* A data object's value may hold keying material, so clear each
         * payload buffer before releasing it. */
        if (object->data.genericData.data != NULL)
            wc_ForceZero(object->data.genericData.data,
                         object->data.genericData.dataLen);
        XFREE(object->data.genericData.data, NULL, DYNAMIC_TYPE_CERT);
        if (object->data.genericData.application != NULL)
            wc_ForceZero(object->data.genericData.application,
                         object->data.genericData.applicationLen);
        XFREE(object->data.genericData.application, NULL, DYNAMIC_TYPE_CERT);
        if (object->data.genericData.objectId != NULL)
            wc_ForceZero(object->data.genericData.objectId,
                         object->data.genericData.objectIdLen);
        XFREE(object->data.genericData.objectId, NULL, DYNAMIC_TYPE_CERT);
    }
    else {
    #ifndef NO_RSA
        if (object->type == CKK_RSA && object->data.rsaKey != NULL) {
            wc_FreeRsaKey(object->data.rsaKey);
            XFREE(object->data.rsaKey, NULL, DYNAMIC_TYPE_RSA);
            object->data.rsaKey = NULL;
        }
    #endif
    #ifdef HAVE_ECC
        if (object->type == CKK_EC && object->data.ecKey != NULL) {
            wc_ecc_free(object->data.ecKey);
            XFREE(object->data.ecKey, NULL, DYNAMIC_TYPE_ECC);
            object->data.ecKey = NULL;
        }
    #endif
    #ifdef WOLFPKCS11_MLDSA
        if (object->type == CKK_ML_DSA && object->data.mldsaKey != NULL) {
            wc_MlDsaKey_Free(object->data.mldsaKey);
            XFREE(object->data.mldsaKey, NULL, DYNAMIC_TYPE_MLDSA);
            object->data.mldsaKey = NULL;
        }
    #endif
    #ifndef NO_DH
        if (object->type == CKK_DH && object->data.dhKey != NULL) {
            word32 zeroLen = object->data.dhKey->len;
            wc_FreeDhKey(&object->data.dhKey->params);
            /* Clamp to the fixed buffer as a backstop against a length
             * recorded larger than the buffer. */
            if (zeroLen > sizeof(object->data.dhKey->key))
                zeroLen = (word32)sizeof(object->data.dhKey->key);
            wc_ForceZero(object->data.dhKey->key, zeroLen);
            XFREE(object->data.dhKey, NULL, DYNAMIC_TYPE_DH);
            object->data.dhKey = NULL;
        }
    #endif
    #ifdef WOLFPKCS11_MLKEM
        if (object->type == CKK_ML_KEM && object->data.mlKemKey != NULL) {
        #ifndef WOLFPKCS11_NO_STORE
            if (!object->encoded)
        #endif
                wc_MlKemKey_Free(object->data.mlKemKey);
            XFREE(object->data.mlKemKey, NULL, DYNAMIC_TYPE_KEY);
            object->data.mlKemKey = NULL;
        }
    #endif
    #ifdef WOLFPKCS11_LMS
        if (object->type == CKK_HSS && object->data.lmsKey != NULL) {
        #ifndef WOLFPKCS11_NO_STORE
            if (!object->encoded)
        #endif
                wc_LmsKey_Free(object->data.lmsKey);
            XFREE(object->data.lmsKey, NULL, DYNAMIC_TYPE_KEY);
            object->data.lmsKey = NULL;
        }
    #endif
    #ifdef WOLFPKCS11_XMSS
        if ((object->type == CKK_XMSS || object->type == CKK_XMSSMT) &&
                object->data.xmssKey != NULL) {
        #ifndef WOLFPKCS11_NO_STORE
            if (!object->encoded)
        #endif
                wc_XmssKey_Free(object->data.xmssKey);
            XFREE(object->data.xmssKey, NULL, DYNAMIC_TYPE_KEY);
            object->data.xmssKey = NULL;
        }
    #endif
        if (WP11_KeyType_IsSecret(object->type) &&
                object->data.symmKey != NULL) {
            word32 zeroLen = object->data.symmKey->len;
            /* Clamp to the fixed buffer as a backstop against a length
             * recorded larger than the buffer. */
            if (zeroLen > sizeof(object->data.symmKey->data))
                zeroLen = (word32)sizeof(object->data.symmKey->data);
            wc_ForceZero(object->data.symmKey->data, zeroLen);
            XFREE(object->data.symmKey, NULL, DYNAMIC_TYPE_AES);
            object->data.symmKey = NULL;
        }
    }

#ifndef WOLFPKCS11_NO_STORE
    if (object->keyData != NULL && certFreed == 0)
        XFREE(object->keyData, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#else
    (void)certFreed;
#endif

    if (wp11_Object_HasOwnLock(object)) {
        WP11_Lock_Free(object->lock);
        XFREE(object->lock, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    /* Dispose of object. */
    XFREE(object, NULL, DYNAMIC_TYPE_TMP_BUFFER);
}

/**
 * Get the object's handle.
 *
 * @param  object  [in]  Object object.
 * @return  Object's handle.
 */
CK_OBJECT_HANDLE WP11_Object_GetHandle(WP11_Object* object)
{
    return object->handle;
}

/**
 * Check whether the object is stored on the token.
 *
 * @param  object  [in]  Object object.
 * @return  1 when object is on token.
 *          0 when object is a session object.
 */
int WP11_Object_OnToken(WP11_Object* object)
{
    return object->onToken;
}

#if !defined(WOLFPKCS11_NO_STORE) && defined(WP11_STORE_BATCH)
/**
 * Copy the fields of a token that loading it sets. The locks and random number
 * generator of the destination are left alone.
 *
 * @param  dst  [in]  Token copied to.
 * @param  src  [in]  Token copied from.
 */
static void wp11_Token_CopyLoaded(WP11_Token* dst, const WP11_Token* src)
{
    XMEMCPY(dst->label, src->label, sizeof(dst->label));
    dst->state = src->state;
    XMEMCPY(dst->soPin, src->soPin, sizeof(dst->soPin));
    dst->soPinLen = src->soPinLen;
    XMEMCPY(dst->soPinSeed, src->soPinSeed, sizeof(dst->soPinSeed));
    dst->soFailedLogin = src->soFailedLogin;
    dst->soLastFailedLogin = src->soLastFailedLogin;
    dst->soFailLoginTimeout = src->soFailLoginTimeout;
    XMEMCPY(dst->userPin, src->userPin, sizeof(dst->userPin));
    dst->userPinLen = src->userPinLen;
    XMEMCPY(dst->userPinSeed, src->userPinSeed, sizeof(dst->userPinSeed));
    dst->userFailedLogin = src->userFailedLogin;
    dst->userLastFailedLogin = src->userLastFailedLogin;
    dst->userFailLoginTimeout = src->userFailLoginTimeout;
    XMEMCPY(dst->seed, src->seed, sizeof(dst->seed));
    XMEMCPY(dst->key, src->key, sizeof(dst->key));
    dst->object = src->object;
    dst->objCnt = src->objCnt;
    dst->tokenFlags = src->tokenFlags;
    dst->nextObjId = src->nextObjId;
    dst->userPinEmpty = src->userPinEmpty;
    dst->storeGen = src->storeGen;
    dst->storeGenKnown = src->storeGenKnown;
    dst->storeSoFailBase = src->storeSoFailBase;
    dst->storeUserFailBase = src->storeUserFailBase;
    XMEMCPY(dst->soKeySeed, src->soKeySeed, sizeof(dst->soKeySeed));
    XMEMCPY(dst->soKek, src->soKek, sizeof(dst->soKek));
    XMEMCPY(dst->pubKey, src->pubKey, sizeof(dst->pubKey));
    XMEMCPY(dst->pubByUser, src->pubByUser, sizeof(dst->pubByUser));
    XMEMCPY(dst->pubBySo, src->pubBySo, sizeof(dst->pubBySo));
    dst->pubKeyStored = src->pubKeyStored;
    dst->userPinSetEmpty = src->userPinSetEmpty;
}

/**
 * Check whether another process has committed a store pass since this
 * process loaded the token. Caller holds the token lock for writing.
 *
 * @param  slot  [in]  Slot object.
 * @return  1 when the token is out of date, 0 when it is current.
 * @return  Negative value when a committed pass cannot be finished, or the
 *          count of passes read at load cannot be read now.
 */
static int wp11_Slot_TokenStale(WP11_Slot* slot)
{
    int ret = 0;
    WP11_Token* token = &slot->token;
    WP11_Slot* held = NULL;
    word64 gen = 0;

    if (!token->storeStale && !token->storeGenAdopt) {
        ret = wolfPKCS11_StoreBatchCheck((int)slot->id, &held);
        if (ret == 0 && wolfPKCS11_StoreBatchHeldGen(held, &gen, NULL) != 0) {
            if (held != NULL && token->storeGenKnown)
                ret = READ_ONLY_E;
        }
        else if (ret == 0 && wp11_Token_GenMoved(token, gen)) {
            token->storeStale = 1;
        }
        wolfPKCS11_StoreBatchRelease(held);
    }
    if (ret == 0)
        ret = token->storeStale;
    return ret;
}

/**
 * Merge one failed login count of this process into the stored one: the
 * failures since this process last read or stored the count are added.
 *
 * @param  stored  [in]  Count on storage.
 * @param  local   [in]  Count in this process.
 * @param  base    [in]  Count this process last read or stored.
 * @param  max     [in]  Count that locks the PIN.
 * @return  Merged count.
 */
static int wp11_FailedLoginMerge(int stored, int local, int base, int max)
{
    int cnt;

    /* A PIN locked on storage stays locked. */
    if (stored >= max)
        return stored;
    cnt = stored + local - base;
    if (cnt < 0)
        cnt = 0;
    return (cnt > max) ? max : cnt;
}

/**
 * Keep one failed login count of this process across a reload.
 *
 * @param  failed       [in,out]  Count as loaded, then as kept.
 * @param  last         [in,out]  Time of the last failed login.
 * @param  timeout      [in,out]  Lockout timeout.
 * @param  prevFailed   [in]      Count in this process.
 * @param  prevLast     [in]      Time of this process's last failed login.
 * @param  prevTimeout  [in]      Lockout timeout in this process.
 * @param  base         [in]      Count this process last read or stored.
 * @param  newBase      [out]     Count read, as the base of the next merge.
 * @param  max          [in]      Count that locks the PIN.
 * @param  lockTime     [in]      Timeout a new lockout adds.
 * @param  now          [in]      Current time, or 0 when not known.
 */
static void wp11_FailedLoginKeep(int* failed, time_t* last, time_t* timeout,
                                 int prevFailed, time_t prevLast,
                                 time_t prevTimeout, int base, int* newBase,
                                 int max, time_t lockTime, time_t now)
{
    int stored = *failed;

#ifndef WOLFPKCS11_NO_TIME
    /* An expired lockout counts from zero, as a login check resets it. */
    if (now != 0 && stored >= max && *last + *timeout < now) {
        stored = 0;
        if (base >= max)
            base = 0;
    }
#endif
    *newBase = stored;
    *failed = wp11_FailedLoginMerge(stored, prevFailed, base, max);
    if (stored < max && (prevFailed < base || prevLast > *last)) {
        *last = prevLast;
        *timeout = prevTimeout;
    }
#ifndef WOLFPKCS11_NO_TIME
    /* Neither process locked the PIN, so the lockout starts here. */
    if (now != 0 && *failed == max && stored < max && prevFailed < max) {
        *last = now;
        *timeout += lockTime;
    }
#else
    (void)lockTime;
    (void)now;
#endif
}

/**
 * Keep the failed logins this process has not stored yet: those since its
 * last store are added to the stored count, or its reset by a login is kept.
 * Counts for a PIN another process changed are dropped. Caller holds the
 * token lock for writing.
 *
 * @param  token  [in]  Token as loaded.
 * @param  prev   [in]  Token as it was before loading.
 */
static void wp11_Token_KeepFailedLogins(WP11_Token* token, WP11_Token* prev)
{
    time_t now = 0;

#ifndef WOLFPKCS11_NO_TIME
    if (wc_GetTime(&now, sizeof(now)) != 0)
        now = 0;
#endif
    if (!wp11_Token_SoPinChanged(token, prev)) {
        wp11_FailedLoginKeep(&token->soFailedLogin, &token->soLastFailedLogin,
            &token->soFailLoginTimeout, prev->soFailedLogin,
            prev->soLastFailedLogin, prev->soFailLoginTimeout,
            prev->storeSoFailBase, &token->storeSoFailBase,
            WP11_MAX_LOGIN_FAILS_SO, WP11_SO_LOGIN_FAIL_TIMEOUT, now);
    }
    if (!wp11_Token_UserPinChanged(token, prev)) {
        wp11_FailedLoginKeep(&token->userFailedLogin,
            &token->userLastFailedLogin, &token->userFailLoginTimeout,
            prev->userFailedLogin, prev->userLastFailedLogin,
            prev->userFailLoginTimeout, prev->storeUserFailBase,
            &token->storeUserFailBase, WP11_MAX_LOGIN_FAILS_USER,
            WP11_USER_LOGIN_FAIL_TIMEOUT, now);
    }
    token->storeLoginDirty = 1;
}

/**
 * Find the token object with a handle, starting after the last one found as
 * the objects of a token loaded again are in the same order.
 *
 * @param  token   [in]      Token as loaded.
 * @param  handle  [in]      Object handle.
 * @param  from    [in,out]  Last object found. Updated when found.
 * @return  Object with the handle, or NULL when not found.
 */
static WP11_Object* wp11_Token_FindHandle(WP11_Token* token,
                                          CK_OBJECT_HANDLE handle,
                                          WP11_Object** from)
{
    WP11_Object* start = (*from != NULL) ? (*from)->next : NULL;
    WP11_Object* object;

    if (start == NULL)
        start = token->object;
    object = start;
    while (object != NULL) {
        if (object->handle == handle) {
            *from = object;
            return object;
        }
        object = object->next;
        if (object == NULL)
            object = token->object;
        if (object == start)
            break;
    }
    return NULL;
}

#ifdef WOLFSSL_HAVE_PRF
/**
 * Give the object loaded again the TLS 1.2 key material tie of the object it
 * replaces, which is not stored. Caller holds the token lock for writing.
 *
 * @param  object  [in]  Object loaded again.
 * @param  old     [in]  Object loaded before.
 */
static void wp11_Object_KeepTlsKeyMat(WP11_Object* object,
                                      const WP11_Object* old)
{
    object->tlsKeyMat = old->tlsKeyMat;
    /* Derives running on the old object end on it, so the sizes stay tied. */
    if (old->tlsKeyMat.running > 0)
        object->tlsKeyMat.used = 1;
    object->tlsKeyMat.running = 0;
}
#endif

/**
 * Load the token again in place. Caller holds no slot or token lock.
 *
 * @param  slot   [in]  Slot object.
 * @param  force  [in]  Load it even when no other process has stored since.
 * @return  0 when the token is current.
 * @return  BAD_STATE_E when the token holds changes that are not stored.
 * @return  Other value when loading the token failed. The token is left as it
 *          was.
 */
static int wp11_Slot_Reload(WP11_Slot* slot, int force)
{
    int ret = 0;
    WP11_Token* token = &slot->token;
    WP11_Token* prev = NULL;
    WP11_Object* object;
    WP11_Object* next;
    WP11_Object* cur;
    WP11_Object* from = NULL;
    int user;
    int logout = 0;
    int dropKey;
    int endUser;
    int keep = WP11_KEEP_NONE;
    int soReset;

    WP11_Lock_LockRW(&slot->lock);
    WP11_Lock_LockRW(&token->lock);
    /* A token not set up when this process loaded it may be by now. */
    if (!force)
        ret = wp11_Slot_TokenStale(slot);
    if (!force && ret <= 0) {
        WP11_Lock_UnlockRW(&token->lock);
        WP11_Lock_UnlockRW(&slot->lock);
        return ret;
    }
    ret = 0;
    if (token->storeDirty)
        ret = BAD_STATE_E;
#ifndef WOLFPKCS11_NO_ENV
    /* With storage turned off there is nothing to load. */
    if (XGETENV("WOLFPKCS11_NO_STORE") != NULL)
        ret = BAD_STATE_E;
#endif
    if (ret == 0) {
        prev = (WP11_Token*)XMALLOC(sizeof(*prev), NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
        if (prev == NULL)
            ret = MEMORY_E;
    }
    if (ret == 0) {
        XMEMSET(prev, 0, sizeof(*prev));
        wp11_Token_CopyLoaded(prev, token);
        prev->storeLoginDirty = token->storeLoginDirty;
        token->object = NULL;
        token->objCnt = 0;
        token->tokenFlags = 0;
        token->storeGenKnown = 0;
        token->state = WP11_TOKEN_STATE_UNKNOWN;
        ret = wp11_Token_Load(slot, (int)slot->id, token, prev);
        if (ret != 0) {
            for (object = token->object; object != NULL; object = next) {
                next = object->next;
                WP11_Object_Free(object);
            }
            wp11_Token_CopyLoaded(token, prev);
        }
    }
    if (ret == 0) {
        user = wp11_LoginStateIsUser(token->loginState);
        /* The SO PIN or SO key seed changed in storage. */
        soReset = wp11_Token_SoPinChanged(token, prev) ||
            (wp11_KeyBufSet(prev->soKek, sizeof(prev->soKek)) &&
             !wp11_KeyBufSet(token->soKek, sizeof(token->soKek)));
        if (user)
            logout = wp11_Token_UserPinChanged(token, prev);
        else if (token->loginState == WP11_APP_STATE_RW_SO)
            logout = soReset;
        /* The key is unchanged, so decode the objects as a login does. A
         * login decodes again what fails here. */
        if (user && !logout)
            wp11_Token_DecodeObjects(token, 1);
        for (object = token->object; !user && !logout &&
                token->loginState == WP11_APP_STATE_RW_SO && object != NULL;
                object = object->next) {
            if (object->pubKeyRec && object->undecoded &&
                    wp11_Object_Decode(object) != 0) {
                object->undecoded = 1;
            }
        }
        /* Without a login the key is the empty PIN's, if the PIN still is. */
        dropKey = !user && token->userPinEmpty != 1 &&
            wp11_Token_UserPinChanged(token, prev) &&
            (wp11_Token_KeySet(prev) || wp11_Token_PubKeySet(prev) ||
             (token->tokenFlags & WP11_TOKEN_FLAG_USER_PIN_SET) != 0);
        if (dropKey) {
            wc_ForceZero(token->key, sizeof(token->key));
            if (token->loginState != WP11_APP_STATE_RW_SO)
                wc_ForceZero(token->pubKey, sizeof(token->pubKey));
            /* A token reset elsewhere has its user copy under the zero key. */
            wp11_Token_PubKeyLoad(token);
            if (token->loginState == WP11_APP_STATE_RW_SO && !logout &&
                    wp11_Token_PubKeySet(token)) {
                keep = WP11_KEEP_PUB;
            }
            slot->logoutCnt++;
            slot->userLogoutCnt++;
            wp11_Slot_EndReplaced(slot, keep);
            wp11_Slot_EndDiscarded(slot, keep);
        }
        endUser = dropKey || (logout && user);
        /* Operations using an object loaded before finish with it, unless
         * its key was decoded under a key dropped here. */
        for (object = prev->object; object != NULL; object = next) {
            next = object->next;
            cur = wp11_Token_FindHandle(token, object->handle, &from);
        #ifdef WOLFSSL_HAVE_PRF
            if (cur != NULL)
                wp11_Object_KeepTlsKeyMat(cur, object);
        #endif
            if (endUser && wp11_Object_DropEnds(object, keep)) {
                wp11_Slot_ClearObjectOps(slot, object, 1);
                if (wp11_Object_IsEncrypted(object) && !object->encoded)
                    wp11_Object_Scrub(object);
            }
            /* Another process destroyed it; an SO logged out here ends all. */
            if (cur == NULL) {
                wp11_Slot_ClearObjectOps(slot, object, logout && !user);
                wp11_Slot_EndReplacedHandle(slot, object->handle,
                                            logout && !user);
            }
            object->replaced = cur != NULL &&
                !(endUser && wp11_Object_DropEnds(object, keep));
            wp11_Slot_UnlinkObject(slot, object, &slot->discarded);
        }
    #ifndef WOLFPKCS11_NSS
        if (dropKey)
            wp11_Slot_RetirePrivateSessionObjects(slot);
    #endif
        if (prev->storeLoginDirty)
            wp11_Token_KeepFailedLogins(token, prev);
        else
            token->storeLoginDirty = 0;
        token->storeStale = 0;
        token->storePurge = 0;
        token->storeGenAdopt = 0;
        token->storeReset = 0;
        if (logout) {
            /* Unless decoded under an empty PIN, the objects just loaded hold
             * only their stored ciphertext. */
            for (object = token->object; token->userPinEmpty != 1 &&
                    object != NULL; object = object->next) {
                if (wp11_Object_IsEncrypted(object))
                    object->encoded = 1;
            }
            /* Destroyed keys end, as do the user's copies under the old PIN. */
            if (user)
                wp11_Slot_EndReplaced(slot, WP11_KEEP_NONE);
            wp11_Slot_EndDiscarded(slot, WP11_KEEP_NONE);
            wp11_Slot_LogoutLocked(slot);
        }
        wp11_Slot_FreeUnlinkedObjects(slot);
        if (soReset)
            slot->soPinCnt++;
    }
    WP11_Lock_UnlockRW(&token->lock);
    WP11_Lock_UnlockRW(&slot->lock);
    if (prev != NULL) {
        wc_ForceZero(prev, sizeof(*prev));
        XFREE(prev, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    return ret;
}
#endif

/**
 * Load the token again when another process has committed a store pass since
 * this process loaded it, so this process changes the current token.
 *
 * @param  slot  [in]  Slot object.
 * @return  0 when the token is current.
 * @return  BAD_STATE_E when the token is out of date and holds changes that
 *          are not stored.
 * @return  Other value when loading the token failed. The token is left as it
 *          was.
 */
int WP11_Slot_Refresh(WP11_Slot* slot)
{
#if !defined(WOLFPKCS11_NO_STORE) && defined(WP11_STORE_BATCH)
    return wp11_Slot_Reload(slot, 0);
#else
    (void)slot;
    return 0;
#endif
}

/**
 * Load the token again to drop changes in memory that were never stored.
 *
 * @param  slot  [in]  Slot object.
 * @return  0 when the token was loaded again.
 * @return  BAD_STATE_E when the token holds earlier changes that are not
 *          stored, or cannot be loaded again with this store.
 * @return  Other value when loading the token failed.
 */
int WP11_Slot_Revert(WP11_Slot* slot)
{
#if !defined(WOLFPKCS11_NO_STORE) && defined(WP11_STORE_BATCH)
    return wp11_Slot_Reload(slot, 1);
#else
    (void)slot;
    return BAD_STATE_E;
#endif
}

/**
 * Check whether the token is out of date and holds changes that are not
 * stored, so it cannot be changed until the library is initialized again.
 *
 * @param  slot  [in]  Slot object.
 * @return  1 when the token cannot be changed, 0 otherwise.
 */
int WP11_Slot_IsWriteProtected(WP11_Slot* slot)
{
    int ret = 0;
#if !defined(WOLFPKCS11_NO_STORE) && defined(WP11_STORE_BATCH)
    /* A token reset frees and creates the token lock under the slot lock. */
    WP11_Lock_LockRO(&slot->lock);
    WP11_Lock_LockRO(&slot->token.lock);
    ret = slot->token.storeStale && slot->token.storeDirty;
    WP11_Lock_UnlockRO(&slot->token.lock);
    WP11_Lock_UnlockRO(&slot->lock);
#else
    (void)slot;
#endif
    return ret;
}

/**
 * Get the return code for a refresh of the token or a store pass that
 * failed.
 *
 * @param  slot  [in]  Slot object.
 * @param  ret   [in]  Result of the refresh or the pass.
 * @return  CKR_OK when ret is 0.
 *          CKR_TOKEN_WRITE_PROTECTED when the token cannot be changed until
 *          the library is initialized again.
 *          CKR_FUNCTION_FAILED otherwise.
 */
CK_RV WP11_Slot_StaleRv(WP11_Slot* slot, int ret)
{
    if (ret == 0)
        return CKR_OK;
    if (ret == BAD_STATE_E && WP11_Slot_IsWriteProtected(slot))
        return CKR_TOKEN_WRITE_PROTECTED;
    if (ret == MEMORY_E)
        return CKR_HOST_MEMORY;
    return CKR_FUNCTION_FAILED;
}

/**
 * Find a token object by its handle, whether or not the session may use it.
 *
 * @param  slot    [in]   Slot object.
 * @param  handle  [in]   Handle of the object.
 * @param  object  [out]  Object found.
 * @return  0 when found.
 *          BAD_FUNC_ARG when no token object has the handle.
 */
int WP11_Slot_FindTokenObject(WP11_Slot* slot, CK_OBJECT_HANDLE handle,
                              WP11_Object** object)
{
    int ret = BAD_FUNC_ARG;
    WP11_Object* obj;

    WP11_Lock_LockRO(&slot->token.lock);
    for (obj = slot->token.object; obj != NULL; obj = obj->next) {
        if (obj->handle == handle) {
            *object = obj;
            ret = 0;
            break;
        }
    }
    WP11_Lock_UnlockRO(&slot->token.lock);
    return ret;
}

/**
 * Mark the token of a token object as changed in memory and not yet stored,
 * so the next store pass writes everything.
 *
 * @param  object  [in]  Object object.
 */
void WP11_Object_MarkDirty(WP11_Object* object)
{
#ifndef WOLFPKCS11_NO_STORE
    WP11_Slot* slot = object->slot;

    if (!object->onToken || slot == NULL)
        return;

    WP11_Lock_LockRW(&slot->token.lock);
    slot->token.storeDirty = 1;
    WP11_Lock_UnlockRW(&slot->token.lock);
#else
    (void)object;
#endif
}

/**
 * Write a token object to storage after its attributes have changed.
 * Only the object's own records are written. Session objects are not stored.
 * The change is already live, so a failed write leaves the token marked for a
 * full store by a later pass, unless the token is out of date.
 *
 * @param  object  [in]  Object object.
 * @return  0 when written, or when a failed write is left for a later pass.
 * @return  BAD_STATE_E when the token is out of date and nothing is written.
 * @return  WP11_OBJECT_ALREADY_REMOVED when the object is no longer on the
 *          token, as after a destroy or a reload of the token.
 */
int WP11_Object_Persist(WP11_Object* object)
{
    int ret = 0;
#ifndef WOLFPKCS11_NO_STORE
    WP11_Slot* slot = object->slot;
    WP11_Token* token;
    WP11_Object* curr;

    if (!object->onToken || slot == NULL)
        return 0;

    token = &slot->token;
    WP11_Lock_LockRW(&token->lock);
    /* The object may have been destroyed by another session. */
    for (curr = token->object; curr != NULL; curr = curr->next) {
        if (curr == object)
            break;
    }
    if (curr != NULL) {
        ret = wp11_Slot_StoreSome(slot, (int)slot->id, WP11_STORE_PASS_OBJECT,
            object);
    #ifdef DEBUG_WOLFPKCS11
        if (ret != 0) {
            printf("Failed to store changed object, slot %d, ret: %d\n",
                (int)slot->id, ret);
        }
    #endif
        if (ret != 0 && !token->storeStale)
            ret = 0;
    }
    else {
        ret = WP11_OBJECT_ALREADY_REMOVED;
    }
    WP11_Lock_UnlockRW(&token->lock);
#else
    (void)object;
#endif
    return ret;
}

/**
 * Check whether a key type is a secret key type, holding its value in
 * symmKey.
 *
 * @param  type  [in]  Key type.
 * @return  1 when the key type is a secret key type.
 *          0 otherwise.
 */
int WP11_KeyType_IsSecret(CK_KEY_TYPE type)
{
    return type == CKK_AES || type == CKK_GENERIC_SECRET || type == CKK_HKDF;
}

/**
 * Get the object's type - for example the key type.
 *
 * @param  object  [in]  Object object.
 * @return  Object's type.
 */
CK_KEY_TYPE WP11_Object_GetType(WP11_Object* object)
{
    return object->type;
}

/**
 * Get the slot the object belongs to.
 *
 * @param  object  [in]  Object object.
 * @return  Slot of the object.
 */
WP11_Slot* WP11_Object_GetSlot(WP11_Object* object)
{
    return object->slot;
}

/* Call with the object lock held when the object has one. */
static int wp11_Object_KeyStateLocked(WP11_Object* object)
{
#ifndef WOLFPKCS11_NO_STORE
    if (object->encoded || object->undecoded)
        return BAD_STATE_E;
#ifndef WOLFPKCS11_NSS
    /* A logout since its removal ended the use of a private token key. */
    if (object->onToken && object->removed &&
            (object->opFlag & WP11_FLAG_PRIVATE) &&
            object->logoutCnt != object->slot->logoutCnt)
        return BAD_STATE_E;
#endif
#else
    (void)object;
#endif
    return 0;
}

/**
 * Check that the key value of an object is decoded and can be used.
 *
 * @param  object  [in]  Object object.
 * @return  BAD_STATE_E when the key value is not decoded.
 *          0 otherwise.
 */
int WP11_Object_KeyState(WP11_Object* object)
{
    int ret;

    if (object->lock != NULL)
        WP11_Lock_LockRO(object->lock);
    ret = wp11_Object_KeyStateLocked(object);
    if (object->lock != NULL)
        WP11_Lock_UnlockRO(object->lock);

    return ret;
}

/**
 * Get the object's devId.
 *
 * @param  object  [in]  Object object.
 * @return  Object's devId.
 */
CK_ULONG WP11_Object_GetDevId(WP11_Object* object)
{
    return (CK_ULONG)object->devId;
}

/**
 * Get the object's class.
 *
 * @param  object  [in]  Object object.
 * @return  Object's class.
 */
CK_OBJECT_CLASS WP11_Object_GetClass(WP11_Object* object)
{
    return object->objClass;
}

/**
 * Check whether the object is copyable.
 *
 * Reads the underlying WP11_FLAG_NOT_COPYABLE bit directly so the result is
 * not affected by the WOLFPKCS11_LEGACY_COPYABLE_FALSE_DEFAULT macro that
 * controls the C_GetAttributeValue view.
 *
 * @param  object  [in]  Object object.
 * @return  1 when copyable, 0 when not.
 */
int WP11_Object_IsCopyable(WP11_Object* object)
{
    return (wp11_Object_Flags(object) & WP11_FLAG_NOT_COPYABLE) == 0;
}

/**
 * Check whether the object is destroyable.
 *
 * @param  object  [in]  Object object.
 * @return  1 when destroyable, 0 when not.
 */
int WP11_Object_IsDestroyable(WP11_Object* object)
{
    return (wp11_Object_Flags(object) & WP11_FLAG_NOT_DESTROYABLE) == 0;
}

/**
 * Check whether the object is modifiable.
 *
 * PKCS#11 v2.40 sec 4.4.1: CKA_MODIFIABLE defaults to CK_TRUE; clear flag
 * means modifiable.
 *
 * @param  object  [in]  Object object.
 * @return  1 when modifiable, 0 when not.
 */
int WP11_Object_IsModifiable(WP11_Object* object)
{
    return (wp11_Object_Flags(object) & WP11_FLAG_NOT_MODIFIABLE) == 0;
}

/**
 * Get the flags of the object.
 *
 * @param  object  [in]  Object object.
 * @return  WP11_FLAG_* bits of the object.
 */
word32 WP11_Object_GetFlags(WP11_Object* object)
{
    return wp11_Object_Flags(object);
}

/**
 * Return whether a key needs a context-specific login for each use. Only a
 * private key has CKA_ALWAYS_AUTHENTICATE.
 *
 * @param  object  [in]  Object.
 * @return  1 when each use must be authenticated.
 *          0 otherwise.
 */
int WP11_Object_IsAlwaysAuth(WP11_Object* object)
{
    return WP11_Object_GetClass(object) == CKO_PRIVATE_KEY &&
           (WP11_Object_GetFlags(object) & WP11_FLAG_ALWAYS_AUTHENTICATE) != 0;
}

#if !defined(NO_RSA) || defined(HAVE_ECC)
/**
 * Set the multi-precision integer from the data.
 *
 * @param  mpi   [in]  Multi-precision integer.
 * @param  data  [in]  Big-endian encoding of number.
 * @param  len   [in]  Length in bytes.
 * @return  -ve on failure.
 *          0 on success.
 */
static int SetMPI(mp_int* mpi, unsigned char* data, int len)
{
    int ret = 0;

    if (data != NULL) {
        ret = mp_init(mpi);
        if (ret == 0)
            ret = mp_read_unsigned_bin(mpi, data, len);
    }

    return ret;
}
#endif

#ifndef NO_RSA
/**
 * Set the RSA key data into the object.
 * Store the data in the wolfCrypt data structure.
 *
 * @param  object  [in]  Object object.
 * @param  data    [in]  Array of byte arrays.
 * @param  len     [in]  Array of lengths of byte arrays.
 * @return  -ve on failure.
 *          0 on success.
 */
int WP11_Object_SetRsaKey(WP11_Object* object, unsigned char** data,
                          CK_ULONG* len)
{
    int ret;
    RsaKey* key;

    if (object->lock != NULL)
        WP11_Lock_LockRW(object->lock);

    key = object->data.rsaKey;
    ret = wc_InitRsaKey_ex(key, NULL, object->devId);
    if (ret == 0) {
        ret = SetMPI(&key->d, data[1], (int)len[1]);
        if (ret == 0)
        ret = SetMPI(&key->p, data[2], (int)len[2]);
        if (ret == 0)
        ret = SetMPI(&key->q, data[3], (int)len[3]);
        /* If modulus is not provided, calculate it */
        if (ret == 0) {
            if (data[0] == NULL || len[0] == 0) {
                ret = mp_mul(&key->p, &key->q, &key->n);
            } else {
                ret = SetMPI(&key->n, data[0], (int)len[0]);
            }
        }
        if (ret == 0)
        ret = SetMPI(&key->dP, data[4], (int)len[4]);
        if (ret == 0)
        ret = SetMPI(&key->dQ, data[5], (int)len[5]);
        if (ret == 0)
        ret = SetMPI(&key->u, data[6], (int)len[6]);
        if (ret == 0) {
            /* Public exponent defaults to 65537 in PKCS11 > 2.11 */
            if (len[7] > 0)
                ret = SetMPI(&key->e, data[7], (int)len[7]);
            else {
                byte defaultPublic[] = {0x01, 0x00, 0x01};
                ret = SetMPI(&key->e, defaultPublic, sizeof(defaultPublic));
            }
        }
        if (ret == 0) {
        if (len[8] == sizeof(CK_ULONG) &&
                *(CK_ULONG*)data[8] > (CK_ULONG)RSA_MAX_SIZE)
            ret = BAD_FUNC_ARG;
        else if (len[8] == sizeof(CK_ULONG))
            object->size = (word32)*(CK_ULONG*)data[8];
        else if (len[8] != 0)
            ret = BUFFER_E;
        }
        if (ret == 0) {
            if (mp_iszero(&key->d) && mp_iszero(&key->p)) {
                key->type = RSA_PUBLIC;
            }
            else {
                key->type = RSA_PRIVATE;
            }
        }

        if (ret != 0) {
            wc_FreeRsaKey(key);
        }
    }

#ifdef WOLFPKCS11_TPM
    if (ret == 0) {
        ret = WP11_Object_WrapTpmKey(object);
    }
#endif

    if (object->lock != NULL)
        WP11_Lock_UnlockRW(object->lock);

    return ret;
}
#endif

#ifdef HAVE_ECC
#ifdef USE_LOCAL_CURVE_OID_LOOKUP
static int ecc_lookup_curve(const byte* oid, word32 len)
{
    const WP11_Ecc_Curve* curve;

    for (curve = DefinedCurves; curve->curve_id < ECC_CURVE_MAX; curve++)
    {
        if (len == curve->curve_size &&
                XMEMCMP(oid, curve->curve_oid, len) == 0) {
            return curve->curve_id;
        }
    }
    return ECC_CURVE_INVALID;
}
#endif

/**
 * Check that a DER length is minimally encoded and covers the rest of the data.
 *
 * @param  p  [in]  DER length bytes.
 * @param  n  [in]  Number of bytes from the length to the end of the data.
 * @return  1 when the length is valid and covers the data, otherwise 0.
 */
static int wp11_DerLenCovers(const byte* p, int n)
{
    int cnt;
    int i;
    int l = 0;

    if (n < 1)
        return 0;
    if (p[0] < 0x80)
        return p[0] == n - 1;
    cnt = p[0] & 0x7f;
    if (cnt == 0 || cnt > 2 || n < 1 + cnt || p[1] == 0)
        return 0;
    for (i = 1; i <= cnt; i++)
        l = (l << 8) | p[i];
    return l >= 0x80 && l == n - 1 - cnt;
}

/**
 * Check that the body of a DER OID is made of valid base-128 subidentifiers.
 *
 * @param  oid  [in]  OID body.
 * @param  len  [in]  Length of OID body in bytes.
 * @return  1 when the encoding is valid, otherwise 0.
 */
static int wp11_OidValid(const byte* oid, int len)
{
    int i;

    if (len < 1 || (oid[len - 1] & 0x80) != 0)
        return 0;
    for (i = 0; i < len; i++) {
        if (oid[i] == 0x80 && (i == 0 || (oid[i - 1] & 0x80) == 0))
            return 0;
    }
    return 1;
}

/**
 * Find the curve named by EC parameters: the DER encoding of an OID.
 *
 * @param  der      [in]   DER encoding of OID.
 * @param  len      [in]   Length of DER encoding.
 * @param  curveId  [out]  Id of the curve.
 * @return  BAD_FUNC_ARG when the DER encoding is not an OID.
 *          ECC_CURVE_OID_E when the OID is not a supported curve, or the
 *          curve is given as explicit parameters.
 *          0 on success.
 */
static int EcCurveFromParams(const byte* der, int len, int* curveId)
{
    int ret = 0;

    if (len > 0 && der[0] == (ASN_SEQUENCE | ASN_CONSTRUCTED) &&
            wp11_DerLenCovers(der + 1, len - 1)) {
        ret = ECC_CURVE_OID_E;
    }
    else if (len < 3 || der[0] != ASN_OBJECT_ID || der[1] != len - 2 ||
             !wp11_OidValid(der + 2, len - 2)) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
#ifdef USE_LOCAL_CURVE_OID_LOOKUP
        /* Find the curve matching the OID. */
        /* wc_ecc_get_curve_id_from_oid() is broken in FIPSv5 and ecc_sets is
         * not accessible in FIPS, so we have our own lookup.
         */
        *curveId = ecc_lookup_curve(der + 2, der[1]);
#else
        *curveId = wc_ecc_get_curve_id_from_oid(der + 2, der[1]);
#endif
        if (*curveId == ECC_CURVE_INVALID)
            ret = ECC_CURVE_OID_E;
    }

    return ret;
}

/**
 * Set the EC Parameters based on the DER encoding of the OID.
 *
 * @param  key  [in]  EC Key object.
 * @param  der  [in]  DER encoding of OID.
 * @param  len  [in]  Length of DER encoding.
 * @return  BAD_FUNC_ARG when the DER encoding is not an OID.
 *          ECC_CURVE_OID_E when the OID is not a supported curve, or the
 *          curve is given as explicit parameters.
 *          Other -ve on failure.
 *          0 on success.
 */
static int EcSetParams(ecc_key* key, byte* der, int len)
{
    int ret;
    int keySize;
    int curveId = ECC_CURVE_INVALID;

    ret = EcCurveFromParams(der, len, &curveId);
    if (ret == 0) {
        /* Set the curve into the EC key. */
        keySize = wc_ecc_get_curve_size_from_id(curveId);
        ret = wc_ecc_set_curve(key, keySize, curveId);
    }

    return ret;
}

/**
 * Check whether a wolfCrypt error means an encoded EC point is not valid.
 *
 * @param  ret  [in]  wolfCrypt error code.
 * @return  1 when the error is about the encoded point.
 *          0 otherwise.
 */
static int wp11_Ec_PointInvalid(int ret)
{
    return ret == BAD_FUNC_ARG || ret == BUFFER_E || ret == ASN_PARSE_E ||
           ret == ECC_BAD_ARG_E || ret == IS_POINT_E || ret == ECC_INF_E ||
           ret == ECC_OUT_OF_RANGE_E || ret == MP_VAL;
}

/**
 * Check that the public point of an EC key lies on its curve.
 *
 * @param  key  [in]  EC key with the curve and public point set.
 * @return  IS_POINT_E or ECC_OUT_OF_RANGE_E when the point is not on the
 *          curve.
 *          Other -ve on failure.
 *          0 on success, or when the build has no point check.
 */
static int wp11_Ec_PointOnCurve(ecc_key* key)
{
/* Older releases build wc_ecc_point_is_on_curve only with USE_ECC_B_PARAM. */
#if defined(USE_ECC_B_PARAM) || LIBWOLFSSL_VERSION_HEX >= 0x05009004
    return wc_ecc_point_is_on_curve(&key->pubkey, key->idx);
/* The guard wolfSSL v5.8 puts around wc_ecc_is_point. */
#elif !defined(NO_ECC_CHECK_PUBKEY_ORDER) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(WOLFSSL_ATECC508A) && \
    !defined(WOLFSSL_ATECC608A) && !defined(WOLFSSL_CRYPTOCELL) && \
    !defined(WOLFSSL_SILABS_SE_ACCEL) && !defined(WOLFSSL_SE050) && \
    !defined(WOLFSSL_STM32_PKA)
    int ret;
    mp_int a;
    mp_int b;
    mp_int prime;

    ret = mp_init(&a);
    if (ret == 0) {
        ret = mp_init(&b);
        if (ret == 0) {
            ret = mp_init(&prime);
            if (ret == 0) {
                ret = mp_read_radix(&a, key->dp->Af, MP_RADIX_HEX);
                if (ret == 0)
                    ret = mp_read_radix(&b, key->dp->Bf, MP_RADIX_HEX);
                if (ret == 0) {
                    ret = mp_read_radix(&prime, key->dp->prime,
                                        MP_RADIX_HEX);
                }
                if (ret == 0)
                    ret = wc_ecc_is_point(&key->pubkey, &a, &b, &prime);
                mp_free(&prime);
            }
            mp_free(&b);
        }
        mp_free(&a);
    }

    return ret;
#else
    (void)key;
    return 0;
#endif
}

/**
 * Set the EC Point, encoded in DER and X9.63, as the public key.
 *
 * With rawOk set, the X9.63 point without the DER OCTET STRING is accepted
 * too. NSS passes that form for CKA_EC_POINT on private keys. The forms can't
 * be confused: an uncompressed point is 2 * size + 1 bytes starting with 0x04,
 * and its DER encoding is always longer. softokn tells them apart the same
 * way.
 *
 * @param  key    [in]  EC Key object.
 * @param  der    [in]  DER encoding of the point.
 * @param  len    [in]  Length of DER encoding.
 * @param  rawOk  [in]  Whether a raw uncompressed point is accepted.
 * @return  BAD_FUNC_ARG when the data is not an encoded point on the curve.
 *          Other -ve on failure.
 *          0 on success.
 */
static int EcSetPoint(ecc_key* key, byte* der, int len, int rawOk)
{
    int ret = 0;
    int dataLen;
    int i = 0;

    if (len < 3)
        ret = BAD_FUNC_ARG;
    if (ret == 0 && rawOk && key->dp != NULL &&
            len == 2 * key->dp->size + 1 && der[0] == ECC_POINT_UNCOMP) {
        /* Raw point: no DER encoding to strip. */
    }
    else if (ret == 0) {
        if (der[i++] != ASN_OCTET_STRING)
            ret = BAD_FUNC_ARG;
        if (ret == 0 && der[i] >= ASN_LONG_LENGTH) {
            if (der[i] != (ASN_LONG_LENGTH | 1))
                ret = BAD_FUNC_ARG;
            else
                i++;
        }
        if (ret == 0) {
            dataLen = der[i++];
            if (dataLen != len - i)
                ret = BAD_FUNC_ARG;
        }
    }
    if (ret == 0) {
        /* Now stripped of DER encoding. */
        ret = wc_ecc_import_x963_ex(der + i, len - i, key, key->dp->id);
        if (ret == 0)
            ret = wp11_Ec_PointOnCurve(key);
        if (wp11_Ec_PointInvalid(ret))
            ret = BAD_FUNC_ARG;
    }

    return ret;
}

/* The private scalar of an EC key: FIPS v5 and earlier embed the mp_int. */
#if defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION <= 5)
    #define WP11_EC_PRIV(key)   (&(key)->k)
#else
    #define WP11_EC_PRIV(key)   ((key)->k)
#endif

/**
 * Check that a private scalar is in [1, n-1] for the key's curve.
 *
 * @param  key  [in]  EC key with the curve and private scalar set.
 * @param  k    [in]  Private scalar.
 * @return  BAD_FUNC_ARG when the scalar is out of range.
 *          Other -ve on failure.
 *          0 on success.
 */
static int EcCheckPrivRange(ecc_key* key, mp_int* k)
{
    int ret;
    mp_int order;

    ret = mp_init(&order);
    if (ret == 0) {
        ret = mp_read_radix(&order, key->dp->order, MP_RADIX_HEX);
        if (ret == 0 && (mp_iszero(k) || mp_cmp(k, &order) != MP_LT))
            ret = BAD_FUNC_ARG;
        mp_free(&order);
    }

    return ret;
}

/**
 * Set the EC key data into the object.
 * Store the data in the wolfCrypt data structure.
 *
 * @param  object  [in]  Object object.
 * @param  data    [in]  Array of byte arrays.
 * @param  len     [in]  Array of lengths of byte arrays.
 * @return  -ve on failure.
 *          0 on success.
 */
int WP11_Object_SetEcKey(WP11_Object* object, unsigned char** data,
                         CK_ULONG* len)
{
    int ret;
    ecc_key* key;

    if (object->lock != NULL)
        WP11_Lock_LockRW(object->lock);

    key = object->data.ecKey;
    ret = wc_ecc_init_ex(key, NULL, object->devId);
    if (ret == 0) {
        if (ret == 0 && data[0] != NULL)
            ret = EcSetParams(key, data[0], (int)len[0]);
        /* Key material is only meaningful on a known curve. */
        if (ret == 0 && key->dp == NULL &&
                (data[1] != NULL || data[2] != NULL)) {
            ret = BAD_FUNC_ARG;
        }
        /* Importing the point resets the key, so it goes before the scalar. */
        if (ret == 0 && data[2] != NULL) {
            /* PKCS#11 defines CKA_EC_POINT only for public keys, as DER. NSS
             * also sets it on private keys, as the raw point (pk11pk12.c). */
            int rawOk = (object->objClass == CKO_PRIVATE_KEY);

            key->type = ECC_PUBLICKEY;
            ret = EcSetPoint(key, data[2], (int)len[2], rawOk);
        }
        if (ret == 0 && data[1] != NULL) {
            ret = SetMPI(WP11_EC_PRIV(key), data[1], (int)len[1]);
            if (ret == 0)
                ret = EcCheckPrivRange(key, WP11_EC_PRIV(key));
            if (ret != 0 && ret != MP_MEM)
                ret = BAD_FUNC_ARG;
            key->type = (data[2] != NULL) ? ECC_PRIVATEKEY :
                                            ECC_PRIVATEKEY_ONLY;
        }

        if (ret != 0)
            wc_ecc_free(key);
    }

#ifdef WOLFPKCS11_TPM
    if (ret == 0) {
        ret = WP11_Object_WrapTpmKey(object);
    }
#endif

    if (object->lock != NULL)
        WP11_Lock_UnlockRW(object->lock);

    return ret;
}
#endif /* HAVE_ECC */

#ifdef WOLFPKCS11_MLDSA
/**
 * Set the ML-DSA parameters based on provided data.
 *
 * @param  key    [in]  ML-DSA key object.
 * @param  params [in]  Pointer to parameters structure.
 * @param  len    [in]  Length of parameters.
 * @return  BUFFER_E when len is too short.
 *          NOT_COMPILED_IN when the parameter set is not supported.
 *          Other -ve on failure.
 *          0 on success.
 */
static int mldsaSetParameters(wc_MlDsaKey* key,
                              CK_ML_DSA_PARAMETER_SET_TYPE* params,
                              int len)
{
    int ret = 0;

    if (params == NULL || key == NULL)
        return BAD_FUNC_ARG;

    if (len != sizeof(CK_ML_DSA_PARAMETER_SET_TYPE))
        return BUFFER_E;

    /* Set ML-DSA level based on the parameter */
    switch (*params) {
        case CKP_ML_DSA_44:
            ret = wc_MlDsaKey_SetParams(key, WC_ML_DSA_44);
            break;
        case CKP_ML_DSA_65:
            ret = wc_MlDsaKey_SetParams(key, WC_ML_DSA_65);
            break;
        case CKP_ML_DSA_87:
            ret = wc_MlDsaKey_SetParams(key, WC_ML_DSA_87);
            break;
        default:
            ret = NOT_COMPILED_IN;
            break;
    }

    return ret;
}

/**
* Set the ML-DSA key data into the object.
* Store the data in the wolfCrypt data structure.
*
* @param  object  [in]  Object object.
* @param  data    [in]  Array of byte arrays.
* @param  len     [in]  Array of lengths of byte arrays.
* @return  -ve on failure.
*          0 on success.
*/
int WP11_Object_SetMldsaKey(WP11_Object* object, unsigned char** data,
                            CK_ULONG* len)
{
    int ret;
    wc_MlDsaKey* key;
    int seedUsed = 0;

    if (object->lock != NULL)
        WP11_Lock_LockRW(object->lock);

    key = object->data.mldsaKey;
    ret = wc_MlDsaKey_Init(key, NULL, object->devId);

    /* Set parameters */
    if (ret == 0 && data[0] != NULL) {
        ret = mldsaSetParameters(key,
                                 (CK_ML_DSA_PARAMETER_SET_TYPE*)data[0],
                                 (int)len[0]);
    }

    /* Set seed (only for private keys) */
    if (ret == 0 && data[1] != NULL) {
        if (object->objClass != CKO_PRIVATE_KEY) {
            ret = BAD_FUNC_ARG;
        }
        else if (len[1] != MLDSA_SEED_SZ) {
            ret = BAD_FUNC_ARG;
        }
        else {
            ret = wc_MlDsaKey_MakeKeyFromSeed(key, data[1]);
            seedUsed = 1;
        }
    }

    /* Set key data */
    if (ret == 0 && data[2] != NULL) {
        if (seedUsed == 0) {
            /* Import given public/private key data */
            if (object->objClass == CKO_PUBLIC_KEY) {
                ret = wc_MlDsaKey_ImportPubRaw(key, data[2],
                                               (word32)len[2]);
            }
            else {
                ret = wc_MlDsaKey_ImportPrivRaw(key, data[2],
                                                (word32)len[2]);
            }
        }
        else {
            if (object->objClass == CKO_PUBLIC_KEY) {
                /* Seed is only allowed for private keys */
                ret = BAD_FUNC_ARG;
            }
            else {
                /* Check if the provided expanded private key is identical
                 * to the one generated from the seed */
                byte* expandedKey = NULL;
                word32 expandedKeyLen = 0;

                expandedKeyLen = wc_MlDsaKey_Size(key);
                if (expandedKeyLen != len[2]) {
                    ret = BAD_FUNC_ARG;
                }
                if (ret == 0) {
                    expandedKey = XMALLOC(expandedKeyLen, NULL,
                                          DYNAMIC_TYPE_TMP_BUFFER);
                    if (expandedKey == NULL) {
                        ret = MEMORY_E;
                    }
                }
                if (ret == 0) {
                    PRIVATE_KEY_UNLOCK();
                    ret = wc_MlDsaKey_ExportPrivRaw(key, expandedKey,
                                                    &expandedKeyLen);
                    PRIVATE_KEY_LOCK();
                    if (ret == 0) {
                        if (WP11_ConstantCompare(expandedKey, data[2],
                                                    (int)expandedKeyLen) != 1) {
                            ret = BAD_FUNC_ARG;
                        }
                    }
                    wc_ForceZero(expandedKey, expandedKeyLen);
                    XFREE(expandedKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                }
            }
        }
    }

    if (ret != 0)
        wc_MlDsaKey_Free(key);

    if (object->lock != NULL)
        WP11_Lock_UnlockRW(object->lock);

    return ret;
}
#endif /* WOLFPKCS11_MLDSA */

#ifndef NO_DH
/**
 * Set the DH key data into the object.
 * Store the data in the wolfCrypt data structure.
 *
 * @param  object  [in]  Object object.
 * @param  data    [in]  Array of byte arrays.
 * @param  len     [in]  Array of lengths of byte arrays.
 * @return  BAD_FUNC_ARG when public key is larger than pre-allocated buffer.
 *          Other -ve on failure.
 *          0 on success.
 */
int WP11_Object_SetDhKey(WP11_Object* object, unsigned char** data,
                         CK_ULONG* len)
{
    int ret;
    WP11_DhKey* key;

    if (object->lock != NULL)
        WP11_Lock_LockRW(object->lock);

    key = object->data.dhKey;
    ret = wc_InitDhKey_ex(&key->params, NULL, object->devId);
    if (ret == 0) {
        /* Parameters larger than any storable DH key are not supported. */
        if (data[0] != NULL && data[1] != NULL &&
                (len[0] > WP11_MAX_DH_KEY_SZ || len[1] > WP11_MAX_DH_KEY_SZ)) {
            ret = BAD_FUNC_ARG;
        }
        else if (data[0] != NULL && data[1] != NULL) {
            ret = wc_DhSetKey(&key->params, data[0], (int)len[0], data[1],
                                                                   (int)len[1]);
        }
        if (ret == 0 && data[2] != NULL) {
            if (len[2] > (int)sizeof(key->key))
                ret = BAD_FUNC_ARG;
            else {
                wc_ForceZero(key->key, sizeof(key->key));
                XMEMCPY(key->key, data[2], len[2]);
                key->len = (word32)len[2];
            }
        }

        if (ret != 0)
            wc_FreeDhKey(&key->params);
    }

    if (object->lock != NULL)
        WP11_Lock_UnlockRW(object->lock);

    return ret;
}
#endif

#ifdef WOLFPKCS11_MLKEM
/**
 * Set the ML-KEM key data into the object.
 * Store the data in the wolfCrypt data structure.
 *
 * @param  object  [in]  Object object.
 * @param  data    [in]  Array of byte arrays (data[0]=CKA_PARAMETER_SET,
 *                       data[1]=optional CKA_SEED,
 *                       data[2]=optional key bytes).
 * @param  len     [in]  Array of lengths of byte arrays.
 * @return  -ve on failure.
 *          0 on success.
 */
int WP11_Object_SetMlKemKey(WP11_Object* object, unsigned char** data,
                            CK_ULONG* len)
{
    int ret = 0;
    MlKemKey* key = object->data.mlKemKey;
    CK_ML_KEM_PARAMETER_SET_TYPE* params = NULL;
    int seedUsed = 0;

    if (data[0] == NULL)
        return BAD_FUNC_ARG;

    if (len[0] != sizeof(CK_ML_KEM_PARAMETER_SET_TYPE))
        return BUFFER_E;

    if (object->lock != NULL)
        WP11_Lock_LockRW(object->lock);

    params = (CK_ML_KEM_PARAMETER_SET_TYPE*)data[0];

    switch (*params) {
        case CKP_ML_KEM_512:
            ret = wc_MlKemKey_Init(key, WC_ML_KEM_512, NULL,
                                    object->devId);
            break;
        case CKP_ML_KEM_768:
            ret = wc_MlKemKey_Init(key, WC_ML_KEM_768, NULL,
                                    object->devId);
            break;
        case CKP_ML_KEM_1024:
            ret = wc_MlKemKey_Init(key, WC_ML_KEM_1024, NULL,
                                    object->devId);
            break;
        default:
            if (object->lock != NULL)
                WP11_Lock_UnlockRW(object->lock);
            return NOT_COMPILED_IN;
    }

    /* Set seed (only for private keys). */
    if (ret == 0 && data[1] != NULL) {
        if (object->objClass != CKO_PRIVATE_KEY) {
            ret = BAD_FUNC_ARG;
        }
        else if (len[1] != WC_ML_KEM_MAKEKEY_RAND_SZ) {
            ret = BAD_FUNC_ARG;
        }
        else {
            ret = wc_MlKemKey_MakeKeyWithRandom(key, data[1], (int)len[1]);
            seedUsed = 1;
        }
    }

    /* Set key data. */
    if (ret == 0 && data[2] != NULL) {
        if (object->objClass == CKO_PUBLIC_KEY) {
            ret = wc_MlKemKey_DecodePublicKey(key, data[2], (word32)len[2]);
        }
        else if (seedUsed == 0) {
            ret = wc_MlKemKey_DecodePrivateKey(key, data[2], (word32)len[2]);
        }
        else {
            byte* expandedKey = NULL;
            word32 expandedKeyLen = 0;

            ret = wc_MlKemKey_PrivateKeySize(key, &expandedKeyLen);
            if (ret == 0 && expandedKeyLen != len[2]) {
                ret = BAD_FUNC_ARG;
            }
            if (ret == 0) {
                expandedKey = XMALLOC(expandedKeyLen, NULL,
                                      DYNAMIC_TYPE_TMP_BUFFER);
                if (expandedKey == NULL)
                    ret = MEMORY_E;
            }
            if (ret == 0) {
                PRIVATE_KEY_UNLOCK();
                ret = wc_MlKemKey_EncodePrivateKey(key, expandedKey,
                                                   expandedKeyLen);
                PRIVATE_KEY_LOCK();
            }
            if (ret == 0) {
                if (WP11_ConstantCompare(expandedKey, data[2],
                                         (int)expandedKeyLen) != 1) {
                    ret = BAD_FUNC_ARG;
                }
            }
            if (expandedKey != NULL) {
                wc_ForceZero(expandedKey, expandedKeyLen);
                XFREE(expandedKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            }
        }
    }

    if (ret != 0)
        wc_MlKemKey_Free(key);

    if (object->lock != NULL)
        WP11_Lock_UnlockRW(object->lock);

    return ret;
}
#endif /* WOLFPKCS11_MLKEM */

/**
 * Set the secret key data into the object.
 *
 * @param  object  [in]  Object object.
 * @param  data    [in]  Array of byte arrays.
 * @param  len     [in]  Array of lengths of byte arrays.
 * @return  BAD_FUNC_ARG when the object is not a secret key with secret key
 *          storage, key length data is not size of CK_ULONG or key length is
 *          not a valid size for the key type.
 *          BUFFER_E when key data length is less than key length data value.
 *          Other -ve on failure.
 *          0 on success.
 */
int WP11_Object_SetSecretKey(WP11_Object* object, unsigned char** data,
                             CK_ULONG* len)
{
    int ret = 0;
    WP11_Data* key;
    CK_ULONG keyLen = 0;
    word32 newLen = 0;

    /* Other classes and key types use the storage union differently. */
    if (object->objClass != CKO_SECRET_KEY ||
            !WP11_KeyType_IsSecret(object->type) ||
            object->data.symmKey == NULL) {
        return BAD_FUNC_ARG;
    }

    if (object->lock != NULL)
        WP11_Lock_LockRW(object->lock);

    key = object->data.symmKey;

    /* First item is the key's length. */
    if (ret == 0 && data[0] != NULL && len[0] != (int)sizeof(CK_ULONG))
        ret = BAD_FUNC_ARG;
    if (ret == 0 && data[0] != NULL) {
        keyLen = *(CK_ULONG*)data[0];
        /* Bound the requested length against the fixed key buffer before
         * narrowing to word32. This rejects oversized values and values that
         * would not fit a word32, neither of which may be stored in key->len
         * as that drives copies and zeroization of key->data. */
        if (keyLen > WP11_MAX_SYM_KEY_SZ)
            ret = BUFFER_E;
    }
    if (ret == 0 && data[0] != NULL)
        newLen = (word32)keyLen;

    /* Second item is the key data. */
    if (ret == 0 && data[1] != NULL) {
        if (newLen == 0) {
            if (len[1] > WP11_MAX_SYM_KEY_SZ)
                ret = BUFFER_E;
            else
                newLen = (word32)len[1];
        }
        else if (len[1] != (CK_ULONG)newLen)
            ret = BUFFER_E;
    }
#if !defined(NO_AES) && !defined(WOLFPKCS11_NSS)
    if (ret == 0 && object->type == CKK_AES &&
            ((data[0] != NULL && keyLen == 0) ||
             ((data[0] != NULL || data[1] != NULL) &&
              newLen != AES_128_KEY_SIZE && newLen != AES_192_KEY_SIZE &&
              newLen != AES_256_KEY_SIZE))) {
        ret = BAD_FUNC_ARG;
    }
#endif

    /* Replace the key only once the new value is known to be valid. */
    if (ret == 0) {
        wc_ForceZero(key->data, sizeof(key->data));
        key->len = newLen;
        if (data[1] != NULL)
            XMEMCPY(key->data, data[1], newLen);
    }

    if (object->lock != NULL)
        WP11_Lock_UnlockRW(object->lock);

    return ret;
}

#ifdef WOLFPKCS11_NSS
int WP11_Object_SetTrust(WP11_Object* object, unsigned char** data,
                         CK_ULONG* len)
{
    WP11_Trust* trust;

    if (data[0] == NULL || len[0] != WC_SHA_DIGEST_SIZE)
        return BAD_FUNC_ARG;

    if (data[1] == NULL || len[1] != WC_MD5_DIGEST_SIZE)
        return BAD_FUNC_ARG;

    if (object->lock != NULL)
        WP11_Lock_LockRW(object->lock);

    trust = &object->data.trust;

    XMEMCPY(trust->sha1Hash, data[0], WC_SHA_DIGEST_SIZE);
    XMEMCPY(trust->md5Hash, data[1], WC_MD5_DIGEST_SIZE);
    if (data[2] != NULL)
        trust->serverAuth = *(CK_ULONG*)data[2];
    if (data[3] != NULL)
        trust->clientAuth = *(CK_ULONG*)data[3];
    if (data[4] != NULL)
        trust->emailProtection = *(CK_ULONG*)data[4];
    if (data[5] != NULL)
        trust->codeSigning = *(CK_ULONG*)data[5];
    if (data[6] != NULL)
        trust->stepUpApproved = *(CK_BBOOL*)data[6];

    if (object->lock != NULL)
        WP11_Lock_UnlockRW(object->lock);

    return CKR_OK;
}
#endif

/* Update one generic-data field. An omitted attribute (present == 0) is left
 * unchanged; a supplied attribute is replaced when it carries data, or cleared
 * when it is empty. The old buffer may hold keying material, so it is zeroized
 * before release. */
static int wp11_SetGenericField(byte** field, word32* fieldLen, int present,
                                unsigned char* data, CK_ULONG len)
{
    int ret = 0;

    if (!present)
        return 0;

    if (*field != NULL) {
        wc_ForceZero(*field, *fieldLen);
        XFREE(*field, NULL, DYNAMIC_TYPE_CERT);
        *field = NULL;
        *fieldLen = 0;
    }

    if (data != NULL && len > 0) {
        *field = (byte*)XMALLOC(len, NULL, DYNAMIC_TYPE_CERT);
        if (*field == NULL)
            ret = MEMORY_E;
        else {
            XMEMCPY(*field, data, len);
            *fieldLen = (word32)len;
        }
    }

    return ret;
}

int WP11_Object_DataObject(WP11_Object* object, unsigned char** data,
                           CK_ULONG* len, int* present)
{
    int ret;

    if (object->lock != NULL)
        WP11_Lock_LockRW(object->lock);

    ret = wp11_SetGenericField(&object->data.genericData.data,
                               &object->data.genericData.dataLen,
                               present[0], data[0], len[0]);
    if (ret == 0) {
        ret = wp11_SetGenericField(&object->data.genericData.application,
                                   &object->data.genericData.applicationLen,
                                   present[1], data[1], len[1]);
    }
    if (ret == 0) {
        ret = wp11_SetGenericField(&object->data.genericData.objectId,
                                   &object->data.genericData.objectIdLen,
                                   present[2], data[2], len[2]);
    }

    if (object->lock != NULL)
        WP11_Lock_UnlockRW(object->lock);

    return ret;
}

int WP11_Object_SetCert(WP11_Object* object, unsigned char** data,
                        CK_ULONG* len)
{
    int ret = 0;
    WP11_Cert* cert;
    byte* newData = NULL;

    if (object->lock != NULL)
        WP11_Lock_LockRW(object->lock);

    cert = &object->data.cert;

    /* First item is certificate type */
    if (ret == 0 && data[0] != NULL && len[0] != (int)sizeof(CK_ULONG))
        ret = BAD_FUNC_ARG;
    if (ret == 0 && data[0] != NULL)
        cert->type = (word32)*(CK_ULONG*)data[0];

    /* Second item is certificate data (CKA_VALUE). Copy it before releasing
     * the current value so a failed allocation leaves the object intact. */
    if (ret == 0 && data[1] != NULL) {
        newData = (byte*)XMALLOC(len[1], NULL, DYNAMIC_TYPE_CERT);
        if (newData == NULL)
            ret = MEMORY_E;
        else
            XMEMCPY(newData, data[1], len[1]);
    }
    if (ret == 0 && data[1] != NULL) {
#ifndef WOLFPKCS11_NO_STORE
        /* A loaded certificate's value is the storage buffer itself. */
        if (cert->data != NULL && cert->data == object->keyData) {
            object->keyData = NULL;
            object->keyDataLen = 0;
        }
#endif
        if (cert->data != NULL) {
            XFREE(cert->data, NULL, DYNAMIC_TYPE_CERT);
        }
        cert->data = newData;
        cert->len = (word32)len[1];
    }

    if (object->lock != NULL)
        WP11_Lock_UnlockRW(object->lock);

    return ret;
}


/**
 * Set the object's class.
 *
 * @param  object    [in]  Object object.
 * @param  objClass  [in]  Object's class.
 * @return  0 on success.
 */
int WP11_Object_SetClass(WP11_Object* object, CK_OBJECT_CLASS objClass)
{
    if (object->lock != NULL)
        WP11_Lock_LockRW(object->lock);
    object->objClass = objClass;
    if (object->lock != NULL)
        WP11_Lock_UnlockRW(object->lock);

    return 0;
}

/**
 * Determine whether an object handle refers to a token object.
 *
 * The onToken bit is encoded in the handle value itself, so this is safe to
 * call even when the WP11_Object has already been freed by another thread -
 * useful when deciding which list a racing C_DestroyObject must consult.
 *
 * @param  handle  [in]  Object handle.
 * @return  1 when the handle refers to a token object.
 *          0 when the handle refers to a session object.
 */
int WP11_Object_HandleOnToken(CK_OBJECT_HANDLE handle)
{
    return OBJ_HANDLE_ON_TOKEN(handle);
}

#ifdef DEBUG_WOLFPKCS11
static void (*wp11_objectFindHook)(void) = NULL;

/**
 * Test hook: called by WP11_Object_Find before returning a found object.
 *
 * @param  hook  [in]  Function to call, or NULL to remove the hook.
 */
WP11_API void WP11_Object_SetFindHook(void (*hook)(void))
{
    wp11_objectFindHook = hook;
}
#endif

/**
 * Find an object by handle on an object list. Caller holds the token lock.
 *
 * @param  list    [in]  First object of the list.
 * @param  handle  [in]  Handle of the object.
 * @return  The object, or NULL when not on the list.
 */
static WP11_Object* wp11_Object_FindOnList(WP11_Object* list,
                                           CK_OBJECT_HANDLE handle)
{
    while (list != NULL && list->handle != handle)
        list = list->next;
    return list;
}

/**
 * Find an object based on the handle.
 *
 * @param  session    [in]   Session object.
 * @param  objHandle  [in]   Object's handle id.
 * @param  object     [out]  Found Object object.
 * @return  BAD_FUNC_ARG when object not found.
 *          0 when object found.
 */
int WP11_Object_Find(WP11_Session* session, CK_OBJECT_HANDLE objHandle,
                     WP11_Object** object)
{
    int ret = BAD_FUNC_ARG;
    WP11_Object* obj;
#ifndef WOLFPKCS11_NSS
    word32 opFlag = 0;
#endif
    WP11_Session* scan;
    int slotLocked = 0;
    int onToken = OBJ_HANDLE_ON_TOKEN(objHandle);

    if (!onToken) {
        /* The token lock guards the object lists. */
        WP11_Lock_LockRO(&session->slot->token.lock);
        obj = wp11_Object_FindOnList(session->object, objHandle);
        if (obj == NULL) {
            /* Session objects belong to every session of the application. The
             * slot lock, taken before the token lock, keeps the sessions. */
            WP11_Lock_UnlockRO(&session->slot->token.lock);
            WP11_Lock_LockRO(&session->slot->lock);
            WP11_Lock_LockRO(&session->slot->token.lock);
            slotLocked = 1;
            for (scan = session->slot->session; scan != NULL && obj == NULL;
                 scan = scan->next) {
                obj = wp11_Object_FindOnList(scan->object, objHandle);
            }
        }
        if (obj != NULL) {
        #ifndef WOLFPKCS11_NSS
            opFlag = wp11_Object_ListFlags(obj);
        #endif
            ret = 0;
        }
        WP11_Lock_UnlockRO(&session->slot->token.lock);
        if (slotLocked)
            WP11_Lock_UnlockRO(&session->slot->lock);
    }
    else {
        WP11_Lock_LockRO(&session->slot->token.lock);
        obj = wp11_Object_FindOnList(session->slot->token.object, objHandle);
        if (obj != NULL) {
        #ifndef WOLFPKCS11_NSS
            opFlag = obj->opFlag;
        #endif
            ret = 0;
        }
        WP11_Lock_UnlockRO(&session->slot->token.lock);
    }

    /* A destroyed object stays allocated until the caller's object call ends. */
    if (ret == 0 && obj != NULL) {
#ifndef WOLFPKCS11_NSS
        /* Enforce CKA_PRIVATE: reject private objects from public sessions.
         * Skipped in NSS mode because NSS operates as the internal crypto
         * module without calling C_Login. */
        if ((opFlag & WP11_FLAG_PRIVATE) == WP11_FLAG_PRIVATE) {
            int loginState;
            WP11_Lock_LockRO(&session->slot->lock);
            loginState = session->slot->token.loginState;
            /* F-3835: resolving a CKA_PRIVATE object requires a normal-user
             * login even when the user PIN is empty. An SO login grants no
             * access to private objects. */
            if (!wp11_LoginStateIsUser(loginState)) {
                ret = BAD_FUNC_ARG;
            }
            WP11_Lock_UnlockRO(&session->slot->lock);
        }
#endif
        if (ret == 0)
            *object = obj;
    }
#ifdef DEBUG_WOLFPKCS11
    if (ret == 0 && wp11_objectFindHook != NULL)
        wp11_objectFindHook();
#endif

    return ret;
}

#if !defined(NO_RSA) || defined(HAVE_ECC) || !defined(NO_DH)
/**
 * Get the data from a multi-precision integer.
 *
 * @param  mpi   [in]      Multi-precision integer.
 * @param  data  [in]      Buffer to hold big-endian encoding of number.
 * @param  len   [in,out]  On in, length of buffer in bytes.
 *                         On out, length of data in buffer.
 * @return  BUFFER_E when buffer is too small for number.
 *          0 on success.
 */
static int GetMPIData(mp_int* mpi, byte* data, CK_ULONG* len)
{
    int ret = 0;
    CK_ULONG dataLen = mp_unsigned_bin_size(mpi);

    if (data == NULL)
        *len = dataLen;
    else if (*len < dataLen)
        ret = BUFFER_E;
    else {
        *len = dataLen;
        ret = mp_to_unsigned_bin(mpi, data);
    }

    return ret;
}
#endif

/**
 * Get the data for a boolean.
 *
 * @param  value  [in]      Boolean value.
 * @param  data   [in]      Buffer to hold boolean.
 * @param  len    [in,out]  On in, length of buffer in bytes.
 *                          On out, length of data in buffer.
 * @return  BUFFER_E when buffer is too small for boolean.
 *          0 on success.
 */
static int GetBool(CK_BBOOL value, byte* data, CK_ULONG* len)
{
    int ret = 0;
    CK_ULONG dataLen = sizeof(value);

    if (data == NULL)
        *len = dataLen;
    else if (*len < dataLen)
        ret = BUFFER_E;
    else {
        *len = dataLen;
        *(CK_BBOOL*)data = value != 0;
    }

    return ret;
}

/**
 * Get the boolean data for operation flags.
 *
 * @param  value  [in]      Flags.
 * @param  flag   [in]      Flag to check for.
 * @param  data   [in]      Buffer to hold boolean.
 * @param  len    [in,out]  On in, length of buffer in bytes.
 *                          On out, length of data in buffer.
 * @return  BUFFER_E when buffer is too small for boolean.
 *          0 on success.
 */
static int GetOpFlagBool(CK_ULONG flags, CK_ULONG flag, byte* data,
    CK_ULONG* len)
{
    return GetBool((flags & flag) == flag, data, len);
}

/**
 * Get the data for a CK_ULONG.
 *
 * @param  value  [in]      CK_ULONG value.
 * @param  data   [in]      Buffer to hold CK_ULONG value.
 * @param  len    [in,out]  On in, length of buffer in bytes.
 *                          On out, length of data in buffer.
 * @return  BUFFER_E when buffer is too small for number.
 *          0 on success.
 */
static int GetULong(CK_ULONG value, byte* data, CK_ULONG* len)
{
    int ret = 0;
    CK_ULONG dataLen = sizeof(value);

    if (data == NULL)
        *len = dataLen;
    else if (*len < dataLen)
        ret = BUFFER_E;
    else {
        *len = dataLen;
        *(CK_ULONG*)data = value;
    }

    return ret;
}


/**
 * Get the data of a data array.
 *
 * @param  data      [in]      Data array.
 * @param  dataLen   [in]      Length of data in data array in bytes.
 * @param  out       [in]      Buffer to hold data.
 * @param  outLen    [in,out]  On in, length of buffer in bytes.
 *                             On out, length of data in buffer.
 * @return  BUFFER_E when buffer is too small for data.
 *          0 on success.
 */
static int GetData(byte* data, CK_ULONG dataLen, byte* out, CK_ULONG* outLen)
{
    int ret = 0;

    if (out == NULL)
        *outLen = dataLen;
    else if (*outLen < dataLen)
        ret = BUFFER_E;
    else {
        *outLen = dataLen;
        if (data != NULL)
            XMEMCPY(out, data, dataLen);
    }

    return ret;
}

static int GetUniqueId(WP11_Object* object, byte* data, CK_ULONG* len)
{
    byte str[24];
    unsigned long handle = (unsigned long)object->handle;
    int i = (int)sizeof(str);

    /* Decimal ASCII of the token-assigned object handle. The handle is drawn
     * from a monotonic per-token counter and persisted, so the value is unique
     * per object and stable across reload. */
    do {
        str[--i] = (byte)('0' + (handle % 10));
        handle /= 10;
    } while (handle != 0 && i > 0);

    return GetData(str + i, (CK_ULONG)(sizeof(str) - i), data, len);
}

static int GetCertAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type, byte* data,
                       CK_ULONG* len)
{
    int ret = 0;

    if (object == NULL || len == NULL)
        return BAD_FUNC_ARG;

    switch (type) {
        case CKA_VALUE:
            ret = GetData((byte*)object->data.cert.data, object->data.cert.len,
                data, len);
            break;
        case CKA_ISSUER:
            ret = GetData(object->issuer, object->issuerLen, data, len);
            break;
        case CKA_SERIAL_NUMBER:
            ret = GetData(object->serial, object->serialLen, data, len);
            break;
        case CKA_SUBJECT:
            ret = GetData(object->subject, object->subjectLen, data, len);
            break;
        case CKA_CERTIFICATE_CATEGORY:
            ret = GetULong(object->category, data, len);
            break;
#ifdef WOLFPKCS11_NSS
        case CKA_NSS_EMAIL:
            ret = GetData(object->email, object->emailLen, data, len);
            break;
#endif
        default:
            ret = NOT_AVAILABLE_E;
            break;
    }

    return ret;
}

static int GetDataAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type,
                        byte* data, CK_ULONG* len)
{
    int ret = 0;

    if (object == NULL || len == NULL)
        return BAD_FUNC_ARG;

    switch (type) {
        case CKA_VALUE:
            ret = GetData((byte*)object->data.genericData.data,
                object->data.genericData.dataLen, data, len);
            break;
        case CKA_APPLICATION:
            ret = GetData((byte*)object->data.genericData.application,
                object->data.genericData.applicationLen, data, len);
            break;
        case CKA_OBJECT_ID:
            ret = GetData((byte*)object->data.genericData.objectId,
                object->data.genericData.objectIdLen, data, len);
            break;
        default:
            ret = NOT_AVAILABLE_E;
            break;
    }

    return ret;
}

#ifdef WOLFPKCS11_NSS
static int GetTrustAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type,
                        byte* data, CK_ULONG* len)
{
    int ret = 0;

    if (object == NULL || len == NULL)
        return BAD_FUNC_ARG;

    switch (type) {
        case CKA_CERT_SHA1_HASH:
            if (data != NULL && *len < WC_SHA_DIGEST_SIZE)
                return BUFFER_E;
            *len = WC_SHA_DIGEST_SIZE;
            if (data != NULL)
                XMEMCPY(data, &object->data.trust.sha1Hash, WC_SHA_DIGEST_SIZE);
            break;
        case CKA_CERT_MD5_HASH:
            if (data != NULL && *len < WC_MD5_DIGEST_SIZE)
                return BUFFER_E;
            *len = WC_MD5_DIGEST_SIZE;
            if (data != NULL)
                XMEMCPY(data, &object->data.trust.md5Hash, WC_MD5_DIGEST_SIZE);
            break;
        /* GetULong/GetBool size-query and bounds-check *len themselves: they
         * set it on a size query or success, and return BUFFER_E (leaving
         * *len unchanged) when the buffer is too small. */
        case CKA_TRUST_SERVER_AUTH:
            ret = GetULong(object->data.trust.serverAuth, data, len);
            break;
        case CKA_TRUST_CLIENT_AUTH:
            ret = GetULong(object->data.trust.clientAuth, data, len);
            break;
        case CKA_TRUST_CODE_SIGNING:
            ret = GetULong(object->data.trust.codeSigning, data, len);
            break;
        case CKA_TRUST_EMAIL_PROTECTION:
            ret = GetULong(object->data.trust.emailProtection, data, len);
            break;
        case CKA_TRUST_STEP_UP_APPROVED:
            ret = GetBool(object->data.trust.stepUpApproved, data, len);
            break;
        case CKA_ISSUER:
            ret = GetData(object->issuer, object->issuerLen, data, len);
            break;
        case CKA_SERIAL_NUMBER:
            ret = GetData(object->serial, object->serialLen, data, len);
            break;
        case CKA_SUBJECT:
            ret = GetData(object->subject, object->subjectLen, data, len);
            break;
        default:
            ret = NOT_AVAILABLE_E;
            break;
    }

    return ret;
}
#endif

#ifndef NO_RSA
/**
 * Get an RSA object's data as an attribute.
 *
 * @param  object  [in]      Object object.
 * @param  type    [in]      Attribute type.
 * @param  data    [in]      Attribute data buffer.
 * @param  len     [in,out]  On in, length of attribute data buffer in bytes.
 *                           On out, length of attribute data in bytes.
 * @return  BUFFER_E when buffer is too small for data.
 *          NOT_AVAILABLE_E when attribute type is not supported.
 *          0 on success.
 */
static int RsaObject_GetAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type,
                             byte* data, CK_ULONG* len)
{
    int ret = 0;
    int noPriv = (((object->opFlag & WP11_FLAG_SENSITIVE) != 0) ||
                 ((object->opFlag & WP11_FLAG_EXTRACTABLE) == 0));
    int noKey = (wp11_Object_KeyStateLocked(object) != 0);

    if (mp_iszero(&object->data.rsaKey->d))
        noPriv = 1;

    if (object->objClass == CKO_PUBLIC_KEY && type != CKA_MODULUS &&
            type != CKA_PUBLIC_EXPONENT && type != CKA_MODULUS_BITS)
        return NOT_AVAILABLE_E;

    switch (type) {
        case CKA_MODULUS:
            if (noKey) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            else
                ret = GetMPIData(&object->data.rsaKey->n, data, len);
            break;
        case CKA_PRIVATE_EXPONENT:
            if (noPriv) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            else
                ret = GetMPIData(&object->data.rsaKey->d, data, len);
            break;
        case CKA_PRIME_1:
            if (noPriv) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            else
                ret = GetMPIData(&object->data.rsaKey->p, data, len);
            break;
        case CKA_PRIME_2:
            if (noPriv) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            else
                ret = GetMPIData(&object->data.rsaKey->q, data, len);
            break;
        case CKA_EXPONENT_1:
            if (noPriv) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            else
                ret = GetMPIData(&object->data.rsaKey->dP, data, len);
            break;
        case CKA_EXPONENT_2:
            if (noPriv) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            else
                ret = GetMPIData(&object->data.rsaKey->dQ, data, len);
            break;
        case CKA_COEFFICIENT:
            if (noPriv) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            else
                ret = GetMPIData(&object->data.rsaKey->u, data, len);
            break;
        case CKA_PUBLIC_EXPONENT:
            if (noKey) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            else
                ret = GetMPIData(&object->data.rsaKey->e, data, len);
            break;
        case CKA_MODULUS_BITS:
            if (noKey) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            else
                ret = GetULong(mp_count_bits(&object->data.rsaKey->n), data,
                               len);
            break;
        case CKA_WRAP_TEMPLATE:
        case CKA_UNWRAP_TEMPLATE:
        default:
            ret = NOT_AVAILABLE_E;
            break;
    }

    return ret;
}
#endif

#ifdef HAVE_ECC
/**
 * Get the DER encoded OID of the elliptic curve.
 *
 * @param  key   [in]      Elliptic curve key.
 * @param  data  [in]      Buffer to hold DER encoded OID.
 * @param  len   [in,out]  On in, the length of the buffer in bytes.
 *                         On out, the length of the data in bytes.
 * @return  BUFFER_E when buffer is too small for data.
 *          BAD_FUNC_ARG when OID is not known.
 *          BAD_MUTEX_E when ecc_oid_cache_lock can't be locked.
 *          NOT_COMPILED_IN when curve is not compiled in.
 *          0 on success.
 */
static int GetEcParams(ecc_key* key, byte* data, CK_ULONG* len)
{
    int ret = 0;
#if defined(HAVE_OID_ENCODING)
    word32 dataLen = 0;

    ret = wc_EncodeObjectId(key->dp->oid, key->dp->oidSz, NULL, &dataLen);
    if (ret == 0 && data != NULL) {
        if (*len < (CK_ULONG)dataLen + 2)
            ret = BUFFER_E;
        else
            ret = wc_EncodeObjectId(key->dp->oid, key->dp->oidSz, data + 2,
                                    &dataLen);
        if (ret == 0) {
            data[0] = ASN_OBJECT_ID;
            data[1] = (byte)dataLen;
        }
    }
    if (ret == 0)
        *len = (CK_ULONG)dataLen + 2;
#else
    const byte* oid = NULL;
    word32 oidSz = 0;

    ret = wc_ecc_get_oid(key->dp->oidSum, &oid, &oidSz);
    if (ret > 0) {
        ret = 0;
        if (data == NULL)
            *len = (CK_ULONG)oidSz + 2;
        else if (*len < (CK_ULONG)oidSz + 2)
            ret = BUFFER_E;
        else {
            *len = (CK_ULONG)oidSz + 2;
            data[0] = ASN_OBJECT_ID;
            data[1] = (byte)(oidSz);
            XMEMCPY(data + 2, oid, oidSz);
        }
    }
#endif

    return ret;
}

/**
 * Get the EC public point, DER encoded or raw.
 *
 * @param  key   [in]      Elliptic curve key.
 * @param  data  [in]      Buffer to hold the point.
 * @param  len   [in,out]  On in, the length of the buffer in bytes.
 *                         On out, the length of the data in bytes.
 * @param  raw   [in]      Whether to give the X9.63 point without the DER
 *                         OCTET STRING.
 * @return  BUFFER_E when buffer is too small for data.
 *          0 on success.
 */
static int GetEcPoint(ecc_key* key, byte* data, CK_ULONG* len, int raw)
{
    int ret = 0;
    word32 dataLen = key->dp->size * 2 + 1;
    int longLen = dataLen >= ASN_LONG_LENGTH;
    word32 hdrLen = raw ? 0 : (word32)(2 + longLen);
    int i;

    if (data == NULL)
        *len = dataLen + hdrLen;
    else if (*len < (CK_ULONG)(dataLen + hdrLen)) {
        ret = BUFFER_E;
    }
    else {
        *len = dataLen + hdrLen;
        i = 0;
        if (!raw) {
            data[i++] = ASN_OCTET_STRING;
            if (longLen)
                data[i++] = ASN_LONG_LENGTH | 1;
            data[i++] = dataLen;
        }
        PRIVATE_KEY_UNLOCK();
        ret = wc_ecc_export_x963(key, data + i, &dataLen);
        PRIVATE_KEY_LOCK();
    }

    return ret;
}

/**
 * Get an EC object's data as an attribute.
 *
 * @param  object  [in]      Object object.
 * @param  type    [in]      Attribute type.
 * @param  data    [in]      Attribute data buffer.
 * @param  len     [in,out]  On in, length of attribute data buffer in bytes.
 *                           On out, length of attribute data in bytes.
 * @return  BUFFER_E when buffer is too small for data.
 *          NOT_AVAILABLE_E when attribute type is not supported.
 *          0 on success.
 */
static int EcObject_GetAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type,
                            byte* data, CK_ULONG* len)
{
    int ret = 0;
    int noPriv = (((object->opFlag & WP11_FLAG_SENSITIVE) != 0) ||
                 ((object->opFlag & WP11_FLAG_EXTRACTABLE) == 0));
    int noPub = 0;
    int noKey = (wp11_Object_KeyStateLocked(object) != 0);

    if (object->data.ecKey->type == ECC_PUBLICKEY)
        noPriv = 1;
    else if (object->data.ecKey->type == ECC_PRIVATEKEY_ONLY)
        noPub = 1;

    switch (type) {
        case CKA_EC_PARAMS:
            if (noKey) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            else
                ret = GetEcParams(object->data.ecKey, data, len);
            break;
        case CKA_VALUE:
            if (object->objClass == CKO_PUBLIC_KEY)
                ret = NOT_AVAILABLE_E;
            else if (noPriv || noKey) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            else
                ret = GetMPIData(WP11_EC_PRIV(object->data.ecKey), data, len);
            break;
        case CKA_EC_POINT:
            if (noPub) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = NOT_AVAILABLE_E;
            }
            else if (noKey) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            else {
                /* NSS builds always return the raw point from a private key,
                 * whichever form it was set in, so a C_FindObjects template
                 * must use that form too. NSS sets the raw point and reads
                 * it back: PK11_ExportPrivKeyInfo puts it in the PKCS#8 as
                 * is. Unwrapped and generated keys have no form set. */
            #ifdef WOLFPKCS11_NSS
                int raw = (object->objClass == CKO_PRIVATE_KEY);
            #else
                int raw = 0;
            #endif
                ret = GetEcPoint(object->data.ecKey, data, len, raw);
            }
            break;
        case CKA_WRAP_TEMPLATE:
        case CKA_UNWRAP_TEMPLATE:
        case CKA_DERIVE_TEMPLATE:
        default:
            ret = NOT_AVAILABLE_E;
            break;
    }

    return ret;
}
#endif

#ifdef WOLFPKCS11_MLDSA
static int GetMldsaParams(wc_MlDsaKey* key, byte* data, CK_ULONG* len)
{
    int ret = 0;
    CK_ML_DSA_PARAMETER_SET_TYPE params;

    if (len == NULL)
        return BUFFER_E;

    switch (key->level) {
        case WC_ML_DSA_44:
            params = CKP_ML_DSA_44;
            break;
        case WC_ML_DSA_65:
            params = CKP_ML_DSA_65;
            break;
        case WC_ML_DSA_87:
            params = CKP_ML_DSA_87;
            break;
        default:
            return ASN_PARSE_E;
    }

    if (data == NULL)
        *len = sizeof(CK_ML_DSA_PARAMETER_SET_TYPE);
    else if (*len < sizeof(CK_ML_DSA_PARAMETER_SET_TYPE))
        ret = BUFFER_E;
    else {
        XMEMCPY(data, &params, sizeof(CK_ML_DSA_PARAMETER_SET_TYPE));
        *len = sizeof(CK_ML_DSA_PARAMETER_SET_TYPE);
    }

    return ret;
}

static int GetMldsaPublicKey(wc_MlDsaKey* key, byte* data, CK_ULONG* len)
{
    int ret = 0;
    word32 dataLen = 0;
    byte level = 0;

    ret = wc_MlDsaKey_GetParams(key, &level);
    if (ret != 0)
        return ret;

    if (level == WC_ML_DSA_44)
        dataLen = WC_MLDSA_44_PUB_KEY_SIZE;
    else if (level == WC_ML_DSA_65)
        dataLen = WC_MLDSA_65_PUB_KEY_SIZE;
    else if (level == WC_ML_DSA_87)
        dataLen = WC_MLDSA_87_PUB_KEY_SIZE;
    else
        return ASN_PARSE_E;

    if (data == NULL)
        *len = dataLen;
    else if (*len < dataLen)
        ret = BUFFER_E;
    else {
        ret = wc_MlDsaKey_ExportPubRaw(key, data, &dataLen);
        if (ret == 0)
            *len = dataLen;
    }

    return ret;
}

static int GetMldsaPrivateKey(wc_MlDsaKey* key, byte* data, CK_ULONG* len)
{
    int ret = 0;
    word32 dataLen = 0;
    byte level = 0;

    ret = wc_MlDsaKey_GetParams(key, &level);
    if (ret != 0)
        return ret;

    if (level == WC_ML_DSA_44)
        dataLen = WC_MLDSA_44_KEY_SIZE;
    else if (level == WC_ML_DSA_65)
        dataLen = WC_MLDSA_65_KEY_SIZE;
    else if (level == WC_ML_DSA_87)
        dataLen = WC_MLDSA_87_KEY_SIZE;
    else
        return ASN_PARSE_E;

    if (data == NULL)
        *len = dataLen;
    else if (*len < dataLen)
        ret = BUFFER_E;
    else {
        PRIVATE_KEY_UNLOCK();
        ret = wc_MlDsaKey_ExportPrivRaw(key, data, &dataLen);
        PRIVATE_KEY_LOCK();
        if (ret == 0)
            *len = dataLen;
    }

    return ret;
}

/**
 * Get a ML-DSA object's data as an attribute.
 *
 * @param  object  [in]      Object object.
 * @param  type    [in]      Attribute type.
 * @param  data    [in]      Attribute data buffer.
 * @param  len     [in,out]  On in, length of attribute data buffer in bytes.
 *                           On out, length of attribute data in bytes.
 * @return  BUFFER_E when buffer is too small for data.
 *          NOT_AVAILABLE_E when attribute type is not supported.
 *          0 on success.
 */
static int MldsaObject_GetAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type,
                               byte* data, CK_ULONG* len)
{
    int ret = 0;
    int noPriv = (((object->opFlag & WP11_FLAG_SENSITIVE) != 0) ||
                  ((object->opFlag & WP11_FLAG_EXTRACTABLE) == 0));
    int noPub = 0;
    int noKey = (wp11_Object_KeyStateLocked(object) != 0);

    if (!object->data.mldsaKey->prvKeySet)
        noPriv = 1;
    if (!object->data.mldsaKey->pubKeySet)
        noPub = 1;

    switch (type) {
        case CKA_PARAMETER_SET:
            if (noKey) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            else
                ret = GetMldsaParams(object->data.mldsaKey, data, len);
            break;
        case CKA_SEED:
            *len = CK_UNAVAILABLE_INFORMATION;
            if ((object->objClass == CKO_PRIVATE_KEY) && (noPriv || noKey))
                ret = CKR_ATTRIBUTE_SENSITIVE;
            else
                ret = NOT_AVAILABLE_E;
            break;
        case CKA_VALUE:
            if (object->objClass == CKO_PRIVATE_KEY) {
                if (noPriv || noKey) {
                    *len = CK_UNAVAILABLE_INFORMATION;
                    ret = CKR_ATTRIBUTE_SENSITIVE;
                }
                else
                    ret = GetMldsaPrivateKey(object->data.mldsaKey, data, len);
            }
            else if (object->objClass == CKO_PUBLIC_KEY) {
                if (noPub) {
                    *len = CK_UNAVAILABLE_INFORMATION;
                    ret = NOT_AVAILABLE_E;
                }
                else
                    ret = GetMldsaPublicKey(object->data.mldsaKey, data, len);
            }
            break;
        default:
            ret = NOT_AVAILABLE_E;
            break;
    }

    return ret;
}
#endif /* WOLFPKCS11_MLDSA */

#ifndef NO_DH
/**
 * Get a DH object's data as an attribute.
 *
 * @param  object  [in]      Object object.
 * @param  type    [in]      Attribute type.
 * @param  data    [in]      Attribute data buffer.
 * @param  len     [in,out]  On in, length of attribute data buffer in bytes.
 *                           On out, length of attribute data in bytes.
 * @return  BUFFER_E when buffer is too small for data.
 *          NOT_AVAILABLE_E when attribute type is not supported.
 *          0 on success.
 */
static int DhObject_GetAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type,
                            byte* data, CK_ULONG* len)
{
    int ret = 0;
    int noPriv = (((object->opFlag & WP11_FLAG_SENSITIVE) != 0) ||
                 ((object->opFlag & WP11_FLAG_EXTRACTABLE) == 0));

    switch (type) {
        case CKA_PRIME:
            ret = GetMPIData(&object->data.dhKey->params.p, data, len);
            break;
        case CKA_BASE:
            ret = GetMPIData(&object->data.dhKey->params.g, data, len);
            break;
        case CKA_VALUE:
            /* Public key held in key when object class is CKO_PUBLIC_KEY and
             * private key when object class is CKO_PRIVATE_KEY.
             */
            if (object->objClass != CKO_PRIVATE_KEY ||
                    (!noPriv && wp11_Object_KeyStateLocked(object) == 0)) {
                ret = GetData(object->data.dhKey->key, object->data.dhKey->len,
                                                                     data, len);
            }
            else {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            break;
        case CKA_WRAP_TEMPLATE:
        case CKA_UNWRAP_TEMPLATE:
        case CKA_DERIVE_TEMPLATE:
        default:
            ret = NOT_AVAILABLE_E;
            break;
    }

    return ret;
}
#endif /* !NO_DH */

#ifdef WOLFPKCS11_MLKEM
static int GetMlKemParams(MlKemKey* key, byte* data, CK_ULONG* len)
{
    CK_ML_KEM_PARAMETER_SET_TYPE params;

    if (len == NULL)
        return BUFFER_E;

    switch (key->type) {
        case WC_ML_KEM_512:
            params = CKP_ML_KEM_512;
            break;
        case WC_ML_KEM_768:
            params = CKP_ML_KEM_768;
            break;
        case WC_ML_KEM_1024:
            params = CKP_ML_KEM_1024;
            break;
        default:
            return ASN_PARSE_E;
    }

    if (data == NULL)
        *len = sizeof(CK_ML_KEM_PARAMETER_SET_TYPE);
    else if (*len < sizeof(CK_ML_KEM_PARAMETER_SET_TYPE))
        return BUFFER_E;
    else {
        XMEMCPY(data, &params, sizeof(CK_ML_KEM_PARAMETER_SET_TYPE));
        *len = sizeof(CK_ML_KEM_PARAMETER_SET_TYPE);
    }

    return 0;
}

static int GetMlKemPublicKey(MlKemKey* key, byte* data, CK_ULONG* len)
{
    int ret = 0;
    word32 dataLen = 0;

    ret = wc_MlKemKey_PublicKeySize(key, &dataLen);
    if (ret != 0)
        return ret;

    if (data == NULL)
        *len = dataLen;
    else if (*len < dataLen)
        ret = BUFFER_E;
    else {
        ret = wc_MlKemKey_EncodePublicKey(key, data, dataLen);
        if (ret == 0)
            *len = dataLen;
    }

    return ret;
}

static int GetMlKemPrivateKey(MlKemKey* key, byte* data, CK_ULONG* len)
{
    int ret = 0;
    word32 dataLen = 0;

    ret = wc_MlKemKey_PrivateKeySize(key, &dataLen);
    if (ret != 0)
        return ret;

    if (data == NULL)
        *len = dataLen;
    else if (*len < dataLen)
        ret = BUFFER_E;
    else {
        PRIVATE_KEY_UNLOCK();
        ret = wc_MlKemKey_EncodePrivateKey(key, data, dataLen);
        PRIVATE_KEY_LOCK();
        if (ret == 0)
            *len = dataLen;
    }

    return ret;
}

/**
 * Get a ML-KEM object's data as an attribute.
 *
 * @param  object  [in]      Object object.
 * @param  type    [in]      Attribute type.
 * @param  data    [in]      Attribute data buffer.
 * @param  len     [in,out]  On in, length of attribute data buffer in bytes.
 *                           On out, length of attribute data in bytes.
 * @return  BUFFER_E when buffer is too small for data.
 *          NOT_AVAILABLE_E when attribute type is not supported.
 *          0 on success.
 */
static int MlKemObject_GetAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type,
                               byte* data, CK_ULONG* len)
{
    int ret = 0;
    int noPriv = (((object->opFlag & WP11_FLAG_SENSITIVE) != 0) ||
                               ((object->opFlag & WP11_FLAG_EXTRACTABLE) == 0));
    int noPub = 0;
    int noKey = (wp11_Object_KeyStateLocked(object) != 0);

    if (!(object->data.mlKemKey->flags & MLKEM_FLAG_PRIV_SET))
        noPriv = 1;
    if (!(object->data.mlKemKey->flags & MLKEM_FLAG_PUB_SET))
        noPub = 1;

    switch (type) {
        case CKA_PARAMETER_SET:
            if (noKey) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            else
                ret = GetMlKemParams(object->data.mlKemKey, data, len);
            break;
        case CKA_SEED:
            *len = CK_UNAVAILABLE_INFORMATION;
            if ((object->objClass == CKO_PRIVATE_KEY) && (noPriv || noKey))
                ret = CKR_ATTRIBUTE_SENSITIVE;
            else
                ret = NOT_AVAILABLE_E;
            break;
        case CKA_VALUE:
            if (object->objClass == CKO_PRIVATE_KEY) {
                if (noPriv || noKey) {
                    *len = CK_UNAVAILABLE_INFORMATION;
                    ret = CKR_ATTRIBUTE_SENSITIVE;
                }
                else
                    ret = GetMlKemPrivateKey(object->data.mlKemKey, data, len);
            }
            else if (object->objClass == CKO_PUBLIC_KEY) {
                if (noPub) {
                    *len = CK_UNAVAILABLE_INFORMATION;
                    ret = NOT_AVAILABLE_E;
                }
                else
                    ret = GetMlKemPublicKey(object->data.mlKemKey, data, len);
            }
            break;
        default:
            ret = NOT_AVAILABLE_E;
            break;
    }

    return ret;
}
#endif /* WOLFPKCS11_MLKEM */

int WP11_Generic_SerializeKey(WP11_Object* object, byte* output, word32* poutsz)
{
    int ret;

    if (object == NULL || poutsz == NULL)
        return PARAM_E;

    if (!WP11_KeyType_IsSecret(object->type))
        return OBJ_TYPE_E;

    if (object->objClass != CKO_SECRET_KEY)
        return OBJ_TYPE_E;

    if (object->lock != NULL)
        WP11_Lock_LockRO(object->lock);
    ret = wp11_Object_KeyStateLocked(object);
    if (ret == 0 && output != NULL) {
        if (*poutsz < object->data.symmKey->len)
            ret = PARAM_E;
        else
            XMEMCPY(output, object->data.symmKey->data,
                    object->data.symmKey->len);
    }
    if (ret == 0)
        *poutsz = object->data.symmKey->len;
    if (object->lock != NULL)
        WP11_Lock_UnlockRO(object->lock);

    return ret;
}

/**
 * Get a secret object's data as an attribute.
 *
 * @param  object  [in]      Object object.
 * @param  type    [in]      Attribute type.
 * @param  data    [in]      Attribute data buffer.
 * @param  len     [in,out]  On in, length of attribute data buffer in bytes.
 *                           On out, length of attribute data in bytes.
 * @return  BUFFER_E when buffer is too small for data.
 *          NOT_AVAILABLE_E when attribute type is not supported.
 *          0 on success.
 */
static int SecretObject_GetAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type,
                                byte* data, CK_ULONG* len)
{
    int ret = 0;
    int noPriv = ((object->opFlag & WP11_FLAG_SENSITIVE) != 0 ||
                 (object->opFlag & WP11_FLAG_EXTRACTABLE) == 0);

    switch (type) {
        case CKA_VALUE:
            if (noPriv || wp11_Object_KeyStateLocked(object) != 0) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            else
                ret = GetData(object->data.symmKey->data,
                                           object->data.symmKey->len, data, len);
            break;
        case CKA_VALUE_LEN:
            ret = GetULong(object->data.symmKey->len, data, len);
            break;
        case CKA_WRAP_TEMPLATE:
        case CKA_UNWRAP_TEMPLATE:
        default:
            ret = NOT_AVAILABLE_E;
            break;
    }

    return ret;
}

#ifndef NO_SHA
static int GetSha1CheckValue(const byte* dataIn, int inLen, byte* dataOut,
    CK_ULONG* outLen)
{
    int ret;
    byte hash[WC_SHA_DIGEST_SIZE];

    if (dataOut == NULL) {
        if (outLen != NULL) {
            *outLen = PKCS11_CHECK_VALUE_SIZE;
            return CKR_OK;
        }
        return BUFFER_E;
    }

    if (*outLen < PKCS11_CHECK_VALUE_SIZE) {
        *outLen = PKCS11_CHECK_VALUE_SIZE;
        return BUFFER_E;
    }

    ret = wc_Hash(WC_HASH_TYPE_SHA, dataIn, inLen, hash, WC_SHA_DIGEST_SIZE);
    if (ret == 0) {
        XMEMCPY(dataOut, hash, PKCS11_CHECK_VALUE_SIZE);
        *outLen = PKCS11_CHECK_VALUE_SIZE;
    }
    /* Only the first three bytes are public. The full hash of a generic
     * secret can be its effective HMAC key. */
    wc_ForceZero(hash, sizeof(hash));

    return (ret == 0) ? CKR_OK : CKR_FUNCTION_FAILED;
}
#endif

#ifdef HAVE_AESECB
/* AES check value: first three bytes of the ECB encryption of one block of
 * zero bytes (PKCS#11 3.2 section 6.10.2). */
static int GetEcbCheckValue(WP11_Object* secret, byte* dataOut,
    CK_ULONG* outLen)
{
    int ret;
    byte zero[AES_BLOCK_SIZE];
    byte enc[AES_BLOCK_SIZE];
    word32 encLen = (word32)sizeof(enc);

    if (dataOut == NULL) {
        if (outLen != NULL) {
            *outLen = PKCS11_CHECK_VALUE_SIZE;
            return CKR_OK;
        }
        return BUFFER_E;
    }

    if (*outLen < PKCS11_CHECK_VALUE_SIZE) {
        *outLen = PKCS11_CHECK_VALUE_SIZE;
        return BUFFER_E;
    }

    XMEMSET(zero, 0, sizeof(zero));
    ret = WP11_AesEcb_Encrypt(zero, (word32)sizeof(zero), enc, &encLen, secret,
        NULL);
    if (ret == 0) {
        XMEMCPY(dataOut, enc, PKCS11_CHECK_VALUE_SIZE);
        *outLen = PKCS11_CHECK_VALUE_SIZE;
    }
    /* Only the first three bytes are public. The full block is the AES-GCM
     * hash subkey for this key. */
    wc_ForceZero(enc, sizeof(enc));

    return (ret == 0) ? CKR_OK : CKR_FUNCTION_FAILED;
}
#endif

/* Get the check value of a secret key. The algorithm is defined per key type;
 * key types without one report the attribute as unavailable. */
static int GetSecretKeyCheckValue(WP11_Object* secret, byte* data,
    CK_ULONG* len)
{
    int ret;

    switch (secret->type) {
#ifdef HAVE_AESECB
        case CKK_AES:
            ret = GetEcbCheckValue(secret, data, len);
            break;
#endif
#ifndef NO_SHA
        case CKK_GENERIC_SECRET:
            /* First three bytes of the SHA-1 hash of CKA_VALUE (PKCS#11 3.2
             * section 6.8.2). */
            ret = GetSha1CheckValue(secret->data.symmKey->data,
                (int)secret->data.symmKey->len, data, len);
            break;
#endif
        default:
            (void)data;
            (void)len;
            ret = NOT_AVAILABLE_E;
            break;
    }

    return ret;
}

/**
 * Get the data for an attribute from the object.
 *
 * @param  object  [in]      Object object.
 * @param  type    [in]      Attribute type.
 * @param  data    [in]      Attribute data buffer.
 * @param  len     [in,out]  On in, length of data buffer in bytes.
 *                           On out, length of data in bytes.
 * @return  BUFFER_E when buffer is too small for data.
 *          NOT_AVAILABLE_E when attribute type is not supported.
 *          CKR_ATTRIBUTE_TYPE_INVALID when attribute is not valid for the
 *          object's class.
 *          0 on success.
 */
int WP11_Object_GetAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type, byte* data,
                        CK_ULONG* len)
{
    int ret = NOT_AVAILABLE_E;

    if (object->lock != NULL)
        WP11_Lock_LockRO(object->lock);

    switch (type) {
        case CKA_CLASS:
            ret = GetULong(object->objClass, data, len);
            break;
        case CKA_LABEL:
            ret = GetData(object->label, object->labelLen, data, len);
            break;
        case CKA_UNIQUE_ID:
            ret = GetUniqueId(object, data, len);
            break;
        case CKA_TOKEN:
            ret = GetBool(object->onToken, data, len);
            break;
        case CKA_PRIVATE:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_PRIVATE, data, len);
            break;
        case CKA_SENSITIVE:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_SENSITIVE, data,
                                                                           len);
            break;
        case CKA_EXTRACTABLE:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_EXTRACTABLE, data,
                                                                           len);
            break;
        case CKA_MODIFIABLE:
            /* PKCS#11 default is CK_TRUE; inverted flag matches the
             * NOT_COPYABLE/NOT_DESTROYABLE pattern. */
            ret = GetBool(
                !(object->opFlag & WP11_FLAG_NOT_MODIFIABLE), data, len);
            break;
        case CKA_ALWAYS_SENSITIVE:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_ALWAYS_SENSITIVE,
                                                                     data, len);
            break;
        case CKA_NEVER_EXTRACTABLE:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_NEVER_EXTRACTABLE,
                                                                     data, len);
            break;
        case CKA_ALWAYS_AUTHENTICATE:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_ALWAYS_AUTHENTICATE,
                                                                     data, len);
            break;
        case CKA_WRAP_WITH_TRUSTED:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_WRAP_WITH_TRUSTED,
                                                                     data, len);
            break;
        case CKA_TRUSTED:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_TRUSTED, data, len);
            break;
        case CKA_COPYABLE:
#ifdef WOLFPKCS11_LEGACY_COPYABLE_FALSE_DEFAULT
            ret = GetBool(CK_FALSE, data, len);
#else
            ret = GetBool(
                !(object->opFlag & WP11_FLAG_NOT_COPYABLE), data, len);
#endif
            break;
        case CKA_DESTROYABLE:
            ret = GetBool(
                !(object->opFlag & WP11_FLAG_NOT_DESTROYABLE), data, len);
            break;
        case CKA_APPLICATION:
            if (object->objClass == CKO_DATA) {
                ret = GetDataAttr(object, type, data, len);
            }
            else {
                /* Not available for other object types */
                ret = NOT_AVAILABLE_E;
            }
            break;
        case CKA_ID:
            ret = GetData(object->keyId, object->keyIdLen, data, len);
            break;
        case CKA_KEY_TYPE:
            /* Only key objects have a key type. Other classes reuse
             * object->type, e.g. certificates store CKA_CERTIFICATE_TYPE. */
            if (object->objClass == CKO_PUBLIC_KEY ||
                    object->objClass == CKO_PRIVATE_KEY ||
                    object->objClass == CKO_SECRET_KEY)
                ret = GetULong(object->type, data, len);
            else
                ret = CKR_ATTRIBUTE_TYPE_INVALID;
            break;
        case CKA_START_DATE:
            if (object->startDate[0] == '\0') {
                *len = 0;
                ret = CKR_OK;
            }
            else
                ret = GetData((byte*)object->startDate,
                                          sizeof(object->startDate), data, len);
            break;
        case CKA_END_DATE:
            if (object->endDate[0] == '\0') {
                *len = 0;
                ret = CKR_OK;
            }
            else
                ret = GetData((byte*)object->endDate, sizeof(object->endDate),
                                                                     data, len);
            break;
        case CKA_LOCAL:
            ret = GetBool(object->local, data, len);
            break;
        case CKA_KEY_GEN_MECHANISM:
            ret = GetULong(object->keyGenMech, data, len);
            break;
        case CKA_ALLOWED_MECHANISMS:
            /* Not available */
            break;

        case CKA_ENCRYPT:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_ENCRYPT, data, len);
            break;
        case CKA_DECRYPT:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_DECRYPT, data, len);
            break;
        case CKA_VERIFY:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_VERIFY, data, len);
            break;
        case CKA_VERIFY_RECOVER:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_VERIFY_RECOVER, data,
                                len);
            break;
        case CKA_SIGN:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_SIGN, data, len);
            break;
        case CKA_SIGN_RECOVER:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_SIGN_RECOVER, data,
                                len);
            break;
        case CKA_WRAP:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_WRAP, data, len);
            break;
        case CKA_UNWRAP:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_UNWRAP, data, len);
            break;
        case CKA_DERIVE:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_DERIVE, data, len);
            break;
        case CKA_ENCAPSULATE:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_ENCAPSULATE, data,
                                len);
            break;
        case CKA_DECAPSULATE:
            ret = GetOpFlagBool(object->opFlag, WP11_FLAG_DECAPSULATE, data,
                                len);
            break;
        case CKA_CERTIFICATE_TYPE:
            if (object->objClass == CKO_CERTIFICATE)
                ret = GetULong(object->data.cert.type, data, len);
            else
                ret = CKR_ATTRIBUTE_TYPE_INVALID;
            break;
        case CKA_CHECK_VALUE:
            if (object->objClass == CKO_CERTIFICATE) {
#ifndef NO_SHA
                ret = GetSha1CheckValue(object->data.cert.data,
                    object->data.cert.len, data, len);
#else
                ret = NOT_AVAILABLE_E;
#endif
            }
            else if (object->objClass == CKO_SECRET_KEY &&
                     wp11_Object_KeyStateLocked(object) != 0) {
                *len = CK_UNAVAILABLE_INFORMATION;
                ret = CKR_ATTRIBUTE_SENSITIVE;
            }
            else if (object->objClass == CKO_SECRET_KEY)
                ret = GetSecretKeyCheckValue(object, data, len);
            else
                ret = NOT_AVAILABLE_E;
            break;

        default:
            {
                if (object->objClass == CKO_CERTIFICATE)
                    ret = GetCertAttr(object, type, data, len);
#if defined(WOLFPKCS11_NSS)
                else if (object->objClass == CKO_NSS_TRUST)
                    ret = GetTrustAttr(object, type, data, len);
#endif
                else if (object->objClass == CKO_DATA)
                    ret = GetDataAttr(object, type, data, len);
                else if (type == CKA_SUBJECT &&
                         (object->objClass == CKO_PUBLIC_KEY ||
                          object->objClass == CKO_PRIVATE_KEY)) {
                    ret = GetData(object->subject, object->subjectLen, data,
                                  len);
                }
                else {
                    switch (object->type) {
#ifndef NO_RSA
                        case CKK_RSA:
                            ret = RsaObject_GetAttr(object, type, data, len);
                            break;
#endif
#ifdef HAVE_ECC
                        case CKK_EC:
                            ret = EcObject_GetAttr(object, type, data, len);
                            break;
#endif
#ifdef WOLFPKCS11_MLDSA
                        case CKK_ML_DSA:
                            ret = MldsaObject_GetAttr(object, type, data, len);
                            break;
#endif
#ifndef NO_DH
                        case CKK_DH:
                            ret = DhObject_GetAttr(object, type, data, len);
                            break;
#endif
#ifdef WOLFPKCS11_MLKEM
                        case CKK_ML_KEM:
                            ret = MlKemObject_GetAttr(object, type, data, len);
                            break;
#endif
#ifdef WOLFPKCS11_LMS
                        case CKK_HSS:
                            ret = wp11_HssObject_GetAttr(object, type, data,
                                                         len);
                            break;
#endif
#ifdef WOLFPKCS11_XMSS
                        case CKK_XMSS:
                        case CKK_XMSSMT:
                            ret = wp11_XmssObject_GetAttr(object, type, data,
                                                          len);
                            break;
#endif
#ifndef NO_AES
                        case CKK_AES:
#endif
#ifdef WOLFPKCS11_HKDF
                        case CKK_HKDF:
#endif
                        case CKK_GENERIC_SECRET:
                            ret = SecretObject_GetAttr(object, type, data, len);
                            break;
                    }
                }
                break;
            }
    #ifdef WOLFSSL_STM32U5_DHUK
        case CKA_WOLFSSL_DHUK_IV:
            ret = GetData((byte*)object->dhukIv, object->dhukIvLen,
                    data, len);
            break;
    #endif

        case CKA_WOLFSSL_DEVID:
            ret = GetULong(object->devId, data, len);
            break;
    }

    if (object->lock != NULL)
        WP11_Lock_UnlockRO(object->lock);

    return ret;
}


/**
 * Set the operation flag against the object.
 *
 * @param  object  [in]  Object object.
 * @param  flag    [in]  Operation flag value.
 * @param  set     [in]  Whether the flag is to be set (or cleared).
 */
static void WP11_Object_SetOpFlag(WP11_Object* object, word32 flag, int set)
{
    if (set)
        object->opFlag |= flag;
    else
        object->opFlag &= ~flag;
}

/**
 * Set the key identifier against the object.
 *
 * @param  object    [in]  Object object.
 * @param  keyId     [in]  Key identifier data.
 * @param  keyIdLen  [in]  Length of key identifier in bytes.
 * @return  BAD_FUNC_ARG when keyId is NULL and keyIdLen is not zero.
 *          MEMORY_E when dynamic memory allocation fails.
 *          0 on success.
 */
static int WP11_Object_SetKeyId(WP11_Object* object, unsigned char* keyId,
                                int keyIdLen)
{
    int ret = 0;
    unsigned char* newId = NULL;

    if (keyId == NULL && keyIdLen > 0)
        return BAD_FUNC_ARG;

    /* Build the replacement first so a failure keeps the current value. */
    if (keyIdLen > 0) {
        newId = (unsigned char*)XMALLOC(keyIdLen, NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
        if (newId == NULL)
            ret = MEMORY_E;
        else
            XMEMCPY(newId, keyId, keyIdLen);
    }
    if (ret == 0) {
        XFREE(object->keyId, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        object->keyId = newId;
        object->keyIdLen = (newId != NULL) ? keyIdLen : 0;
    }

    return ret;
}

/**
 * Set the attribute against the object.
 *
 * @param  attribute    [out] Object attribute.
 * @param  attributeLen [out] Length of attribute in bytes.
 * @param  data         [in]  Data to be set.
 * @param  dataLen      [in]  Length of data in bytes.
 * @return  BAD_FUNC_ARG when data is NULL and dataLen is not zero.
 *          MEMORY_E when dynamic memory allocation fails.
 *          0 on success.
 */
static int WP11_Object_SetData(byte** attribute, int* attributeLen, byte* data,
                                int dataLen)
{
    int ret = 0;
    byte* newData = NULL;

    if (data == NULL && dataLen > 0)
        return BAD_FUNC_ARG;

    /* Build the replacement first so a failure keeps the current value. */
    if (dataLen > 0) {
        newData = (byte*)XMALLOC(dataLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (newData == NULL)
            ret = MEMORY_E;
        else
            XMEMCPY(newData, data, dataLen);
    }
    if (ret == 0) {
        XFREE(*attribute, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        *attribute = newData;
        *attributeLen = (newData != NULL) ? dataLen : 0;
    }

    return ret;
}

/**
 * Set the start date.
 *
 * @param  object     [in]  Object object.
 * @param  startDate  [in]  Start data as a string.
 * @param  len        [in]  Length of string. Zero clears the date.
 * @return  BUFFER_E when string is too small.
 *          0 on success.
 */
static int WP11_Object_SetStartDate(WP11_Object* object, char* startDate,
                                    int len)
{
    int ret = 0;

    if (len == 0)
        XMEMSET(object->startDate, 0, sizeof(object->startDate));
    else if (len != sizeof(object->startDate))
        ret = BUFFER_E;
    else
        XMEMCPY(object->startDate, startDate, sizeof(object->startDate));

    return ret;
}

/**
 * Set the end date.
 *
 * @param  object   [in]  Object object.
 * @param  endData  [in]  End data as a string.
 * @param  len      [in]  Length of string. Zero clears the date.
 * @return  BUFFER_E when string is too small.
 *          0 on success.
 */
static int WP11_Object_SetEndDate(WP11_Object* object, char* endDate, int len)
{
    int ret = 0;

    if (len == 0)
        XMEMSET(object->endDate, 0, sizeof(object->endDate));
    else if (len != sizeof(object->endDate))
        ret = BUFFER_E;
    else
        XMEMCPY(object->endDate, endDate, sizeof(object->endDate));

    return ret;
}

#ifndef WOLFPKCS11_NO_STORE
/**
 * Track a change to a token object's policy so its key data is bound to the
 * new policy when next stored. The change is undone when the key data is not
 * decoded, as it could not be bound. Caller holds the object's lock when it
 * is on a token.
 *
 * @param  object     [in]  Object object.
 * @param  prevClass  [in]  Object class before the change.
 * @param  prevFlag   [in]  Operational flags before the change.
 * @return  BAD_STATE_E when the key data is not decoded.
 *          0 on success.
 */
static int wp11_Object_PolicyChanged(WP11_Object* object,
                                     CK_OBJECT_CLASS prevClass, word32 prevFlag)
{
    int ret = 0;
    word32 skip = WP11_FLAG_POLICY_EXCLUDED;

#ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
    /* The record of a stateful key binds its own set of flags. */
    if (wp11_Stateful_IsKey(object))
        skip = WP11_STATEFUL_POLICY_SKIP;
#endif
    if (object->onToken && wp11_Object_IsEncrypted(object) &&
            (object->objClass != prevClass ||
             ((object->opFlag ^ prevFlag) & ~skip) != 0)) {
        if (wp11_Object_KeyStateLocked(object) != 0
        #ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
                /* A stateful record that does not load cannot be re-sealed. */
                || (wp11_Stateful_IsKey(object) &&
                    (object->statefulState & (WP11_STATEFUL_VALID |
                                              WP11_STATEFUL_EXHAUSTED)) == 0)
        #endif
                ) {
            object->objClass = prevClass;
            object->opFlag = prevFlag;
            ret = BAD_STATE_E;
        }
        else {
            object->unbound = 1;
        }
    }

    return ret;
}
#endif

/* Whether a flag change is one the spec allows only in one direction. */
static int wp11_Object_OneWayRefused(WP11_Object* object,
                                     CK_ATTRIBUTE_TYPE type, byte* data)
{
    word32 flags = object->opFlag;

    switch (type) {
        case CKA_SENSITIVE:
            return (flags & WP11_FLAG_SENSITIVE) != 0 && !*(CK_BBOOL*)data;
        case CKA_EXTRACTABLE:
            return (flags & WP11_FLAG_EXTRACTABLE) == 0 && *(CK_BBOOL*)data;
        case CKA_WRAP_WITH_TRUSTED:
            return (flags & WP11_FLAG_WRAP_WITH_TRUSTED) != 0 &&
                   !*(CK_BBOOL*)data;
        case CKA_ALWAYS_AUTHENTICATE:
            return (flags & WP11_FLAG_ALWAYS_AUTHENTICATE) != 0 &&
                   !*(CK_BBOOL*)data;
        case CKA_COPYABLE:
            return (flags & WP11_FLAG_NOT_COPYABLE) != 0 && *(CK_BBOOL*)data;
        case CKA_DESTROYABLE:
            return (flags & WP11_FLAG_NOT_DESTROYABLE) != 0 &&
                   *(CK_BBOOL*)data;
        default:
            return 0;
    }
}

#ifdef DEBUG_WOLFPKCS11
static void (*wp11_objectUpdateHook)(void) = NULL;

/**
 * Test hook: called by WP11_Object_UpdateAttr before it locks the object.
 *
 * @param  hook  [in]  Function to call, or NULL to remove the hook.
 */
WP11_API void WP11_Object_SetUpdateHook(void (*hook)(void))
{
    wp11_objectUpdateHook = hook;
}
#endif

static int wp11_Object_SetAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type,
                               byte* data, CK_ULONG len, int update)
{
    int ret = 0;
#ifndef WOLFPKCS11_NO_STORE
    CK_OBJECT_CLASS prevClass;
    word32 prevFlag;
#endif

    if (object->lock != NULL)
        WP11_Lock_LockRW(object->lock);
    if (update && wp11_Object_OneWayRefused(object, type, data)) {
        if (object->lock != NULL)
            WP11_Lock_UnlockRW(object->lock);
        return NOT_AVAILABLE_E;
    }
#ifndef WOLFPKCS11_NO_STORE
    prevClass = object->objClass;
    prevFlag = object->opFlag;
#endif

    switch (type) {
        case CKA_CLASS:
            object->objClass = *(CK_ULONG*)data;
            break;
        case CKA_DECRYPT:
            WP11_Object_SetOpFlag(object, WP11_FLAG_DECRYPT, *(CK_BBOOL*)data);
            break;
        case CKA_ENCRYPT:
            WP11_Object_SetOpFlag(object, WP11_FLAG_ENCRYPT, *(CK_BBOOL*)data);
            break;
        case CKA_SIGN:
            WP11_Object_SetOpFlag(object, WP11_FLAG_SIGN, *(CK_BBOOL*)data);
            break;
        case CKA_VERIFY:
            WP11_Object_SetOpFlag(object, WP11_FLAG_VERIFY, *(CK_BBOOL*)data);
            break;
        case CKA_SIGN_RECOVER:
            WP11_Object_SetOpFlag(object, WP11_FLAG_SIGN_RECOVER,
                                  *(CK_BBOOL*)data);
            break;
        case CKA_VERIFY_RECOVER:
            WP11_Object_SetOpFlag(object, WP11_FLAG_VERIFY_RECOVER,
                                  *(CK_BBOOL*)data);
            break;
        case CKA_WRAP:
            WP11_Object_SetOpFlag(object, WP11_FLAG_WRAP, *(CK_BBOOL*)data);
            break;
        case CKA_UNWRAP:
            WP11_Object_SetOpFlag(object, WP11_FLAG_UNWRAP, *(CK_BBOOL*)data);
            break;
        case CKA_DERIVE:
            WP11_Object_SetOpFlag(object, WP11_FLAG_DERIVE, *(CK_BBOOL*)data);
            break;
        case CKA_COPYABLE:
            /* Stored as the inverse: flag set when value is CK_FALSE. */
            WP11_Object_SetOpFlag(object, WP11_FLAG_NOT_COPYABLE,
                                  !*(CK_BBOOL*)data);
            break;
        case CKA_DESTROYABLE:
            WP11_Object_SetOpFlag(object, WP11_FLAG_NOT_DESTROYABLE,
                                  !*(CK_BBOOL*)data);
            break;
        case CKA_ID:
            ret = WP11_Object_SetKeyId(object, data, (int)len);
            break;
        case CKA_LABEL:
            ret = WP11_Object_SetData(&object->label, &object->labelLen, data,
                                       (int)len);
            break;
        case CKA_CERTIFICATE_CATEGORY:
            object->category = (word32)*(CK_ULONG*)data;
            break;
        case CKA_PRIVATE:
            WP11_Object_SetOpFlag(object, WP11_FLAG_PRIVATE, *(CK_BBOOL*)data);
            break;
        case CKA_SENSITIVE:
            WP11_Object_SetOpFlag(object, WP11_FLAG_SENSITIVE,
                                  *(CK_BBOOL*)data);
            break;
        case CKA_EXTRACTABLE:
            WP11_Object_SetOpFlag(object, WP11_FLAG_EXTRACTABLE,
                                                              *(CK_BBOOL*)data);
            break;
        case CKA_MODIFIABLE:
            /* Inverted: store the NOT_MODIFIABLE bit when caller wants
             * CKA_MODIFIABLE=CK_FALSE. */
            WP11_Object_SetOpFlag(object, WP11_FLAG_NOT_MODIFIABLE,
                                  !(*(CK_BBOOL*)data));
            break;
        case CKA_ALWAYS_SENSITIVE:
            WP11_Object_SetOpFlag(object, WP11_FLAG_ALWAYS_SENSITIVE,
                                  *(CK_BBOOL*)data);
            break;
        case CKA_NEVER_EXTRACTABLE:
            WP11_Object_SetOpFlag(object, WP11_FLAG_NEVER_EXTRACTABLE,
                                  *(CK_BBOOL*)data);
            break;
        case CKA_ALWAYS_AUTHENTICATE:
            WP11_Object_SetOpFlag(object, WP11_FLAG_ALWAYS_AUTHENTICATE,
                                  *(CK_BBOOL*)data);
            break;
        case CKA_WRAP_WITH_TRUSTED:
            WP11_Object_SetOpFlag(object, WP11_FLAG_WRAP_WITH_TRUSTED,
                                  *(CK_BBOOL*)data);
            break;
        case CKA_TRUSTED:
            WP11_Object_SetOpFlag(object, WP11_FLAG_TRUSTED, *(CK_BBOOL*)data);
            break;
        case CKA_START_DATE:
            ret = WP11_Object_SetStartDate(object, (char*)data, (int)len);
            break;
        case CKA_END_DATE:
            ret = WP11_Object_SetEndDate(object, (char*)data, (int)len);
            break;
        case CKA_MODULUS_BITS:
        case CKA_MODULUS:
        case CKA_PRIVATE_EXPONENT:
        case CKA_PRIME_1:
        case CKA_PRIME_2:
        case CKA_EXPONENT_1:
        case CKA_EXPONENT_2:
        case CKA_COEFFICIENT:
        case CKA_PUBLIC_EXPONENT:
#ifndef NO_RSA
            if (object->type != CKK_RSA)
#endif
                ret = BAD_FUNC_ARG;
            break;
        case CKA_EC_PARAMS:
        case CKA_EC_POINT:
#ifdef HAVE_ECC
            if (object->type != CKK_EC)
#endif
                ret = BAD_FUNC_ARG;
            break;
        case CKA_PRIME:
        case CKA_BASE:
#ifndef NO_DH
            if (object->type != CKK_DH)
#endif
                ret = BAD_FUNC_ARG;
            break;
        case CKA_VALUE_LEN:
            switch (object->type) {
#ifndef NO_DH
                case CKK_DH:
#endif
#ifndef NO_AES
                case CKK_AES:
#endif
#ifdef WOLFPKCS11_HKDF
                case CKK_HKDF:
#endif
                case CKK_GENERIC_SECRET:
                    break;
                default:
                    ret = BAD_FUNC_ARG;
                    break;
            }
            break;
        case CKA_VALUE:
            if (object->objClass == CKO_CERTIFICATE) {
                break; /* Handled in WP11_Object_SetCert */
            }
            else if (object->objClass == CKO_DATA) {
                break; /* Handled in WP11_Object_SetDataObject */
            }
            switch (object->type) {
#ifdef HAVE_ECC
                case CKK_EC:
#endif
#ifdef WOLFPKCS11_MLDSA
                case CKK_ML_DSA:
#endif
#ifdef WOLFPKCS11_LMS
                case CKK_HSS:
#endif
#ifdef WOLFPKCS11_XMSS
                case CKK_XMSS:
                case CKK_XMSSMT:
#endif
#ifndef NO_DH
                case CKK_DH:
#endif
#ifdef WOLFPKCS11_MLKEM
                case CKK_ML_KEM:
#endif
#ifndef NO_AES
                case CKK_AES:
#endif
#ifdef WOLFPKCS11_HKDF
                case CKK_HKDF:
#endif
                case CKK_GENERIC_SECRET:
                    break;
                default:
                    ret = BAD_FUNC_ARG;
                    break;
            }
            break;
        case CKA_APPLICATION:
            if (object->objClass == CKO_DATA) {
                /* Handled in WP11_Object_DataObject */
            }
            else {
                ret = BAD_FUNC_ARG;
            }
            break;
        case CKA_OBJECT_ID:
            if (object->objClass == CKO_DATA) {
                /* Handled in WP11_Object_DataObject */
            }
            else {
                ret = BAD_FUNC_ARG;
            }
            break;
#ifdef WOLFPKCS11_NSS
        case CKA_CERT_SHA1_HASH:
        case CKA_CERT_MD5_HASH:
        case CKA_TRUST_SERVER_AUTH:
        case CKA_TRUST_CLIENT_AUTH:
        case CKA_TRUST_EMAIL_PROTECTION:
        case CKA_TRUST_CODE_SIGNING:
        case CKA_TRUST_STEP_UP_APPROVED:
            /* Handled in WP11_Object_SetTrust */
#ifdef WOLFPKCS11_NSS
        case CKA_NSS_DB:
            /* Ignored legacy field */
#endif
#endif
        case CKA_CERTIFICATE_TYPE:
            /* Handled in WP11_Object_SetCert */
        case CKA_KEY_TYPE:
            /* Handled in layer above */
        case CKA_TOKEN:
            /* Handled in layer above */
            break;
        case CKA_ISSUER:
        case CKA_SERIAL_NUMBER:
            /* Certificate attributes; NSS trust objects carry them too. */
            if (object->objClass != CKO_CERTIFICATE
#ifdef WOLFPKCS11_NSS
                    && object->objClass != CKO_NSS_TRUST
#endif
                    ) {
                ret = BAD_FUNC_ARG;
            }
            else if (type == CKA_ISSUER) {
                ret = WP11_Object_SetData(&object->issuer, &object->issuerLen,
                                          data, (int)len);
            }
            else {
                ret = WP11_Object_SetData(&object->serial, &object->serialLen,
                                          data, (int)len);
            }
            break;
        case CKA_SUBJECT:
            ret = WP11_Object_SetData(&object->subject, &object->subjectLen,
                                      data, (int)len);
            break;
#ifdef WOLFPKCS11_NSS
        case CKA_NSS_EMAIL:
            ret = WP11_Object_SetData(&object->email, &object->emailLen,
                                      data, (int)len);
            break;
#endif

        case CKA_AC_ISSUER:
        case CKA_ATTR_TYPES:
        case CKA_JAVA_MIDP_SECURITY_DOMAIN:
        case CKA_URL:
        case CKA_HASH_OF_SUBJECT_PUBLIC_KEY:
        case CKA_HASH_OF_ISSUER_PUBLIC_KEY:
        case CKA_NAME_HASH_ALGORITHM:
        case CKA_CHECK_VALUE:
            /* Fields are allowed, but not saved yet */
            if (object->objClass != CKO_CERTIFICATE) {
                ret = BAD_FUNC_ARG;
            }
            break;
        case CKA_PARAMETER_SET:
            switch (object->type) {
#ifdef WOLFPKCS11_MLDSA
            case CKK_ML_DSA:
                break;
#endif
#ifdef WOLFPKCS11_MLKEM
            case CKK_ML_KEM:
                break;
#endif
#ifdef WOLFPKCS11_XMSS
            /* CKA_PARAMETER_SET carries the XMSS/XMSS^MT OID. HSS (CKK_HSS)
             * has no such attribute in the PKCS#11 profile, so it is not
             * listed here and falls through to the default rejection. */
            case CKK_XMSS:
            case CKK_XMSSMT:
                break;
#endif
            default:
                ret = BAD_FUNC_ARG;
                break;
            }
            break;
        case CKA_SEED:
            switch (object->type) {
#ifdef WOLFPKCS11_MLDSA
                case CKK_ML_DSA:
                    break;
#endif
#ifdef WOLFPKCS11_MLKEM
                case CKK_ML_KEM:
                    break;
#endif
                default:
                    ret = BAD_FUNC_ARG;
                    break;
            }
            break;
        case CKA_ENCAPSULATE:
            switch (object->type) {
#ifdef WOLFPKCS11_MLKEM
                case CKK_ML_KEM:
                    if (object->objClass == CKO_PUBLIC_KEY) {
                        WP11_Object_SetOpFlag(object, WP11_FLAG_ENCAPSULATE,
                                              *(CK_BBOOL*)data);
                    }
                    else {
                        ret = BAD_FUNC_ARG;
                    }
                    break;
#endif
                default:
                    ret = BAD_FUNC_ARG;
                    break;
            }
            break;
        case CKA_DECAPSULATE:
            switch (object->type) {
#ifdef WOLFPKCS11_MLKEM
                case CKK_ML_KEM:
                    if (object->objClass == CKO_PRIVATE_KEY) {
                        WP11_Object_SetOpFlag(object, WP11_FLAG_DECAPSULATE,
                                              *(CK_BBOOL*)data);
                    }
                    else {
                        ret = BAD_FUNC_ARG;
                    }
                    break;
#endif
                default:
                    ret = BAD_FUNC_ARG;
                    break;
            }
            break;
        case CKA_WOLFSSL_DEVID:
        #ifdef WOLFPKCS11_STATEFUL_SIG_PRIVATE
            /* A device key signs on the device its record names. */
            if (wp11_Stateful_OnDevice(object) &&
                    (int)(*(CK_ULONG*)data) != object->devId) {
                ret = NOT_AVAILABLE_E;
            }
            else
        #endif
            {
                object->devId = (int)(*(CK_ULONG*)data);
            }
            break;
#ifdef WOLFPKCS11_LMS
        case CKA_HSS_LEVELS:
        case CKA_HSS_LMS_TYPE:
        case CKA_HSS_LMOTS_TYPE:
            /* Read-only; import and keygen check the values against the key,
             * so a key recreated from its own attributes is accepted. */
            if (object->type != CKK_HSS)
                ret = BAD_FUNC_ARG;
            break;
        case CKA_HSS_LMS_TYPES:
        case CKA_HSS_LMOTS_TYPES:
            /* Read-only, but the import pass does not check them, so a
             * supplied array is checked against the key here. */
            if (object->type != CKK_HSS)
                ret = BAD_FUNC_ARG;
            else
                ret = wp11_HssCheckTypesAttr(object, type, data, len);
            break;
        case CKA_KEYS_REMAINING:
            /* Read-only, reported by private keys of a sign-capable build. */
            ret = BAD_FUNC_ARG;
            break;
#endif

    #ifdef WOLFSSL_STM32U5_DHUK
        case CKA_WOLFSSL_DHUK_IV:
            ret = WP11_Object_SetData(&object->dhukIv, &object->dhukIvLen,
                                      data, (int)len);
            break;
    #endif

        default:
            ret = BAD_FUNC_ARG;
            break;
    }
#ifndef WOLFPKCS11_NO_STORE
    if (ret == 0)
        ret = wp11_Object_PolicyChanged(object, prevClass, prevFlag);
#endif

    if (object->lock != NULL)
        WP11_Lock_UnlockRW(object->lock);

    return ret;
}

/**
 * Set an attribute against the object.
 *
 * @param  object  [in]  Object object.
 * @param  type    [in]  Attribute type.
 * @param  data    [in]  Attribute data to set.
 * @param  len     [in]  Length of attribute data in bytes.
 * @return  BUFFER_E when data is too small.
 *          BAD_FUNC_ARG when type is not supported with object.
 *          BAD_STATE_E when a policy change cannot be bound to the stored key.
 *          0 on success.
 */
int WP11_Object_SetAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type, byte* data,
                        CK_ULONG len)
{
    return wp11_Object_SetAttr(object, type, data, len, 0);
}

/**
 * Set an attribute of an existing object, as WP11_Object_SetAttr does.
 *
 * @param  object  [in]  Object object.
 * @param  type    [in]  Attribute type.
 * @param  data    [in]  Attribute data to set.
 * @param  len     [in]  Length of attribute data in bytes.
 * @return  NOT_AVAILABLE_E when a one-way flag would change back.
 *          Other values as WP11_Object_SetAttr.
 */
int WP11_Object_UpdateAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type,
                           byte* data, CK_ULONG len)
{
#ifdef DEBUG_WOLFPKCS11
    if (wp11_objectUpdateHook != NULL)
        wp11_objectUpdateHook();
#endif
    return wp11_Object_SetAttr(object, type, data, len, 1);
}

/**
 * Mark an object as locally generated and record the mechanism used.
 *
 * @param  object     [in]  Object to update.
 * @param  mechanism  [in]  Generation mechanism.
 */
void WP11_Object_SetKeyGeneration(WP11_Object* object,
                                  CK_MECHANISM_TYPE mechanism)
{
    object->local = 1;
    object->keyGenMech = mechanism;
}

/**
 * Check whether the attribute matches in the object.
 *
 * @param  object  [in]  Object object.
 * @param  type    [in]  Attribute type.
 * @param  data    [in]  Attribute data.
 * @param  len     [in]  Length of attribute data.
 * @return  1 when attribute matches.
 *          0 when attribute doesn't match.
 */
int WP11_Object_MatchAttr(WP11_Object* object, CK_ATTRIBUTE_TYPE type,
                          byte* data, CK_ULONG len)
{
    int ret = 0;
    byte attrData[8];
    byte* ptr;
    CK_ULONG attrLen = len;

    /* A NULL search value with a non-zero length cannot match any stored
     * attribute and must not be dereferenced by the comparison below. */
    if (data == NULL && len != 0)
        return 0;

    /* Get the attribute data into the stack buffer if big enough. */
    if (len <= (int)sizeof(attrData)) {
        if (WP11_Object_GetAttr(object, type, attrData, &attrLen) == 0)
            ret = (attrLen == len) && WP11_ConstantCompare(attrData, data, (int)len);
    }
    else {
        /* Allocate a buffer to hold data and then compare. */
        ptr = (byte*)XMALLOC(len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (ptr != NULL) {
            if (WP11_Object_GetAttr(object, type, ptr, &attrLen) == 0)
                ret = (attrLen == len) && WP11_ConstantCompare(ptr, data, (int)len);
            XFREE(ptr, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
    }

    return ret;
}

/**
 * Set the encoded attribute-array templates of an object.
 *
 * @param  object  [in]  Object object.
 * @param  data    [in]  Encoded templates.
 * @param  len     [in]  Length of encoded templates.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 */
int WP11_Object_SetAttrTemplates(WP11_Object* object, const byte* data,
                                 int len)
{
    int ret = 0;
    unsigned char* buf = NULL;

    if (len > 0) {
        buf = (unsigned char*)XMALLOC(len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (buf == NULL)
            ret = MEMORY_E;
        else
            XMEMCPY(buf, data, len);
    }
    if (ret == 0) {
        if (object->lock != NULL)
            WP11_Lock_LockRW(object->lock);
        if (object->attrTmpl != NULL)
            XFREE(object->attrTmpl, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        object->attrTmpl = buf;
        object->attrTmplLen = (buf != NULL) ? len : 0;
        if (object->lock != NULL)
            WP11_Lock_UnlockRW(object->lock);
    }

    return ret;
}

/**
 * Get a copy of the encoded attribute-array templates of an object.
 *
 * @param  object  [in]   Object object.
 * @param  data    [out]  Allocated copy, NULL when the object has none.
 * @param  len     [out]  Length of encoded templates.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 */
int WP11_Object_GetAttrTemplates(WP11_Object* object, byte** data, int* len)
{
    int ret = 0;

    *data = NULL;
    *len = 0;
    if (object->lock != NULL)
        WP11_Lock_LockRO(object->lock);
    if (object->attrTmpl != NULL) {
        *data = (byte*)XMALLOC(object->attrTmplLen, NULL,
                               DYNAMIC_TYPE_TMP_BUFFER);
        if (*data == NULL)
            ret = MEMORY_E;
        else {
            XMEMCPY(*data, object->attrTmpl, object->attrTmplLen);
            *len = object->attrTmplLen;
        }
    }
    if (object->lock != NULL)
        WP11_Lock_UnlockRO(object->lock);

    return ret;
}

#ifdef WOLFPKCS11_TPM
#if !defined(NO_RSA) || defined(HAVE_ECC)

static int WP11_Object_WrapTpmKey(WP11_Object* object)
{
    int ret = 0;

    if (object == NULL) {
        return BAD_FUNC_ARG;
    }

    switch (object->type) {
    #ifndef NO_RSA
        case CKK_RSA:
        {
            RsaKey* key = object->data.rsaKey;
            if (key->type == RSA_PRIVATE) {
            #if defined(LIBWOLFTPM_VERSION_HEX) && LIBWOLFTPM_VERSION_HEX > 0x03009000
                ret = wolfTPM2_CreateRsaKeyBlob(&object->slot->tpmDev,
                    &object->slot->tpmSrk, key, object->tpmKey);
            #else
                long    exponent;
                byte    e[sizeof(exponent)];
                byte    n[RSA_MAX_SIZE / 8];
                byte    d[RSA_MAX_SIZE / 8];
                byte    p[RSA_MAX_SIZE / 8];
                byte    q[RSA_MAX_SIZE / 8];
                word32  eSz = sizeof(e);
                word32  nSz = sizeof(n);
                word32  dSz = sizeof(d);
                word32  pSz = sizeof(p);
                word32  qSz = sizeof(q);

                XMEMSET(e, 0, sizeof(e));
                XMEMSET(n, 0, sizeof(n));
                XMEMSET(d, 0, sizeof(d));
                XMEMSET(p, 0, sizeof(p));
                XMEMSET(q, 0, sizeof(q));

                /* export the raw private and public RSA as unsigned binary */
                PRIVATE_KEY_UNLOCK();
                ret = wc_RsaExportKey(key, e, &eSz, n, &nSz,
                    d, &dSz, p, &pSz, q, &qSz);
                PRIVATE_KEY_LOCK();
                if (ret == 0) {
                    exponent = GetRsaExponentValue(e, eSz);

                    /* Create wrapped RSA private key */
                    ret = wolfTPM2_ImportRsaPrivateKey(&object->slot->tpmDev,
                        &object->slot->tpmSrk, object->tpmKey, n, nSz,
                        (word32)exponent, q, qSz, TPM_ALG_NULL, TPM_ALG_NULL);
                }
                (void)p;
                wc_ForceZero(d, sizeof(d));
                wc_ForceZero(p, sizeof(p));
                wc_ForceZero(q, sizeof(q));
            #endif
                if (ret == 0) {
                    /* set flag indicating this is TPM based key */
                    object->opFlag |= WP11_FLAG_TPM;
                }
            }
            break;
        }
    #endif
    #ifdef HAVE_ECC
        case CKK_EC:
        {
            ecc_key* key = object->data.ecKey;
            if (key->type == ECC_PRIVATEKEY_ONLY || key->type == ECC_PRIVATEKEY) {
            #if defined(LIBWOLFTPM_VERSION_HEX) && LIBWOLFTPM_VERSION_HEX > 0x03009000
                ret = wolfTPM2_CreateEccKeyBlob(&object->slot->tpmDev,
                    &object->slot->tpmSrk, key, object->tpmKey);
            #else
                int     curve_id = 0;
                byte    qx[MAX_ECC_BITS / 8];
                byte    qy[MAX_ECC_BITS / 8];
                byte    d[MAX_ECC_BITS / 8];
                word32  qxSz = sizeof(qx);
                word32  qySz = sizeof(qy);
                word32  dSz = sizeof(d);

                XMEMSET(qx, 0, sizeof(qx));
                XMEMSET(qy, 0, sizeof(qy));
                XMEMSET(d, 0, sizeof(d));

                if (key->dp)
                    curve_id = key->dp->id;

                ret = TPM2_GetTpmCurve(curve_id);
                if (ret < 0)
                    return ret;
                curve_id = ret;
                ret = 0;

                if (key->type == ECC_PRIVATEKEY_ONLY) {
                    /* compute public point without modifying incoming wolf key */
                    int keySz = wc_ecc_size(key);
                    ecc_point* point = wc_ecc_new_point();
                    if (point == NULL) {
                        ret = MEMORY_E;
                    }
                    if (ret == 0) {
                    #ifdef ECC_TIMING_RESISTANT
                        ret = wc_ecc_make_pub_ex(key, point, key->rng);
                    #else
                        ret = wc_ecc_make_pub(key, point);
                    #endif
                        if (ret == 0)
                            ret = wc_export_int(point->x, qx, &qxSz, keySz,
                                WC_TYPE_UNSIGNED_BIN);
                        if (ret == 0)
                            ret = wc_export_int(point->y, qy, &qySz, keySz,
                                WC_TYPE_UNSIGNED_BIN);
                        if (ret == 0) {
                            PRIVATE_KEY_UNLOCK();
                            ret = wc_ecc_export_private_only(key, d, &dSz);
                            PRIVATE_KEY_LOCK();
                        }
                        wc_ecc_del_point(point);
                    }
                }
                else {
                    /* export the raw private/public ECC portions */
                    PRIVATE_KEY_UNLOCK();
                    ret = wc_ecc_export_private_raw(key,
                        qx, &qxSz,
                        qy, &qySz,
                        d, &dSz);
                    PRIVATE_KEY_LOCK();
                }

                if (ret == 0) {
                    /* Create wrapped ECC private key */
                    ret = wolfTPM2_ImportEccPrivateKey(&object->slot->tpmDev,
                        &object->slot->tpmSrk, object->tpmKey, curve_id,
                        qx, qxSz, qy, qySz, d, dSz);
                }
                wc_ForceZero(d, sizeof(d));
        #endif
                if (ret == 0) {
                    /* set flag indicating this is TPM based key */
                    object->opFlag |= WP11_FLAG_TPM;
                }
            }
            break;
        }
    #endif
        default:
            /* not supported on TPM, don't load and return success to use software key */
            ret = 0;
            break;
    }
    return ret;
}

static int WP11_Object_LoadTpmKey(WP11_Object* object)
{
    int ret = 0;

    if (object == NULL) {
        return BAD_FUNC_ARG;
    }

    if (object->opFlag & WP11_FLAG_TPM) {
        ret = wolfTPM2_LoadKey(&object->slot->tpmDev, object->tpmKey,
            &object->slot->tpmCtx.storageKey->handle);
        if (ret == 0) {
            if (object->tpmKey->pub.publicArea.type == TPM_ALG_RSA) {
        #ifndef NO_RSA
                /* tell crypto callback which RsaKey to use */
                object->slot->tpmCtx.rsaKey = (WOLFTPM2_KEY*)object->tpmKey;
        #endif
            }
            else if (object->tpmKey->pub.publicArea.type == TPM_ALG_ECC) {
        #ifdef HAVE_ECC
                /* tell crypto callback which EccKey to use */
            #if defined(LIBWOLFTPM_VERSION_HEX) && LIBWOLFTPM_VERSION_HEX > 0x03009000
                object->slot->tpmCtx.ecdsaKey = object->tpmKey;
            #else
                object->slot->tpmCtx.eccKey = (WOLFTPM2_KEY*)object->tpmKey;
            #endif
        #endif
            }
        }
    }

    return ret;
}

#endif /* !NO_RSA || HAVE_ECC */
#endif /* WOLFPKCS11_TPM */

#ifndef NO_RSA

/**
 * Internalize an RSA private key from DER form.
 *
 * @param  data   [in]  Buffer to parse
 * @param  dataLen [in] size of buffer
 * @param  privKey  [in/out]  Private key object.
 * @return  -ve when key parse fails.
 *          0 on success.
 */
int WP11_Rsa_ParsePrivKey(byte* data, word32 dataLen, WP11_Object* privKey)
{
    int ret = 0;
    word32 idx = 0;

    ret = wc_InitRsaKey_ex(privKey->data.rsaKey, NULL, privKey->devId);
    if (ret == 0) {
        ret = wc_RsaPrivateKeyDecode(data, &idx, privKey->data.rsaKey, dataLen);
    }
    return ret;
}

#if defined(WOLFSSL_KEY_GEN) || defined(OPENSSL_EXTRA) || \
    defined(WOLFSSL_CERT_GEN)
/**
 * Transfer public parts to RSA public key.
 *
 * @param  privKey   [in] holds modulus and pub exponent
 * @param  pubKey [in/out] to be populated
 * @param  workbuf  [in/out] used to serialize/parse.
 * @param  worksz  [in] size of workbuf.
 * @return  -ve when key parse fails.
 *          0 on success.
 */
int WP11_Rsa_PrivKey2PubKey(WP11_Object* privKey, WP11_Object* pubKey,
    byte* workbuf, word32 worksz)
{
    int ret;
    word32 idx = 0;

    ret = wc_InitRsaKey_ex(pubKey->data.rsaKey, NULL, pubKey->devId);
    if (ret == 0) {
        if (privKey->lock != NULL)
            WP11_Lock_LockRO(privKey->lock);
        ret = wp11_Object_KeyStateLocked(privKey);
        if (ret == 0)
            ret = wc_RsaKeyToPublicDer(privKey->data.rsaKey, workbuf, worksz);
        if (privKey->lock != NULL)
            WP11_Lock_UnlockRO(privKey->lock);
        if (ret >= 0) {
            worksz = (word32)ret;
            ret = 0;
        }
    }
    if (ret == 0) {
        ret = wc_RsaPublicKeyDecode(workbuf, &idx, pubKey->data.rsaKey, worksz);
    }

    return ret;
}
#endif

#ifdef WOLFSSL_KEY_GEN
/**
 * Generate an RSA key pair.
 *
 * @param  pub   [in]  Public key object.
 * @param  priv  [in]  Private key object.
 * @param  slot  [in]  Slot operation is performed on.
 * @return  CKR_TEMPLATE_INCONSISTENT when the public exponent cannot be used.
 *          CKR_ATTRIBUTE_VALUE_INVALID when wolfCrypt refuses the modulus
 *          size.
 *          -ve when key generation fails.
 *          0 on success.
 */
int WP11_Rsa_GenerateKeyPair(WP11_Object* pub, WP11_Object* priv,
                             WP11_Slot* slot)
{
    int ret = 0;
    unsigned char eData[sizeof(long)];
    int eSz;
    long e = 0;
    unsigned long eVal;
    WC_RNG rng;

    /* Use public exponent if public key has one set. */
    if (!mp_iszero(&pub->data.rsaKey->e)) {
        XMEMSET(eData, 0, sizeof(eData));
        /* Public exponent must be size of a long for API. */
        eSz = mp_unsigned_bin_size(&pub->data.rsaKey->e);
        if (eSz > (int)sizeof(eData))
            ret = (int)CKR_TEMPLATE_INCONSISTENT;
        if (ret == 0)
            ret = mp_to_unsigned_bin_len(&pub->data.rsaKey->e, eData, eSz);
        if (ret == 0) {
            eVal = GetRsaExponentValue(eData, eSz);
            if (eVal > (~0UL >> 1))
                ret = (int)CKR_TEMPLATE_INCONSISTENT;
            else
                e = (long)eVal;
        }
        /* The exponent rule of wc_MakeRsaKey. */
    #ifdef HAVE_FIPS
        if (ret == 0 && (e < WC_RSA_EXPONENT || (e & 1) == 0))
    #else
        if (ret == 0 && (e < 3 || (e & 1) == 0))
    #endif
            ret = (int)CKR_TEMPLATE_INCONSISTENT;
    }
    else {
        /* An absent exponent was set to 65537, so zero was given. */
        ret = (int)CKR_TEMPLATE_INCONSISTENT;
    }

    if (ret == 0) {
        ret = Rng_New(&slot->token.rng, &slot->token.rngLock, &rng);
        if (ret == 0) {
            ret = wc_InitRsaKey_ex(priv->data.rsaKey, NULL, priv->devId);
            if (ret == 0) {
            #ifdef WOLFPKCS11_TPM
                priv->slot->tpmCtx.rsaKeyGen = priv->tpmKey;
                priv->slot->tpmCtx.rsaKey = (WOLFTPM2_KEY*)priv->tpmKey;
            #endif

                /* Generate into the private key. */
                ret = wc_MakeRsaKey(priv->data.rsaKey, pub->size, e, &rng);
                if (ret == BAD_FUNC_ARG)
                    ret = (int)CKR_ATTRIBUTE_VALUE_INVALID;
            #ifdef WOLFPKCS11_TPM
                if (ret == 0) {
                    /* set flag indicating this is TPM based key */
                    priv->opFlag |= WP11_FLAG_TPM;

                    /* unload handle and reload when used */
                    wolfTPM2_UnloadHandle(&priv->slot->tpmDev, &priv->tpmKey->handle);
                }
            #endif
                if (ret != 0) {
                    wc_FreeRsaKey(priv->data.rsaKey);
                }
            }
            Rng_Free(&rng);
        }
    }
    if (ret == 0) {
        /* Copy in the rest of public key from private key. */
        ret = mp_copy(&priv->data.rsaKey->n, &pub->data.rsaKey->n);
    }
    if (ret == 0) {
        priv->local = 1;
        pub->local = 1;
        priv->keyGenMech = CKM_RSA_PKCS_KEY_PAIR_GEN;
        pub->keyGenMech = CKM_RSA_PKCS_KEY_PAIR_GEN;
    }

    return ret;
}
#endif /* WOLFSSL_KEY_GEN */

/**
 * Return the length of the RSA key in bytes.
 *
 * @param  key  [in]  Key object.
 * @return RSA key length in bytes.
 */
word32 WP11_Rsa_KeyLen(WP11_Object* key)
{
    word32 len;

    if (key->lock != NULL)
        WP11_Lock_LockRO(key->lock);
    len = 0;
    if (wp11_Object_KeyStateLocked(key) == 0)
        len = (word32)mp_unsigned_bin_size(&key->data.rsaKey->n);
    if (key->lock != NULL)
        WP11_Lock_UnlockRO(key->lock);

    return len;
}

/**
 * Check whether a wolfCrypt RSA error means the signature does not verify.
 *
 * @param  ret  [in]  Return value of a wolfCrypt RSA verify call.
 * @return  1 when the signature is invalid, otherwise 0.
 */
static int wp11_Rsa_SigInvalid(int ret)
{
    return ret == RSA_PAD_E || ret == BAD_PADDING_E || ret == PSS_SALTLEN_E ||
           ret == RSA_OUT_OF_RANGE_E;
}

/**
 * Check that a raw RSA input is below the modulus.
 *
 * @param  in     [in]  Big-endian input.
 * @param  inLen  [in]  Length of input in bytes.
 * @param  key    [in]  RSA key.
 * @return  RSA_OUT_OF_RANGE_E when the input is not below the modulus.
 *          Other -ve when the input cannot be read.
 *          0 on success.
 */
static int wp11_Rsa_CheckRange(const unsigned char* in, word32 inLen,
                               RsaKey* key)
{
    mp_int c;
    int ret;

    ret = mp_init(&c);
    if (ret == MP_OKAY) {
        ret = mp_read_unsigned_bin(&c, in, inLen);
        if (ret == MP_OKAY && mp_cmp(&c, &key->n) != MP_LT)
            ret = RSA_OUT_OF_RANGE_E;
        mp_clear(&c);
    }
    return ret;
}

/**
 * Encrypt data with public key.
 * Raw encryption - exponentiate with public exponent.
 *
 * @param  in      [in]      Data to encrypt.
 * @param  inLen   [in]      Length of data to encrypt.
 * @param  out     [in]      Buffer to hold encrypted data.
 * @param  outLen  [in,out]  On in, length of buffer.
 *                           On out, length data in buffer.
 * @param  pub     [in]      Public key object.
 * @param  slot    [in]      Slot operation is performed on.
 * @return  BUFFER_E when outLen is too small for decrypted data.
 *          RSA_OUT_OF_RANGE_E when the input is not below the modulus.
 *          Other -ve when encryption fails.
 *          0 on success.
 */
int WP11_Rsa_PublicEncrypt(unsigned char* in, word32 inLen, unsigned char* out,
                           word32* outLen, WP11_Object* pub, WP11_Slot* slot)
{
    int ret;
    WC_RNG rng;

    if (pub->lock != NULL)
        WP11_Lock_LockRO(pub->lock);
    ret = wp11_Rsa_CheckRange(in, inLen, pub->data.rsaKey);
    if (ret == 0)
        ret = Rng_New(&slot->token.rng, &slot->token.rngLock, &rng);
    if (ret == 0) {
        ret = wc_RsaFunction(in, inLen, out, outLen, RSA_PUBLIC_ENCRYPT,
                                                       pub->data.rsaKey, &rng);
        Rng_Free(&rng);
    }
    if (pub->lock != NULL)
        WP11_Lock_UnlockRO(pub->lock);

    return ret;
}

/**
 * Decrypt data with private key.
 * Raw encryption - exponentiate with private exponent.
 *
 * @param  in      [in]      Data to decrypt.
 * @param  inLen   [in]      Length of data to decrypt.
 * @param  out     [in]      Buffer to hold decrypted data.
 * @param  outLen  [in,out]  On in, length of buffer.
 *                           On out, length data in buffer.
 * @param  priv    [in]      Private key object.
 * @param  slot    [in]      Slot operation is performed on.
 * @return  RSA_OUT_OF_RANGE_E when the input is not below the modulus.
 *          Other -ve when decryption fails.
 *          0 on success.
 */
int WP11_Rsa_PrivateDecrypt(unsigned char* in, word32 inLen, unsigned char* out,
                            word32* outLen, WP11_Object* priv, WP11_Slot* slot)
{
    int ret;
    WC_RNG rng;

    if (priv->lock != NULL)
        WP11_Lock_LockRO(priv->lock);
    ret = wp11_Object_KeyStateLocked(priv);
    /* Older wolfCrypt skips this check on a raw private decrypt. */
    if (ret == 0)
        ret = wp11_Rsa_CheckRange(in, inLen, priv->data.rsaKey);
    if (ret == 0)
        ret = Rng_New(&slot->token.rng, &slot->token.rngLock, &rng);
    if (ret == 0) {
    #ifdef WOLFPKCS11_TPM
        ret = WP11_Object_LoadTpmKey(priv);
        if (ret == 0)
    #endif
        {
            ret = wc_RsaFunction(in, inLen, out, outLen, RSA_PRIVATE_DECRYPT,
                                                      priv->data.rsaKey, &rng);
        #ifdef WOLFPKCS11_TPM
            wolfTPM2_UnloadHandle(&slot->tpmDev, &priv->tpmKey->handle);
        #endif
        }
        Rng_Free(&rng);
    }
    if (priv->lock != NULL)
        WP11_Lock_UnlockRO(priv->lock);

    return ret;
}

/**
 * PKCS#1.5 encrypt data with public key.
 *
 * @param  in      [in]      Data to encrypt.
 * @param  inLen   [in]      Length of data to encrypt.
 * @param  out     [in]      Buffer to hold encrypted data.
 * @param  outLen  [in,out]  On in, length of buffer.
 *                           On out, length data in buffer.
 * @param  pub     [in]      Public key object.
 * @param  slot    [in]      Slot operation is performed on.
 * @return  -ve when encryption fails.
 *          0 on success.
 */
int WP11_RsaPkcs15_PublicEncrypt(unsigned char* in, word32 inLen,
                                 unsigned char* out, word32* outLen,
                                 WP11_Object* pub, WP11_Slot* slot)
{
    int ret;
    WC_RNG rng;

    if (pub->lock != NULL)
        WP11_Lock_LockRO(pub->lock);
    ret = Rng_New(&slot->token.rng, &slot->token.rngLock, &rng);
    if (ret == 0) {
        ret = wc_RsaPublicEncrypt_ex(in, inLen, out, *outLen, pub->data.rsaKey,
                                       &rng, WC_RSA_PKCSV15_PAD,
                                       WC_HASH_TYPE_NONE, WC_MGF1NONE, NULL, 0);
        Rng_Free(&rng);
    }
    if (pub->lock != NULL)
        WP11_Lock_UnlockRO(pub->lock);

    if (ret >= 0) {
        *outLen = ret;
        ret = 0;
    }

    return ret;
}

/**
 * PKCS#1.5 decrypt data with private key.
 *
 * @param  in      [in]      Data to decrypt.
 * @param  inLen   [in]      Length of data to decrypt.
 * @param  out     [in]      Buffer to hold decrypted data.
 * @param  outLen  [in,out]  On in, length of buffer.
 *                           On out, length data in buffer.
 * @param  priv    [in]      Private key object.
 * @param  slot    [in]      Slot operation is performed on.
 * @return  -ve when decryption fails.
 *          0 on success.
 */
int WP11_RsaPkcs15_PrivateDecrypt(unsigned char* in, word32 inLen,
                                  unsigned char* out, word32* outLen,
                                  WP11_Object* priv, WP11_Slot* slot)
{
    int ret = 0;
#ifdef WOLFPKCS11_NEED_RSA_RNG
    WC_RNG rng;
#endif
    /* A random number generator is needed for blinding. */
    if (priv->lock != NULL)
        WP11_Lock_LockRW(priv->lock);
    ret = wp11_Object_KeyStateLocked(priv);

#ifdef WOLFPKCS11_NEED_RSA_RNG
    if (ret == 0)
        ret = Rng_New(&slot->token.rng, &slot->token.rngLock, &rng);
#endif
    if (ret == 0) {
    #ifdef WOLFPKCS11_NEED_RSA_RNG
        priv->data.rsaKey->rng = &rng;
    #endif

    #ifdef WOLFPKCS11_TPM
        ret = WP11_Object_LoadTpmKey(priv);
        if (ret == 0)
    #endif
        {
            ret = wc_RsaPrivateDecrypt_ex(in, inLen, out, *outLen,
                                          priv->data.rsaKey, WC_RSA_PKCSV15_PAD,
                                          WC_HASH_TYPE_NONE, WC_MGF1NONE, NULL, 0);
            if (ret >= 0) {
                *outLen = ret;
                ret = 0;
            }

        #ifdef WOLFPKCS11_TPM
            wolfTPM2_UnloadHandle(&slot->tpmDev, &priv->tpmKey->handle);
        #endif
        }

    #ifdef WOLFPKCS11_NEED_RSA_RNG
        priv->data.rsaKey->rng = NULL;
        Rng_Free(&rng);
    #endif
    }

    if (priv->lock != NULL)
        WP11_Lock_UnlockRW(priv->lock);

    (void)slot;

    return ret;
}

#ifndef WC_NO_RSA_OAEP
/**
 * PKCS#1 OAEP encrypt data with public key.
 *
 * @param  in       [in]      Data to encrypt.
 * @param  inLen    [in]      Length of data to encrypt.
 * @param  out      [in]      Buffer to hold encrypted data.
 * @param  outLen   [in,out]  On in, length of buffer.
 *                            On out, length data in buffer.
 * @param  pub      [in]      Public key object.
 * @param  session  [in]      Session object holding OAEP parameters.
 * @return  -ve when encryption fails.
 *          0 on success.
 */
int WP11_RsaOaep_PublicEncrypt(unsigned char* in, word32 inLen,
                               unsigned char* out, word32* outLen,
                               WP11_Object* pub, WP11_Session* session)
{
    int ret;
    WP11_OaepParams* oaep = &session->params.oaep;
    WP11_Slot* slot = WP11_Session_GetSlot(session);
    WC_RNG rng;

    if (pub->lock != NULL)
        WP11_Lock_LockRO(pub->lock);
    ret = Rng_New(&slot->token.rng, &slot->token.rngLock, &rng);
    if (ret == 0) {
        ret = wc_RsaPublicEncrypt_ex(in, inLen, out, *outLen, pub->data.rsaKey,
                                         &rng, WC_RSA_OAEP_PAD, oaep->hashType,
                                         oaep->mgf, oaep->label, oaep->labelSz);
        Rng_Free(&rng);
    }
    if (pub->lock != NULL)
        WP11_Lock_UnlockRO(pub->lock);

    if (ret >= 0) {
        *outLen = ret;
        ret = 0;
    }
    /* The operation ends whatever the result. */
    if (oaep->label != NULL) {
        XFREE(oaep->label, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        oaep->label = NULL;
    }

    return ret;
}

/**
 * PKCS#1 OAEP decrypt data with private key.
 *
 * @param  in      [in]      Data to decrypt.
 * @param  inLen   [in]      Length of data to decrypt.
 * @param  out     [in]      Buffer to hold decrypted data.
 * @param  outLen  [in,out]  On in, length of buffer.
 *                           On out, length data in buffer.
 * @param  priv    [in]      Private key object.
 * @param  session  [in]     Session object holding OAEP parameters.
 * @return  -ve when decryption fails.
 *          0 on success.
 */
int WP11_RsaOaep_PrivateDecrypt(unsigned char* in, word32 inLen,
                                unsigned char* out, word32* outLen,
                                WP11_Object* priv, WP11_Session* session)
{
    int ret = 0;
    WP11_OaepParams* oaep = &session->params.oaep;
    WP11_Slot* slot = WP11_Session_GetSlot(session);
#ifdef WOLFPKCS11_NEED_RSA_RNG
    WC_RNG rng;
#endif

    /* A random number generator is needed for blinding. */
    if (priv->lock != NULL)
        WP11_Lock_LockRW(priv->lock);
    ret = wp11_Object_KeyStateLocked(priv);
#ifdef WOLFPKCS11_NEED_RSA_RNG
    if (ret == 0)
        ret = Rng_New(&slot->token.rng, &slot->token.rngLock, &rng);
#endif
    if (ret == 0) {
    #ifdef WOLFPKCS11_NEED_RSA_RNG
        priv->data.rsaKey->rng = &rng;
    #endif

    #ifdef WOLFPKCS11_TPM
        ret = WP11_Object_LoadTpmKey(priv);
        if (ret == 0)
    #endif
        {
            ret = wc_RsaPrivateDecrypt_ex(in, inLen, out, *outLen,
                                          priv->data.rsaKey, WC_RSA_OAEP_PAD,
                                          oaep->hashType, oaep->mgf,
                                          oaep->label, oaep->labelSz);
            if (ret >= 0) {
                *outLen = ret;
                ret = 0;
            }

        #ifdef WOLFPKCS11_TPM
            wolfTPM2_UnloadHandle(&slot->tpmDev, &priv->tpmKey->handle);
        #endif
        }

    #ifdef WOLFPKCS11_NEED_RSA_RNG
        priv->data.rsaKey->rng = NULL;
        Rng_Free(&rng);
    #endif
    }

    if (priv->lock != NULL)
        WP11_Lock_UnlockRW(priv->lock);

    if (oaep->label != NULL) {
        XFREE(oaep->label, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        oaep->label = NULL;
    }
    (void)slot;

    return ret;
}
#endif /* !WC_NO_RSA_OAEP */

#ifdef WC_RSA_DIRECT
/**
 * RSA sign data with private key.
 *
 * @param  in      [in]      Data to sign.
 * @param  inLen   [in]      Length of data.
 * @param  sig     [in]      Buffer to hold signature data.
 * @param  sigLen  [in,out]  On in, length of buffer.
 *                           On out, length data in buffer.
 * @param  priv    [in]      Private key object.
 * @param  slot    [in]      Slot operation is performed on.
 * @return  RSA_BUFFER_E or BUFFER_E when sigLen is too small.
 *          RSA_OUT_OF_RANGE_E when the input is not below the modulus.
 *          Other -ve when signing fails.
 *          0 on success.
 */
int WP11_Rsa_Sign(unsigned char* in, word32 inLen, unsigned char* sig,
                  word32* sigLen, WP11_Object* priv, WP11_Slot* slot)
{
    int ret;
    WC_RNG rng;
    byte data[RSA_MAX_SIZE / 8];
    word32 keyLen;

    if (priv->lock != NULL)
        WP11_Lock_LockRO(priv->lock);
    if (wp11_Object_KeyStateLocked(priv) != 0) {
        if (priv->lock != NULL)
            WP11_Lock_UnlockRO(priv->lock);
        return BAD_STATE_E;
    }

    keyLen = wc_RsaEncryptSize(priv->data.rsaKey);
    if (keyLen > sizeof(data)) {
        if (priv->lock != NULL)
            WP11_Lock_UnlockRO(priv->lock);
        return BUFFER_E;
    }
    if (inLen < keyLen) {
        XMEMSET(data, 0, keyLen - inLen);
        XMEMCPY(data + keyLen - inLen, in, inLen);
        in = data;
        inLen = keyLen;
    }

    ret = wp11_Rsa_CheckRange(in, inLen, priv->data.rsaKey);
    if (ret == 0)
        ret = Rng_New(&slot->token.rng, &slot->token.rngLock, &rng);
    if (ret == 0) {
    #ifdef WOLFPKCS11_TPM
        ret = WP11_Object_LoadTpmKey(priv);
        if (ret == 0)
    #endif
        {
            ret = wc_RsaDirect(in, inLen, sig, sigLen, priv->data.rsaKey,
                           RSA_PRIVATE_ENCRYPT, &rng);
            if (ret > 0) {
                *sigLen = ret;
                ret = 0;
            }

        #ifdef WOLFPKCS11_TPM
            wolfTPM2_UnloadHandle(&slot->tpmDev, &priv->tpmKey->handle);
        #endif
        }

        Rng_Free(&rng);
    }

    if (priv->lock != NULL)
        WP11_Lock_UnlockRO(priv->lock);
    wc_ForceZero(data, sizeof(data));

    return ret;
}

/**
 * RSA verify the signature where the data is recovered from the signature.
 *
 * @param  mechanism  [in]      CKM_RSA_PKCS or CKM_RSA_X_509.
 * @param  sig        [in]      Signature data.
 * @param  sigLen     [in]      Length of signature.
 * @param  out        [out]     Buffer to hold recovered data.
 * @param  outLen     [in,out]  On in, length of buffer.
 *                              On out, length of recovered data.
 * @param  pub        [in]      Public key object.
 * @return  CKR_BUFFER_TOO_SMALL when the buffer is too small, *outLen is set
 *          to the recovered data length.
 *          CKR_SIGNATURE_INVALID when the signature does not verify.
 *          CKR_FUNCTION_FAILED when the key is larger than RSA_MAX_SIZE or on
 *          other failures.
 *          CKR_OK on success.
 */
int WP11_Rsa_Verify_Recover(CK_MECHANISM_TYPE mechanism, unsigned char* sig,
                            word32 sigLen, unsigned char* out,
                            CK_ULONG_PTR outLen, WP11_Object* pub)
{
    byte dec[RSA_MAX_SIZE / 8];
    word32 decLen = sizeof(dec);
    word32 i = 0;
    byte* data = dec;
    int ret;

    if (sigLen > sizeof(dec))
        return CKR_FUNCTION_FAILED;

    if (pub->lock != NULL)
        WP11_Lock_LockRO(pub->lock);

    switch (mechanism) {
        case CKM_RSA_PKCS:
            ret = wc_RsaSSL_Verify(sig, sigLen, dec, decLen, pub->data.rsaKey);
            if (ret >= 0) {
                decLen = (word32)ret;
                ret = 0;
            }
            break;
        case CKM_RSA_X_509:
            decLen = sigLen;
            /* Older wolfSSL releases accept an input above the modulus. */
            ret = wp11_Rsa_CheckRange(sig, sigLen, pub->data.rsaKey);
            if (ret == 0) {
                ret = wc_RsaDirect(sig, sigLen, dec, &decLen, pub->data.rsaKey,
                                   RSA_PUBLIC_DECRYPT, NULL);
            }
            if (ret >= 0) {
                ret = 0;
                /* Result is front padded with 0x00 */
                while (i < decLen && dec[i] == 0x00)
                    i++;
                if (i < decLen) {
                    data = dec + i;
                    decLen -= i;
                }
            }
            break;
        default:
            ret = BAD_FUNC_ARG;
            break;
    }

    if (pub->lock != NULL)
        WP11_Lock_UnlockRO(pub->lock);

    if (wp11_Rsa_SigInvalid(ret))
        ret = CKR_SIGNATURE_INVALID;
    else if (ret != 0)
        ret = CKR_FUNCTION_FAILED;
    else if ((CK_ULONG)decLen > *outLen) {
        *outLen = decLen;
        ret = CKR_BUFFER_TOO_SMALL;
    }
    else {
        XMEMCPY(out, data, decLen);
        *outLen = decLen;
        ret = CKR_OK;
    }

    return ret;
}

/**
 * RSA verify data with public key.
 *
 * @param  sig     [in]   Signature data.
 * @param  sigLen  [in]   Length of buffer.
 * @param  in      [in]   Data to verify.
 * @param  inLen   [in]   Length of data.
 * @param  stat    [out]  Status of verification. 1 on success, otherwise 0.
 * @param  pub     [in]   Public key object.
 * @return  -ve when verifying fails.
 *          0 on success.
 */
int WP11_Rsa_Verify(unsigned char* sig, word32 sigLen, unsigned char* in,
                    word32 inLen, int* stat, WP11_Object* pub)
{
    byte decSig[RSA_MAX_SIZE / 8];
    word32 decSigLen;
    word32 i;
    byte lead = 0;
    int ret = 0;

    *stat = 0;

    if (pub->lock != NULL)
        WP11_Lock_LockRO(pub->lock);
    decSigLen = wc_RsaEncryptSize(pub->data.rsaKey);
    if (inLen > decSigLen || decSigLen > sizeof(decSig)) {
        if (pub->lock != NULL)
            WP11_Lock_UnlockRO(pub->lock);
        return BUFFER_E;
    }

    ret = wp11_Rsa_CheckRange(sig, sigLen, pub->data.rsaKey);
    if (ret == 0) {
        ret = wc_RsaDirect(sig, sigLen, decSig, &decSigLen, pub->data.rsaKey,
                           RSA_PUBLIC_DECRYPT, NULL);
    }
    if (pub->lock != NULL)
        WP11_Lock_UnlockRO(pub->lock);

    if (ret > 0)
        ret = 0;

    if (ret == 0) {
        /* The recovered block must be the data left padded with zeros. */
        for (i = 0; i < decSigLen - inLen; i++)
            lead |= decSig[i];
        *stat = WP11_ConstantCompare(in, decSig + (decSigLen - inLen), inLen) &
                (lead == 0);
    }
    else if (wp11_Rsa_SigInvalid(ret))
        ret = 0;

    return ret;
}
#endif /* WC_RSA_DIRECT */

/**
 * PKCS#1.5 sign encoded hash with private key.
 *
 * @param  encHash     [in]      Encoded hash to sign.
 * @param  encHashLen  [in]      Length of encoded hash.
 * @param  sig         [in]      Buffer to hold signature data.
 * @param  sigLen      [in,out]  On in, length of buffer.
 *                               On out, length data in buffer.
 * @param  priv        [in]      Private key object.
 * @param  slot        [in]      Slot operation is performed on.
 * @return  RSA_BUFFER_E or BUFFER_E when sigLen is too small.
 *          Other -ve when signing fails.
 *          0 on success.
 */
int WP11_RsaPkcs15_Sign(unsigned char* encHash, word32 encHashLen,
                        unsigned char* sig, word32* sigLen, WP11_Object* priv,
                        WP11_Slot* slot)
{
    int ret;
    WC_RNG rng;

    if (priv->lock != NULL)
        WP11_Lock_LockRO(priv->lock);
    ret = wp11_Object_KeyStateLocked(priv);
    if (ret == 0)
        ret = Rng_New(&slot->token.rng, &slot->token.rngLock, &rng);
    if (ret == 0) {
    #ifdef WOLFPKCS11_TPM
        ret = WP11_Object_LoadTpmKey(priv);
        if (ret == 0)
    #endif
        {
            ret = wc_RsaSSL_Sign(encHash, encHashLen, sig, *sigLen,
                                                      priv->data.rsaKey, &rng);
            if (ret > 0) {
                *sigLen = ret;
                ret = 0;
            }
        #ifdef WOLFPKCS11_TPM
            wolfTPM2_UnloadHandle(&slot->tpmDev, &priv->tpmKey->handle);
        #endif
        }
        Rng_Free(&rng);
    }

    if (priv->lock != NULL)
        WP11_Lock_UnlockRO(priv->lock);

    return ret;
}

/**
 * PKCS#1.5 verify encoded hash with public key.
 *
 * @param  sig         [in]   Signature data.
 * @param  sigLen      [in]   Length of buffer.
 * @param  encHash     [in]   Encoded hash to verify.
 * @param  encHashLen  [in]   Length of encoded hash.
 * @param  stat        [out]  Status of verification. 1 on success, otherwise 0.
 * @param  pub         [in]   Public key object.
 * @return  -ve when verifying fails.
 *          0 on success.
 */
int WP11_RsaPkcs15_Verify(unsigned char* sig, word32 sigLen,
                          unsigned char* encHash, word32 encHashLen, int* stat,
                          WP11_Object* pub)
{
    byte decSig[RSA_MAX_SIZE / 8];
    word32 decSigLen;
    int ret;

    *stat = 0;

    if (pub->lock != NULL)
        WP11_Lock_LockRO(pub->lock);
    decSigLen = ret = wc_RsaSSL_Verify(sig, sigLen, decSig, sizeof(decSig),
                                                             pub->data.rsaKey);
    if (pub->lock != NULL)
        WP11_Lock_UnlockRO(pub->lock);

    if (ret > 0)
        ret = 0;

    if (ret == 0) {
        *stat = encHashLen == decSigLen &&
                WP11_ConstantCompare(encHash, decSig, decSigLen);
    }
    else if (wp11_Rsa_SigInvalid(ret))
        ret = 0;

    return ret;
}

#ifdef WC_RSA_PSS
/**
 * PKCS#1 PSS sign data with private key.
 *
 * @param  hash     [in]      Hash to sign.
 * @param  hashLen  [in]      Length of hash.
 * @param  sig      [in]      Buffer to hold signature data.
 * @param  sigLen   [in]      Length of buffer.
 * @param  sigLen   [in,out]  On in, length of buffer.
 *                            On out, length data in buffer.
 * @param  priv     [in]      Private key object.
 * @param  session  [in]      Session object holding PSS parameters.
 * @return  RSA_BUFFER_E or BUFFER_E when sigLen is too small.
 *          Other -ve when signing fails.
 *          0 on success.
 */
int WP11_RsaPKCSPSS_Sign(unsigned char* hash, word32 hashLen,
                         unsigned char* sig, word32* sigLen,
                         WP11_Object* priv, WP11_Session* session)
{
    int ret;
    WP11_PssParams* pss = &session->params.pss;
    WP11_Slot* slot = WP11_Session_GetSlot(session);
    WC_RNG rng;

    if (priv->lock != NULL)
        WP11_Lock_LockRO(priv->lock);
    ret = wp11_Object_KeyStateLocked(priv);
    if (ret == 0)
        ret = Rng_New(&slot->token.rng, &slot->token.rngLock, &rng);
    if (ret == 0) {
    #ifdef WOLFPKCS11_TPM
        ret = WP11_Object_LoadTpmKey(priv);
        if (ret == 0)
    #endif
        {
            ret = wc_RsaPSS_Sign_ex(hash, hashLen, sig, *sigLen, pss->hashType,
                                    pss->mgf, pss->saltLen, priv->data.rsaKey,
                                    &rng);
            if (ret > 0) {
                *sigLen = ret;
                ret = 0;
            }
        #ifdef WOLFPKCS11_TPM
            wolfTPM2_UnloadHandle(&slot->tpmDev, &priv->tpmKey->handle);
        #endif
        }
        Rng_Free(&rng);
    }
    if (priv->lock != NULL)
        WP11_Lock_UnlockRO(priv->lock);

    return ret;
}

/**
 * PKCS#1 PSS verify encoded hash with public key.
 *
 * @param  sig      [in]   Signature data.
 * @param  sigLen   [in]   Length of buffer.
 * @param  hsh      [in]   Encoded hash to verify.
 * @param  hashLen  [in]   Length of encoded hash.
 * @param  stat     [out]  Status of verification. 1 on success, otherwise 0.
 * @param  pub      [in]   Public key object.
 * @param  session  [in]   Session object holding PSS parameters.
 * @return  -ve when verifying fails.
 *          0 on success.
 */
int WP11_RsaPKCSPSS_Verify(unsigned char* sig, word32 sigLen,
                           unsigned char* hash, word32 hashLen, int* stat,
                           WP11_Object* pub, WP11_Session* session)
{
    byte decSig[RSA_MAX_SIZE / 8];
    int decSz;
    int ret;
    WP11_PssParams* pss = &session->params.pss;

    *stat = 0;

    if (pub->lock != NULL)
        WP11_Lock_LockRO(pub->lock);
    decSz = ret = wc_RsaPSS_Verify_ex(sig, sigLen, decSig, sizeof(decSig),
                                 pss->hashType, pss->mgf, pss->saltLen,
                                 pub->data.rsaKey);
    if (pub->lock != NULL)
        WP11_Lock_UnlockRO(pub->lock);
    if (ret >= 0)
        ret = 0;

    if (ret == 0) {
        ret = wc_RsaPSS_CheckPadding_ex(hash, hashLen, decSig, decSz,
                                          pss->hashType, pss->saltLen, 0);
        if (ret == 0)
            *stat = 1;
    }
    if (wp11_Rsa_SigInvalid(ret)) {
        ret = 0;
        *stat = 0;
    }

    return ret;
}
#endif /* WC_RSA_PSS */
#endif /* !NO_RSA */

#ifdef HAVE_ECC
#ifdef WOLFPKCS11_TPM
/**
 * Generate an EC key pair on the TPM.
 *
 * The key is created under the storage key with capabilities matching the
 * object's attributes: CKA_SIGN maps to the TPM sign attribute and CKA_DERIVE
 * to the decrypt attribute, which TPM2_ECDH_ZGen requires. When both are set
 * the null scheme is used, as the TPM mandates for sign+decrypt keys.
 *
 * @param  priv      [in]   Private key object.
 * @param  slot      [in]   Slot operation is performed on.
 * @param  genOnTpm  [out]  1 when the key was generated on the TPM, 0 when
 *                          the curve is not supported and the key is to be
 *                          generated in software.
 * @return  -ve when key generation fails.
 *          0 on success.
 */
static int EcGenerateTpmKey(WP11_Object* priv, WP11_Slot* slot, int* genOnTpm)
{
    int ret;
    int curveId = 0;
    int objAttrs;
    CK_BBOOL isSign = CK_FALSE;
    CK_BBOOL isDerive = CK_FALSE;
    CK_ULONG len;
    TPM_ALG_ID scheme;
    TPMI_ALG_HASH hashAlg;
    TPMT_PUBLIC publicTemplate;

    *genOnTpm = 0;

    len = sizeof(isSign);
    ret = WP11_Object_GetAttr(priv, CKA_SIGN, &isSign, &len);
    if (ret == 0) {
        len = sizeof(isDerive);
        ret = WP11_Object_GetAttr(priv, CKA_DERIVE, &isDerive, &len);
    }

    if (ret == 0) {
        ret = TPM2_GetTpmCurve(priv->data.ecKey->dp->id);
        if (ret < 0) {
            /* Curve not known to the TPM - generate in software. */
            return 0;
        }
        curveId = ret;
        ret = 0;
    }

    if (ret == 0) {
        objAttrs = TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
                                                              TPMA_OBJECT_noDA;
        if (isSign)
            objAttrs |= TPMA_OBJECT_sign;
        if (isDerive || !isSign)
            objAttrs |= TPMA_OBJECT_decrypt;
        /* The TPM requires the null scheme when both sign and decrypt are
         * set. Otherwise bind the key to its one scheme. */
        if (isSign && isDerive)
            scheme = TPM_ALG_NULL;
        else if (isSign)
            scheme = TPM_ALG_ECDSA;
        else
            scheme = TPM_ALG_ECDH;

        ret = wolfTPM2_GetKeyTemplate_ECC(&publicTemplate,
            (TPMA_OBJECT)objAttrs, (TPM_ECC_CURVE)curveId, scheme);
    }
    if (ret == 0) {
        /* Match the name and scheme hash to the curve strength. The scheme
         * may be ECDSA, ECDH or NULL, so set the hash through the common
         * member the marshalling reads. */
        if (curveId == TPM_ECC_NIST_P521)
            hashAlg = TPM_ALG_SHA512;
        else if (curveId == TPM_ECC_NIST_P384)
            hashAlg = TPM_ALG_SHA384;
        else
            hashAlg = TPM_ALG_SHA256;
        publicTemplate.nameAlg = hashAlg;
        publicTemplate.parameters.eccDetail.scheme.details.any.hashAlg =
            hashAlg;

        ret = wolfTPM2_CreateKey(&slot->tpmDev, priv->tpmKey,
            &slot->tpmSrk.handle, &publicTemplate, NULL, 0);
        if (ret == 0) {
            ret = wolfTPM2_LoadKey(&slot->tpmDev, priv->tpmKey,
                &slot->tpmSrk.handle);
        }
        if (ret > 0 && (ret & RC_MAX_FMT1) == TPM_RC_CURVE) {
            /* Curve not supported on this TPM - generate in software. */
            priv->tpmKey->handle.hndl = TPM_RH_NULL;
            return 0;
        }
    }
    if (ret == 0) {
        /* Export the public part into the wolf key. */
        ret = wolfTPM2_EccKey_TpmToWolf(&slot->tpmDev,
            (WOLFTPM2_KEY*)priv->tpmKey, priv->data.ecKey);
        if (ret == 0) {
            /* set flag indicating this is TPM based key */
            priv->opFlag |= WP11_FLAG_TPM;
            *genOnTpm = 1;
        }
        /* unload handle and reload when used */
        wolfTPM2_UnloadHandle(&slot->tpmDev, &priv->tpmKey->handle);
    }

    return ret;
}
#endif /* WOLFPKCS11_TPM */

/* id-ecPublicKey (RFC 5480), the PKCS#8 algorithm of an EC key. */
static const byte wp11_EcPublicKeyOid[] = {
    0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01
};

/**
 * Read the header of a DER item and check its tag.
 *
 * @param  data  [in]      Encoding.
 * @param  end   [in]      Index just past the enclosing item.
 * @param  idx   [in,out]  On in, index of the item.
 *                         On out, index of its value.
 * @param  tag   [in]      Tag the item must have.
 * @param  len   [out]     Length of the value in bytes.
 * @return  ASN_PARSE_E when the item has another tag or doesn't fit before
 *          end.
 *          0 on success.
 */
static int wp11_DerItem(const byte* data, word32 end, word32* idx, byte tag,
                        word32* len)
{
    word32 i = *idx;
    word32 l;
    word32 cnt;

    if (i >= end || end - i < 2 || data[i] != tag)
        return ASN_PARSE_E;
    i++;
    l = data[i++];
    if (l >= ASN_LONG_LENGTH) {
        /* Two length bytes are enough for any EC private key. */
        cnt = l & 0x7f;
        if (cnt == 0 || cnt > 2 || end - i < cnt)
            return ASN_PARSE_E;
        for (l = 0; cnt > 0; cnt--)
            l = (l << 8) | data[i++];
    }
    if (l > end - i)
        return ASN_PARSE_E;

    *idx = i;
    *len = l;
    return 0;
}

/**
 * Find the private scalar, public point and curve in an EC private key
 * encoding.
 *
 * The encoding is a PKCS#8 PrivateKeyInfo (RFC 5208) holding an ECPrivateKey,
 * or a bare ECPrivateKey (RFC 5915). The PKCS#8 AlgorithmIdentifier and the
 * ECPrivateKey parameters can each name the curve, and must agree when both
 * do.
 *
 * wc_EccPrivateKeyDecode() isn't used: before wolfSSL v5.7.4, and in builds
 * with the original ASN code, it ignores the AlgorithmIdentifier and picks a
 * curve by key size when the ECPrivateKey has no parameters. wc_EccKeyToPKCS8()
 * and OpenSSL write the key that way, so a secp256k1 or brainpoolP256r1 key
 * would come back on P-256.
 *
 * @param  data     [in]   Encoding.
 * @param  dataLen  [in]   Length of the encoding in bytes.
 * @param  curveId  [out]  Curve named, or ECC_CURVE_INVALID when none is.
 * @param  priv     [out]  Private scalar, big-endian.
 * @param  privLen  [out]  Length of the private scalar in bytes.
 * @param  pub      [out]  X9.63 public point, or NULL when there is none.
 * @param  pubLen   [out]  Length of the public point in bytes.
 * @return  ASN_PARSE_E when the encoding isn't an EC private key, or names
 *          two curves.
 *          ECC_CURVE_OID_E when a curve isn't supported or is given as
 *          explicit parameters.
 *          0 on success.
 */
static int EcPrivKeyDecode(const byte* data, word32 dataLen, int* curveId,
    const byte** priv, word32* privLen, const byte** pub, word32* pubLen)
{
    int ret;
    word32 idx = 0;
    word32 end = dataLen;
    word32 len = 0;
    word32 subEnd;
    byte version = 0;
    int pk8Curve = ECC_CURVE_INVALID;
    int keyCurve = ECC_CURVE_INVALID;

    *pub = NULL;
    *pubLen = 0;

    /* Both forms are a SEQUENCE starting with an INTEGER version. */
    ret = wp11_DerItem(data, end, &idx, ASN_SEQUENCE | ASN_CONSTRUCTED, &len);
    if (ret == 0) {
        end = idx + len;
        ret = wp11_DerItem(data, end, &idx, ASN_INTEGER, &len);
    }
    if (ret == 0 && len != 1)
        ret = ASN_PARSE_E;
    if (ret == 0)
        version = data[idx++];

    /* In PKCS#8, version 0 (or 1 for OneAsymmetricKey) is followed by the
     * AlgorithmIdentifier. In an ECPrivateKey an OCTET STRING follows. */
    if (ret == 0 && idx < end &&
            data[idx] == (ASN_SEQUENCE | ASN_CONSTRUCTED)) {
        if (version > 1)
            ret = ASN_PARSE_E;
        if (ret == 0) {
            ret = wp11_DerItem(data, end, &idx,
                               ASN_SEQUENCE | ASN_CONSTRUCTED, &len);
        }
        if (ret == 0) {
            subEnd = idx + len;
            ret = wp11_DerItem(data, subEnd, &idx, ASN_OBJECT_ID, &len);
        }
        if (ret == 0 && (len != sizeof(wp11_EcPublicKeyOid) ||
                XMEMCMP(data + idx, wp11_EcPublicKeyOid, len) != 0)) {
            ret = ASN_PARSE_E;
        }
        /* The parameters fill the rest of the AlgorithmIdentifier. */
        if (ret == 0) {
            idx += len;
            ret = EcCurveFromParams(data + idx, (int)(subEnd - idx),
                                    &pk8Curve);
            idx = subEnd;
        }
        /* The OCTET STRING holds the ECPrivateKey. */
        if (ret == 0)
            ret = wp11_DerItem(data, end, &idx, ASN_OCTET_STRING, &len);
        if (ret == 0) {
            end = idx + len;
            ret = wp11_DerItem(data, end, &idx,
                               ASN_SEQUENCE | ASN_CONSTRUCTED, &len);
        }
        if (ret == 0) {
            end = idx + len;
            ret = wp11_DerItem(data, end, &idx, ASN_INTEGER, &len);
        }
        if (ret == 0 && len != 1)
            ret = ASN_PARSE_E;
        if (ret == 0)
            version = data[idx++];
    }

    /* ECPrivateKey: version 1, the scalar, then [0] parameters and
     * [1] public key, both optional. */
    if (ret == 0 && version != 1)
        ret = ASN_PARSE_E;
    if (ret == 0)
        ret = wp11_DerItem(data, end, &idx, ASN_OCTET_STRING, &len);
    if (ret == 0 && len == 0)
        ret = ASN_PARSE_E;
    if (ret == 0) {
        *priv = data + idx;
        *privLen = len;
        idx += len;
    }
    if (ret == 0 && idx < end &&
            data[idx] == (ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 0)) {
        ret = wp11_DerItem(data, end, &idx,
                           ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 0, &len);
        if (ret == 0) {
            ret = EcCurveFromParams(data + idx, (int)len, &keyCurve);
            idx += len;
        }
    }
    if (ret == 0 && idx < end &&
            data[idx] == (ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 1)) {
        ret = wp11_DerItem(data, end, &idx,
                           ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 1, &len);
        if (ret == 0) {
            subEnd = idx + len;
            ret = wp11_DerItem(data, subEnd, &idx, ASN_BIT_STRING, &len);
        }
        /* The BIT STRING fills the [1] and has no unused bits. */
        if (ret == 0 && (len < 2 || data[idx] != 0 || idx + len != subEnd))
            ret = ASN_PARSE_E;
        if (ret == 0) {
            *pub = data + idx + 1;
            *pubLen = len - 1;
            idx += len;
        }
    }
    if (ret == 0 && idx != end)
        ret = ASN_PARSE_E;
    if (ret == BAD_FUNC_ARG)
        ret = ASN_PARSE_E;

    if (ret == 0 && pk8Curve != ECC_CURVE_INVALID &&
            keyCurve != ECC_CURVE_INVALID && pk8Curve != keyCurve) {
        ret = ASN_PARSE_E;
    }
    if (ret == 0)
        *curveId = (pk8Curve != ECC_CURVE_INVALID) ? pk8Curve : keyCurve;

    return ret;
}

/**
 * Internalize an EC private key from DER form, as C_UnwrapKey gets it.
 *
 * The DER is a PKCS#8 PrivateKeyInfo or a bare ECPrivateKey (RFC 5915). The
 * curve is the one the encoding names, else the one set from the template's
 * CKA_EC_PARAMS, and the two must match when both are given. The key gets
 * the checks C_CreateObject makes: the scalar is in [1, n-1] and a public
 * point in the encoding is on the curve.
 *
 * @param  data     [in]      Buffer to parse.
 * @param  dataLen  [in]      Size of buffer in bytes.
 * @param  privKey  [in,out]  Private key object.
 * @return  ECC_CURVE_OID_E when the curve differs from the template's.
 *          ASN_PARSE_E when the key can't be parsed, or names no curve or
 *          one that isn't supported.
 *          BAD_FUNC_ARG when the key fails a check.
 *          MEMORY_E or MP_MEM when dynamic memory allocation fails.
 *          Other -ve on failure.
 *          0 on success.
 */
int WP11_Ec_ParsePrivKey(byte* data, word32 dataLen, WP11_Object* privKey)
{
    int ret;
    int curveId = ECC_CURVE_INVALID;
    int keyCurve = ECC_CURVE_INVALID;
    const byte* priv = NULL;
    const byte* pub = NULL;
    word32 privLen = 0;
    word32 pubLen = 0;
    ecc_key* key = privKey->data.ecKey;

    if (privKey->lock != NULL)
        WP11_Lock_LockRW(privKey->lock);

    /* The template may have set a curve; the key goes into a fresh one. */
    if (key->dp != NULL)
        curveId = key->dp->id;
    wc_ecc_free(key);
    ret = wc_ecc_init_ex(key, NULL, privKey->devId);
    if (ret == 0) {
        ret = EcPrivKeyDecode(data, dataLen, &keyCurve, &priv, &privLen, &pub,
                              &pubLen);
        /* An unsupported curve is a fault in the key, not the template. */
        if (ret != 0)
            ret = ASN_PARSE_E;
    }
    if (ret == 0) {
        if (keyCurve == ECC_CURVE_INVALID)
            keyCurve = curveId;
        else if (curveId != ECC_CURVE_INVALID && keyCurve != curveId)
            ret = ECC_CURVE_OID_E;
    }
    if (ret == 0 && keyCurve == ECC_CURVE_INVALID)
        ret = ASN_PARSE_E;
    if (ret == 0) {
        ret = wc_ecc_import_private_key_ex(priv, privLen, pub, pubLen, key,
                                           keyCurve);
        if (ret != 0 && ret != MEMORY_E && ret != MP_MEM)
            ret = BAD_FUNC_ARG;
    }
    if (ret == 0 && key->dp == NULL)
        ret = BAD_FUNC_ARG;
    if (ret == 0) {
        ret = EcCheckPrivRange(key, WP11_EC_PRIV(key));
        if (ret != 0 && ret != MP_MEM)
            ret = BAD_FUNC_ARG;
    }
    if (ret == 0 && key->type == ECC_PRIVATEKEY) {
        ret = wp11_Ec_PointOnCurve(key);
        if (wp11_Ec_PointInvalid(ret))
            ret = BAD_FUNC_ARG;
    }
#ifdef WOLFPKCS11_TPM
    if (ret == 0)
        ret = WP11_Object_WrapTpmKey(privKey);
#endif
    if (ret != 0)
        wc_ecc_free(key);

    if (privKey->lock != NULL)
        WP11_Lock_UnlockRW(privKey->lock);

    return ret;
}

#if defined(HAVE_PKCS8) && defined(HAVE_ECC_KEY_EXPORT)
/**
 * Export the EC private key in plain-text PKCS#8, as C_WrapKey wraps it.
 *
 * The ECPrivateKey (RFC 5915) includes the public point when the key has one,
 * and the PKCS#8 algorithm parameters name the curve.
 *
 * @param  object  [in]      EC private key object.
 * @param  output  [out]     Buffer for the encoding, or NULL for its length.
 * @param  poutsz  [in,out]  In, size of the buffer. Out, encoding length.
 * @return  BAD_STATE_E when the key value is not decoded, as after a logout.
 *          NOT_AVAILABLE_E when the object holds no private scalar, as for a
 *          key generated on a TPM.
 *          Other -ve on failure.
 *          0 on success.
 */
int WP11_Ec_SerializeKeyPTPKC8(WP11_Object* object, byte* output,
                               word32* poutsz)
{
    int ret;
    ecc_key* key;

    if (object == NULL || poutsz == NULL)
        return PARAM_E;
    if (object->type != CKK_EC || object->objClass != CKO_PRIVATE_KEY)
        return OBJ_TYPE_E;

    key = object->data.ecKey;
    if (object->lock != NULL)
        WP11_Lock_LockRO(object->lock);
    ret = wp11_Object_KeyStateLocked(object);
    if (ret == 0 && key->type != ECC_PRIVATEKEY &&
            key->type != ECC_PRIVATEKEY_ONLY) {
        ret = NOT_AVAILABLE_E;
    }
    if (ret == 0 && mp_iszero(WP11_EC_PRIV(key)))
        ret = NOT_AVAILABLE_E;
    if (ret == 0) {
        PRIVATE_KEY_UNLOCK();
        if (key->type == ECC_PRIVATEKEY)
            ret = wc_EccKeyToPKCS8(key, output, poutsz);
        else
            ret = wc_EccPrivateKeyToPKCS8(key, output, poutsz);
        PRIVATE_KEY_LOCK();
        if (ret == LENGTH_ONLY_E || ret > 0)
            ret = 0;
    }
    if (object->lock != NULL)
        WP11_Lock_UnlockRO(object->lock);

    return ret;
}
#endif /* HAVE_PKCS8 && HAVE_ECC_KEY_EXPORT */

/**
 * Generate an EC key pair.
 *
 * @param  pub   [in]  Public key object.
 * @param  priv  [in]  Private key object.
 * @param  slot  [in]  Slot operation is performed on.
 * @return  -ve when key generation fails.
 *          0 on success.
 */
int WP11_Ec_GenerateKeyPair(WP11_Object* pub, WP11_Object* priv,
                            WP11_Slot* slot)
{
    int ret = 0;
    WC_RNG rng;
#ifdef WOLFPKCS11_TPM
    int genOnTpm = 0;
#endif

    ret = wc_ecc_init_ex(priv->data.ecKey, NULL, priv->devId);
    if (ret == 0) {
        /* Copy parameters from public key into private key. */
        priv->data.ecKey->dp = pub->data.ecKey->dp;

    #ifdef WOLFPKCS11_TPM
        /* Create the key on the TPM with capabilities matching the object's
         * attributes. The crypto callback key generation is not used as it
         * only creates signing keys, which the TPM refuses to use for ECDH,
         * and the software copy of a TPM key holds no private scalar. */
        ret = EcGenerateTpmKey(priv, slot, &genOnTpm);
        if (ret == 0 && !genOnTpm)
    #endif
        {
        #ifdef WOLFPKCS11_TPM
            /* Curve not supported on the TPM - generate a software key.
             * Clear the crypto callback key references so the callback
             * yields to software instead of acting on a previous key. */
            #if defined(LIBWOLFTPM_VERSION_HEX) && \
                LIBWOLFTPM_VERSION_HEX > 0x03009000
            slot->tpmCtx.ecdsaKey = NULL;
            #else
            slot->tpmCtx.eccKey = NULL;
            #endif
            slot->tpmCtx.ecdhKey = NULL;
        #endif

            /* Generate into the private key. */
            ret = Rng_New(&slot->token.rng, &slot->token.rngLock, &rng);
            if (ret == 0) {
                ret = wc_ecc_make_key_ex(&rng, priv->data.ecKey->dp->size,
                                    priv->data.ecKey, priv->data.ecKey->dp->id);
                Rng_Free(&rng);
            }
        }
        if (ret == 0) {
            /* Copy the public part into public key. */
            ret = wc_ecc_copy_point(&priv->data.ecKey->pubkey,
                                                       &pub->data.ecKey->pubkey);
        }
        if (ret != 0) {
            wc_ecc_free(priv->data.ecKey);
        }
    }

    if (ret == 0) {
        priv->data.ecKey->type = ECC_PRIVATEKEY;
        pub->data.ecKey->type = ECC_PUBLICKEY;
        priv->local = 1;
        pub->local = 1;
        priv->keyGenMech = CKM_EC_KEY_PAIR_GEN;
        pub->keyGenMech = CKM_EC_KEY_PAIR_GEN;
    }

    return ret;
}

/**
 * ASN.1 encode the ECDSA signature.
 *
 * @param  sig     [in]  Raw signature data.
 * @param  sigSz   [in]  Length of raw signature.
 * @param  encSig  [in]  Buffer to hold encoded signature.
 * @return  Length of encoded signature.
 */
static word32 Pkcs11ECDSASig_Encode(byte* sig, word32 sigSz, byte* encSig)
{
    word32 rHigh, sHigh, seqLen;
    word32 rStart = 0, sStart = 0;
    word32 sz, rSz, rLen, sSz, sLen;
    word32 i;

    /* Ordinate size. */
    sz = sigSz / 2;

    /* Find first byte of data in r and s. */
    while (sig[rStart] == 0x00 && rStart < sz - 1)
        rStart++;
    while (sig[sz + sStart] == 0x00 && sStart < sz - 1)
        sStart++;
    /* Check if 0 needs to be prepended to make integer a positive number. */
    rHigh = sig[rStart] >> 7;
    sHigh = sig[sz + sStart] >> 7;
    /* Calculate length of integer to put into ASN.1 encoding. */
    rLen = sz - rStart;
    sLen = sz - sStart;
    /* r and s: INT (2 bytes) + [ 0x00 ] + integer */
    rSz = 2 + rHigh + rLen;
    sSz = 2 + sHigh + sLen;
    /* Calculate the complete ASN.1 DER encoded size. */
    sigSz = rSz + sSz;
    if (sigSz >= ASN_LONG_LENGTH)
        seqLen = 3;
    else
        seqLen = 2;

    /* Move s and then r integers into their final places. */
    XMEMCPY(encSig + seqLen + rSz + (sSz - sLen), sig + sz + sStart, sLen);
    XMEMCPY(encSig + seqLen       + (rSz - rLen), sig      + rStart, rLen);

    /* Put the ASN.1 DER encoding around data. */
    i = 0;
    encSig[i++] = ASN_CONSTRUCTED | ASN_SEQUENCE;
    if (seqLen == 3)
        encSig[i++] = ASN_LONG_LENGTH | 0x01;
    encSig[i++] = sigSz;
    encSig[i++] = ASN_INTEGER;
    encSig[i++] = rHigh + (sz - rStart);
    if (rHigh)
        encSig[i++] = 0x00;
    i += sz - rStart;
    encSig[i++] = ASN_INTEGER;
    encSig[i++] = sHigh + (sz - sStart);
    if (sHigh)
        encSig[i] = 0x00;

    return seqLen + sigSz;
}

/**
 * Decode ASN.1 encoded ECDSA signature.
 *
 * @param  in     [in]  Encode signature data.
 * @param  inSz   [in]  Length of encoded signature in bytes.
 * @param  sig    [in]  Buffer to hold raw signature data.
 * @param  sigSz  [in]  Length of ordinate in bytes.
 * @return  ASN_PARSE_E when the ASN.1 encoding is invalid.
 *          0 on success.
 */
static int Pkcs11ECDSASig_Decode(const byte* in, word32 inSz, byte* sig,
                                 word32 sz)
{
    int ret = 0;
    word32 i = 0;
    int len, seqLen = 2;

    /* Make sure zeros in place when decoding short integers. */
    XMEMSET(sig, 0, sz * 2);

    /* Check min data for: SEQ + INT. */
    if (inSz < 5)
        ret = ASN_PARSE_E;
    /* Check SEQ */
    if (ret == 0 && in[i++] != (ASN_CONSTRUCTED | ASN_SEQUENCE))
        ret = ASN_PARSE_E;
    if (ret == 0 && in[i] >= ASN_LONG_LENGTH) {
        if (in[i] != (ASN_LONG_LENGTH | 0x01))
            ret = ASN_PARSE_E;
        else {
            i++;
            seqLen++;
        }
    }
    if (ret == 0 && in[i++] != inSz - seqLen)
        ret = ASN_PARSE_E;

    /* Check INT */
    if (ret == 0 && in[i++] != ASN_INTEGER)
        ret = ASN_PARSE_E;
    if (ret == 0 && (len = in[i++]) > (int)sz + 1)
        ret = ASN_PARSE_E;
    /* Check there is space for INT data */
    if (ret == 0 && i + len > inSz)
        ret = ASN_PARSE_E;
    if (ret == 0) {
        /* Skip leading zero */
        if (in[i] == 0x00) {
            i++;
            len--;
        }
        /* Copy r into sig. */
        XMEMCPY(sig + sz - len, in + i, len);
        i += len;
    }

    /* Check min data for: INT. */
    if (ret == 0 && i + 2 > inSz)
        ret = ASN_PARSE_E;
    /* Check INT */
    if (ret == 0 && in[i++] != ASN_INTEGER)
        ret = ASN_PARSE_E;
    if (ret == 0 && (len = in[i++]) > (int)sz + 1)
        ret = ASN_PARSE_E;
    /* Check there is space for INT data */
    if (ret == 0 && i + len > inSz)
        ret = ASN_PARSE_E;
    if (ret == 0) {
        /* Skip leading zero */
        if (in[i] == 0x00) {
            i++;
            len--;
        }
        /* Copy s into sig. */
        XMEMCPY(sig + sz + sz - len, in + i, len);
    }

    return ret;
}

/**
 * Return the length of a signature in bytes.
 *
 * @param  key  [in]  EC key object.
 * @return  Length of ECDSA signature in bytes.
 */
int WP11_Ec_SigLen(WP11_Object* key)
{
    int len;

    if (key->lock != NULL)
        WP11_Lock_LockRO(key->lock);
    len = 0;
    if (wp11_Object_KeyStateLocked(key) == 0)
        len = wc_ecc_size(key->data.ecKey) * 2;
    if (key->lock != NULL)
        WP11_Lock_UnlockRO(key->lock);

    return len;
}

/**
 * ECDSA sign data with private key.
 *
 * @param  hash     [in]      Hash to sign.
 * @param  hashLen  [in]      Length of hash in bytes.
 * @param  sig      [in]      Buffer to hold signature data.
 * @param  sigLen   [in]      Length of buffer in bytes.
 * @param  sigLen   [in,out]  On in, length of buffer.
 *                            On out, length data in buffer.
 * @param  priv     [in]      Private key object.
 * @param  slot     [in]      Slot operation is performed on.
 * @return  BUFFER_E when sigLen is too small.
 *          Other -ve when signing fails.
 *          0 on success.
 */
int WP11_Ec_Sign(unsigned char* hash, word32 hashLen, unsigned char* sig,
                 word32* sigLen, WP11_Object* priv, WP11_Slot* slot)
{
    int ret = 0;
    byte encSig[ECC_MAX_SIG_SIZE];
    word32 encSigLen;
    word32 ordSz = 0;
    WC_RNG rng;

    if (priv->lock != NULL)
        WP11_Lock_LockRO(priv->lock);
    ret = wp11_Object_KeyStateLocked(priv);
    if (ret == 0)
        ordSz = priv->data.ecKey->dp->size;
    if (priv->lock != NULL)
        WP11_Lock_UnlockRO(priv->lock);

    if (ret == 0 && *sigLen < ordSz * 2)
        ret = BUFFER_E;
    if (ret == 0) {
        encSigLen = sizeof(encSig);

        if (priv->lock != NULL)
            WP11_Lock_LockRO(priv->lock);

        ret = wp11_Object_KeyStateLocked(priv);
        if (ret == 0)
            ret = Rng_New(&slot->token.rng, &slot->token.rngLock, &rng);
        if (ret == 0) {
        #ifdef WOLFPKCS11_TPM
            ret = WP11_Object_LoadTpmKey(priv);
            if (ret == 0)
        #endif
            {
                ret = wc_ecc_sign_hash(hash, hashLen, encSig, &encSigLen, &rng,
                                                        priv->data.ecKey);

            #ifdef WOLFPKCS11_TPM
                wolfTPM2_UnloadHandle(&slot->tpmDev, &priv->tpmKey->handle);
            #endif
            }
            Rng_Free(&rng);
        }

        if (priv->lock != NULL)
            WP11_Lock_UnlockRO(priv->lock);

        if (ret == 0) {
            ret = Pkcs11ECDSASig_Decode(encSig, encSigLen, sig, ordSz);
        }
        if (ret == 0)
            *sigLen = ordSz * 2;
    }

    return ret;
}

/**
 * ECDSA verify encoded hash with public key.
 *
 * @param  sig      [in]   Signature data.
 * @param  sigLen   [in]   Length of buffer in bytes.
 * @param  hash     [in]   Encoded hash to verify.
 * @param  hashLen  [in]   Length of encoded hash in bytes.
 * @param  pub      [in]   Public key object.
 * @param  stat     [out]  Status of verification. 1 on success, otherwise 0.
 * @param  pub      [in]   Public key object.
 * @return  -ve when verifying fails.
 *          0 on success.
 */
int WP11_Ec_Verify(unsigned char* sig, word32 sigLen, unsigned char* hash,
                   word32 hashLen, int* stat, WP11_Object* pub)
{
    int ret = 0;
    byte encSig[ECC_MAX_SIG_SIZE];
    word32 encSigLen;

    *stat = 0;
    if (pub->lock != NULL)
        WP11_Lock_LockRO(pub->lock);
    if (sigLen != (word32)(2 * pub->data.ecKey->dp->size))
        ret = BAD_FUNC_ARG;
    if (ret == 0) {
        encSigLen = Pkcs11ECDSASig_Encode(sig, sigLen, encSig);
        ret = wc_ecc_verify_hash(encSig, encSigLen, hash, hashLen, stat,
                                                              pub->data.ecKey);
        /* r or s outside [1, n-1] fails the range check. */
        if (ret == MP_VAL || ret == MP_ZERO_E) {
            *stat = 0;
            ret = 0;
        }
    }
    if (pub->lock != NULL)
        WP11_Lock_UnlockRO(pub->lock);

    return ret;
}


/**
 * Derive the secret from the private key and peer's point with ECDH.
 *
 * @param  point     [in]  Peer's point data.
 * @param  pointLen  [in]  Length of point data in bytes.
 * @param  key       [in]  Buffer to hold secret key.
 * @param  keyLen    [in]  Length of buffer in bytes.
 * @param  priv      [in]  The private key.
 * @return  CKR_MECHANISM_PARAM_INVALID when the peer's value is not a point on
 *          the key's curve.
 *          -ve when derivation fails.
 *          0 on success.
 */
int WP11_EC_Derive(unsigned char* point, word32 pointLen, unsigned char* key,
                   word32* keyLen, WP11_Object* priv)
{
    int ret;
    ecc_key pubKey;
    unsigned char* x963Data = point;
    word32 x963Len = pointLen;
    word32 expectedPointLen;
    int i = 0;
#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION > 2)))
    WC_RNG rng;
#endif

    /* Exclusive: the temporary RNG is stored in the shared key. */
    if (priv->lock != NULL) {
        WP11_Lock_LockRW(priv->lock);
    }
    if (wp11_Object_KeyStateLocked(priv) != 0) {
        if (priv->lock != NULL) {
            WP11_Lock_UnlockRW(priv->lock);
        }
        return BAD_STATE_E;
    }

    /* Check if the point data is DER-encoded (starts with OCTET STRING tag) */
    if (pointLen >= 3 && point[0] == ASN_OCTET_STRING) {
        /* Strip DER encoding - similar to EcSetPoint function */
        i = 1;
        if (point[i] >= ASN_LONG_LENGTH) {
            if (point[i] == (ASN_LONG_LENGTH | 1)) {
                i++;
            }
            else {
                /* Not valid DER encoding, treat as raw X9.63 data */
                x963Data = point;
                x963Len = pointLen;
                i = 0;
            }
        }
        if (i > 0 && i < (int)pointLen) {
            expectedPointLen = priv->data.ecKey->dp->size * 2 + 1;
            if (pointLen > expectedPointLen) {
                x963Len = point[i++];
                x963Data = point + i;
            }
            else {
                /* Treat as raw X9.63 data */
                x963Data = point;
                x963Len = pointLen;
            }
        }
    }

    ret = wc_ecc_init_ex(&pubKey, NULL, priv->devId);
    if (ret == 0) {
        if (x963Len > pointLen - (word32)(x963Data - point))
            ret = BUFFER_E;
        if (ret == 0 && priv->data.ecKey->dp != NULL) {
            /* Compressed point is size + 1 bytes, uncompressed 2 * size + 1 */
            expectedPointLen = (word32)priv->data.ecKey->dp->size + 1;
            if (x963Len > 0 && x963Data[0] == ECC_POINT_UNCOMP)
                expectedPointLen += (word32)priv->data.ecKey->dp->size;
            if (x963Len != expectedPointLen)
                ret = ECC_BAD_ARG_E;
        }
        if (ret == 0) {
            if (priv->data.ecKey->dp) {
                ret = wc_ecc_import_x963_ex(x963Data, x963Len, &pubKey,
                                            priv->data.ecKey->dp->id);
            }
            else {
                ret = wc_ecc_import_x963(x963Data, x963Len, &pubKey);
            }
        }
        if (ret == 0)
            ret = wp11_Ec_PointOnCurve(&pubKey);
        if (wp11_Ec_PointInvalid(ret))
            ret = (int)CKR_MECHANISM_PARAM_INVALID;
    }
#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION > 2)))
    if (ret == 0) {
        ret = Rng_New(&priv->slot->token.rng, &priv->slot->token.rngLock, &rng);
        if (ret == 0)
            wc_ecc_set_rng(priv->data.ecKey, &rng);
    }
#endif
    if (ret == 0) {
    #ifdef WOLFPKCS11_TPM
        if (priv->opFlag & WP11_FLAG_TPM) {
            /* The private scalar only exists inside the TPM (the software
             * key holds just the public point), so the shared secret must
             * be computed with TPM2_ECDH_ZGen. Falling through to software
             * would derive from an empty scalar. */
            TPM2B_ECC_POINT pubPoint;
            int zSz = (int)*keyLen;

            XMEMSET(&pubPoint, 0, sizeof(pubPoint));
            if ((priv->tpmKey->pub.publicArea.objectAttributes &
                                                  TPMA_OBJECT_decrypt) == 0) {
                /* Key created without the decrypt attribute (a sign-only
                 * key, for example from a store written before derive
                 * support) - the TPM will not permit ECDH with it and
                 * there is no software private key to fall back on. */
                ret = BAD_FUNC_ARG;
            }
            if (ret == 0)
                ret = WP11_Object_LoadTpmKey(priv);
            if (ret == 0) {
                ret = wolfTPM2_EccKey_WolfToPubPoint(&priv->slot->tpmDev,
                    &pubKey, &pubPoint);
                if (ret == 0) {
                    ret = wolfTPM2_ECDHGenZ(&priv->slot->tpmDev,
                        (WOLFTPM2_KEY*)priv->tpmKey, &pubPoint, key, &zSz);
                }
                if (ret == 0)
                    *keyLen = (word32)zSz;
                wolfTPM2_UnloadHandle(&priv->slot->tpmDev,
                    &priv->tpmKey->handle);
            }
        }
        else
    #endif
        {
            PRIVATE_KEY_UNLOCK();
            ret = wc_ecc_shared_secret(priv->data.ecKey, &pubKey, key, keyLen);
            PRIVATE_KEY_LOCK();
            if (ret == IS_POINT_E || ret == ECC_INF_E)
                ret = (int)CKR_MECHANISM_PARAM_INVALID;
        }
#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION > 2)))
        (void)wc_ecc_set_rng(priv->data.ecKey, NULL);
        Rng_Free(&rng);
#endif
    }

    if (priv->lock != NULL) {
        WP11_Lock_UnlockRW(priv->lock);
    }

    wc_ecc_free(&pubKey);

    return ret;
}
#endif /* HAVE_ECC */

#ifdef WOLFPKCS11_MLDSA
/**
 * Generate an ML-DSA key pair.
 *
 * @param  pub      [in]  Public key object.
 * @param  priv     [in]  Private key object.
 * @param  slot     [in]  Slot operation is performed on.
 * @return  -ve when key generation fails.
 *          0 on success.
 */
int WP11_Mldsa_GenerateKeyPair(WP11_Object* pub, WP11_Object* priv,
                               WP11_Slot* slot)
{
    int ret = 0;
    byte* pubKey = NULL;
    word32 pubKeyLen = 0;
    WC_RNG rng;
    byte level = 0;

    /* Both wc_MlDsaKey objects inside the pub and priv WP11_Objects are
     * already initialized. The pub key is also set to a proper level
     * within WP11_Object_SetMldsaKey() based on the given parameter
     * set. */

    /* Copy level from pub to priv */
    ret = wc_MlDsaKey_GetParams(pub->data.mldsaKey, &level);
    if (ret == 0) {
        ret = wc_MlDsaKey_SetParams(priv->data.mldsaKey, level);
    }

    /* Generate into the private key. */
    if (ret == 0) {
        ret = Rng_New(&slot->token.rng, &slot->token.rngLock, &rng);
        if (ret == 0) {
            ret = wc_MlDsaKey_MakeKey(priv->data.mldsaKey, &rng);
            Rng_Free(&rng);
        }
    }
    if (ret == 0) {
        ret = wc_MlDsaKey_GetPubLen(priv->data.mldsaKey, (int*)&pubKeyLen);
    }
    if (ret == 0) {
        /* Allocate memory for the public key */
        pubKey = XMALLOC(pubKeyLen, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
        if (pubKey == NULL) {
            ret = MEMORY_E;
        }
    }
    if (ret == 0) {
        /* Export the public key */
        ret = wc_MlDsaKey_ExportPubRaw(priv->data.mldsaKey, pubKey, &pubKeyLen);
    }
    if (ret == 0) {
        /* Copy the public part into public key. */
        ret = wc_MlDsaKey_ImportPubRaw(pub->data.mldsaKey, pubKey, pubKeyLen);
    }
    if (ret == 0) {
        priv->local = 1;
        pub->local = 1;
        priv->keyGenMech = CKM_ML_DSA_KEY_PAIR_GEN;
        pub->keyGenMech = CKM_ML_DSA_KEY_PAIR_GEN;
    }

    if (pubKey != NULL) {
        XFREE(pubKey, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
    }

    return ret;
}

/* Signature length of an ML-DSA key object whose lock the caller holds. */
static int wp11_Mldsa_SigLen(WP11_Object* key)
{
    int len = 0;

    if (wc_MlDsaKey_GetSigLen(key->data.mldsaKey, &len) != 0)
        len = 0;

    return len;
}

/**
* Return the length of a signature in bytes.
*
* @param  key  [in]  ML-DSA key object.
* @return  Length of ML-DSA signature in bytes.
*/
int WP11_Mldsa_SigLen(WP11_Object* key)
{
    int len;

    if (key->lock != NULL)
        WP11_Lock_LockRO(key->lock);
    len = 0;
    if (wp11_Object_KeyStateLocked(key) == 0)
        len = wp11_Mldsa_SigLen(key);
    if (key->lock != NULL)
        WP11_Lock_UnlockRO(key->lock);

    return len;
}

/**
* ML-DSA sign data with private key.
*
* @param  data     [in]      Data to sign (message or hash). May be NULL when
*                            dataLen is 0.
* @param  dataLen  [in]      Length of data in bytes.
* @param  sig      [in]      Buffer to hold signature data.
* @param  sigLen   [in,out]  On in, length of buffer.
*                            On out, length data in buffer.
* @param  priv     [in]      Private key object.
* @param  session  [in]      Session object holding parameters.
* @return  BUFFER_E when sigLen is too small.
*          Other -ve when signing fails.
*          0 on success.
*/
int WP11_Mldsa_Sign(unsigned char* data, word32 dataLen, unsigned char* sig,
                    word32* sigLen, WP11_Object* priv, WP11_Session* session)
{
    int ret = 0;
    WP11_Slot* slot = WP11_Session_GetSlot(session);
    WP11_MldsaParams* params = &session->params.mldsa;
    WC_RNG rng;
    byte empty = 0;

    /* wolfSSL before 5.9.4 rejects a NULL message, even when empty. */
    if (data == NULL)
        data = &empty;

    if (priv->lock != NULL)
        WP11_Lock_LockRO(priv->lock);

    ret = wp11_Object_KeyStateLocked(priv);
    if (ret == 0)
        ret = Rng_New(&slot->token.rng, &slot->token.rngLock, &rng);
    if (ret == 0) {
        if (params->preHashType == WC_HASH_TYPE_NONE) {
            if (params->hedgeType == CKH_HEDGE_PREFERRED ||
                                      params->hedgeType == CKH_HEDGE_REQUIRED) {
                ret = wc_MlDsaKey_SignCtx(priv->data.mldsaKey, params->ctx,
                                        params->ctxSz, sig, sigLen, data,
                                        dataLen, &rng);
            }
            else if (params->hedgeType == CKH_DETERMINISTIC_REQUIRED) {
                /* FIPS 204: 32 zeros as seed for deterministic ML-DSA */
                byte seed[32];
                XMEMSET(seed, 0x00, sizeof(seed));
                ret = wc_MlDsaKey_SignCtxWithSeed(priv->data.mldsaKey,
                                                  params->ctx, params->ctxSz,
                                                  sig, sigLen, data, dataLen,
                                                  seed);
            }
            else {
                ret = BAD_FUNC_ARG;
            }
        }
        else {
            if (params->hedgeType == CKH_HEDGE_PREFERRED ||
                                      params->hedgeType == CKH_HEDGE_REQUIRED) {
                ret = wc_MlDsaKey_SignCtxHash(priv->data.mldsaKey,
                                              params->ctx, params->ctxSz,
                                              sig, sigLen, data, dataLen,
                                              params->preHashType, &rng);
            }
            else if (params->hedgeType == CKH_DETERMINISTIC_REQUIRED) {
                /* FIPS 204: 32 zeros as seed for deterministic ML-DSA */
                byte seed[32];
                XMEMSET(seed, 0x00, sizeof(seed));
                ret = wc_MlDsaKey_SignCtxHashWithSeed(priv->data.mldsaKey,
                        params->ctx, params->ctxSz, sig, sigLen, data, dataLen,
                        params->preHashType, seed);
            }
            else {
                ret = BAD_FUNC_ARG;
            }
        }
        Rng_Free(&rng);
    }

    params->ctxSz = 0;

    if (priv->lock != NULL)
        WP11_Lock_UnlockRO(priv->lock);

    return ret;
}

/**
* ML-DSA verify signature for data with public key.
*
* @param  sig      [in]   Signature data.
* @param  sigLen   [in]   Length of buffer in bytes.
* @param  data     [in]   Data to verify.
* @param  dataLen  [in]   Length of data in bytes.
* @param  stat     [out]  Status of verification. 1 on success, otherwise 0.
* @param  pub      [in]   Public key object.
* @param  session  [in]   Session object holding parameters.
* @return  -ve when verifying fails.
*          0 on success.
*/
int WP11_Mldsa_Verify(unsigned char* sig, word32 sigLen, unsigned char* data,
                      word32 dataLen, int* stat, WP11_Object* pub,
                      WP11_Session* session)
{
    int ret = 0;
    WP11_MldsaParams* params = &session->params.mldsa;

    *stat = 0;
    if (pub->lock != NULL)
        WP11_Lock_LockRO(pub->lock);

    if (sigLen != (word32)wp11_Mldsa_SigLen(pub))
        ret = BAD_FUNC_ARG;

    if (ret == 0) {
        if (params->preHashType == WC_HASH_TYPE_NONE) {
            ret = wc_MlDsaKey_VerifyCtx(pub->data.mldsaKey, sig, sigLen,
                                        params->ctx, params->ctxSz, data,
                                        dataLen, stat);
        }
        else {
            ret = wc_MlDsaKey_VerifyCtxHash(pub->data.mldsaKey, sig, sigLen,
                    params->ctx, params->ctxSz, data, dataLen,
                    params->preHashType, stat);
        }
        if (ret == SIG_VERIFY_E) {
            *stat = 0;
            ret = 0;
        }
    }

    params->ctxSz = 0;

    if (pub->lock != NULL)
        WP11_Lock_UnlockRO(pub->lock);

    return ret;
}
#endif /* WOLFPKCS11_MLDSA */

#if defined(WOLFPKCS11_HKDF) || !defined(NO_AES)
/**
 * Generate a secret key.
 *
 * @param  secret     [in]  Secret object.
 * @param  slot       [in]  Slot operation is performed on.
 * @param  mechanism  [in]  Key generation mechanism.
 * @return  -ve on random number generation failure.
 *          0 on success.
 */
int WP11_GenerateRandomKey(WP11_Object* secret, WP11_Slot* slot,
                           CK_MECHANISM_TYPE mechanism)
{
    int ret;
    WP11_Data* key = secret->data.symmKey;

    WP11_Lock_LockRW(&slot->token.rngLock);
    ret = wc_RNG_GenerateBlock(&slot->token.rng, key->data, key->len);
    WP11_Lock_UnlockRW(&slot->token.rngLock);

    if (ret == 0) {
        secret->local = 1;
        secret->keyGenMech = mechanism;
    }

    return ret;
}
#endif /* WOLFPKCS11_HKDF || !NO_AES */

#ifdef WOLFPKCS11_HKDF

/**
 * Derive the secret from the private key with HKDF.
 *
 * @param  params     [in]  The salt and info parameters.
 * @param  key        [in]  Buffer to hold the secret key.
 * @param  keyLen     [in]  Buffer length in bytes.
 * @param  priv       [in]  The private key.
 * @return  CKR_MECHANISM_PARAM_INVALID when the hash or salt is not usable.
 *          -ve when derivation fails.
 *          0 on success
 */

#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && \
    !defined(HAVE_SELFTEST) && defined(LIBWOLFSSL_VERSION_HEX) && \
    LIBWOLFSSL_VERSION_HEX >= 0x05007000
    #define WP11_HAVE_HKDF_DEVID
    #if LIBWOLFSSL_VERSION_HEX < 0x05008004
        /* wc_HKDF_ex() arrived in 5.8.4; earlier releases have the parts */
        #define WP11_HKDF_TWO_STEP
    #endif
#endif

int WP11_KDF_Derive(WP11_Session* session, CK_HKDF_PARAMS_PTR params,
                    unsigned char* key, word32* keyLen, WP11_Object* priv)
{
    int ret = 0;
#ifdef WP11_HKDF_TWO_STEP
    byte prk[WC_MAX_DIGEST_SIZE];
#endif
    byte* privData = NULL;
    word32 privLen = 0;
    byte* salt = NULL;
    unsigned long saltLen = 0;
    WP11_Object* saltKey = NULL;
    WP11_Lock* firstLock;
    WP11_Lock* secondLock = NULL;
    enum wc_HashType hashType;
    word32 hashLen;

    ret = wp11_hash_type(params->prfHashMechanism, &hashType);

    if (ret != 0) {
        return CKR_MECHANISM_PARAM_INVALID;
    }

    hashLen = wc_HashGetDigestSize(hashType);

    if (params->bExtract) {
        switch (params->ulSaltType) {
            case CKF_HKDF_SALT_NULL:
                break;

            case CKF_HKDF_SALT_DATA:
                salt = params->pSalt;
                saltLen = params->ulSaltLen;
                break;

            case CKF_HKDF_SALT_KEY:
                ret = WP11_Object_Find(session, params->hSaltKey, &saltKey);
                if (ret != 0)
                    return CKR_MECHANISM_PARAM_INVALID;
                /* Only these secret key types hold their value in symmKey. */
                if (saltKey->objClass != CKO_SECRET_KEY ||
                    !WP11_KeyType_IsSecret(saltKey->type) ||
                    saltKey->data.symmKey == NULL)
                    return CKR_MECHANISM_PARAM_INVALID;
                if (WP11_Object_KeyState(saltKey) != 0)
                    return BAD_STATE_E;
                break;

            default:
                return CKR_MECHANISM_PARAM_INVALID;
                break;
        }
    }

    /* A data object's value can be changed while it is in use. The token lock
     * is taken first, then session object locks in handle order. */
    firstLock = priv->lock;
    if (saltKey != NULL && saltKey->lock != priv->lock) {
        secondLock = saltKey->lock;
        if (wp11_Object_HasOwnLock(priv) &&
                (!wp11_Object_HasOwnLock(saltKey) ||
                 saltKey->handle < priv->handle)) {
            firstLock = saltKey->lock;
            secondLock = priv->lock;
        }
    }
    if (firstLock != NULL)
        WP11_Lock_LockRO(firstLock);
    if (secondLock != NULL)
        WP11_Lock_LockRO(secondLock);
    if (saltKey != NULL) {
        salt = saltKey->data.symmKey->data;
        saltLen = saltKey->data.symmKey->len;
        if (wp11_Object_KeyStateLocked(saltKey) != 0)
            ret = BAD_STATE_E;
    }
    if (ret == 0 && wp11_Object_KeyStateLocked(priv) != 0)
        ret = BAD_STATE_E;
    PRIVATE_KEY_UNLOCK();
    if (priv->objClass == CKO_DATA) {
        privData = priv->data.genericData.data;
        privLen = priv->data.genericData.dataLen;
    }
    else {
        privData = priv->data.symmKey->data;
        privLen = priv->data.symmKey->len;
    }
#ifdef WP11_HAVE_HKDF_DEVID
    if (ret == 0 && params->bExtract && !params->bExpand) {
        ret = wc_HKDF_Extract_ex(hashType, salt, (word32)saltLen,
            privData, privLen, key, NULL, priv->devId);

        if (!ret)
            *keyLen = hashLen;
    }
    else if (ret == 0 && !params->bExtract && params->bExpand) {
        ret = wc_HKDF_Expand_ex(hashType, privData, privLen,
            params->pInfo, (word32)params->ulInfoLen,
            key, *keyLen, NULL, priv->devId);
    }
    else if (ret == 0) {
        /* Both */
    #ifdef WP11_HKDF_TWO_STEP
        ret = wc_HKDF_Extract_ex(hashType, salt, (word32)saltLen,
            privData, privLen, prk, NULL, priv->devId);
        if (ret == 0) {
            ret = wc_HKDF_Expand_ex(hashType, prk, hashLen,
                params->pInfo, (word32)params->ulInfoLen,
                key, *keyLen, NULL, priv->devId);
        }
        wc_ForceZero(prk, sizeof(prk));
    #else
        ret = wc_HKDF_ex(hashType, privData, privLen, salt,
            (word32)saltLen, params->pInfo, (word32)params->ulInfoLen,
            key, *keyLen, NULL, priv->devId);
    #endif
    }
#else
    if (ret == 0 && params->bExtract && !params->bExpand) {
        ret = wc_HKDF_Extract(hashType, salt, (word32)saltLen,
            privData, privLen, key);

        if (!ret)
            *keyLen = hashLen;
    }
    else if (ret == 0 && !params->bExtract && params->bExpand) {
        ret = wc_HKDF_Expand(hashType, privData, privLen,
            params->pInfo, (word32)params->ulInfoLen,
            key, *keyLen);
    }
    else if (ret == 0) {
        /* Both */
        ret = wc_HKDF(hashType, privData, privLen, salt, (word32)saltLen,
              params->pInfo, (word32)params->ulInfoLen, key, *keyLen);
    }
#endif
    PRIVATE_KEY_LOCK();
    if (secondLock != NULL)
        WP11_Lock_UnlockRO(secondLock);
    if (firstLock != NULL)
        WP11_Lock_UnlockRO(firstLock);

    return ret;
}

#endif

#ifdef WOLFPKCS11_CONCATENATE
/* Call with the object lock held when the key has one. */
static int wp11_Concat_KeyState(WP11_Object* key)
{
    int ret;

    if (key->objClass != CKO_SECRET_KEY || key->data.symmKey == NULL)
        ret = BAD_FUNC_ARG;
    else
        ret = wp11_Object_KeyStateLocked(key);
#ifdef WOLFSSL_STM32U5_DHUK
    if (ret == 0 && key->dhukIvLen > 0)
        ret = NOT_AVAILABLE_E;
#endif

    return ret;
}

/**
 * Get the length of a secret key's value for concatenation.
 *
 * @param  key  [in]   Secret key object.
 * @param  len  [out]  Length of the key value in bytes.
 * @return  BAD_FUNC_ARG when the object is not a secret key.
 *          BAD_STATE_E when the key value is not decoded.
 *          NOT_AVAILABLE_E when the key value is wrapped by hardware.
 *          0 on success.
 */
int WP11_Concat_KeyLen(WP11_Object* key, word32* len)
{
    int ret;

    if (key == NULL || len == NULL)
        return BAD_FUNC_ARG;

    if (key->lock != NULL)
        WP11_Lock_LockRO(key->lock);
    ret = wp11_Concat_KeyState(key);
    if (ret == 0)
        *len = key->data.symmKey->len;
    if (key->lock != NULL)
        WP11_Lock_UnlockRO(key->lock);

    return ret;
}

/* Append up to outLen leading bytes of a secret key's value to out. */
static int wp11_Concat_Key(WP11_Object* key, byte* out, word32 outLen,
                           word32* used)
{
    int ret;
    word32 len;

    if (key->lock != NULL)
        WP11_Lock_LockRO(key->lock);
    ret = wp11_Concat_KeyState(key);
    if (ret == 0) {
        len = key->data.symmKey->len;
        if (len > outLen)
            len = outLen;
        if (len > 0)
            XMEMCPY(out, key->data.symmKey->data, len);
        *used += len;
    }
    if (key->lock != NULL)
        WP11_Lock_UnlockRO(key->lock);

    return ret;
}

/**
 * Concatenate a secret key's value with another key's value or with data.
 *
 * @param  base       [in]   Base secret key object.
 * @param  other      [in]   Key appended to the base key. NULL to use data.
 * @param  data       [in]   Data to concatenate with the base key.
 * @param  dataLen    [in]   Length of data in bytes.
 * @param  dataFirst  [in]   Data goes before the base key value when set.
 * @param  out        [out]  Buffer to hold the leading outLen bytes.
 * @param  outLen     [in]   Number of bytes to output.
 * @return  BAD_FUNC_ARG when an object is not a secret key or the
 *          concatenation is shorter than outLen.
 *          BAD_STATE_E when a key value is not decoded.
 *          NOT_AVAILABLE_E when a key value is wrapped by hardware.
 *          0 on success.
 */
int WP11_Concat_Derive(WP11_Object* base, WP11_Object* other,
                       const byte* data, word32 dataLen, int dataFirst,
                       byte* out, word32 outLen)
{
    int ret;
    word32 used = 0;
    word32 len;

    if (base == NULL || out == NULL ||
            (other == NULL && data == NULL && dataLen > 0))
        return BAD_FUNC_ARG;

    if (other == NULL && dataFirst) {
        len = (dataLen < outLen) ? dataLen : outLen;
        if (len > 0)
            XMEMCPY(out, data, len);
        used = len;
    }
    ret = wp11_Concat_Key(base, out + used, outLen - used, &used);
    if (ret == 0 && other != NULL) {
        ret = wp11_Concat_Key(other, out + used, outLen - used, &used);
    }
    else if (ret == 0 && !dataFirst) {
        len = outLen - used;
        if (dataLen < len)
            len = dataLen;
        if (len > 0)
            XMEMCPY(out + used, data, len);
        used += len;
    }

    if (ret == 0 && used != outLen)
        ret = BAD_FUNC_ARG;
    return ret;
}
#endif /* WOLFPKCS11_CONCATENATE */

#ifndef NO_DH
/**
 * Generate an DH key pair.
 *
 * @param  pub   [in]  Public key object.
 * @param  priv  [in]  Private key object.
 * @param  slot  [in]  Slot operation is performed on.
 * @return  -ve when key generation fails.
 *          0 on success.
 */
int WP11_Dh_GenerateKeyPair(WP11_Object* pub, WP11_Object* priv,
                            WP11_Slot* slot)
{
    int ret;
    WC_RNG rng;

    /* Copy the parameters from the public key into the private key. */
    ret = mp_copy(&pub->data.dhKey->params.p, &priv->data.dhKey->params.p);
    if (ret == 0)
        ret = mp_copy(&pub->data.dhKey->params.g, &priv->data.dhKey->params.g);
    if (ret == 0) {
        ret = Rng_New(&slot->token.rng, &slot->token.rngLock, &rng);
        if (ret == 0) {
            priv->data.dhKey->len = (word32)sizeof(priv->data.dhKey->key);
            pub->data.dhKey->len = (word32)sizeof(pub->data.dhKey->key);
            PRIVATE_KEY_UNLOCK();
            ret = wc_DhGenerateKeyPair(&pub->data.dhKey->params, &rng,
                                    priv->data.dhKey->key, &priv->data.dhKey->len,
                                    pub->data.dhKey->key, &pub->data.dhKey->len);
            PRIVATE_KEY_LOCK();
            Rng_Free(&rng);
        }
    }
    if (ret == 0) {
        priv->local = 1;
        pub->local = 1;
        priv->keyGenMech = CKM_DH_PKCS_KEY_PAIR_GEN;
        pub->keyGenMech = CKM_DH_PKCS_KEY_PAIR_GEN;
    }

    return ret;
}

#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && \
    !defined(HAVE_SELFTEST) && defined(LIBWOLFSSL_VERSION_HEX) && \
    LIBWOLFSSL_VERSION_HEX >= 0x05007004
    #define WP11_HAVE_DH_AGREE_CT
#endif

#ifndef WP11_HAVE_DH_AGREE_CT
/* wc_DhAgree with the secret left-padded to padLen bytes. */
static int wp11_DhAgreePadded(WP11_Object* priv, unsigned char* pub,
                              word32 pubLen, unsigned char* key,
                              word32* keyLen, word32 padLen)
{
    int ret;

    ret = wc_DhAgree(&priv->data.dhKey->params, key, keyLen,
                   priv->data.dhKey->key, priv->data.dhKey->len, pub, pubLen);
    if (ret == 0 && *keyLen < padLen) {
        XMEMMOVE(key + (padLen - *keyLen), key, *keyLen);
        XMEMSET(key, 0, padLen - *keyLen);
        *keyLen = padLen;
    }
    return ret;
}
#endif

/**
 * Derive the secret from the private key and peer's public value with DH.
 *
 * @param  pub       [in]      Peer's public value.
 * @param  pubLen    [in]      Length of public value in bytes.
 * @param  key       [in]      Buffer to hold secret key.
 * @param  keyLen    [in,out]  On in, length of buffer in bytes.
 *                             On out, length of secret in bytes.
 * @param  strip     [in]      Non-zero to drop the secret's leading zero
 *                             bytes, otherwise it is as long as the prime.
 * @param  priv      [in]      The private key.
 * @return  BUFFER_E when the buffer is shorter than the prime.
 *          Other -ve when derivation fails.
 *          0 on success.
 */
int WP11_Dh_Derive(unsigned char* pub, word32 pubLen, unsigned char* key,
                   word32* keyLen, int strip, WP11_Object* priv)
{
    int ret = 0;
    word32 primeLen = 0;
    word32 i = 0;

    if (priv->lock != NULL)
        WP11_Lock_LockRO(priv->lock);
    ret = wp11_Object_KeyStateLocked(priv);
    if (ret == 0)
        primeLen = (word32)mp_unsigned_bin_size(&priv->data.dhKey->params.p);
    if (ret == 0 && primeLen > *keyLen)
        ret = BUFFER_E;
    if (ret == 0) {
        *keyLen = primeLen;
        PRIVATE_KEY_UNLOCK();
#ifdef WP11_HAVE_DH_AGREE_CT
        ret = wc_DhAgree_ct(&priv->data.dhKey->params, key, keyLen,
                   priv->data.dhKey->key, priv->data.dhKey->len, pub, pubLen);
#else
        ret = wp11_DhAgreePadded(priv, pub, pubLen, key, keyLen,
                                 strip ? 0 : primeLen);
#endif
        PRIVATE_KEY_LOCK();
    }
    if (priv->lock != NULL)
        WP11_Lock_UnlockRO(priv->lock);

    if (ret == 0 && strip) {
        while (i < *keyLen && key[i] == 0)
            i++;
        XMEMMOVE(key, key + i, *keyLen - i);
        *keyLen -= i;
        wc_ForceZero(key + *keyLen, primeLen - *keyLen);
    }

    return ret;
}
#endif /* !NO_DH */

#ifdef WOLFPKCS11_MLKEM
/**
 * Generate an ML-KEM key pair.
 *
 * @param  pub   [in]  Public key object (already initialized with parameter set
 *                     via WP11_Object_SetMlKemKey).
 * @param  priv  [in]  Private key object (already initialized with parameter
 *                     set via WP11_Object_SetMlKemKey).
 * @param  slot  [in]  Slot object for RNG access.
 * @return  0 on success.
 * @return  -ve on failure.
 */
int WP11_MlKem_GenerateKeyPair(WP11_Object* pub, WP11_Object* priv,
                               WP11_Slot* slot)
{
    int ret = 0;
    byte* pubKeyBytes = NULL;
    word32 pubKeyLen = 0;
    WC_RNG rng;

    /* Both public and private key are already initialized. */

    ret = Rng_New(&slot->token.rng, &slot->token.rngLock, &rng);
    if (ret == 0) {
        ret = wc_MlKemKey_MakeKey(priv->data.mlKemKey, &rng);
        Rng_Free(&rng);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_PublicKeySize(priv->data.mlKemKey, &pubKeyLen);
    }
    if (ret == 0) {
        pubKeyBytes = (byte*)XMALLOC(pubKeyLen, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
        if (pubKeyBytes == NULL)
            ret = MEMORY_E;
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncodePublicKey(priv->data.mlKemKey, pubKeyBytes,
                                          pubKeyLen);
    }
    if (ret == 0) {
        /* Re-init the public key before decoding into it since it was
         * already Init'd during NewObject -> WP11_Object_SetMlKemKey. */
        wc_MlKemKey_Free(pub->data.mlKemKey);
        ret = wc_MlKemKey_Init(pub->data.mlKemKey, priv->data.mlKemKey->type,
                               NULL, pub->devId);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_DecodePublicKey(pub->data.mlKemKey, pubKeyBytes,
                                          pubKeyLen);
    }
    if (ret == 0) {
        priv->local = 1;
        pub->local = 1;
        priv->keyGenMech = CKM_ML_KEM_KEY_PAIR_GEN;
        pub->keyGenMech = CKM_ML_KEM_KEY_PAIR_GEN;
    }

    if (pubKeyBytes != NULL)
        XFREE(pubKeyBytes, NULL, DYNAMIC_TYPE_PUBLIC_KEY);

    return ret;
}

/**
 * Encapsulate: generate a shared secret and ciphertext using the public key.
 *
 * @param  pub              [in]      Public key object.
 * @param  sharedSecret     [out]     Allocated buffer with shared secret.
 * @param  ssLen            [out]     Length of shared secret in bytes.
 * @param  pCiphertext      [out]     Buffer to hold ciphertext.
 * @param  pulCiphertextLen [in,out]  On in, size of buffer. On out, ciphertext
 *                                   length.
 * @return  0 on success.
 * @return  -ve on failure.
 */
int WP11_MlKem_Encapsulate(WP11_Object* pub, unsigned char** sharedSecret,
                           word32* ssLen, CK_BYTE_PTR pCiphertext,
                           CK_ULONG_PTR pulCiphertextLen)
{
    int ret;
    int rngInit = 0;
    WC_RNG rng;
    MlKemKey* mlKemKey;
    word32 ctLen = 0;

    *sharedSecret = NULL;

    if (WP11_Object_GetType(pub) != CKK_ML_KEM)
        return CKR_KEY_TYPE_INCONSISTENT;
    if ((wp11_Object_Flags(pub) & WP11_FLAG_ENCAPSULATE) == 0)
        return CKR_KEY_FUNCTION_NOT_PERMITTED;

    if (pub->lock != NULL)
        WP11_Lock_LockRO(pub->lock);

    mlKemKey = pub->data.mlKemKey;
    ret = wc_MlKemKey_CipherTextSize(mlKemKey, &ctLen);
    if (ret == 0) {
        if (pCiphertext == NULL) {
            *pulCiphertextLen = ctLen;
            if (pub->lock != NULL)
                WP11_Lock_UnlockRO(pub->lock);
            return CKR_OK;
        }
        else if (*pulCiphertextLen < ctLen) {
            *pulCiphertextLen = ctLen;
            if (pub->lock != NULL)
                WP11_Lock_UnlockRO(pub->lock);
            return CKR_BUFFER_TOO_SMALL;
        }
        *pulCiphertextLen = ctLen;
        ret = Rng_New(&pub->slot->token.rng, &pub->slot->token.rngLock, &rng);
        if (ret == 0)
            rngInit = 1;
    }
    if (ret == 0) {
        ret = wc_MlKemKey_SharedSecretSize(mlKemKey, ssLen);
    }
    if (ret == 0) {
        *sharedSecret = (unsigned char*)XMALLOC(*ssLen, NULL,
                                                DYNAMIC_TYPE_TMP_BUFFER);
        if (*sharedSecret == NULL)
            ret = MEMORY_E;
    }
    if (ret == 0) {
        ret = wc_MlKemKey_Encapsulate(mlKemKey, pCiphertext, *sharedSecret,
                                      &rng);
    }

    if (rngInit)
        Rng_Free(&rng);

    if (ret != 0 && *sharedSecret != NULL) {
        wc_ForceZero(*sharedSecret, *ssLen);
        XFREE(*sharedSecret, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        *sharedSecret = NULL;
    }

    if (pub->lock != NULL)
        WP11_Lock_UnlockRO(pub->lock);

    return ret;
}

/**
 * Decapsulate: recover the shared secret from the ciphertext using the private
 * key.
 *
 * @param  priv            [in]   Private key object.
 * @param  sharedSecret    [out]  Allocated buffer with shared secret.
 * @param  ssLen           [out]  Length of shared secret in bytes.
 * @param  pCiphertext     [in]   Ciphertext buffer.
 * @param  ulCiphertextLen [in]   Length of ciphertext in bytes.
 * @return  0 on success.
 * @return  CKR_KEY_TYPE_INCONSISTENT when the key is not an ML-KEM key.
 * @return  CKR_KEY_FUNCTION_NOT_PERMITTED when the key may not decapsulate.
 * @return  CKR_WRAPPED_KEY_LEN_RANGE when the ciphertext is not the length
 *          of the key's parameter set.
 * @return  -ve on failure.
 */
int WP11_MlKem_Decapsulate(WP11_Object* priv, unsigned char** sharedSecret,
                           word32* ssLen, CK_BYTE_PTR pCiphertext,
                           CK_ULONG ulCiphertextLen)
{
    int ret;
    MlKemKey* mlKemKey;
    word32 ctLen = 0;

    *sharedSecret = NULL;

    if (WP11_Object_GetType(priv) != CKK_ML_KEM)
        return CKR_KEY_TYPE_INCONSISTENT;
    if ((wp11_Object_Flags(priv) & WP11_FLAG_DECAPSULATE) == 0)
        return CKR_KEY_FUNCTION_NOT_PERMITTED;

    if (priv->lock != NULL)
        WP11_Lock_LockRO(priv->lock);

    mlKemKey = priv->data.mlKemKey;
    ret = wp11_Object_KeyStateLocked(priv);
    if (ret == 0)
        ret = wc_MlKemKey_CipherTextSize(mlKemKey, &ctLen);
    if (ret == 0 && ulCiphertextLen != ctLen)
        ret = CKR_WRAPPED_KEY_LEN_RANGE;
    if (ret == 0)
        ret = wc_MlKemKey_SharedSecretSize(mlKemKey, ssLen);
    if (ret == 0) {
        *sharedSecret = (unsigned char*)XMALLOC(*ssLen, NULL,
                                                DYNAMIC_TYPE_TMP_BUFFER);
        if (*sharedSecret == NULL)
            ret = MEMORY_E;
    }
    if (ret == 0) {
        PRIVATE_KEY_UNLOCK();
        ret = wc_MlKemKey_Decapsulate(mlKemKey, *sharedSecret, pCiphertext,
                                      (word32)ulCiphertextLen);
        PRIVATE_KEY_LOCK();
    }

    if (ret != 0 && *sharedSecret != NULL) {
        wc_ForceZero(*sharedSecret, *ssLen);
        XFREE(*sharedSecret, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        *sharedSecret = NULL;
    }

    if (priv->lock != NULL)
        WP11_Lock_UnlockRO(priv->lock);

    return ret;
}
#endif /* WOLFPKCS11_MLKEM */

#ifdef WOLFSSL_HAVE_PRF
/* Used for wc_PRF_TLS, less than sha256_mac not possible */
static enum wc_MACAlgorithm MechToMac(CK_MECHANISM_TYPE mech)
{
    switch (mech)
    {
        case CKM_SHA256:
        case CKM_SHA256_HMAC:
            return sha256_mac;
        case CKM_SHA384:
        case CKM_SHA384_HMAC:
            return sha384_mac;
        case CKM_SHA512:
        case CKM_SHA512_HMAC:
            return sha512_mac;
        default:
            return no_mac;
    }
}

int WP11_Tls12_Master_Key_Derive(CK_SSL3_RANDOM_DATA* random,
                                 CK_MECHANISM_TYPE mech, const char* label,
                                 CK_ULONG ulLabelLen, byte* enc,
                                 CK_ULONG encLen, CK_BBOOL clientFirst,
                                 WP11_Object* key)
{
    int ret = 0;
    CK_ULONG ulSeedLen = 0;
    CK_ULONG maxSeedLen;
    /* Read the lengths once, so the copies below match the allocation. */
    CK_ULONG clientLen = random->ulClientRandomLen;
    CK_ULONG serverLen = random->ulServerRandomLen;
    byte* pSeed = NULL;
    enum wc_MACAlgorithm macType;

    macType = MechToMac(mech);

    if (macType == no_mac) {
        return CKR_MECHANISM_PARAM_INVALID;
    }
    if (ulLabelLen > (CK_ULONG)MAX_PRF_LABSEED) {
        return BAD_FUNC_ARG;
    }

    /* TLS 1.2 random length is fixed at 32 bytes per RFC 5246, but the
     * PKCS#11 API accepts arbitrary CK_ULONG lengths from the caller.
     * wc_PRF_TLS takes at most MAX_PRF_LABSEED bytes of label and seed, and
     * before wolfSSL 5.9.4 it checks their sum in word32, which a seed near
     * 4 GiB wraps. Bound each random before adding them, so that on LP64 the
     * CK_ULONG sum can't wrap and allocate a seed shorter than the copies
     * into it. */
    maxSeedLen = (CK_ULONG)MAX_PRF_LABSEED - ulLabelLen;
    if (clientLen > maxSeedLen || serverLen > maxSeedLen ||
            clientLen + serverLen > maxSeedLen) {
        return CKR_MECHANISM_PARAM_INVALID;
    }
    ulSeedLen = clientLen + serverLen;
    if (ulSeedLen == 0) {
        return CKR_MECHANISM_PARAM_INVALID;
    }
    pSeed = (byte*)XMALLOC(ulSeedLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (pSeed == NULL) {
        return CKR_HOST_MEMORY;
    }
    if (clientFirst) {
        XMEMCPY(pSeed, random->pClientRandom, clientLen);
        XMEMCPY(pSeed + clientLen, random->pServerRandom, serverLen);
    }
    else {
        XMEMCPY(pSeed, random->pServerRandom, serverLen);
        XMEMCPY(pSeed + serverLen, random->pClientRandom, clientLen);
    }

    if (key->lock != NULL)
        WP11_Lock_LockRO(key->lock);
    ret = wp11_Object_KeyStateLocked(key);
    if (ret == 0) {
        PRIVATE_KEY_UNLOCK();
        ret = wc_PRF_TLS(enc, (word32)encLen, key->data.symmKey->data,
                         key->data.symmKey->len, (const byte*)label,
                         (word32)ulLabelLen, pSeed, (word32)ulSeedLen,
                         1, macType, NULL, key->devId);
        PRIVATE_KEY_LOCK();
    }
    if (key->lock != NULL)
        WP11_Lock_UnlockRO(key->lock);

    if (pSeed) {
        XFREE(pSeed, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        pSeed = NULL;
    }


    return ret;
}

/**
 * End the running operations of the slot's sessions that use the secret as
 * their key, other than CKM_TLS_MAC, as a destroy or a logout does. The next
 * call of such a session releases the operation.
 *
 * @param  slot    [in]  Slot whose sessions are scanned.
 * @param  object  [in]  Secret now kept to the TLS mechanisms.
 */
static void wp11_Slot_EndNonTlsOps(WP11_Slot* slot, WP11_Object* object)
{
    WP11_Session* sess;
#ifdef WP11_STORE_BATCH
    WP11_Object* old;
#endif

    WP11_Lock_LockRW(&slot->lock);
    for (sess = slot->session; sess != NULL; sess = sess->next) {
        if (sess->curr == object && sess->mechanism != CKM_TLS_MAC)
            sess->curr = NULL;
    }
#ifdef WP11_STORE_BATCH
    /* Copies a reload replaced are tied too. */
    WP11_Lock_LockRW(&slot->token.lock);
    for (old = slot->discarded; old != NULL; old = old->next) {
        if (!old->replaced || old->handle != object->handle)
            continue;
        old->tlsKeyMat.tlsOnly = 1;
        for (sess = slot->session; sess != NULL; sess = sess->next) {
            if (sess->curr == old && sess->mechanism != CKM_TLS_MAC)
                sess->curr = NULL;
        }
    }
    WP11_Lock_UnlockRW(&slot->token.lock);
#endif
    WP11_Lock_UnlockRW(&slot->lock);
}

/**
 * Keep a secret to the TLS mechanisms: the base of CKM_TLS12_KEY_AND_MAC_DERIVE
 * and the key of CKM_TLS_MAC. HMAC or HKDF with it would compute its key block
 * with the HMAC key the TLS PRF uses, and copying or concatenating it would
 * make an equal secret that is not kept to them.
 *
 * @param  object  [in]  Master secret object.
 */
void WP11_Object_SetTls12Only(WP11_Object* object)
{
    if (object->lock != NULL)
        WP11_Lock_LockRW(object->lock);
    object->tlsKeyMat.tlsOnly = 1;
    if (object->lock != NULL)
        WP11_Lock_UnlockRW(object->lock);
}

/**
 * Check whether a secret is kept to the TLS mechanisms.
 *
 * @param  object  [in]  Object object.
 * @return  1 when the secret is kept to the TLS mechanisms.
 *          0 otherwise.
 */
int WP11_Object_IsTls12Only(WP11_Object* object)
{
    int tlsOnly;

    if (object->lock != NULL)
        WP11_Lock_LockRO(object->lock);
    tlsOnly = object->tlsKeyMat.tlsOnly;
    if (object->lock != NULL)
        WP11_Lock_UnlockRO(object->lock);

    return tlsOnly;
}

/**
 * Start a TLS 1.2 key and MAC derive from a master secret, before the PRF runs.
 * The key block is the same byte stream whatever sizes are asked for, so other
 * sizes would return, as IVs, bytes another derive made into keys. The secret
 * is tied to the PRF hash and sizes of its first derive and kept to the TLS
 * mechanisms, which ends the operations other than CKM_TLS_MAC already using
 * it.
 *
 * The sizes are dropped again when every derive that used them failed before
 * returning keys or IVs, and kept once one did. Keeping to the TLS mechanisms
 * stays. Neither is stored with token objects. End each started derive with
 * WP11_Object_EndTls12KeyMat().
 *
 * @param  object   [in]  Master secret object.
 * @param  prf      [in]  PRF hash mechanism.
 * @param  macBits  [in]  MAC secret size in bits.
 * @param  keyBits  [in]  Cipher key size in bits.
 * @param  ivBits   [in]  IV size in bits.
 * @return  BAD_FUNC_ARG when the PRF hash is not supported.
 *          BAD_STATE_E when the secret is tied to another PRF hash or other
 *          sizes.
 *          0 on success.
 */
int WP11_Object_StartTls12KeyMat(WP11_Object* object, CK_MECHANISM_TYPE prf,
                                 CK_ULONG macBits, CK_ULONG keyBits,
                                 CK_ULONG ivBits)
{
    WP11_Tls12KeyMat* tie = &object->tlsKeyMat;
    enum wc_MACAlgorithm mac = MechToMac(prf);
    int newlyTied = 0;
    int ret = 0;

    if (mac == no_mac)
        return BAD_FUNC_ARG;

    if (object->lock != NULL)
        WP11_Lock_LockRW(object->lock);
    /* A reload replaced the object: the tie belongs on the current one. */
    if (object->unlinked)
        ret = WP11_OBJECT_ALREADY_REMOVED;
    if (ret == 0 && !tie->sized) {
        tie->prf = (int)mac;
        tie->macBits = macBits;
        tie->keyBits = keyBits;
        tie->ivBits = ivBits;
        tie->sized = 1;
    }
    else if (ret == 0 && (tie->prf != (int)mac || tie->macBits != macBits ||
             tie->keyBits != keyBits || tie->ivBits != ivBits)) {
        ret = BAD_STATE_E;
    }
    if (ret == 0) {
        newlyTied = !tie->tlsOnly;
        tie->tlsOnly = 1;
        tie->running++;
    }
    if (object->lock != NULL)
        WP11_Lock_UnlockRW(object->lock);

    /* The object lock is released first: the slot lock is taken before it. */
    if (newlyTied)
        wp11_Slot_EndNonTlsOps(object->slot, object);

    return ret;
}

/**
 * End a TLS 1.2 key and MAC derive started with WP11_Object_StartTls12KeyMat().
 *
 * @param  object  [in]  Master secret object.
 * @param  used    [in]  Keys or IVs were returned, even briefly.
 */
void WP11_Object_EndTls12KeyMat(WP11_Object* object, int used)
{
    WP11_Tls12KeyMat* tie = &object->tlsKeyMat;

    if (object->lock != NULL)
        WP11_Lock_LockRW(object->lock);
    tie->running--;
    if (used)
        tie->used = 1;
    if (tie->running == 0 && !tie->used)
        tie->sized = 0;
    if (object->lock != NULL)
        WP11_Lock_UnlockRW(object->lock);
}

#ifdef WOLFPKCS11_NSS
int WP11_Nss_Tls12_Master_Key_Derive(CK_BYTE_PTR pSessionHash,
                                     CK_ULONG ulSessionHashLen,
                                     CK_MECHANISM_TYPE mech, const char* label,
                                     CK_ULONG ulLabelLen, byte* enc,
                                     CK_ULONG encLen, WP11_Object* key)
{
    int ret = 0;
    enum wc_MACAlgorithm macType;

    macType = MechToMac(mech);

    if (macType == no_mac) {
        return CKR_MECHANISM_PARAM_INVALID;
    }
    if (ulLabelLen > (CK_ULONG)MAX_PRF_LABSEED) {
        return BAD_FUNC_ARG;
    }
    /* The session hash is the PRF seed: wc_PRF_TLS takes at most
     * MAX_PRF_LABSEED bytes of label and seed, and before wolfSSL 5.9.4 it
     * checks their sum in word32. */
    if (ulSessionHashLen > (CK_ULONG)MAX_PRF_LABSEED - ulLabelLen) {
        return CKR_MECHANISM_PARAM_INVALID;
    }

    if (key->lock != NULL)
        WP11_Lock_LockRO(key->lock);
    ret = wp11_Object_KeyStateLocked(key);
    if (ret == 0) {
        PRIVATE_KEY_UNLOCK();
        ret = wc_PRF_TLS(enc, (word32)encLen, key->data.symmKey->data,
                         key->data.symmKey->len, (const byte*)label,
                         (word32)ulLabelLen, pSessionHash,
                         (word32)ulSessionHashLen, 1, macType, NULL,
                         key->devId);
        PRIVATE_KEY_LOCK();
    }
    if (key->lock != NULL)
        WP11_Lock_UnlockRO(key->lock);

    return ret;
}
#endif
#endif /* WOLFSSL_HAVE_PRF */

#ifndef NO_AES

#ifdef HAVE_AES_CBC
/**
 * Return the amount of data not yet processed.
 *
 * @param  session  [in]  Session object.
 * @return  Unprocessed amount in bytes.
 */
int WP11_AesCbc_PartLen(WP11_Session* session)
{
    WP11_CbcParams* cbc = &session->params.cbc;

    return cbc->partialSz;
}


int WP11_AesCbc_DeriveKey(unsigned char* plain, word32 plainSz,
                        unsigned char* enc, byte* iv,
                        WP11_Object* key)
{
    Aes aes;
    int ret = 0;

    if (key->type != CKK_AES && key->type != CKK_GENERIC_SECRET)
        return BAD_FUNC_ARG;

    XMEMSET(&aes, 0, sizeof(aes));
    ret = wc_AesInit(&aes, NULL, key->devId);
    if (ret == 0) {
        if (key->lock != NULL)
            WP11_Lock_LockRO(key->lock);
        ret = wp11_Object_KeyStateLocked(key);
        if (ret == 0) {
            ret = wc_AesSetKey(&aes, key->data.symmKey->data,
                               key->data.symmKey->len, iv, AES_ENCRYPTION);
        }
        if (key->lock != NULL)
            WP11_Lock_UnlockRO(key->lock);
    }
    if (ret == 0)
        ret = wc_AesCbcEncrypt(&aes, enc, plain, plainSz);
    wp11_AesFree(&aes);

    return ret;
}

/**
 * Encrypt plain text with AES-CBC.
 * Output buffer must be large enough to hold all data.
 * No padding performed - plain text must be a multiple of the block size.
 *
 * @param  plain    [in]      Plain text.
 * @param  plainSz  [in]      Length of plain text in bytes.
 * @param  enc      [in]      Buffer to hold encrypted data.
 * @param  encSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of encrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesCbc_Encrypt(unsigned char* plain, word32 plainSz,
                        unsigned char* enc, word32* encSz,
                        WP11_Session* session)
{
    int ret = 0;
    WP11_CbcParams* cbc = &session->params.cbc;

    ret = wc_AesCbcEncrypt(&cbc->aes, enc, plain, plainSz);
    if (ret == 0)
        *encSz = plainSz;

    wp11_AesFree(&cbc->aes);
    session->init = 0;

    return ret;
}

/**
 * Encrypt more plain text with AES-CBC.
 * Data not filling a block is cached.
 *
 * @param  plain    [in]      Plain text.
 * @param  plainSz  [in]      Length of plain text in bytes.
 * @param  enc      [in]      Buffer to hold encrypted data.
 * @param  encSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of encrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesCbc_EncryptUpdate(unsigned char* plain, word32 plainSz,
                              unsigned char* enc, word32* encSz,
                              WP11_Session* session)
{
    int ret = 0;
    WP11_CbcParams* cbc = &session->params.cbc;
    unsigned char* in = plain;
    word32 sz = 0;
    word32 outSz = 0;
    word32 tailSz;
    unsigned char* bulk;
    unsigned char block[AES_BLOCK_SIZE];
    unsigned char tail[AES_BLOCK_SIZE];

    /* Serialize the read-modify-write of cbc->partial/partialSz. Without this
     * two threads sharing one session handle can both read partialSz, both
     * copy into cbc->partial and both add, driving partialSz past
     * AES_BLOCK_SIZE so the next call computes a negative sz and overflows the
     * 16-byte partial buffer (F-5764). No caller holds slot->lock here. */
    WP11_Lock_LockRW(&session->slot->lock);

    if (cbc->partialSz > 0) {
        sz = AES_BLOCK_SIZE - cbc->partialSz;
        if (sz > plainSz)
            sz = plainSz;
        XMEMCPY(cbc->partial + cbc->partialSz, plain, sz);
        cbc->partialSz += sz;
        plain += sz;
        plainSz -= sz;
        if (cbc->partialSz == AES_BLOCK_SIZE) {
            ret = wc_AesCbcEncrypt(&cbc->aes, block, cbc->partial,
                                                                AES_BLOCK_SIZE);
            outSz += AES_BLOCK_SIZE;
            cbc->partialSz = 0;
            XMEMSET(cbc->partial, 0, AES_BLOCK_SIZE);
        }
    }
    sz = plainSz & ~(word32)(AES_BLOCK_SIZE - 1);
    tailSz = plainSz - sz;
    XMEMCPY(tail, plain + sz, tailSz);
    if (ret == 0 && sz > 0) {
        bulk = plain;
        if (outSz > 0 && enc == in) {
            XMEMMOVE(enc + outSz, plain, sz);
            bulk = enc + outSz;
        }
        ret = wc_AesCbcEncrypt(&cbc->aes, enc + outSz, bulk, sz);
        if (ret != 0 && bulk != plain)
            wc_ForceZero(enc + outSz, sz);
    }
    if (ret == 0 && outSz > 0)
        XMEMCPY(enc, block, AES_BLOCK_SIZE);
    if (ret == 0 && tailSz > 0) {
        XMEMCPY(cbc->partial, tail, tailSz);
        cbc->partialSz = (byte)tailSz;
    }
    if (ret == 0)
        *encSz = outSz + sz;

    WP11_Lock_UnlockRW(&session->slot->lock);
    wc_ForceZero(tail, sizeof(tail));
    return ret;
}

/**
 * Finalize encryption with AES-CBC.
 * No encrypted data to be returned as no padding is performed.
 *
 * @param  session  [in]      Session object holding Aes object.
 * @return  0 on success.
 */
int WP11_AesCbc_EncryptFinal(WP11_Session* session)
{
    int ret = 0;
    WP11_CbcParams* cbc = &session->params.cbc;

    wp11_AesFree(&cbc->aes);
    wc_ForceZero(cbc->partial, sizeof(cbc->partial));
    cbc->partialSz = 0;
    session->init = 0;

    return ret;
}

/**
 * Decrypt data with AES-CBC.
 * Output buffer must be large enough to hold all data.
 * No check for padding is performed.
 *
 * @param  enc      [in]      Encrypted data.
 * @param  encSz    [in]      Length of encrypted data in bytes.
 * @param  dec      [in]      Buffer to hold decrypted data.
 * @param  decSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of decrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesCbc_Decrypt(unsigned char* enc, word32 encSz, unsigned char* dec,
                        word32* decSz, WP11_Session* session)
{
    int ret = 0;
    WP11_CbcParams* cbc = &session->params.cbc;

    ret = wc_AesCbcDecrypt(&cbc->aes, dec, enc, encSz);
    if (ret == 0)
        *decSz = encSz;

    wp11_AesFree(&cbc->aes);
    session->init = 0;

    return ret;
}

/**
 * Decrypt more data with AES-CBC.
 * No check for padding is performed.
 *
 * @param  enc      [in]      Encrypted data.
 * @param  encSz    [in]      Length of encrypted data in bytes.
 * @param  dec      [in]      Buffer to hold decrypted data.
 * @param  decSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of decrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesCbc_DecryptUpdate(unsigned char* enc, word32 encSz,
                              unsigned char* dec, word32* decSz,
                              WP11_Session* session)
{
    int ret = 0;
    WP11_CbcParams* cbc = &session->params.cbc;
    unsigned char* in = enc;
    word32 sz = 0;
    word32 outSz = 0;
    word32 tailSz;
    unsigned char* bulk;
    unsigned char block[AES_BLOCK_SIZE];
    unsigned char tail[AES_BLOCK_SIZE];

    /* Serialize the partial-block read-modify-write against a concurrent
     * update on the same session (F-5764); see WP11_AesCbc_EncryptUpdate. */
    WP11_Lock_LockRW(&session->slot->lock);

    if (cbc->partialSz > 0) {
        sz = AES_BLOCK_SIZE - cbc->partialSz;
        if (sz > encSz)
            sz = encSz;
        XMEMCPY(cbc->partial + cbc->partialSz, enc, sz);
        cbc->partialSz += sz;
        enc += sz;
        encSz -= sz;
        if (cbc->partialSz == AES_BLOCK_SIZE) {
            ret = wc_AesCbcDecrypt(&cbc->aes, block, cbc->partial,
                                                                AES_BLOCK_SIZE);
            outSz += AES_BLOCK_SIZE;
            cbc->partialSz = 0;
        }
    }
    sz = encSz & ~(word32)(AES_BLOCK_SIZE - 1);
    tailSz = encSz - sz;
    XMEMCPY(tail, enc + sz, tailSz);
    if (ret == 0 && sz > 0) {
        bulk = enc;
        if (outSz > 0 && dec == in) {
            XMEMMOVE(dec + outSz, enc, sz);
            bulk = dec + outSz;
        }
        ret = wc_AesCbcDecrypt(&cbc->aes, dec + outSz, bulk, sz);
    }
    if (ret == 0 && outSz > 0)
        XMEMCPY(dec, block, AES_BLOCK_SIZE);
    if (ret == 0 && tailSz > 0) {
        XMEMCPY(cbc->partial, tail, tailSz);
        cbc->partialSz = (byte)tailSz;
    }
    if (ret == 0)
        *decSz = outSz + sz;

    WP11_Lock_UnlockRW(&session->slot->lock);
    wc_ForceZero(block, sizeof(block));
    return ret;
}

/**
 * Finalize decryption with AES-CBC.
 * No decrypted data is returned as no check for padding is performed.
 *
 * @param  session  [in]      Session object holding Aes object.
 * @return  0 on success.
 */
int WP11_AesCbc_DecryptFinal(WP11_Session* session)
{
    int ret = 0;
    WP11_CbcParams* cbc = &session->params.cbc;

    wp11_AesFree(&cbc->aes);
    wc_ForceZero(cbc->partial, sizeof(cbc->partial));
    cbc->partialSz = 0;
    session->init = 0;

    return ret;
}

/**
 * Encrypt plain text with AES-CBC and PKCS#5/7 padding.
 * Output buffer must be large enough to hold all data and padding.
 *
 * @param  plain    [in]      Plain text.
 * @param  plainSz  [in]      Length of plain text in bytes.
 * @param  enc      [in]      Buffer to hold encrypted data.
 * @param  encSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of encrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesCbcPad_Encrypt(unsigned char* plain, word32 plainSz,
                          unsigned char* enc, word32* encSz,
                          WP11_Session* session)
{
    int ret;
    word32 sz = *encSz;
    word32 finalSz;

    ret = WP11_AesCbcPad_EncryptUpdate(plain, plainSz, enc, &sz, session);
    if (ret == 0) {
        finalSz = *encSz - sz;
        ret = WP11_AesCbcPad_EncryptFinal(enc + sz, &finalSz, session);
        if (ret == 0) {
            *encSz = sz + finalSz;
        }
    }

    return ret;
}

/**
 * Encrypt more plain text with AES-CBC.
 * Data not filling a block is cached.
 *
 * @param  plain    [in]      Plain text.
 * @param  plainSz  [in]      Length of plain text in bytes.
 * @param  enc      [in]      Buffer to hold encrypted data.
 * @param  encSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of encrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesCbcPad_EncryptUpdate(unsigned char* plain, word32 plainSz,
                                unsigned char* enc, word32* encSz,
                                WP11_Session* session)
{
    return WP11_AesCbc_EncryptUpdate(plain, plainSz, enc, encSz, session);
}

/**
 * Finalize encryption with AES-CBC and PKCS#5/7 padding.
 * A block of encrypted data is returned due to padding.
 *
 * @param  enc      [in]      Buffer to hold encrypted data.
 * @param  encSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of encrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  0 on success.
 */
int WP11_AesCbcPad_EncryptFinal(unsigned char* enc, word32* encSz,
                                WP11_Session* session)
{
    int ret = 0;
    WP11_CbcParams* cbc = &session->params.cbc;
    int padCnt = AES_BLOCK_SIZE - cbc->partialSz;
    int i;

    for (i = 0; i < AES_BLOCK_SIZE; i++) {
        byte mask = 0 - (i >= AES_BLOCK_SIZE - padCnt);
        cbc->partial[i] &= ~mask;
        cbc->partial[i] |= padCnt & mask;
    }
    ret = wc_AesCbcEncrypt(&cbc->aes, enc, cbc->partial, AES_BLOCK_SIZE);
    if (ret == 0)
        *encSz = AES_BLOCK_SIZE;

    wp11_AesFree(&cbc->aes);
    wc_ForceZero(cbc->partial, sizeof(cbc->partial));
    cbc->partialSz = 0;
    session->init = 0;

    return ret;
}

/**
 * Check the PKCS#7 padding of a decrypted final block in constant time.
 *
 * @param  block  [in]  Decrypted final block.
 * @return  Non-zero when the padding is invalid.
 *          0 when the padding is valid.
 */
static byte wp11_AesCbcPad_Bad(const unsigned char* block)
{
    int i;
    byte padCnt = block[AES_BLOCK_SIZE - 1];
    byte padBad;

    padBad = (byte)(0 - (padCnt == 0));
    padBad |= (byte)(0 - (padCnt > AES_BLOCK_SIZE));
    for (i = 0; i < AES_BLOCK_SIZE; i++) {
        /* inPad is 0xFF when i is in the padding region, 0x00 otherwise */
        byte inPad = (byte)(0 -
            ((unsigned)(AES_BLOCK_SIZE - 1 - i) < (unsigned)padCnt));
        padBad |= inPad & (block[i] ^ padCnt);
    }

    return padBad;
}

/**
 * Get the plaintext length of a one-shot AES-CBC decryption with PKCS#5/7
 * padding without changing the operation's state.
 *
 * @param  enc      [in]   Encrypted data, a multiple of the block size.
 * @param  encSz    [in]   Length of encrypted data in bytes.
 * @param  decSz    [out]  Length of the plaintext in bytes.
 * @param  session  [in]   Session object holding Aes object.
 * @return  BAD_PADDING_E when the padding is invalid.
 *          -ve on decryption failure.
 *          0 on success.
 */
static int wp11_AesCbcPad_DecryptLen(unsigned char* enc, word32 encSz,
                                     word32* decSz, WP11_Session* session)
{
    int ret;
    int ivRet;
    WP11_CbcParams* cbc = &session->params.cbc;
    unsigned char* prev = cbc->iv;
    unsigned char block[AES_BLOCK_SIZE];

    if (encSz > AES_BLOCK_SIZE)
        prev = enc + encSz - 2 * AES_BLOCK_SIZE;

    WP11_Lock_LockRW(&session->slot->lock);
    ret = wc_AesSetIV(&cbc->aes, prev);
    if (ret == 0) {
        ret = wc_AesCbcDecrypt(&cbc->aes, block, enc + encSz - AES_BLOCK_SIZE,
                               AES_BLOCK_SIZE);
    }
    ivRet = wc_AesSetIV(&cbc->aes, cbc->iv);
    WP11_Lock_UnlockRW(&session->slot->lock);
    if (ret == 0)
        ret = ivRet;
    if (ret == 0 && wp11_AesCbcPad_Bad(block))
        ret = BAD_PADDING_E;
    if (ret == 0)
        *decSz = encSz - block[AES_BLOCK_SIZE - 1];

    wc_ForceZero(block, sizeof(block));
    return ret;
}

/**
 * Decrypt data with AES-CBC that has PKCS#5/7 padding.
 * Padding is removed.
 *
 * @param  enc      [in]      Encrypted data, a multiple of the block size.
 * @param  encSz    [in]      Length of encrypted data in bytes.
 * @param  dec      [in]      Buffer to hold decrypted data.
 * @param  decSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of decrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  BUFFER_E when the buffer is too small, with *decSz set to the
 *          plaintext length and the operation unchanged.
 *          -ve on decryption failure.
 *          0 on success.
 */
int WP11_AesCbcPad_Decrypt(unsigned char* enc, word32 encSz, unsigned char* dec,
                           word32* decSz, WP11_Session* session)
{
    int ret = 0;
    word32 sz = *decSz;
    word32 finalSz = 0;
    word32 need = 0;

    if (encSz == 0 || (encSz % AES_BLOCK_SIZE) != 0)
        return BAD_FUNC_ARG;

    if (*decSz < encSz - 1) {
        ret = wp11_AesCbcPad_DecryptLen(enc, encSz, &need, session);
        if (ret == 0 && need > *decSz) {
            *decSz = need;
            ret = BUFFER_E;
        }
    }
    if (ret == 0)
        ret = WP11_AesCbcPad_DecryptUpdate(enc, encSz, dec, &sz, session);
    if (ret == 0) {
        finalSz = *decSz - sz;
        ret = WP11_AesCbcPad_DecryptFinal(dec + sz, &finalSz, session);
    }
    if (ret == 0)
        *decSz = sz + finalSz;

    return ret;
}

/**
 * Decrypt more data with AES-CBC. Keep data for padding.
 * Data not filling a block or last block is cached.
 *
 * @param  enc      [in]      Encrypted data.
 * @param  encSz    [in]      Length of encrypted data in bytes.
 * @param  dec      [in]      Buffer to hold decrypted data.
 * @param  decSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of decrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesCbcPad_DecryptUpdate(unsigned char* enc, word32 encSz,
                                 unsigned char* dec, word32* decSz,
                                 WP11_Session* session)
{
    int ret = 0;
    WP11_CbcParams* cbc = &session->params.cbc;
    unsigned char* in = enc;
    word32 take = 0;
    word32 rest;
    word32 need;
    int complete;
    word32 sz = 0;
    word32 outSz = 0;
    word32 tailSz;
    unsigned char* bulk;
    unsigned char block[AES_BLOCK_SIZE];
    unsigned char tail[AES_BLOCK_SIZE];

    /* Serialize the partial-block read-modify-write against a concurrent
     * update on the same session (F-5764); see WP11_AesCbc_EncryptUpdate. */
    WP11_Lock_LockRW(&session->slot->lock);

    if (cbc->partialSz > 0) {
        take = AES_BLOCK_SIZE - cbc->partialSz;
        if (take > encSz)
            take = encSz;
    }
    rest = encSz - take;
    complete = cbc->partialSz > 0 &&
               cbc->partialSz + take == AES_BLOCK_SIZE && rest > 0;
    if (rest > AES_BLOCK_SIZE) {
        sz = rest - (rest & (AES_BLOCK_SIZE - 1));
        if (sz == rest)
            sz -= AES_BLOCK_SIZE;
    }
    /* Check the output size before changing any state, so a retry works. */
    need = (complete ? AES_BLOCK_SIZE : 0) + sz;
    if (need > *decSz) {
        *decSz = need;
        WP11_Lock_UnlockRW(&session->slot->lock);
        return BUFFER_E;
    }

    XMEMCPY(cbc->partial + cbc->partialSz, enc, take);
    cbc->partialSz += (byte)take;
    enc += take;
    if (complete) {
        ret = wc_AesCbcDecrypt(&cbc->aes, block, cbc->partial,
                                                                AES_BLOCK_SIZE);
        outSz = AES_BLOCK_SIZE;
        cbc->partialSz = 0;
    }
    tailSz = rest - sz;
    XMEMCPY(tail, enc + sz, tailSz);
    if (ret == 0 && sz > 0) {
        bulk = enc;
        if (outSz > 0 && dec == in) {
            XMEMMOVE(dec + outSz, enc, sz);
            bulk = dec + outSz;
        }
        ret = wc_AesCbcDecrypt(&cbc->aes, dec + outSz, bulk, sz);
    }
    if (ret == 0 && outSz > 0)
        XMEMCPY(dec, block, AES_BLOCK_SIZE);
    if (ret == 0 && tailSz > 0) {
        XMEMCPY(cbc->partial, tail, tailSz);
        cbc->partialSz = (byte)tailSz;
    }
    if (ret == 0)
        *decSz = outSz + sz;

    WP11_Lock_UnlockRW(&session->slot->lock);
    wc_ForceZero(block, sizeof(block));
    return ret;
}

/**
 * Finalize decryption with AES-CBC and remove PKCS#5/7 padding.
 * Decrypted data without padding is returned.
 *
 * @param  dec      [in]      Buffer to hold decrypted data.
 * @param  decSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of decrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  0 on success.
 */
int WP11_AesCbcPad_DecryptFinal(unsigned char* dec, word32* decSz,
                                WP11_Session* session)
{
    int ret = 0;
    WP11_CbcParams* cbc = &session->params.cbc;
    int i;
    byte padCnt;
    byte outSz;
    unsigned char tmp[AES_BLOCK_SIZE];
    unsigned char* p = dec;
    size_t mask;

    if (!cbc->finalReady) {
        ret = wc_AesCbcDecrypt(&cbc->aes, cbc->final, cbc->partial,
                               cbc->partialSz);
    }
    if (ret == 0 && !cbc->finalReady) {
        if (wp11_AesCbcPad_Bad(cbc->final)) {
            ret = BAD_PADDING_E;
        }
        else {
            cbc->finalReady = 1;
        }
    }
    if (ret == 0) {
        padCnt = cbc->final[AES_BLOCK_SIZE-1];
        outSz = AES_BLOCK_SIZE - (padCnt & (0 - (padCnt <= AES_BLOCK_SIZE)));
        /* Refuse to overflow caller's buffer. Output size is 0..15 bytes;
         * caller passes the remaining capacity in *decSz. On a too-small
         * buffer report the required size and leave the operation active, per
         * the PKCS#11 CKR_BUFFER_TOO_SMALL contract; the AES context is
         * released when the operation is reinitialised or the session closes.
         * A caller that first queried the output size never reaches this. */
        if ((word32)outSz > *decSz) {
            *decSz = outSz;
            return BUFFER_E;
        }
        for (i = 0; i < AES_BLOCK_SIZE; i++) {
            mask = (size_t)0 - (i != outSz);
            p = (unsigned char*)((size_t)p & mask);
            p = (unsigned char*)((size_t)p | ((size_t)tmp & (~mask)));
            *p = cbc->final[i];
            p++;
        }
        *decSz = outSz;
    }

    wp11_AesFree(&cbc->aes);
    wc_ForceZero(cbc->partial, sizeof(cbc->partial));
    wc_ForceZero(cbc->final, sizeof(cbc->final));
    cbc->partialSz = 0;
    cbc->finalReady = 0;
    session->init = 0;

    return ret;
}
#endif /* HAVE_AES_CBC */

#ifdef HAVE_AESCTR
/* Add to the least-significant counterBits bits of a big-endian counter. */
static int wp11_AesCtr_Add(unsigned char* counter, byte counterBits,
                           word32 add)
{
    int first = AES_BLOCK_SIZE - (counterBits + 7) / 8;
    int i;
    word32 carry = add;
    byte mask = (counterBits & 7) == 0 ? 0xff :
                (byte)((1U << (counterBits & 7)) - 1U);

    for (i = AES_BLOCK_SIZE - 1; i >= first; i--) {
        word32 value = counter[i];
        word32 sum;

        if (i == first)
            value &= mask;
        sum = value + (carry & 0xff);
        carry = (carry >> 8) + (sum >> 8);
        if (i == first) {
            counter[i] = (counter[i] & (byte)~mask) | (byte)(sum & mask);
            if (sum > mask)
                carry = 1;
        }
        else {
            counter[i] = (byte)sum;
        }
    }

    return carry != 0;
}

/* Check that all counters needed for an update are still in range. */
static int wp11_AesCtr_Check(WP11_CtrParams* ctr, word32 inSz,
                             word32* newBlocks)
{
    unsigned char counter[AES_BLOCK_SIZE];
    word32 available = ctr->offset == 0 ? 0 : AES_BLOCK_SIZE - ctr->offset;
    word32 remaining = inSz > available ? inSz - available : 0;

    *newBlocks = remaining / AES_BLOCK_SIZE;
    if ((remaining & (AES_BLOCK_SIZE - 1)) != 0)
        (*newBlocks)++;
    if (*newBlocks == 0)
        return 0;
    if (ctr->exhausted)
        return WP11_CTR_OVERFLOW_E;

    XMEMCPY(counter, ctr->counter, sizeof(counter));
    if (wp11_AesCtr_Add(counter, ctr->counterBits, *newBlocks - 1))
        return WP11_CTR_OVERFLOW_E;

    return 0;
}

/**
 * Encrypt or decrypt data with AES-CTR.
 * Output buffer must be large enough to hold all data.
 *
 * @param  in     [in]      Input data (plain text for encryption, encrypted
 *                          text for decryption).
 * @param  inSz   [in]      Length of input data in bytes.
 * @param  out    [out]     Buffer to hold output data (encrypted or decrypted).
 * @param  outSz  [in,out]  On in, length of buffer in bytes. On out, length of
 *                          output data in bytes.
 * @param  session[in]      Session object holding CTR parameters.
 * @return  -ve on encryption/decryption failure.
 *          0 on success.
 */
int WP11_AesCtr_Do(unsigned char* in, word32 inSz, unsigned char* out,
        word32* outSz, WP11_Session* session)
{
    int ret = 0;
    WP11_CtrParams* ctr = &session->params.ctr;

    ret = WP11_AesCtr_Update(in, inSz, out, outSz, session);

    wp11_AesFree(&ctr->aes);
    session->init = 0;
    return ret;
}

/**
 * Encrypt or decrypt more data with AES-CTR.
 *
 * @param  in     [in]      Input data (plain text for encryption, encrypted
 *                          text for decryption).
 * @param  inSz   [in]      Length of input data in bytes.
 * @param  out    [out]     Buffer to hold output data (encrypted or decrypted).
 * @param  outSz  [in,out]  On in, length of buffer in bytes. On out, length of
 *                          output data in bytes.
 * @param  session[in]      Session object holding CTR parameters.
 * @return  BUFFER_E when out buffer is too small.
 *          0 on success.
 */
int WP11_AesCtr_Update(unsigned char* in, word32 inSz, unsigned char* out,
        word32* outSz, WP11_Session* session)
{
    int ret = 0;
    WP11_CtrParams* ctr = &session->params.ctr;
    word32 newBlocks;

    if (*outSz < inSz)
        return BUFFER_E;
    ret = wp11_AesCtr_Check(ctr, inSz, &newBlocks);
    if (ret == 0)
        ret = wc_AesCtrEncrypt(&ctr->aes, out, in, inSz);
    if (ret == 0) {
        if (wp11_AesCtr_Add(ctr->counter, ctr->counterBits, newBlocks))
            ctr->exhausted = 1;
        ctr->offset = (byte)((ctr->offset + inSz) & (AES_BLOCK_SIZE - 1));
        *outSz = inSz;
    }

    return ret;
}

/**
 * Finalize encryption or decryption with AES-CTR.
 *
 * @param  session[in]      Session object holding CTR parameters.
 * @return  0 on success.
 */
int WP11_AesCtr_Final(WP11_Session* session)
{
    WP11_CtrParams* ctr = &session->params.ctr;

    wc_AesFree(&ctr->aes);
    /* Older wolfSSL versions do not zeroize the key schedule in wc_AesFree. */
    wc_ForceZero(ctr, sizeof(*ctr));
    session->init = 0;

    return 0;
}
#endif /* HAVE_AESCTR */

#ifdef HAVE_AESGCM
/**
 * Return the tag bits of the GCM parameters.
 *
 * @param  session  [in]  Session object.
 * @return  GCM tag bits.
 */
int WP11_AesGcm_GetTagBits(WP11_Session* session)
{
    WP11_GcmParams* gcm = &session->params.gcm;

    return gcm->tagBits;
}

/**
 * Return the number of encrypted data bytes to decrypt from GCM parameters.
 *
 * @param  session  [in]  Session object.
 * @return  Encrypted data bytes length.
 */
int WP11_AesGcm_EncDataLen(WP11_Session* session)
{
    WP11_GcmParams* gcm = &session->params.gcm;

    return gcm->encSz;
}

/**
 * Encrypt plain text with AES-GCM placing authentication tag on end.
 * Output buffer must be large enough to hold all data.
 *
 * @param  plain    [in]      Plain text.
 * @param  plainSz  [in]      Length of plain text in bytes.
 * @param  enc      [in]      Buffer to hold encrypted data.
 * @param  encSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of encrypted data including
 *                            authentication tag in bytes.
 * @param  secret   [in]      Secret key object.
 * @param  session  [in]      Session object holding GCM parameters.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesGcm_Encrypt(unsigned char* plain, word32 plainSz,
                        unsigned char* enc, word32* encSz, WP11_Object* secret,
                        WP11_Session* session)
{
    int ret;
    Aes aes;
    WP11_Data* key;
    WP11_GcmParams* gcm = &session->params.gcm;
    word32 authTagSz = gcm->tagBits / 8;
    unsigned char* authTag = enc + plainSz;

    ret = wc_AesInit(&aes, NULL, secret->devId);
    if (ret == 0) {
        if (secret->lock != NULL)
            WP11_Lock_LockRO(secret->lock);
        key = secret->data.symmKey;
        ret = wp11_Object_KeyStateLocked(secret);
        if (ret == 0)
            ret = wc_AesGcmSetKey(&aes, key->data, key->len);
        if (secret->lock != NULL)
            WP11_Lock_UnlockRO(secret->lock);

        if (ret == 0)
            ret = wc_AesGcmEncrypt(&aes, enc, plain, plainSz, gcm->iv,
                                        gcm->ivSz, authTag, authTagSz, gcm->aad,
                                        gcm->aadSz);
        if (ret == 0)
            *encSz = plainSz + authTagSz;

        if (gcm->aad != NULL) {
            XFREE(gcm->aad, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            gcm->aad = NULL;
        }

        wp11_AesFree(&aes);
    }

    return ret;
}

/**
 * Encrypt plain text with AES-GCM.
 * Does not output authentication tag.
 *
 * @param  plain    [in]      Plain text.
 * @param  plainSz  [in]      Length of plain text in bytes.
 * @param  enc      [in]      Buffer to hold encrypted data.
 * @param  encSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of encrypted data in bytes.
 * @param  secret   [in]      Secret key object.
 * @param  session  [in]      Session object holding GCM parameters.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
/**
 * Append data to the GCM accumulation buffer (gcm->enc). Used to buffer
 * plaintext for multi-part encrypt and ciphertext for multi-part decrypt.
 *
 * @param  gcm     [in]  GCM parameters holding the buffer.
 * @param  data    [in]  Data to append.
 * @param  dataSz  [in]  Length of data in bytes.
 * @return  MEMORY_E on allocation failure.
 *          0 on success.
 */
#ifndef WOLFSSL_AESGCM_STREAM
static int wp11_AesGcm_BufferAppend(WP11_GcmParams* gcm, unsigned char* data,
                                    word32 dataSz)
{
    unsigned char* newBuf;

    /* The cached length is an int; never let it grow past INT_MAX. */
    if (dataSz > (word32)(INT_MAX - gcm->encSz))
        return BAD_FUNC_ARG;

    /* Not XREALLOC: the old plaintext copy must be wiped before release. */
    newBuf = (unsigned char*)XMALLOC(gcm->encSz + dataSz, NULL,
                                     DYNAMIC_TYPE_TMP_BUFFER);
    if (newBuf == NULL)
        return MEMORY_E;
    if (gcm->enc != NULL) {
        XMEMCPY(newBuf, gcm->enc, gcm->encSz);
        wc_ForceZero(gcm->enc, (size_t)gcm->encSz);
        XFREE(gcm->enc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    gcm->enc = newBuf;
    XMEMCPY(gcm->enc + gcm->encSz, data, dataSz);
    gcm->encSz += dataSz;

    return 0;
}
#endif /* !WOLFSSL_AESGCM_STREAM */

int WP11_AesGcm_EncryptUpdate(unsigned char* plain, word32 plainSz,
                              unsigned char* enc, word32* encSz,
                              WP11_Object* secret, WP11_Session* session)
{
    WP11_GcmParams* gcm = &session->params.gcm;
#ifdef WOLFSSL_AESGCM_STREAM
    int ret;
    WP11_Data* key;

    /* Stream the segment with wolfCrypt's GCM streaming API so the whole
     * message need not be buffered. Each update emits its own ciphertext; the
     * tag is produced at C_EncryptFinal. */
    if (!gcm->streamInit) {
        ret = wc_AesInit(&gcm->aes, NULL, secret->devId);
        if (ret == 0) {
            if (secret->lock != NULL)
                WP11_Lock_LockRO(secret->lock);
            key = secret->data.symmKey;
            ret = wp11_Object_KeyStateLocked(secret);
            if (ret == 0) {
                ret = wc_AesGcmInit(&gcm->aes, key->data, key->len,
                                    gcm->iv, gcm->ivSz);
            }
            if (secret->lock != NULL)
                WP11_Lock_UnlockRO(secret->lock);
            if (ret != 0)
                wp11_AesFree(&gcm->aes);
        }
        if (ret != 0)
            return ret;
        gcm->streamInit = 1;
    }

    /* AAD is authenticated once, on the first update. */
    ret = wc_AesGcmEncryptUpdate(&gcm->aes, enc, plain, plainSz, gcm->aad,
                                                                   gcm->aadSz);
    if (ret == 0) {
        *encSz = plainSz;
        if (gcm->aad != NULL) {
            XFREE(gcm->aad, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            gcm->aad = NULL;
            gcm->aadSz = 0;
        }
    }

    return ret;
#else
    int ret;
    Aes aes;
    WP11_Data* key;
    word32 authTagSz = gcm->tagBits / 8;
    word32 oldSz = (word32)gcm->encSz;
    unsigned char* fullEnc = NULL;

    /* No streaming API available: buffer the plaintext and encrypt the whole
     * accumulated message under the single IV. GCM is a stream cipher, so this
     * segment's ciphertext is the tail of the accumulated ciphertext.
     * Re-encrypting each update keeps the tag over the full message and the
     * AAD authenticated until C_EncryptFinal, matching the single-shot
     * result. */
    ret = wp11_AesGcm_BufferAppend(gcm, plain, plainSz);
    if (ret != 0)
        return ret;
    if (gcm->encSz == 0) {
        *encSz = 0;
        return 0;
    }

    fullEnc = (unsigned char*)XMALLOC(gcm->encSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (fullEnc == NULL)
        return MEMORY_E;

    ret = wc_AesInit(&aes, NULL, secret->devId);
    if (ret == 0) {
        if (secret->lock != NULL)
            WP11_Lock_LockRO(secret->lock);
        key = secret->data.symmKey;
        ret = wp11_Object_KeyStateLocked(secret);
        if (ret == 0)
            ret = wc_AesGcmSetKey(&aes, key->data, key->len);
        if (secret->lock != NULL)
            WP11_Lock_UnlockRO(secret->lock);

        if (ret == 0)
            ret = wc_AesGcmEncrypt(&aes, fullEnc, gcm->enc, (word32)gcm->encSz,
                                        gcm->iv, gcm->ivSz, gcm->authTag,
                                        authTagSz, gcm->aad, gcm->aadSz);
        if (ret == 0) {
            XMEMCPY(enc, fullEnc + oldSz, plainSz);
            *encSz = plainSz;
        }

        wp11_AesFree(&aes);
    }

    XFREE(fullEnc, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
#endif /* WOLFSSL_AESGCM_STREAM */
}

/**
 * Finalize encryption with AES-GCM.
 * Returns the authentication tag.
 *
 * @param  enc      [in]      Buffer to hold encrypted data.
 * @param  encSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of encrypted data in bytes.
 * @param  session  [in]      Session object holding GCM parameters.
 * @return  BUFFER_E when encSz is too small for authentication tag.
 *          0 on success.
 */
int WP11_AesGcm_EncryptFinal(unsigned char* enc, word32* encSz,
                             WP11_Object* secret, WP11_Session* session)
{
    int ret = 0;
    WP11_GcmParams* gcm = &session->params.gcm;
    word32 authTagSz = gcm->tagBits / 8;

    if (*encSz < authTagSz)
        return BUFFER_E;

#ifdef WOLFSSL_AESGCM_STREAM
    {
        WP11_Data* key;

        if (!gcm->streamInit) {
            /* No update was issued: produce the tag over the empty message. */
            ret = wc_AesInit(&gcm->aes, NULL, secret->devId);
            if (ret == 0) {
                if (secret->lock != NULL)
                    WP11_Lock_LockRO(secret->lock);
                key = secret->data.symmKey;
                ret = wp11_Object_KeyStateLocked(secret);
                if (ret == 0) {
                    ret = wc_AesGcmInit(&gcm->aes, key->data, key->len,
                                    gcm->iv, gcm->ivSz);
                }
                if (secret->lock != NULL)
                    WP11_Lock_UnlockRO(secret->lock);
                if (ret != 0)
                    wp11_AesFree(&gcm->aes);
            }
            if (ret == 0) {
                gcm->streamInit = 1;
                ret = wc_AesGcmEncryptUpdate(&gcm->aes, NULL, NULL, 0, gcm->aad,
                                                                   gcm->aadSz);
            }
        }
        if (ret == 0)
            ret = wc_AesGcmEncryptFinal(&gcm->aes, enc, authTagSz);
        if (ret == 0)
            *encSz = authTagSz;

        if (gcm->streamInit) {
            wp11_AesFree(&gcm->aes);
            gcm->streamInit = 0;
        }
    }
#else
    if (gcm->encSz > 0) {
        /* The final EncryptUpdate computed the tag over the whole message. */
        XMEMCPY(enc, gcm->authTag, authTagSz);
        *encSz = authTagSz;
    }
    else {
        /* No data buffered: the tag is over the empty message and the AAD. */
        Aes aes;
        WP11_Data* key;

        ret = wc_AesInit(&aes, NULL, secret->devId);
        if (ret == 0) {
            if (secret->lock != NULL)
                WP11_Lock_LockRO(secret->lock);
            key = secret->data.symmKey;
            ret = wp11_Object_KeyStateLocked(secret);
            if (ret == 0)
                ret = wc_AesGcmSetKey(&aes, key->data, key->len);
            if (secret->lock != NULL)
                WP11_Lock_UnlockRO(secret->lock);

            if (ret == 0)
                ret = wc_AesGcmEncrypt(&aes, enc, NULL, 0, gcm->iv, gcm->ivSz,
                                            enc, authTagSz, gcm->aad,
                                            gcm->aadSz);
            if (ret == 0)
                *encSz = authTagSz;

            wp11_AesFree(&aes);
        }
    }

    if (gcm->enc != NULL) {
        wc_ForceZero(gcm->enc, (size_t)gcm->encSz);
        XFREE(gcm->enc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        gcm->enc = NULL;
    }
    gcm->encSz = 0;
#endif /* WOLFSSL_AESGCM_STREAM */

    if (gcm->aad != NULL) {
        XFREE(gcm->aad, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        gcm->aad = NULL;
    }
    gcm->aadSz = 0;

    return ret;
}

/**
 * Decrypt data, including authentication tag, with AES-GCM.
 * Output buffer must be large enough to hold all decrypted data.
 *
 * @param  enc      [in]      Encrypted data.
 * @param  encSz    [in]      Length of encrypted data in bytes.
 * @param  dec      [in]      Buffer to hold decrypted data.
 * @param  decSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of decrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  AES_GCM_AUTH_E when data does not authenticate.
 *          Other -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesGcm_Decrypt(unsigned char* enc, word32 encSz, unsigned char* dec,
                        word32* decSz, WP11_Object* secret,
                        WP11_Session* session)
{
    int ret;
    Aes aes;
    WP11_Data* key;
    WP11_GcmParams* gcm = &session->params.gcm;
    word32 authTagSz = gcm->tagBits / 8;
    unsigned char* authTag = enc + encSz - authTagSz;

    ret = wc_AesInit(&aes, NULL, secret->devId);
    if (ret == 0) {
        if (secret->lock != NULL) {
            WP11_Lock_LockRO(secret->lock);
        }

        key = secret->data.symmKey;
        ret = wp11_Object_KeyStateLocked(secret);
        if (ret == 0)
            ret = wc_AesGcmSetKey(&aes, key->data, key->len);
        if (secret->lock != NULL) {
            WP11_Lock_UnlockRO(secret->lock);
        }

        if (ret == 0) {
            encSz -= authTagSz;
            ret = wc_AesGcmDecrypt(&aes, dec, enc, encSz, gcm->iv, gcm->ivSz,
                                      authTag, authTagSz, gcm->aad, gcm->aadSz);
        }

        if (ret == 0) {
            *decSz = encSz;
        }

        if (gcm->aad != NULL) {
            XFREE(gcm->aad, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            gcm->aad = NULL;
        }

        wp11_AesFree(&aes);
    }

    return ret;
}

/**
 * Decrypt more data with AES-GCM.
 * Authentication tag is at the end of the encrypted data.
 * All data is cached.
 *
 * @param  enc      [in]      Encrypted data.
 * @param  encSz    [in]      Length of encrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  AES_GCM_AUTH_E when data does not authenticate.
 *          Other -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesGcm_DecryptUpdate(unsigned char* enc, word32 encSz,
                              WP11_Session* session)
{
    int ret = 0;
    unsigned char* newEnc;
    WP11_GcmParams* gcm = &session->params.gcm;

    /* The cached length is an int; never let it grow past INT_MAX. */
    if (encSz > (word32)(INT_MAX - gcm->encSz))
        return BAD_FUNC_ARG;

#ifdef XREALLOC
    newEnc = (unsigned char*)XREALLOC(gcm->enc, gcm->encSz + encSz, NULL,
                                                       DYNAMIC_TYPE_TMP_BUFFER);
    if (newEnc == NULL)
        ret = MEMORY_E;
    if (ret == 0) {
        gcm->enc = newEnc;
        XMEMCPY(gcm->enc + gcm->encSz, enc, encSz);
        gcm->encSz += encSz;
    }
#else
    newEnc = (unsigned char*)XMALLOC(gcm->encSz + encSz, NULL,
                                                       DYNAMIC_TYPE_TMP_BUFFER);
    if (newEnc == NULL)
        ret = MEMORY_E;
    if (ret == 0) {
        if (gcm->enc != NULL)
            XMEMCPY(newEnc, gcm->enc, gcm->encSz);
        XFREE(gcm->enc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        gcm->enc = newEnc;
        XMEMCPY(gcm->enc + gcm->encSz, enc, encSz);
        gcm->encSz += encSz;
    }
#endif /* !XREALLOC */

    return ret;
}

/**
 * Finalize decryption with AES-GCM.
 * Output buffer must be large enough to hold all decrypted data.
 *
 * @param  dec      [in]      Buffer to hold decrypted data.
 * @param  decSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of decrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  AES_GCM_AUTH_E when data does not authenticate.
 *          Other -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesGcm_DecryptFinal(unsigned char* dec, word32* decSz,
                             WP11_Object* secret, WP11_Session* session)
{
    int ret;
    WP11_GcmParams* gcm = &session->params.gcm;

    /* Auth tag on end of encrypted data. */
    ret = WP11_AesGcm_Decrypt(gcm->enc, gcm->encSz, dec, decSz, secret,
                                                                       session);
    XFREE(gcm->enc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    gcm->enc = NULL;
    gcm->encSz = 0;

    return ret;
}
#endif /* HAVE_AESGCM */

#ifdef HAVE_AESCCM
/**
 * Return the number of data bytes from CCM parameters.
 *
 * @param  session  [in]  Session object.
 * @return  Data byte length.
 */
int WP11_AesCcm_DataLen(WP11_Session* session)
{
    WP11_CcmParams* ccm = &session->params.ccm;

    return ccm->dataSz;
}

/**
 * Return the MAC size from the CCM parameters.
 *
 * @param  session  [in]  Session object.
 * @return  MAC byte length.
 */
int WP11_AesCcm_GetMacLen(WP11_Session* session)
{
    WP11_CcmParams* ccm = &session->params.ccm;

    return ccm->macSz;
}

/**
 * Encrypt plain text with AES-CCM placing authentication tag on end.
 * Output buffer must be large enough to hold all data.
 *
 * @param  plain    [in]      Plain text.
 * @param  plainSz  [in]      Length of plain text in bytes.
 * @param  enc      [in]      Buffer to hold encrypted data.
 * @param  encSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of encrypted data including
 *                            authentication tag in bytes.
 * @param  secret   [in]      Secret key object.
 * @param  session  [in]      Session object holding CCM parameters.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesCcm_Encrypt(unsigned char* plain, word32 plainSz,
                        unsigned char* enc, word32* encSz, WP11_Object* secret,
                        WP11_Session* session)
{
    int ret;
    Aes aes;
    WP11_Data* key;
    WP11_CcmParams* ccm = &session->params.ccm;
    word32 authTagSz = ccm->macSz;
    unsigned char* authTag = enc + plainSz;

    ret = wc_AesInit(&aes, NULL, secret->devId);
    if (ret == 0) {
        if (secret->lock != NULL)
            WP11_Lock_LockRO(secret->lock);
        key = secret->data.symmKey;
        ret = wp11_Object_KeyStateLocked(secret);
        if (ret == 0)
            ret = wc_AesCcmSetKey(&aes, key->data, key->len);
        if (secret->lock != NULL)
            WP11_Lock_UnlockRO(secret->lock);

        if (ret == 0)
            ret = wc_AesCcmEncrypt(&aes, enc, plain, plainSz,
                                   ccm->iv, ccm->ivSz,
                                   authTag, authTagSz,
                                   ccm->aad, ccm->aadSz);
        if (ret == 0)
            *encSz = plainSz + authTagSz;

        if (ccm->aad != NULL) {
            XFREE(ccm->aad, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            ccm->aad = NULL;
            ccm->aadSz = 0;
        }

        wp11_AesFree(&aes);
    }

    return ret;
}

/**
 * Decrypt data, including authentication tag, with AES-CCM
 * Output buffer must be large enough to hold all decrypted data.
 *
 * @param  enc      [in]      Encrypted data.
 * @param  encSz    [in]      Length of encrypted data in bytes.
 * @param  dec      [in]      Buffer to hold decrypted data.
 * @param  decSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of decrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  AES_CCM_AUTH_E when data does not authenticate.
 *          Other -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesCcm_Decrypt(unsigned char* enc, word32 encSz, unsigned char* dec,
                        word32* decSz, WP11_Object* secret,
                        WP11_Session* session)
{
    int ret;
    Aes aes;
    WP11_Data* key;
    WP11_CcmParams* ccm = &session->params.ccm;
    word32 authTagSz = ccm->macSz;
    unsigned char* authTag = enc + encSz - authTagSz;
    encSz -= authTagSz;

    ret = wc_AesInit(&aes, NULL, secret->devId);
    if (ret == 0) {
        if (secret->lock != NULL)
            WP11_Lock_LockRO(secret->lock);
        key = secret->data.symmKey;
        ret = wp11_Object_KeyStateLocked(secret);
        if (ret == 0)
            ret = wc_AesCcmSetKey(&aes, key->data, key->len);
        if (secret->lock != NULL)
            WP11_Lock_UnlockRO(secret->lock);

        if (ret == 0)
            ret = wc_AesCcmDecrypt(&aes, dec, enc, encSz,
                                   ccm->iv, ccm->ivSz,
                                   authTag, authTagSz,
                                   ccm->aad, ccm->aadSz);

        if (ret == 0) {
            *decSz = encSz;
        }

        if (ccm->aad != NULL) {
            XFREE(ccm->aad, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            ccm->aad = NULL;
            ccm->aadSz = 0;
        }

        wp11_AesFree(&aes);
    }

    return ret;
}
#endif /* HAVE_AESCCM */

/**
 * Initialize an AES object with the key of an AES key object.
 *
 * @param  aes     [in]  AES object.
 * @param  secret  [in]  Secret key object.
 * @param  iv      [in]  Initialization vector, or NULL for none.
 * @param  dir     [in]  AES_ENCRYPTION or AES_DECRYPTION.
 * @return  0 on success.
 *          Other value on failure, with the AES object freed and zeroized.
 */
static int wp11_Aes_SetKey(Aes* aes, WP11_Object* secret,
                           const unsigned char* iv, int dir)
{
    int ret;
    WP11_Data* key;

    ret = wc_AesInit(aes, NULL, secret->devId);
    if (ret != 0) {
        wc_ForceZero(aes, sizeof(*aes));
        return ret;
    }
#ifdef WOLFSSL_STM32U5_DHUK
    if (secret->dhukIvLen > 0)
        ret = wc_Stm32_Aes_SetDHUK_IV(aes, secret->dhukIv, secret->dhukIvLen);
#endif
    if (ret == 0) {
        if (secret->lock != NULL)
            WP11_Lock_LockRO(secret->lock);
        key = secret->data.symmKey;
        ret = wp11_Object_KeyStateLocked(secret);
        if (ret == 0)
            ret = wc_AesSetKey(aes, key->data, key->len, iv, dir);
        if (secret->lock != NULL)
            WP11_Lock_UnlockRO(secret->lock);
    }
    if (ret != 0)
        wp11_AesFree(aes);

    return ret;
}

#ifdef HAVE_AESECB
/**
 * Encrypt plain text with AES-ECB.
 * Output buffer must be large enough to hold all data.
 *
 * @param  plain    [in]      Plain text.
 * @param  plainSz  [in]      Length of plain text in bytes.
 * @param  enc      [in]      Buffer to hold encrypted data.
 * @param  encSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of encrypted data including
 *                            authentication tag in bytes.
 * @param  secret   [in]      Secret key object.
 * @param  session  [in]      Session object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesEcb_Encrypt(unsigned char* plain, word32 plainSz,
                        unsigned char* enc, word32* encSz, WP11_Object* secret,
                        WP11_Session* session)
{
    int ret;
    Aes aes;

    ret = wp11_Aes_SetKey(&aes, secret, NULL, AES_ENCRYPTION);
    if (ret == 0) {
        ret = wc_AesEcbEncrypt(&aes, enc, plain, plainSz);
        if (ret == 0)
            *encSz = plainSz;

        wp11_AesFree(&aes);
    }

    (void)session;
    return ret;
}

/**
 * Decrypt data with AES-ECB.
 * Output buffer must be large enough to hold all decrypted data.
 *
 * @param  enc      [in]      Encrypted data.
 * @param  encSz    [in]      Length of encrypted data in bytes.
 * @param  dec      [in]      Buffer to hold decrypted data.
 * @param  decSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of decrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  -ve on decryption failure.
 *          0 on success.
 */
int WP11_AesEcb_Decrypt(unsigned char* enc, word32 encSz, unsigned char* dec,
                        word32* decSz, WP11_Object* secret,
                        WP11_Session* session)
{
    int ret;
    Aes aes;

    ret = wp11_Aes_SetKey(&aes, secret, NULL, AES_DECRYPTION);
    if (ret == 0) {
        ret = wc_AesEcbDecrypt(&aes, dec, enc, encSz);

        if (ret == 0) {
            *decSz = encSz;
        }

        wp11_AesFree(&aes);
    }

    (void)session;
    return ret;
}

/**
 * Clear the cached data of a multi-part AES-ECB operation.
 *
 * @param  session  [in]  Session object.
 */
void WP11_Session_SetEcbParams(WP11_Session* session)
{
    WP11_Session_AbortOp(session);
    wc_ForceZero(&session->params.ecb, sizeof(session->params.ecb));
}

/**
 * Return the amount of AES-ECB data not yet processed.
 *
 * @param  session  [in]  Session object.
 * @return  Unprocessed amount in bytes.
 */
int WP11_AesEcb_PartLen(WP11_Session* session)
{
    return session->params.ecb.partialSz;
}

/**
 * Encrypt or decrypt more data with AES-ECB.
 * Data not filling a block is cached.
 *
 * @param  in       [in]      Input data.
 * @param  inSz     [in]      Length of input data in bytes.
 * @param  out      [in]      Buffer to hold output data.
 * @param  outSz    [out]     Length of output data in bytes.
 * @param  enc      [in]      1 to encrypt, 0 to decrypt.
 * @param  secret   [in]      Secret key object.
 * @param  session  [in]      Session object.
 * @return  -ve on failure.
 *          0 on success.
 */
int WP11_AesEcb_Update(unsigned char* in, word32 inSz, unsigned char* out,
                       word32* outSz, int enc, WP11_Object* secret,
                       WP11_Session* session)
{
    int ret;
    Aes aes;
    WP11_EcbParams* ecb = &session->params.ecb;
    word32 sz;
    word32 total = 0;
    word32 tailSz;
    unsigned char* src = in;
    unsigned char* bulk;
    unsigned char tail[AES_BLOCK_SIZE];

    ret = wp11_Aes_SetKey(&aes, secret, NULL,
                          enc ? AES_ENCRYPTION : AES_DECRYPTION);
    if (ret != 0)
        return ret;

    WP11_Lock_LockRW(&session->slot->lock);
    if (ecb->partialSz > 0) {
        sz = AES_BLOCK_SIZE - ecb->partialSz;
        if (sz > inSz)
            sz = inSz;
        XMEMCPY(ecb->partial + ecb->partialSz, src, sz);
        ecb->partialSz += (byte)sz;
        src += sz;
        inSz -= sz;
        if (ecb->partialSz == AES_BLOCK_SIZE)
            total = AES_BLOCK_SIZE;
    }
    sz = inSz & ~(word32)(AES_BLOCK_SIZE - 1);
    tailSz = inSz - sz;
    XMEMCPY(tail, src + sz, tailSz);
    /* The output may overlap the input, so write the cached block last. */
    if (sz > 0) {
        bulk = src;
        if (total > 0 && out == in) {
            XMEMMOVE(out + total, src, sz);
            bulk = out + total;
        }
        if (enc)
            ret = wc_AesEcbEncrypt(&aes, out + total, bulk, sz);
        else
            ret = wc_AesEcbDecrypt(&aes, out + total, bulk, sz);
        if (ret != 0 && bulk != src)
            wc_ForceZero(out + total, sz);
    }
    if (ret == 0 && total > 0) {
        if (enc)
            ret = wc_AesEcbEncrypt(&aes, out, ecb->partial, AES_BLOCK_SIZE);
        else
            ret = wc_AesEcbDecrypt(&aes, out, ecb->partial, AES_BLOCK_SIZE);
        ecb->partialSz = 0;
        wc_ForceZero(ecb->partial, AES_BLOCK_SIZE);
    }
    if (ret == 0 && tailSz > 0) {
        XMEMCPY(ecb->partial, tail, tailSz);
        ecb->partialSz = (byte)tailSz;
    }
    if (ret == 0)
        *outSz = total + sz;
    WP11_Lock_UnlockRW(&session->slot->lock);
    wp11_AesFree(&aes);
    wc_ForceZero(tail, sizeof(tail));

    return ret;
}
#endif /* HAVE_AESECB */

#ifdef HAVE_AES_KEYWRAP
int WP11_AesKeyWrap_Encrypt(unsigned char* plain, word32 plainSz,
        unsigned char* enc, word32* encSz, WP11_Session* session)
{
    int ret = 0;
    WP11_KeyWrapParams *wrap = &session->params.kw;

    ret = wc_AesKeyWrap_ex(&wrap->aes, plain, plainSz, enc, *encSz,
            wrap->ivSz != 0 ? wrap->iv : NULL);
    wp11_AesFree(&wrap->aes);
    session->init = 0;
    if (ret < 0)
        return ret;
    *encSz = ret;
    return 0;
}

int WP11_AesKeyWrap_Decrypt(unsigned char* enc, word32 encSz,
        unsigned char* dec, word32* decSz, WP11_Session* session)
{
    int ret = 0;
    WP11_KeyWrapParams *wrap = &session->params.kw;

    ret = wc_AesKeyUnWrap_ex(&wrap->aes, enc, encSz, dec, *decSz,
            wrap->ivSz != 0 ? wrap->iv : NULL);
    wp11_AesFree(&wrap->aes);
    session->init = 0;
    if (ret < 0)
        return ret;
    *decSz = ret;
    return 0;
}

/* Single-block AES encrypt/decrypt. FIPS modules before v5.3 declare
 * wc_AesEncryptDirect/wc_AesDecryptDirect as returning void, so no result is
 * available there. The v5.2.3 and v5.2.4 modules return int for ARM assembly
 * builds. */
#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3))
    #define WP11_AES_DIRECT_RETURNS_INT
#elif defined(WOLFSSL_ARMASM) && defined(FIPS_VERSION3_GE)
    #if FIPS_VERSION3_GE(5, 2, 3)
        #define WP11_AES_DIRECT_RETURNS_INT
    #endif
#endif

static int wp11_AesEncryptDirect(Aes* aes, byte* out, const byte* in)
{
#ifdef WP11_AES_DIRECT_RETURNS_INT
    return wc_AesEncryptDirect(aes, out, in);
#else
    wc_AesEncryptDirect(aes, out, in);
    return 0;
#endif
}

static int wp11_AesDecryptDirect(Aes* aes, byte* out, const byte* in)
{
#ifdef WP11_AES_DIRECT_RETURNS_INT
    return wc_AesDecryptDirect(aes, out, in);
#else
    wc_AesDecryptDirect(aes, out, in);
    return 0;
#endif
}

/**
 * RFC 3394 key unwrap core that returns the recovered integrity register A
 * instead of verifying it, so RFC 5649 can inspect the AIV (which encodes the
 * length being recovered). Mirrors wc_AesKeyUnWrap_ex. The padded plaintext
 * (inSz - 8 bytes) is written to out and the recovered A to aOut.
 */
static int wp11_AesKeyUnwrapRaw(Aes* aes, const unsigned char* in, word32 inSz,
        unsigned char* out, unsigned char* aOut)
{
    unsigned char a[KEYWRAP_BLOCK_SIZE];
    unsigned char t[KEYWRAP_BLOCK_SIZE];
    unsigned char tmp[2 * KEYWRAP_BLOCK_SIZE];
    unsigned char* r;
    word32 n = (inSz / KEYWRAP_BLOCK_SIZE) - 1;
    word32 i;
    word32 cnt = 6 * n;
    int j, k;
    int ret = 0;

    XMEMCPY(a, in, KEYWRAP_BLOCK_SIZE);
    XMEMCPY(out, in + KEYWRAP_BLOCK_SIZE, inSz - KEYWRAP_BLOCK_SIZE);

    /* t = 6n as a big-endian 64-bit counter. */
    XMEMSET(t, 0, sizeof(t));
    t[7] = (unsigned char)(cnt);
    t[6] = (unsigned char)(cnt >> 8);
    t[5] = (unsigned char)(cnt >> 16);
    t[4] = (unsigned char)(cnt >> 24);

    for (j = 5; j >= 0; j--) {
        for (i = n; i >= 1; i--) {
            /* A ^= t */
            for (k = 0; k < KEYWRAP_BLOCK_SIZE; k++)
                a[k] ^= t[k];
            /* t-- */
            for (k = KEYWRAP_BLOCK_SIZE - 1; k >= 0; k--) {
                t[k]--;
                if (t[k] != 0xFF)
                    break;
            }
            r = out + (i - 1) * KEYWRAP_BLOCK_SIZE;
            XMEMCPY(tmp, a, KEYWRAP_BLOCK_SIZE);
            XMEMCPY(tmp + KEYWRAP_BLOCK_SIZE, r, KEYWRAP_BLOCK_SIZE);
            ret = wp11_AesDecryptDirect(aes, tmp, tmp);
            if (ret != 0)
                break;
            XMEMCPY(a, tmp, KEYWRAP_BLOCK_SIZE);
            XMEMCPY(r, tmp + KEYWRAP_BLOCK_SIZE, KEYWRAP_BLOCK_SIZE);
        }
        if (ret != 0)
            break;
    }

    XMEMCPY(aOut, a, KEYWRAP_BLOCK_SIZE);
    wc_ForceZero(tmp, sizeof(tmp));
    return ret;
}

/* RFC 5649 AIV fixed prefix. */
static const unsigned char wp11_kwp_aiv[WP11_KWP_AIV_SZ] = {
    0xA6, 0x59, 0x59, 0xA6
};

/**
 * AES Key Wrap with Padding (RFC 5649) - wrap direction.
 * Wraps plainSz (>= 1) bytes from plain into enc. On success *encSz is set to
 * the wrapped length, roundup8(plainSz) + 8 bytes. A NULL prefix means the
 * default AIV prefix.
 */
static int wp11_AesKeyWrapPad_Wrap(Aes* aes, const unsigned char* prefix,
        unsigned char* plain, word32 plainSz, unsigned char* enc, word32* encSz)
{
    int ret = 0;
    word32 padded = (plainSz + KEYWRAP_BLOCK_SIZE - 1) &
                    ~(word32)(KEYWRAP_BLOCK_SIZE - 1);
    word32 outLen = padded + KEYWRAP_BLOCK_SIZE;
    unsigned char aiv[KEYWRAP_BLOCK_SIZE];
    unsigned char* buf = NULL;

    if (plainSz == 0)
        ret = BAD_FUNC_ARG;
    if (ret == 0 && *encSz < outLen)
        ret = BUFFER_E;
    if (ret == 0) {
        buf = (unsigned char*)XMALLOC(padded, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (buf == NULL)
            ret = MEMORY_E;
    }
    if (ret == 0) {
        /* AIV = prefix || MLI (big-endian 32-bit plaintext length). */
        XMEMCPY(aiv, prefix != NULL ? prefix : wp11_kwp_aiv, WP11_KWP_AIV_SZ);
        aiv[4] = (unsigned char)(plainSz >> 24);
        aiv[5] = (unsigned char)(plainSz >> 16);
        aiv[6] = (unsigned char)(plainSz >> 8);
        aiv[7] = (unsigned char)(plainSz);

        XMEMCPY(buf, plain, plainSz);
        XMEMSET(buf + plainSz, 0, padded - plainSz);

        if (padded == KEYWRAP_BLOCK_SIZE) {
            /* Single semiblock: ECB-encrypt AIV || padded plaintext. */
            unsigned char block[2 * KEYWRAP_BLOCK_SIZE];
            XMEMCPY(block, aiv, KEYWRAP_BLOCK_SIZE);
            XMEMCPY(block + KEYWRAP_BLOCK_SIZE, buf, KEYWRAP_BLOCK_SIZE);
            ret = wp11_AesEncryptDirect(aes, enc, block);
            wc_ForceZero(block, sizeof(block));
        }
        else {
            /* Multi-block: RFC 3394 wrap with the AIV as the initial value. */
            ret = wc_AesKeyWrap_ex(aes, buf, padded, enc, *encSz, aiv);
            if (ret >= 0)
                ret = 0;
        }
        if (ret == 0)
            *encSz = outLen;
    }

    if (buf != NULL) {
        wc_ForceZero(buf, padded);
        XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    return ret;
}

/**
 * AES Key Wrap with Padding (RFC 5649) wrap with the session's AES-KW
 * parameters. Ends the operation.
 */
int WP11_AesKeyWrapPad_Encrypt(unsigned char* plain, word32 plainSz,
        unsigned char* enc, word32* encSz, WP11_Session* session)
{
    int ret;
    WP11_KeyWrapParams *wrap = &session->params.kw;

    ret = wp11_AesKeyWrapPad_Wrap(&wrap->aes,
        wrap->ivSz == WP11_KWP_AIV_SZ ? wrap->iv : NULL, plain, plainSz, enc,
        encSz);
    wp11_AesFree(&wrap->aes);
    session->init = 0;
    return ret;
}

/**
 * AES Key Wrap with Padding (RFC 5649) - unwrap direction.
 * Recovers the original plaintext from enc into dec. On success *decSz is set to
 * the recovered plaintext length. A NULL prefix means the default AIV prefix.
 */
static int wp11_AesKeyWrapPad_Unwrap(Aes* aes, const unsigned char* prefix,
        unsigned char* enc, word32 encSz, unsigned char* dec, word32* decSz)
{
    int ret = 0;
    unsigned char aiv[KEYWRAP_BLOCK_SIZE];
    unsigned char* padBuf = NULL;
    word32 paddedSz = encSz - KEYWRAP_BLOCK_SIZE;
    word32 mli = 0;
    word32 i;
    int bad = 0;

    if (encSz < 2 * KEYWRAP_BLOCK_SIZE || (encSz % KEYWRAP_BLOCK_SIZE) != 0)
        return BUFFER_E;

    padBuf = (unsigned char*)XMALLOC(paddedSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (padBuf == NULL)
        return MEMORY_E;

    if (encSz == 2 * KEYWRAP_BLOCK_SIZE) {
        /* Single semiblock: ECB-decrypt to AIV || padded plaintext. */
        unsigned char block[2 * KEYWRAP_BLOCK_SIZE];
        ret = wp11_AesDecryptDirect(aes, block, enc);
        if (ret == 0) {
            XMEMCPY(aiv, block, KEYWRAP_BLOCK_SIZE);
            XMEMCPY(padBuf, block + KEYWRAP_BLOCK_SIZE, KEYWRAP_BLOCK_SIZE);
        }
        wc_ForceZero(block, sizeof(block));
    }
    else {
        /* Multi-block: RFC 3394 unwrap recovering the AIV. */
        ret = wp11_AesKeyUnwrapRaw(aes, enc, encSz, padBuf, aiv);
    }

    if (ret == 0) {
        /* Verify the AIV prefix and recover the message length indicator. */
        if (XMEMCMP(aiv, prefix != NULL ? prefix : wp11_kwp_aiv,
                    WP11_KWP_AIV_SZ) != 0)
            bad = 1;
        mli = ((word32)aiv[4] << 24) | ((word32)aiv[5] << 16) |
              ((word32)aiv[6] << 8) | (word32)aiv[7];
        /* roundup8(mli) must equal paddedSz: paddedSz-8 < mli <= paddedSz. */
        if (mli > paddedSz || mli + KEYWRAP_BLOCK_SIZE <= paddedSz)
            bad = 1;
        if (!bad) {
            /* Padding octets must be zero. */
            for (i = mli; i < paddedSz; i++) {
                if (padBuf[i] != 0)
                    bad = 1;
            }
        }
        if (bad)
            ret = BAD_KEYWRAP_IV_E;
        else if (mli > *decSz) {
            /* Report the required plaintext length to the caller. */
            *decSz = mli;
            ret = BUFFER_E;
        }
        else {
            XMEMCPY(dec, padBuf, mli);
            *decSz = mli;
        }
    }

    wc_ForceZero(padBuf, paddedSz);
    XFREE(padBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}

/**
 * AES Key Wrap with Padding (RFC 5649) unwrap with the session's AES-KW
 * parameters. Ends the operation unless the output buffer is too small.
 */
int WP11_AesKeyWrapPad_Decrypt(unsigned char* enc, word32 encSz,
        unsigned char* dec, word32* decSz, WP11_Session* session)
{
    int ret;
    WP11_KeyWrapParams *wrap = &session->params.kw;

    ret = wp11_AesKeyWrapPad_Unwrap(&wrap->aes,
        wrap->ivSz == WP11_KWP_AIV_SZ ? wrap->iv : NULL, enc, encSz, dec,
        decSz);
    if (ret != BUFFER_E) {
        wp11_AesFree(&wrap->aes);
        session->init = 0;
    }
    return ret;
}
#endif /* HAVE_AES_KEYWRAP */

/**
 * Initialize an AES object with the key of an AES key object that a logout or
 * destroy has not unlinked.
 *
 * @param  aes     [in]  AES object.
 * @param  secret  [in]  Secret key object.
 * @param  iv      [in]  Initialization vector, or NULL for none.
 * @param  dir     [in]  AES_ENCRYPTION or AES_DECRYPTION.
 * @return  WP11_OBJECT_ALREADY_REMOVED when a logout or destroy unlinked the
 *          object.
 *          BAD_STATE_E when the key value is not available.
 *          0 on success.
 *          Other value on failure, with the AES object freed and zeroized.
 */
static int wp11_Aes_SetLinkedKey(Aes* aes, WP11_Object* secret,
                                 const unsigned char* iv, int dir)
{
    int ret;

    WP11_Lock_LockRO(&secret->slot->lock);
    if (wp11_Object_Unlinked(secret))
        ret = WP11_OBJECT_ALREADY_REMOVED;
    else
        ret = wp11_Aes_SetKey(aes, secret, iv, dir);
    WP11_Lock_UnlockRO(&secret->slot->lock);

    return ret;
}

/**
 * Wrap a key value with an AES key, using no session state.
 *
 * @param  mech    [in]      CKM_AES_KEY_WRAP, CKM_AES_KEY_WRAP_PAD,
 *                           CKM_AES_CBC_PAD or CKM_AES_ECB, as built.
 * @param  iv      [in]      IV of the mechanism, or NULL for none or the
 *                           default. CKM_AES_KEY_WRAP_PAD takes a 4-byte AIV
 *                           prefix.
 * @param  secret  [in]      AES key object to wrap with.
 * @param  in      [in]      Key value to wrap.
 * @param  inSz    [in]      Length of key value in bytes.
 * @param  out     [in]      Buffer to hold wrapped key.
 * @param  outSz   [in,out]  On in, length of buffer in bytes.
 *                           On out, length of wrapped key in bytes.
 * @return  BAD_FUNC_ARG when the mechanism is not supported, a length is not
 *          valid for it, or the buffer is too small for CKM_AES_KEY_WRAP.
 *          BUFFER_E when the buffer is too small for the other mechanisms.
 *          MEMORY_E when dynamic memory allocation fails.
 *          WP11_OBJECT_ALREADY_REMOVED when a logout or destroy unlinked the
 *          key object.
 *          BAD_STATE_E when the key value is not available.
 *          Other -ve value on failure.
 *          0 on success.
 */
int WP11_Aes_WrapKey(CK_MECHANISM_TYPE mech, unsigned char* iv,
                     WP11_Object* secret, unsigned char* in, word32 inSz,
                     unsigned char* out, word32* outSz)
{
    int ret;
#ifdef WOLFSSL_SMALL_STACK
    Aes* aes;
#else
    Aes aes[1];
#endif
#ifdef HAVE_AES_CBC
    unsigned char block[AES_BLOCK_SIZE];
    word32 fullSz = inSz & ~(word32)(AES_BLOCK_SIZE - 1);
    word32 tailSz = inSz - fullSz;
#endif

#ifdef WOLFSSL_SMALL_STACK
    aes = (Aes*)XMALLOC(sizeof(Aes), NULL, DYNAMIC_TYPE_AES);
    if (aes == NULL)
        return MEMORY_E;
#endif

    ret = wp11_Aes_SetLinkedKey(aes, secret,
                                mech == CKM_AES_CBC_PAD ? iv : NULL,
                                AES_ENCRYPTION);
    if (ret == 0) {
        switch (mech) {
    #ifdef HAVE_AES_KEYWRAP
            case CKM_AES_KEY_WRAP:
                ret = wc_AesKeyWrap_ex(aes, in, inSz, out, *outSz, iv);
                if (ret >= 0) {
                    *outSz = (word32)ret;
                    ret = 0;
                }
                break;
            case CKM_AES_KEY_WRAP_PAD:
                ret = wp11_AesKeyWrapPad_Wrap(aes, iv, in, inSz, out, outSz);
                break;
    #endif
    #ifdef HAVE_AES_CBC
            case CKM_AES_CBC_PAD:
                if (*outSz < fullSz + AES_BLOCK_SIZE)
                    ret = BUFFER_E;
                if (ret == 0 && fullSz > 0)
                    ret = wc_AesCbcEncrypt(aes, out, in, fullSz);
                if (ret == 0) {
                    XMEMCPY(block, in + fullSz, tailSz);
                    XMEMSET(block + tailSz, (int)(AES_BLOCK_SIZE - tailSz),
                            AES_BLOCK_SIZE - tailSz);
                    ret = wc_AesCbcEncrypt(aes, out + fullSz, block,
                                           AES_BLOCK_SIZE);
                    wc_ForceZero(block, sizeof(block));
                }
                if (ret == 0)
                    *outSz = fullSz + AES_BLOCK_SIZE;
                break;
    #endif
    #ifdef HAVE_AESECB
            case CKM_AES_ECB:
                if (inSz == 0 || (inSz % AES_BLOCK_SIZE) != 0)
                    ret = BAD_FUNC_ARG;
                else if (*outSz < inSz)
                    ret = BUFFER_E;
                if (ret == 0)
                    ret = wc_AesEcbEncrypt(aes, out, in, inSz);
                if (ret == 0)
                    *outSz = inSz;
                break;
    #endif
            default:
                (void)in;
                (void)inSz;
                (void)out;
                (void)outSz;
                ret = BAD_FUNC_ARG;
                break;
        }
        wp11_AesFree(aes);
    }

#ifdef WOLFSSL_SMALL_STACK
    XFREE(aes, NULL, DYNAMIC_TYPE_AES);
#endif
    return ret;
}

/**
 * Unwrap a key value with an AES key, using no session state.
 *
 * @param  mech    [in]      CKM_AES_KEY_WRAP, CKM_AES_KEY_WRAP_PAD,
 *                           CKM_AES_CBC_PAD or CKM_AES_ECB, as built.
 * @param  iv      [in]      IV of the mechanism, or NULL for none or the
 *                           default. CKM_AES_KEY_WRAP_PAD takes a 4-byte AIV
 *                           prefix.
 * @param  secret  [in]      AES key object to unwrap with.
 * @param  in      [in]      Wrapped key.
 * @param  inSz    [in]      Length of wrapped key in bytes.
 * @param  out     [in]      Buffer to hold key value.
 * @param  outSz   [in,out]  On in, length of buffer in bytes.
 *                           On out, length of key value in bytes.
 * @return  BAD_FUNC_ARG when the mechanism is not supported, the wrapped key
 *          length is not valid for it, or the buffer is too small for
 *          CKM_AES_KEY_WRAP.
 *          BUFFER_E when the buffer is too small for the other mechanisms, or
 *          the wrapped key length is not valid for CKM_AES_KEY_WRAP_PAD.
 *          BAD_KEYWRAP_IV_E when the wrapped key fails the integrity check.
 *          BAD_PADDING_E when the CBC-PAD padding is not valid.
 *          MEMORY_E when dynamic memory allocation fails.
 *          WP11_OBJECT_ALREADY_REMOVED when a logout or destroy unlinked the
 *          key object.
 *          BAD_STATE_E when the key value is not available.
 *          Other -ve value when the AES operation fails.
 *          0 on success.
 */
int WP11_Aes_UnwrapKey(CK_MECHANISM_TYPE mech, unsigned char* iv,
                       WP11_Object* secret, unsigned char* in, word32 inSz,
                       unsigned char* out, word32* outSz)
{
    int ret;
#ifdef WOLFSSL_SMALL_STACK
    Aes* aes;
#else
    Aes aes[1];
#endif

#ifdef WOLFSSL_SMALL_STACK
    aes = (Aes*)XMALLOC(sizeof(Aes), NULL, DYNAMIC_TYPE_AES);
    if (aes == NULL)
        return MEMORY_E;
#endif

    ret = wp11_Aes_SetLinkedKey(aes, secret,
                                mech == CKM_AES_CBC_PAD ? iv : NULL,
                                AES_DECRYPTION);
    if (ret == 0) {
        switch (mech) {
    #ifdef HAVE_AES_KEYWRAP
            case CKM_AES_KEY_WRAP:
                ret = wc_AesKeyUnWrap_ex(aes, in, inSz, out, *outSz, iv);
                if (ret >= 0) {
                    *outSz = (word32)ret;
                    ret = 0;
                }
                break;
            case CKM_AES_KEY_WRAP_PAD:
                ret = wp11_AesKeyWrapPad_Unwrap(aes, iv, in, inSz, out,
                                                outSz);
                break;
    #endif
    #ifdef HAVE_AES_CBC
            case CKM_AES_CBC_PAD:
                if (inSz == 0 || (inSz % AES_BLOCK_SIZE) != 0)
                    ret = BAD_FUNC_ARG;
                else if (*outSz < inSz)
                    ret = BUFFER_E;
                if (ret == 0)
                    ret = wc_AesCbcDecrypt(aes, out, in, inSz);
                if (ret == 0 && wp11_AesCbcPad_Bad(out + inSz - AES_BLOCK_SIZE))
                    ret = BAD_PADDING_E;
                if (ret == 0)
                    *outSz = inSz - out[inSz - 1];
                else if (ret != BUFFER_E && ret != BAD_FUNC_ARG)
                    wc_ForceZero(out, inSz);
                break;
    #endif
    #ifdef HAVE_AESECB
            case CKM_AES_ECB:
                if (inSz == 0 || (inSz % AES_BLOCK_SIZE) != 0)
                    ret = BAD_FUNC_ARG;
                else if (*outSz < inSz)
                    ret = BUFFER_E;
                if (ret == 0)
                    ret = wc_AesEcbDecrypt(aes, out, in, inSz);
                if (ret == 0)
                    *outSz = inSz;
                break;
    #endif
            default:
                (void)in;
                (void)inSz;
                (void)out;
                (void)outSz;
                ret = BAD_FUNC_ARG;
                break;
        }
        wp11_AesFree(aes);
    }

#ifdef WOLFSSL_SMALL_STACK
    XFREE(aes, NULL, DYNAMIC_TYPE_AES);
#endif
    return ret;
}

#ifdef HAVE_AESCTS
/**
 * Encrypt plain text with AES-CTS.
 * Output buffer must be large enough to hold all data.
 *
 * @param  plain    [in]      Plain text.
 * @param  plainSz  [in]      Length of plain text in bytes.
 * @param  enc      [in]      Buffer to hold encrypted data.
 * @param  encSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of encrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesCts_Encrypt(unsigned char* plain, word32 plainSz,
                        unsigned char* enc, word32* encSz,
                        WP11_Session* session)
{
    int ret = 0;
    WP11_CtsParams* cts = &session->params.cts;
    word32 outSz = 0;
    word32 tmpSz = *encSz;

    ret = wc_AesCtsEncryptUpdate(&cts->aes, enc, &tmpSz, plain, plainSz);
    if (ret == 0) {
        outSz += tmpSz;
        tmpSz = *encSz - outSz;
        ret = wc_AesCtsEncryptFinal(&cts->aes, enc + outSz, &tmpSz);
    }
    if (ret == 0)
        *encSz = outSz + tmpSz;

    wp11_AesFree(&cts->aes);
    session->init = 0;
    return ret;
}

/**
 * Encrypt more plain text with AES-CTS.
 *
 * @param  plain    [in]      Plain text.
 * @param  plainSz  [in]      Length of plain text in bytes.
 * @param  enc      [in]      Buffer to hold encrypted data.
 * @param  encSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of encrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesCts_EncryptUpdate(unsigned char* plain, word32 plainSz,
                              unsigned char* enc, word32* encSz,
                              WP11_Session* session)
{
    WP11_CtsParams* cts = &session->params.cts;

    return wc_AesCtsEncryptUpdate(&cts->aes, enc, encSz, plain, plainSz);
}

/**
 * Finalize encryption with AES-CTS.
 *
 * @param  enc      [in]      Buffer to hold encrypted data.
 * @param  encSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of encrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  0 on success.
 */
int WP11_AesCts_EncryptFinal(unsigned char* enc, word32* encSz,
                             WP11_Session* session)
{
    int ret = 0;
    WP11_CtsParams* cts = &session->params.cts;

    ret = wc_AesCtsEncryptFinal(&cts->aes, enc, encSz);
    /* A short buffer leaves the state untouched so the caller can retry. */
    if (ret != BUFFER_E) {
        wp11_AesFree(&cts->aes);
        session->init = 0;
    }

    return ret;
}

/**
 * Decrypt data with AES-CTS.
 * Output buffer must be large enough to hold all data.
 *
 * @param  enc      [in]      Encrypted data.
 * @param  encSz    [in]      Length of encrypted data in bytes.
 * @param  dec      [in]      Buffer to hold decrypted data.
 * @param  decSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of decrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesCts_Decrypt(unsigned char* enc, word32 encSz, unsigned char* dec,
                        word32* decSz, WP11_Session* session)
{
    int ret = 0;
    WP11_CtsParams* cts = &session->params.cts;
    word32 outSz = 0;
    word32 tmpSz = *decSz;

    ret = wc_AesCtsDecryptUpdate(&cts->aes, dec, &tmpSz, enc, encSz);
    if (ret == 0) {
        outSz += tmpSz;
        tmpSz = *decSz - outSz;
        ret = wc_AesCtsDecryptFinal(&cts->aes, dec + outSz, &tmpSz);
    }
    if (ret == 0)
        *decSz = outSz + tmpSz;

    wp11_AesFree(&cts->aes);
    session->init = 0;
    return ret;
}

/**
 * Decrypt more data with AES-CTS.
 *
 * @param  enc      [in]      Encrypted data.
 * @param  encSz    [in]      Length of encrypted data in bytes.
 * @param  dec      [in]      Buffer to hold decrypted data.
 * @param  decSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of decrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_AesCts_DecryptUpdate(unsigned char* enc, word32 encSz,
                              unsigned char* dec, word32* decSz,
                              WP11_Session* session)
{
    WP11_CtsParams* cts = &session->params.cts;

    return wc_AesCtsDecryptUpdate(&cts->aes, dec, decSz, enc, encSz);
}

/**
 * Finalize decryption with AES-CTS.
 * No decrypted data is returned as no check for padding is performed.
 *
 * @param  dec      [in]      Buffer to hold decrypted data.
 * @param  decSz    [in,out]  On in, length of buffer in bytes.
 *                            On out, length of decrypted data in bytes.
 * @param  session  [in]      Session object holding Aes object.
 * @return  0 on success.
 */
int WP11_AesCts_DecryptFinal(unsigned char* dec, word32* decSz,
                             WP11_Session* session)
{
    int ret = 0;
    WP11_CtsParams* cts = &session->params.cts;

    ret = wc_AesCtsDecryptFinal(&cts->aes, dec, decSz);
    /* A short buffer leaves the state untouched so the caller can retry. */
    if (ret != BUFFER_E) {
        wp11_AesFree(&cts->aes);
        session->init = 0;
    }

    return ret;
}
#endif /* HAVE_AESCTS */

#ifdef HAVE_AESCMAC
int WP11_Aes_Cmac_Init(WP11_Object* secret, WP11_Session* session,
        word32 sigLen)
{
    int ret;
    WP11_Cmac* cmac = &session->params.cmac;
    WP11_Data* key;

    if (sigLen > WC_CMAC_TAG_MAX_SZ || sigLen < WC_CMAC_TAG_MIN_SZ)
        return BAD_FUNC_ARG;
    WP11_Session_AbortOp(session);
    cmac->sigLen = (byte)sigLen;
    if (secret->lock != NULL)
        WP11_Lock_LockRO(secret->lock);
    key = secret->data.symmKey;
    ret = wp11_Object_KeyStateLocked(secret);
    if (ret == 0) {
        ret = wc_InitCmac_ex(&cmac->cmac, key->data, key->len, WC_CMAC_AES,
                             NULL, NULL, secret->devId);
    }
    if (secret->lock != NULL)
        WP11_Lock_UnlockRO(secret->lock);

    return ret;
}

/**
 * Return the length of a CMAC signature in bytes.
 *
 * @param  session  [in]  Session object.
 * @return  Length of CMAC signature in bytes.
 */
word32 WP11_Aes_Cmac_SigLen(WP11_Session* session)
{
    return session->params.cmac.sigLen;
}

int WP11_Aes_Cmac_Check_Len(CK_BYTE_PTR pSignature,
        CK_ULONG_PTR pulSignatureLen, WP11_Session* session)
{
    WP11_Cmac* cmac = &session->params.cmac;

    if (pSignature == NULL) {
        *pulSignatureLen = cmac->sigLen;
        return CKR_OK;
    }
    if (*pulSignatureLen < cmac->sigLen) {
        *pulSignatureLen = cmac->sigLen;
        return CKR_BUFFER_TOO_SMALL;
    }

    return CKR_OK;
}

int WP11_Aes_Cmac_Sign(unsigned char* data, word32 dataLen, unsigned char* sig,
        word32* sigLen, WP11_Session* session)
{
    int ret = 0;
    WP11_Cmac* cmac = &session->params.cmac;
    int doFree = 1;

    if (*sigLen < cmac->sigLen)
        return BAD_FUNC_ARG;
    *sigLen = (word32)cmac->sigLen;
    ret = wc_CmacUpdate(&cmac->cmac, data, dataLen);
    if (ret == 0) {
        ret = wc_CmacFinal(&cmac->cmac, sig, sigLen);
        doFree = 0;
    }
    if (doFree) {
#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3))
        (void)wc_CmacFree(&cmac->cmac);
#endif
    }
    session->init = 0;

    return ret;
}

int WP11_Aes_Cmac_Sign_Update(unsigned char* data, word32 dataLen,
        WP11_Session* session)
{
    WP11_Cmac* cmac = &session->params.cmac;

    return wc_CmacUpdate(&cmac->cmac, data, dataLen);
}

int WP11_Aes_Cmac_Sign_Final(unsigned char* sig, word32* sigLen,
        WP11_Session* session)
{
    int ret = 0;
    WP11_Cmac* cmac = &session->params.cmac;

    if (*sigLen < cmac->sigLen)
        return BAD_FUNC_ARG;
    *sigLen = (word32)cmac->sigLen;
    ret = wc_CmacFinal(&cmac->cmac, sig, sigLen);
    session->init = 0;

    return ret;
}

int WP11_Aes_Cmac_Verify(unsigned char* data, word32 dataLen,
        unsigned char* sig, word32 sigLen, int* stat, WP11_Session* session)
{
    byte resSig[WC_CMAC_TAG_MAX_SZ];
    word32 resSigLen = sigLen;
    int ret = 0;
    WP11_Cmac* cmac = &session->params.cmac;

    if (sigLen != (word32)cmac->sigLen || sigLen > sizeof(resSig))
        ret = BUFFER_E;
    if (ret == 0)
        ret = WP11_Aes_Cmac_Sign(data, dataLen, resSig, &resSigLen, session);
    if (ret == 0)
        *stat = resSigLen == sigLen && WP11_ConstantCompare(resSig, sig, sigLen);
    wc_ForceZero(resSig, sizeof(resSig));

    return ret;
}

int WP11_Aes_Cmac_Verify_Final(unsigned char* sig, word32 sigLen, int* stat,
        WP11_Session* session)
{
    int ret = 0;
    byte resSig[WC_CMAC_TAG_MAX_SZ];
    word32 resSigLen = sigLen;
    WP11_Cmac* cmac = &session->params.cmac;

    if (sigLen != (word32)cmac->sigLen || sigLen > sizeof(resSig))
        ret = BUFFER_E;
    if (ret == 0)
        ret = WP11_Aes_Cmac_Sign_Final(resSig, &resSigLen, session);
    if (ret == 0)
        *stat = resSigLen == sigLen && WP11_ConstantCompare(resSig, sig, sigLen);
    wc_ForceZero(resSig, sizeof(resSig));

    return ret;
}
#endif /* HAVE_AESCMAC */
#endif /* !NO_AES */

/**
 * Convert the Digest mechanism to a wolfCrypt hash type.
 *
 * @param  digestMech  [in]   Digest mechanism.
 * @param  hashType    [out]  Hash type.
 * @return  BAD_FUNC_ARG when mechanism is not supported.
 *          0 on success.
 */
static int wp11_digest_hash_type(CK_MECHANISM_TYPE digestMech, int* hashType)
{
    int ret = 0;

    switch (digestMech) {
        case CKM_MD5:
            *hashType = WC_HASH_TYPE_MD5;
            break;
        case CKM_SHA1:
            *hashType = WC_HASH_TYPE_SHA;
            break;
        case CKM_SHA224:
            *hashType = WC_HASH_TYPE_SHA224;
            break;
        case CKM_SHA256:
            *hashType = WC_HASH_TYPE_SHA256;
            break;
        case CKM_SHA384:
            *hashType = WC_HASH_TYPE_SHA384;
            break;
        case CKM_SHA512:
            *hashType = WC_HASH_TYPE_SHA512;
            break;
        case CKM_SHA3_224:
            *hashType = WC_HASH_TYPE_SHA3_224;
            break;
        case CKM_SHA3_256:
            *hashType = WC_HASH_TYPE_SHA3_256;
            break;
        case CKM_SHA3_384:
            *hashType = WC_HASH_TYPE_SHA3_384;
            break;
        case CKM_SHA3_512:
            *hashType = WC_HASH_TYPE_SHA3_512;
            break;
        default:
            ret = CKR_MECHANISM_INVALID;
            break;
    }

    return ret;
}


/**
 * Initialize the Digest operation
 *
 * @param mechanism   [in] Digest mechanism.
 * @param session     [in] Session object with the Digest object.
 * @return CKR_MECHANISM_INVALID when the mechanism is not supported.
 *         Other -ve value when initialization fails.
 *         0 on success.
 */
int WP11_Digest_Init(CK_MECHANISM_TYPE mechanism, WP11_Session* session)
{
    int ret = 0;
    int hashType = WC_HASH_TYPE_NONE;

    WP11_Digest* digest = &session->params.digest;

    ret = wp11_digest_hash_type(mechanism, &hashType);

    if (ret == 0) {
        WP11_Session_AbortOp(session);
        digest->hashType = (enum wc_HashType)hashType;
        digest->keyDigested = 0;
        /* The params union can still hold data of an ended operation. */
        wc_ForceZero(&digest->hash, sizeof(digest->hash));
        ret = wc_HashInit(&digest->hash, (enum wc_HashType)hashType);
    }

    return ret;
}

/**
* Update Digest operation with more data.
*
* @param  data     [in]  Data to be digested.
* @param  dataLen  [in]  Length of data in bytes.
* @param  session  [in]  Session object with the Digest object.
* @return  -ve on failure.
*          0 on success.
*/
int WP11_Digest_Update(unsigned char* data, word32 dataLen,
                       WP11_Session* session)
{
    int ret;
    WP11_Digest* digest = &session->params.digest;

    ret = wc_HashUpdate(&digest->hash, digest->hashType, data, dataLen);

    return ret;
}

/**
* Update Digest operation with secret key data.
*
* @param  key      [in]  Key to be digested.
* @param  session  [in]  Session object with the Digest object.
* @return  CKR_KEY_INDIGESTIBLE when the key is not a secret key value.
*          BAD_STATE_E when the key value is not decoded.
*          -ve on failure.
*          0 on success.
*/
int WP11_Digest_Key(WP11_Object* key, WP11_Session* session)
{
    int ret;
#ifndef WOLFPKCS11_NO_STORE
    WP11_Digest* digest = &session->params.digest;

    if (key->objClass != CKO_SECRET_KEY ||
            !WP11_KeyType_IsSecret(key->type) || key->data.symmKey == NULL) {
        return (int)CKR_KEY_INDIGESTIBLE;
    }
    if (key->lock != NULL) {
        WP11_Lock_LockRO(key->lock);
    }
    ret = wp11_Object_KeyStateLocked(key);
    if (ret == 0) {
        ret = wc_HashUpdate(&digest->hash, digest->hashType,
                            key->data.symmKey->data, key->data.symmKey->len);
        /* A hash context holding key bytes must not leave the token. */
        if (ret == 0)
            digest->keyDigested = 1;
    }
    if (key->lock != NULL) {
        WP11_Lock_UnlockRO(key->lock);
    }
#else
    (void) session;
    (void) key;
    ret = CKR_FUNCTION_NOT_SUPPORTED;
#endif
    return ret;
}

/**
 * Finalize the Digest operation and get output.
 *
 * @param  data     [in]       Output data.
 * @param  dataLen  [in, out]  Length of data in bytes.
 * @param  session  [in]       Session object with the Digest object.
 * @return  -ve on failure.
 *          0 on success.
 */
int WP11_Digest_Final(unsigned char* data, word32* dataLen,
                      WP11_Session* session)
{
    int ret;
    int blockLen;
    WP11_Digest* digest = &session->params.digest;

    blockLen = wc_HashGetDigestSize(digest->hashType);

    /* If a NULL is provided, callee wants the expected output length only */
    if (data == NULL) {
        *dataLen = blockLen;
        return CKR_OK;
    }

    if (*dataLen < (word32)blockLen) {
        *dataLen = (word32)blockLen;
        return BUFFER_E;
    }

    ret = wc_HashFinal(&digest->hash, digest->hashType, data);
    *dataLen = blockLen;
    wc_HashFree(&digest->hash, digest->hashType);
    wc_ForceZero(&digest->hash, sizeof(digest->hash));
    digest->keyDigested = 0;

    return ret;
}

/**
 * Single Digest operation.
 *
 * @param  data        [in]       Input data to be digested.
 * @param  dataLen     [in]       Length of data in bytes.
 * @param  dataOut     [in]       Output data.
 * @param  dataOutLen  [in, out]  Lenget of dataOut in bytes.
 * @param  session     [in]       Session object with the Digest object.
 * @return  -ve on failure.
 *          0 on success.
 */

int WP11_Digest_Single(unsigned char* data, word32 dataLen,
                       unsigned char* dataOut, word32* dataOutLen,
                       WP11_Session* session)
{
    int ret;
    int blockLen;
    WP11_Digest* digest = &session->params.digest;

    blockLen = wc_HashGetDigestSize(digest->hashType);
    if (blockLen < 0) {
        wc_HashFree(&digest->hash, digest->hashType);
        wc_ForceZero(&digest->hash, sizeof(digest->hash));
        session->init = 0;
        return CKR_FUNCTION_FAILED;
    }

    if (dataOut == NULL) {
        *dataOutLen = (word32)blockLen;
        return CKR_OK;
    }
    if (*dataOutLen < (word32)blockLen) {
        *dataOutLen = (word32)blockLen;
        return BUFFER_E;
    }
    ret = wc_Hash(digest->hashType, data, dataLen, dataOut, *dataOutLen);
    *dataOutLen = (word32)blockLen;

    wc_HashFree(&digest->hash, digest->hashType);
    wc_ForceZero(&digest->hash, sizeof(digest->hash));
    digest->keyDigested = 0;

    return ret;
}

#ifndef NO_HMAC
int WP11_PBKDF2(byte* output, const byte* passwd, int pLen,
    const byte* salt, int sLen, int iterations, int kLen, int hashType,
    WP11_Session* session)
{
    int ret;

    PRIVATE_KEY_UNLOCK();
    ret = wc_PBKDF2_ex(output, passwd, pLen, salt, sLen, iterations, kLen,
        hashType, NULL, session->devId);
    PRIVATE_KEY_LOCK();
    return ret;
}
#endif

int WP11_PKCS12_PBKDF(byte* output, const byte* passwd, int pLen,
    const byte* salt, int sLen, int iterations, int kLen, int hashType)
{
    /* For PKCS#12 MAC key derivation, purpose should be 3 */
    return wc_PKCS12_PBKDF(output, passwd, pLen, salt, sLen, iterations,
        kLen, hashType, 3);
}

#ifndef NO_HMAC
/**
 * Return the length of a signature in bytes.
 *
 * @param  session  [in]  Session object.
 * @return  Length of HMAC signature in bytes.
 */
int WP11_Hmac_SigLen(WP11_Session* session)
{
    WP11_Hmac* hmac = &session->params.hmac;

    return hmac->hmacSz;
}

/**
 * Convert the HMAC mechanism to a wolfCrypt hash type.
 *
 * @param  hmacMech  [in]   HMAC mechanism.
 * @param  hashType  [out]  Hash type.
 * @return  BAD_FUNC_ARG when mechanism is not supported.
 *          0 on success.
 */
static int wp11_hmac_hash_type(CK_MECHANISM_TYPE hmacMech, int* hashType)
{
    int ret = 0;

    switch (hmacMech) {
        case CKM_MD5_HMAC:
            *hashType = WC_MD5;
            break;
        case CKM_SHA1_HMAC:
            *hashType = WC_SHA;
            break;
        case CKM_SHA224_HMAC:
            *hashType = WC_SHA224;
            break;
        case CKM_SHA256_HMAC:
            *hashType = WC_SHA256;
            break;
        case CKM_SHA384_HMAC:
            *hashType = WC_SHA384;
            break;
        case CKM_SHA512_HMAC:
            *hashType = WC_SHA512;
            break;
        case CKM_SHA3_224_HMAC:
            *hashType = WC_SHA3_224;
            break;
        case CKM_SHA3_256_HMAC:
            *hashType = WC_SHA3_256;
            break;
        case CKM_SHA3_384_HMAC:
            *hashType = WC_SHA3_384;
            break;
        case CKM_SHA3_512_HMAC:
            *hashType = WC_SHA3_512;
            break;
        default:
            ret = BAD_FUNC_ARG;
            break;
    }

    return ret;
}

/**
 * Initialize the HMAC operation.
 *
 * @param  mechanism  [in]  HMAC mechanism.
 * @param  secret     [in]  Secret key object.
 * @param  session    [in]  Session object with the Hmac object.
 * @return  BAD_FUNC_ARG when the mechanism is not supported.
 *          Other -ve value when hashing PIN fails.
 *          0 on success.
 */
int WP11_Hmac_Init(CK_MECHANISM_TYPE mechanism, WP11_Object* secret,
                   WP11_Session* session, CK_ULONG digestSize)
{
    int ret;
    int hashType = WC_HASH_TYPE_NONE;
    WP11_Hmac* hmac = &session->params.hmac;
    WP11_Data* key;

    ret = wp11_hmac_hash_type(mechanism, &hashType);
    if (ret == 0 && digestSize != 0 &&
            (CK_ULONG)wc_HmacSizeByType(hashType) != digestSize)
        ret = BAD_FUNC_ARG;
    if (ret == 0) {
        WP11_Session_AbortOp(session);
        hmac->hmacSz = wc_HmacSizeByType(hashType);
        if (secret->lock != NULL)
            WP11_Lock_LockRO(secret->lock);
        ret = wc_HmacInit(&hmac->hmac, NULL, secret->devId);
        if (ret == 0) {
            key = secret->data.symmKey;
            ret = wp11_Object_KeyStateLocked(secret);
            if (ret == 0)
                ret = wc_HmacSetKey(&hmac->hmac, hashType, key->data,
                    key->len);
            if (ret != 0)
                wc_HmacFree(&hmac->hmac);
        }
        if (secret->lock != NULL)
            WP11_Lock_UnlockRO(secret->lock);
    }

    return ret;
}

/**
 * Sign the data using HMAC.
 *
 * @param  data     [in]      Data to sign.
 * @param  dataLen  [in]      Length of data in bytes.
 * @param  sig      [in]      Buffer to hold signature.
 * @param  sigLen   [in,out]  On in, the length of the buffer in bytes.
 *                            On out, the length of the signature in bytes.
 * @param  session  [in]      Session object with the Hmac object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_Hmac_Sign(unsigned char* data, word32 dataLen, unsigned char* sig,
                   word32* sigLen, WP11_Session* session)
{
    int ret = 0;
    WP11_Hmac* hmac = &session->params.hmac;

    if (*sigLen < hmac->hmacSz)
        ret = BUFFER_E;
    if (ret == 0)
        ret = wc_HmacUpdate(&hmac->hmac, data, dataLen);
    if (ret == 0)
        ret = wc_HmacFinal(&hmac->hmac, sig);
    if (ret == 0)
        *sigLen = hmac->hmacSz;
    wc_HmacFree(&hmac->hmac);
    session->init = 0;

    return ret;
}

/**
 * Verify the data using HMAC.
 *
 * @param  data     [in]   Data to verify.
 * @param  dataLen  [in]   Length of data in bytes.
 * @param  sig      [in]   Signature data.
 * @param  sigLen   [in]   Length of the signature in bytes.
 * @param  stat     [out]  Status of verification. 1 on success, otherwise 0.
 * @param  session  [in]   Session object with the Hmac object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_Hmac_Verify(unsigned char* sig, word32 sigLen, unsigned char* data,
                     word32 dataLen, int* stat, WP11_Session* session)
{
    int ret = 0;
    unsigned char genSig[WC_MAX_DIGEST_SIZE];
    word32 genSigLen = sizeof(genSig);

    if (ret == 0)
        ret = WP11_Hmac_Sign(data, dataLen, genSig, &genSigLen, session);
    if (ret == 0)
        *stat = genSigLen == sigLen && WP11_ConstantCompare(sig, genSig, sigLen);
    wc_ForceZero(genSig, sizeof(genSig));

    return ret;
}

/**
 * Update HMAC sign/verify operation with more data.
 *
 * @param  data     [in]  Data to sign.
 * @param  dataLen  [in]  Length of data in bytes.
 * @param  session  [in]  Session object with the Hmac object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_Hmac_Update(unsigned char* data, word32 dataLen, WP11_Session* session)
{
    int ret;
    WP11_Hmac* hmac = &session->params.hmac;

    ret = wc_HmacUpdate(&hmac->hmac, data, dataLen);

    return ret;
}

/**
 * Finalize HMAC signing.
 *
 * @param  sig      [in]      Buffer to hold signature.
 * @param  sigLen   [in,out]  On in, the length of the buffer in bytes.
 *                            On out, the length of the signature in bytes.
 * @param  session  [in]      Session object with the Hmac object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_Hmac_SignFinal(unsigned char* sig, word32* sigLen,
                        WP11_Session* session)
{
    int ret = 0;
    WP11_Hmac* hmac = &session->params.hmac;

    if (*sigLen < hmac->hmacSz)
        ret = BUFFER_E;
    if (ret == 0)
        ret = wc_HmacFinal(&hmac->hmac, sig);
    if (ret == 0)
        *sigLen = hmac->hmacSz;
    wc_HmacFree(&hmac->hmac);
    session->init = 0;

    return ret;
}

/**
 * Verify the data using HMAC.
 *
 * @param  sig      [in]   Signature data.
 * @param  sigLen   [in]   Length of the signature in bytes.
 * @param  stat     [out]  Status of verification. 1 on success, otherwise 0.
 * @param  session  [in]   Session object with the Hmac object.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_Hmac_VerifyFinal(unsigned char* sig, word32 sigLen, int* stat,
                          WP11_Session* session)
{
    int ret;
    unsigned char genSig[WC_MAX_DIGEST_SIZE];
    word32 genSigLen = sizeof(genSig);

    ret = WP11_Hmac_SignFinal(genSig, &genSigLen, session);
    if (ret == 0)
        *stat = genSigLen == sigLen && WP11_ConstantCompare(sig, genSig, sigLen);
    wc_ForceZero(genSig, sizeof(genSig));

    return ret;
}
#endif /* !NO_HMAC */

#ifdef WOLFSSL_HAVE_PRF
int WP11_TLS_MAC_init(unsigned long hashType, unsigned long macLen, byte server,
                      CK_OBJECT_HANDLE hKey, WP11_Session *session)
{
    int ret = 0;
    WP11_TlsMacParams *mac = &session->params.tlsMac;

    if (hashType != CKM_TLS_PRF && MechToMac(hashType) == no_mac)
        return BAD_FUNC_ARG;
    WP11_Session_AbortOp(session);
    /* Multi-part data from an earlier operation must not carry over. */
    WP11_Session_FreeData(session);
    XMEMSET(mac, 0, sizeof(*mac));
    if (hashType == CKM_TLS_PRF) {
        mac->isTlsPrf = 1;
    }
    else {
        if ((mac->mac = MechToMac(hashType)) == no_mac)
            return BAD_FUNC_ARG;
    }
    mac->server = server;
    mac->macSz = (word32)macLen;
    mac->key = hKey;


    return ret;
}


word32 WP11_TLS_MAC_get_len(WP11_Session *session)
{
    WP11_TlsMacParams *mac = &session->params.tlsMac;

    return mac->macSz;
}

int WP11_TLS_MAC_sign(byte* data, word32 dataLen, byte* sig, word32* sigLen,
                      WP11_Session *session)
{
    int ret = 0;
    WP11_TlsMacParams *mac = &session->params.tlsMac;
    const byte* label = (const byte*)(mac->server ?
            "server finished" : "client finished");
    WP11_Data* key = NULL;
    WP11_Object* secret = NULL;
    word32 outLen = 0;

    if (mac->macSz > *sigLen)
        return BAD_FUNC_ARG;

    ret = WP11_Object_Find(session, mac->key, &secret);
    if (ret != 0)
        return BAD_FUNC_ARG;
    if (secret->type != CKK_GENERIC_SECRET)
        return BAD_FUNC_ARG;

    if (secret->lock != NULL)
        WP11_Lock_LockRO(secret->lock);
    key = secret->data.symmKey;
    ret = wp11_Object_KeyStateLocked(secret);

    PRIVATE_KEY_UNLOCK();
    if (ret == 0 && mac->isTlsPrf) {
        outLen = mac->macSz;
        ret = wc_PRF_TLSv1(sig, outLen, key->data, key->len, label, 15,
                data, dataLen, NULL, secret->devId);
    }
    else if (ret == 0) {
        /* Use maximum requested size if MAC size is unspecified */
        if (mac->macSz == 0)
            outLen = *sigLen;
        else
            outLen = mac->macSz;
        ret = wc_PRF_TLS(sig, outLen, key->data, key->len, label, 15,
                data, dataLen, 1, mac->mac, NULL, secret->devId);
    }
    PRIVATE_KEY_LOCK();

    if (secret->lock != NULL)
        WP11_Lock_UnlockRO(secret->lock);

    if (ret == 0)
        *sigLen = outLen;

    session->init = 0;
    return ret;
}

int WP11_TLS_MAC_verify(byte* data, word32 dataLen, byte* sig, word32 sigLen,
        int* stat, WP11_Session *session)
{
    int ret = 0;
    byte* genSig;
    word32 genSigLen = sigLen;
    WP11_TlsMacParams *mac = &session->params.tlsMac;

    /* An unspecified MAC length takes the length of the signature. */
    if (mac->macSz != 0 && sigLen != mac->macSz)
        return BUFFER_E;

    genSig = (byte*)XMALLOC(genSigLen, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (genSig == NULL)
        return MEMORY_E;

    ret = WP11_TLS_MAC_sign(data, dataLen, genSig, &genSigLen, session);
    if (ret == 0) {
        *stat = genSigLen == sigLen
                && WP11_ConstantCompare(sig, genSig, sigLen);
    }

    wc_ForceZero(genSig, sigLen);
    XFREE(genSig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    session->init = 0;
    return ret;
}
#endif /* WOLFSSL_HAVE_PRF */

#ifdef DEBUG_WOLFPKCS11
static int wp11_seedRandomFail = 0;

/**
 * Test hook: make the next RNG instantiation in C_SeedRandom fail.
 *
 * @param  fail  [in]  Non-zero to fail the next instantiation.
 */
WP11_API void WP11_Test_FailSeedRandom(int fail)
{
    wp11_seedRandomFail = fail;
}
#endif

/**
 * Seed the random number generator of the token in the slot.
 *
 * @param  slot     [in]  Slot object with token that has random number
 *                        generator.
 * @param  seed     [in]  Seed data.
 * @param  seedLen  [in]  Length of seed data.
 * @return  -ve on encryption failure.
 *          0 on success.
 */
int WP11_Slot_SeedRandom(WP11_Slot* slot, unsigned char* seed, int seedLen)
{
    int ret;
    int rngRet;

    WP11_Lock_LockRW(&slot->token.rngLock);
    wc_FreeRng(&slot->token.rng);
    ret = wc_InitRngNonce_ex(&slot->token.rng, seed, seedLen, NULL,
                                                                 INVALID_DEVID);
#ifdef DEBUG_WOLFPKCS11
    if (ret == 0 && wp11_seedRandomFail) {
        wp11_seedRandomFail = 0;
        wc_FreeRng(&slot->token.rng);
        ret = RNG_FAILURE_E;
    }
#endif
    if (ret != 0) {
        /* Leave the slot with a working generator. */
        rngRet = Rng_New(&globalRandom, &globalLock, &slot->token.rng);
        if (rngRet != 0)
            ret = rngRet;
    }
    WP11_Lock_UnlockRW(&slot->token.rngLock);

    return ret;
}

/**
 * Generate random data using random number generator of the token in the slot.
 *
 * @param  slot  [in]  Slot object with token that has random number generator.
 * @param  data  [in]  Buffer to hold random data.
 * @param  len   [in]  Amount of random data to generate in bytes.
 */
int WP11_Slot_GenerateRandom(WP11_Slot* slot, unsigned char* data, int len)
{
    int ret;

    WP11_Lock_LockRW(&slot->token.rngLock);
    ret = wc_RNG_GenerateBlock(&slot->token.rng, data, len);
    WP11_Lock_UnlockRW(&slot->token.rngLock);

    return ret;
}

#ifndef WOLFPKCS11_NO_DIGEST_STATE
#if defined(LIBWOLFSSL_VERSION_HEX) && LIBWOLFSSL_VERSION_HEX < 0x05007004
    typedef wc_HashAlg WP11_Hashes;
    #define WP11_HASHES(h)      (h)
#else
    typedef wc_Hashes WP11_Hashes;
    #define WP11_HASHES(h)      (&(h)->alg)
#endif

/* Saved digest operation: chaining value, unprocessed input and length. */
typedef struct WP11_DigestState {
    word64 loLen;
    word64 hiLen;
    word32 buffLen;
    byte   digest[64];
    byte   buffer[128];
} WP11_DigestState;

#define WP11_DIGEST_STATE_SAVE(c, st)                                         \
    do {                                                                      \
        (void)sizeof(char[(sizeof((c).digest) <= sizeof((st)->digest) &&      \
                           sizeof((c).buffer) <= sizeof((st)->buffer)) ?      \
                          1 : -1]);                                           \
        XMEMCPY((st)->digest, (c).digest, sizeof((c).digest));                \
        if ((c).buffLen < sizeof((c).buffer))                                 \
            XMEMCPY((st)->buffer, (c).buffer, (c).buffLen);                   \
        (st)->buffLen = (c).buffLen;                                          \
        (st)->loLen = (c).loLen;                                              \
        (st)->hiLen = (c).hiLen;                                              \
    } while (0)

/* Valid when buffLen is inside the block and the lengths fit the hash. */
#define WP11_DIGEST_STATE_VALID(type, st)                                     \
    ((st)->buffLen < sizeof(((type*)0)->buffer) &&                            \
     (sizeof(((type*)0)->loLen) == sizeof(word64) ||                          \
      (((st)->loLen | (st)->hiLen) >> 32) == 0))

#define WP11_DIGEST_STATE_LOAD(c, st, lenType)                                \
    do {                                                                      \
        XMEMCPY((c).digest, (st)->digest, sizeof((c).digest));                \
        XMEMCPY((c).buffer, (st)->buffer, sizeof((c).buffer));                \
        (c).buffLen = (st)->buffLen;                                          \
        (c).loLen = (lenType)(st)->loLen;                                     \
        (c).hiLen = (lenType)(st)->hiLen;                                     \
    } while (0)

/**
 * Save the resumable fields of a hash.
 *
 * @param  mechanism  [in]   Digest mechanism.
 * @param  hash       [in]   Hash of the operation.
 * @param  state      [out]  Saved digest state.
 * @return  CKR_STATE_UNSAVEABLE when the mechanism is not supported.
 *          CKR_OK on success.
 */
static int wp11_digest_state_save(CK_MECHANISM_TYPE mechanism,
                                  WP11_Hashes* hash, WP11_DigestState* state)
{
    int ret = CKR_OK;

    XMEMSET(state, 0, sizeof(*state));
    switch (mechanism) {
#ifndef NO_MD5
        case CKM_MD5:
            WP11_DIGEST_STATE_SAVE(hash->md5, state);
            break;
#endif
#ifndef NO_SHA
        case CKM_SHA1:
            WP11_DIGEST_STATE_SAVE(hash->sha, state);
            break;
#endif
#ifdef WOLFSSL_SHA224
        case CKM_SHA224:
            WP11_DIGEST_STATE_SAVE(hash->sha224, state);
            break;
#endif
#ifndef NO_SHA256
        case CKM_SHA256:
            WP11_DIGEST_STATE_SAVE(hash->sha256, state);
            break;
#endif
#ifdef WOLFSSL_SHA384
        case CKM_SHA384:
            WP11_DIGEST_STATE_SAVE(hash->sha384, state);
            break;
#endif
#ifdef WOLFSSL_SHA512
        case CKM_SHA512:
            WP11_DIGEST_STATE_SAVE(hash->sha512, state);
            break;
#endif
        default:
            ret = CKR_STATE_UNSAVEABLE;
            break;
    }

    return ret;
}

/**
 * Check that a saved digest state can be loaded into its hash.
 *
 * @param  mechanism  [in]  Digest mechanism.
 * @param  state      [in]  Saved digest state.
 * @return  CKR_SAVED_STATE_INVALID when the mechanism is not supported, the
 *          buffered length is not inside a block or the lengths do not fit.
 *          CKR_OK on success.
 */
static int wp11_digest_state_check(CK_MECHANISM_TYPE mechanism,
                                   const WP11_DigestState* state)
{
    int valid = 0;

    switch (mechanism) {
#ifndef NO_MD5
        case CKM_MD5:
            valid = WP11_DIGEST_STATE_VALID(wc_Md5, state);
            break;
#endif
#ifndef NO_SHA
        case CKM_SHA1:
            valid = WP11_DIGEST_STATE_VALID(wc_Sha, state);
            break;
#endif
#ifdef WOLFSSL_SHA224
        case CKM_SHA224:
            valid = WP11_DIGEST_STATE_VALID(wc_Sha224, state);
            break;
#endif
#ifndef NO_SHA256
        case CKM_SHA256:
            valid = WP11_DIGEST_STATE_VALID(wc_Sha256, state);
            break;
#endif
#ifdef WOLFSSL_SHA384
        case CKM_SHA384:
            valid = WP11_DIGEST_STATE_VALID(wc_Sha384, state);
            break;
#endif
#ifdef WOLFSSL_SHA512
        case CKM_SHA512:
            valid = WP11_DIGEST_STATE_VALID(wc_Sha512, state);
            break;
#endif
        default:
            break;
    }

    return valid ? CKR_OK : CKR_SAVED_STATE_INVALID;
}

/**
 * Load a checked saved digest state into a hash.
 *
 * @param  mechanism  [in]   Digest mechanism.
 * @param  state      [in]   Saved digest state.
 * @param  hash       [out]  Hash to load the state into.
 * @return  CKR_SAVED_STATE_INVALID when the mechanism is not supported.
 *          CKR_OK on success.
 */
static int wp11_digest_state_load(CK_MECHANISM_TYPE mechanism,
                                  const WP11_DigestState* state,
                                  WP11_Hashes* hash)
{
    int ret = CKR_OK;

    switch (mechanism) {
#ifndef NO_MD5
        case CKM_MD5:
            WP11_DIGEST_STATE_LOAD(hash->md5, state, word32);
            break;
#endif
#ifndef NO_SHA
        case CKM_SHA1:
            WP11_DIGEST_STATE_LOAD(hash->sha, state, word32);
            break;
#endif
#ifdef WOLFSSL_SHA224
        case CKM_SHA224:
            WP11_DIGEST_STATE_LOAD(hash->sha224, state, word32);
            break;
#endif
#ifndef NO_SHA256
        case CKM_SHA256:
            WP11_DIGEST_STATE_LOAD(hash->sha256, state, word32);
            break;
#endif
#ifdef WOLFSSL_SHA384
        case CKM_SHA384:
            WP11_DIGEST_STATE_LOAD(hash->sha384, state, word64);
            break;
#endif
#ifdef WOLFSSL_SHA512
        case CKM_SHA512:
            WP11_DIGEST_STATE_LOAD(hash->sha512, state, word64);
            break;
#endif
        default:
            ret = CKR_SAVED_STATE_INVALID;
            break;
    }

    return ret;
}

/**
 * Get the digest of the data hashed so far without ending the operation.
 *
 * @param  mechanism  [in]   Digest mechanism.
 * @param  hash       [in]   Hash of the operation.
 * @param  out        [out]  Buffer of WC_MAX_DIGEST_SIZE bytes.
 * @return  BAD_FUNC_ARG when the mechanism is not supported.
 *          Other -ve value on hash failure.
 *          0 on success.
 */
static int wp11_digest_get_hash(CK_MECHANISM_TYPE mechanism,
                                WP11_Hashes* hash, byte* out)
{
    int ret;

    switch (mechanism) {
#ifndef NO_MD5
        case CKM_MD5:
            ret = wc_Md5GetHash(&hash->md5, out);
            break;
#endif
#ifndef NO_SHA
        case CKM_SHA1:
            ret = wc_ShaGetHash(&hash->sha, out);
            break;
#endif
#ifdef WOLFSSL_SHA224
        case CKM_SHA224:
            ret = wc_Sha224GetHash(&hash->sha224, out);
            break;
#endif
#ifndef NO_SHA256
        case CKM_SHA256:
            ret = wc_Sha256GetHash(&hash->sha256, out);
            break;
#endif
#ifdef WOLFSSL_SHA384
        case CKM_SHA384:
            ret = wc_Sha384GetHash(&hash->sha384, out);
            break;
#endif
#ifdef WOLFSSL_SHA512
        case CKM_SHA512:
            ret = wc_Sha512GetHash(&hash->sha512, out);
            break;
#endif
        default:
            ret = BAD_FUNC_ARG;
            break;
    }

    return ret;
}

/**
 * Save the digest operation of the session and check that it restores.
 *
 * @param  session  [in]   Session object with an active digest operation.
 * @param  state    [out]  Saved digest state.
 * @return  CKR_STATE_UNSAVEABLE when the state is not held in the saved fields.
 *          CKR_HOST_MEMORY when allocating a hash fails.
 *          CKR_FUNCTION_FAILED on hash failure.
 *          CKR_OK on success.
 */
static int wp11_digest_state_export(WP11_Session* session,
                                    WP11_DigestState* state)
{
    int ret;
    int hashRet = 0;
    int digestSz;
    enum wc_HashType hashType = session->params.digest.hashType;
    WP11_Hashes* live = WP11_HASHES(&session->params.digest.hash);
    wc_HashAlg check;
    byte want[WC_MAX_DIGEST_SIZE];
    byte got[WC_MAX_DIGEST_SIZE];

    ret = wp11_digest_state_save(session->mechanism, live, state);
    if (ret == CKR_OK && wp11_digest_state_check(session->mechanism,
                                                 state) != CKR_OK) {
        ret = CKR_STATE_UNSAVEABLE;
    }
    if (ret != CKR_OK) {
        wc_ForceZero(state, sizeof(*state));
        return ret;
    }

    ret = wc_HashInit(&check, hashType);
    if (ret != 0) {
        wc_ForceZero(state, sizeof(*state));
        return (ret == MEMORY_E) ? CKR_HOST_MEMORY : CKR_FUNCTION_FAILED;
    }
    ret = wp11_digest_state_load(session->mechanism, state,
                                 WP11_HASHES(&check));
    if (ret == CKR_OK) {
        hashRet = wp11_digest_get_hash(session->mechanism,
                                       WP11_HASHES(&check), got);
    }
    if (ret == CKR_OK && hashRet == 0) {
        hashRet = wp11_digest_get_hash(session->mechanism, live, want);
    }
    if (ret == CKR_OK && hashRet != 0)
        ret = (hashRet == MEMORY_E) ? CKR_HOST_MEMORY : CKR_FUNCTION_FAILED;
    if (ret == CKR_OK) {
        digestSz = wc_HashGetDigestSize(hashType);
        if (digestSz <= 0 || digestSz > (int)sizeof(want))
            ret = CKR_FUNCTION_FAILED;
        else if (XMEMCMP(got, want, (size_t)digestSz) != 0)
            ret = CKR_STATE_UNSAVEABLE;
    }
    (void)wc_HashFree(&check, hashType);
    wc_ForceZero(&check, sizeof(check));
    wc_ForceZero(want, sizeof(want));
    wc_ForceZero(got, sizeof(got));
    if (ret != CKR_OK)
        wc_ForceZero(state, sizeof(*state));

    return ret;
}
#endif /* !WOLFPKCS11_NO_DIGEST_STATE */

/**
 * Serialize the digest operation of the session.
 *
 * @param  session       [in]      Session object.
 * @param  stateData     [in]      Buffer to hold the state. May be NULL.
 * @param  stateDataLen  [in,out]  On in, length of buffer in bytes.
 *                                 On out, length of the state in bytes.
 * @return  CKR_OPERATION_NOT_INITIALIZED when no operation is active.
 *          CKR_STATE_UNSAVEABLE when the operation cannot be saved.
 *          CKR_BUFFER_TOO_SMALL when the buffer is too small.
 *          CKR_HOST_MEMORY when allocating a hash fails.
 *          CKR_FUNCTION_FAILED on hash failure.
 *          CKR_OK on success.
 */
int WP11_GetOperationState(WP11_Session* session, unsigned char* stateData,
                           unsigned long* stateDataLen)
{
#ifndef WOLFPKCS11_NO_DIGEST_STATE
    unsigned long bufferAvailable = *stateDataLen;
    int ret;
    WP11_DigestState state;
#endif

    if (session->init == 0)
        return CKR_OPERATION_NOT_INITIALIZED;
    if (!WP11_Session_IsOpInitialized(session, WP11_INIT_DIGEST))
        return CKR_STATE_UNSAVEABLE;
    /* The saved hash context would carry the bytes of a digested key. */
    if (session->params.digest.keyDigested)
        return CKR_STATE_UNSAVEABLE;

#ifdef WOLFPKCS11_NO_DIGEST_STATE
    (void)stateData;
    (void)stateDataLen;
    return CKR_STATE_UNSAVEABLE;
#else
    ret = wp11_digest_state_export(session, &state);
    if (ret != CKR_OK)
        return ret;

    *stateDataLen = sizeof(session->mechanism) + sizeof(state) + 1;
    if (stateData == NULL)
        ret = CKR_OK;
    else if (bufferAvailable < *stateDataLen)
        ret = CKR_BUFFER_TOO_SMALL;
    else {
        XMEMCPY(stateData, &session->mechanism, sizeof(session->mechanism));
        XMEMCPY(stateData + sizeof(session->mechanism), &state, sizeof(state));
        stateData[sizeof(session->mechanism) + sizeof(state)] =
            session->opUpdated;
    }
    wc_ForceZero(&state, sizeof(state));

    return ret;
#endif
}

/**
 * Restore a serialized digest operation into the session.
 *
 * @param  session       [in]  Session object.
 * @param  stateData     [in]  Serialized state.
 * @param  stateDataLen  [in]  Length of the state in bytes.
 * @return  CKR_SAVED_STATE_INVALID when the state is not valid.
 *          CKR_HOST_MEMORY when allocating the hash fails.
 *          CKR_FUNCTION_FAILED on hash failure.
 *          CKR_OK on success.
 */
int WP11_SetOperationState(WP11_Session* session, unsigned char* stateData,
                           unsigned long stateDataLen)
{
#ifdef WOLFPKCS11_NO_DIGEST_STATE
    (void)session;
    (void)stateData;
    (void)stateDataLen;
    return CKR_SAVED_STATE_INVALID;
#else
    int ret;
    byte updated = 1;
    CK_MECHANISM_TYPE mechanism;
    WP11_DigestState state;
    unsigned long baseLen = (unsigned long)(sizeof(mechanism) + sizeof(state));

    if (stateDataLen != baseLen && stateDataLen != baseLen + 1)
        return CKR_SAVED_STATE_INVALID;
    XMEMCPY(&mechanism, stateData, sizeof(mechanism));
    XMEMCPY(&state, stateData + sizeof(mechanism), sizeof(state));
    if (stateDataLen > baseLen)
        updated = stateData[baseLen];

    ret = wp11_digest_state_check(mechanism, &state);
    if (ret == CKR_OK && (updated > 1 || (updated == 0 &&
            (state.loLen | state.hiLen | state.buffLen) != 0))) {
        ret = CKR_SAVED_STATE_INVALID;
    }
    if (ret == CKR_OK) {
        /* The saved state is valid: replace the current operation. */
        ret = WP11_Digest_Init(mechanism, session);
        if (ret != 0)
            ret = (ret == MEMORY_E) ? CKR_HOST_MEMORY : CKR_FUNCTION_FAILED;
    }
    if (ret == CKR_OK) {
        session->mechanism = mechanism;
        WP11_Session_SetOpInitialized(session, WP11_INIT_DIGEST);
        if (updated)
            WP11_Session_SetOpUpdated(session);
        ret = wp11_digest_state_load(mechanism, &state,
                                     WP11_HASHES(&session->params.digest.hash));
    }
    wc_ForceZero(&state, sizeof(state));

    return ret;
#endif
}
