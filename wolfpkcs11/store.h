/* store.h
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

#ifndef WOLFPKCS11_STORE
#define WOLFPKCS11_STORE

#include <wolfpkcs11/pkcs11.h>

#define WOLFPKCS11_STORE_TOKEN          0x00
#define WOLFPKCS11_STORE_OBJECT         0x01
#define WOLFPKCS11_STORE_SYMMKEY        0x02
#define WOLFPKCS11_STORE_RSAKEY_PRIV    0x03
#define WOLFPKCS11_STORE_RSAKEY_PUB     0x04
#define WOLFPKCS11_STORE_ECCKEY_PRIV    0x05
#define WOLFPKCS11_STORE_ECCKEY_PUB     0x06
#define WOLFPKCS11_STORE_DHKEY_PRIV     0x07
#define WOLFPKCS11_STORE_DHKEY_PUB      0x08
#define WOLFPKCS11_STORE_CERT           0x09
#define WOLFPKCS11_STORE_TRUST          0x0A
#define WOLFPKCS11_STORE_DATA           0x0B
#define WOLFPKCS11_STORE_MLDSAKEY_PRIV  0x0C
#define WOLFPKCS11_STORE_MLDSAKEY_PUB   0x0D
#define WOLFPKCS11_STORE_MLKEMKEY_PRIV  0x0E
#define WOLFPKCS11_STORE_MLKEMKEY_PUB   0x0F
#define WOLFPKCS11_STORE_HSSKEY_PRIV    0x10
#define WOLFPKCS11_STORE_HSSKEY_PUB     0x11
#define WOLFPKCS11_STORE_XMSSKEY_PRIV   0x12
#define WOLFPKCS11_STORE_XMSSKEY_PUB    0x13

/*
 * Opens access to location to read/write token data.
 *
 * @param [in]   type   Type of data to be stored. See WOLFPKCS11_STORE_* above.
 * @param [in]   id1    Numeric identifier 1.
 * @param [in]   id2    Numeric identifier 2.
 * @param [in]   read   1 when opening for read and 0 for write.
 * @param [out]  store  Return pointer to context data.
 * @return  0 on success.
 * @return  -4 when data not available.
 * @return  -5 when opening for write and there is no room for a new record.
 * @return  Other value to indicate failure.
 *
 * With a custom store (WOLFPKCS11_CUSTOM_STORE), any failure to open for
 * writing, -4 included, fails the operation that writes. Only after a -5 does
 * destroying an object make room for the one that replaces it and try again.
 *
 * A custom store writes one record at a time. To keep the stored token loadable
 * when one of them fails, wolfPKCS11 relies on the following:
 *  - writing a record that exists needs no room for a new one,
 *  - removing a record frees its room at once,
 *  - an open for write that fails for lack of room leaves nothing behind.
 */
WP11_LOCAL int wolfPKCS11_Store_Open(int type, CK_ULONG id1, CK_ULONG id2, int read,
    void** store);


/*
 * Removes stored data from the specified location.
 *
 * @param [in]  type   Type of data to be removed. See WOLFPKCS11_STORE_* above.
 * @param [in]  id1    Numeric identifier 1.
 * @param [in]  id2    Numeric identifier 2.
 * @return  0 on success.
 * @return  -4 when data not available.
 * @return  Other value to indicate failure.
 */
WP11_LOCAL int wolfPKCS11_Store_Remove(int type, CK_ULONG id1, CK_ULONG id2);

/*
 * Opens access to location to read/write token data.
 *
 * @param [in]   type   Type of data to be stored. See WOLFPKCS11_STORE_* above.
 * @param [in]   id1    Numeric identifier 1.
 * @param [in]   id2    Numeric identifier 2.
 * @param [in]   read   1 when opening for read and 0 for write.
 * @param [in]   variableSz additional size needed for type (needed on write)
 * @param [out]  store  Return pointer to context data.
 * @return  0 on success.
 * @return  -4 when data not available.
 * @return  Other value to indicate failure.
 */
WP11_LOCAL int wolfPKCS11_Store_OpenSz(int type, CK_ULONG id1, CK_ULONG id2, int read,
    int variableSz, void** store);

/*
 * Closes access to location being read or written.
 * Any dynamic memory associated with the store is freed here.
 *
 * @param [in]  store  Context for operation.
 */
WP11_LOCAL void wolfPKCS11_Store_Close(void* store);

/*
 * Closes access to location being written and reports whether the written
 * data was committed.
 * Any dynamic memory associated with the store is freed here.
 *
 * A custom store (WOLFPKCS11_CUSTOM_STORE) implements this only when
 * WOLFPKCS11_CUSTOM_STORE_CLOSE_COMMIT is defined. Otherwise records are
 * closed with wolfPKCS11_Store_Close() and are taken to be committed.
 *
 * @param [in]  store   Context for operation.
 * @param [in]  commit  1 to commit the written data. 0 when writing failed:
 *                      the store discards the data when it can.
 * @return  0 on success.
 * @return  Other value when the written data was not committed.
 */
WP11_LOCAL int wolfPKCS11_Store_CloseCommit(void* store, int commit);

/*
 * Reads a specific number of bytes into buffer.
 *
 * @param [in]       store   Context for operation.
 * @param [in, out]  buffer  Buffer to hold data read.
 * @param [in]       len     Length of data required.
 * @return  Length of data read into buffer.
 * @return  -ve to indicate failure.
 */
WP11_LOCAL int wolfPKCS11_Store_Read(void* store, unsigned char* buffer, int len);

/*
 * Writes a specific number of bytes from buffer.
 *
 * @param [in]  store   Context for operation.
 * @param [in]  buffer  Data to write.
 * @param [in]  len     Length of data to write.
 * @return  Length of data written into buffer.
 * @return  -ve to indicate failure.
 */
WP11_LOCAL int wolfPKCS11_Store_Write(void* store, unsigned char* buffer, int len);

#endif /* WOLFPKCS11_STORE */
