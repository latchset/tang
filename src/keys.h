/* vim: set tabstop=8 shiftwidth=4 softtabstop=4 expandtab smarttab colorcolumn=80: */
/*
 * Copyright (c) 2020 Red Hat, Inc.
 * Author: Sergio Correia <scorreia@redhat.com>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#pragma once

#include <jansson.h>
#include <jose/cfg.h>
#include <stddef.h>

struct tang_keys_info {
    /* Arrays. */
    json_t* m_keys;               /* Regular keys. */
    json_t* m_rotated_keys;       /* Rotated keys. */

    /* Modification times of the rotated key files, parallel to
     * m_rotated_keys: the only generation record the key store
     * keeps, since nothing else distinguishes which rotation hid
     * which key. Consumers that must prefer recent generations (the
     * KEM advertisement caps its retained signer set at the most
     * recent ones) sort on it; a missing stat reads as 0, the oldest
     * possible value. */
    json_t* m_rotated_mtimes;

    json_t* m_payload;            /* Payload made of regular EC keys capable of
                                   * either signing+verifying or deriving new
                                   * keys (excludes KEM keys). */

    json_t* m_kem_payload;        /* Payload made of KEM keys (kty=AKP) for
                                   * the /adv-kem endpoint. */

    json_t* m_sign;               /* Set of signing keys made from regular
                                     keys. */

    size_t m_keys_count;          /* Number of regular keys. */
    size_t m_rotated_keys_count;  /* Number of rotated keys. */

    int m_has_pqc;                /* Non-zero if a PQC key (e.g. ML-KEM) is
                                     available among regular keys. */
};

/* What a caller needs the key store to guarantee beyond being
 * loadable at all: the advertisement and capability endpoints
 * refuse a store without a usable signer, the recovery endpoints
 * do not. */
typedef enum {
    KEYS_READ_STRICT,
    KEYS_READ_RECOVERY,
} keys_read_mode;

void cleanup_tang_keys_info(struct tang_keys_info**);
void free_tang_keys_info(struct tang_keys_info*);
struct tang_keys_info* read_keys(const char* /* jwkdir */);
struct tang_keys_info* read_keys_for_recovery(const char* /* jwkdir */);
jose_cfg_t* quiet_jose_cfg(void);
json_t* jwk_sign(const json_t* /* to_sign */, const json_t* /* sig_keys */);
json_t* find_jws(struct tang_keys_info* /* tki */, const char* /* thp */);
json_t* find_jwk(struct tang_keys_info* /* tki */, const char* /* thp */);
int jwk_valid_for_signing(const json_t* /* jwk */);
int jwk_can_produce_signature(const json_t* /* jwk */);
int jwk_valid_for_ecmr_recovery(const json_t* /* jwk */);
