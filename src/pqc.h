/* vim: set tabstop=8 shiftwidth=4 softtabstop=4 expandtab smarttab colorcolumn=80: */
/*
 * Copyright (c) 2025 Red Hat, Inc.
 * Author: Sergio Arroutbi <sarroutbi@redhat.com>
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

#include "http.h"
#include "keys.h"
#include "kem_alg.h"

/* Hybrid KEM protocol constants, shared by the implementation
 * (src/pqc.c) and the tests (which include pqc.c). */
#define KEM_VERSION    "hybrid-v1"
#define ECMR_ALG       "ECMR"
#define DIR_REQUEST    "clevis-to-tang"
#define DIR_RESPONSE   "tang-to-clevis"

/* Structural AKP key-material check, in a self-contained inline like
 * is_valid_kem_alg() so the key store (keys.c), the implementation
 * (pqc.c) and the noop build (pqc_noop.c) share it without layering
 * dependencies: complete public and private members, checked without
 * touching the ML-KEM API, which not every jose declares. */
static inline int
jwk_has_complete_kem_material(const json_t* jwk)
{
    const json_t* pub = json_object_get(jwk, "pub");
    const json_t* priv = json_object_get(jwk, "priv");
    return json_is_string(pub) && json_string_length(pub) > 0
        && json_is_string(priv) && json_string_length(priv) > 0;
}

int pqc_is_available(void);

/* True for an AKP key that may be advertised as a KEM exchange key:
 * complete key material and the deriveKey permission (req = true),
 * plus -- in the PQC build, when the runtime can run ML-KEM -- a
 * private member that works against the public one. */
int jwk_valid_for_kem_exchange(const json_t* /* jwk */);

int adv_kem(http_method_t method, const char *path, const char *body,
            regmatch_t matches[], void *misc);

int adv_kem_thp(http_method_t method, const char *path, const char *body,
                regmatch_t matches[], void *misc);

int rec_kem(http_method_t method, const char *path, const char *body,
            regmatch_t matches[], void *misc);
