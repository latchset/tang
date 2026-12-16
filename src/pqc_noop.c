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

#include <jose/jwk.h>

#include "pqc.h"

int
pqc_is_available(void)
{
    return 0;
}

/* No ML-KEM API in this build (the configure-time probe failed), so
 * the private member cannot be validated against the public one: the
 * structural check alone decides. Every KEM endpoint answers 404 and
 * /version reports no hybrid recovery, so nothing can bind to what
 * this admits. */
int
jwk_valid_for_kem_exchange(const json_t* jwk)
{
    if (!jwk) {
        return 0;
    }
    return jwk_has_complete_kem_material(jwk)
        && jose_jwk_prm(NULL, jwk, true, "deriveKey");
}

int
adv_kem(http_method_t method, const char *path, const char *body,
        regmatch_t matches[], void *misc)
{
    return http_reply(HTTP_STATUS_NOT_FOUND, NULL);
}

int
adv_kem_thp(http_method_t method, const char *path, const char *body,
            regmatch_t matches[], void *misc)
{
    return http_reply(HTTP_STATUS_NOT_FOUND, NULL);
}

int
rec_kem(http_method_t method, const char *path, const char *body,
        regmatch_t matches[], void *misc)
{
    return http_reply(HTTP_STATUS_NOT_FOUND, NULL);
}
