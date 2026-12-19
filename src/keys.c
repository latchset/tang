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

#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <stdio.h>
#include <unistd.h>
#include <stdarg.h>

#include <jose/b64.h>
#include <jose/cfg.h>
#include <jose/jwk.h>
#include <jose/jws.h>

#include "keys.h"
#include "kem_alg.h"
#include "pqc.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* Default hash to use with JWK thumbprints (S256 = SHA-256). */
#define DEFAULT_THP_HASH "S256"

/* Lock file serializing the healing path (see heal_key_store()). It
 * does not end in ".jwk", so load_keys() never mistakes it for a key,
 * and it is never removed: unlinking a lock file lets a later process
 * create and lock a fresh inode while a queued one still waits on the
 * old one, and both would believe themselves the only writer. */
#define HEALING_LOCK_FILENAME ".tangd-heal.lock"

/* Prefix of the temporary files create_new_keys() stages new keys in
 * before renaming them to their final names. The staged names do not
 * end in ".jwk", so load_keys() skips them whatever state they are
 * in. */
#define STAGED_KEY_PREFIX ".tangd-keygen."

static const char**
supported_hashes(void)
{
    /* TODO: check if jose has a way to export the hash algorithms it
     * supports. */
    static const char* hashes[] = {"S1", "S224", "S256", "S384", "S512", NULL};
    return hashes;
}

static int
is_hash(const char* alg)
{
    if (!alg) {
        return 0;
    }

    const char** algs = supported_hashes();
    for (size_t a = 0; algs[a]; a++) {
        if (strcmp(alg, algs[a]) == 0) {
            return 1;
        }
    }
    return 0;
}

static json_t*
jwk_generate(const char* alg)
{
    json_auto_t* jalg = json_pack("{s:s}", "alg", alg);
    if (!jalg) {
        fprintf(stderr, "Error packing JSON with alg %s\n", alg);
        return NULL;
    }

    if (!jose_jwk_gen(NULL, jalg)) {
        fprintf(stderr, "Error generating JWK with alg %s\n", alg);
        return NULL;
    }

    return json_incref(jalg);
}

static char*
jwk_thumbprint(const json_t* jwk, const char* alg)
{
    size_t elen = 0;
    size_t dlen = 0;

    if (!jwk) {
        fprintf(stderr, "Invalid JWK\n");
        return NULL;
    }

    if (!alg || !is_hash(alg)) {
        fprintf(stderr, "Invalid hash algorithm (%s)\n", alg ? alg : "NULL");
        return NULL;
    }

    dlen = jose_jwk_thp_buf(NULL, NULL, alg, NULL, 0);
    if (dlen == SIZE_MAX) {
        fprintf(stderr, "Error determining hash size for %s\n", alg);
        return NULL;
    }

    elen = jose_b64_enc_buf(NULL, dlen, NULL, 0);
    if (elen == SIZE_MAX) {
        fprintf(stderr, "Error determining encoded size for %s\n", alg);
        return NULL;
    }

    uint8_t dec[dlen];
    char enc[elen];

    /* jose_jwk_thp_buf returns the number of bytes written, or
     * SIZE_MAX on failure: compare against the expected digest
     * length, a bare boolean test can never catch the failure. */
    if (jose_jwk_thp_buf(NULL, jwk, alg, dec, dlen) != dlen) {
        fprintf(stderr, "Error making thumbprint\n");
        return NULL;
    }

    if (jose_b64_enc_buf(dec, dlen, enc, sizeof(enc)) != elen) {
        fprintf(stderr, "Error encoding data Base64\n");
        return NULL;
    }

    return strndup(enc, elen);
}

void
free_tang_keys_info(struct tang_keys_info* tki)
{
    if (!tki) {
        return;
    }

    json_t* to_free[] = {tki->m_keys, tki->m_rotated_keys,
                         tki->m_rotated_mtimes,
                         tki->m_payload,
                         tki->m_kem_payload,
                         tki->m_sign
    };
    size_t len = sizeof(to_free) / sizeof(to_free[0]);

    for (size_t i = 0; i < len; i++) {
        if (to_free[i] == NULL) {
            continue;
        }
        json_decref(to_free[i]);
    }
    free(tki);
}

void
cleanup_tang_keys_info(struct tang_keys_info** tki)
{
    if (!tki || !*tki) {
        return;
    }
    free_tang_keys_info(*tki);
    *tki = NULL;
}

static struct tang_keys_info*
new_tang_keys_info(void)
{
    struct tang_keys_info* tki = calloc(1, sizeof(*tki));
    if (!tki) {
        return NULL;
    }

    tki->m_keys = json_array();
    tki->m_rotated_keys = json_array();
    tki->m_rotated_mtimes = json_array();
    tki->m_payload = json_array();
    tki->m_kem_payload = json_array();
    tki->m_sign = json_array();

    if (!tki->m_keys || !tki->m_rotated_keys || !tki->m_rotated_mtimes ||
        !tki->m_payload || !tki->m_kem_payload || !tki->m_sign) {
        free_tang_keys_info(tki);
        return NULL;
    }
    tki->m_keys_count = 0;
    return tki;
}

static int
jwk_valid_for(const json_t* jwk, const char* use)
{
    if (!jwk || !use) {
        return 0;
    }
    return jose_jwk_prm(NULL, jwk, false, use);
}

static int
jwk_valid_for_signing_and_verifying(const json_t* jwk)
{
    const char* uses[] = {"sign", "verify", NULL};
    int ret = 1;
    for (int i = 0; uses[i]; i++) {
        if (!jwk_valid_for(jwk, uses[i])) {
            ret = 0;
            break;
        }
    }
    return ret;
}

/* True for JWKs permitted to sign. find_jws() uses it for the
 * signer requested by thumbprint, and the KEM advertisement path
 * uses it in classify_retained_signer() (pqc.c): a retained key
 * without the permission was never a signer and skips silently,
 * while one with it is admitted only when jose_jws_sig can actually
 * sign with the key. Exported for the unit tests. */
int
jwk_valid_for_signing(const json_t* jwk)
{
    return jwk_valid_for(jwk, "sign");
}

/* A jose error handler that discards everything. The signature probe
 * below fails by design on every key it rejects, and jose's default
 * handler prints each failure to stderr (e.g. jws.c,
 * JOSE_CFG_ERR_ALG_NOINFER), mixing jose-internal lines into the log
 * on every advertisement fetch. The callers decide what a failed
 * probe means and log their own message when it matters. */
static void
quiet_jose_error(void *misc, const char *file, int line, uint64_t err,
                 const char *fmt, va_list ap)
{
}

/* A jose configuration whose errors go nowhere: the probes below
 * fail by design on every key they reject, and jose's default
 * handler would print each failure to stderr. The callers decide
 * what a failed probe means and log their own message when it
 * matters. Shared with the KEM pair probe in pqc.c. */
jose_cfg_t*
quiet_jose_cfg(void)
{
    jose_cfg_t* cfg = jose_cfg();
    if (cfg) {
        jose_cfg_set_err_func(cfg, quiet_jose_error, NULL);
    }
    return cfg;
}

/* True when a signature can actually be produced with this key
 * alone, probed by signing a throwaway JWS: jose_jws_sig refuses
 * keys that are not permitted to sign, that carry no private
 * material, or for which no signature algorithm can be inferred.
 * The permission predicates above cannot replace it, because
 * jose_jwk_prm() only inspects use/key_ops: a hand-edited
 * public-only key that kept its key_ops passes them -- unlike the
 * output of "jose jwk pub", which drops the sign operation -- while
 * nothing can ever sign with it. The probe runs under a quiet jose
 * configuration: a failure here is an expected outcome the callers
 * interpret, not something jose needs to report on stderr. */
int
jwk_can_produce_signature(const json_t* jwk)
{
    if (!jwk) {
        return 0;
    }

    json_auto_t* signers = json_array();
    json_auto_t* probe = json_pack("{s:s}", "payload", "");
    if (!signers || !probe || json_array_append(signers, (json_t*)jwk) < 0) {
        return 0;
    }

    jose_cfg_auto_t* cfg = quiet_jose_cfg();
    if (!cfg) {
        return 0;
    }
    return jose_jws_sig(cfg, probe, NULL, signers);
}

/* True for JWKs carrying private material: an exchange key without
 * it can still be advertised and bound to -- encapsulation only
 * needs the public members -- but recovery can never succeed. */
static int
jwk_has_private_material(const json_t* jwk)
{
    const json_t* d = json_object_get(jwk, "d");
    return json_is_string(d) && json_string_length(d) > 0;
}

/* True when the ECMR key's private member works against its public
 * ones, probed by exchanging the key with itself: jose refuses the
 * exchange for a private member that does not correspond to the
 * public ones, so a "d" swapped from another key, truncated or
 * simply corrupt fails here. Without this probe the material checks
 * are string-length checks: such a key would be advertised, a client
 * would bind to it -- encapsulation only needs crv/x/y -- and every
 * recovery could only fail, with jose refusing the key at exchange
 * time and the store never repairing itself, since the predicate
 * passed. */
static int
jwk_ecmr_public_matches_private(const json_t* jwk)
{
    if (!jwk) {
        return 0;
    }

    jose_cfg_auto_t* cfg = quiet_jose_cfg();
    if (!cfg) {
        return 0;
    }
    json_auto_t* exchanged = jose_jwk_exc(cfg, jwk, jwk);
    return exchanged != NULL;
}

/* True for the one shape of key ECMR recovery can be served with:
 * kty EC, alg ECMR, the deriveKey permission (req = true), non-empty
 * private material and a private member that works against the
 * public ones. Advertising, the healing trigger and both recovery
 * endpoints (/rec and /rec-kem) share this predicate, so a key is
 * only advertised when recovery would accept it. Without the alg and
 * kty checks, a hand-edited key with its alg removed would be
 * advertised and bound to, and every later /rec-kem could only fail
 * with the protocol-mismatch message; without the material check, a
 * public-only ECMR key restored into the key directory (e.g. the
 * output of "jose jwk pub", which preserves key_ops) would be
 * admitted on key_ops alone -- clients would bind to it, since
 * encapsulation only needs crv/x/y, and every later recovery could
 * only fail with 403; and without the pairwise probe below, a
 * corrupt private member would pass the material check and leave a
 * store that never repairs itself. */
int
jwk_valid_for_ecmr_recovery(const json_t* jwk)
{
    if (!jwk) {
        return 0;
    }

    const char* kty = json_string_value(json_object_get(jwk, "kty"));
    if (!kty || strcmp(kty, "EC") != 0) {
        return 0;
    }

    const char* alg = json_string_value(json_object_get(jwk, "alg"));
    if (!alg || strcmp(alg, "ECMR") != 0) {
        return 0;
    }

    return jwk_has_private_material(jwk)
        && jose_jwk_prm(NULL, jwk, true, "deriveKey")
        && jwk_ecmr_public_matches_private(jwk);
}

/* True for a JWK explicitly permitted to sign or to verify (req =
 * true, so an unrestricted key counts as neither). An ECMR key
 * carrying such a permission must not be published as an exchange
 * key: jose_jwk_pub strips sign but keeps verify, so the
 * advertisement would carry a verify key nothing signs with, and
 * jose jws ver -a refuses the whole advertisement when a verify key
 * has no matching signature -- every new binding would fail client
 * side while the server keeps looking healthy. Recovery is not
 * affected: the shared recovery predicate above does not look at
 * the sign or verify permissions, so existing bindings keep
 * unlocking and the healing trigger keeps counting the key. */
static int
jwk_has_sign_or_verify_permission(const json_t* jwk)
{
    if (!jwk) {
        return 0;
    }
    return jose_jwk_prm(NULL, jwk, true, "sign")
        || jose_jwk_prm(NULL, jwk, true, "verify");
}

static void
cleanup_str(char** str)
{
    if (!str || !*str) {
        return;
    }
    free(*str);
    *str = NULL;
}

json_t*
jwk_sign(const json_t* to_sign, const json_t* sig_keys)
{
    if (!sig_keys || !json_is_array(sig_keys) || !json_is_array(to_sign)) {
        return NULL;
    }

    json_auto_t* to_sign_copy = json_deep_copy(to_sign);
    if (!jose_jwk_pub(NULL, to_sign_copy)) {
        fprintf(stderr, "Error removing private material from data to sign\n");
        return NULL;
    }

    json_auto_t* payload = json_pack("{s:O}", "keys", to_sign_copy);
    json_auto_t* sig_template = json_pack("{s:{s:s}}",
                                          "protected", "cty", "jwk-set+json");

    __attribute__ ((__cleanup__(cleanup_str))) char* data_to_sign = json_dumps(payload, 0);
    json_auto_t* jws = json_pack("{s:o}", "payload",
                                 jose_b64_enc(data_to_sign, strlen(data_to_sign)));

    if (!jose_jws_sig(NULL, jws, sig_template, sig_keys)) {
        fprintf(stderr, "Error trying to jose_jws_sign\n");
        return NULL;
    }
    return json_incref(jws);
}

static json_t*
find_by_thp(struct tang_keys_info* tki, const char* target)
{
    if (!tki) {
        return NULL;
    }

    json_auto_t* keys = json_deep_copy(tki->m_keys);
    json_array_extend(keys, tki->m_rotated_keys);

    size_t idx;
    json_t* jwk;
    const char** hashes = supported_hashes();
    json_array_foreach(keys, idx, jwk) {
        for (int i = 0; hashes[i]; i++) {
            __attribute__ ((__cleanup__(cleanup_str))) char* thumbprint = jwk_thumbprint(jwk, hashes[i]);
            if (!thumbprint || strcmp(thumbprint, target) != 0) {
                continue;
            }
            return json_incref(jwk);
        }
    }
    return NULL;
}

static int
prepare_payload_and_sign(struct tang_keys_info* tki)
{
    if (!tki) {
        return 0;
    }

    size_t idx;
    json_t* jwk;
    json_array_foreach(tki->m_keys, idx, jwk) {
        const char* kty = json_string_value(
            json_object_get(jwk, "kty"));
        const char* alg = json_string_value(
            json_object_get(jwk, "alg"));

        /* RFC 9864: "AKP" covers post-quantum signature algorithms
         * (e.g. ML-DSA) as well as ML-KEM, so an AKP key is only ever
         * a hybrid exchange key here: it is advertised when its
         * algorithm is a supported ML-KEM variant and ignored
         * otherwise, never falling through to the classical payload
         * or the signing set. */
        if (kty && strcmp(kty, "AKP") == 0) {
            if (jwk_valid_for_kem_exchange(jwk) && is_valid_kem_alg(alg)) {
                if (json_array_append(tki->m_kem_payload, jwk) < 0)
                    return 0;
            }
            continue;
        }

        /* A signer must also be able to produce a signature, not
         * only be permitted to: jose_jws_sig is all-or-nothing over
         * m_sign, so a hand-edited public-only key that kept its
         * key_ops would take /adv and /adv-kem down with a 404 while
         * /version keeps answering 200. With the probe, a store left
         * without any usable signer fails the strict read (see
         * keys_satisfy_read_mode()) and every advertisement or
         * capability endpoint -- /version included -- answers 500:
         * the broken-store signal, not a silent half-healthy
         * server. */
        if (jwk_valid_for_signing_and_verifying(jwk)
                && jwk_can_produce_signature(jwk)) {
            if (json_array_append(tki->m_sign, jwk) == -1) {
                continue;
            }
            if (json_array_append(tki->m_payload, jwk) == -1) {
                continue;
            }
        } else if (jwk_valid_for_ecmr_recovery(jwk)
                   && !jwk_has_sign_or_verify_permission(jwk)) {
            if (json_array_append(tki->m_payload, jwk) == -1) {
                continue;
            }
        }
    }
    tki->m_has_pqc = json_array_size(tki->m_kem_payload) > 0;
    return 1;
}

static const char* const kem_algorithms[] = {
    KEM_ALG_512, KEM_ALG_768, KEM_ALG_1024, NULL
};

struct key_spec {
    const char* alg;
    int optional;
};

/* Number of elements in a fixed-size array. */
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

/* One key of the set create_new_keys() stages before publishing it:
 * the temporary path the key is dumped into, and the final,
 * thumbprint-named path it is renamed to once complete. */
struct staged_key {
    char temp[PATH_MAX];
    char final[PATH_MAX];
    int published;
};

static int
create_new_keys(const char* jwkdir)
{
    /* Capacity is derived from kem_algorithms so adding a variant
     * there cannot overflow this stack array. ARRAY_SIZE counts the
     * NULL terminator of kem_algorithms, which doubles as the
     * terminator slot here. */
    struct key_spec specs[2 + ARRAY_SIZE(kem_algorithms)];
    int n = 0;
    specs[n++] = (struct key_spec){"ES512", 0};
    specs[n++] = (struct key_spec){"ECMR",  0};
    for (int i = 0; kem_algorithms[i]; i++)
        specs[n++] = (struct key_spec){kem_algorithms[i], 1};
    specs[n] = (struct key_spec){NULL, 0};

    /* Staged keys, recorded as soon as writing them is attempted and
     * removed again when a later step fails: a partial
     * auto-generated key set must not be left behind, or the
     * non-empty keydir would never trigger a regeneration and the
     * server would stay wedged until the partial keys are removed by
     * hand. */
    struct staged_key staged[ARRAY_SIZE(specs)];
    size_t nstaged = 0;

    int result = 1;
    mode_t old_umask = umask(0337);
    for (int i = 0; specs[i].alg != NULL; i++) {
        json_auto_t* jwk = jwk_generate(specs[i].alg);
        if (!jwk) {
            if (specs[i].optional) {
                fprintf(stderr, "Skipping optional key %s (not supported)\n",
                        specs[i].alg);
                continue;
            }
            result = 0;
            break;
        }
        __attribute__ ((__cleanup__(cleanup_str))) char* thp = jwk_thumbprint(jwk, DEFAULT_THP_HASH);
        if (!thp) {
            result = 0;
            break;
        }

        /* Every key is staged under a temporary name and renamed to
         * its final one only once complete: readers take no lock, so
         * a key dumped straight to its final name could be read
         * half-written, fail to parse and be skipped. The staged name
         * carries the thumbprint, so processes generating keys
         * concurrently never share one. */
        struct staged_key* sk = &staged[nstaged];
        if (snprintf(sk->temp, PATH_MAX, "%s/%s%s.tmp", jwkdir,
                     STAGED_KEY_PREFIX, thp) >= PATH_MAX
                || snprintf(sk->final, PATH_MAX, "%s/%s.jwk", jwkdir,
                            thp) >= PATH_MAX) {
            fprintf(stderr, "Unable to prepare variable with file full path (%s)\n", thp);
            result = 0;
            break;
        }
        sk->published = 0;
        /* Recorded before the dump and the chmod: json_dump_file()
         * creates the path before it can fail, so recording only
         * after a successful dump would leave an unrecorded file
         * behind on a write or close error -- a complete key, when
         * the failure comes after the last write, that the cleanup
         * below would then leave in the key directory. Unlinking a
         * path that was never created is harmless. */
        nstaged++;
        /* JSON_COMPACT matches the format the jose CLI writes, so the
         * key files are byte-identical no matter which path created
         * them (tangd auto-generation, tangd-keygen or an operator
         * using jose jwk gen). */
        if (json_dump_file(jwk, sk->temp, JSON_COMPACT) == -1) {
            fprintf(stderr, "Error saving JWK to file (%s)\n", sk->temp);
            result = 0;
            break;
        }
        /* Set 0440 permission for the new key. */
        if (chmod(sk->temp, S_IRUSR | S_IRGRP) == -1) {
            fprintf(stderr, "Unable to set permissions for JWK file (%s)\n", sk->temp);
            result = 0;
            break;
        }
    }

    /* Publish the whole set: the final names appear only here, so a
     * failure above leaves the store exactly as it was, and a key
     * visible at its final name is always a complete one. */
    for (size_t i = 0; result == 1 && i < nstaged; i++) {
        if (rename(staged[i].temp, staged[i].final) == -1) {
            fprintf(stderr, "Error publishing JWK to file (%s)\n", staged[i].final);
            result = 0;
            break;
        }
        staged[i].published = 1;
    }

    if (result == 0) {
        /* Remove the staged keys again: the unpublished ones from
         * their temporary names, the published ones from their final
         * ones, so no partial key set is left behind. */
        for (size_t i = 0; i < nstaged; i++) {
            unlink(staged[i].published ? staged[i].final : staged[i].temp);
        }
    }
    umask(old_umask);
    return result;
}

static struct tang_keys_info*
load_keys(const char* jwkdir)
{
    struct tang_keys_info* tki = new_tang_keys_info();
    if (!tki) {
        return NULL;
    }

    struct dirent* d;
    DIR* dir = opendir(jwkdir);
    if (!dir) {
        free_tang_keys_info(tki);
        return NULL;
    }

    char filepath[PATH_MAX];
    const char* pattern = ".jwk";
    while ((d = readdir(dir)) != NULL) {
        if (strcmp(d->d_name, ".") == 0 || strcmp(d->d_name, "..") == 0) {
            continue;
        }

        char* dot = strrchr(d->d_name, '.');
        if (!dot) {
            continue;
        }

        if (strcmp(dot, pattern) == 0) {
            /* Found a file with .jwk extension. */
            if (snprintf(filepath, PATH_MAX, "%s/%s", jwkdir, d->d_name) < 0) {
                fprintf(stderr, "Unable to prepare variable with file full path (%s); skipping\n", d->d_name);
                continue;
            }
            filepath[sizeof(filepath) - 1] = '\0';
            json_error_t error;
            json_auto_t* json = json_load_file(filepath, 0, &error);
            if (!json) {
                fprintf(stderr, "Cannot load JSON file (%s); skipping\n", filepath);
                fprintf(stderr, "error text %s, line %d, col %d, pos %d\n",
                    error.text, error.line, error.column, error.position);
                continue;
            }

            json_t* arr = tki->m_keys;
            if (d->d_name[0] == '.') {
                arr = tki->m_rotated_keys;
                tki->m_rotated_keys_count++;
            } else {
                tki->m_keys_count++;
            }

            if (json_array_append(arr, json) == -1) {
                fprintf(stderr, "Unable to append JSON (%s) to array; skipping\n", d->d_name);
                continue;
            }

            /* The file modification time, the only record of which
             * rotation hid which key, is kept parallel to
             * m_rotated_keys: the KEM advertisement caps its retained
             * signer set at the most recent generations with it. A
             * stat failure reads as 0, the oldest possible
             * generation, and an append failure drops the key again
             * so the two arrays cannot drift apart. */
            if (arr == tki->m_rotated_keys) {
                struct stat st;
                json_int_t mtime = (stat(filepath, &st) == 0)
                    ? (json_int_t)st.st_mtime : 0;
                if (json_array_append_new(tki->m_rotated_mtimes,
                                          json_integer(mtime)) == -1) {
                    json_array_remove(arr, json_array_size(arr) - 1);
                    tki->m_rotated_keys_count--;
                    fprintf(stderr, "Unable to append JSON (%s) to array; skipping\n", d->d_name);
                    continue;
                }
            }
        }
    }
    closedir(dir);
    return tki;
}

/* True when the key store holds no ECMR recovery key, active or
 * rotated: the shared jwk_valid_for_ecmr_recovery() predicate
 * decides, so a store left partially populated (e.g. by an
 * interrupted auto-generation, or by a public-only or hand-edited
 * ECMR key restored into it) can hold signing keys but no key
 * recovery would accept, and the advertisement it produces would
 * look healthy while no client could ever recover with it. */
static int
store_lacks_deriving_keys(const struct tang_keys_info* tki)
{
    size_t idx;
    json_t* jwk;

    json_array_foreach(tki->m_keys, idx, jwk) {
        if (jwk_valid_for_ecmr_recovery(jwk)) {
            return 0;
        }
    }
    json_array_foreach(tki->m_rotated_keys, idx, jwk) {
        if (jwk_valid_for_ecmr_recovery(jwk)) {
            return 0;
        }
    }
    return 1;
}

/* True when the advertised payload holds no deriving key. The
 * healing trigger above counts rotated keys too, so a rotated store
 * whose active deriving keys are all broken -- alg removed, private
 * material stripped, or the file deleted or truncated, which
 * load_keys skips -- stays quiet instead of healing. Publishing that
 * payload would advertise no exchange key at all: every new
 * binding, classic and hybrid alike, would fail client side while
 * the server looks healthy. The strict read answers 500 instead,
 * the broken-store signal, and the recovery read keeps serving the
 * rotated key. */
static int
payload_lacks_deriving_keys(const struct tang_keys_info* tki)
{
    size_t idx;
    json_t* jwk;
    json_array_foreach(tki->m_payload, idx, jwk) {
        if (jwk_valid_for_ecmr_recovery(jwk)) {
            return 0;
        }
    }
    return 1;
}

/* What each read mode requires of a partitioned key set, beyond the
 * store being loadable at all.
 *
 * The strict read backs the advertisement and capability endpoints:
 * a store left without a usable signer -- e.g. a hand-edited
 * public-only key restored from a backup, which passes the
 * permission checks but can never sign -- must answer 500 there,
 * the broken-store signal, not serve a half-healthy advertisement.
 * The same goes for a store whose advertised payload holds no
 * deriving key: a rotated store can get there with the trigger
 * staying quiet (see payload_lacks_deriving_keys()), and the
 * advertisement it would serve carries no exchange key any client
 * could bind to.
 *
 * The recovery read backs /rec and /rec-kem: recovery resolves the
 * requested thumbprint against every key in the store, active or
 * rotated, and validates it with the endpoint's own predicate; it
 * never signs anything. A store without a usable signer therefore
 * still serves classical unlocking for every existing client, so an
 * operator restoring a broken signer from a backup cannot take
 * classical recovery down. Hybrid recovery is the exception: a
 * hybrid client always fetches /adv-kem/<kem_kid> before /rec-kem,
 * and that advertisement reads strictly, so a hybrid binding cannot
 * unlock until a usable signer is restored. The healing trigger
 * cannot repair this state: its condition looks at deriving keys
 * alone, so it never fires while they are healthy -- even though
 * the regeneration would include a signer -- and without this
 * tolerance recovery would stay down until the store is fixed by
 * hand. */
static int
keys_satisfy_read_mode(const struct tang_keys_info* tki,
                       keys_read_mode mode)
{
    if (!tki) {
        return 0;
    }
    if (mode == KEYS_READ_RECOVERY) {
        return 1;
    }
    return json_array_size(tki->m_sign) > 0
        && !payload_lacks_deriving_keys(tki);
}

/* True when the auto-generation must run: a store with no regular
 * keys at all, or one no client could recover with. The healing
 * trigger and the recheck under the healing lock share it, so the
 * decision is the same wherever it is taken. */
static int
needs_new_keys(const struct tang_keys_info* tki)
{
    return tki->m_keys_count == 0 || store_lacks_deriving_keys(tki);
}

/* Take the exclusive healing lock on the key directory, creating the
 * lock file when the store is healed for the first time. Returns the
 * locked file descriptor, or -1 when the lock cannot be taken.
 *
 * Uses a POSIX fcntl() record lock covering the whole file rather
 * than flock(), for portability across Linux, FreeBSD and macOS.
 * fcntl() locks belong to the process, not the descriptor: closing
 * ANY descriptor this process holds on the lock file releases the
 * lock, so the lock file must not be opened anywhere else while the
 * lock is held. Release it by closing the returned descriptor. */
static int
lock_healing(const char* jwkdir)
{
    char lockpath[PATH_MAX];
    if (snprintf(lockpath, PATH_MAX, "%s/%s", jwkdir,
                 HEALING_LOCK_FILENAME) >= PATH_MAX) {
        fprintf(stderr, "Unable to prepare the healing lock path\n");
        return -1;
    }

    /* O_RDWR is required: F_WRLCK needs a descriptor open for writing. */
    int fd = open(lockpath, O_RDWR | O_CREAT | O_CLOEXEC, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        fprintf(stderr, "Unable to open the healing lock (%s): %s\n",
                lockpath, strerror(errno));
        return -1;
    }

    /* Whole-file write lock: l_start = 0 and l_len = 0 cover from the
     * start of the file to its end, however large it grows. Designated
     * initializers zero the remaining fields; struct flock's layout and
     * extra members (e.g. l_sysid on FreeBSD) differ between systems,
     * so never initialize it positionally. */
    struct flock fl = {
        .l_type   = F_WRLCK,
        .l_whence = SEEK_SET,
        .l_start  = 0,
        .l_len    = 0,
    };

    /* Exclusive and blocking: the queued processes are connection
     * handlers whose only reason to be here is the broken store --
     * waiting for the winner to repair it and then reading the
     * healed store is exactly what their request needs. Retry on
     * EINTR: bailing out here would fall back to the unlocked
     * create_new_keys() while another process still holds the lock,
     * re-introducing the concurrent key proliferation the lock
     * exists to prevent. */
    while (fcntl(fd, F_SETLKW, &fl) == -1) {
        if (errno != EINTR) {
            fprintf(stderr, "Unable to lock the healing lock (%s): %s\n",
                    lockpath, strerror(errno));
            close(fd);
            return -1;
        }
    }
    return fd;
}

/* Repair a store that tripped the healing condition.
 *
 * tangd runs one process per connection, so when several requests
 * hit such a store at once, every process sees the same snapshot and
 * would write a full key set of its own. The file names are
 * thumbprints of independently generated keys, so the racing sets do
 * not collide or corrupt each other -- the store only proliferates,
 * and anonymous traffic alone would keep growing the key set and the
 * advertisement. The lock makes exactly one process win: the others
 * queue behind it, re-read the store under the lock, find it healed
 * and generate nothing.
 *
 * A store whose directory cannot host the lock file is still
 * repaired, unlocked and best-effort, exactly as before the lock
 * existed: refusing to heal it would trade a rare proliferation for
 * a certain outage. */
static int
heal_key_store(const char* jwkdir)
{
    int lockfd = lock_healing(jwkdir);
    if (lockfd == -1) {
        return create_new_keys(jwkdir);
    }

    /* The snapshot that triggered the healing was taken without the
     * lock: a process that held the lock before us may have healed
     * the store in the meantime, so decide again under the lock
     * before generating anything. */
    int healed = 1;
    struct tang_keys_info* tki = load_keys(jwkdir);
    if (!tki) {
        healed = 0;
    } else {
        int still_needs_new_keys = needs_new_keys(tki);
        free_tang_keys_info(tki);
        if (still_needs_new_keys) {
            healed = create_new_keys(jwkdir);
        }
    }

    /* Closing the descriptor releases the lock for the next queued
     * process, which re-reads the healed store and skips the
     * generation. */
    close(lockfd);
    return healed;
}

static struct tang_keys_info*
read_keys_in_mode(const char* jwkdir, keys_read_mode mode)
{
    struct tang_keys_info* tki = load_keys(jwkdir);
    if (!tki) {
        return NULL;
    }

    if (needs_new_keys(tki)) {
        /* Let's attempt to create a new pair of keys. */
        free_tang_keys_info(tki);
        if (!heal_key_store(jwkdir)) {
            return NULL;
        }
        tki = load_keys(jwkdir);
        if (!tki) {
            return NULL;
        }
    }

    if (!prepare_payload_and_sign(tki)
            || !keys_satisfy_read_mode(tki, mode)) {
        free_tang_keys_info(tki);
        return NULL;
    }
    return tki;
}

struct tang_keys_info*
read_keys(const char* jwkdir)
{
    return read_keys_in_mode(jwkdir, KEYS_READ_STRICT);
}

struct tang_keys_info*
read_keys_for_recovery(const char* jwkdir)
{
    return read_keys_in_mode(jwkdir, KEYS_READ_RECOVERY);
}

json_t*
find_jws(struct tang_keys_info* tki, const char* thp)
{
    if (!tki) {
        return NULL;
    }

    if (thp == NULL) {
        /* Default advertisement. */
        json_auto_t* jws = jwk_sign(tki->m_payload, tki->m_sign);
        if (!jws) {
            return NULL;
        }
        return json_incref(jws);
    }

    json_auto_t* jwk = find_by_thp(tki, thp);
    if (!jwk_valid_for_signing(jwk)) {
        return NULL;
    }

    json_auto_t* sign = json_deep_copy(tki->m_sign);
    if (json_array_append(sign, jwk) == -1) {
        return NULL;
    }
    json_auto_t* jws = jwk_sign(tki->m_payload, sign);
    if (!jws) {
        return NULL;
    }
    return json_incref(jws);
}

json_t*
find_jwk(struct tang_keys_info* tki, const char* thp)
{
    if (!tki || !thp) {
        return NULL;
    }
    return find_by_thp(tki, thp);
}
