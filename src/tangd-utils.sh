# vim: set tabstop=8 shiftwidth=4 softtabstop=4 expandtab smarttab colorcolumn=80:
#
# Copyright (c) 2026 Red Hat, Inc.
# Author: Sergio Arroutbi <sarroutbi@redhat.com>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#

# Shared shell helpers for the tangd scripts. Sourced by tangd-keygen
# and tangd-rotate-keys; not executable on its own.

# Algorithms supported by the installed jose. Used to tell an unsupported
# algorithm (a benign skip) from a real generation failure (fatal: key
# generation must never silently degrade the key set).
SUPPORTED_ALGS="$(jose alg 2>/dev/null || true)"

alg_supported() {
    printf '%s\n' "${SUPPORTED_ALGS}" | grep -Fqx -- "${1}"
}

# ML-KEM variants supported by the installed jose, derived from the
# algorithm listing instead of a literal list: tang bootstraps and
# advertises every variant jose can generate, so a variant missing
# from a literal here would be bootstrapped and advertised, then
# hidden by the first rotation and never recreated -- the silent drop
# the rotation treats as fatal for known variants.
#
# A tangd built without PQC support (-Dpqc=disabled) hides the KEM
# endpoints, so its scripts must not write hybrid keys either: they
# would be private key material this build can only leave unserved,
# whatever the installed jose supports. The configured scripts set
# TANGD_HAS_PQC before sourcing this file; an unset value (a manual
# source) keeps the jose-derived list.
KEM_ALGS="$(printf '%s\n' "${SUPPORTED_ALGS}" | grep '^ML-KEM-' || true)"
if [ "${TANGD_HAS_PQC:-1}" != "1" ]; then
    KEM_ALGS=""
fi

# True when the runtime can run the KEM usability probe below: probed
# once, at source time, by generating a key and encapsulating against
# it. jose registers algorithms even when the runtime crypto policy
# blocks using them, and the probe also needs the encap/decap
# commands, which only an ML-KEM-capable jose carries. When it cannot
# run, the structural check alone decides -- exactly what the daemon's
# jwk_valid_for_kem_exchange() does when pqc_is_available() reports no
# runtime ML-KEM.
KEM_PROBE_AVAILABLE=0
if _kem_probe_key=$(jose jwk gen -i '{"alg":"ML-KEM-768"}' 2>/dev/null) \
        && printf '%s' "${_kem_probe_key}" \
                | jose jwk encap -i- >/dev/null 2>&1; then
    KEM_PROBE_AVAILABLE=1
fi
unset _kem_probe_key

# True when the given JWK file declares the given "alg" member. JWKs on
# disk may be pretty-printed ("alg": "ES512"), so parse the JSON instead
# of matching the compact serialization with grep.
jwk_has_alg() {
    jose fmt -j "${1}" -Og alg -Sq "${2}" -E >/dev/null 2>&1
}

# True when the daemon would advertise the KEM key in FILE: the same
# predicate jwk_valid_for_kem_exchange() applies, so tangd-keygen
# skips a variant only when one of its keys could actually be served.
# The structural half -- complete public and private members plus the
# deriveKey permission, required, so an unrestricted key counts as
# neither -- never touches the ML-KEM API. The pairwise half, a
# private member that works against the public one, is probed with
# the encapsulation/decapsulation round trip the daemon performs:
# jose refuses a "priv" swapped from another key, truncated or simply
# corrupt, and the shared secrets are compared on top. Without the
# runtime probe (see KEM_PROBE_AVAILABLE) only the structural half
# decides, like in the daemon.
jwk_is_servable_kem() {
    _kem_pub=$(jose fmt -j "${1}" -Og pub -u- 2>/dev/null) || return 1
    _kem_priv=$(jose fmt -j "${1}" -Og priv -u- 2>/dev/null) || return 1
    [ -n "${_kem_pub}" ] && [ -n "${_kem_priv}" ] || return 1
    jose jwk use -i "${1}" -r -u deriveKey -o /dev/null 2>/dev/null \
        || return 1
    [ "${KEM_PROBE_AVAILABLE}" = "1" ] || return 0

    _kem_enc=$(jose jwk encap -i "${1}") || return 1
    _kem_ct=$(printf '%s' "${_kem_enc}" | jose fmt -j- -Og ct -u-) \
        || return 1
    _kem_ss=$(printf '%s' "${_kem_enc}" | jose fmt -j- -Og ss -Og k -u-) \
        || return 1
    [ -n "${_kem_ct}" ] && [ -n "${_kem_ss}" ] || return 1
    _kem_dec=$(jose jwk decap -i "${1}" -c "${_kem_ct}") || return 1
    _kem_dk=$(printf '%s' "${_kem_dec}" | jose fmt -j- -Og k -u-) \
        || return 1
    [ "${_kem_ss}" = "${_kem_dk}" ]
}
