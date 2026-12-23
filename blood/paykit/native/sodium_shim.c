/* The only C in paykit: a length-checked bridge to libsodium's Ed25519.
 *
 * Blood passes a slice as (pointer, length). libsodium takes bare pointers with fixed sizes, so
 * every entry point checks each length before libsodium reads or writes a byte. Prototypes are
 * declared here instead of including <sodium.h>, so the build needs only the library itself. */
#include <stddef.h>
#include <stdint.h>

int sodium_init(void);
int crypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk, const unsigned char *seed);
int crypto_sign_detached(unsigned char *sig, unsigned long long *siglen_p, const unsigned char *m,
                         unsigned long long mlen, const unsigned char *sk);
int crypto_sign_verify_detached(const unsigned char *sig, const unsigned char *m,
                                unsigned long long mlen, const unsigned char *pk);
void sodium_memzero(void *pnt, size_t len);

enum {
    PAYKIT_SEED_BYTES = 32,
    PAYKIT_PUBLIC_KEY_BYTES = 32,
    PAYKIT_SECRET_KEY_BYTES = 64,
    PAYKIT_SIGNATURE_BYTES = 64,
    /* The largest message signed or verified: a version-1 transaction. */
    PAYKIT_MAX_MESSAGE_BYTES = 4096,
};

/* Status codes, mirrored by `SodiumStatus` in sodium.blood. */
enum { PAYKIT_OK = 0, PAYKIT_INIT_FAILED = 1, PAYKIT_BAD_LENGTH = 2, PAYKIT_REFUSED = 3 };

static int paykit_ready(void) { return sodium_init() >= 0; }

int32_t paykit_sodium_sign(uint8_t *signature, size_t signature_len, const uint8_t *message,
                           size_t message_len, const uint8_t *seed, size_t seed_len) {
    if (signature_len != PAYKIT_SIGNATURE_BYTES || seed_len != PAYKIT_SEED_BYTES ||
        message_len > PAYKIT_MAX_MESSAGE_BYTES) {
        return PAYKIT_BAD_LENGTH;
    }
    if (!paykit_ready()) return PAYKIT_INIT_FAILED;
    unsigned char public_key[PAYKIT_PUBLIC_KEY_BYTES];
    unsigned char secret_key[PAYKIT_SECRET_KEY_BYTES];
    int status = crypto_sign_seed_keypair(public_key, secret_key, seed);
    if (status == 0) status = crypto_sign_detached(signature, NULL, message, message_len, secret_key);
    sodium_memzero(secret_key, sizeof secret_key);
    return status == 0 ? PAYKIT_OK : PAYKIT_REFUSED;
}

int32_t paykit_sodium_public_key(uint8_t *public_key, size_t public_key_len, const uint8_t *seed,
                                 size_t seed_len) {
    if (public_key_len != PAYKIT_PUBLIC_KEY_BYTES || seed_len != PAYKIT_SEED_BYTES) {
        return PAYKIT_BAD_LENGTH;
    }
    if (!paykit_ready()) return PAYKIT_INIT_FAILED;
    unsigned char secret_key[PAYKIT_SECRET_KEY_BYTES];
    int status = crypto_sign_seed_keypair(public_key, secret_key, seed);
    sodium_memzero(secret_key, sizeof secret_key);
    return status == 0 ? PAYKIT_OK : PAYKIT_REFUSED;
}

int32_t paykit_sodium_verify(const uint8_t *signature, size_t signature_len, const uint8_t *message,
                             size_t message_len, const uint8_t *public_key, size_t public_key_len) {
    if (signature_len != PAYKIT_SIGNATURE_BYTES || public_key_len != PAYKIT_PUBLIC_KEY_BYTES ||
        message_len > PAYKIT_MAX_MESSAGE_BYTES) {
        return PAYKIT_BAD_LENGTH;
    }
    if (!paykit_ready()) return PAYKIT_INIT_FAILED;
    return crypto_sign_verify_detached(signature, message, message_len, public_key) == 0 ? PAYKIT_OK
                                                                                         : PAYKIT_REFUSED;
}
