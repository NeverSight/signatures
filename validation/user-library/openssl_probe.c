#include <openssl/ssl.h>

int main(void) {
  OPENSSL_init_ssl(0, NULL);
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  if (!ctx)
    return 1;
  SSL_CTX_free(ctx);
  return 0;
}
