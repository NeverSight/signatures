/* OpenSSL probe that also links objects built before Visual Studio 2015,
   which call the old CRT's __iob_func. */
#include <stdio.h>
#include <openssl/ssl.h>

FILE *__cdecl __iob_func(void) {
  return stdin;
}

int main(void) {
  OPENSSL_init_ssl(0, NULL);
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  if (!ctx)
    return 1;
  SSL_CTX_free(ctx);
  return 0;
}
