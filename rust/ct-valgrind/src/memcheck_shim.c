/* Valgrind memcheck client requests. Outside Valgrind they are no-ops. */
#include <stddef.h>
#include <valgrind/memcheck.h>

void uvct_secret(const void *p, size_t n) { VALGRIND_MAKE_MEM_UNDEFINED(p, n); }
void uvct_public(const void *p, size_t n) { VALGRIND_MAKE_MEM_DEFINED(p, n); }
