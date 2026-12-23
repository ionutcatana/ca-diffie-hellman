#include "dhe.h"

void print_hex(const char *label, const unsigned char *buf, size_t len) {
	printf("%s", label);
	for (size_t k = 0; k < len; k++) {
		printf("%02X", buf[k]);
	}
	printf("\n");
}
