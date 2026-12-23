#include <unistd.h>

#include "dhe.h"

void write_all(int fd, const unsigned char *buffer, size_t length) {
	size_t bytes_written = 0;
	while (bytes_written < length) {
		ssize_t rc = write(fd, buffer + bytes_written, length - bytes_written);
		CHECK(rc >= 0, "write");

		bytes_written += rc;
	}
}
