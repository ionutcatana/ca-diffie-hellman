#include <sys/socket.h>

#include "dhe.h"

void send_all(int sockfd, const unsigned char *buffer, size_t length) {
	size_t bytes_sent = 0;
	while (bytes_sent < length) {
		ssize_t rc = send(sockfd, buffer + bytes_sent, length - bytes_sent, 0);
		CHECK(rc >= 0, "send");

		bytes_sent += rc;
	}
}
